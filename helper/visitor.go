package main

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// visitor is whoever has the plugin's page open.
type visitor struct {
	Address string `json:"address"` // for IPv6, its /64
	Private bool   `json:"private"` // the rules never ban it
	Shared  bool   `json:"shared"`  // from a VPN such as Tailscale, see sharedAddresses
	Listed  string `json:"listed"`  // what already covers it on the never-ban list, or empty
}

var requestFormat = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)

// find says which address Silo saw for a request with this ID. Silo doesn't tell plugins, but
// it writes both to its log. CrowdSec's container looks there, see crowdsec/start.sh.
func (c *crowdsec) find(ctx context.Context, request string) (*visitor, error) {
	const instead = "Type your address in under \"Never banned\" instead"
	if !requestFormat.MatchString(request) {
		return nil, refusal("Your browser didn't get the number that Silo gives each request, so your address can't be looked up. " + instead)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c.changing.Lock()
	defer c.changing.Unlock()
	defer func() { // no need to keep anyone's address
		_ = os.Remove(filepath.Join(c.settings, wantedFile))
		_ = os.Remove(filepath.Join(c.settings, foundFile))
	}()
	if err := c.set(wantedFile, request+"\n"); err != nil {
		return nil, err
	}
	var address string
	if !wait(ctx, func() (ok bool) {
		address, ok = strings.CutPrefix(c.setting(foundFile), request+" ")
		return ok
	}) {
		return nil, refusal("CrowdSec didn't look up your address in time. Try again. If that doesn't help, run ./update.sh in the crowdsec-for-silo folder")
	}
	target, err := parseAddress(strings.TrimSpace(address))
	if err != nil {
		return nil, refusal("Silo's log doesn't say where you're connecting from. " + instead)
	}
	a := target.Addr()
	v := &visitor{Address: show(target), Shared: sharedAddresses.Contains(a),
		Private: a.IsPrivate() || a.IsLoopback() || a.Is6() && a.IsLinkLocalUnicast()}
	never, err := c.never(ctx)
	if problem := refusal(""); err != nil && !errors.As(err, &problem) {
		return nil, err
	}
	v.Listed = covering(never, target)
	return v, nil
}

// covering returns the entry on the never-ban list that has all of target, or nothing.
func covering(never []allowed, target netip.Prefix) string {
	for _, n := range never {
		if p, err := parseAddress(n.Address); err == nil && p.Bits() <= target.Bits() && p.Contains(target.Addr()) {
			return n.Address
		}
	}
	return ""
}
