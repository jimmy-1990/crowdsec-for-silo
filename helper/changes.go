package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"time"
)

const (
	ourList    = "silo" // the allowlist in CrowdSec that the plugin edits
	exampleIP  = "192.0.2.1"
	minSeconds = 60
	maxSeconds = 365 * 24 * 60 * 60
	// The reason for an entry that says someone was unbanned. crowdsec/start.sh counts them.
	unbanned = "Unbanned in Silo"
)

// Addresses that providers and VPNs such as Tailscale share out. Not on the internet.
var sharedAddresses = netip.MustParsePrefix("100.64.0.0/10")

// change is what the plugin asks for.
type change struct {
	Action   string `json:"action"` // see crowdsec.change
	Address  string `json:"address"`
	Seconds  int    `json:"seconds"`  // for ban and limits
	Attempts int    `json:"attempts"` // for limits
	Slow     *int   `json:"slow"`     // for limits, see setLimits
	Longer   *bool  `json:"longer"`   // for limits, see setLimits
	URL      string `json:"url"`      // for list and unlist
	Name     string `json:"name"`     // for unproxy, listproxy and unlistproxy
}

// refusal is an error that the admin can do something about, so they get to see it.
type refusal string

func (r refusal) Error() string { return string(r) }

// allowed is an address or range that's never banned.
type allowed struct {
	Address string `json:"address"`
	From    string `json:"from"` // where it's from, or empty for the list that the plugin edits
}

func (c *crowdsec) change(ctx context.Context, want change) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c.changing.Lock()
	defer c.changing.Unlock()
	var err error
	switch want.Action {
	case "ban":
		err = c.ban(ctx, want.Address, want.Seconds)
	case "unban":
		err = c.unban(ctx, want.Address)
	case "allow":
		err = c.allow(ctx, want.Address)
	case "unallow":
		err = c.unallow(ctx, want.Address)
	case "list":
		err = c.blocklists.add(ctx, strings.TrimSpace(want.URL))
	case "unlist":
		err = c.blocklists.remove(want.URL)
	case "unproxy":
		err = c.removeProxy(ctx, want.Name)
	case "listproxy":
		err = c.setProxyLists(ctx, want.Name, true)
	case "unlistproxy":
		err = c.setProxyLists(ctx, want.Name, false)
	case "limits":
		err = c.setLimits(ctx, want.Attempts, want.Seconds, want.Slow, want.Longer)
	case "share":
		err = c.setSharing(ctx, "on")
	case "unshare":
		err = c.setSharing(ctx, "off")
	case "block":
		err = c.setBlocking(ctx, "on")
	case "unblock":
		err = c.setBlocking(ctx, "off")
	default:
		return refusal("The plugin asked for something this helper doesn't know")
	}
	if err == nil {
		log.Printf("done for the plugin: %s %q, %d seconds, %d attempts", want.Action, cmp.Or(want.Address, want.Name), want.Seconds, want.Attempts)
	}
	return err
}

// upload adds a blocklist from a file.
func (c *crowdsec) upload(name, text string) error {
	c.changing.Lock()
	defer c.changing.Unlock()
	err := c.blocklists.upload(name, text)
	if err == nil {
		log.Printf("done for the plugin: upload %q", name)
	}
	return err
}

func (c *crowdsec) ban(ctx context.Context, address string, seconds int) error {
	target, err := parseAddress(address)
	if err != nil {
		return err
	}
	if !oneVisitor(target) {
		return refusal("Only single addresses can be banned here, not ranges. An IPv6 address counts as its whole /64")
	}
	if a := target.Addr(); !a.IsGlobalUnicast() || a.IsPrivate() || sharedAddresses.Contains(a) {
		return refusal(fmt.Sprintf("%s is a private address, so it can be your own network or a proxy. It wasn't banned", show(target)))
	}
	if seconds < minSeconds || seconds > maxSeconds {
		return refusal("A ban can last from a minute to a year")
	}
	never, err := c.never(ctx)
	if err != nil {
		return err
	}
	for _, a := range never {
		if p, err := parseAddress(a.Address); err == nil && p.Overlaps(target) {
			as := ""
			if a.Address != show(target) {
				as = ", as " + a.Address
			}
			return refusal(fmt.Sprintf("%s is on the never-ban list%s. It wasn't banned", show(target), as))
		}
	}
	return c.do(ctx, "decisions", "add", kind(show(target)), show(target),
		"--duration", fmt.Sprintf("%ds", seconds), "--reason", "Added in Silo")
}

// unban takes the address the way CrowdSec lists it.
func (c *crowdsec) unban(ctx context.Context, address string) error {
	if _, err := parseAddress(address); err != nil {
		return err
	}
	counts := false
	if l := c.limits(); l != nil && l.Longer {
		bans, err := c.bans(ctx)
		if err != nil {
			return err
		}
		counts = slices.ContainsFunc(bans, func(b ban) bool {
			return b.Address == address && strings.HasPrefix(b.Scenario, "local/silo-")
		})
	}
	if err := c.do(ctx, "decisions", "delete", kind(address), address); err != nil || !counts {
		return err
	}
	// CrowdSec still counts a ban that was lifted, so the next one would be longer. This entry
	// takes it off the count. Bouncers ignore it, because it isn't a ban.
	if err := c.do(ctx, "decisions", "add", kind(address), address,
		"--duration", "1s", "--type", "unbanned", "--reason", unbanned); err != nil {
		log.Print(err)
		return refusal(fmt.Sprintf("%s was unbanned, but its next ban will be longer, as if it hadn't been", address))
	}
	return nil
}

// allow also lifts bans on the address. CrowdSec does that by itself.
func (c *crowdsec) allow(ctx context.Context, address string) error {
	target, err := parseAddress(address)
	if err != nil {
		return err
	}
	if tooWide(target) {
		return refusal("That range is so big that CrowdSec would hardly ban anyone")
	}
	lists, err := c.lists(ctx)
	if err != nil {
		return err
	}
	if _, ok := lists[ourList]; !ok {
		if err := c.do(ctx, "allowlists", "create", ourList, "--description", "Added in Silo"); err != nil {
			return err
		}
	}
	if err := c.do(ctx, "allowlists", "add", ourList, show(target)); err != nil {
		return err
	}
	c.blocklists.rebuild()
	return nil
}

// unallow takes the address the way CrowdSec lists it.
func (c *crowdsec) unallow(ctx context.Context, address string) error {
	if _, err := parseAddress(address); err != nil {
		return err
	}
	if err := c.do(ctx, "allowlists", "remove", ourList, address); err != nil {
		return err
	}
	c.blocklists.rebuild()
	return nil
}

// removeProxy makes CrowdSec forget a proxy that doesn't ask for bans any more. Its key stops
// working.
func (c *crowdsec) removeProxy(ctx context.Context, name string) error {
	all, err := c.bouncers(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(all, func(b bouncer) bool { return b.Name == name })
	switch {
	case i < 0:
		return refusal(fmt.Sprintf("%q isn't on CrowdSec's list of proxies. It may have been removed already", name))
	case all[i].Connected:
		return refusal(fmt.Sprintf("%s is asking for bans, so it wasn't removed. Stop it on the proxy first", name))
	case !all[i].CanRemove:
		return refusal(fmt.Sprintf("%s can't be removed here", name))
	}
	if err := c.do(ctx, "bouncers", "delete", "--", name); err != nil {
		return err
	}
	if err := c.turnLists(name, true); err != nil { // for the case that it's set up again
		log.Print(err)
	}
	if err := c.shareProxies(ctx); err != nil {
		log.Print(err) // it's tried again within a minute
	}
	return nil
}

// never lists everything that's never banned, except private addresses. If it can't read
// the file, it returns the rest with a refusal.
func (c *crowdsec) never(ctx context.Context) ([]allowed, error) {
	lists, err := c.lists(ctx)
	if err != nil {
		return nil, err
	}
	all := []allowed{}
	for _, a := range lists[ourList] {
		all = append(all, allowed{Address: a})
	}
	var file []string
	out, err := output(exec.CommandContext(ctx, c.yq, "-o", "json",
		"[.whitelist.ip // [], .whitelist.cidr // []] | flatten", c.allowFile))
	if err == nil {
		err = json.Unmarshal(out, &file)
	}
	if err != nil {
		log.Print(err)
		return all, refusal("The helper can't read crowdsec/parsers/silo-allowlist.yaml. To fix that, run ./setup.sh --plugin in the crowdsec-for-silo folder")
	}
	for _, a := range file {
		if a != exampleIP {
			all = append(all, allowed{a, "silo-allowlist.yaml"})
		}
	}
	for _, name := range slices.Sorted(maps.Keys(lists)) {
		if name == ourList {
			continue
		}
		for _, a := range lists[name] {
			all = append(all, allowed{a, "CrowdSec's list " + name})
		}
	}
	return all, nil
}

// lists returns CrowdSec's own allowlists.
func (c *crowdsec) lists(ctx context.Context) (map[string][]string, error) {
	var all []struct {
		Name  string `json:"name"`
		Items []struct {
			Value      string    `json:"value"`
			Expiration time.Time `json:"expiration"`
		} `json:"items"`
	}
	if err := c.run(ctx, &all, "allowlists", "list"); err != nil {
		return nil, err
	}
	lists := map[string][]string{}
	for _, l := range all {
		lists[l.Name] = []string{}
		for _, i := range l.Items {
			if i.Expiration.IsZero() || i.Expiration.After(time.Now()) {
				lists[l.Name] = append(lists[l.Name], i.Value)
			}
		}
	}
	return lists, nil
}

// parseAddress reads an address or a range. The rules count IPv6 by /64, so nothing
// smaller than that makes sense here.
func parseAddress(text string) (netip.Prefix, error) {
	bad := refusal(fmt.Sprintf("%q isn't an IP address", text))
	p, err := netip.ParsePrefix(text)
	if err != nil {
		a, err := netip.ParseAddr(text)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, bad
		}
		a = a.Unmap()
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4In6() {
		return netip.Prefix{}, bad
	}
	if p.Addr().Is6() && p.Bits() > 64 {
		p = netip.PrefixFrom(p.Addr(), 64)
	}
	return p.Masked(), nil
}

func oneVisitor(p netip.Prefix) bool {
	return p.Addr().Is4() && p.Bits() == 32 || p.Addr().Is6() && p.Bits() == 64
}

func show(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// kind is cscli's option for this address.
func kind(address string) string {
	if strings.Contains(address, "/") {
		return "--range"
	}
	return "--ip"
}
