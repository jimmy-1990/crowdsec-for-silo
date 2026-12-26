package main

import (
	"context"
	"errors"
	"time"
)

// found is everything here that's about one address.
type found struct {
	Address string   `json:"address"`
	Never   string   `json:"never"`   // what makes it never banned, or empty
	Bans    []ban    `json:"bans"`    // including the community blocklist's
	Lists   []string `json:"lists"`   // the blocklists that have it
	Private bool     `json:"private"` // the rules and blocklists leave it alone
}

// lookup says whether an address is blocked, and why.
func (c *crowdsec) lookup(ctx context.Context, address string) (*found, error) {
	target, err := parseAddress(address)
	if err != nil {
		return nil, err
	}
	if !oneVisitor(target) {
		return nil, refusal("Look for a single address, not a range")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	a := target.Addr()
	f := &found{Address: show(target), Bans: []ban{}, Private: contains(notPublic, a) && !sharedAddresses.Contains(a)}
	never, err := c.never(ctx)
	if problem := refusal(""); err != nil && !errors.As(err, &problem) {
		return nil, err
	}
	f.Never = covering(never, target)
	var all []cscliAlert
	if err := c.run(ctx, &all, "decisions", "list", "--all", kind(address), address); err != nil {
		return nil, err
	}
	for _, alert := range all {
		for _, d := range alert.Decisions {
			if left, err := time.ParseDuration(d.Duration); err == nil && d.Type == "ban" && left > 0 {
				why := d.Scenario
				if d.Origin == "CAPI" {
					why = "on CrowdSec's community blocklist"
				}
				f.Bans = append(f.Bans, ban{d.Value, why, d.Origin == "cscli", int(left.Seconds())})
			}
		}
	}
	f.Lists, err = c.blocklists.with(a)
	return f, err
}
