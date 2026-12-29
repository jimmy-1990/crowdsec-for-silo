package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Whom the firewalls turned away. bouncer/blocked.sh lists them on this machine, and proxies on other
// machines send the same list to "helper lists". It starts over whenever the bouncer does, so
// both are added up and kept here.
const (
	blockedHere     = "blocked"         // from bouncer/blocked.sh on this machine
	keptHere        = "blocked-kept"    // the same, added up
	keptProxies     = "blocked-proxies" // from the proxies, added up
	turnedFor       = 7 * 24 * time.Hour
	seenFor         = 24 * time.Hour // how long the firewall remembers someone
	maxTurned       = 1000           // for each firewall
	maxTurnedOnPage = 100
)

// turned is someone who was turned away at one firewall.
type turned struct {
	Address string    `json:"address"` // for IPv6, the /64
	By      string    `json:"by"`      // ban or list
	Packets int       `json:"packets"` // about how many were dropped
	Last    time.Time `json:"last"`
	Seen    int       `json:"seen,omitempty"`  // the firewall's own count, to notice when it starts over
	Where   string    `json:"where,omitempty"` // the proxy's name, or empty for this machine
}

// turnedAt is what one proxy said so far.
type turnedAt struct {
	At  time.Time `json:"at"` // when it last did
	All []turned  `json:"all"`
}

// addTurned adds a new list from a firewall to what's known from before.
func addTurned(kept []turned, text string, now time.Time) []turned {
	type who struct{ by, address string }
	all := map[who]turned{}
	for _, t := range kept {
		all[who{t.By, t.Address}] = t
	}
	for line := range strings.Lines(text) {
		f := strings.Fields(line)
		if len(f) != 4 || f[0] != "ban" && f[0] != "list" {
			continue
		}
		a, err := netip.ParseAddr(f[1])
		packets, err2 := strconv.Atoi(f[2])
		ago, err3 := strconv.Atoi(f[3])
		if err != nil || err2 != nil || err3 != nil || a.Zone() != "" || packets < 1 || packets > 1<<40 || ago < 0 || ago > 7*86400 {
			continue
		}
		p := netip.PrefixFrom(a, 32)
		if !a.Is4() {
			p = netip.PrefixFrom(a, 64).Masked()
		}
		t := turned{Address: show(p), By: f[0], Packets: packets, Last: now.Add(-time.Duration(ago) * time.Second), Seen: packets}
		if old, ok := all[who{t.By, t.Address}]; ok {
			if packets >= old.Seen && t.Last.Sub(old.Last) < seenFor {
				t.Packets = packets - old.Seen // it's still the same count
			}
			t.Packets += old.Packets
			if old.Last.After(t.Last) {
				t.Last = old.Last
			}
		}
		all[who{t.By, t.Address}] = t
	}
	sum := make([]turned, 0, len(all))
	for _, t := range all {
		if now.Sub(t.Last) < turnedFor {
			sum = append(sum, t)
		}
	}
	latestFirst(sum)
	return sum[:min(len(sum), maxTurned)]
}

func latestFirst(all []turned) {
	slices.SortFunc(all, func(a, b turned) int {
		return cmp.Or(b.Last.Compare(a.Last), strings.Compare(a.Address, b.Address), strings.Compare(a.By, b.By), strings.Compare(a.Where, b.Where))
	})
}

// keepTurned adds up the list of the firewall on this machine.
func (c *crowdsec) keepTurned() error {
	text, ok := c.recent(blockedHere)
	if !ok {
		return nil // the bouncer isn't running
	}
	var kept []turned
	_ = json.Unmarshal([]byte(c.setting(keptHere)), &kept) // missing at first
	return writeJSON(filepath.Join(c.settings, keptHere), addTurned(kept, text, time.Now().UTC()))
}

// turnedAway returns the latest from all firewalls, and the proxies that told about theirs just now.
func (c *crowdsec) turnedAway() (all []turned, telling []string) {
	_ = json.Unmarshal([]byte(c.setting(keptHere)), &all)
	proxies := map[string]turnedAt{}
	_ = json.Unmarshal([]byte(c.setting(keptProxies)), &proxies)
	for name, p := range proxies {
		if time.Since(p.At) <= askedFor {
			telling = append(telling, name)
		}
		for _, t := range p.All {
			t.Where = name
			all = append(all, t)
		}
	}
	// A proxy that's gone, or a bouncer that's off, leaves old ones behind.
	all = slices.DeleteFunc(all, func(t turned) bool { return time.Since(t.Last) >= turnedFor })
	latestFirst(all)
	all = append([]turned{}, all[:min(len(all), maxTurnedOnPage)]...) // never null, which means an old helper
	for i := range all {
		all[i].Seen = 0
	}
	return all, telling
}

func writeJSON(path string, what any) error {
	text, err := json.Marshal(what)
	if err != nil {
		return err
	}
	return replaceFile(path, text)
}

// readTurned returns what the proxies said before.
func readTurned(folder string) (map[string]turnedAt, error) {
	var all map[string]turnedAt
	text, err := os.ReadFile(filepath.Join(folder, keptProxies))
	if err == nil {
		err = json.Unmarshal(text, &all)
	} else if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if all == nil {
		all = map[string]turnedAt{}
	}
	return all, err
}
