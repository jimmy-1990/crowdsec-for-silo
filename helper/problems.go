package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	problemsFile = "problems" // from crowdsec/problems.sh, which writes it every minute
	// After that, CrowdSec's container is stopped or stuck.
	problemsAge = 5 * time.Minute
	// Silo writes its log line after the helper has answered, and reading the log takes a while.
	logDelay = 30 * time.Second
	// A bouncer that was just turned on hasn't asked for bans yet.
	bouncerStart = time.Minute
)

// problem is something that's set up wrong. The plugin knows what each code means and what to
// do about it, see plugin/problems.go.
type problem struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// asked remembers when the plugin's page was opened. Silo logs a request each time.
func (c *crowdsec) asked(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.asks = slices.DeleteFunc(c.asks, func(at time.Time) bool { return now.Sub(at) > 25*time.Hour })
	c.asks = append(c.asks, now)
}

func (c *crowdsec) askedBetween(from, to time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.ContainsFunc(c.asks, func(at time.Time) bool { return at.After(from) && at.Before(to) })
}

// problems lists what's wrong. checked says whether CrowdSec's container has looked lately.
// Without that, only the problems that the helper finds itself are here.
func (c *crowdsec) problems(s *status) (all []problem, checked bool) {
	all = []problem{}
	path := filepath.Join(c.settings, problemsFile)
	if file, err := os.Stat(path); err == nil && time.Since(file.ModTime()) < problemsAge {
		checked = true
		for line := range strings.Lines(c.setting(problemsFile)) {
			code, detail, _ := strings.Cut(strings.TrimSpace(line), " ")
			if code == "no-requests" {
				// That's only wrong if someone made one, and this page is one.
				since, err := time.Parse(time.RFC3339, detail)
				if err != nil || !c.askedBetween(since, file.ModTime().Add(-logDelay)) {
					continue
				}
				detail = ""
			}
			if code != "" {
				all = append(all, problem{code, strings.TrimSpace(detail)})
			}
		}
	}

	switch state, err := os.Stat(filepath.Join(c.settings, bouncerFile)); {
	case err != nil:
		if strings.TrimSpace(c.setting(blockingFile)) == "on" {
			all = append(all, problem{Code: "blocking-stopped"})
		}
	case c.blocking() == "on" && time.Since(state.ModTime()) > bouncerStart:
		if !slices.ContainsFunc(s.Bouncers, func(b bouncer) bool { return b.Name == ourBouncer && b.Connected }) {
			all = append(all, problem{Code: "blocking-lost"})
		}
	}

	if why, need, _ := strings.Cut(strings.TrimSpace(c.setting(failedFile)), " "); why != "" && c.blocking() == "on" {
		if why == "memory" {
			all = append(all, problem{"lists-memory", need})
		} else {
			all = append(all, problem{Code: "lists-failed"})
		}
	}
	for _, n := range s.Never {
		if p, err := parseAddress(n.Address); err == nil && tooWide(p) {
			all = append(all, problem{"wide-exception", n.Address})
		}
	}
	for _, b := range s.Bouncers {
		// Its address may be in the file that can't be read.
		if b.Name == ourBouncer || !b.Connected || s.NeverProblem != "" {
			continue
		}
		if p, err := parseAddress(b.Address); err == nil && bannable(p.Addr()) && covering(s.Never, p) == "" {
			all = append(all, problem{"proxy-bannable", b.Address})
		}
	}
	return all, checked
}

// bannable says whether the rules can ban this address. A VPN's address isn't a private one.
func bannable(a netip.Addr) bool { return a.IsGlobalUnicast() && !a.IsPrivate() }

// tooWide says whether CrowdSec would hardly ban anyone if this range is never banned.
func tooWide(p netip.Prefix) bool {
	return p.Addr().Is4() && p.Bits() < 8 || p.Addr().Is6() && p.Bits() < 16
}
