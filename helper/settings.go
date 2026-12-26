package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// These files are on a volume that CrowdSec and the bouncer follow. That way, neither needs
// a restart, and the helper needs no access to Docker. See crowdsec/start.sh and
// bouncer/start.sh.
const (
	limitsFile   = "limits"   // what the plugin wants
	appliedFile  = "applied"  // what CrowdSec uses now
	blockingFile = "blocking" // on or off, what the plugin wants
	bouncerFile  = "bouncer"  // on or off, what it is now. Missing if the bouncer isn't running.
)

const (
	minAttempts = 3
	maxAttempts = 20 // with more, the rule for slow guessing would ban first
	minBan      = 60 * 60
)

// limits is what leads to a ban, and how long it lasts.
type limits struct {
	Attempts int `json:"attempts"`
	Seconds  int `json:"seconds"`
}

func (l limits) String() string {
	return fmt.Sprintf("attempts=%d\nseconds=%d\n", l.Attempts, l.Seconds)
}

var limitsFormat = regexp.MustCompile(`^attempts=(\d{1,8})\nseconds=(\d{1,8})\n$`)

// limits returns what applies now, or nil if CrowdSec hasn't said it yet.
func (c *crowdsec) limits() *limits {
	found := limitsFormat.FindStringSubmatch(c.setting(appliedFile))
	if found == nil {
		return nil
	}
	attempts, _ := strconv.Atoi(found[1])
	seconds, _ := strconv.Atoi(found[2])
	return &limits{attempts, seconds}
}

func (c *crowdsec) setLimits(ctx context.Context, want limits) error {
	if want.Attempts < minAttempts || want.Attempts > maxAttempts {
		return refusal(fmt.Sprintf("Choose from %d to %d wrong passwords", minAttempts, maxAttempts))
	}
	if want.Seconds < minBan || want.Seconds > maxSeconds {
		return refusal("A ban can last from an hour to a year")
	}
	if err := c.set(limitsFile, want.String()); err != nil {
		return err
	}
	if !wait(ctx, func() bool { return c.setting(appliedFile) == want.String() }) {
		return refusal("The new limits were saved, but CrowdSec doesn't use them yet. If this page still shows the old ones in a minute, look at: docker compose logs crowdsec")
	}
	return nil
}

// blocking is on, off, or empty if there's no bouncer here that follows the switch.
func (c *crowdsec) blocking() string {
	return strings.TrimSpace(c.setting(bouncerFile))
}

func (c *crowdsec) setBlocking(ctx context.Context, want string) error {
	const how = "run ./setup.sh --changes yes in the crowdsec-for-silo folder"
	if c.blocking() == "" {
		return refusal("The part that does the blocking isn't running, so nothing was changed. To start it, " + how)
	}
	if err := c.set(blockingFile, want+"\n"); err != nil {
		return err
	}
	if c.blocking() == want {
		return nil
	}
	since := time.Now().Truncate(time.Second)
	working := wait(ctx, func() bool {
		if c.blocking() != want {
			return false
		}
		if want == "off" {
			return true
		}
		// It only blocks once it has asked CrowdSec for the bans.
		all, err := c.bouncers(ctx)
		if err != nil {
			return false
		}
		for _, b := range all {
			if b.Name == ourBouncer && b.LastPull != nil && !b.LastPull.Before(since) {
				return true
			}
		}
		return false
	})
	if !working {
		return refusal("Blocking was switched " + want + ", but that doesn't work yet. If this page doesn't show it in a minute, look at: docker compose logs bouncer")
	}
	return nil
}

func (c *crowdsec) setting(name string) string {
	text, err := os.ReadFile(filepath.Join(c.settings, name))
	if err != nil {
		return ""
	}
	return string(text)
}

// set replaces the whole file at once, so that nobody reads half of it.
func (c *crowdsec) set(name, text string) error {
	path := filepath.Join(c.settings, name)
	if err := os.WriteFile(path+".new", []byte(text), 0o644); err != nil {
		return err
	}
	return os.Rename(path+".new", path)
}

// wait asks until it's true, or there's no time left to answer the plugin.
func wait(ctx context.Context, done func() bool) bool {
	for !done() {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(200 * time.Millisecond):
		}
	}
	return true
}
