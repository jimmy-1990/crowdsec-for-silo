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
	wantedFile   = "wanted"   // the request whose visitor the plugin wants to know, see find
	foundFile    = "found"    // that request again, and the visitor's address
)

const (
	minAttempts = 3
	maxAttempts = 20 // with more, the rule for slow guessing would ban first
	minBan      = 60 * 60
	day         = 24 * 60 * 60
)

// limits is what leads to a ban, and how long it lasts.
type limits struct {
	Attempts int  `json:"attempts"`
	Seconds  int  `json:"seconds"`
	Longer   bool `json:"longer"` // whether it lasts longer for someone who comes back
	// How long the second ban lasts, and all after that.
	Second int `json:"second,omitempty"`
	Third  int `json:"third,omitempty"`
	// When Longer was turned on. Earlier bans don't count.
	Since int64 `json:"-"`
}

func (l limits) String() string {
	text := fmt.Sprintf("attempts=%d\nseconds=%d\n", l.Attempts, l.Seconds)
	if l.Longer {
		text += fmt.Sprintf("second=%d\nthird=%d\nsince=%d\n", l.Second, l.Third, l.Since)
	}
	return text
}

var limitsFormat = regexp.MustCompile(`^attempts=(\d{1,8})\nseconds=(\d{1,8})\n(?:second=(\d{1,8})\nthird=(\d{1,8})\nsince=(\d{1,10})\n)?$`)

// limits returns what applies now, or nil if CrowdSec hasn't said it yet.
func (c *crowdsec) limits() *limits {
	found := limitsFormat.FindStringSubmatch(c.setting(appliedFile))
	if found == nil {
		return nil
	}
	number := func(i int) int { n, _ := strconv.Atoi(found[i]); return n }
	return &limits{number(1), number(2), found[5] != "", number(3), number(4), int64(number(5))}
}

// lengthen sets how long the next bans last: a day, then a week. They're never shorter than
// the first one.
func (l *limits) lengthen(since int64) {
	l.Longer, l.Since = true, since
	l.Second, l.Third = max(l.Seconds, day), max(l.Seconds, 7*day)
	if l.Seconds >= day {
		l.Second = l.Third
	}
}

// setLimits leaves longer bans as they are if longer is nil. Plugins before v0.5.0 don't
// know about them.
func (c *crowdsec) setLimits(ctx context.Context, attempts, seconds int, longer *bool) error {
	want := limits{Attempts: attempts, Seconds: seconds}
	if want.Attempts < minAttempts || want.Attempts > maxAttempts {
		return refusal(fmt.Sprintf("Choose from %d to %d wrong passwords", minAttempts, maxAttempts))
	}
	if want.Seconds < minBan || want.Seconds > maxSeconds {
		return refusal("A ban can last from an hour to a year")
	}
	now := c.limits()
	switch on := now != nil && now.Longer; {
	case on && (longer == nil || *longer):
		want.lengthen(now.Since)
	case longer != nil && *longer:
		want.lengthen(time.Now().Unix())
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
	return replaceFile(filepath.Join(c.settings, name), []byte(text))
}

func replaceFile(path string, text []byte) error {
	if err := os.WriteFile(path+".new", text, 0o644); err != nil {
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
