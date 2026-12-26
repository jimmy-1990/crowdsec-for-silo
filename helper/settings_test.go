package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// follow changes a file the way crowdsec/start.sh and bouncer/start.sh do.
func follow(t *testing.T, c *crowdsec, from, to string) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	go func() {
		for ctx.Err() == nil {
			if text := c.setting(from); text != "" && text != c.setting(to) {
				_ = c.set(to, text)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
}

func TestLimits(t *testing.T) {
	lines := 5
	c, dir := fake(t, &lines)
	if s, err := c.status(t.Context()); err != nil || s.Limits != nil {
		t.Errorf("before CrowdSec has started: %+v, %v", s.Limits, err)
	}
	write(t, dir, appliedFile, "attempts=10\nseconds=14400\n")
	want := change{Action: "limits", Attempts: 5, Seconds: 86400}

	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	var problem refusal
	if err := c.change(ctx, want); !errors.As(err, &problem) || !strings.Contains(err.Error(), "doesn't use them yet") {
		t.Errorf("CrowdSec didn't react: %v", err)
	}
	follow(t, c, limitsFile, appliedFile)
	if err := c.change(t.Context(), want); err != nil {
		t.Error(err)
	}
	if s, err := c.status(t.Context()); err != nil || s.Limits == nil || *s.Limits != (limits{5, 86400}) {
		t.Errorf("afterwards: %+v, %v", s.Limits, err)
	}
	write(t, dir, appliedFile, "attempts=\nseconds=14400\n")
	if got := c.limits(); got != nil {
		t.Errorf("read limits from half a file: %+v", got)
	}
}

func TestBlockingSwitch(t *testing.T) {
	lines := 5
	c, dir := fake(t, &lines) // the bouncer asked for bans just now
	connected := func() string {
		s, err := c.status(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range s.Bouncers {
			if b.Name == ourBouncer {
				return fmt.Sprintf("%q %t", s.Blocking, b.Connected)
			}
		}
		return "missing"
	}
	// Stopped, even if it asked for the bans just before.
	if got := connected(); got != `"" false` {
		t.Errorf("stopped: %s", got)
	}
	write(t, dir, bouncerFile, "on\n")
	if got := connected(); got != `"on" true` {
		t.Errorf("running: %s", got)
	}
	follow(t, c, blockingFile, bouncerFile)
	if err := c.change(t.Context(), change{Action: "unblock"}); err != nil {
		t.Error(err)
	}
	if got := connected(); got != `"off" false` {
		t.Errorf("off: %s", got)
	}

	// The bouncer runs, but doesn't get the bans.
	write(t, dir, "bouncers", `[{"name":"silo","ip_address":"172.21.0.1","last_pull":"2026-01-02T03:04:05Z"}]`)
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	var problem refusal
	if err := c.change(ctx, change{Action: "block"}); !errors.As(err, &problem) || !strings.Contains(err.Error(), "doesn't work yet") {
		t.Errorf("no bans yet: %v", err)
	}
	write(t, dir, bouncerFile, "off\n")
	write(t, dir, "bouncers", fmt.Sprintf(bouncersJSON, time.Now().Add(time.Minute).UTC().Format(time.RFC3339), "2026-01-02T03:04:05Z"))
	if err := c.change(t.Context(), change{Action: "block"}); err != nil {
		t.Error(err)
	}
	if got := connected(); got != `"on" true` {
		t.Errorf("on: %s", got)
	}
}
