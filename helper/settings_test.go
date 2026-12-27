package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// follow changes a file the way crowdsec/start.sh and bouncer/start.sh do, until stop returns.
func follow(t *testing.T, c *crowdsec, from, to string) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	stop = func() { cancel(); <-done }
	t.Cleanup(stop)
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			if text := c.setting(from); text != "" && text != c.setting(to) {
				_ = c.set(to, text)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	return stop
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
	stop := follow(t, c, limitsFile, appliedFile)
	if err := c.change(t.Context(), want); err != nil {
		t.Error(err)
	}
	if s, err := c.status(t.Context()); err != nil || s.Limits == nil || *s.Limits != (limits{Attempts: 5, Seconds: 86400}) {
		t.Errorf("afterwards: %+v, %v", s.Limits, err)
	}
	stop() // or it repairs the file
	write(t, dir, appliedFile, "attempts=\nseconds=14400\n")
	if got := c.limits(); got != nil {
		t.Errorf("read limits from half a file: %+v", got)
	}
}

func TestLongerBans(t *testing.T) {
	lines := 5
	c, dir := fake(t, &lines)
	write(t, dir, appliedFile, "attempts=10\nseconds=14400\n")
	follow(t, c, limitsFile, appliedFile)
	yes, no := true, false
	set := func(seconds int, longer *bool) limits {
		t.Helper()
		if err := c.change(t.Context(), change{Action: "limits", Attempts: 5, Seconds: seconds, Longer: longer}); err != nil {
			t.Fatal(err)
		}
		return *c.limits()
	}
	unban := func(address string) string {
		t.Helper()
		_ = os.Remove(filepath.Join(dir, "changes"))
		if err := c.change(t.Context(), change{Action: "unban", Address: address}); err != nil {
			t.Fatal(err)
		}
		return changed(t, dir)
	}
	const deleted = "decisions delete --ip 203.0.113.50\n"
	if got := unban("203.0.113.50"); got != deleted {
		t.Errorf("unbanned while it's off: %q", got)
	}
	if got := set(14400, nil); got.Longer {
		t.Errorf("turned on by itself: %+v", got)
	}
	on := set(14400, &yes)
	if age := time.Now().Unix() - on.Since; on.Second != 86400 || on.Third != 604800 || age < 0 || age > 5 {
		t.Errorf("on: %+v", on)
	}

	// Later changes don't start the count over, also from a plugin that doesn't know this.
	write(t, dir, appliedFile, strings.Replace(on.String(), fmt.Sprint(on.Since), "1700000000", 1))
	for _, w := range []struct {
		longer                 *bool
		seconds, second, third int
	}{{nil, 3600, 86400, 604800}, {&yes, 86400, 604800, 604800}, {&yes, 30 * 86400, 30 * 86400, 30 * 86400}} {
		if got := set(w.seconds, w.longer); got != (limits{5, w.seconds, true, w.second, w.third, 1700000000}) {
			t.Errorf("%d seconds: %+v", w.seconds, got)
		}
	}

	// A ban that someone lifts here doesn't count. One that was added by hand never did.
	if got := unban("203.0.113.50"); got != deleted+"decisions add --ip 203.0.113.50 --duration 1s --type unbanned --reason Unbanned in Silo\n" {
		t.Errorf("unbanned: %q", got)
	}
	if got := unban("203.0.113.9"); got != "decisions delete --ip 203.0.113.9\n" {
		t.Errorf("unbanned one that was added by hand: %q", got)
	}
	write(t, dir, "alerts", `[{"created_at":"2026-01-02T03:00:00Z","scenario":"Unbanned in Silo","source":{"value":"203.0.113.50"}}]`)
	if s, err := c.status(t.Context()); err != nil || len(s.Alerts) != 0 {
		t.Errorf("shown as an alert: %+v, %v", s.Alerts, err)
	}
	if got := set(14400, &no); got != (limits{Attempts: 5, Seconds: 14400}) {
		t.Errorf("off again: %+v", got)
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
