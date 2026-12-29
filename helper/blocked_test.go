package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestAddTurned(t *testing.T) {
	start := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	var kept []turned
	for i, step := range []struct {
		after time.Duration
		text  string
		want  string // address, by, packets and hours since the start, the latest first
	}{
		{0, "ban 203.0.113.9 3 3600\nlist 203.0.113.9 1 0\nban 2001:db8:1:2:: 2 7200\n", "203.0.113.9 list 1 0,203.0.113.9 ban 3 -1,2001:db8:1:2::/64 ban 2 -2"},
		{time.Hour, "ban 203.0.113.9 3 7200\nlist 203.0.113.9 5 0\n", "203.0.113.9 list 5 1,203.0.113.9 ban 3 -1,2001:db8:1:2::/64 ban 2 -2"},
		{2 * time.Hour, "", "203.0.113.9 list 5 1,203.0.113.9 ban 3 -1,2001:db8:1:2::/64 ban 2 -2"},
		// The bouncer started over.
		{3 * time.Hour, "ban 203.0.113.9 1 0\n", "203.0.113.9 ban 4 3,203.0.113.9 list 5 1,2001:db8:1:2::/64 ban 2 -2"},
		{4 * time.Hour, "ban 203.0.113.9 2 0\n", "203.0.113.9 ban 5 4,203.0.113.9 list 5 1,2001:db8:1:2::/64 ban 2 -2"},
		// The firewall forgot it in between, so this is a new count although it's higher.
		{30 * time.Hour, "ban 203.0.113.9 7 0\n", "203.0.113.9 ban 12 30,203.0.113.9 list 5 1,2001:db8:1:2::/64 ban 2 -2"},
		{7*24*time.Hour + 30*time.Minute, "", "203.0.113.9 ban 12 30,203.0.113.9 list 5 1"},
		{9 * 24 * time.Hour, "", ""},
	} {
		kept = addTurned(kept, step.text, start.Add(step.after))
		var got []string
		for _, k := range kept {
			got = append(got, fmt.Sprintf("%s %s %d %.0f", k.Address, k.By, k.Packets, k.Last.Sub(start).Hours()))
		}
		if got := strings.Join(got, ","); got != step.want {
			t.Errorf("step %d: got %s, want %s", i, got, step.want)
		}
	}

	bad := "ban\nban x 1 1\nother 203.0.113.9 1 1\nban 203.0.113.9 0 1\nban 203.0.113.9 -1 1\nban 203.0.113.9 1 -1\n" +
		"ban 203.0.113.9 1 99999999999999999999\nban fe80::1%eth0 1 1\nban 203.0.113.9 1 1 1\nban 203.0.113.0/24 1 1\nban <b> 1 1\n"
	if got := addTurned(nil, bad, start); len(got) != 0 {
		t.Errorf("took %v", got)
	}
	var many strings.Builder
	for i := range maxTurned + 50 {
		fmt.Fprintf(&many, "ban 10.0.%d.%d 1 %d\n", i/256, i%256, i)
	}
	if got := addTurned(nil, many.String(), start); len(got) != maxTurned || got[0].Address != "10.0.0.0" {
		t.Errorf("kept %d, first %v", len(got), got[0])
	}
}

func TestTurnedAway(t *testing.T) {
	lines := 0
	c, dir := fake(t, &lines)
	now := time.Now().UTC().Format(time.RFC3339)
	write(t, dir, "bouncers", fmt.Sprintf(`[
		{"name":"silo","ip_address":"172.21.0.1","last_pull":%[1]q},
		{"name":"proxy-192.168.1.20","ip_address":"192.168.1.20","last_pull":%[1]q},
		{"name":"proxy-192.168.1.21","ip_address":"192.168.1.21","last_pull":%[1]q}]`, now))
	h := newListsHandler(dir, "secret")
	send := func(key, text string) int {
		r := httptest.NewRequest(http.MethodPost, "/blocked", strings.NewReader(text))
		r.Header.Set("Authorization", "Bearer "+key)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	state := func() (all, telling string) {
		t.Helper()
		s, err := c.status(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if s.Turned == nil {
			t.Error("the plugin would take this for an old helper")
		}
		var a, b []string
		for _, t := range s.Turned {
			a = append(a, fmt.Sprintf("%s %s %d %s", t.Address, t.By, t.Packets, t.Where))
		}
		for _, p := range s.Bouncers {
			if p.Tells {
				b = append(b, p.Name)
			}
		}
		return strings.Join(a, ","), strings.Join(b, ",")
	}
	expect := func(all, telling string) {
		t.Helper()
		if a, b := state(); a != all || b != telling {
			t.Errorf("got %q from %q, want %q from %q", a, b, all, telling)
		}
	}
	right := proxyKey("secret", "proxy-192.168.1.20")
	if got := send(right, "ban 203.0.113.9 1 5\n"); got != 204 {
		t.Errorf("without the plugin: %d", got)
	}
	expect("", "")
	if err := c.shareProxies(t.Context()); err != nil { // also works without any lists
		t.Fatal(err)
	}
	for key, want := range map[string]int{"": 401, "secret": 401, proxyKey("secret", "proxy-192.168.1.99"): 401, right: 204} {
		if got := send(key, ""); got != want {
			t.Errorf("got %d, want %d", got, want)
		}
	}
	expect("", "proxy-192.168.1.20")
	if got := send(right, strings.Repeat("x", 257<<10)); got != 413 {
		t.Errorf("too much: %d", got)
	}
	send(right, "ban 203.0.113.9 1 50\nlist 203.0.113.10 4 5\n")

	if err := c.keepTurned(); err != nil { // the bouncer isn't running
		t.Fatal(err)
	}
	write(t, dir, blockedHere, "ban 203.0.113.9 2 20\n")
	for range 2 { // the same count again adds nothing
		if err := c.keepTurned(); err != nil {
			t.Fatal(err)
		}
	}
	const all = "203.0.113.10 list 4 proxy-192.168.1.20,203.0.113.9 ban 2 ,203.0.113.9 ban 1 proxy-192.168.1.20"
	expect(all, "proxy-192.168.1.20")

	// It's all still there after a restart, and an old bouncer's list isn't taken for a new one.
	h = newListsHandler(dir, "secret")
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(dir, blockedHere), old, old); err != nil {
		t.Fatal(err)
	}
	if err := c.keepTurned(); err != nil {
		t.Fatal(err)
	}
	send(right, "list 203.0.113.10 5 2\n")
	expect(strings.Replace(all, " 4 ", " 5 ", 1), "proxy-192.168.1.20")

	for _, damaged := range []string{"null", "{", "[]"} {
		write(t, dir, keptProxies, damaged)
		write(t, dir, keptHere, damaged)
		expect("", "")
		h = newListsHandler(dir, "secret")
		if got := send(right, "ban 203.0.113.9 1 5\n"); got != 204 {
			t.Errorf("after %s: %d", damaged, got)
		}
		expect("203.0.113.9 ban 1 proxy-192.168.1.20", "proxy-192.168.1.20")
	}

	var many strings.Builder
	for i := range maxTurnedOnPage + 5 {
		fmt.Fprintf(&many, "ban 10.0.0.%d 1 %d\n", i, i)
	}
	send(right, many.String())
	if got, _ := c.turnedAway(); len(got) != maxTurnedOnPage || slices.ContainsFunc(got, func(t turned) bool { return t.Seen != 0 }) {
		t.Errorf("sent %d", len(got))
	}
}
