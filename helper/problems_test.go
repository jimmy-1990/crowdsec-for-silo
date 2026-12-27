package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSetupProblems(t *testing.T) {
	ago := func(d time.Duration) string { return time.Now().Add(-d).UTC().Format("2006-01-02T15:04:05Z") }
	old := func(t *testing.T, dir, name string, age time.Duration) {
		t.Helper()
		at := time.Now().Add(-age)
		if err := os.Chtimes(filepath.Join(dir, name), at, at); err != nil {
			t.Fatal(err)
		}
	}
	asked := func(d time.Duration) func(*testing.T, *crowdsec, string) {
		return func(_ *testing.T, c *crowdsec, _ string) { c.asked(time.Now().Add(-d)) }
	}
	for name, c := range map[string]struct {
		found string // by CrowdSec's container, or "-" for no file
		set   func(t *testing.T, c *crowdsec, dir string)
		want  string
	}{
		"none":             {"", nil, "[] true"},
		"not looked yet":   {"-", nil, "[] false"},
		"stopped looking":  {"no-docker\n", func(t *testing.T, _ *crowdsec, dir string) { old(t, dir, problemsFile, 6*time.Minute) }, "[] false"},
		"some":             {"no-container silo \nopen-api :: 8081\n", nil, "[{no-container silo} {open-api :: 8081}] true"},
		"nobody asked":     {"no-requests " + ago(time.Hour) + "\n", nil, "[] true"},
		"only just asked":  {"no-requests " + ago(time.Hour) + "\n", asked(time.Second), "[] true"},
		"asked":            {"no-requests " + ago(time.Hour) + "\n", asked(2 * time.Minute), "[{no-requests }] true"},
		"asked before":     {"no-requests " + ago(time.Hour) + "\n", asked(2 * time.Hour), "[] true"},
		"blocking stopped": {"", func(t *testing.T, _ *crowdsec, dir string) { write(t, dir, blockingFile, "on\n") }, "[{blocking-stopped }] true"},
		"blocking is off": {"", func(t *testing.T, _ *crowdsec, dir string) {
			write(t, dir, blockingFile, "off\n")
			write(t, dir, bouncerFile, "off\n")
			old(t, dir, bouncerFile, time.Hour)
		}, "[] true"},
		"blocking works": {"", func(t *testing.T, _ *crowdsec, dir string) {
			write(t, dir, bouncerFile, "on\n")
			old(t, dir, bouncerFile, time.Hour)
		}, "[] true"},
		"blocking lost": {"", func(t *testing.T, _ *crowdsec, dir string) {
			write(t, dir, bouncerFile, "on\n")
			old(t, dir, bouncerFile, time.Hour)
			write(t, dir, "bouncers", `[{"name":"silo","ip_address":"172.21.0.1","last_pull":"2026-01-02T03:04:05Z"}]`)
		}, "[{blocking-lost }] true"},
		"blocking just started": {"", func(t *testing.T, _ *crowdsec, dir string) {
			write(t, dir, bouncerFile, "on\n")
			write(t, dir, "bouncers", `[]`)
		}, "[] true"},
		"not enough memory": {"", func(t *testing.T, _ *crowdsec, dir string) {
			write(t, dir, bouncerFile, "on\n")
			write(t, dir, failedFile, "memory 712\n")
		}, "[{lists-memory 712}] true"},
		"lists not loaded": {"", func(t *testing.T, _ *crowdsec, dir string) {
			write(t, dir, bouncerFile, "on\n")
			write(t, dir, failedFile, "other\n")
		}, "[{lists-failed }] true"},
		"lists not needed": {"", func(t *testing.T, _ *crowdsec, dir string) {
			write(t, dir, bouncerFile, "off\n")
			write(t, dir, failedFile, "other\n")
		}, "[] true"},
		"wide exceptions": {"", func(t *testing.T, _ *crowdsec, dir string) {
			write(t, dir, "file", `["192.0.2.5","0.0.0.0/1","10.0.0.0/8","2000::/3"]`)
		}, "[{wide-exception 0.0.0.0/1} {wide-exception 2000::/3}] true"},
	} {
		t.Run(name, func(t *testing.T) {
			lines := 5
			crowdsec, dir := fake(t, &lines)
			write(t, dir, "file", `["192.0.2.5"]`) // its proxy
			if c.found != "-" {
				write(t, dir, problemsFile, c.found)
			}
			if c.set != nil {
				c.set(t, crowdsec, dir)
			}
			s, err := crowdsec.status(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if got := fmt.Sprint(s.Problems, s.Checked); got != c.want {
				t.Errorf("got %s, want %s", got, c.want)
			}
		})
	}
}

// Everyone comes through the proxy, so a ban on its address would cut them all off.
func TestProxyThatCanBeBanned(t *testing.T) {
	for address, want := range map[string]string{
		"192.168.1.20":  "[]",
		"172.21.0.1":    "[]",
		"fd00::5":       "[]",
		"100.64.0.9":    "[{proxy-bannable 100.64.0.9}]",
		"198.51.100.4":  "[{proxy-bannable 198.51.100.4}]",
		"203.0.113.9":   "[]", // in the file
		"2001:db8::5":   "[{proxy-bannable 2001:db8::5}]",
		"2001:db8:1::5": "[]", // in the file, as its /64
		"":              "[]",
	} {
		lines := 5
		c, dir := fake(t, &lines)
		write(t, dir, "file", `["192.0.2.1","203.0.113.0/24","2001:db8:1::/64"]`)
		write(t, dir, "bouncers", fmt.Sprintf(`[{"name":"proxy","ip_address":%q,"last_pull":%q}]`, address, time.Now().UTC().Format(time.RFC3339)))
		s, err := c.status(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprint(s.Problems); got != want {
			t.Errorf("%q: got %s, want %s", address, got, want)
		}
	}
}
