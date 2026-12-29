package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProxyKey(t *testing.T) {
	// printf '%s proxy %s' secret 192.168.1.20 | sha256sum, as in setup.sh
	const want = "fe6545707f8aee5180a5296964d4d7bc7828feb46b06ea1e994371ea2fec8080"
	if got := proxyKey("secret", "proxy-192.168.1.20"); got != want {
		t.Errorf("got %s", got)
	}
}

func TestListsForProxies(t *testing.T) {
	dir := t.TempDir()
	h := newListsHandler(dir, "secret")
	version := strings.Repeat("ab", 32)
	right := proxyKey("secret", "proxy-192.168.1.20")
	ask := func(key, have string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/blocklist", nil)
		r.Header.Set("Authorization", "Bearer "+key)
		r.Header.Set("If-None-Match", `"`+have+`"`)
		r.Header.Set("Blocked", have)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	expect := func(what string, w *httptest.ResponseRecorder, status int, body string) {
		t.Helper()
		if w.Code != status || w.Body.String() != body {
			t.Errorf("%s: %d %q", what, w.Code, w.Body)
		}
	}
	expect("without the plugin", ask(right, ""), 204, "")
	write(t, dir, proxiesFile, "proxy-192.168.1.20\nproxy-192.168.1.21\n")
	expect("no lists", ask(right, ""), 204, "")
	list := "# " + version + "\n203.0.113.9\n"
	write(t, dir, blocklistFile, list)
	expect("a new one", ask(right, "unknown"), 200, list)
	expect("the same", ask(right, version), 304, "")
	const no = "wrong key\n"
	expect("no key", ask("", ""), 401, no)
	expect("the key of this machine", ask("secret", ""), 401, no)
	expect("a proxy that CrowdSec doesn't know", ask(proxyKey("secret", "proxy-192.168.1.22"), ""), 401, no)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/status", nil))
	expect("another question", w, 404, "404 page not found\n")
	write(t, dir, offFile, "proxy-192.168.1.20\n")
	expect("switched off", ask(right, version), 204, "")
	expect("another one isn't", ask(proxyKey("secret", "proxy-192.168.1.21"), ""), 200, list)
	write(t, dir, offFile, "\n")
	expect("switched on again", ask(right, ""), 200, list)
	old := time.Now().Add(-listFor - time.Minute)
	if err := os.Chtimes(filepath.Join(dir, blocklistFile), old, old); err != nil {
		t.Fatal(err)
	}
	expect("nobody updates it", ask(right, version), 204, "")
	write(t, dir, blocklistFile, "203.0.113.9\n"+strings.Repeat("203.0.113.10\n", 9))
	expect("without a version", ask(right, ""), 500, "the list can't be read\n")
	write(t, dir, proxiesFile, "proxy-192.168.1.21\n")
	expect("removed", ask(right, ""), 401, no)
}

func TestProxyLists(t *testing.T) {
	lines := 0
	c, dir := fake(t, &lines)
	now := time.Now().UTC().Format(time.RFC3339)
	write(t, dir, "bouncers", fmt.Sprintf(`[
		{"name":"silo","ip_address":"172.21.0.1","last_pull":%[1]q},
		{"name":"mine","ip_address":"192.168.1.9","last_pull":%[1]q},
		{"name":"proxy-192.168.1.20","ip_address":"192.168.1.20","last_pull":%[1]q},
		{"name":"proxy-192.168.1.21@192.168.1.99","ip_address":"192.168.1.99","last_pull":%[1]q},
		{"name":"proxy-192.168.1.22","ip_address":"","last_pull":null}]`, now))
	share := func() string {
		t.Helper()
		if err := c.shareProxies(t.Context()); err != nil {
			t.Fatal(err)
		}
		return c.setting(proxiesFile)
	}
	if got := share(); got != "proxy-192.168.1.20\nproxy-192.168.1.22\n" { // they also say whom they blocked
		t.Errorf("shared without a list: %q", got)
	}
	if err := c.upload("own.txt", "203.0.113.9\n"); err != nil {
		t.Fatal(err)
	}
	if got := share(); got != "proxy-192.168.1.20\nproxy-192.168.1.22\n" {
		t.Errorf("shared %q", got)
	}

	h := newListsHandler(dir, "secret")
	state := func() string {
		t.Helper()
		s, err := c.status(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var all []string
		for _, b := range s.Bouncers {
			if b.Lists != "" {
				all = append(all, b.Name+" "+b.Lists)
			}
		}
		return strings.Join(all, ",")
	}
	ask := func(blocked string) string {
		r := httptest.NewRequest(http.MethodGet, "/blocklist", nil)
		r.Header.Set("Authorization", "Bearer "+proxyKey("secret", "proxy-192.168.1.20"))
		r.Header.Set("Blocked", blocked)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return strings.Trim(w.Header().Get("ETag"), `"`)
	}
	const others = "mine none,proxy-192.168.1.20 %s,proxy-192.168.1.21 none"
	expect := func(want string) {
		t.Helper()
		if got := state(); got != fmt.Sprintf(others, want) {
			t.Errorf("got %q, want %s", got, want)
		}
	}
	expect("none")
	version := ask("unknown")
	expect("old")
	ask(version)
	expect("new")
	h = newListsHandler(dir, "secret") // as after a restart
	expect("new")
	if err := c.upload("own.txt", "203.0.113.10\n"); err != nil {
		t.Fatal(err)
	}
	expect("old")

	choose := func(action, name string) error {
		return c.change(t.Context(), change{Action: action, Name: name})
	}
	for _, name := range []string{"proxy-192.168.1.20", "proxy-192.168.1.20", "proxy-192.168.1.22"} {
		if err := choose("unlistproxy", name); err != nil {
			t.Fatal(err)
		}
	}
	if got := c.setting(offFile); got != "proxy-192.168.1.20\nproxy-192.168.1.22\n" {
		t.Errorf("switched off %q", got)
	}
	expect("ending")
	if got := ask(version); got != "" {
		t.Errorf("a proxy still gets %q", got)
	}
	ask("")
	expect("off")
	if err := choose("listproxy", "proxy-192.168.1.20"); err != nil {
		t.Fatal(err)
	}
	expect("old")
	var problem refusal
	for _, name := range []string{"mine", "silo", "proxy-192.168.1.21", "proxy-192.168.1.23", ""} {
		if err := choose("unlistproxy", name); !errors.As(err, &problem) {
			t.Errorf("%q: %v", name, err)
		}
	}
	s, err := c.status(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range s.Bouncers {
		if b.CanSwitch != (b.Name == "proxy-192.168.1.20") {
			t.Errorf("%s: %v", b.Name, b.CanSwitch)
		}
	}

	if err := c.removeProxy(t.Context(), "proxy-192.168.1.22"); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(c.setting(offFile)); got != "" {
		t.Errorf("still switched off after it was removed: %q", got)
	}
}
