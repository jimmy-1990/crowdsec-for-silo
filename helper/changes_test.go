package main

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const listsJSON = `[
	{"name":"other","items":[{"value":"198.51.100.0/24","expiration":"0001-01-01T00:00:00Z"},
		{"value":"198.51.101.1","expiration":"2026-01-02T03:04:05Z"}]},
	{"name":"silo","items":[{"value":"203.0.113.7","expiration":"0001-01-01T00:00:00Z"},{"value":"2001:db8:5::/48"}]}]`

func write(t *testing.T, dir, name, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// changed returns what cscli was told to do.
func changed(t *testing.T, dir string) string {
	t.Helper()
	made, err := os.ReadFile(filepath.Join(dir, "changes"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return string(made)
}

func TestNever(t *testing.T) {
	lines := 5
	c, dir := fake(t, &lines)
	write(t, dir, "allowlists", listsJSON)
	write(t, dir, "file", `["192.0.2.1","192.0.2.9"]`)
	s, err := c.status(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	want := []allowed{{"203.0.113.7", ""}, {"2001:db8:5::/48", ""}, {"192.0.2.9", "silo-allowlist.yaml"},
		{"198.51.100.0/24", "CrowdSec's list other"}}
	if !slices.Equal(s.Never, want) || s.NeverProblem != "" {
		t.Errorf("got %q, %q", s.Never, s.NeverProblem)
	}

	// The rest of the page still works, but an address on the file must not get banned.
	if err := os.Remove(filepath.Join(dir, "file")); err != nil {
		t.Fatal(err)
	}
	if s, err = c.status(t.Context()); err != nil || !strings.Contains(s.NeverProblem, "can't read") || len(s.Never) != 2 {
		t.Errorf("without the file: %q, %q, %v", s.Never, s.NeverProblem, err)
	}
	var problem refusal
	if err := c.change(t.Context(), change{Action: "ban", Address: "203.0.113.50", Seconds: 3600}); !errors.As(err, &problem) || changed(t, dir) != "" {
		t.Errorf("banned without knowing who's on the list: %v", err)
	}
}

func TestChanges(t *testing.T) {
	for _, c := range []struct {
		want change
		does string
	}{
		{change{Action: "ban", Address: "203.0.113.50", Seconds: 3600}, "decisions add --ip 203.0.113.50 --duration 3600s --reason Added in Silo"},
		{change{Action: "ban", Address: "::ffff:203.0.113.50", Seconds: 60}, "decisions add --ip 203.0.113.50 --duration 60s --reason Added in Silo"},
		{change{Action: "ban", Address: "2001:db8::9", Seconds: 60}, "decisions add --range 2001:db8::/64 --duration 60s --reason Added in Silo"},
		{change{Action: "unban", Address: "203.0.113.50"}, "decisions delete --ip 203.0.113.50"},
		{change{Action: "unban", Address: "2001:db8::/64"}, "decisions delete --range 2001:db8::/64"},
		{change{Action: "unban", Address: "2001:db8::9"}, "decisions delete --ip 2001:db8::9"},
		{change{Action: "allow", Address: "203.0.113.50"}, "allowlists add silo 203.0.113.50"},
		{change{Action: "allow", Address: "203.0.113.50/24"}, "allowlists add silo 203.0.113.0/24"},
		{change{Action: "allow", Address: "2001:db8::9"}, "allowlists add silo 2001:db8::/64"},
		{change{Action: "unallow", Address: "203.0.113.7"}, "allowlists remove silo 203.0.113.7"},
	} {
		lines := 5
		cs, dir := fake(t, &lines)
		write(t, dir, "allowlists", listsJSON)
		if err := cs.change(t.Context(), c.want); err != nil || changed(t, dir) != c.does+"\n" {
			t.Errorf("%v: ran %q, %v", c.want, changed(t, dir), err)
		}
	}
	lines := 5
	c, dir := fake(t, &lines)
	if err := c.change(t.Context(), change{Action: "allow", Address: "203.0.113.50"}); err != nil ||
		changed(t, dir) != "allowlists create silo --description Added in Silo\nallowlists add silo 203.0.113.50\n" {
		t.Errorf("first address: ran %q, %v", changed(t, dir), err)
	}
	write(t, dir, "broken", "")
	var problem refusal
	if err := c.change(t.Context(), change{Action: "unban", Address: "203.0.113.50"}); err == nil || errors.As(err, &problem) {
		t.Errorf("a problem with cscli: %v", err)
	}
}

func TestRemoveProxy(t *testing.T) {
	const removed = "bouncers delete -- "
	for name, c := range map[string]struct{ list, does, refused string }{
		"old":       {`{"name":"old","last_pull":"2026-01-02T03:04:05Z"}`, removed + "old\n", ""},
		"new":       {`{"name":"new","last_pull":null}`, removed + "new\n", ""},
		"moved":     {`{"name":"moved","last_pull":null},{"name":"moved@192.0.2.5","last_pull":"2026-01-02T03:04:05Z"}`, removed + "moved\n", ""},
		"--all":     {`{"name":"--all","last_pull":null}`, removed + "--all\n", ""},
		"busy":      {`{"name":"busy","last_pull":%q}`, "", "is asking for bans"},
		"elsewhere": {`{"name":"elsewhere","last_pull":null},{"name":"elsewhere@192.0.2.5","last_pull":%q}`, "", "is asking for bans"},
		"cert":      {`{"name":"cert@192.0.2.5","last_pull":null}`, "", "can't be removed here"},
		"silo":      {`{"name":"silo","last_pull":null}`, "", "can't be removed here"},
		"gone":      {`{"name":"other","last_pull":null}`, "", "isn't on CrowdSec's list"},
		"":          {`{"name":"other","last_pull":null}`, "", "isn't on CrowdSec's list"},
	} {
		lines := 5
		cs, dir := fake(t, &lines)
		if strings.Contains(c.list, "%q") {
			c.list = fmt.Sprintf(c.list, time.Now().UTC().Format(time.RFC3339))
		}
		write(t, dir, "bouncers", "["+c.list+"]")
		err := cs.change(t.Context(), change{Action: "unproxy", Name: name})
		var problem refusal
		if changed(t, dir) != c.does || c.refused == "" && err != nil ||
			c.refused != "" && (!errors.As(err, &problem) || !strings.Contains(err.Error(), c.refused)) {
			t.Errorf("%q: ran %q, %v", name, changed(t, dir), err)
		}
	}
}

// CrowdSec reloads after new limits. A change right after that has to work, too.
func TestWhileReloading(t *testing.T) {
	const waits = "connect: connection refused; 4 retries left" // cscli does, for up to 10 seconds or more
	for problem, tries := range map[string]int{
		waits: 3,
		`Delete "http://crowdsec:8080/v1/decisions": API error: incorrect Username or Password`: 3,
		"dial tcp 172.21.0.3:8080: connect: connection refused":                                 3,
		"something else": 1,
	} {
		lines := 5
		c, dir := fake(t, &lines)
		script := "#!/bin/sh\ncd \"" + dir + "\"\necho x >> tries\n[ $(wc -l < tries) -ge 3 ] || { echo '" + problem + "' >&2; exit 1; }\n"
		if problem == waits {
			script = strings.Replace(script, "exit 1", "exec sleep 20", 1)
		}
		if err := os.WriteFile(filepath.Join(dir, "cscli"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		err := c.change(t.Context(), change{Action: "unban", Address: "203.0.113.50"})
		made, _ := os.ReadFile(filepath.Join(dir, "tries"))
		if got := strings.Count(string(made), "x"); got != tries || (err == nil) != (tries == 3) {
			t.Errorf("%s: %d tries, %v", problem, got, err)
		}
	}
}

// The page only asks, so it can also try again after a connection that broke off. A change can't:
// nobody knows whether it was made.
func TestAskingWhileReloading(t *testing.T) {
	for problem, want := range map[string]struct{ asking, changing int }{
		`Get "http://crowdsec:8080/v1/allowlists": API error: sql: database is closed`: {2, 2},
		"while performing request: read: connection reset by peer; 4 retries left":     {2, 1},
		"while performing request: EOF; 4 retries left":                                {2, 1},
		"something else": {1, 1},
	} {
		lines := 5
		c, dir := fake(t, &lines)
		write(t, dir, "problem", problem)
		// Fails the first time, and waits if cscli would.
		cscli := "#!/bin/sh\ncd \"" + dir + "\"\necho x >> tries\n[ $(grep -c x tries) -gt 1 ] && echo '[]' && exit\n" +
			"cat problem >&2\ngrep -q 'retries left' problem && exec sleep 20\nexit 1\n"
		if err := os.WriteFile(filepath.Join(dir, "cscli"), []byte(cscli), 0o755); err != nil {
			t.Fatal(err)
		}
		tries := func(ask func(context.Context) error) int {
			_ = os.Remove(filepath.Join(dir, "tries"))
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			err := ask(ctx)
			text, _ := os.ReadFile(filepath.Join(dir, "tries"))
			got := strings.Count(string(text), "x")
			if (err == nil) != (got > 1) {
				t.Errorf("%s: %d tries, and %v", problem, got, err)
			}
			return got
		}
		var all []any
		asking := tries(func(ctx context.Context) error { return c.run(ctx, &all, "decisions", "list") })
		changing := tries(func(ctx context.Context) error { return c.do(ctx, "decisions", "add") })
		if asking != want.asking || changing != want.changing {
			t.Errorf("%s: asked %d times and changed %d times, want %+v", problem, asking, changing, want)
		}
	}
}

func TestRefuses(t *testing.T) {
	refused := map[change]string{
		{Action: "ban", Address: "203.0.113.50", Seconds: 59}:                 "a minute to a year",
		{Action: "ban", Address: "203.0.113.50", Seconds: maxSeconds + 1}:     "a minute to a year",
		{Action: "ban", Address: "203.0.113.0/24", Seconds: 60}:               "not ranges",
		{Action: "ban", Address: "2001:db8::/48", Seconds: 60}:                "not ranges",
		{Action: "ban", Address: "203.0.113.7", Seconds: 60}:                  "203.0.113.7 is on the never-ban list. It",
		{Action: "ban", Address: "2001:db8:5:9::1", Seconds: 60}:              "on the never-ban list, as 2001:db8:5::/48",
		{Action: "ban", Address: "192.0.2.9", Seconds: 60}:                    "on the never-ban list",
		{Action: "ban", Address: "198.51.100.1", Seconds: 60}:                 "on the never-ban list",
		{Action: "allow", Address: "0.0.0.0/0"}:                               "so big",
		{Action: "allow", Address: "::/0"}:                                    "so big",
		{Action: "delete", Address: "203.0.113.50"}:                           "doesn't know",
		{Action: "ban", Address: "203.0.113.50\n203.0.113.51", Seconds: 3600}: "isn't an IP address",
	}
	for _, attempts := range []int{2, 21, 0, -5} {
		refused[change{Action: "limits", Attempts: attempts, Seconds: 3600}] = "from 3 to 20"
	}
	refused[change{Action: "limits", Attempts: 5, Seconds: 3599}] = "an hour to a year"
	refused[change{Action: "limits", Attempts: 5, Seconds: maxSeconds + 1}] = "an hour to a year"
	refused[change{Action: "block"}] = "isn't running"
	refused[change{Action: "unblock"}] = "isn't running"
	for _, a := range []string{"192.168.1.2", "10.0.0.1", "172.17.0.1", "127.0.0.1", "169.254.1.1", "100.100.1.1",
		"0.0.0.0", "224.0.0.1", "255.255.255.255", "::1", "fe80::1", "fd00::1", "ff02::1"} {
		refused[change{Action: "ban", Address: a, Seconds: 60}] = "is a private address"
	}
	for _, action := range []string{"ban", "unban", "allow", "unallow"} {
		for _, a := range []string{"", "x", "--all", "203.0.113", "203.0.113.7/33", "fe80::1%eth0", " 203.0.113.50",
			"::ffff:203.0.113.0/120", "203.0.113.7 --all"} {
			refused[change{Action: action, Address: a, Seconds: 60}] = "isn't an IP address"
		}
	}
	lines := 5
	c, dir := fake(t, &lines)
	write(t, dir, "allowlists", listsJSON)
	write(t, dir, "file", `["192.0.2.9"]`)
	for want, why := range refused {
		var problem refusal
		if err := c.change(t.Context(), want); !errors.As(err, &problem) || !strings.Contains(err.Error(), why) {
			t.Errorf("%+v: %v", want, err)
		}
	}
	if made := changed(t, dir) + c.setting(limitsFile) + c.setting(blockingFile); made != "" {
		t.Errorf("changed %q", made)
	}
}

func TestChangeRequests(t *testing.T) {
	var answer error
	var got []change
	ask := func(changes bool, key, body string) string {
		h := newHandler("right", changes, nil, func(_ context.Context, c change) error {
			got = append(got, c)
			return answer
		}, nil, nil, nil)
		req := httptest.NewRequest("POST", "/v1/change", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+key)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return strings.TrimSpace(fmt.Sprint(w.Code, " ", w.Body))
	}
	const body = `{"action":"ban","address":"203.0.113.50","seconds":3600}`
	for _, c := range []struct{ got, want string }{
		{ask(true, "wrong", body), "401 wrong key"},
		{ask(false, "right", body), "403 changes are off"},
		{ask(true, "right", "x"), "400 not a change"},
		{ask(true, "right", `{"address":"`+strings.Repeat("1", 5000)+`"}`), "400 not a change"},
	} {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
	}
	if got != nil {
		t.Errorf("made changes: %v", got)
	}
	if a := ask(true, "right", body); a != "204" || !slices.Equal(got, []change{{Action: "ban", Address: "203.0.113.50", Seconds: 3600}}) {
		t.Errorf("got %q, made %v", a, got)
	}
	answer = refusal("because")
	if a := ask(true, "right", body); a != "422 because" {
		t.Errorf("refused: %q", a)
	}
	h := newHandler("right", true, nil, nil, nil, nil, func(name, text string) error {
		if name != "a.txt" || len(text) != 1<<20 {
			t.Errorf("%q with %d bytes", name, len(text))
		}
		return refusal("because")
	})
	req := httptest.NewRequest("POST", "/v1/upload", strings.NewReader(`{"name":"a.txt","text":"`+strings.Repeat("1", 1<<20)+`"}`))
	req.Header.Set("Authorization", "Bearer right")
	w := httptest.NewRecorder()
	if h.ServeHTTP(w, req); w.Code != 422 || strings.TrimSpace(w.Body.String()) != "because" {
		t.Errorf("a file: %d %s", w.Code, w.Body)
	}
	answer = errors.New("something private")
	if a := ask(true, "right", body); a != "502 CrowdSec isn't answering" {
		t.Errorf("problem: %q", a)
	}
}
