package main

import (
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const request = "1b5d31ba790f828add0bbb03"

// logSays answers like crowdsec/start.sh.
func logSays(t *testing.T, c *crowdsec, address string) {
	t.Helper()
	go func() {
		for t.Context().Err() == nil {
			if id := strings.TrimSpace(c.setting(wantedFile)); id != "" {
				_ = c.set(foundFile, id+" "+address+"\n")
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
}

func TestFind(t *testing.T) {
	for address, want := range map[string]visitor{
		"203.0.113.50":        {Address: "203.0.113.50"},
		"::ffff:203.0.113.50": {Address: "203.0.113.50"},
		"2001:db8:9::7":       {Address: "2001:db8:9::/64"},
		"192.168.1.20":        {Address: "192.168.1.20", Private: true},
		"127.0.0.1":           {Address: "127.0.0.1", Private: true},
		"fd12:3456:789a::7":   {Address: "fd12:3456:789a::/64", Private: true},
		"fe80::7":             {Address: "fe80::/64", Private: true},
		"100.100.1.1":         {Address: "100.100.1.1", Shared: true},
		"203.0.113.7":         {Address: "203.0.113.7", Listed: "203.0.113.7"},
		"198.51.100.4":        {Address: "198.51.100.4", Listed: "198.51.100.0/24"},
		"2001:db8:5:1::7":     {Address: "2001:db8:5:1::/64", Listed: "2001:db8:5::/48"},
	} {
		lines := 5
		c, dir := fake(t, &lines)
		write(t, dir, "allowlists", listsJSON)
		write(t, dir, foundFile, "anotherrequest 203.0.113.99\n") // from before
		logSays(t, c, address)
		got, err := c.find(t.Context(), request)
		if err != nil || *got != want {
			t.Errorf("%s: got %+v, %v", address, got, err)
		}
		if left := c.setting(wantedFile) + c.setting(foundFile); left != "" {
			t.Errorf("left behind: %q", left)
		}
		if made := changed(t, dir); made != "" {
			t.Errorf("changed %q", made)
		}
	}
}

func TestCannotFind(t *testing.T) {
	lines := 5
	c, dir := fake(t, &lines)
	fails := func(ctx context.Context, id, why string) {
		t.Helper()
		var problem refusal
		if _, err := c.find(ctx, id); !errors.As(err, &problem) || !strings.Contains(err.Error(), why) {
			t.Errorf("%q: %v", id, err)
		}
	}
	for _, id := range []string{"", "short", request + "\n", request + " x", "../../../etc/passwd", "$(reboot)", strings.Repeat("a", 65)} {
		fails(t.Context(), id, "can't be looked up")
	}
	logSays(t, c, "")
	fails(t.Context(), request, "doesn't say where")
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	fails(ctx, request, "in time")
	if c.setting(wantedFile) != "" {
		t.Error("still looking")
	}

	// It can't tell what's in the file, but it can still tell the address.
	if err := os.Remove(filepath.Join(dir, "file")); err != nil {
		t.Fatal(err)
	}
	logSays(t, c, "203.0.113.50")
	if v, err := c.find(t.Context(), request); err != nil || v.Address != "203.0.113.50" {
		t.Errorf("without the file: %v, %v", v, err)
	}
}

func TestFindRequests(t *testing.T) {
	var problem error
	ask := func(changes bool, key, body string) string {
		h := newHandler("right", changes, nil, nil, func(_ context.Context, id string) (*visitor, error) {
			return &visitor{Address: "for " + id}, problem
		}, nil, nil)
		req := httptest.NewRequest("POST", "/v1/find", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+key)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return strings.TrimSpace(w.Body.String())
	}
	const body = `{"request":"abc"}`
	for _, c := range []struct{ got, want string }{
		{ask(true, "wrong", body), "wrong key"},
		{ask(false, "right", body), "changes are off"},
		{ask(true, "right", "x"), "not a change"},
		{ask(true, "right", body), `{"address":"for abc","private":false,"shared":false,"listed":""}`},
	} {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
	}
	problem = refusal("because")
	if got := ask(true, "right", body); got != "because" {
		t.Errorf("refused: %q", got)
	}
	problem = errors.New("something private")
	if got := ask(true, "right", body); got != "CrowdSec isn't answering" {
		t.Errorf("problem: %q", got)
	}
}
