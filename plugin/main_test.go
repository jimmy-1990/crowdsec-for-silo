package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"google.golang.org/protobuf/types/known/structpb"
)

const testKey = "k3y-that-must-not-leak"

func config(t *testing.T, code string) []*pluginv1.ConfigEntry {
	t.Helper()
	value, err := structpb.NewStruct(map[string]any{"code": code})
	if err != nil {
		t.Fatal(err)
	}
	return []*pluginv1.ConfigEntry{{Key: configKey, Value: value}}
}

func get(t *testing.T, s *server, path, role string) *pluginv1.HandleHTTPResponse {
	t.Helper()
	resp, err := s.Handle(t.Context(), &pluginv1.HandleHTTPRequest{
		Method: "GET", Path: path, Headers: map[string]string{"X-Silo-User-Id": "1", "X-Silo-User-Role": role},
	})
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// statusPage shows the page for a CrowdSec that answers like this.
func statusPage(t *testing.T, status int, body string) string {
	t.Helper()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/decisions" || r.URL.Query().Get("origins") != "crowdsec,cscli" {
			t.Errorf("asked for %s", r.URL)
		}
		if r.Header.Get("X-Api-Key") != testKey {
			t.Error("the key wasn't sent")
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer api.Close()
	s := &server{}
	if err := s.configure(t.Context(), config(t, api.URL+"#"+testKey)); err != nil {
		t.Fatal(err)
	}
	resp := get(t, s, "/status", "admin")
	if resp.GetStatusCode() != http.StatusOK {
		t.Errorf("status page answered %d", resp.GetStatusCode())
	}
	page := string(resp.GetBody())
	if strings.Contains(page, testKey) {
		t.Error("the page contains the key")
	}
	return page
}

func mustContain(t *testing.T, page string, want ...string) {
	t.Helper()
	for _, text := range want {
		if !strings.Contains(page, text) {
			t.Errorf("%q is missing from:\n%s", text, page)
		}
	}
}

func TestShowsBans(t *testing.T) {
	page := statusPage(t, 200, `[
		{"duration":"-3s","origin":"crowdsec","scenario":"local/silo-bf","value":"203.0.113.99"},
		{"duration":"59m30.5s","origin":"crowdsec","scenario":"local/silo-slow-bf-ipv6","value":"2001:db8::/64"},
		{"duration":"3h58m1.2s","origin":"crowdsec","scenario":"local/silo-bf","value":"203.0.113.10"},
		{"duration":"167h0m0s","origin":"cscli","scenario":"<script>alert(1)</script>","value":"203.0.113.11"}]`)
	mustContain(t, page, "CrowdSec is answering", "Banned now: 3",
		"<td>203.0.113.10</td><td>Password guessing</td><td>3 h 58 min</td>",
		"<td>2001:db8::/64</td><td>Slow password guessing</td><td>59 min</td>",
		"&lt;script&gt;", "added by hand", "6 days", "setup.sh --plugin")
	if strings.Contains(page, "<script>") || strings.Contains(page, "203.0.113.99") {
		t.Error("the page has a script or an expired ban")
	}
	if strings.Index(page, "203.0.113.10<") > strings.Index(page, "2001:db8::/64") {
		t.Error("bans aren't sorted by time left")
	}
}

func TestShowsNoBans(t *testing.T) {
	for _, body := range []string{"null", "[]"} {
		mustContain(t, statusPage(t, 200, body), "CrowdSec is answering", "Nobody is banned right now")
	}
}

// A page that can't tell must never look like "nobody is banned".
func TestShowsProblems(t *testing.T) {
	for name, c := range map[string]struct {
		status     int
		body, want string
	}{
		"bad key":        {403, `{"message":"access forbidden"}`, "rejected the connection code"},
		"not CrowdSec":   {200, "<html>router</html>", "answer like CrowdSec"},
		"wrong shape":    {200, `{"a":1}`, "answer like CrowdSec"},
		"broken":         {500, "", "HTTP status 500"},
		"redirect":       {302, "", "HTTP status 302"},
		"unknown length": {200, `[{"duration":"soon","value":"203.0.113.10"}]`, "may need an update"},
		"too long":       {200, `"` + strings.Repeat("a", maxResponseSize) + `"`, "too long"},
	} {
		t.Run(name, func(t *testing.T) {
			page := statusPage(t, c.status, c.body)
			mustContain(t, page, c.want)
			if strings.Contains(page, "Nobody is banned") || strings.Contains(page, "is answering") {
				t.Error("the page looks as if all is well")
			}
		})
	}
}

func TestLongListIsCut(t *testing.T) {
	bans := make([]ban, maxRows+1)
	html, err := page{Configured: true, overview: overview{Bans: bans}}.render()
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, string(html), "Banned now: 501", "Only the first 500 are shown")
}

func TestNotSetUp(t *testing.T) {
	mustContain(t, string(get(t, &server{}, "/status", "admin").GetBody()), "Not set up yet")
}

func TestAdminsOnly(t *testing.T) {
	if got := get(t, &server{}, "/status", "user").GetStatusCode(); got != http.StatusForbidden {
		t.Errorf("someone who isn't an admin got %d", got)
	}
	if got := get(t, &server{}, "/other", "admin").GetStatusCode(); got != http.StatusNotFound {
		t.Errorf("an unknown page answered %d", got)
	}
}

func TestSettingsCheck(t *testing.T) {
	closed := httptest.NewServer(nil)
	closed.Close()
	check := func(code string, beforeSave bool) *pluginv1.TestConfigurationResponse {
		resp, err := (&server{}).TestConfiguration(t.Context(), &pluginv1.TestConfigurationRequest{
			Config: config(t, code), EditedKey: configKey, BeforeSave: beforeSave,
		})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	for _, code := range []string{testKey, "http://a", "http://a#", "192.168.1.10:8081#" + testKey, "ftp://a#" + testKey,
		"http://#" + testKey, "http://user:pass@a#" + testKey, "http://a/?b=c#" + testKey, "http://a b#" + testKey, "http://a#b c"} {
		resp := check(code, true)
		if resp.GetOk() || resp.GetFieldErrors()["code"] == "" || !strings.Contains(resp.GetMessage(), "whole connection code") {
			t.Errorf("accepted %q", code)
		}
		if strings.Contains(resp.String(), testKey) {
			t.Errorf("the message for %q contains the key", code)
		}
	}
	if resp := check(" "+closed.URL+"#"+testKey+"\n", true); resp.GetOk() || !strings.Contains(resp.GetMessage(), "Can't connect") {
		t.Errorf("unreachable: %v", resp)
	}
	if !check("", true).GetOk() {
		t.Error("the settings can't be removed")
	}
	if check("", false).GetOk() {
		t.Error("empty settings passed the check")
	}
}

// CrowdSec's own keys can contain all of these.
func TestReadsCode(t *testing.T) {
	got, err := parseCode("http://172.17.0.1:8081#a+b/c%20d=")
	if err != nil || got.key != "a+b/c%20d=" || got.url.String() != "http://172.17.0.1:8081" {
		t.Errorf("got %v, %v", got, err)
	}
}

func TestLeft(t *testing.T) {
	for d, want := range map[time.Duration]string{
		30 * time.Second: "less than a minute", 90 * time.Second: "1 min", time.Hour: "1 h 0 min", 48 * time.Hour: "2 days",
	} {
		if got := left(d); got != want {
			t.Errorf("%s: got %q, want %q", d, got, want)
		}
	}
}
