package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const helperKey = helperPrefix + testKey

// helperPage shows the page for a helper that answers like this.
func helperPage(t *testing.T, status int, body string) string {
	t.Helper()
	helper := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/status" || r.Header.Get("Authorization") != "Bearer "+helperKey {
			t.Errorf("asked for %s with %q", r.URL, r.Header)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer helper.Close()
	s := &server{}
	if err := s.configure(t.Context(), config(t, helper.URL+"#"+helperKey)); err != nil {
		t.Fatal(err)
	}
	page := string(get(t, s, "/status", "admin").GetBody())
	if strings.Contains(page, testKey) {
		t.Error("the page contains the key")
	}
	return page
}

func at(ago time.Duration) string {
	return `"` + time.Now().Add(-ago).Format(time.RFC3339) + `"`
}

func answer(reading, bouncers string) string {
	return fmt.Sprintf(`{"reading":%s,"bouncers":[%s],"alerts":[],"bans":[]}`, reading, bouncers)
}

func TestShowsEverything(t *testing.T) {
	page := helperPage(t, 200, `{
		"reading":{"lines":1518,"unread":0,"last":`+at(3*time.Minute+time.Second)+`},
		"bouncers":[{"name":"silo","address":"172.21.0.1","last_pull":`+at(time.Second)+`,"connected":true}],
		"alerts":[{"at":`+at(2*time.Hour+time.Second)+`,"address":"203.0.113.50","scenario":"local/silo-bf","events":10},
			{"at":`+at(3*time.Hour)+`,"address":"203.0.113.51","scenario":"<script>alert(1)</script>","events":1}],
		"bans":[{"address":"203.0.113.9","scenario":"testing","manual":true,"seconds":60},
			{"address":"203.0.113.50","scenario":"local/silo-bf","manual":false,"seconds":14106}]}`)
	mustContain(t, page,
		`good">CrowdSec is reading Silo&#39;s log: 1518 lines since it started, the last one 3 min ago.`,
		`good">Blocking is on, at this machine&#39;s firewall. That can&#39;t stop visitors who come through a proxy`,
		"Banned now: 2", "<td>203.0.113.50</td><td>Password guessing</td><td>3 h 55 min</td>", "added by hand",
		"<td>2 h 0 min ago</td><td>203.0.113.50</td><td>Password guessing</td><td>10</td>", "&lt;script&gt;")
	if strings.Contains(page, "<script>") || strings.Contains(page, "setup.sh --plugin") {
		t.Error("the page has a script, or asks for a new code")
	}
	if strings.Index(page, "<td>203.0.113.50") > strings.Index(page, "<td>203.0.113.9<") {
		t.Error("bans aren't sorted by time left")
	}
}

func TestReading(t *testing.T) {
	for want, reading := range map[string]string{
		`status ">CrowdSec hasn&#39;t read anything`:             `{"lines":0,"unread":0,"last":null}`,
		`good">CrowdSec is reading Silo&#39;s log: 1 line since`: `{"lines":1,"unread":0,"last":null}`,
		`bad">CrowdSec didn&#39;t understand 2 sign-in lines`:    `{"lines":9,"unread":2,"last":null}`,
	} {
		mustContain(t, helperPage(t, 200, answer(reading, "")), want, "Nothing was detected", "Nobody is banned right now")
	}
}

func TestBlocking(t *testing.T) {
	bouncer := func(name, pulled string, connected bool) string {
		return fmt.Sprintf(`{"name":%q,"address":"192.0.2.4","last_pull":%s,"connected":%t}`, name, pulled, connected)
	}
	for name, c := range map[string]struct {
		bouncers  string
		want, not []string
	}{
		"nothing": {"", []string{`status ">Blocking is off on this machine. This CrowdSec detects guessing, but blocks nobody.`}, nil},
		"off again": {bouncer("silo", at(9*time.Hour), false),
			[]string{`status ">Blocking is off on this machine. It was last on 9 h 0 min ago. This CrowdSec detects`}, nil},
		"at a proxy": {bouncer("web", at(0), true) + "," + bouncer("silo", "null", false),
			[]string{`status ">Blocking is off on this machine.<`, `good">Blocking is on at web (192.0.2.4).`}, []string{"but blocks nobody"}},
		"both": {bouncer("web", at(0), true) + "," + bouncer("silo", at(0), true),
			[]string{"at this machine&#39;s firewall.<", "Blocking is on at web"}, []string{"can&#39;t stop"}},
		"lost proxy": {bouncer("web", at(time.Hour), false),
			[]string{`bad">web stopped asking for bans 1 h 0 min ago`, "but blocks nobody"}, []string{"Blocking is on"}},
		"new proxy": {bouncer("web", "null", false), []string{`bad">web has never connected`, "but blocks nobody"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			page := helperPage(t, 200, answer(`{"lines":1,"unread":0,"last":null}`, c.bouncers))
			mustContain(t, page, c.want...)
			for _, text := range c.not {
				if strings.Contains(page, text) {
					t.Errorf("%q shouldn't be in:\n%s", text, page)
				}
			}
		})
	}
}

func TestHelperProblems(t *testing.T) {
	for name, c := range map[string]struct {
		status     int
		body, want string
	}{
		"wrong key":       {401, "wrong key", "rejected the connection code"},
		"CrowdSec is off": {502, "x", "CrowdSec isn&#39;t answering"},
		"something else":  {404, "", "HTTP status 404"},
		"not JSON":        {200, "<html>router</html>", "read the helper&#39;s answer"},
		"missing part":    {200, `{"reading":{"lines":1},"bouncers":[],"alerts":[]}`, "read the helper&#39;s answer"},
	} {
		t.Run(name, func(t *testing.T) {
			page := helperPage(t, c.status, c.body)
			mustContain(t, page, c.want)
			for _, text := range []string{"Nobody is banned", "Nothing was detected", `"status good"`} {
				if strings.Contains(page, text) {
					t.Errorf("the page looks as if all is well: %s", text)
				}
			}
		})
	}
}
