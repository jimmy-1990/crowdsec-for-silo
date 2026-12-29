package main

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// withTurned shows the page for a helper with one connected proxy, and more in its answer.
func withTurned(t *testing.T, proxy, more string) string {
	t.Helper()
	now := time.Now().UTC().Format(time.RFC3339)
	return helperPage(t, 200, fmt.Sprintf(`{"reading":{"lines":9,"unread":0,"last":null},"bouncers":[
		{"name":"silo","address":"172.21.0.1","last_pull":%[1]q,"connected":true}%[2]s],"alerts":[],"bans":[],
		"never":[{"address":"203.0.113.0/28","from":""},{"address":"2001:db8:1:2:3::/80","from":""}],
		"problems":[],"checked":true,"limits":{"attempts":5,"seconds":14400,"slow":20}%[3]s}`, now, proxy, more))
}

func turnedJSON(address, by, where string, ago time.Duration) string {
	return fmt.Sprintf(`{"address":%q,"by":%q,"packets":7,"last":%q,"where":%q}`, address, by, time.Now().Add(-ago).UTC().Format(time.RFC3339), where)
}

func TestRecentlyBlocked(t *testing.T) {
	const (
		title  = "<h2>Recently blocked</h2>"
		silent = "doesn't say whom it blocked"
		button = `<button aria-label="Never ban `
	)
	proxy := func(tells bool) string {
		return fmt.Sprintf(`,{"name":"proxy-192.168.1.20","address":"192.168.1.20","last_pull":%q,"connected":true,"lists":"off","can_switch":true,"tells":%v}`,
			time.Now().UTC().Format(time.RFC3339), tells)
	}
	mustNot := func(page string, texts ...string) {
		t.Helper()
		for _, text := range texts {
			if strings.Contains(page, text) {
				t.Errorf("%q shouldn't be on the page", text)
			}
		}
	}

	page := withTurned(t, "", `,"changes":true,"turned":[`+strings.Join([]string{
		turnedJSON("203.0.113.9", "ban", "", 5*time.Minute+time.Second),
		turnedJSON("203.0.113.99", "list", "", 3*time.Hour+time.Second),
		turnedJSON("2001:db8:1:2::/64", "ban", "", 4*time.Hour),
	}, ",")+`]`)
	mustContain(t, page, title,
		`<tr><td>5 min ago</td><td>203.0.113.9</td><td>A ban</td><td>7</td><td><span class="note">Never banned now</span></td></tr>`,
		`<tr><td>3 h 0 min ago</td><td>203.0.113.99</td><td>Your blocklists</td><td>7</td><td><form`,
		button+`203.0.113.99"`, button+`2001:db8:1:2::/64"`, `value="allow"`)
	mustNot(page, button+`203.0.113.9"`, "This machine</td>", "community blocklist.", "<details>", silent, "or a proxy in")

	page = withTurned(t, proxy(true), `,"sharing":"on","turned":[`+turnedJSON("203.0.113.99", "ban", "proxy-192.168.1.20", 0)+`,`+turnedJSON("203.0.113.98", "ban", "", 0)+`]`)
	mustContain(t, page, `<td>A ban</td><td>proxy-192.168.1.20</td><td>7</td></tr>`, `<td>A ban</td><td>This machine</td><td>7</td></tr>`,
		"community blocklist.", "or a proxy in")
	mustNot(page, button, silent)

	var many []string
	for i := range 13 {
		many = append(many, turnedJSON(fmt.Sprintf("198.51.100.%d", i), "ban", "", time.Duration(i)*time.Minute))
	}
	page = withTurned(t, proxy(false), `,"turned":[`+strings.Join(many, ",")+`]`)
	mustContain(t, page, "<summary>3 more</summary>", "proxy-192.168.1.20 "+silent, `docs/proxy.md#see-who-was-blocked"`)
	if first, rest, _ := strings.Cut(page, "<summary>3 more"); !strings.Contains(first, "198.51.100.9<") || !strings.Contains(rest, "198.51.100.10<") {
		t.Error("the wrong ones are folded away")
	}

	mustContain(t, withTurned(t, "", `,"turned":[]`), title, "Nobody who's banned tried to get in")
	mustContain(t, withTurned(t, "", `,"changes":true`), title, "To see who was blocked, run <code>./update.sh</code>") // an older helper
	mustNot(withTurned(t, "", ""), title)
}

func TestCovered(t *testing.T) {
	never := []allowed{{Address: "203.0.113.0/28"}, {Address: "198.51.100.7"}, {Address: "2001:db8::/48"}, {Address: "2001:db8:9:9::1"}, {Address: "odd"}}
	for address, want := range map[string]bool{
		"203.0.113.15": true, "203.0.113.16": false, "198.51.100.7": true, "198.51.100.8": false, "203.0.113.0/24": false,
		"2001:db8:0:5::/64": true, "2001:db8:1::/64": false, "2001:db8:9:9::/64": false, "": false, "odd": false,
	} {
		if got := covered(never, address); got != want {
			t.Errorf("%q: %v", address, got)
		}
	}
}
