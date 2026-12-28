package main

import (
	"bytes"
	"fmt"
	"html"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"google.golang.org/protobuf/types/known/structpb"
)

const editable = `{"reading":{"lines":1,"unread":0,"last":null},"bouncers":[%s],
	"alerts":[{"at":"2026-01-02T03:04:05Z","address":"203.0.113.9","scenario":"Added in Silo","events":1}],"bans":[
	{"address":"203.0.113.9","scenario":"Added in Silo","manual":true,"seconds":60},
	{"address":"203.0.113.9","scenario":"local/silo-bf","manual":false,"seconds":3600}],
	"never":[{"address":"203.0.113.7","from":""},{"address":"192.0.2.9","from":"silo-allowlist.yaml"}],
	"never_problem":"","problems":[],"checked":true,"limits":{"attempts":10,"seconds":14400},"blocking":"off","changes":%t,"can_find":true,"lists":[]}`

// changeable is a plugin with a helper that answers changes like this, and what it got.
func changeable(t *testing.T, status int, answer string) (*server, *[]string) {
	t.Helper()
	got := &[]string{}
	helper := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+helperKey {
			t.Errorf("wrong key: %q", r.Header)
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/status":
			_, _ = fmt.Fprintf(w, editable, "", true)
		case "POST /v1/change", "POST /v1/find", "POST /v1/lookup", "POST /v1/upload":
			body, _ := io.ReadAll(r.Body)
			*got = append(*got, string(body))
			w.WriteHeader(status)
			_, _ = io.WriteString(w, answer)
		default:
			t.Errorf("asked for %s %s", r.Method, r.URL)
		}
	}))
	t.Cleanup(helper.Close)
	s := &server{}
	if err := s.configure(t.Context(), config(t, helper.URL+"#"+helperKey)); err != nil {
		t.Fatal(err)
	}
	return s, got
}

func post(t *testing.T, s *server, user, role string, form url.Values) *pluginv1.HandleHTTPResponse {
	t.Helper()
	resp, err := s.Handle(t.Context(), &pluginv1.HandleHTTPRequest{
		Method: "POST", Path: "/change", Body: []byte(form.Encode()),
		Headers: map[string]string{"X-Silo-User-Id": user, "X-Silo-User-Role": role},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(resp.GetBody()), testKey) {
		t.Error("the page contains the key")
	}
	return resp
}

func tokenOn(t *testing.T, page string) string {
	t.Helper()
	found := regexp.MustCompile(`name="token" value="([0-9a-f]{64})"`).FindStringSubmatch(page)
	if found == nil {
		t.Fatalf("no token on the page:\n%s", page)
	}
	return found[1]
}

func TestChange(t *testing.T) {
	for _, c := range []struct{ action, address, seconds, sent string }{
		{"limits", "", "3600", `{"action":"limits","seconds":3600,"attempts":7}`},
		{"block", "", "", `{"action":"block"}`},
		{"unblock", "", "", `{"action":"unblock"}`},
		{"share", "", "", `{"action":"share"}`},
		{"unshare", "", "", `{"action":"unshare"}`},
		{"ban", " 203.0.113.50 ", "86400", `{"action":"ban","address":"203.0.113.50","seconds":86400}`},
		{"unban", "2001:db8::/64", "", `{"action":"unban","address":"2001:db8::/64"}`},
		{"allow", "203.0.113.0/24", "", `{"action":"allow","address":"203.0.113.0/24"}`},
		{"unallow", "203.0.113.7", "", `{"action":"unallow","address":"203.0.113.7"}`},
		{"unproxy", "", "", `{"action":"unproxy","name":"web"}`},
		{"listproxy", "", "", `{"action":"listproxy","name":"web"}`},
		{"unlistproxy", "", "", `{"action":"unlistproxy","name":"web"}`},
	} {
		s, got := changeable(t, 204, "")
		token := tokenOn(t, string(get(t, s, "/status", "admin").GetBody()))
		var attempts []string
		if c.action == "limits" {
			attempts = []string{"7"}
		}
		var name []string
		if strings.HasSuffix(c.action, "proxy") {
			name = []string{"web"}
		}
		resp := post(t, s, "1", "admin", url.Values{"token": {token}, "action": {c.action}, "address": {c.address}, "seconds": {c.seconds}, "attempts": attempts, "name": name})
		if resp.GetStatusCode() != http.StatusSeeOther || resp.GetHeaders()["Location"] != "status?done="+c.action {
			t.Errorf("%s: %v", c.action, resp)
		}
		if len(*got) != 1 || (*got)[0] != c.sent {
			t.Errorf("%s: sent %q", c.action, *got)
		}
		query, err := structpb.NewStruct(map[string]any{"done": c.action})
		if err != nil {
			t.Fatal(err)
		}
		after, err := s.Handle(t.Context(), &pluginv1.HandleHTTPRequest{Method: "GET", Path: "/status", Query: query,
			Headers: map[string]string{"X-Silo-User-Id": "1", "X-Silo-User-Role": "admin"}})
		if err != nil {
			t.Fatal(err)
		}
		mustContain(t, string(after.GetBody()), `status good" role="status">`+html.EscapeString(done[c.action]))
	}
}

func TestSlowGuessing(t *testing.T) {
	old := helperPage(t, 200, fmt.Sprintf(editable, "", true))
	mustContain(t, old, "after more than 20 wrong passwords", "<label>Wrong passwords\n")
	if strings.Contains(old, `name="slow"`) {
		t.Error("offers a limit that the helper doesn't know")
	}
	page := helperPage(t, 200, strings.Replace(fmt.Sprintf(editable, "", true), `"seconds":14400}`, `"seconds":14400,"slow":35}`, 1))
	mustContain(t, page, "after more than 35 wrong passwords", `name="slow" type="number" min="3" max="100" required value="35"`)
	for entered, sent := range map[string]string{"30": "30", "": "0"} { // the helper refuses 0
		s, got := changeable(t, 204, "")
		post(t, s, "1", "admin", url.Values{"token": {tokenOn(t, string(get(t, s, "/status", "admin").GetBody()))}, "action": {"limits"},
			"attempts": {"7"}, "seconds": {"14400"}, "slow": {entered}})
		if len(*got) != 1 || (*got)[0] != `{"action":"limits","seconds":14400,"attempts":7,"slow":`+sent+`}` {
			t.Errorf("%q: sent %q", entered, *got)
		}
	}
}

func TestSharing(t *testing.T) {
	show := func(sharing string, changes bool) string {
		return helperPage(t, 200, strings.Replace(fmt.Sprintf(editable, "", changes), `"blocking":"off"`, `"blocking":"off"`+sharing, 1))
	}
	mustContain(t, show(`,"sharing":"on"`, true), "Sharing is on.", "that list doesn't block anyone", "<button>Turn off sharing<")
	mustContain(t, show(`,"sharing":"off"`, true), "Sharing is off.", "<button>Turn on sharing<")
	mustContain(t, show("", true), "To see and change this here, run <code>./update.sh")
	mustContain(t, show(`,"sharing":"on"`, false), "Sharing is on.")
	if page := show("", false); strings.Contains(page, "Sharing") {
		t.Error("says something about sharing that it doesn't know")
	}
}

func TestLongerBans(t *testing.T) {
	const plain = `"seconds":14400}`
	show := func(limits string) string {
		return helperPage(t, 200, strings.Replace(fmt.Sprintf(editable, "", true), plain, limits, 1))
	}
	const box = `<input name="longer" type="checkbox" value="yes"`
	mustContain(t, show(`"seconds":14400,"longer":false}`), box+">")
	mustContain(t, show(`"seconds":14400,"longer":true,"second":86400,"third":604800}`), box+" checked>",
		"within 30 days: the first ban lasts 4 hours, the second 1 day, and every one after that 7 days.")
	mustContain(t, show(`"seconds":86400,"longer":true,"second":604800,"third":604800}`),
		"the first ban lasts 1 day, and every one after that 7 days.")
	long := show(`"seconds":2592000,"longer":true,"second":2592000,"third":2592000}`)
	mustContain(t, long, box+" checked>")
	if strings.Contains(long, "Bans get longer") {
		t.Error("says that a ban of 30 days gets longer")
	}
	old := show(plain) // v0.4.0's helper
	mustContain(t, old, "for longer, run <code>./update.sh</code>")
	if strings.Contains(old, "checkbox\" value") {
		t.Error("offers what the helper can't do")
	}

	for ticked, sent := range map[string]string{"yes": "true", "": "false"} {
		s, got := changeable(t, 204, "")
		form := url.Values{"token": {tokenOn(t, string(get(t, s, "/status", "admin").GetBody()))}, "action": {"limits"},
			"attempts": {"7"}, "seconds": {"14400"}, "can_lengthen": {"yes"}}
		if ticked != "" {
			form.Set("longer", ticked)
		}
		post(t, s, "1", "admin", form)
		if len(*got) != 1 || (*got)[0] != `{"action":"limits","seconds":14400,"attempts":7,"longer":`+sent+`}` {
			t.Errorf("ticked %q: sent %q", ticked, *got)
		}
	}
}

func TestFind(t *testing.T) {
	const add = `<input type="hidden" name="address" value="203.0.113.50">`
	for name, c := range map[string]struct {
		status    int
		answer    string
		want, not []string
	}{
		"new":  {200, `{"address":"203.0.113.50"}`, []string{"sees you at 203.0.113.50.", add, "<button>Never ban 203.0.113.50<"}, []string{"Tailscale"}},
		"VPN":  {200, `{"address":"100.100.1.1","shared":true}`, []string{"Tailscale", "<button>Never ban 100.100.1.1<"}, nil},
		"home": {200, `{"address":"192.168.1.20","private":true}`, []string{"sees you at 192.168.1.20. That's a private address"}, []string{"<button>Never ban"}},
		"listed": {200, `{"address":"203.0.113.50","listed":"203.0.113.50"}`,
			[]string{"sees you at 203.0.113.50. That's already never banned.\n"}, []string{"<button>Never ban"}},
		"listed range": {200, `{"address":"203.0.113.50","listed":"203.0.113.0/24"}`,
			[]string{"already never banned, because 203.0.113.0/24 is on the list."}, []string{"<button>Never ban"}},
		"not found":  {422, "Silo's log doesn't say", []string{`role="alert">Silo&#39;s log doesn&#39;t say.`}, []string{"sees you"}},
		"no address": {200, `{}`, []string{"can&#39;t read the helper&#39;s answer"}, []string{"sees you"}},
		"not JSON":   {200, `<html>`, []string{"can&#39;t read the helper&#39;s answer"}, []string{"sees you"}},
	} {
		s, got := changeable(t, c.status, c.answer)
		token := tokenOn(t, string(get(t, s, "/status", "admin").GetBody()))
		resp := post(t, s, "1", "admin", url.Values{"token": {token}, "action": {"find"}, "request": {"1b5d31ba"}})
		page := string(resp.GetBody())
		mustContain(t, page, append(c.want, "Never ban an address")...)
		for _, text := range c.not {
			if strings.Contains(page, text) {
				t.Errorf("%s: %q shouldn't be on the page", name, text)
			}
		}
		if len(*got) != 1 || (*got)[0] != `{"request":"1b5d31ba"}` {
			t.Errorf("%s: sent %q", name, *got)
		}
	}

	s, got := changeable(t, 200, `{"address":"203.0.113.50"}`)
	resp := post(t, s, "1", "admin", url.Values{"action": {"find"}, "request": {"1b5d31ba"}})
	if len(*got) != 0 || strings.Contains(string(resp.GetBody()), "203.0.113.50") {
		t.Errorf("looked it up without a token: %q", *got)
	}

	const button = `id="find" hidden>`
	mustContain(t, helperPage(t, 200, fmt.Sprintf(editable, "", true)), button)
	old := helperPage(t, 200, strings.Replace(fmt.Sprintf(editable, "", true), `,"can_find":true`, "", 1)) // v0.4.0's helper
	mustContain(t, old, "without typing it, run <code>./update.sh</code>")
	if strings.Contains(old, button) {
		t.Error("offers what the helper can't do")
	}
}

func TestLookup(t *testing.T) {
	const ban = `{"address":"203.0.113.9","scenario":"local/silo-bf","seconds":3600}`
	for name, c := range map[string]struct {
		status    int
		answer    string
		want, not []string
	}{
		"nothing": {200, `{"address":"203.0.113.9","bans":[],"lists":[]}`, []string{"Nothing here blocks 203.0.113.9."}, []string{"To let it in"}},
		"private": {200, `{"address":"10.0.0.9","private":true}`, []string{"10.0.0.9 is a private address"}, []string{"To let it in"}},
		"never": {200, `{"address":"203.0.113.9","never":"203.0.113.0/24","bans":[],"lists":["https://a.example/x"]}`,
			[]string{"never banned, because 203.0.113.0/24 is on the never-ban list"}, []string{"a.example", "To let it in"}},
		"blocked": {200, `{"address":"203.0.113.9","bans":[` + ban + `],"lists":["https://a.example/<x>","file:my.txt"]}`,
			[]string{"203.0.113.9 is banned for another 1 h 0 min: Password guessing.", "203.0.113.9 is on your blocklist <code>https://a.example/&lt;x&gt;</code>", "<code>my.txt (uploaded)</code>",
				"To let it in", "Blocking is off, so for now it isn't blocked"}, nil},
		"refused":  {422, "Look for a single address", []string{`role="alert">Look for a single address.`, `value="203.0.113.9"`}, []string{"Nothing here blocks"}},
		"not JSON": {200, `<html>`, []string{"can&#39;t read the helper&#39;s answer"}, []string{"Nothing here blocks"}},
	} {
		s, got := changeable(t, c.status, c.answer)
		token := tokenOn(t, string(get(t, s, "/status", "admin").GetBody()))
		page := string(post(t, s, "1", "admin", url.Values{"token": {token}, "action": {"lookup"}, "address": {" 203.0.113.9 "}}).GetBody())
		mustContain(t, page, c.want...)
		for _, text := range c.not {
			if strings.Contains(page, text) {
				t.Errorf("%s: %q shouldn't be on the page", name, text)
			}
		}
		if len(*got) != 1 || (*got)[0] != `{"address":"203.0.113.9"}` {
			t.Errorf("%s: sent %q", name, *got)
		}
	}
	s, got := changeable(t, 200, `{"address":"203.0.113.9"}`)
	post(t, s, "1", "admin", url.Values{"action": {"lookup"}, "address": {"203.0.113.9"}})
	if len(*got) != 0 {
		t.Errorf("looked it up without a token: %q", *got)
	}
}

func TestBlocklistsAtProxies(t *testing.T) {
	show := func(blocking string, proxies ...string) string {
		var all []string
		for _, p := range proxies {
			name, lists, _ := strings.Cut(p, " ")
			all = append(all, fmt.Sprintf(`{"name":%q,"address":"192.168.1.99","last_pull":"2026-01-02T03:04:05Z","connected":true%s}`, name, lists))
		}
		body := strings.Replace(fmt.Sprintf(editable, strings.Join(all, ","), true), `"blocking":"off"`, `"blocking":"`+blocking+`"`, 1)
		return helperPage(t, 200, strings.Replace(body, `"lists":[]`, `"lists":[{"url":"file:own.txt","entries":1,"updated":"2026-01-02T03:04:05Z"}]`, 1))
	}
	const at = "proxy-192.168.1.20"
	page := show("off", at+` ,"lists":"new"`)
	mustContain(t, page, at+" blocks these lists.", "these lists don't block anyone here.")
	page = show("off", at+` ,"lists":"none"`, `mine ,"lists":"none"`)
	mustContain(t, page, "these lists don't block anyone.", at+" doesn't block these lists", "<code>./setup.sh --proxy 192.168.1.20</code>",
		"mine doesn't block these lists", "<code>./setup.sh --proxy ADDRESS</code> in the crowdsec-for-silo folder on Silo's machine, with the proxy's private address.")
	mustContain(t, show("on", `silo ,"lists":""`, at+` ,"lists":"old"`), at+" doesn't use the newest version of these lists yet")
	if page = show("on", at); strings.Contains(page, at+" doesn't") || strings.Contains(page, at+" blocks") {
		t.Error("v0.7.0's helper doesn't know that")
	}
	button := func(action, text string) string {
		return `name="action" value="` + action + `"><input type="hidden" name="name" value="` + at + `"><button>` + text + " your lists at " + at + "<"
	}
	stop, start := button("unlistproxy", "Don't block"), button("listproxy", "Block")
	const can = `,"can_switch":true`
	page = show("off", at+` ,"lists":"new"`+can, `mine ,"lists":"none"`)
	mustContain(t, page, stop)
	if strings.Contains(page, "your lists at mine") || strings.Contains(show("off", at+` ,"lists":"new"`), "your lists at") {
		t.Error("offers a choice that the helper doesn't have")
	}
	page = show("off", at+` ,"lists":"off"`+can)
	mustContain(t, page, at+" doesn't block your lists, as you chose.", "these lists don't block anyone.", start)
	mustContain(t, show("off", at+` ,"lists":"ending"`+can), at+" still blocks your lists.", "don't block anyone here.", start)
	// Without a list, so that the first one doesn't get there.
	none := func(changes bool, lists string) string {
		return helperPage(t, 200, fmt.Sprintf(editable, fmt.Sprintf(`{"name":%q,"last_pull":"2026-01-02T03:04:05Z","connected":true,"lists":%q%s}`, at, lists, can), changes))
	}
	mustContain(t, none(true, "none"), "If you add a list here, "+at+" blocks it too.", stop)
	mustContain(t, none(true, "off"), at+" doesn't block your lists, as you chose.", start)
	if strings.Contains(none(false, "off"), "your lists at") {
		t.Error("offers a change although they're off")
	}
}

func TestBlocklists(t *testing.T) {
	show := func(blocking, blocked, lists string, changes bool) string {
		body := strings.Replace(fmt.Sprintf(editable, "", changes), `"blocking":"off"`, `"blocking":"`+blocking+`","lists_blocked":`+blocked, 1)
		return helperPage(t, 200, strings.Replace(body, `"lists":[]`, `"lists":[`+lists+`]`, 1))
	}
	const good = `{"url":"https://a.example/x?a=1&b=2","entries":20313,"skipped":4,"updated":"2026-01-02T03:04:05Z","problem":""}`
	const add = `<input name="url" type="url"`
	page := show("on", "true", good, true)
	mustContain(t, page, "<td>https://a.example/x?a=1&amp;b=2</td>", "20313", "(4 left out)", add, " days ago</td>",
		`<input type="hidden" name="url" value="https://a.example/x?a=1&amp;b=2">`, "and your own blocklists aren't listed", "Is this address blocked?")
	for _, text := range []string{"in use yet", "don't block anyone", "download failed"} {
		if strings.Contains(page, text) {
			t.Errorf("%q shouldn't be on the page", text)
		}
	}
	mustContain(t, show("on", "false", good, true), "isn't in use yet")
	mustContain(t, show("off", "false", good, true), "these lists don't block anyone")
	mustContain(t, show("on", "false", `{"url":"https://a.example/x","updated":null}`, true), "<td>Downloading</td>")
	mustContain(t, show("on", "true", strings.Replace(good, `"problem":""`, `"problem":"HTTP status 404"`, 1), true),
		"The last download failed: HTTP status 404. The old list is still used.")
	page = show("on", "true", good, false)
	mustContain(t, page, "20313")
	if strings.Contains(page, "<form") {
		t.Error("offers changes that are off")
	}
	if strings.Contains(show("on", "false", "", false), "Blocklists") {
		t.Error("an empty section that nobody can use")
	}
	old := helperPage(t, 200, strings.Replace(fmt.Sprintf(editable, "", true), `,"lists":[]`, "", 1)) // v0.5.0's helper
	mustContain(t, old, "To block everyone on a list of addresses, first run <code>./update.sh</code>")
	if strings.Contains(old, add) || strings.Contains(old, "Is this address") {
		t.Error("offers what the helper can't do")
	}

	for action, sent := range map[string]string{"list": `{"action":"list","url":"https://a.example/x"}`, "unlist": `{"action":"unlist","url":"https://a.example/x"}`} {
		s, got := changeable(t, 204, "")
		form := url.Values{"token": {tokenOn(t, string(get(t, s, "/status", "admin").GetBody()))}, "action": {action}, "url": {" https://a.example/x "}}
		if resp := post(t, s, "1", "admin", form); resp.GetHeaders()["Location"] != "status?done="+action || done[action] == "" {
			t.Errorf("%s: %v", action, resp)
		}
		if len(*got) != 1 || (*got)[0] != sent {
			t.Errorf("%s: sent %q", action, *got)
		}
	}
	s, _ := changeable(t, 422, "No list there")
	form := url.Values{"token": {tokenOn(t, string(get(t, s, "/status", "admin").GetBody()))}, "action": {"list"}, "url": {"https://a.example/x"}}
	mustContain(t, string(post(t, s, "1", "admin", form).GetBody()), "No list there.", ` value="https://a.example/x"></label>`)
}

func TestUpload(t *testing.T) {
	const field = `<input name="file" type="file" required>`
	if old := helperPage(t, 200, fmt.Sprintf(editable, "", true)); strings.Contains(old, field) || strings.Contains(old, "A file can have") {
		t.Error("offers what the helper can't do")
	}
	page := helperPage(t, 200, strings.Replace(fmt.Sprintf(editable, "", true), `"lists":[]`,
		`"can_upload":true,"lists":[{"url":"file:my <list>.txt","entries":7,"skipped":0,"updated":"2026-01-02T03:04:05Z","problem":""}]`, 1))
	mustContain(t, page, field, "<td>my &lt;list&gt;.txt (uploaded)</td>", `name="url" value="file:my &lt;list&gt;.txt"`, `aria-label="Remove the blocklist my`)

	// The way a browser sends it.
	send := func(s *server, token, name, text, contentType string) *pluginv1.HandleHTTPResponse {
		var body bytes.Buffer
		form := multipart.NewWriter(&body)
		_ = form.WriteField("token", token)
		_ = form.WriteField("action", "upload")
		file, err := form.CreateFormFile("file", name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(file, text)
		_ = form.Close()
		if contentType == "" {
			contentType = form.FormDataContentType()
		}
		resp, err := s.Handle(t.Context(), &pluginv1.HandleHTTPRequest{Method: "POST", Path: "/change", Body: body.Bytes(),
			Headers: map[string]string{"X-Silo-User-Id": "1", "X-Silo-User-Role": "admin", "Content-Type": contentType}})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	token := func(s *server) string { return tokenOn(t, string(get(t, s, "/status", "admin").GetBody())) }
	s, got := changeable(t, 204, "")
	if resp := send(s, token(s), "a.txt", "203.0.113.9\n", ""); resp.GetHeaders()["Location"] != "status?done=upload" || done["upload"] == "" {
		t.Errorf("got %v", resp)
	}
	if len(*got) != 1 || (*got)[0] != `{"name":"a.txt","text":"203.0.113.9\n"}` {
		t.Errorf("sent %q", *got)
	}
	*got = nil
	mustContain(t, string(send(s, token(s), "", "", "").GetBody()), "Choose a file first.")
	mustContain(t, string(send(s, "x", "a.txt", "203.0.113.9\n", "").GetBody()), "open for too long")
	mustContain(t, string(send(s, token(s), "a.txt", "203.0.113.9\n", "multipart/form-data; boundary=other").GetBody()), "open for too long")
	if len(*got) != 0 {
		t.Errorf("sent %q", *got)
	}
	s, _ = changeable(t, 422, "That file isn't a plain list")
	mustContain(t, string(send(s, token(s), "a.txt", "x", "").GetBody()), "That file isn&#39;t a plain list.")
	s, _ = changeable(t, 404, "")
	mustContain(t, string(send(s, token(s), "a.txt", "x", "").GetBody()), "It may need an update")
}

// Another website can send a form, but doesn't know the token.
func TestPorts(t *testing.T) {
	show := func(ports string, changes bool) string {
		return helperPage(t, 200, strings.Replace(fmt.Sprintf(editable, "", changes), `"lists":[]`, `"lists":[],"can_ports":true,"ports":`+ports, 1))
	}
	full := show(`[
		{"protocol":"tcp","port":22,"by":"ssh","container":false,"reach":"others","addresses":["192.0.2.5","2001:db8::5"]},
		{"protocol":"tcp","port":8090,"by":"silo<b>","container":true,"reach":"others","addresses":null},
		{"protocol":"udp","port":9000,"by":"","container":false,"reach":"others","addresses":null},
		{"protocol":"tcp","port":8082,"by":"helper","container":true,"reach":"containers","addresses":["172.17.0.1"]},
		{"protocol":"udp","port":53,"by":"dns","container":false,"reach":"machine","addresses":["127.0.0.53"]}]`, false)
	mustContain(t, full, "<td><span class=\"port\">22/tcp</span> <span class=\"note\">only at 192.0.2.5, 2001:db8::5</span></td><td>ssh</td>",
		"<td><span class=\"port\">8090/tcp</span></td><td>silo&lt;b&gt; <span class=\"note\">(container)</span></td>", "<td><span class=\"port\">9000/udp</span></td><td>Unknown</td>",
		"2 more that other machines can't reach", "<td><span class=\"port\">8082/tcp</span></td>", "<td>Containers on this machine</td>", "<td>Only this machine</td>",
		"can't see what your router")
	inside := show(`[{"protocol":"udp","port":53,"by":"dns","container":false,"reach":"machine","addresses":["127.0.0.53"]}]`, true)
	mustContain(t, inside, "No port is open to other machines", "1 more that")
	if page := show("[]", true); strings.Contains(page, "more that") {
		t.Errorf("no ports:\n%s", page)
	}
	mustContain(t, show("null", true), "Not known yet")
	mustContain(t, show("null", false), "To see which ports are open on this machine, run <code>./setup.sh --changes yes</code>")
	if old := helperPage(t, 200, fmt.Sprintf(editable, "", true)); strings.Contains(old, "Open ports") { // v0.6.0's helper
		t.Error("shows ports that the helper doesn't know")
	}
}

func TestForgedChange(t *testing.T) {
	s, got := changeable(t, 204, "")
	from, err := parseCode(*s.code.Load())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for name, token := range map[string]string{
		"none": "", "made up": strings.Repeat("0", 64), "someone else's": from.token(2, now),
		"old": from.token(1, now.AddDate(0, 0, -2)), "another server's": settings{key: "x"}.token(1, now),
	} {
		resp := post(t, s, "1", "admin", url.Values{"token": {token}, "action": {"unban"}, "address": {"203.0.113.9"}})
		if resp.GetStatusCode() != http.StatusOK {
			t.Errorf("%s: %d", name, resp.GetStatusCode())
		}
		mustContain(t, string(resp.GetBody()), "Nothing was changed")
	}
	good := url.Values{"token": {from.token(1, now)}, "action": {"unban"}, "address": {"203.0.113.9"}}
	if resp := post(t, s, "1", "user", good); resp.GetStatusCode() != http.StatusForbidden {
		t.Errorf("someone who isn't an admin got %d", resp.GetStatusCode())
	}
	if resp := get(t, s, "/change", "admin"); resp.GetStatusCode() != http.StatusNotFound {
		t.Errorf("a link made a change: %d", resp.GetStatusCode())
	}
	if len(*got) != 0 {
		t.Errorf("sent %q", *got)
	}
	if !from.validToken(from.token(1, now.AddDate(0, 0, -1)), 1, now) {
		t.Error("yesterday's token should still work")
	}
	mustContain(t, string(post(t, &server{}, "1", "admin", good).GetBody()), "isn&#39;t set up", "Not set up yet")
}

func TestRefusedChange(t *testing.T) {
	for _, c := range []struct {
		status       int
		answer, want string
	}{
		{422, "<b>x</b> isn't an IP address\n", `role="alert">&lt;b&gt;x&lt;/b&gt; isn&#39;t an IP address.<`},
		{403, "changes are off", "setup.sh --changes yes"},
		{401, "wrong key", "rejected the connection code"},
		{502, "x", "CrowdSec isn&#39;t answering"},
		{404, "x", "may need an update"},
	} {
		s, _ := changeable(t, c.status, c.answer)
		token := tokenOn(t, string(get(t, s, "/status", "admin").GetBody()))
		form := url.Values{"token": {token}, "action": {"ban"}, "address": {`"><script>`}, "seconds": {"604800"}}
		page := string(post(t, s, "1", "admin", form).GetBody())
		mustContain(t, page, c.want, `value="&#34;&gt;&lt;script&gt;"`, `value="604800" selected`)
		if strings.Contains(page, "<script>") || strings.Contains(page, `status good" role`) || strings.Count(page, "&lt;script") != 1 {
			t.Errorf("%d: wrong page:\n%s", c.status, page)
		}
	}
}

func TestForms(t *testing.T) {
	const bouncer = `{"name":"silo","address":"172.21.0.1","last_pull":null,"connected":true}`
	page := helperPage(t, 200, fmt.Sprintf(editable, bouncer, true))
	mustContain(t, page, `aria-label="Unban 203.0.113.9"`, `aria-label="Remove 203.0.113.7 from`, "Ban an address",
		"Never ban an address", `value="86400" selected`, "Don't ban your own address",
		`192.0.2.9 <span class="note">(from silo-allowlist.yaml)`, "Banned now: 1", "<td>Password guessing</td>", "Nothing was detected")
	for _, text := range []string{"Remove 192.0.2.9", "Blocking is off, so", "only shows things", "added by hand"} {
		if strings.Contains(page, text) {
			t.Errorf("%q shouldn't be on the page", text)
		}
	}
	nonce := regexp.MustCompile(`script-src 'nonce-(\w{20,})'`).FindStringSubmatch(page)
	if nonce == nil || strings.Count(page, "<script") != 1 || !strings.Contains(page, `<script nonce="`+nonce[1]+`">`) {
		t.Errorf("the page's own script can't run: %v", nonce)
	}
	mustContain(t, helperPage(t, 200, fmt.Sprintf(editable, "", true)), "a ban here doesn't block anyone")
}

func TestSettings(t *testing.T) {
	page := helperPage(t, 200, fmt.Sprintf(editable, "", true))
	mustContain(t, page, "<button>Turn on blocking</button>", "First check that your own address",
		"10 wrong passwords in quick succession from one address lead to a ban of 4 hours.",
		`max="20" required value="10"`, `<option value="14400" selected>4 hours`)
	on := strings.Replace(fmt.Sprintf(editable, "", true), `"blocking":"off"`, `"blocking":"on"`, 1)
	mustContain(t, helperPage(t, 200, on), "<button>Turn off blocking</button>")
	no := strings.Replace(on, `"blocking":"on"`, `"blocking":""`, 1)
	mustContain(t, helperPage(t, 200, no), "here, run <code>./setup.sh --changes yes")
	// v0.3.0's helper
	old := strings.Replace(no, `"limits":{"attempts":10,"seconds":14400},"blocking":"",`, "", 1)
	page = helperPage(t, 200, old)
	mustContain(t, page, "here, run <code>./update.sh</code> and then <code>./setup.sh --changes yes", "Ban an address")
	if strings.Contains(page, "What gets banned") {
		t.Error("the page shows limits that it doesn't know")
	}
}

func TestViewOnly(t *testing.T) {
	for name, c := range map[string]struct {
		body      string
		want, not []string
	}{
		"off": {fmt.Sprintf(editable, "", false), []string{"--changes yes", "Never banned", "203.0.113.7"}, []string{"update.sh"}},
		// v0.2.0 doesn't say who is never banned, and that mustn't look like nobody.
		"old helper": {answer(`{"lines":1,"unread":0,"last":null}`, ""), []string{"<code>./update.sh</code> and then <code>./setup.sh --changes yes"}, []string{"Never banned"}},
	} {
		page := helperPage(t, 200, c.body)
		mustContain(t, page, c.want...)
		for _, text := range append(c.not, "<form", "<button") {
			if strings.Contains(page, text) {
				t.Errorf("%s: %q shouldn't be on the page", name, text)
			}
		}
	}
	page := helperPage(t, 200, strings.Replace(fmt.Sprintf(editable, "", true), `"never_problem":""`, `"never_problem":"Can't read it"`, 1))
	mustContain(t, page, `status bad">Can&#39;t read it.`)
}
