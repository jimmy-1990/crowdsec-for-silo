package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
)

// done has what the page says after each kind of change.
var done = map[string]string{
	"ban":     "The ban was added.",
	"unban":   "The ban was removed.",
	"allow":   "The address was added to the never-ban list. Any ban on it was lifted.",
	"unallow": "The address was removed from the never-ban list.",
	"limits":  "The new limits work now. Bans that were there before stay as they are.",
	"block":   "Blocking is on now.",
	"unblock": "Blocking is off now. Guessing is still detected.",
	"list":    "The blocklist was added.",
	"unlist":  "The blocklist was removed.",
	"upload":  "The blocklist was added. If there was one from a file with that name, this one replaced it.",
	"share":   "Sharing is on now. The community blocklist can take up to two hours to arrive.",
	"unproxy": "The proxy was removed from CrowdSec's list. Its key doesn't work any more.",
	// A proxy asks for the lists every minute.
	"listproxy":   "The proxy blocks your lists again within about 2 minutes, or a few more for millions of entries.",
	"unlistproxy": "The proxy stops blocking your lists within about 2 minutes. Bans still work there.",
	"unshare":     "Sharing is off now. The community blocklist is removed within a minute.",
}

// lengths are the choices for how long a ban lasts.
var lengths = []struct {
	Seconds int
	Text    string
}{{4 * 3600, "4 hours"}, {24 * 3600, "1 day"}, {7 * 24 * 3600, "7 days"}, {30 * 24 * 3600, "30 days"}, {365 * 24 * 3600, "1 year"}}

const usualLength = 24 * 3600

// change is what someone entered on the page, and what the helper gets. See change in
// helper/changes.go, which also checks it.
type change struct {
	Action  string `json:"action"`
	Address string `json:"address,omitempty"`
	Seconds int    `json:"seconds,omitempty"`
	// Wrong passwords that lead to a ban.
	Attempts int `json:"attempts,omitempty"`
	// How many are fine if they're spread out. Only for limits.
	Slow *int `json:"slow,omitempty"`
	// Whether bans get longer for someone who comes back. Only for limits.
	Longer *bool `json:"longer,omitempty"`
	// The link of a blocklist.
	URL string `json:"url,omitempty"`
	// The proxy to remove, or to give or not give the lists.
	Name string `json:"name,omitempty"`
}

// change does what a form on the page asks for. Then it sends the browser back to the page,
// so that reloading doesn't do it again.
func (s *server) change(ctx context.Context, user int, req *pluginv1.HandleHTTPRequest) (*pluginv1.HandleHTTPResponse, error) {
	form, name, file := readForm(req)
	number := func(name string) int {
		n, _ := strconv.Atoi(form.Get(name)) // the helper refuses 0
		return n
	}
	if form.Get("action") == "find" {
		v, err := s.find(ctx, user, form.Get("token"), form.Get("request"))
		if err != nil {
			return s.show(ctx, user, page{Error: err.Error()})
		}
		return s.show(ctx, user, page{Found: v})
	}
	if form.Get("action") == "lookup" {
		address := strings.TrimSpace(form.Get("address"))
		l, err := s.lookup(ctx, user, form.Get("token"), address)
		if err != nil {
			return s.show(ctx, user, page{Error: err.Error(), Entered: change{Action: "lookup", Address: address}})
		}
		return s.show(ctx, user, page{Lookup: l})
	}
	if form.Get("action") == "upload" {
		if err := s.upload(ctx, user, form.Get("token"), name, file); err != nil {
			return s.show(ctx, user, page{Error: err.Error()})
		}
		return redirect("upload"), nil
	}
	want := change{Action: form.Get("action"), Address: strings.TrimSpace(form.Get("address")), Seconds: number("seconds"),
		Attempts: number("attempts"), URL: strings.TrimSpace(form.Get("url")), Name: form.Get("name")}
	if form.Has("slow") {
		slow := number("slow")
		want.Slow = &slow
	}
	if form.Has("can_lengthen") { // a browser leaves out a box that isn't ticked
		longer := form.Get("longer") == "yes"
		want.Longer = &longer
	}
	if err := s.makeChange(ctx, user, form.Get("token"), want); err != nil {
		return s.show(ctx, user, page{Error: err.Error(), Entered: want})
	}
	return redirect(want.Action), nil
}

func redirect(done string) *pluginv1.HandleHTTPResponse {
	resp := respond(http.StatusSeeOther, "text/plain; charset=utf-8", nil)
	resp.Headers["Location"] = "status?done=" + url.QueryEscape(done)
	return resp
}

// readForm returns what's in a form, and its file if it has one. A form that can't be read has no
// token, so it can't change anything.
func readForm(req *pluginv1.HandleHTTPRequest) (form url.Values, name string, file []byte) {
	r := http.Request{Method: http.MethodPost, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(req.GetBody()))}
	for key, value := range req.GetHeaders() {
		if strings.EqualFold(key, "Content-Type") {
			r.Header.Set(key, value)
		}
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") {
		form, err := url.ParseQuery(string(req.GetBody()))
		if err != nil {
			form = url.Values{}
		}
		return form, "", nil
	}
	if err := r.ParseMultipartForm(8 << 20); err != nil { // Silo doesn't let that much through
		return url.Values{}, "", nil
	}
	defer func() { _ = r.MultipartForm.RemoveAll() }()
	if f, about, err := r.FormFile("file"); err == nil {
		defer func() { _ = f.Close() }()
		name = about.Filename
		if file, err = io.ReadAll(f); err != nil {
			return url.Values{}, "", nil
		}
	}
	return r.MultipartForm.Value, name, file
}

// upload adds a blocklist from a file.
func (s *server) upload(ctx context.Context, user int, token, name string, file []byte) error {
	to, err := s.formSettings(user, token)
	if err != nil {
		return err
	}
	if name == "" {
		return errors.New("Choose a file first")
	}
	_, err = to.send(ctx, "upload", http.StatusNoContent, map[string]string{"name": name, "text": string(file)})
	return err
}

func (s *server) makeChange(ctx context.Context, user int, token string, want change) error {
	to, err := s.formSettings(user, token)
	if err != nil {
		return err
	}
	_, err = to.send(ctx, "change", http.StatusNoContent, want)
	return err
}

// visitor is whoever has the page open, as Silo sees them. See visitor in helper/visitor.go.
type visitor struct {
	Address string `json:"address"`
	Private bool   `json:"private"`
	Shared  bool   `json:"shared"` // from a VPN such as Tailscale
	Listed  string `json:"listed"` // what already covers it on the never-ban list
}

// find asks for the address that made the request with this ID. The page's script gets the ID
// from Silo's answer to it.
func (s *server) find(ctx context.Context, user int, token, request string) (*visitor, error) {
	to, err := s.formSettings(user, token)
	if err != nil {
		return nil, err
	}
	answer, err := to.send(ctx, "find", http.StatusOK, map[string]string{"request": request})
	if err != nil {
		return nil, err
	}
	var v visitor
	if err := json.Unmarshal(answer, &v); err != nil || v.Address == "" {
		return nil, errUnreadable
	}
	return &v, nil
}

// lookup says whether an address is blocked, and why. See found in helper/lookup.go.
type lookup struct {
	Address string
	Private bool
	Never   string // what makes it never banned, or empty
	Bans    []ban
	Lists   []string // the blocklists that have it
}

func (s *server) lookup(ctx context.Context, user int, token, address string) (*lookup, error) {
	to, err := s.formSettings(user, token)
	if err != nil {
		return nil, err
	}
	answer, err := to.send(ctx, "lookup", http.StatusOK, map[string]string{"address": address})
	if err != nil {
		return nil, err
	}
	var f struct {
		Address string      `json:"address"`
		Private bool        `json:"private"`
		Never   string      `json:"never"`
		Bans    []helperBan `json:"bans"`
		Lists   []string    `json:"lists"`
	}
	if err := json.Unmarshal(answer, &f); err != nil || f.Address == "" {
		return nil, errUnreadable
	}
	l := &lookup{Address: f.Address, Private: f.Private, Never: f.Never}
	for _, link := range f.Lists {
		l.Lists = append(l.Lists, listName(link))
	}
	for _, b := range f.Bans {
		l.Bans = append(l.Bans, b.ban())
	}
	return l, nil
}

// formSettings are for a form that this user really sent from the page.
func (s *server) formSettings(user int, token string) (settings, error) {
	code := s.code.Load()
	if code == nil || *code == "" {
		return settings{}, errors.New("Nothing was changed, because the plugin isn't set up")
	}
	to, err := parseCode(*code)
	if err != nil {
		return settings{}, err
	}
	if !to.validToken(token, user, time.Now()) {
		return settings{}, errors.New("Nothing was changed, because this page was open for too long. Try again")
	}
	return to, nil
}

// send returns the helper's answer if it has the wanted HTTP status.
func (s settings) send(ctx context.Context, path string, want int, what any) ([]byte, error) {
	body, err := json.Marshal(what)
	if err != nil {
		return nil, err
	}
	status, answer, err := s.askHelper(ctx, http.MethodPost, path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	switch status {
	case want:
		return answer, nil
	case http.StatusUnprocessableEntity:
		return nil, errors.New(cmp.Or(strings.TrimSpace(string(answer)), "The helper refused that"))
	case http.StatusForbidden:
		return nil, errors.New("Nothing was changed, because changes from this page are off. To turn them on, run ./setup.sh --changes yes in the crowdsec-for-silo folder")
	}
	return nil, fmt.Errorf("The helper answered with HTTP status %d. It may need an update: run ./update.sh in the crowdsec-for-silo folder", status)
}

// token goes into every form. Another website can make an admin's browser send a form to
// Silo, but it can't read this page, so it doesn't know the token.
func (s settings) token(user int, day time.Time) string {
	mac := hmac.New(sha256.New, []byte(s.key))
	_, _ = fmt.Fprintf(mac, "form %d %s", user, day.UTC().Format(time.DateOnly))
	return hex.EncodeToString(mac.Sum(nil))
}

// validToken also takes yesterday's, for a page that was open at midnight.
func (s settings) validToken(token string, user int, now time.Time) bool {
	return hmac.Equal([]byte(token), []byte(s.token(user, now))) ||
		hmac.Equal([]byte(token), []byte(s.token(user, now.AddDate(0, 0, -1))))
}
