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
	// Whether bans get longer for someone who comes back. Only for limits.
	Longer *bool `json:"longer,omitempty"`
}

// change does what a form on the page asks for. Then it sends the browser back to the page,
// so that reloading doesn't do it again.
func (s *server) change(ctx context.Context, user int, req *pluginv1.HandleHTTPRequest) (*pluginv1.HandleHTTPResponse, error) {
	form, err := url.ParseQuery(string(req.GetBody()))
	if err != nil {
		form = url.Values{}
	}
	number := func(name string) int {
		n, _ := strconv.Atoi(form.Get(name)) // the helper refuses 0
		return n
	}
	want := change{form.Get("action"), strings.TrimSpace(form.Get("address")), number("seconds"), number("attempts"), nil}
	if form.Has("can_lengthen") { // a browser leaves out a box that isn't ticked
		longer := form.Get("longer") == "yes"
		want.Longer = &longer
	}
	if err := s.makeChange(ctx, user, form.Get("token"), want); err != nil {
		return s.show(ctx, user, page{Error: err.Error(), Entered: want})
	}
	resp := respond(http.StatusSeeOther, "text/plain; charset=utf-8", nil)
	resp.Headers["Location"] = "status?done=" + url.QueryEscape(want.Action)
	return resp, nil
}

func (s *server) makeChange(ctx context.Context, user int, token string, want change) error {
	code := s.code.Load()
	if code == nil || *code == "" {
		return errors.New("Nothing was changed, because the plugin isn't set up")
	}
	to, err := parseCode(*code)
	if err != nil {
		return err
	}
	if !to.validToken(token, user, time.Now()) {
		return errors.New("Nothing was changed, because this page was open for too long. Try again")
	}
	return to.change(ctx, want)
}

func (s settings) change(ctx context.Context, want change) error {
	body, err := json.Marshal(want)
	if err != nil {
		return err
	}
	status, answer, err := s.askHelper(ctx, http.MethodPost, "change", bytes.NewReader(body))
	if err != nil {
		return err
	}
	switch status {
	case http.StatusNoContent:
		return nil
	case http.StatusUnprocessableEntity:
		return errors.New(cmp.Or(strings.TrimSpace(string(answer)), "The helper refused that"))
	case http.StatusForbidden:
		return errors.New("Nothing was changed, because changes from this page are off. To turn them on, run ./setup.sh --changes yes in the crowdsec-for-silo folder")
	}
	return fmt.Errorf("The helper answered with HTTP status %d. It may need an update: run ./update.sh in the crowdsec-for-silo folder", status)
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
