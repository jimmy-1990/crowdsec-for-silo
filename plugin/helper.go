package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
)

// Keys for the helper start with this. Codes from v0.1.0 have CrowdSec's own keys, which
// only give the ban list.
const helperPrefix = "helper-"

var errNoCrowdSec = errors.New("CrowdSec isn't answering. If it just started, try again in a minute. Otherwise run ./check.sh in the crowdsec-for-silo folder")

// check is one line about whether everything works.
type check struct {
	Class string // good, bad, or empty for something to know
	Text  string
}

type alert struct {
	At      time.Time
	Address string
	Reason  string
	Events  int
}

// overview is everything the page shows.
type overview struct {
	Checks   []check
	Alerts   []alert
	Bans     []ban
	OnlyBans bool // the code is from v0.1.0
}

// helperStatus is what the helper answers. See status in helper/main.go.
type helperStatus struct {
	Reading *struct {
		Lines  int        `json:"lines"`
		Unread int        `json:"unread"`
		Last   *time.Time `json:"last"`
	} `json:"reading"`
	Bouncers []struct {
		Name      string     `json:"name"`
		Address   string     `json:"address"`
		LastPull  *time.Time `json:"last_pull"`
		Connected bool       `json:"connected"`
	} `json:"bouncers"`
	Alerts []struct {
		At       time.Time `json:"at"`
		Address  string    `json:"address"`
		Scenario string    `json:"scenario"`
		Events   int       `json:"events"`
	} `json:"alerts"`
	Bans []struct {
		Address  string `json:"address"`
		Scenario string `json:"scenario"`
		Manual   bool   `json:"manual"`
		Seconds  int    `json:"seconds"`
	} `json:"bans"`
}

func (s settings) overview(ctx context.Context) (overview, error) {
	if !strings.HasPrefix(s.key, helperPrefix) {
		bans, err := s.bans(ctx)
		return overview{Checks: []check{{"good", "CrowdSec is answering."}}, Bans: bans, OnlyBans: true}, err
	}
	u := s.url.JoinPath("v1", "status")
	status, body, err := fetch(ctx, u, "Authorization", "Bearer "+s.key)
	if err != nil {
		return overview{}, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return overview{}, errKeyRejected
	case http.StatusBadGateway:
		return overview{}, errNoCrowdSec
	default:
		return overview{}, fmt.Errorf("%s answered with HTTP status %d. For a new connection code, run ./setup.sh --plugin in the crowdsec-for-silo folder", u.Host, status)
	}
	var h helperStatus
	if err := json.Unmarshal(body, &h); err != nil || h.Reading == nil || h.Bouncers == nil || h.Alerts == nil || h.Bans == nil {
		return overview{}, errors.New("The plugin can't read the helper's answer. One of them may need an update: run ./update.sh in the crowdsec-for-silo folder")
	}
	o := overview{Checks: append([]check{h.reading()}, h.blocking()...)}
	for _, a := range h.Alerts {
		o.Alerts = append(o.Alerts, alert{a.At, a.Address, reason(a.Scenario), a.Events})
	}
	for _, b := range h.Bans {
		o.Bans = append(o.Bans, ban{b.Address, reason(b.Scenario), b.Manual, time.Duration(b.Seconds) * time.Second})
	}
	sortBans(o.Bans)
	return o, nil
}

func (h helperStatus) reading() check {
	switch r := h.Reading; {
	case r.Unread > 0:
		return check{"bad", fmt.Sprintf("CrowdSec didn't understand %s since it started, so it can miss password guessing. Silo's log format may have changed. To see an example, run ./check.sh in the crowdsec-for-silo folder.", count(r.Unread, "sign-in line"))}
	case r.Lines == 0:
		return check{"", "CrowdSec hasn't read anything from Silo's log since it started. If that doesn't change while people use Silo, run ./check.sh in the crowdsec-for-silo folder."}
	case r.Last == nil:
		return check{"good", fmt.Sprintf("CrowdSec is reading Silo's log: %s since it started.", count(r.Lines, "line"))}
	default:
		return check{"good", fmt.Sprintf("CrowdSec is reading Silo's log: %s since it started, the last one %s.", count(r.Lines, "line"), ago(*r.Last))}
	}
}

// blocking says who does the blocking: the firewall here, and proxies on other machines.
func (h helperStatus) blocking() []check {
	here := check{"", "Blocking is off on this machine."}
	var proxies []check
	proxied := false
	for _, b := range h.Bouncers {
		switch {
		case b.Name == "silo" && b.Connected:
			here = check{"good", "Blocking is on, at this machine's firewall."}
		case b.Name == "silo":
			if b.LastPull != nil {
				here.Text = fmt.Sprintf("Blocking is off on this machine. It was last on %s.", ago(*b.LastPull))
			}
		case b.Connected:
			proxied = true
			proxies = append(proxies, check{"good", fmt.Sprintf("Blocking is on at %s (%s).", b.Name, b.Address)})
		case b.LastPull == nil:
			proxies = append(proxies, check{"bad", fmt.Sprintf("%s has never connected, so nothing is blocked there.", b.Name)})
		default:
			proxies = append(proxies, check{"bad", fmt.Sprintf("%s stopped asking for bans %s, so nothing is blocked there.", b.Name, ago(*b.LastPull))})
		}
	}
	switch {
	case here.Class == "" && !proxied:
		here.Text += " This CrowdSec detects guessing, but blocks nobody."
	case here.Class == "good" && !proxied:
		here.Text += " That can't stop visitors who come through a proxy on another machine or a tunnel."
	}
	return append([]check{here}, proxies...)
}

// sortBans puts the newest first, because bans from the same rule last equally long.
func sortBans(bans []ban) {
	slices.SortStableFunc(bans, func(a, b ban) int { return cmp.Compare(b.Left, a.Left) })
}

func count(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}
