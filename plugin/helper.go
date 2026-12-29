package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Keys for the helper start with this. Codes from v0.1.0 have CrowdSec's own keys, which
// only give the ban list.
const helperPrefix = "helper-"

// byPage is the reason that the helper gives bans from this page.
const byPage = "Added in Silo"

var errNoCrowdSec = errors.New("CrowdSec isn't answering. If it just started, try again in a minute. Otherwise run ./check.sh in the crowdsec-for-silo folder")

var errUnreadable = errors.New("The plugin can't read the helper's answer. One of them may need an update: run ./update.sh in the crowdsec-for-silo folder")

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
	Troubles []trouble // what's set up wrong
	Checks   []check
	Alerts   []alert
	Bans     []ban
	OnlyBans bool // the code is from v0.1.0

	Never        []allowed
	NeverProblem string // why Never isn't complete
	Blocks       bool   // whether a ban blocks anyone
	CanChange    bool
	Limits       *limits
	Blocking     string // on, off, or empty if this page can't switch it
	Sharing      string // on, off, or empty if the helper is from v0.6.0 or older
	OldHelper    bool   // it's from v0.2.0, which can't make changes
	CanFind      bool   // missing if the helper is from v0.4.0 or older

	Blocklists []blocklist
	CanList    bool // missing if the helper is from v0.5.0 or older
	CanUpload  bool // missing if the helper is from v0.7.0 or older
	// Whether this machine blocks the lists as they are now.
	ListsBlocked bool
	ListProxies  []listProxy // the connected ones
	ProxyLists   bool        // whether any of them blocks the lists

	CanPorts   bool   // missing if the helper is from v0.6.0 or older
	KnowsPorts bool   // needs the bouncer on this machine
	Open       []port // to other machines
	Inside     []port // only to this machine or its containers

	CanTurned  bool        // missing if the helper is from v0.9.0 or older
	Turned     []turned    // whom the firewalls turned away, the latest first
	MoreTurned []turned    // the ones after that, which the page folds away
	Silent     []listProxy // the connected proxies that don't say whom they turned away
}

// turned is someone who was banned or on a blocklist, and tried anyway.
type turned struct {
	Address string    `json:"address"` // for IPv6, the /64
	By      string    `json:"by"`      // ban or list
	Packets int       `json:"packets"`
	Last    time.Time `json:"last"`
	Where   string    `json:"where"` // the proxy's name, or empty for Silo's machine
	Never   bool      `json:"-"`     // whether it's on the never-ban list by now
}

// firstTurned is how many of them the page shows right away.
const firstTurned = 10

// port is one that something on Silo's machine listens on. See helper/ports.go.
type port struct {
	Protocol  string   `json:"protocol"`
	Port      int      `json:"port"`
	By        string   `json:"by"`
	Container bool     `json:"container"`
	Reach     string   `json:"reach"`     // others, containers or machine
	Addresses []string `json:"addresses"` // none if it's open at all of them
}

// limits is what leads to a ban, and how long it lasts.
type limits struct {
	Attempts int `json:"attempts"`
	Seconds  int `json:"seconds"`
	// More than this many lead to a ban if they're spread out. Missing if the helper is from
	// v0.6.0 or older, which can't change that.
	Slow int `json:"slow"`
	// Whether it lasts longer for someone who comes back. Missing if the helper is from
	// v0.4.0, which can't do that.
	Longer *bool `json:"longer"`
	Second int   `json:"second"`
	Third  int   `json:"third"`
}

func (l limits) Lengthens() bool { return l.Longer != nil && *l.Longer }

// Lengths says how long bans last if they get longer.
func (l limits) Lengths() string {
	switch {
	case !l.Lengthens() || l.Third <= l.Seconds:
		return ""
	case l.Second == l.Third:
		return fmt.Sprintf("the first ban lasts %s, and every one after that %s", length(l.Seconds), length(l.Third))
	}
	return fmt.Sprintf("the first ban lasts %s, the second %s, and every one after that %s", length(l.Seconds), length(l.Second), length(l.Third))
}

// blocklist is one that someone added on this page.
type blocklist struct {
	URL     string     `json:"url"` // or uploaded and the file's name
	Entries int        `json:"entries"`
	Skipped int        `json:"skipped"`
	Updated *time.Time `json:"updated"` // missing until the first download is done
	Problem string     `json:"problem"` // why the last download failed
}

// listProxy is a reverse proxy on another machine that blocks who's banned.
type listProxy struct {
	Name    string
	Address string // for setup.sh, or empty
	Lists   string // new, old, none, off or ending. See bouncer in helper/crowdsec.go.
	Switch  bool   // whether this page can choose that. Missing if the helper is from v0.8.0 or older
}

// uploaded comes before the name of a list that someone uploaded.
const uploaded = "file:"

// Name is what the page calls it.
func (b blocklist) Name() string { return listName(b.URL) }

func listName(link string) string {
	if name, ok := strings.CutPrefix(link, uploaded); ok {
		return name + " (uploaded)"
	}
	return link
}

type helperBan struct {
	Address  string `json:"address"`
	Scenario string `json:"scenario"`
	Manual   bool   `json:"manual"`
	Seconds  int    `json:"seconds"`
}

func (b helperBan) ban() ban {
	manual := b.Manual && b.Scenario != byPage // that says enough
	return ban{b.Address, reason(b.Scenario), manual, time.Duration(b.Seconds) * time.Second}
}

// allowed is an address or range that's never banned.
type allowed struct {
	Address string `json:"address"`
	From    string `json:"from"` // where it's from, or empty if this page can remove it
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
		CanRemove bool       `json:"can_remove"` // missing if the helper is from v0.7.0 or older
		Lists     string     `json:"lists"`      // the same
		CanSwitch bool       `json:"can_switch"` // missing if the helper is from v0.8.0 or older
		Tells     bool       `json:"tells"`      // missing if the helper is from v0.9.0 or older
	} `json:"bouncers"`
	Alerts []struct {
		At       time.Time `json:"at"`
		Address  string    `json:"address"`
		Scenario string    `json:"scenario"`
		Events   int       `json:"events"`
	} `json:"alerts"`
	Bans         []helperBan `json:"bans"`
	Never        []allowed   `json:"never"`
	NeverProblem string      `json:"never_problem"`
	Limits       *limits     `json:"limits"`
	Blocking     string      `json:"blocking"`
	Sharing      string      `json:"sharing"`
	Changes      bool        `json:"changes"`
	CanFind      bool        `json:"can_find"`
	Lists        []blocklist `json:"lists"`
	ListsBlocked bool        `json:"lists_blocked"`
	CanUpload    bool        `json:"can_upload"`
	CanPorts     bool        `json:"can_ports"`
	Ports        []port      `json:"ports"`
	Problems     []problem   `json:"problems"` // missing if the helper is from v0.7.0 or older
	Checked      bool        `json:"checked"`
	Turned       []turned    `json:"turned"` // missing if the helper is from v0.9.0 or older
}

// askHelper returns the HTTP status and the answer.
func (s settings) askHelper(ctx context.Context, method, path string, send io.Reader) (int, []byte, error) {
	status, body, err := fetch(ctx, method, s.url.JoinPath("v1", path), "Authorization", "Bearer "+s.key, send)
	switch {
	case err != nil:
		return 0, nil, err
	case status == http.StatusUnauthorized:
		return 0, nil, errKeyRejected
	case status == http.StatusBadGateway:
		return 0, nil, errNoCrowdSec
	}
	return status, body, nil
}

func (s settings) overview(ctx context.Context) (overview, error) {
	if !strings.HasPrefix(s.key, helperPrefix) {
		bans, err := s.bans(ctx)
		return overview{Checks: []check{{"good", "CrowdSec is answering."}}, Bans: bans, OnlyBans: true}, err
	}
	status, body, err := s.askHelper(ctx, http.MethodGet, "status", nil)
	if err != nil {
		return overview{}, err
	}
	if status != http.StatusOK {
		return overview{}, fmt.Errorf("%s answered with HTTP status %d. For a new connection code, run ./setup.sh --plugin in the crowdsec-for-silo folder", s.url.Host, status)
	}
	var h helperStatus
	if err := json.Unmarshal(body, &h); err != nil || h.Reading == nil || h.Bouncers == nil || h.Alerts == nil || h.Bans == nil {
		return overview{}, errUnreadable
	}
	o := overview{
		Troubles: h.troubles(), Checks: h.checks(),
		Never: h.Never, NeverProblem: h.NeverProblem, CanChange: h.Changes, OldHelper: h.Never == nil,
		Limits: h.Limits, Blocking: h.Blocking, Sharing: h.Sharing, CanFind: h.CanFind,
		Blocklists: h.Lists, CanList: h.Lists != nil, CanUpload: h.CanUpload, ListsBlocked: h.ListsBlocked,
		CanPorts: h.CanPorts, KnowsPorts: h.Ports != nil, CanTurned: h.Turned != nil,
	}
	for i, t := range h.Turned {
		t.Never = covered(h.Never, t.Address)
		if i < firstTurned {
			o.Turned = append(o.Turned, t)
		} else {
			o.MoreTurned = append(o.MoreTurned, t)
		}
	}
	for _, p := range h.Ports {
		if p.Reach == "others" {
			o.Open = append(o.Open, p)
		} else {
			o.Inside = append(o.Inside, p)
		}
	}
	for _, b := range h.Bouncers {
		o.Blocks = o.Blocks || b.Connected
		if b.Name == "silo" || !b.Connected || b.Lists == "" {
			continue
		}
		p := listProxy{Name: b.Name, Lists: b.Lists, Switch: b.CanSwitch}
		if address, ok := strings.CutPrefix(b.Name, "proxy-"); ok && safeAddress(address) {
			p.Address = address
		}
		if !b.Tells {
			o.Silent = append(o.Silent, p)
		}
		o.ListProxies = append(o.ListProxies, p)
		o.ProxyLists = o.ProxyLists || b.Lists != "none" && b.Lists != "off"
	}
	for _, a := range h.Alerts {
		if a.Scenario == byPage { // CrowdSec also makes an alert for those
			continue
		}
		o.Alerts = append(o.Alerts, alert{a.At, a.Address, reason(a.Scenario), a.Events})
	}
	for _, b := range h.Bans {
		o.Bans = append(o.Bans, b.ban())
	}
	sortBans(o.Bans)
	// An address can be banned more than once. The longest ban counts.
	seen := map[string]bool{}
	o.Bans = slices.DeleteFunc(o.Bans, func(b ban) bool {
		again := seen[b.Address]
		seen[b.Address] = true
		return again
	})
	return o, nil
}

// checks says how things are, apart from what's in troubles.
func (h helperStatus) checks() []check {
	var all []check
	switch {
	case h.Problems == nil:
		all = append(all, check{"", "This page can also look for problems in your setup. For that, run ./update.sh in the crowdsec-for-silo folder."})
	case !h.Checked:
		all = append(all, check{"", "Your setup hasn't been checked yet. That takes up to 2 minutes after a start. If this doesn't change, run ./update.sh in the crowdsec-for-silo folder."})
	case len(h.troubles()) == 0 && h.NeverProblem == "":
		all = append(all, check{"good", "No problems found in your setup."})
	}
	if !h.readsNothing() {
		all = append(all, h.reading())
	}
	return append(all, h.blocking()...)
}

func (h helperStatus) reading() check {
	switch r := h.Reading; {
	case r.Lines == 0:
		return check{"", "CrowdSec hasn't read anything from Silo's log since it started. If that doesn't change while people use Silo, run ./check.sh in the crowdsec-for-silo folder."}
	case r.Last == nil:
		return check{"good", fmt.Sprintf("CrowdSec is reading Silo's log: %s since it started.", count(r.Lines, "line"))}
	default:
		return check{"good", fmt.Sprintf("CrowdSec is reading Silo's log: %s since it started, the last one %s.", count(r.Lines, "line"), ago(*r.Last))}
	}
}

// blocking says who does the blocking: the firewall here, and proxies on other machines. The
// ones that don't work are in troubles.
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

// covered says whether the never-ban list has this address or range, or a bigger one around it.
func covered(never []allowed, address string) bool {
	p, ok := parsePrefix(address)
	return ok && slices.ContainsFunc(never, func(n allowed) bool {
		around, ok := parsePrefix(n.Address)
		return ok && around.Bits() <= p.Bits() && around.Contains(p.Addr())
	})
}

func parsePrefix(text string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(text); err == nil {
		return p, true
	}
	a, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, a.BitLen()), true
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
