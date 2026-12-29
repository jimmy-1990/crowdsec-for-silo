package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxAlerts = 50
	// A bouncer asks for bans every 10 seconds. check.sh uses the same limit.
	connectedFor = 5 * time.Minute
	timeout      = 8 * time.Second // the plugin waits 10
	// How long to keep trying while CrowdSec reloads, which it does for new limits.
	reloadTime = 4 * time.Second
)

type crowdsec struct {
	cscli      []string
	yq         string
	allowFile  string // written by setup.sh
	settings   string // folder, see settings.go
	metricsURL string

	blocklists *blocklists

	changing sync.Mutex // one change at a time

	mu   sync.Mutex
	last *reading
	asks []time.Time // when the plugin's page was opened, see asked
}

// reading says how far CrowdSec is with Silo's log. The counts start over when it restarts.
type reading struct {
	Lines  int        `json:"lines"`
	Unread int        `json:"unread"` // sign-in lines it didn't understand
	Last   *time.Time `json:"last"`   // when the helper last saw new lines
}

type bouncer struct {
	Name      string     `json:"name"`
	Address   string     `json:"address"`
	LastPull  *time.Time `json:"last_pull"`
	Connected bool       `json:"connected"`
	// Whether the plugin can remove it. Missing in helpers before v0.8.0.
	CanRemove bool `json:"can_remove"`
	// Whether a connected proxy blocks the blocklists: new, old for an earlier version of them,
	// none, off if it shouldn't, or ending if it still does then. Missing in helpers before v0.8.0.
	Lists string `json:"lists"`
	// Whether the plugin can choose that. Missing in helpers before v0.9.0.
	CanSwitch bool `json:"can_switch"`
	// Whether a proxy says whom it turned away. Missing in helpers before v0.10.0.
	Tells bool `json:"tells"`

	own bool // it has an entry with just its name, which is the one to remove
}

type alert struct {
	At       time.Time `json:"at"`
	Address  string    `json:"address"`
	Scenario string    `json:"scenario"`
	Events   int       `json:"events"`
}

type ban struct {
	Address  string `json:"address"`
	Scenario string `json:"scenario"`
	Manual   bool   `json:"manual"`
	Seconds  int    `json:"seconds"` // time left
}

func (c *crowdsec) status(ctx context.Context) (*status, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c.asked(time.Now())
	var s status
	var errs [5]error
	var wg sync.WaitGroup
	wg.Go(func() { s.Reading, errs[0] = c.read(ctx) })
	wg.Go(func() { s.Bouncers, errs[1] = c.bouncers(ctx) })
	wg.Go(func() { s.Alerts, errs[2] = c.alerts(ctx) })
	wg.Go(func() { s.Bans, errs[3] = c.bans(ctx) })
	wg.Go(func() {
		s.Never, errs[4] = c.never(ctx)
		var problem refusal
		if errors.As(errs[4], &problem) {
			s.NeverProblem, errs[4] = string(problem), nil
		}
	})
	wg.Wait()
	s.Limits, s.Blocking, s.Sharing = c.limits(), c.blocking(), c.sharing()
	s.Lists, s.ListsBlocked = c.blocklists.list(), c.blocklists.blocked()
	c.proxyLists(s.Bouncers)
	s.CanPorts, s.Ports = true, c.ports()
	s.Problems, s.Checked = c.problems(&s)
	var telling []string
	s.Turned, telling = c.turnedAway()
	for i, b := range s.Bouncers {
		s.Bouncers[i].Tells = b.Connected && slices.Contains(telling, b.Name)
	}
	return &s, errors.Join(errs[:]...)
}

// do runs cscli. It never goes through a shell.
func (c *crowdsec) do(ctx context.Context, args ...string) error {
	_, err := c.call(ctx, reloading, args...)
	return err
}

// What cscli says while CrowdSec reloads. Nothing was done then, so it's safe to try again.
var reloading = []string{noConnection, "incorrect Username or Password", "sql: database is closed"}

// A connection that broke off, for any reason, may have changed something. So this only goes for
// questions.
var reloadingOrCut = append(slices.Clone(reloading), "while performing request")

// call runs cscli, and tries again if it says one of these things. Without a connection, cscli
// would wait for many seconds before it tries again by itself, so that doesn't get the chance.
func (c *crowdsec) call(ctx context.Context, again []string, args ...string) ([]byte, error) {
	for until := time.Now().Add(reloadTime); ; {
		try, stop := context.WithCancel(ctx)
		cmd := exec.CommandContext(try, c.cscli[0], append(slices.Clone(c.cscli[1:]), args...)...)
		cmd.Stderr = &complaints{stop: stop, on: again}
		out, err := output(cmd)
		stop()
		if err == nil || time.Now().After(until) ||
			!slices.ContainsFunc(again, func(text string) bool { return strings.Contains(err.Error(), text) }) {
			return out, err
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(300 * time.Millisecond):
		}
	}
}

// run asks cscli for JSON.
func (c *crowdsec) run(ctx context.Context, into any, args ...string) error {
	out, err := c.call(ctx, reloadingOrCut, append(slices.Clone(args), "-o", "json")...)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(out, into); err != nil {
		return fmt.Errorf("cscli %s: %w", args, err)
	}
	return nil
}

const noConnection = "connection refused"

// complaints keeps what a program says went wrong, and stops it if it can't connect.
type complaints struct {
	text bytes.Buffer
	stop func()
	on   []string // what it says then
}

func (p *complaints) Write(text []byte) (int, error) {
	n, err := p.text.Write(text)
	if p.stop != nil && slices.ContainsFunc(p.on, func(text string) bool { return bytes.Contains(p.text.Bytes(), []byte(text)) }) {
		p.stop()
	}
	return n, err
}

func (p *complaints) String() string { return p.text.String() }

func output(cmd *exec.Cmd) ([]byte, error) {
	if cmd.Stderr == nil {
		cmd.Stderr = &complaints{}
	}
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%s: %w: %s", cmd.Args, err, cmd.Stderr)
	}
	return out, nil
}

// read gets the counters from CrowdSec's metrics page.
func (c *crowdsec) read(ctx context.Context) (reading, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.metricsURL, nil)
	if err != nil {
		return reading{}, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return reading{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return reading{}, fmt.Errorf("metrics: HTTP status %d", resp.StatusCode)
	}
	var now reading
	lines := bufio.NewScanner(resp.Body)
	for lines.Scan() {
		line := lines.Text()
		var count *int
		switch {
		case strings.HasPrefix(line, "cs_dockersource_hits_total{"):
			count = &now.Lines
		case strings.HasPrefix(line, "cs_node_hits_total{") &&
			(strings.Contains(line, `name="local/silo-unread"`) || strings.Contains(line, `name="local/silo-missed"`)):
			count = &now.Unread
		default:
			continue
		}
		value, err := strconv.ParseFloat(line[strings.LastIndexByte(line, ' ')+1:], 64)
		if err != nil {
			return reading{}, fmt.Errorf("metrics: %w", err)
		}
		*count += int(value)
	}
	if err := lines.Err(); err != nil {
		return reading{}, fmt.Errorf("metrics: %w", err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.last != nil { // the first time, the lines can be old
		now.Last = c.last.Last
		if now.Lines != c.last.Lines && now.Lines > 0 {
			at := time.Now().UTC()
			now.Last = &at
		}
	}
	c.last = &now
	return now, nil
}

// ourBouncer is the one on this machine.
const ourBouncer = "silo"

// bouncers lists what does the blocking.
func (c *crowdsec) bouncers(ctx context.Context) ([]bouncer, error) {
	var all []struct {
		Name     string     `json:"name"`
		Address  string     `json:"ip_address"`
		LastPull *time.Time `json:"last_pull"`
	}
	if err := c.run(ctx, &all, "bouncers", "list"); err != nil {
		return nil, err
	}
	latest := map[string]bouncer{}
	own := map[string]bool{}
	for _, b := range all {
		// A key used from a second address is listed as name@address.
		name, _, _ := strings.Cut(b.Name, "@")
		if name == "silo-plugin" { // the plugin's key before it used this helper
			continue
		}
		own[name] = own[name] || name == b.Name
		if old, ok := latest[name]; ok && (b.LastPull == nil || old.LastPull != nil && old.LastPull.After(*b.LastPull)) {
			continue
		}
		// setup.sh put the address into the name. A proxy that comes through the relay has another
		// one here.
		if a, err := netip.ParseAddr(strings.TrimPrefix(name, proxyPrefix)); err == nil && b.LastPull != nil && strings.HasPrefix(name, proxyPrefix) {
			b.Address = a.String()
		}
		connected := b.LastPull != nil && time.Since(*b.LastPull) < connectedFor
		if name == ourBouncer && c.blocking() != "on" {
			connected = false // switched off or stopped, maybe only just now
		}
		latest[name] = bouncer{Name: name, Address: b.Address, LastPull: b.LastPull, Connected: connected}
	}
	found := []bouncer{}
	for _, b := range latest {
		b.own = own[b.Name]
		b.CanRemove = b.own && b.Name != ourBouncer && !b.Connected
		found = append(found, b)
	}
	slices.SortFunc(found, func(a, b bouncer) int { return cmp.Compare(a.Name, b.Name) })
	return found, nil
}

// cscliAlert is what both cscli alerts and cscli decisions list. Neither includes the
// community blocklist, which holds thousands of addresses.
type cscliAlert struct {
	CreatedAt time.Time `json:"created_at"`
	Scenario  string    `json:"scenario"`
	Events    int       `json:"events_count"`
	Source    struct {
		Value string `json:"value"`
	} `json:"source"`
	Decisions []struct {
		Duration string `json:"duration"`
		Origin   string `json:"origin"`
		Scenario string `json:"scenario"`
		Type     string `json:"type"`
		Value    string `json:"value"`
	} `json:"decisions"`
}

func (c *crowdsec) alerts(ctx context.Context) ([]alert, error) {
	var all []cscliAlert
	if err := c.run(ctx, &all, "alerts", "list", "--limit", strconv.Itoa(maxAlerts)); err != nil {
		return nil, err
	}
	alerts := []alert{}
	for _, a := range all {
		if a.Scenario == unbanned {
			continue
		}
		alerts = append(alerts, alert{a.CreatedAt, a.Source.Value, a.Scenario, a.Events})
	}
	slices.SortStableFunc(alerts, func(a, b alert) int { return b.At.Compare(a.At) })
	return alerts, nil
}

func (c *crowdsec) bans(ctx context.Context) ([]ban, error) {
	var all []cscliAlert
	if err := c.run(ctx, &all, "decisions", "list", "--limit", "0"); err != nil {
		return nil, err
	}
	bans := []ban{}
	for _, a := range all {
		for _, d := range a.Decisions {
			left, err := time.ParseDuration(d.Duration)
			if err != nil {
				return nil, fmt.Errorf("ban on %s: %w", d.Value, err)
			}
			if d.Type == "ban" && left > 0 {
				bans = append(bans, ban{d.Value, d.Scenario, d.Origin == "cscli", int(left.Seconds())})
			}
		}
	}
	return bans, nil
}
