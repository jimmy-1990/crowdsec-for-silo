package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
)

const (
	requestTimeout  = 10 * time.Second // the helper gives up after 8
	maxResponseSize = 8 << 20
)

// httpClient ignores proxy settings and redirects, so the key only ever goes to
// the address the admin entered.
var httpClient = &http.Client{
	Timeout:       requestTimeout,
	Transport:     &http.Transport{IdleConnTimeout: 30 * time.Second},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

var errKeyRejected = errors.New("CrowdSec rejected the connection code. To get a new one, run ./setup.sh --plugin in the crowdsec-for-silo folder")

// settings come from the connection code that setup.sh prints, such as
// http://172.17.0.1:8082#helper-key.
type settings struct {
	url *url.URL
	key string
}

type ban struct {
	Address string
	Reason  string
	Manual  bool
	Left    time.Duration
}

var errBadCode = errors.New("That isn't a whole connection code. Copy all of it from ./setup.sh --plugin. It starts with http:// and has a # in it")

func parseCode(code string) (settings, error) {
	address, key, _ := strings.Cut(strings.TrimSpace(code), "#")
	u, err := url.Parse(address)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || key == "" || strings.ContainsFunc(key, unicode.IsSpace) {
		return settings{}, errBadCode // not err, which can contain the key
	}
	return settings{u, key}, nil
}

// bans asks CrowdSec for the bans it made itself and the ones an admin added.
// Community blocklists hold thousands of addresses, so those are left out.
func (s settings) bans(ctx context.Context) ([]ban, error) {
	u := s.url.JoinPath("v1", "decisions")
	u.RawQuery = "type=ban&origins=crowdsec,cscli"
	status, body, err := fetch(ctx, http.MethodGet, u, "X-Api-Key", s.key, nil)
	if err != nil {
		return nil, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, errKeyRejected
	default:
		return nil, fmt.Errorf("%s answered with HTTP status %d. Is that CrowdSec's API?", u.Host, status)
	}
	// CrowdSec sends null when there are no bans.
	var decisions []struct {
		Duration string `json:"duration"`
		Origin   string `json:"origin"`
		Scenario string `json:"scenario"`
		Value    string `json:"value"`
	}
	if err := json.Unmarshal(body, &decisions); err != nil {
		return nil, fmt.Errorf("%s didn't answer like CrowdSec's API. For a new connection code, run ./setup.sh --plugin in the crowdsec-for-silo folder", u.Host)
	}
	bans := []ban{}
	for _, d := range decisions {
		left, err := time.ParseDuration(d.Duration)
		if err != nil {
			return nil, errors.New("CrowdSec sent a ban this plugin can't read. The plugin may need an update")
		}
		if left <= 0 {
			continue
		}
		bans = append(bans, ban{d.Value, reason(d.Scenario), d.Origin == "cscli", left})
	}
	sortBans(bans)
	return bans, nil
}

// fetch sends the key in this header, and returns the HTTP status and what came back.
func fetch(ctx context.Context, method string, u *url.URL, header, key string, send io.Reader) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, u.String(), send)
	if err != nil {
		return 0, nil, errBadCode
	}
	req.Header.Set(header, key)
	req.Header.Set("User-Agent", "crowdsec-for-silo-plugin/"+cmp.Or(version, "dev"))
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, nil, unreachable(u, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize+1))
	if err != nil {
		return 0, nil, unreachable(u, err)
	}
	if len(body) > maxResponseSize {
		return 0, nil, errors.New("CrowdSec's ban list is too long to show here")
	}
	return resp.StatusCode, body, nil
}

func unreachable(u *url.URL, err error) error {
	var netErr interface{ Timeout() bool }
	if errors.As(err, &netErr) && netErr.Timeout() {
		return fmt.Errorf("No answer from %s. A firewall may be in the way. To find out, run ./setup.sh --plugin in the crowdsec-for-silo folder", u.Host)
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	return fmt.Errorf("Can't connect to %s (%w). To find out why, run ./setup.sh --plugin in the crowdsec-for-silo folder", u.Host, err)
}

// reason turns a rule name from crowdsec-for-silo into words.
func reason(scenario string) string {
	switch strings.TrimSuffix(strings.TrimPrefix(scenario, "local/"), "-ipv6") {
	case "silo-bf":
		return "Password guessing"
	case "silo-slow-bf":
		return "Slow password guessing"
	}
	return scenario
}
