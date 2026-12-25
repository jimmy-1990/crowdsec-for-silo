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
	"slices"
	"strings"
	"time"
)

const (
	requestTimeout  = 5 * time.Second
	maxResponseSize = 8 << 20
)

// httpClient ignores proxy settings and redirects, so the key only ever goes to
// the address the admin entered.
var httpClient = &http.Client{
	Timeout:       requestTimeout,
	Transport:     &http.Transport{IdleConnTimeout: 30 * time.Second},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

var errKeyRejected = errors.New("CrowdSec rejected the API key. To get a new one, run this in the crowdsec-for-silo folder, then ./setup.sh --plugin: docker compose exec crowdsec cscli bouncers delete silo-plugin")

type settings struct {
	URL    string
	APIKey string
}

type ban struct {
	Address string
	Reason  string
	Manual  bool
	Left    time.Duration
}

// parseURL returns the address to use, or an error that tells the admin what to change.
func parseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("Enter an address such as http://172.17.0.1:8081")
	}
	return u, nil
}

// bans asks CrowdSec for the bans it made itself and the ones an admin added.
// Community blocklists hold thousands of addresses, so those are left out.
func (s settings) bans(ctx context.Context) ([]ban, error) {
	u, err := parseURL(s.URL)
	if err != nil {
		return nil, err
	}
	u = u.JoinPath("v1", "decisions")
	u.RawQuery = "type=ban&origins=crowdsec,cscli"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errors.New("Enter an address such as http://172.17.0.1:8081")
	}
	req.Header.Set("X-Api-Key", s.APIKey)
	req.Header.Set("User-Agent", "crowdsec-for-silo-plugin/"+cmp.Or(version, "dev"))
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, unreachable(u, err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, errKeyRejected
	default:
		return nil, fmt.Errorf("%s answered with HTTP status %d. Is that CrowdSec's API?", u.Host, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize+1))
	if err != nil {
		return nil, unreachable(u, err)
	}
	if len(body) > maxResponseSize {
		return nil, errors.New("CrowdSec's ban list is too long to show here")
	}
	// CrowdSec sends null when there are no bans.
	var decisions []struct {
		Duration string `json:"duration"`
		Origin   string `json:"origin"`
		Scenario string `json:"scenario"`
		Value    string `json:"value"`
	}
	if err := json.Unmarshal(body, &decisions); err != nil {
		return nil, fmt.Errorf("%s didn't answer like CrowdSec's API. Check the address", u.Host)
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
	// Bans from the same rule last equally long, so this puts the newest first.
	slices.SortStableFunc(bans, func(a, b ban) int { return cmp.Compare(b.Left, a.Left) })
	return bans, nil
}

func unreachable(u *url.URL, err error) error {
	var netErr interface{ Timeout() bool }
	if errors.As(err, &netErr) && netErr.Timeout() {
		return fmt.Errorf("No answer from %s. Check the address, and that a firewall isn't in the way", u.Host)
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
