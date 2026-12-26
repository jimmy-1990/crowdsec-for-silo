package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Shortened answers from cscli v1.8.3.
const bouncersJSON = `[
	{"name":"silo","ip_address":"172.21.0.1","last_pull":%q},
	{"name":"proxy","ip_address":"192.0.2.4","last_pull":"2026-01-02T03:04:05Z"},
	{"name":"proxy@192.0.2.5","ip_address":"192.0.2.5","last_pull":%q},
	{"name":"new","ip_address":"","last_pull":null},
	{"name":"silo-plugin","ip_address":"172.21.0.1","last_pull":null}]`

const alertsJSON = `[
	{"created_at":"2026-01-02T03:00:00Z","scenario":"local/silo-bf","events_count":10,
	 "source":{"scope":"Ip","value":"203.0.113.50"},"decisions":[
		{"duration":"3h55m6s","origin":"crowdsec","scenario":"local/silo-bf","type":"ban","value":"203.0.113.50"},
		{"duration":"-5m","origin":"crowdsec","scenario":"local/silo-bf","type":"ban","value":"203.0.113.51"},
		{"duration":"5m","origin":"crowdsec","scenario":"local/silo-bf","type":"captcha","value":"203.0.113.52"}]},
	{"created_at":"2026-01-02T04:00:00Z","scenario":"manual 'ban' from 'x'","events_count":1,
	 "source":{"scope":"Ip","value":"203.0.113.9"},"decisions":[
		{"duration":"59m59s","origin":"cscli","scenario":"manual 'ban' from 'x'","type":"ban","value":"203.0.113.9"}]}]`

// The lines with 77 and 88 are in the real page too, and must not count.
const metricsText = `# TYPE cs_dockersource_hits_total counter
cs_dockersource_hits_total{acquis_type="silo",datasource_type="docker",source="silo"} %d
cs_node_hits_total{acquis_type="silo",name="local/silo-logs",stage="s01-parse"} 77
cs_node_hits_ok_total{acquis_type="silo",name="local/silo-unread",stage="s01-parse"} 88
cs_node_hits_total{acquis_type="silo",name="local/silo-unread",stage="s01-parse"} 1
cs_node_hits_total{acquis_type="silo",name="local/silo-missed",stage="s02-enrich"} 2e+00
`

// fake is a CrowdSec with a stand-in for cscli that prints files, and writes down changes.
func fake(t *testing.T, lines *int) (*crowdsec, string) {
	t.Helper()
	dir := t.TempDir()
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Format(time.RFC3339)
	write("bouncers", fmt.Sprintf(bouncersJSON, now, now))
	write("alerts", alertsJSON)
	write("decisions", alertsJSON)
	write("allowlists", `[]`)
	write("file", `["192.0.2.1"]`)
	write("cscli", "#!/bin/sh\ncd \""+dir+"\"\n"+`case "$2" in list) cat "$1" ;; *) echo "$*" >> changes; [ ! -e broken ] ;; esac`+"\n")
	write("yq", "#!/bin/sh\nfor last; do :; done\ncat \"$last\"\n")
	metrics := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, metricsText, *lines)
	}))
	t.Cleanup(metrics.Close)
	return &crowdsec{cscli: []string{filepath.Join(dir, "cscli")}, yq: filepath.Join(dir, "yq"),
		allowFile: filepath.Join(dir, "file"), settings: dir, metricsURL: metrics.URL}, dir
}

func TestStatus(t *testing.T) {
	lines := 5
	c, dir := fake(t, &lines)
	write(t, dir, bouncerFile, "on\n")
	s, err := c.status(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if s.Reading.Lines != 5 || s.Reading.Unread != 3 || s.Reading.Last != nil {
		t.Errorf("reading: %+v", s.Reading)
	}
	var got []string
	for _, b := range s.Bouncers {
		got = append(got, fmt.Sprint(b.Name, " ", b.Address, " ", b.Connected))
	}
	if want := "new  false,proxy 192.0.2.5 true,silo 172.21.0.1 true"; strings.Join(got, ",") != want {
		t.Errorf("bouncers: %q, want %q", got, want)
	}
	if len(s.Alerts) != 2 || s.Alerts[0].Address != "203.0.113.9" || s.Alerts[1].Events != 10 {
		t.Errorf("alerts, newest first: %+v", s.Alerts)
	}
	want := []ban{{"203.0.113.50", "local/silo-bf", false, 14106}, {"203.0.113.9", "manual 'ban' from 'x'", true, 3599}}
	if fmt.Sprint(s.Bans) != fmt.Sprint(want) {
		t.Errorf("bans: %+v", s.Bans)
	}
}

func TestWhenLinesWereRead(t *testing.T) {
	lines := 5
	c, _ := fake(t, &lines)
	read := func() *time.Time {
		r, err := c.read(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return r.Last
	}
	if read() != nil || read() != nil {
		t.Error("claims to have seen new lines")
	}
	lines++
	first := read()
	if first == nil || read() != first {
		t.Error("should be when the last new line was seen")
	}
	lines = 0 // CrowdSec restarted
	if read() != first {
		t.Error("a restart isn't a new line")
	}
}

// Anything missing has to be an error, or the page could look as if all is well.
func TestProblems(t *testing.T) {
	remove := func(name string) func(*testing.T, *crowdsec, string) {
		return func(t *testing.T, _ *crowdsec, dir string) {
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, breakIt := range map[string]func(*testing.T, *crowdsec, string){
		"no metrics":   func(_ *testing.T, c *crowdsec, _ string) { c.metricsURL = "http://127.0.0.1:1" },
		"no cscli":     remove("cscli"),
		"no bouncers":  remove("bouncers"),
		"no alerts":    remove("alerts"),
		"no decisions": remove("decisions"),
		"no lists":     remove("allowlists"),
		"not JSON": func(t *testing.T, _ *crowdsec, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "decisions"), []byte("<html>"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			lines := 5
			c, dir := fake(t, &lines)
			breakIt(t, c, dir)
			if _, err := c.status(t.Context()); err == nil {
				t.Error("no error")
			}
		})
	}
}

func TestKey(t *testing.T) {
	var problem error
	handler := newHandler("right", false, func(context.Context) (*status, error) { return &status{}, problem }, nil)
	ask := func(method, path, authorization string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", authorization)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	for authorization, want := range map[string]int{"Bearer right": 200, "Bearer wrong": 401, "Bearer ": 401, "": 401} {
		if got := ask("GET", "/v1/status", authorization).Code; got != want {
			t.Errorf("%q: got %d, want %d", authorization, got, want)
		}
	}
	if got := ask("POST", "/v1/status", "Bearer right").Code; got != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", got)
	}
	if got := ask("GET", "/health", "").Code; got != 200 {
		t.Errorf("health: %d", got)
	}
	if err := json.Unmarshal(ask("GET", "/v1/status", "Bearer right").Body.Bytes(), &status{}); err != nil {
		t.Error(err)
	}
	problem = errors.New("cscli said something private")
	if w := ask("GET", "/v1/status", "Bearer right"); w.Code != http.StatusBadGateway || strings.Contains(w.Body.String(), "private") {
		t.Errorf("problem: %d %s", w.Code, w.Body)
	}
}

// A different cscli could change the database in a way that CrowdSec doesn't know.
func TestSameCrowdSec(t *testing.T) {
	compose, err := os.ReadFile("../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`(?:image|CROWDSEC): (crowdsecurity/crowdsec:\S+)`).FindAllSubmatch(compose, -1)
	if len(found) != 2 || string(found[0][1]) != string(found[1][1]) {
		t.Errorf("docker-compose.yml has to use the same CrowdSec for crowdsec and helper: %q", found)
	}
}
