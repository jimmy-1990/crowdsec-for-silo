// The helper answers the Silo plugin's questions about CrowdSec, and makes the changes it
// asks for if that's turned on. It runs next to CrowdSec, has no access to Docker, and only
// does what is listed in newHandler.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	configFile = "/tmp/config.yaml" // from start.sh
	metricsURL = "http://crowdsec:6060/metrics"
	allowFile  = "/parsers/silo-allowlist.yaml"
	settings   = "/settings"
	// Often enough to say when Silo's log was last read, and cheap: it runs no commands.
	pollEvery = 30 * time.Second
)

// status is what the plugin gets. plugin/helper.go reads it.
type status struct {
	Reading  reading   `json:"reading"`
	Bouncers []bouncer `json:"bouncers"`
	Alerts   []alert   `json:"alerts"`
	Bans     []ban     `json:"bans"`
	Never    []allowed `json:"never"`
	// Why Never isn't complete, or empty.
	NeverProblem string `json:"never_problem"`
	// Missing until CrowdSec has started.
	Limits *limits `json:"limits"`
	// on, off, or empty if it can't be switched.
	Blocking string `json:"blocking"`
	// Whether CrowdSec's central service hears about attacks: on, off, or empty until CrowdSec
	// has started. Missing in helpers before v0.7.0.
	Sharing string `json:"sharing"`
	Changes bool   `json:"changes"`  // whether the plugin can make changes
	CanFind bool   `json:"can_find"` // helpers before v0.5.0 don't know find
	// Missing in helpers before v0.6.0.
	Lists []blocklist `json:"lists"`
	// Helpers before v0.8.0 don't take a blocklist as a file.
	CanUpload bool `json:"can_upload"`
	// Whether the bouncer on this machine blocks them, as they are now.
	ListsBlocked bool `json:"lists_blocked"`
	// Helpers before v0.7.0 don't know which ports are open.
	CanPorts bool `json:"can_ports"`
	// Null if the bouncer on this machine isn't running.
	Ports []port `json:"ports"`
	// What's set up wrong. Missing in helpers before v0.8.0.
	Problems []problem `json:"problems"`
	// Whether CrowdSec's container looked for problems in the last few minutes.
	Checked bool `json:"checked"`
	// Whom the firewalls turned away, the latest first. Missing in helpers before v0.10.0.
	Turned []turned `json:"turned"`
}

func newHandler(key string, changes bool, getStatus func(context.Context) (*status, error), makeChange func(context.Context, change) error, find func(context.Context, string) (*visitor, error), lookup func(context.Context, string) (*found, error), upload func(string, string) error) http.Handler {
	want := sha256.Sum256([]byte(key))
	withKey := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			got := sha256.Sum256([]byte(token))
			if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
				http.Error(w, "wrong key", http.StatusUnauthorized)
				return
			}
			next(w, r)
		}
	}
	noCrowdSec := func(w http.ResponseWriter, err error) {
		log.Print(err)
		http.Error(w, "CrowdSec isn't answering", http.StatusBadGateway)
	}
	failed := func(w http.ResponseWriter, err error) {
		var problem refusal
		if errors.As(err, &problem) {
			http.Error(w, string(problem), http.StatusUnprocessableEntity)
			return
		}
		noCrowdSec(w, err)
	}
	// Reads what the plugin sent, or answers that it can't.
	accept := func(w http.ResponseWriter, r *http.Request, most int64, to any) bool {
		if !changes {
			http.Error(w, "changes are off", http.StatusForbidden)
			return false
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, most)).Decode(to); err != nil {
			http.Error(w, "not a change", http.StatusBadRequest)
			return false
		}
		return true
	}
	answer := func(w http.ResponseWriter, what any) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(what); err != nil {
			log.Print(err)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("GET /v1/status", withKey(func(w http.ResponseWriter, r *http.Request) {
		s, err := getStatus(r.Context())
		if err != nil {
			noCrowdSec(w, err)
			return
		}
		s.Changes, s.CanFind, s.CanUpload = changes, true, true
		answer(w, s)
	}))
	mux.HandleFunc("POST /v1/change", withKey(func(w http.ResponseWriter, r *http.Request) {
		var c change
		if !accept(w, r, 4<<10, &c) {
			return
		}
		if err := makeChange(r.Context(), c); err != nil {
			failed(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.HandleFunc("POST /v1/find", withKey(func(w http.ResponseWriter, r *http.Request) {
		var want struct {
			Request string `json:"request"`
		}
		if !accept(w, r, 4<<10, &want) {
			return
		}
		v, err := find(r.Context(), want.Request)
		if err != nil {
			failed(w, err)
			return
		}
		answer(w, v)
	}))
	mux.HandleFunc("POST /v1/lookup", withKey(func(w http.ResponseWriter, r *http.Request) {
		var want struct {
			Address string `json:"address"`
		}
		if !accept(w, r, 4<<10, &want) {
			return
		}
		f, err := lookup(r.Context(), want.Address)
		if err != nil {
			failed(w, err)
			return
		}
		answer(w, f)
	}))
	mux.HandleFunc("POST /v1/upload", withKey(func(w http.ResponseWriter, r *http.Request) {
		var file struct {
			Name string `json:"name"`
			Text string `json:"text"`
		}
		if !accept(w, r, 8<<20, &file) { // Silo takes about 4 MB, and JSON can make it longer
			return
		}
		if err := upload(file.Name, file.Text); err != nil {
			failed(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	return mux
}

func main() {
	if len(os.Args) == 2 {
		switch os.Args[1] {
		case "lists":
			serveLists()
		case "relay":
			serveRelay()
		}
	}
	key := os.Getenv("PLUGIN_KEY")
	if key == "" {
		log.Fatal("PLUGIN_KEY is empty. Run ./setup.sh --plugin")
	}
	c := &crowdsec{cscli: []string{"cscli", "-c", configFile}, yq: "yq", allowFile: allowFile, settings: settings, metricsURL: metricsURL}
	c.blocklists = newBlocklists(settings, publicClient(), c.never)
	go func() {
		for {
			c.blocklists.follow(context.Background())
			if err := c.shareProxies(context.Background()); err != nil {
				log.Print(err)
			}
			if err := c.keepTurned(); err != nil {
				log.Print(err)
			}
			time.Sleep(time.Minute)
		}
	}()
	go func() {
		for {
			_, _ = c.read(context.Background()) // an error shows up when someone asks
			time.Sleep(pollEvery)
		}
	}()
	server := &http.Server{
		Addr:              ":8080",
		Handler:           newHandler(key, os.Getenv("PLUGIN_CHANGES") == "yes", c.status, c.change, c.find, c.lookup, c.upload),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	log.Fatal(server.ListenAndServe())
}
