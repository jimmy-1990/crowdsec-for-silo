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
	Changes  bool   `json:"changes"` // whether the plugin can make changes
}

func newHandler(key string, changes bool, getStatus func(context.Context) (*status, error), makeChange func(context.Context, change) error) http.Handler {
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
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("GET /v1/status", withKey(func(w http.ResponseWriter, r *http.Request) {
		s, err := getStatus(r.Context())
		if err != nil {
			noCrowdSec(w, err)
			return
		}
		s.Changes = changes
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(s); err != nil {
			log.Print(err)
		}
	}))
	mux.HandleFunc("POST /v1/change", withKey(func(w http.ResponseWriter, r *http.Request) {
		if !changes {
			http.Error(w, "changes are off", http.StatusForbidden)
			return
		}
		var c change
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&c); err != nil {
			http.Error(w, "not a change", http.StatusBadRequest)
			return
		}
		var problem refusal
		switch err := makeChange(r.Context(), c); {
		case errors.As(err, &problem):
			http.Error(w, string(problem), http.StatusUnprocessableEntity)
		case err != nil:
			noCrowdSec(w, err)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	return mux
}

func main() {
	key := os.Getenv("PLUGIN_KEY")
	if key == "" {
		log.Fatal("PLUGIN_KEY is empty. Run ./setup.sh --plugin")
	}
	c := &crowdsec{cscli: []string{"cscli", "-c", configFile}, yq: "yq", allowFile: allowFile, settings: settings, metricsURL: metricsURL}
	go func() {
		for {
			_, _ = c.read(context.Background()) // an error shows up when someone asks
			time.Sleep(pollEvery)
		}
	}()
	server := &http.Server{
		Addr:              ":8080",
		Handler:           newHandler(key, os.Getenv("PLUGIN_CHANGES") == "yes", c.status, c.change),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	log.Fatal(server.ListenAndServe())
}
