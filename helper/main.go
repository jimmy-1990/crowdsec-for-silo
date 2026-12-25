// The helper answers the Silo plugin's questions about CrowdSec. It runs next to CrowdSec,
// has no access to Docker, and only does what is listed in newHandler.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	configFile = "/tmp/config.yaml" // from start.sh
	metricsURL = "http://crowdsec:6060/metrics"
	// Often enough to say when Silo's log was last read, and cheap: it runs no commands.
	pollEvery = 30 * time.Second
)

// status is what the plugin gets. plugin/helper.go reads it.
type status struct {
	Reading  reading   `json:"reading"`
	Bouncers []bouncer `json:"bouncers"`
	Alerts   []alert   `json:"alerts"`
	Bans     []ban     `json:"bans"`
}

func newHandler(key string, getStatus func(context.Context) (*status, error)) http.Handler {
	want := sha256.Sum256([]byte(key))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		got := sha256.Sum256([]byte(token))
		if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			http.Error(w, "wrong key", http.StatusUnauthorized)
			return
		}
		s, err := getStatus(r.Context())
		if err != nil {
			log.Print(err)
			http.Error(w, "CrowdSec isn't answering", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(s); err != nil {
			log.Print(err)
		}
	})
	return mux
}

func main() {
	key := os.Getenv("PLUGIN_KEY")
	if key == "" {
		log.Fatal("PLUGIN_KEY is empty. Run ./setup.sh --plugin")
	}
	c := &crowdsec{cscli: []string{"cscli", "-c", configFile}, metricsURL: metricsURL}
	go func() {
		for {
			_, _ = c.read(context.Background()) // an error shows up when someone asks
			time.Sleep(pollEvery)
		}
	}()
	server := &http.Server{
		Addr:              ":8080",
		Handler:           newHandler(key, c.status),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	log.Fatal(server.ListenAndServe())
}
