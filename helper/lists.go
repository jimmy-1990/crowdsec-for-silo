package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// "helper lists" gives the finished blocklist to reverse proxies on other machines, and takes from
// them whom they turned away, see blocked.go. It runs in a container of its own, because other
// machines can reach it: it has no access to CrowdSec, and it only shares a folder with the helper.
const (
	proxiesFile = "proxies"       // the names of the proxies that may have it, from the helper
	askedFile   = "proxies-asked" // what each of them blocks, for the helper
	offFile     = "proxies-off"   // the names of those that shouldn't block it, from the helper

	proxyPrefix = "proxy-" // setup.sh puts it before the proxy's address

	// They ask every minute.
	askedFor = 5 * time.Minute
	// Nobody updates it anymore if it's older. bouncer/start.sh uses the same limit.
	listFor = 48 * time.Hour
)

// asked is what a proxy said when it last asked.
type asked struct {
	Blocked string    `json:"blocked"` // the version in its firewall
	At      time.Time `json:"at"`
}

// proxyKey is the key that setup.sh makes for a proxy.
func proxyKey(key, name string) string {
	sum := sha256.Sum256([]byte(key + " proxy " + strings.TrimPrefix(name, proxyPrefix)))
	return hex.EncodeToString(sum[:])
}

// firstLine is what a version of the finished blocklist starts with.
var firstLine = regexp.MustCompile(`^# ([0-9a-f]{64})\n`)

func newListsHandler(folder, key string) http.Handler {
	var mu sync.Mutex
	latest := map[string]asked{}
	if text, err := os.ReadFile(filepath.Join(folder, askedFile)); err == nil {
		if err := json.Unmarshal(text, &latest); err != nil {
			log.Printf("%s: %v", askedFile, err)
		}
	}
	note := func(name, blocked string) {
		if len(blocked) > 64 {
			blocked = ""
		}
		mu.Lock()
		defer mu.Unlock()
		latest[name] = asked{blocked, time.Now().UTC()}
		text, err := json.Marshal(latest)
		if err == nil {
			err = replaceFile(filepath.Join(folder, askedFile), text)
		}
		if err != nil {
			log.Print(err)
		}
	}
	kept, err := readTurned(folder)
	if err != nil {
		log.Printf("%s: %v", keptProxies, err)
	}
	// proxy returns the name of the one that asks, or answers the request.
	proxy := func(w http.ResponseWriter, r *http.Request) string {
		names, err := os.ReadFile(filepath.Join(folder, proxiesFile))
		if errors.Is(err, os.ErrNotExist) { // the plugin isn't used
			w.WriteHeader(http.StatusNoContent)
			return ""
		} else if err != nil {
			log.Print(err)
			http.Error(w, "the proxies can't be read", http.StatusInternalServerError)
			return ""
		}
		token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		who := ""
		for name := range strings.FieldsSeq(string(names)) {
			if subtle.ConstantTimeCompare([]byte(proxyKey(key, name)), []byte(token)) == 1 {
				who = name
			}
		}
		if who == "" {
			http.Error(w, "wrong key", http.StatusUnauthorized)
		}
		return who
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /blocked", func(w http.ResponseWriter, r *http.Request) {
		who := proxy(w, r)
		if who == "" {
			return
		}
		text, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10)) // 1000 lines need less than half
		if err != nil {
			http.Error(w, "that's too much", http.StatusRequestEntityTooLarge)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		now := time.Now().UTC()
		kept[who] = turnedAt{now, addTurned(kept[who].All, string(text), now)}
		maps.DeleteFunc(kept, func(_ string, p turnedAt) bool { return now.Sub(p.At) > turnedFor })
		if err := writeJSON(filepath.Join(folder, keptProxies), kept); err != nil {
			log.Print(err)
			http.Error(w, "it can't be kept", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /blocklist", func(w http.ResponseWriter, r *http.Request) {
		who := proxy(w, r)
		if who == "" {
			return
		}
		failed := func(err error) {
			log.Print(err)
			http.Error(w, "the list can't be read", http.StatusInternalServerError)
		}
		note(who, r.Header.Get("Blocked"))
		off, err := os.ReadFile(filepath.Join(folder, offFile))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			failed(err)
			return
		}
		if slices.Contains(strings.Fields(string(off)), who) {
			w.WriteHeader(http.StatusNoContent) // then it also removes what it has
			return
		}
		f, err := os.Open(filepath.Join(folder, blocklistFile))
		if errors.Is(err, os.ErrNotExist) {
			w.WriteHeader(http.StatusNoContent)
			return
		} else if err != nil {
			failed(err)
			return
		}
		defer func() { _ = f.Close() }()
		info, err := f.Stat()
		if err != nil {
			failed(err)
			return
		}
		if time.Since(info.ModTime()) > listFor {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		start := make([]byte, 67)
		if _, err := io.ReadFull(f, start); err != nil {
			failed(err)
			return
		}
		version := firstLine.FindSubmatch(start)
		if version == nil {
			failed(errors.New("the blocklist doesn't start with its version"))
			return
		}
		// With this, a proxy that already has it gets a short answer.
		w.Header().Set("ETag", `"`+string(version[1])+`"`)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		http.ServeContent(w, r, "", time.Time{}, f)
	})
	return mux
}

func serveLists() {
	key := os.Getenv("BOUNCER_KEY")
	if key == "" {
		log.Fatal("BOUNCER_KEY is empty. Run ./setup.sh")
	}
	server := &http.Server{
		Addr:              ":8080",
		Handler:           newListsHandler(settings, key),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Minute, // a big list over a slow VPN
		MaxHeaderBytes:    16 << 10,
	}
	log.Fatal(server.ListenAndServe())
}

// getsLists says whether it's a proxy from setup.sh, so that it can have the lists.
func (b bouncer) getsLists() bool {
	return b.own && strings.HasPrefix(b.Name, proxyPrefix) && !strings.ContainsAny(b.Name, " \t\r\n")
}

// setProxyLists chooses whether a proxy blocks the lists. It gets the bans either way.
func (c *crowdsec) setProxyLists(ctx context.Context, name string, on bool) error {
	all, err := c.bouncers(ctx)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(all, func(b bouncer) bool { return b.Name == name && b.getsLists() }) {
		return refusal(fmt.Sprintf("%q isn't a proxy that can get the blocklists", name))
	}
	return c.turnLists(name, on)
}

func (c *crowdsec) turnLists(name string, on bool) error {
	off := strings.Fields(c.setting(offFile))
	if slices.Contains(off, name) != on {
		return nil
	}
	if on {
		off = slices.DeleteFunc(off, func(n string) bool { return n == name })
	} else {
		off = append(off, name)
	}
	return c.set(offFile, strings.Join(off, "\n")+"\n")
}

// shareProxies tells the container above which proxies may have the lists. A key that was
// removed from CrowdSec doesn't work there either. They also need this without any lists, to say
// whom they turned away.
func (c *crowdsec) shareProxies(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	all, err := c.bouncers(ctx)
	if err != nil {
		return err
	}
	var names strings.Builder
	for _, b := range all {
		if b.getsLists() {
			names.WriteString(b.Name + "\n")
		}
	}
	if old, err := os.ReadFile(filepath.Join(c.settings, proxiesFile)); err == nil && string(old) == names.String() {
		return nil
	}
	return replaceFile(filepath.Join(c.settings, proxiesFile), []byte(names.String()))
}

// proxyLists says for each connected proxy whether it blocks the lists.
func (c *crowdsec) proxyLists(all []bouncer) {
	latest := map[string]asked{}
	_ = json.Unmarshal([]byte(c.setting(askedFile)), &latest) // missing until one asks
	off := strings.Fields(c.setting(offFile))
	for i, b := range all {
		if b.Name == ourBouncer || !b.Connected {
			continue
		}
		all[i].CanSwitch = b.getsLists()
		last, ok := latest[b.Name]
		ok = ok && time.Since(last.At) <= askedFor
		switch {
		case slices.Contains(off, b.Name) && ok && last.Blocked != "":
			all[i].Lists = "ending"
		case slices.Contains(off, b.Name):
			all[i].Lists = "off"
		case !ok:
			all[i].Lists = "none"
		case c.blocklists.isCurrent(last.Blocked):
			all[i].Lists = "new"
		default:
			all[i].Lists = "old"
		}
	}
}
