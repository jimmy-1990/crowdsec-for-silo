package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	listsFile     = "lists.json"        // which blocklists there are
	blocklistFile = "blocklist"         // what they add up to, for bouncer/blocklist.sh
	blockedFile   = "blocklist-applied" // the first line of the one that's blocked now

	maxLists    = 20
	maxEntries  = 500_000  // in all lists together. More would take long to load.
	maxDownload = 32 << 20 // bytes
	refreshTime = 24 * time.Hour
	retryTime   = time.Hour // after a problem
	// How long to wait for a new list before answering the plugin.
	addTime = 6 * time.Second
)

// blocklist is one that an admin added.
type blocklist struct {
	URL     string     `json:"url"`
	Entries int        `json:"entries"`
	Skipped int        `json:"skipped"` // not addresses, or never blocked
	Updated *time.Time `json:"updated"` // the last good download, or missing
	Problem string     `json:"problem"` // why the last download failed. The old list stays.
	Tried   time.Time  `json:"tried"`
}

// file has the list's entries, as writeSpans writes them.
func (b blocklist) file() string {
	sum := sha256.Sum256([]byte(b.URL))
	return "list-" + hex.EncodeToString(sum[:8])
}

// blocklists downloads them and adds them up. They don't go through CrowdSec, see
// bouncer/blocklist.sh.
type blocklists struct {
	folder string
	client *http.Client
	never  func(context.Context) ([]allowed, error)

	mu    sync.Mutex
	all   []blocklist
	built string // what the current file was made from
	first string // its first line
}

func newBlocklists(folder string, client *http.Client, never func(context.Context) ([]allowed, error)) *blocklists {
	b := &blocklists{folder: folder, client: client, never: never, all: []blocklist{}}
	if text, err := os.ReadFile(filepath.Join(folder, listsFile)); err == nil {
		if err := json.Unmarshal(text, &b.all); err != nil {
			log.Printf("%s: %v", listsFile, err)
		}
	}
	return b
}

// publicClient can't be used to look around on the local network, whatever the link says or
// redirects to: it checks the address that it's really about to connect to.
func publicClient() *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		to, err := netip.ParseAddrPort(address)
		if err != nil || contains(notPublic, to.Addr().Unmap()) {
			return refusal("That link leads to a private address. Only lists on the internet work")
		}
		return nil
	}}
	return &http.Client{
		Transport: &http.Transport{DialContext: dialer.DialContext, TLSHandshakeTimeout: 10 * time.Second, DisableKeepAlives: true},
		Timeout:   2 * time.Minute,
		CheckRedirect: func(to *http.Request, before []*http.Request) error {
			if to.URL.Scheme != "https" || len(before) > 5 {
				return refusal("That link redirects to one that isn't https, or too often")
			}
			return nil
		},
	}
}

func checkLink(text string) error {
	u, err := url.Parse(text)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || len(text) > 2000 {
		return refusal("A blocklist needs a link that starts with https://")
	}
	return nil
}

func (b *blocklists) download(ctx context.Context, link string) (all []span, entries, skipped int, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		return nil, 0, 0, err
	}
	req.Header.Set("User-Agent", "crowdsec-for-silo")
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, 0, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, 0, refusal(fmt.Sprintf("%s answered with HTTP status %d", resp.Request.URL.Host, resp.StatusCode))
	}
	body := &io.LimitedReader{R: resp.Body, N: maxDownload}
	all, entries, skipped, err = parseList(body, maxEntries)
	if body.N <= 0 { // cut off
		err = errTooMany
	}
	return all, entries, skipped, err
}

// problemWith says why a download failed.
func problemWith(link string, err error) refusal {
	var known refusal
	var late interface{ Timeout() bool }
	switch {
	case errors.As(err, &known):
		return known
	case errors.Is(err, errTooMany):
		return "That's too much: all lists together can have 500,000 entries"
	case errors.As(err, &late) && late.Timeout():
		return "The download took too long"
	}
	var failed *url.Error
	if errors.As(err, &failed) {
		err = failed.Err // without the link, which can have a key in it
	}
	log.Printf("blocklist: %v", err)
	host := "The other side"
	if u, err := url.Parse(link); err == nil {
		host = u.Host
	}
	return refusal(host + " can't be reached, or the download broke off")
}

// refresh downloads one list and keeps the old copy if that fails.
func (b *blocklists) refresh(ctx context.Context, link string) error {
	all, entries, skipped, err := b.download(ctx, link)
	b.mu.Lock()
	defer b.mu.Unlock()
	i := slices.IndexFunc(b.all, func(l blocklist) bool { return l.URL == link })
	if i < 0 {
		return refusal("The list was removed in the meantime")
	}
	l := &b.all[i]
	l.Tried = time.Now().UTC()
	if err == nil {
		err = b.fits(link, all)
	}
	if err == nil {
		var text bytes.Buffer
		if err = writeSpans(&text, all); err == nil {
			err = replaceFile(filepath.Join(b.folder, l.file()), text.Bytes())
		}
	}
	if err != nil {
		problem := problemWith(link, err)
		l.Problem = string(problem)
		return errors.Join(problem, b.save())
	}
	updated := l.Tried
	l.Entries, l.Skipped, l.Updated, l.Problem = entries, skipped, &updated, ""
	return b.save()
}

func (b *blocklists) fits(link string, all []span) error {
	sum := slices.Clone(all)
	for _, l := range b.all {
		if l.URL != link {
			more, err := b.read(l)
			if err != nil {
				return err
			}
			sum = append(sum, more...)
		}
	}
	if len(merge(sum)) > maxEntries {
		return errTooMany
	}
	return nil
}

// read returns nothing for a list that was never downloaded.
func (b *blocklists) read(l blocklist) ([]span, error) {
	file, err := os.Open(filepath.Join(b.folder, l.file()))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	return readSpans(file)
}

func (b *blocklists) save() error {
	text, err := json.Marshal(b.all)
	if err != nil {
		return err
	}
	return replaceFile(filepath.Join(b.folder, listsFile), text)
}

// add returns once the list was downloaded. If that takes long, it goes on without waiting.
func (b *blocklists) add(ctx context.Context, link string) error {
	if err := checkLink(link); err != nil {
		return err
	}
	b.mu.Lock()
	switch {
	case slices.ContainsFunc(b.all, func(l blocklist) bool { return l.URL == link }):
		b.mu.Unlock()
		return refusal("That list is already here")
	case len(b.all) >= maxLists:
		b.mu.Unlock()
		return refusal(fmt.Sprintf("There can't be more than %d lists", maxLists))
	}
	b.all = append(b.all, blocklist{URL: link, Tried: time.Now().UTC()})
	err := b.save()
	b.mu.Unlock()
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- b.refresh(context.Background(), link) }()
	select {
	case err := <-done:
		if err != nil {
			return errors.Join(err, b.remove(ctx, link))
		}
		if err := b.build(ctx); err != nil { // the list is here, and follow tries again soon
			log.Printf("blocklists: %v", err)
		}
		return nil
	case <-time.After(addTime):
		return nil // the page says that it's still being downloaded
	}
}

func (b *blocklists) remove(ctx context.Context, link string) error {
	b.mu.Lock()
	i := slices.IndexFunc(b.all, func(l blocklist) bool { return l.URL == link })
	if i < 0 {
		b.mu.Unlock()
		return refusal("That list isn't here anymore")
	}
	err := os.Remove(filepath.Join(b.folder, b.all[i].file()))
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	b.all = slices.Delete(b.all, i, i+1)
	err = errors.Join(err, b.save())
	b.mu.Unlock()
	return errors.Join(err, b.build(ctx))
}

// build writes what all lists add up to, without anyone who's never banned.
func (b *blocklists) build(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	path := filepath.Join(b.folder, blocklistFile)
	if !slices.ContainsFunc(b.all, func(l blocklist) bool { return l.Updated != nil }) {
		b.built, b.first = "", ""
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	never, err := b.never(ctx)
	if err != nil { // better the old one than blocking someone who's never banned
		return err
	}
	from := fmt.Sprint(never)
	for _, l := range b.all {
		if l.Updated != nil {
			from += fmt.Sprint("\n", l.URL, l.Updated.UnixNano())
		}
	}
	now := time.Now() // or the bouncer thinks that nobody updates it anymore
	if from == b.built && os.Chtimes(path, now, now) == nil {
		return nil
	}
	var all, holes []span
	for _, l := range b.all {
		more, err := b.read(l)
		if err != nil {
			return err
		}
		all = append(all, more...)
	}
	for _, a := range never {
		if s, ok := parseSpan(a.Address); ok {
			holes = append(holes, s)
		}
	}
	sum := sha256.Sum256([]byte(from))
	first := "# " + hex.EncodeToString(sum[:])
	text := bytes.NewBufferString(first + "\n")
	if err := writeSpans(text, without(merge(all), merge(holes))); err != nil {
		return err
	}
	if err := replaceFile(path, text.Bytes()); err != nil {
		return err
	}
	b.built, b.first = from, first
	return nil
}

// follow keeps them up to date. It also notices when someone changes the never-ban list
// without the plugin.
func (b *blocklists) follow(ctx context.Context) {
	for _, l := range b.list() {
		wait := refreshTime
		if l.Problem != "" || l.Updated == nil {
			wait = retryTime
		}
		if time.Since(l.Tried) > wait {
			_ = b.refresh(ctx, l.URL) // the page shows why it failed
		}
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := b.build(ctx); err != nil {
		log.Printf("blocklists: %v", err)
	}
}

func (b *blocklists) list() []blocklist {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.all)
}

// blocked says whether the bouncer uses the lists as they are now.
func (b *blocklists) blocked() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now, err := os.ReadFile(filepath.Join(b.folder, blockedFile))
	return err == nil && b.first != "" && strings.TrimSpace(string(now)) == b.first
}

// with returns the lists that have this address.
func (b *blocklists) with(a netip.Addr) ([]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	found := []string{}
	for _, l := range b.all {
		all, err := b.read(l)
		if err != nil {
			return nil, err
		}
		if contains(all, a) {
			found = append(found, l.URL)
		}
	}
	return found, nil
}
