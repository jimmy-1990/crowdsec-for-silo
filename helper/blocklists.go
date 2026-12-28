package main

import (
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
	"unicode"
)

const (
	listsFile     = "lists.json"        // which blocklists there are
	blocklistFile = "blocklist"         // what they add up to, for bouncer/blocklist.sh
	blockedFile   = "blocklist-applied" // the first line of the one that's blocked now
	failedFile    = "blocklist-failed"  // why the current one couldn't be loaded

	maxLists    = 20
	maxEntries  = 5_000_000 // in all lists together. The firewall needs about 170 MB for a million.
	maxDownload = 128 << 20 // bytes
	refreshTime = 24 * time.Hour
	retryTime   = time.Hour // after a problem
	// How long to wait for a new list before answering the plugin.
	addTime = 6 * time.Second
	// The same for a change that only means adding the lists up again.
	buildTime = 3 * time.Second

	partFiles = "list-*.part" // unfinished ones
)

// blocklist is one that an admin added.
type blocklist struct {
	URL     string     `json:"url"` // or uploaded and the file's name
	Entries int        `json:"entries"`
	Skipped int        `json:"skipped"` // not addresses, or never blocked
	Updated *time.Time `json:"updated"` // the last good download, or missing
	Problem string     `json:"problem"` // why the last download failed. The old list stays.
	Tried   time.Time  `json:"tried"`
}

// uploaded comes before the name of a list that isn't from a link.
const uploaded = "file:"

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
	most   int // entries in all lists together

	files sync.Mutex // for as long as it takes to work with big files. Comes before mu.

	mu    sync.Mutex
	all   []blocklist
	built string // what the current file was made from
	first string // its first line
}

func newBlocklists(folder string, client *http.Client, never func(context.Context) ([]allowed, error)) *blocklists {
	b := &blocklists{folder: folder, client: client, never: never, most: maxEntries, all: []blocklist{}}
	if left, err := filepath.Glob(filepath.Join(folder, partFiles)); err == nil { // from a crash
		for _, path := range left {
			_ = os.Remove(path)
		}
	}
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

func (b *blocklists) download(ctx context.Context, link string) (path string, entries, skipped int, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		return "", 0, 0, err
	}
	req.Header.Set("User-Agent", "crowdsec-for-silo")
	resp, err := b.client.Do(req)
	if err != nil {
		return "", 0, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", 0, 0, refusal(fmt.Sprintf("%s answered with HTTP status %d", resp.Request.URL.Host, resp.StatusCode))
	}
	body := &io.LimitedReader{R: resp.Body, N: maxDownload}
	path, entries, skipped, err = b.store(body)
	if body.N <= 0 { // cut off
		if err == nil {
			_ = os.Remove(path)
		}
		return "", 0, 0, errTooMany
	}
	return path, entries, skipped, err
}

// problemWith says why a download failed.
func problemWith(link string, err error) refusal {
	var known refusal
	var late interface{ Timeout() bool }
	switch {
	case errors.As(err, &known):
		return known
	case errors.Is(err, errTooMany):
		return "That's too much: all lists together can have 5 million entries"
	case errors.Is(err, errNoList) && strings.HasPrefix(link, uploaded):
		return "That file isn't a plain list of IP addresses, with one address or range per line"
	case errors.Is(err, errNoList):
		return "That link doesn't lead to a list of IP addresses. If it's a page about a list, use the link to the list itself, such as the one behind \"Raw\" on GitHub"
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

// store writes a list to a file of its own, and returns its path. The parts of a big one are sorted
// on disk, so that this never needs much memory.
func (b *blocklists) store(r io.Reader) (path string, entries, skipped int, err error) {
	var parts []*os.File
	defer func() {
		for _, f := range parts {
			_ = f.Close()
			_ = os.Remove(f.Name())
		}
	}()
	entries, skipped, err = parseList(r, b.most, func(some []span) error {
		f, err := os.CreateTemp(b.folder, partFiles)
		if err != nil {
			return err
		}
		parts = append(parts, f)
		if err := writeSpans(f, streamOf(some)); err != nil {
			return err
		}
		_, err = f.Seek(0, io.SeekStart)
		return err
	})
	if err != nil {
		return "", 0, 0, err
	}
	all := make([]stream, 0, len(parts))
	for _, f := range parts {
		all = append(all, readSpans(f))
	}
	path, err = b.write("", together(all...))
	return path, entries, skipped, err
}

// write makes a new file, which starts with this text, and returns its path.
func (b *blocklists) write(start string, all stream) (string, error) {
	f, err := os.CreateTemp(b.folder, partFiles)
	if err != nil {
		return "", err
	}
	_, err = f.WriteString(start)
	// The bouncer may run as another user.
	if err = errors.Join(err, writeSpans(f, all), f.Chmod(0o644), f.Close()); err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// refresh downloads one list and keeps the old copy if that fails.
func (b *blocklists) refresh(ctx context.Context, link string) error {
	path, entries, skipped, err := b.download(ctx, link)
	return b.use(link, path, entries, skipped, err)
}

// use puts a new version of a list in place, or notes why there is none.
func (b *blocklists) use(link, path string, entries, skipped int, err error) error {
	if err == nil {
		defer func() { _ = os.Remove(path) }() // if it isn't used
	}
	b.files.Lock()
	defer b.files.Unlock()
	if err == nil {
		err = b.fits(link, path)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	i := slices.IndexFunc(b.all, func(l blocklist) bool { return l.URL == link })
	if i < 0 {
		return refusal("The list was removed in the meantime")
	}
	l := &b.all[i]
	l.Tried = time.Now().UTC()
	if err == nil {
		err = os.Rename(path, filepath.Join(b.folder, l.file()))
	}
	if err != nil {
		problem := problemWith(link, err)
		if !strings.HasPrefix(link, uploaded) { // whoever uploaded that one gets to see it now
			l.Problem = string(problem)
		}
		return errors.Join(problem, b.save())
	}
	updated := l.Tried
	l.Entries, l.Skipped, l.Updated, l.Problem = entries, skipped, &updated, ""
	return b.save()
}

// fits says whether all lists together aren't too big if this one has what's in the file.
func (b *blocklists) fits(link, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	all := slices.DeleteFunc(b.list(), func(l blocklist) bool { return l.URL == link })
	entries := 0
	return b.read(all, func(others []stream) error {
		err := together(append(others, readSpans(f))...).each(func(span) bool {
			entries++
			return entries <= b.most
		})
		if err == nil && entries > b.most {
			err = errTooMany
		}
		return err
	})
}

// read opens these lists for as long as use runs. It leaves out the ones that were never
// downloaded.
func (b *blocklists) read(lists []blocklist, use func([]stream) error) error {
	var all []stream
	for _, l := range lists {
		f, err := os.Open(filepath.Join(b.folder, l.file()))
		if errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		all = append(all, readSpans(f))
	}
	return use(all)
}

func (b *blocklists) save() error {
	text, err := json.Marshal(b.all)
	if err != nil {
		return err
	}
	return replaceFile(filepath.Join(b.folder, listsFile), text)
}

var tooManyLists = refusal(fmt.Sprintf("There can't be more than %d lists", maxLists))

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
		return tooManyLists
	}
	b.all = append(b.all, blocklist{URL: link, Tried: time.Now().UTC()})
	err := b.save()
	b.mu.Unlock()
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() {
		err := b.refresh(context.Background(), link)
		if err == nil {
			b.rebuild()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			return errors.Join(err, b.remove(link))
		}
	case <-time.After(addTime): // the page says that it's still being downloaded
	}
	return nil
}

// upload adds a list from a file, or replaces the one with the same name.
func (b *blocklists) upload(name, text string) error {
	if name == "" || len(name) > 100 || strings.ContainsFunc(name, func(c rune) bool { return !unicode.IsPrint(c) }) {
		return refusal("The file needs a name with up to 100 letters")
	}
	link := uploaded + name
	path, entries, skipped, err := b.store(strings.NewReader(text))
	if err != nil {
		return problemWith(link, err)
	}
	b.mu.Lock()
	added := !slices.ContainsFunc(b.all, func(l blocklist) bool { return l.URL == link })
	if added && len(b.all) >= maxLists {
		b.mu.Unlock()
		_ = os.Remove(path)
		return tooManyLists
	}
	if added {
		b.all = append(b.all, blocklist{URL: link})
	}
	b.mu.Unlock()
	if err := b.use(link, path, entries, skipped, nil); err != nil {
		if added {
			err = errors.Join(err, b.remove(link))
		}
		return err
	}
	b.rebuild()
	return nil
}

func (b *blocklists) remove(link string) error {
	b.files.Lock()
	b.mu.Lock()
	i := slices.IndexFunc(b.all, func(l blocklist) bool { return l.URL == link })
	if i < 0 {
		b.mu.Unlock()
		b.files.Unlock()
		return refusal("That list isn't here anymore")
	}
	err := os.Remove(filepath.Join(b.folder, b.all[i].file()))
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	b.all = slices.Delete(b.all, i, i+1)
	err = errors.Join(err, b.save())
	b.mu.Unlock()
	b.files.Unlock()
	b.rebuild()
	return err
}

// rebuild builds without waiting long, because the plugin doesn't. If it fails, follow tries
// again soon.
func (b *blocklists) rebuild() {
	done := make(chan struct{})
	go func() {
		defer close(done)
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		if err := b.build(ctx); err != nil {
			log.Printf("blocklists: %v", err)
		}
	}()
	select {
	case <-done:
	case <-time.After(buildTime):
	}
}

// build writes what all lists add up to, without anyone who's never banned.
func (b *blocklists) build(ctx context.Context) error {
	b.files.Lock()
	defer b.files.Unlock()
	lists := slices.DeleteFunc(b.list(), func(l blocklist) bool { return l.Updated == nil })
	path := filepath.Join(b.folder, blocklistFile)
	is := func(from, first string) {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.built, b.first = from, first
	}
	if len(lists) == 0 {
		is("", "")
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
	for _, l := range lists {
		from += fmt.Sprint("\n", l.URL, l.Updated.UnixNano())
	}
	b.mu.Lock()
	same := from == b.built
	b.mu.Unlock()
	now := time.Now() // or the bouncer thinks that nobody updates it anymore
	if same && os.Chtimes(path, now, now) == nil {
		return nil
	}
	var holes []span
	for _, a := range never {
		if s, ok := parseSpan(a.Address); ok {
			holes = append(holes, s)
		}
	}
	sum := sha256.Sum256([]byte(from))
	first := "# " + hex.EncodeToString(sum[:])
	if err := b.read(lists, func(all []stream) error {
		made, err := b.write(first+"\n", together(all...).except(merge(holes)))
		if err != nil {
			return err
		}
		return os.Rename(made, path)
	}); err != nil {
		return err
	}
	is(from, first)
	return nil
}

// follow keeps them up to date. It also notices when someone changes the never-ban list
// without the plugin.
func (b *blocklists) follow(ctx context.Context) {
	for _, l := range b.list() {
		if strings.HasPrefix(l.URL, uploaded) {
			continue
		}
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
	now, err := os.ReadFile(filepath.Join(b.folder, blockedFile))
	return err == nil && b.isCurrent(strings.TrimPrefix(strings.TrimSpace(string(now)), "# "))
}

// isCurrent says whether that's the version of the lists as they are now.
func (b *blocklists) isCurrent(version string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.first != "" && "# "+version == b.first
}

// with returns the lists that have this address.
func (b *blocklists) with(a netip.Addr) ([]string, error) {
	found := []string{}
	for _, l := range b.list() {
		if err := b.read([]blocklist{l}, func(all []stream) error {
			return together(all...).each(func(s span) bool {
				if s.from.Compare(a) <= 0 && s.to.Compare(a) >= 0 {
					found = append(found, l.URL)
				}
				return s.to.Compare(a) < 0
			})
		}); err != nil {
			return nil, err
		}
	}
	return found, nil
}
