package main

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestParseList(t *testing.T) {
	const text = "\ufeff# comment\r\n203.0.113.9\r\n203.0.113.8 # same block\n\n203.0.113.10\t7\n198.51.100.0/24 ; SBL1\n" +
		"\"192.0.2.4\",80,x\n203.0.114.1-203.0.114.9\n2a00:1450::7\n2a00:1450:0:1::/64\nip,port\n10.1.2.3\n192.168.0.0/16\n0.0.0.0/0\n" +
		"203.0.113.11:80\n::/0\nfe80::1\n100.64.1.1\n9.0.0.0-11.0.0.0\n203.0.113.9-203.0.113.1\n172.15.255.255-172.16.0.5\n"
	var all []span
	keep := func(some []span) error {
		all = append(all, some...)
		return nil
	}
	entries, skipped, err := parseList(strings.NewReader(text), 100, keep)
	if err != nil {
		t.Fatal(err)
	}
	const want = "[172.15.255.255 192.0.2.4 198.51.100.0-198.51.100.255 203.0.113.8-203.0.113.10 203.0.114.1-203.0.114.9 2a00:1450::-2a00:1450:0:1:ffff:ffff:ffff:ffff]"
	if fmt.Sprint(all) != want || entries != 9 || skipped != 10 {
		t.Errorf("%d entries, %d skipped\ngot  %v\nwant %s", entries, skipped, all, want)
	}
	for _, bad := range []string{"", "# nothing\n", "<!doctype html>\n<p>203.0.113.9</p>\n", "10.0.0.1\n", "a\nb\n203.0.113.9\n", strings.Repeat("x", 100_000)} {
		if _, _, err := parseList(strings.NewReader(bad), 100, keep); !errors.Is(err, errNoList) {
			t.Errorf("%.20q: %v", bad, err)
		}
	}
	if _, _, err := parseList(strings.NewReader("203.0.113.9\n203.0.113.10\n"), 1, keep); !errors.Is(err, errTooMany) {
		t.Errorf("too many: %v", err)
	}
}

// Compares with the slow way: every address by itself.
func TestSpans(t *testing.T) {
	address := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}) }
	random := rand.New(rand.NewPCG(1, 2))
	pick := func() ([]span, [256]bool) {
		var all []span
		var has [256]bool
		for range random.IntN(12) {
			from := random.IntN(256)
			to := min(255, from+random.IntN(20))
			all = append(all, span{address(from), address(to)})
			for i := from; i <= to; i++ {
				has[i] = true
			}
		}
		return merge(all), has
	}
	for range 5000 {
		all, in := pick()
		holes, out := pick()
		left := without(slices.Clone(all), holes)
		for i := range 256 {
			if contains(all, address(i)) != in[i] || contains(left, address(i)) != (in[i] && !out[i]) {
				t.Fatalf("%v without %v is %v, wrong at %d", all, holes, left, i)
			}
		}
		if !slices.Equal(merge(slices.Clone(left)), left) {
			t.Fatalf("not merged: %v", left)
		}

		// The same with streams, from two lists. Reading what was written has to change nothing.
		more, _ := pick()
		one := merge(append(slices.Clone(all), more...))
		var text strings.Builder
		if err := writeSpans(&text, together(streamOf(all), streamOf(nil), streamOf(more)).except(holes)); err != nil {
			t.Fatal(err)
		}
		var got []span
		if err := readSpans(strings.NewReader(text.String())).each(func(s span) bool {
			got = append(got, s)
			return true
		}); err != nil || !slices.Equal(got, without(one, holes)) {
			t.Fatalf("%v and %v without %v is %v as a stream, %v", all, more, holes, got, err)
		}
	}
}

// site serves the lists that are in it, over https.
func site(t *testing.T, c *crowdsec, lists map[string]string) string {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		text, ok := lists[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
		}
		_, _ = w.Write([]byte(text))
	}))
	t.Cleanup(server.Close)
	c.blocklists.client = server.Client()
	return server.URL
}

func TestBlocklists(t *testing.T) {
	lines := 5
	c, dir := fake(t, &lines)
	write(t, dir, "allowlists", listsJSON) // 203.0.113.7, 198.51.100.0/24, 2001:db8:5::/48
	lists := map[string]string{"/a": "203.0.113.0/28\n198.51.100.0/23\n", "/b": "203.0.113.200\n2001:db8:5:1::/64\n2a00:1450::1\n"}
	from := site(t, c, lists)
	change := func(action, path string) error {
		return c.change(t.Context(), change{Action: action, URL: from + path})
	}
	blocks := func(want ...string) {
		t.Helper()
		first, rest, _ := strings.Cut(c.setting(blocklistFile), "\n")
		if strings.TrimSpace(rest) != strings.Join(want, "\n") || len(want) > 0 && !strings.HasPrefix(first, "# ") {
			t.Errorf("blocks %q, %q, want %q", first, rest, want)
		}
	}
	if err := errors.Join(change("list", "/a"), change("list", "/b")); err != nil {
		t.Fatal(err)
	}
	a := []string{"198.51.101.0-198.51.101.255", "203.0.113.0-203.0.113.6", "203.0.113.8-203.0.113.15"}
	both := append(slices.Clone(a), "203.0.113.200", "2a00:1450::-2a00:1450::ffff:ffff:ffff:ffff")
	blocks(both...)
	s, err := c.status(t.Context())
	if err != nil || len(s.Lists) != 2 || s.Lists[1].Entries != 3 || s.Lists[1].Updated == nil || s.ListsBlocked {
		t.Fatalf("status: %+v, %v", s, err)
	}
	first, _, _ := strings.Cut(c.setting(blocklistFile), "\n")
	write(t, dir, blockedFile, first+"\n")
	if !c.blocklists.blocked() {
		t.Error("doesn't notice that they're blocked")
	}

	// Someone gets on the never-ban list without the plugin. That's a change for the bouncer.
	write(t, dir, "file", `["203.0.113.200"]`)
	c.blocklists.follow(t.Context())
	blocks(append(slices.Clone(a), both[4])...)
	if c.blocklists.blocked() {
		t.Error("the bouncer can't have that yet")
	}

	// The file stays, but looks new.
	old := time.Now().Add(-24 * time.Hour)
	if err := os.Chtimes(filepath.Join(dir, blocklistFile), old, old); err != nil {
		t.Fatal(err)
	}
	c.blocklists.follow(t.Context())
	if info, err := os.Stat(filepath.Join(dir, blocklistFile)); err != nil || time.Since(info.ModTime()) > time.Hour {
		t.Errorf("looks abandoned: %v, %v", info, err)
	}

	// If it's gone, it comes back.
	if err := os.Remove(filepath.Join(dir, blocklistFile)); err != nil {
		t.Fatal(err)
	}
	c.blocklists.follow(t.Context())
	blocks(append(slices.Clone(a), both[4])...)

	// A day later, one has changed and the other is broken.
	lists["/a"] = "203.0.113.99\n"
	delete(lists, "/b")
	for i := range c.blocklists.all {
		c.blocklists.all[i].Tried = time.Now().Add(-25 * time.Hour)
	}
	c.blocklists = newBlocklists(dir, c.blocklists.client, c.never) // as after a restart
	c.blocklists.follow(t.Context())
	blocks(append([]string(nil), "198.51.101.0-198.51.101.255", "203.0.113.0-203.0.113.6", "203.0.113.8-203.0.113.15", both[4])...)
	for i := range c.blocklists.all {
		c.blocklists.all[i].Tried = time.Now().Add(-25 * time.Hour)
	}
	c.blocklists.follow(t.Context())
	blocks("203.0.113.99", both[4])
	if l := c.blocklists.list(); l[0].Problem != "" || !strings.Contains(l[1].Problem, "HTTP status 404") || l[1].Updated == nil {
		t.Errorf("after a broken download: %+v", l)
	}

	// Without the never-ban list, nothing may change. A new list has to wait for it.
	write(t, dir, "file", "x")
	c.blocklists.built = ""
	c.blocklists.follow(t.Context())
	lists["/c"] = "203.0.113.150\n"
	if err := change("list", "/c"); err != nil {
		t.Error(err)
	}
	blocks("203.0.113.99", both[4])
	write(t, dir, "file", `[]`)
	c.blocklists.follow(t.Context())
	blocks("203.0.113.99", "203.0.113.150", "203.0.113.200", both[4]) // that one isn't never banned anymore
	if err := change("unlist", "/c"); err != nil {
		t.Error(err)
	}

	if err := errors.Join(change("unlist", "/b"), change("unlist", "/a")); err != nil {
		t.Fatal(err)
	}
	blocks()
	if left, _ := filepath.Glob(filepath.Join(dir, "*list-*")); len(left) != 1 { // what the bouncer wrote
		t.Errorf("left behind: %q", left)
	}
}

func TestRefusesLists(t *testing.T) {
	lines := 5
	c, dir := fake(t, &lines)
	from := site(t, c, map[string]string{"/a": "203.0.113.9\n", "/page": "<!doctype html>\n<p>\n"})
	if err := c.change(t.Context(), change{Action: "list", URL: from + "/a"}); err != nil {
		t.Fatal(err)
	}
	before := c.setting(blocklistFile)
	refused := func(url, why string) {
		t.Helper()
		var problem refusal
		err := c.change(t.Context(), change{Action: "list", URL: url})
		if !errors.As(err, &problem) || !strings.Contains(string(problem), why) {
			t.Errorf("%s: %v", url, err)
		}
	}
	refused(from+"/a", "already here")
	refused(from+"/missing", "HTTP status 404")
	refused(from+"/page", "Raw")
	for _, url := range []string{"", "x", "http://example.com/a", "file:///etc/passwd", "https://", "https://user:pw@example.com/a", "https://example.com/" + strings.Repeat("a", 2000)} {
		refused(url, "https://")
	}
	c.blocklists.client = publicClient()
	for _, url := range []string{from + "/b", "https://localhost/a", "https://10.0.0.1/a", "https://[::1]/a", "https://[::ffff:10.0.0.1]/a", "https://169.254.169.254/a", "https://[64:ff9b::a00:1]/a"} {
		refused(url, "private address")
	}
	if l := c.blocklists.list(); len(l) != 1 || c.setting(blocklistFile) != before {
		t.Errorf("something changed: %+v", l)
	}
	for i := range maxLists - 1 {
		c.blocklists.all = append(c.blocklists.all, blocklist{URL: fmt.Sprint(i)})
	}
	refused(from+"/b", "more than 20")
	if left, _ := filepath.Glob(filepath.Join(dir, "list-*")); len(left) != 1 {
		t.Errorf("left behind: %q", left)
	}
}

func TestAllListsTogether(t *testing.T) {
	lines := 5
	c, _ := fake(t, &lines)
	c.blocklists.most = 5 * partSize
	var twoApart strings.Builder // no two touch, so nothing gets merged
	for i := range c.blocklists.most/2 + 1 {
		a := 20<<24 + i*2
		_, _ = fmt.Fprintf(&twoApart, "%d.%d.%d.%d\n", a>>24, a>>16&255, a>>8&255, a&255)
	}
	from := site(t, c, map[string]string{"/a": twoApart.String(), "/b": strings.ReplaceAll("\n"+twoApart.String(), "\n20.", "\n30."), "/c": twoApart.String()})
	add := func(path string) error { return c.change(t.Context(), change{Action: "list", URL: from + path}) }
	// On a slow machine, add doesn't wait for the end.
	finished := func() {
		busy := func(l blocklist) bool { return l.Updated == nil && l.Problem == "" }
		for end := time.Now().Add(time.Minute); slices.ContainsFunc(c.blocklists.list(), busy) && time.Now().Before(end); {
			time.Sleep(100 * time.Millisecond)
		}
	}
	for _, path := range []string{"/a", "/c"} { // the same twice is no more
		if err := add(path); err != nil {
			t.Fatal(err)
		}
		finished()
	}
	err := add("/b")
	finished()
	if l := c.blocklists.list(); err == nil && len(l) == 3 && l[2].Problem != "" {
		err = errors.New(l[2].Problem)
	}
	if err == nil || !strings.Contains(err.Error(), "5 million") {
		t.Errorf("too many: %v", err)
	}
}

func TestUpload(t *testing.T) {
	lines := 5
	c, dir := fake(t, &lines)
	from := site(t, c, map[string]string{"/a": "203.0.113.9\n"})
	if err := errors.Join(c.change(t.Context(), change{Action: "list", URL: from + "/a"}), c.upload("my list.txt", "203.0.113.20\n203.0.113.21\n")); err != nil {
		t.Fatal(err)
	}
	blocks := func(want string) {
		t.Helper()
		if _, rest, _ := strings.Cut(strings.TrimSpace(c.setting(blocklistFile)), "\n"); rest != want {
			t.Errorf("blocks %q, want %q", rest, want)
		}
	}
	blocks("203.0.113.9\n203.0.113.20-203.0.113.21")
	if err := c.upload("my list.txt", "203.0.113.30\n"); err != nil { // replaces it
		t.Fatal(err)
	}
	blocks("203.0.113.9\n203.0.113.30")

	refused := func(name, text, why string) {
		t.Helper()
		var problem refusal
		if err := c.upload(name, text); !errors.As(err, &problem) || !strings.Contains(string(problem), why) {
			t.Errorf("%q: %v", name, err)
		}
	}
	refused("", "203.0.113.9\n", "needs a name")
	refused("a\nb", "203.0.113.9\n", "needs a name")
	refused(strings.Repeat("a", 101), "203.0.113.9\n", "needs a name")
	refused("new.txt", "hello\n", "one address or range per line")
	refused("my list.txt", "", "one address or range per line")
	c.blocklists.most = 2
	refused("new.txt", "203.0.113.40\n203.0.113.42\n", "5 million")
	refused("my list.txt", "203.0.113.40\n203.0.113.42\n", "5 million")
	l := c.blocklists.list()
	if len(l) != 2 || l[1].URL != "file:my list.txt" || l[1].Entries != 1 || l[1].Updated == nil {
		t.Errorf("lists: %+v", l)
	}
	blocks("203.0.113.9\n203.0.113.30")

	// Nobody can download it again.
	c.blocklists = newBlocklists(dir, c.blocklists.client, c.never)
	for i := range c.blocklists.all {
		c.blocklists.all[i].Tried = time.Now().Add(-25 * time.Hour)
	}
	c.blocklists.follow(t.Context())
	if l := c.blocklists.list(); l[1].Problem != "" {
		t.Errorf("tried to download it: %+v", l)
	}
	if err := c.change(t.Context(), change{Action: "unlist", URL: "file:my list.txt"}); err != nil {
		t.Error(err)
	}
	blocks("203.0.113.9")
	if left, _ := filepath.Glob(filepath.Join(dir, "list-*")); len(left) != 1 {
		t.Errorf("left behind: %q", left)
	}
	for i := range maxLists - 1 {
		c.blocklists.all = append(c.blocklists.all, blocklist{URL: fmt.Sprint(i)})
	}
	refused("new.txt", "203.0.113.40\n", "more than 20")
}

func TestLookup(t *testing.T) {
	lines := 5
	c, dir := fake(t, &lines)
	write(t, dir, "allowlists", listsJSON)
	from := site(t, c, map[string]string{"/a": "203.0.113.0/24\n", "/b": "203.0.113.9\n"})
	for _, path := range []string{"/a", "/b"} {
		if err := c.change(t.Context(), change{Action: "list", URL: from + path}); err != nil {
			t.Fatal(err)
		}
	}
	f, err := c.lookup(t.Context(), "203.0.113.9")
	if err != nil || f.Never != "" || f.Private || !slices.Equal(f.Lists, []string{from + "/a", from + "/b"}) || len(f.Bans) != 2 {
		t.Errorf("got %+v, %v", f, err)
	}
	if f, err = c.lookup(t.Context(), "198.51.100.4"); err != nil || f.Never != "198.51.100.0/24" || len(f.Lists) != 0 {
		t.Errorf("got %+v, %v", f, err)
	}
	if f, err = c.lookup(t.Context(), "192.168.1.4"); err != nil || !f.Private {
		t.Errorf("got %+v, %v", f, err)
	}
	for _, bad := range []string{"", "x", "203.0.113.0/24", "--all"} {
		var problem refusal
		if _, err := c.lookup(t.Context(), bad); !errors.As(err, &problem) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
