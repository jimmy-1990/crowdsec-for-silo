package main

import (
	"bufio"
	"cmp"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
)

// span is everything from the first address to the last, including both.
type span struct{ from, to netip.Addr }

func (s span) String() string {
	if s.from == s.to {
		return s.from.String()
	}
	return s.from.String() + "-" + s.to.String()
}

func spanOf(p netip.Prefix) span {
	bytes := p.Masked().Addr().AsSlice()
	for bit := p.Bits(); bit < len(bytes)*8; bit++ {
		bytes[bit/8] |= 0x80 >> (bit % 8)
	}
	last, _ := netip.AddrFromSlice(bytes)
	return span{p.Masked().Addr(), last}
}

func spans(prefixes ...string) []span {
	var all []span
	for _, p := range prefixes {
		all = append(all, spanOf(netip.MustParsePrefix(p)))
	}
	return merge(all)
}

// notPublic is never blocked with a list and never downloaded from: private and shared
// addresses, and ones that no visitor can have.
var notPublic = spans("0.0.0.0/8", "10.0.0.0/8", sharedAddresses.String(), "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3",
	"::/3", "2002::/16", "4000::/2", "8000::/1") // 2002::/16 can lead to an IPv4 address

// merge sorts them and joins those that overlap or touch. IPv4 comes first.
func merge(all []span) []span {
	slices.SortFunc(all, func(a, b span) int { return cmp.Or(a.from.Compare(b.from), a.to.Compare(b.to)) })
	merged := all[:0]
	for _, s := range all {
		if len(merged) > 0 {
			last := &merged[len(merged)-1]
			if last.to.BitLen() == s.from.BitLen() && (s.from.Compare(last.to) <= 0 || last.to.Next() == s.from) {
				if s.to.Compare(last.to) > 0 {
					last.to = s.to
				}
				continue
			}
		}
		merged = append(merged, s)
	}
	return merged
}

// without returns what's in all, but not in holes. Both have to come from merge.
func without(all, holes []span) []span {
	left := make([]span, 0, len(all))
	for _, s := range all {
		for len(holes) > 0 && holes[0].to.Compare(s.from) < 0 {
			holes = holes[1:]
		}
		gone := false
		for _, h := range holes {
			if h.from.Compare(s.to) > 0 {
				break
			}
			if h.from.Compare(s.from) > 0 {
				left = append(left, span{s.from, h.from.Prev()})
			}
			if h.to.Compare(s.to) >= 0 {
				gone = true
				break
			}
			s.from = h.to.Next()
		}
		if !gone {
			left = append(left, s)
		}
	}
	return left
}

// contains needs a list from merge.
func contains(all []span, a netip.Addr) bool {
	i, found := slices.BinarySearchFunc(all, a, func(s span, a netip.Addr) int { return s.from.Compare(a) })
	return found || i > 0 && all[i-1].to.Compare(a) >= 0
}

var errTooMany = errors.New("too many entries")

// parseList reads the usual kinds of blocklists: one address or range per line, or in the
// first column, with comments. It also returns how many entries it took, and how many it left
// out because they're no address, not public, or far too big.
func parseList(r io.Reader, most int) (all []span, entries, skipped int, err error) {
	wrong := 0
	lines := bufio.NewScanner(r)
	for lines.Scan() {
		text, _, _ := strings.Cut(strings.TrimPrefix(lines.Text(), "\ufeff"), "#")
		text, _, _ = strings.Cut(text, ";")
		fields := strings.FieldsFunc(text, func(c rune) bool { return c == ' ' || c == '\t' || c == '\r' || c == ',' || c == '"' })
		if len(fields) == 0 {
			continue
		}
		s, ok := parseSpan(fields[0])
		if !ok {
			wrong++
			continue
		}
		if tooBig(s) || len(without([]span{s}, notPublic)) == 0 {
			skipped++
			continue
		}
		if entries++; entries > most {
			return nil, 0, 0, errTooMany
		}
		all = append(all, s)
	}
	if err := lines.Err(); err != nil && !errors.Is(err, bufio.ErrTooLong) {
		return nil, 0, 0, err
	} else if err != nil || entries == 0 || wrong > entries {
		return nil, 0, 0, refusal("That link doesn't lead to a list of IP addresses. If it's a page about a list, use the link to the list itself, such as the one behind \"Raw\" on GitHub")
	}
	return without(merge(all), notPublic), entries, skipped + wrong, nil
}

// parseSpan also takes two addresses with a dash. A single IPv6 address counts as its /64, as
// everywhere else here.
func parseSpan(text string) (span, bool) {
	if first, last, ok := strings.Cut(text, "-"); ok {
		from, err1 := netip.ParseAddr(first)
		to, err2 := netip.ParseAddr(last)
		return span{from, to}, err1 == nil && err2 == nil && from.Zone() == "" && to.Zone() == "" &&
			!from.Is4In6() && !to.Is4In6() && from.BitLen() == to.BitLen() && from.Compare(to) <= 0
	}
	p, err := parseAddress(text)
	if err != nil {
		return span{}, false
	}
	return spanOf(p), true
}

// tooBig finds ranges that would block a large part of the internet. The limits are the same
// as for the never-ban list.
func tooBig(s span) bool {
	bits := 8
	if s.from.Is6() {
		bits = 16
	}
	block := netip.PrefixFrom(s.from, bits)
	return !block.Contains(s.to)
}

func writeSpans(w io.Writer, all []span) error {
	out := bufio.NewWriter(w)
	for _, s := range all {
		if _, err := fmt.Fprintln(out, s); err != nil {
			return err
		}
	}
	return out.Flush()
}

// readSpans reads what writeSpans wrote.
func readSpans(r io.Reader) ([]span, error) {
	var all []span
	lines := bufio.NewScanner(r)
	for lines.Scan() {
		first, last, ok := strings.Cut(lines.Text(), "-")
		if !ok {
			last = first
		}
		from, err := netip.ParseAddr(first)
		if err != nil {
			return nil, err
		}
		to, err := netip.ParseAddr(last)
		if err != nil {
			return nil, err
		}
		all = append(all, span{from, to})
	}
	return merge(all), lines.Err()
}
