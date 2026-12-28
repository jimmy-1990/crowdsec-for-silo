package main

import (
	"bufio"
	"cmp"
	"errors"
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

// joins says whether the next one, which doesn't start earlier, overlaps with this or touches it.
func (s span) joins(next span) bool {
	return s.to.BitLen() == next.from.BitLen() && (next.from.Compare(s.to) <= 0 || s.to.Next() == next.from)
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
			if last.joins(s) {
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

const partSize = 100_000

var (
	errTooMany = errors.New("too many entries")
	errNoList  = errors.New("not a list of addresses")
)

// parseList reads the usual kinds of blocklists: one address or range per line, or in the
// first column, with comments. It also returns how many entries it took, and how many it left
// out because they're no address, not public, or far too big. A list can have millions, so it
// doesn't keep them: each part gets a few, sorted like merge does it.
func parseList(r io.Reader, most int, part func([]span) error) (entries, skipped int, err error) {
	wrong := 0
	some := make([]span, 0, min(most, partSize))
	next := func() error {
		err := part(without(merge(some), notPublic))
		some = some[:0]
		return err
	}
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
			return 0, 0, errTooMany
		}
		if some = append(some, s); len(some) == partSize {
			if err := next(); err != nil {
				return 0, 0, err
			}
		}
	}
	if err := lines.Err(); err != nil && !errors.Is(err, bufio.ErrTooLong) {
		return 0, 0, err
	} else if err != nil || entries == 0 || wrong > entries {
		return 0, 0, errNoList
	}
	return entries, skipped + wrong, next()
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

// stream returns one span after the other, sorted and without overlaps, as merge does. At the end
// it returns io.EOF.
type stream func() (span, error)

func streamOf(all []span) stream {
	return func() (span, error) {
		if len(all) == 0 {
			return span{}, io.EOF
		}
		s := all[0]
		all = all[1:]
		return s, nil
	}
}

// readSpans reads what writeSpans wrote.
func readSpans(r io.Reader) stream {
	lines := bufio.NewScanner(r)
	return func() (span, error) {
		if !lines.Scan() {
			return span{}, cmp.Or(lines.Err(), io.EOF)
		}
		first, last, ok := strings.Cut(lines.Text(), "-")
		from, err := netip.ParseAddr(first)
		if err != nil || !ok {
			return span{from, from}, err
		}
		to, err := netip.ParseAddr(last)
		return span{from, to}, err
	}
}

// together is merge for streams.
func together(all ...stream) stream {
	type head struct {
		span
		next stream
	}
	var heads []head // the next one of each stream that isn't at its end
	started := false
	// The first of all heads. Its place gets the next one from the same stream.
	first := func() (span, error) {
		i := 0
		for j := range heads {
			if heads[j].from.Compare(heads[i].from) < 0 {
				i = j
			}
		}
		s := heads[i].span
		var err error
		if heads[i].span, err = heads[i].next(); err == io.EOF {
			heads = slices.Delete(heads, i, i+1)
		} else if err != nil {
			return span{}, err
		}
		return s, nil
	}
	return func() (span, error) {
		if !started {
			started = true
			for _, next := range all {
				s, err := next()
				if err == io.EOF {
					continue
				} else if err != nil {
					return span{}, err
				}
				heads = append(heads, head{s, next})
			}
		}
		if len(heads) == 0 {
			return span{}, io.EOF
		}
		s, err := first()
		for err == nil && slices.ContainsFunc(heads, func(h head) bool { return s.joins(h.span) }) {
			var more span
			if more, err = first(); more.to.Compare(s.to) > 0 {
				s.to = more.to
			}
		}
		return s, err
	}
}

// except is without for streams.
func (next stream) except(holes []span) stream {
	var left []span // of the last one
	return func() (span, error) {
		for len(left) == 0 {
			s, err := next()
			if err != nil {
				return span{}, err
			}
			for len(holes) > 0 && holes[0].to.Compare(s.from) < 0 {
				holes = holes[1:]
			}
			if len(holes) == 0 || holes[0].from.Compare(s.to) > 0 {
				return s, nil
			}
			left = without([]span{s}, holes)
		}
		s := left[0]
		left = left[1:]
		return s, nil
	}
}

// each calls do for every span until it returns false.
func (next stream) each(do func(span) bool) error {
	for {
		s, err := next()
		if err == io.EOF {
			return nil
		} else if err != nil || !do(s) {
			return err
		}
	}
}

func writeSpans(w io.Writer, all stream) error {
	out := bufio.NewWriter(w)
	if err := all.each(func(s span) bool {
		_, _ = out.WriteString(s.String()) // Flush returns the error
		return out.WriteByte('\n') == nil
	}); err != nil {
		return err
	}
	return out.Flush()
}
