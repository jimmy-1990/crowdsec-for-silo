package main

import (
	"bytes"
	"crypto/rand"
	_ "embed"
	"fmt"
	"html/template"
	"slices"
	"time"
)

// maxRows keeps the page usable if someone bans thousands of addresses by hand.
const maxRows = 500

//go:embed page.html
var pageHTML string

var pageTemplate = template.Must(template.New("page").Funcs(template.FuncMap{
	"left": left, "ago": ago, "lengths": func() any { return lengths }, "length": length,
	"docs": func(page string) string { return docsURL + page },
}).Parse(pageHTML))

type page struct {
	Configured bool
	Problem    string
	Total      int
	Done       string // what was just changed
	Error      string // why it wasn't
	Entered    change // so that nobody has to type it again after an error
	Found      *visitor
	Lookup     *lookup
	Token      string
	Nonce      string // marks the page's own script as the only one that may run
	overview
}

// turnedRows is what one table of those who were blocked needs.
type turnedRows struct {
	All       []turned
	Proxies   bool // whether to say where
	CanChange bool
	Token     string
}

func (p page) TurnedRows(all []turned) turnedRows {
	elsewhere := func(t turned) bool { return t.Where != "" }
	proxies := len(p.ListProxies) > 0 || slices.ContainsFunc(p.Turned, elsewhere) || slices.ContainsFunc(p.MoreTurned, elsewhere)
	return turnedRows{all, proxies, p.CanChange, p.Token}
}

func (p page) render() ([]byte, error) {
	p.Total = len(p.Bans)
	p.Bans = p.Bans[:min(p.Total, maxRows)]
	p.Nonce = rand.Text()
	if p.Entered.Seconds == 0 || p.Entered.Action != "ban" {
		p.Entered.Seconds = usualLength
	}
	var out bytes.Buffer
	err := pageTemplate.Execute(&out, p)
	return out.Bytes(), err
}

func ago(t time.Time) string {
	return left(time.Since(t)) + " ago"
}

// length is how long a ban from the rules lasts.
func length(seconds int) string {
	for _, l := range lengths {
		if l.Seconds == seconds {
			return l.Text
		}
	}
	return left(time.Duration(seconds) * time.Second)
}

func left(d time.Duration) string {
	minutes := int(d.Minutes())
	switch {
	case minutes < 1:
		return "less than a minute"
	case minutes < 60:
		return fmt.Sprintf("%d min", minutes)
	case minutes < 48*60:
		return fmt.Sprintf("%d h %d min", minutes/60, minutes%60)
	}
	return fmt.Sprintf("%d days", minutes/60/24)
}
