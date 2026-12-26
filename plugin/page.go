package main

import (
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"time"
)

// maxRows keeps the page usable if someone bans thousands of addresses by hand.
const maxRows = 500

//go:embed page.html
var pageHTML string

var pageTemplate = template.Must(template.New("page").Funcs(template.FuncMap{"left": left, "ago": ago}).Parse(pageHTML))

type page struct {
	Configured bool
	Problem    string
	Total      int
	overview
}

func (p page) render() ([]byte, error) {
	p.Total = len(p.Bans)
	p.Bans = p.Bans[:min(p.Total, maxRows)]
	var out bytes.Buffer
	err := pageTemplate.Execute(&out, p)
	return out.Bytes(), err
}

func ago(t time.Time) string {
	return left(time.Since(t)) + " ago"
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
