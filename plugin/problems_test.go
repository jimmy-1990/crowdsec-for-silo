package main

import (
	"encoding/json"
	"fmt"
	"html"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// withProblems shows the page for a helper that found these.
func withProblems(t *testing.T, more string, problems ...problem) string {
	t.Helper()
	list, err := json.Marshal(append([]problem{}, problems...))
	if err != nil {
		t.Fatal(err)
	}
	return helperPage(t, 200, fmt.Sprintf(`{"reading":{"lines":9,"unread":0,"last":null},"bouncers":[],"alerts":[],"bans":[],
		"never":[{"address":"0.0.0.0/1","from":"silo-allowlist.yaml"},{"address":"2000::/3","from":"CrowdSec's list office"},
		{"address":"0.0.0.0/2","from":""},{"address":"0.0.0.0/3","from":"CrowdSec's list a; b"}],
		"problems":%s,"checked":true%s}`, list, more))
}

const command = `<code class="command">`

func TestExplainsProblems(t *testing.T) {
	const reading = "CrowdSec is reading Silo&#39;s log"
	for detail, want := range map[problem][]string{
		{"no-docker", ""}:                      {`bad">CrowdSec can&#39;t read`, command + "docker compose up -d<"},
		{"no-container", "silo "}:              {`bad">CrowdSec should watch the container silo,`, "docker ps", command + "./setup.sh --container NAME<"},
		{"no-container", "silo media"}:         {command + "./setup.sh --container media<"},
		{"no-container", "silo $(id)"}:         {command + "./setup.sh --container NAME<"},
		{"container-stopped", "silo media"}:    {`bad">CrowdSec watches the container silo, which isn&#39;t running`, command + "./setup.sh --container media<"},
		{"no-log", "silo"}:                     {`bad">Docker can&#39;t read the log of the container silo.`, "logging driver"},
		{"no-requests", ""}:                    {`bad">Silo doesn&#39;t write requests`, "quiet list"},
		{"hidden-addresses", ""}:               {`warn">Some sign-ins came from Docker`, `docs/details.md#real-addresses"`, reading},
		{"other-apps", ""}:                     {`warn">Silo doesn&#39;t log wrong passwords from apps`, "Update Silo", reading},
		{"rules-changed", "silo-bf.yaml"}:      {`bad">CrowdSec&#39;s copy of the rule silo-bf.yaml`, command + "docker compose restart crowdsec<"},
		{"not-counted", ""}:                    {`bad">In a test`, command + "./update.sh<"},
		{"not-tried", ""}:                      {`warn">CrowdSec couldn&#39;t test`, command + "docker compose logs --tail 50 crowdsec<"},
		{"nobody-banned", ""}:                  {`bad">An exception covers strangers`, "silo-allowlist.yaml", command + "docker compose restart crowdsec<"},
		{"wide-exception", "0.0.0.0/1"}:        {`bad">0.0.0.0/1 is never banned`, "Remove it from crowdsec/parsers/silo-allowlist.yaml", command + "docker compose restart crowdsec<"},
		{"wide-exception", "2000::/3"}:         {command + "docker compose exec crowdsec cscli allowlists remove office 2000::/3<"},
		{"wide-exception", "0.0.0.0/2"}:        {command + "docker compose exec crowdsec cscli allowlists remove silo 0.0.0.0/2<"},
		{"wide-exception", "0.0.0.0/3"}:        {"Remove it from the list a; b in CrowdSec."},
		{"proxy-bannable", "100.64.0.9"}:       {`warn">The address of your proxy, 100.64.0.9, could`, "Add 100.64.0.9 to crowdsec/parsers", command + "docker compose restart crowdsec<"},
		{"open-api", "0.0.0.0 8081"}:           {`warn">CrowdSec&#39;s own port, 8081, is open on all addresses`, "LAPI_ADDRESS", command + "docker compose up -d<"},
		{"open-api", "198.51.100.4 8081"}:      {"is open on 198.51.100.4, which isn&#39;t a private address"},
		{"own-profiles", "/etc/crowdsec/x; y"}: {`warn">CrowdSec has its own settings in /etc/crowdsec/profiles.yaml.local`, "mv /etc/crowdsec/profiles.yaml.local /etc/crowdsec/profiles.yaml.local.old &amp;&amp; docker compose restart crowdsec<"},
		{"own-config", ""}:                     {"mv /etc/crowdsec/config.yaml.local /etc/crowdsec/config.yaml.local.old"},
		{"lists-memory", "712"}:                {`warn">Silo&#39;s machine doesn&#39;t have enough free memory`, "about 712 MB", "Remove a big list"},
		{"lists-failed", ""}:                   {`warn">The newest version of your blocklists`, command + "docker compose logs --tail 50 bouncer<"},
		{"blocking-stopped", ""}:               {`bad">Blocking was turned on, but`, command + "docker compose --profile enforce up -d<"},
		{"blocking-lost", ""}:                  {`bad">The part that does the blocking`, "logs --tail 50 bouncer<"},
		{"from-the-future", "<b>x</b>"}:        {`warn">There&#39;s a problem that this version`, command + "./check.sh<"},
	} {
		t.Run(detail.Code+" "+detail.Detail, func(t *testing.T) {
			page := withProblems(t, "", detail)
			mustContain(t, page, want...)
			for _, text := range []string{"No problems found", "<b>x</b>", "$(id)", command + "docker compose exec crowdsec cscli allowlists remove a"} {
				if strings.Contains(page, text) {
					t.Errorf("%q shouldn't be on the page", text)
				}
			}
			if h := (helperStatus{Problems: []problem{detail}}); h.readsNothing() == strings.Contains(page, reading) {
				t.Error("the page claims to know that the log is read, or doesn't say that it is")
			}
		})
	}
}

// A code that the page doesn't know gets a vague answer, so every one needs an explanation.
func TestKnowsEveryProblem(t *testing.T) {
	codes := 0
	for file, format := range map[string]string{
		"../crowdsec/problems.sh": `echo "?((?:[a-z]+-)+[a-z]+)`,
		"../helper/problems.go":   `problem\{(?:Code: )?"([a-z-]+)"`,
	} {
		text, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, found := range regexp.MustCompile(format).FindAllStringSubmatch(string(text), -1) {
			codes++
			if got := (helperStatus{}).explain(problem{found[1], ""}); strings.Contains(got.Text, "doesn't know") {
				t.Errorf("%s from %s has no explanation", found[1], file)
			}
		}
	}
	if codes < 15 {
		t.Errorf("found only %d codes", codes)
	}
}

func TestProblemsOnThePage(t *testing.T) {
	good := `good">No problems found in your setup.`
	mustContain(t, withProblems(t, ""), good, "CrowdSec is reading")

	page := withProblems(t, "", problem{"other-apps", ""}, problem{"not-counted", ""}, problem{"rules-changed", "silo-bf.yaml"})
	mustContain(t, page, "This page checks again every minute")
	if strings.Contains(page, "In a test") {
		t.Error("says the same thing twice")
	}
	if strings.Index(page, `"status bad"`) > strings.Index(page, `"status warn"`) {
		t.Error("the worst isn't first")
	}
	page = withProblems(t, `,"changes":true`, problem{"proxy-bannable", "100.64.0.9"}, problem{"wide-exception", "0.0.0.0/2"}, problem{"nobody-banned", ""})
	mustContain(t, page, `<input type="hidden" name="action" value="allow">
        <input type="hidden" name="address" value="100.64.0.9">
        <button>Never ban 100.64.0.9</button>`, "Remove it under &#34;Never banned&#34; on this page.")
	if strings.Contains(page, command) || strings.Contains(page, "An exception covers") {
		t.Error("shows a command for something that the page can do, or says the same thing twice")
	}

	for name, c := range map[string]struct{ more, want string }{
		"old helper":     {``, `status ">This page can also look for problems in your setup.`},
		"not looked yet": {`,"problems":[],"checked":false`, `status ">Your setup hasn&#39;t been checked yet.`},
		"unread lines":   {`,"problems":[],"checked":true,"reading":{"lines":9,"unread":2,"last":null}`, `bad">CrowdSec didn&#39;t understand 2 sign-in lines`},
		"no exceptions":  {`,"problems":[],"checked":true,"never":[],"never_problem":"The helper can't read it"`, `bad">The helper can&#39;t read it`},
	} {
		page := helperPage(t, 200, `{"reading":{"lines":9,"unread":0,"last":null},"bouncers":[],"alerts":[],"bans":[]`+c.more+`}`)
		mustContain(t, page, c.want)
		if strings.Contains(page, good) {
			t.Errorf("%s: the page looks as if all is well", name)
		}
	}
}

func TestProxyProblems(t *testing.T) {
	more := ""
	bouncer := func(name, pulled string) string {
		return `,"bouncers":[{"name":"` + name + `","address":"192.168.1.20","last_pull":` + pulled + `,"connected":false` + more + `}]`
	}
	page := withProblems(t, bouncer("proxy-192.168.1.20", at(time.Hour)))
	mustContain(t, page, `bad">proxy-192.168.1.20 stopped asking for bans 1 h 0 min ago`, "On the proxy, run", command+"docker start crowdsec-for-silo-proxy<",
		command+"./setup.sh --proxy 192.168.1.20<", command+"docker compose exec crowdsec cscli bouncers delete proxy-192.168.1.20<")
	page = withProblems(t, bouncer("proxy-192.168.1.20", "null"))
	mustContain(t, page, "has never connected", "./setup.sh --proxy 192.168.1.20<")
	if strings.Contains(page, "docker start") {
		t.Error("wants to start something that may not be there")
	}
	page = withProblems(t, bouncer("web", at(time.Hour)))
	mustContain(t, page, `bad">web stopped asking`, "bouncers delete web<")
	if strings.Contains(page, "crowdsec-for-silo-proxy") || strings.Contains(page, "--proxy") {
		t.Error("setup.sh didn't set this one up")
	}
	if page = withProblems(t, bouncer("proxy-$(id)", at(time.Hour))); strings.Contains(page, command) {
		t.Error("an odd name is in a command")
	}

	more = `,"can_remove":true`
	const button = "<button>Remove "
	for _, name := range []string{"web", "a <b>"} {
		page = withProblems(t, bouncer(name, at(time.Hour))+`,"changes":true`)
		shown := html.EscapeString(name)
		mustContain(t, page, `<input type="hidden" name="action" value="unproxy">
        <input type="hidden" name="name" value="`+shown+`">
        `+button+shown+"<")
		if strings.Contains(page, "bouncers delete") {
			t.Error("shows a command for something that the page can do")
		}
	}
	if page = withProblems(t, bouncer("web", at(time.Hour))); strings.Contains(page, button) || !strings.Contains(page, "bouncers delete web<") {
		t.Error("changes are off, so only a command helps")
	}
	more = "" // a helper that doesn't know how
	if page = withProblems(t, bouncer("web", at(time.Hour))+`,"changes":true`); strings.Contains(page, button) || !strings.Contains(page, "bouncers delete web<") {
		t.Error("offers what the helper can't do")
	}
}
