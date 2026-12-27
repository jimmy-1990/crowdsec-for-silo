package main

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

const (
	docsURL   = "https://github.com/jimmy-1990/crowdsec-for-silo/blob/main/docs/"
	issuesURL = "https://github.com/jimmy-1990/crowdsec-for-silo/issues"
	// Where to run a command.
	here    = "In the crowdsec-for-silo folder on Silo's machine, run:"
	restart = "docker compose restart crowdsec"
	recent  = "This looks at the last 24 hours, so it can take that long to go away."
)

// problem is something that's set up wrong. The codes are from helper/problems.go and
// crowdsec/problems.sh.
type problem struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// trouble is a problem the way the page shows it.
type trouble struct {
	Class string // bad if guessing isn't detected or blocked, or warn for the rest
	Text  string // what's wrong, and what that means
	Steps []step
}

// step is something to do about it.
type step struct {
	Text    string
	Command string
	Link    string
	Fix     *fix
}

// fix is a button that does it. The page sends the change to the helper.
type fix struct {
	Button string
	change
}

// Someone copies these into a shell, so only names that mean nothing there are put in commands.
var safeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

func safeAddress(text string) bool {
	_, err := netip.ParsePrefix(text)
	if err != nil {
		var a netip.Addr
		a, err = netip.ParseAddr(text)
		return err == nil && a.Zone() == ""
	}
	return true
}

// logProblems are the ones that stop CrowdSec from seeing anyone's sign-in.
var logProblems = []string{"no-docker", "no-container", "container-stopped", "no-log", "no-requests"}

// readsNothing says whether the page mustn't claim that all is well with Silo's log.
func (h helperStatus) readsNothing() bool {
	return slices.ContainsFunc(h.Problems, func(p problem) bool { return slices.Contains(logProblems, p.Code) })
}

func (h helperStatus) has(code string) bool {
	return slices.ContainsFunc(h.Problems, func(p problem) bool { return p.Code == code })
}

// troubles lists what's wrong, the worst first.
func (h helperStatus) troubles() []trouble {
	var all []trouble
	for _, p := range h.Problems {
		// These follow from another one that says more.
		if p.Code == "not-counted" && h.has("rules-changed") || p.Code == "nobody-banned" && h.has("wide-exception") {
			continue
		}
		all = append(all, h.explain(p))
	}
	if n := h.Reading.Unread; n > 0 {
		all = append(all, trouble{"bad", fmt.Sprintf("CrowdSec didn't understand %s since it started, so it can miss password guessing. Silo's log format may have changed.", count(n, "sign-in line")),
			[]step{{Text: here, Command: "./update.sh"}, {Text: "If that doesn't help, this shows an example, which you can report:", Command: "./check.sh", Link: issuesURL}}})
	}
	for _, b := range h.Bouncers {
		if b.Name == "silo" || b.Connected {
			continue
		}
		t := trouble{Class: "bad", Text: fmt.Sprintf("%s has never connected, so nothing is blocked there.", b.Name)}
		if b.LastPull != nil {
			t.Text = fmt.Sprintf("%s stopped asking for bans %s, so nothing is blocked there.", b.Name, ago(*b.LastPull))
		}
		// That's the name that setup.sh gives them.
		if proxy, ok := strings.CutPrefix(b.Name, "proxy-"); ok && safeAddress(proxy) {
			if b.LastPull != nil {
				t.Steps = append(t.Steps, step{Text: "On the proxy, run:", Command: "docker start crowdsec-for-silo-proxy"})
			}
			t.Steps = append(t.Steps, step{Text: "If it needs to be set up again, run this in the crowdsec-for-silo folder on Silo's machine, and then the command that it prints:", Command: "./setup.sh --proxy " + proxy})
		}
		switch {
		case h.Changes && b.CanRemove:
			t.Steps = append(t.Steps, step{Text: "If you don't use it any more, remove it here. To use it again after that, you'd have to set it up again.",
				Fix: &fix{"Remove " + b.Name, change{Action: "unproxy", Name: b.Name}}})
		case safeName.MatchString(b.Name):
			t.Steps = append(t.Steps, step{Text: "If you don't use it any more, run this in the crowdsec-for-silo folder on Silo's machine:",
				Command: "docker compose exec crowdsec cscli bouncers delete " + b.Name})
		}
		all = append(all, t)
	}
	slices.SortStableFunc(all, func(a, b trouble) int { return strings.Compare(a.Class, b.Class) }) // bad, warn
	return all
}

func (h helperStatus) explain(p problem) trouble {
	name, other, _ := strings.Cut(p.Detail, " ")
	const undetected = " Nobody who guesses passwords is detected."
	choose := step{Text: "In the crowdsec-for-silo folder on Silo's machine, run this with your Silo container's name instead of NAME. To see all names, run docker ps.", Command: "./setup.sh --container NAME"}
	if safeName.MatchString(other) {
		choose = step{Text: here, Command: "./setup.sh --container " + other}
	}
	switch p.Code {
	case "no-docker":
		return trouble{"bad", "CrowdSec can't read Silo's log, because the part that gives it access isn't running." + undetected,
			[]step{{Text: here, Command: "docker compose up -d"}}}
	case "no-container":
		return trouble{"bad", fmt.Sprintf("CrowdSec should watch the container %s, but there's none with that name.", name) + undetected, []step{choose}}
	case "container-stopped":
		return trouble{"bad", fmt.Sprintf("CrowdSec watches the container %s, which isn't running. This Silo must be in another one.", name) + undetected, []step{choose}}
	case "no-log":
		return trouble{"bad", fmt.Sprintf("Docker can't read the log of the container %s.", name) + undetected,
			[]step{{Text: "In Silo's own compose file, set the logging driver to json-file or local, or take the logging setting out. Then run this in Silo's folder:", Command: "docker compose up -d"}}}
	case "no-requests":
		return trouble{"bad", "Silo doesn't write requests to its log." + undetected,
			[]step{{Text: "In Silo's log settings, set the level to info or debug, and take these off the quiet list if they're on it: \"apiv2\", \"apiv2 request\" and \"password sign-in refused\"."}}}
	case "hidden-addresses":
		return trouble{"warn", "Some sign-ins came from Docker's own address instead of the visitor's. Unless that was someone on Silo's machine, guessing that way isn't detected.",
			[]step{{Text: "Change Silo's Docker network, so that Silo sees the real addresses. " + recent, Link: docsURL + "details.md#real-addresses"}}}
	case "other-apps":
		return trouble{"warn", "Silo doesn't log wrong passwords from apps that sign in the Jellyfin or Audiobookshelf way, so guessing through those isn't detected.",
			[]step{{Text: "Update Silo. If it's up to date, take \"password sign-in refused\" off the quiet list in Silo's log settings. This goes away after the next wrong password, or after 24 hours."}}}
	case "rules-changed":
		return trouble{"bad", fmt.Sprintf("CrowdSec's copy of the rule %s is missing or was changed, so it may not ban anyone who guesses passwords.", p.Detail),
			[]step{{Text: here, Command: restart}}}
	case "not-counted":
		return trouble{"bad", "In a test with made-up lines, CrowdSec didn't count wrong passwords, so it wouldn't ban anyone. Something that was added to CrowdSec's own settings may get in the way.",
			[]step{{Text: "Remove what you added. If you didn't add anything, run this in the crowdsec-for-silo folder on Silo's machine:", Command: "./update.sh"}}}
	case "not-tried":
		return trouble{"warn", "CrowdSec couldn't test whether someone who guesses passwords would get banned. One of its files may have an error.",
			[]step{{Text: "To see what it says, run this in the crowdsec-for-silo folder on Silo's machine:", Command: "docker compose logs --tail 50 crowdsec"}}}
	case "nobody-banned":
		return trouble{"bad", "An exception covers strangers too, so CrowdSec wouldn't ban someone who guesses passwords.",
			[]step{{Text: "Look for a very big range, such as 0.0.0.0/0, in crowdsec/parsers/silo-allowlist.yaml and in any exception that you added to CrowdSec yourself. Remove it. Then, in the crowdsec-for-silo folder on Silo's machine, run:", Command: restart}}}
	case "wide-exception":
		return h.wide(p.Detail)
	case "proxy-bannable":
		t := trouble{Class: "warn", Text: fmt.Sprintf("The address of your proxy, %s, could get banned. That would shut out everyone who comes through it.", p.Detail)}
		if h.Changes {
			t.Steps = []step{{Fix: &fix{"Never ban " + p.Detail, change{Action: "allow", Address: p.Detail}}}}
		} else {
			t.Steps = []step{{Text: fmt.Sprintf("Add %s to crowdsec/parsers/silo-allowlist.yaml. Then, in the crowdsec-for-silo folder on Silo's machine, run:", p.Detail), Command: restart}}
		}
		return t
	case "open-api":
		where := "on " + name + ", which isn't a private address"
		if name == "0.0.0.0" || name == "::" {
			where = "on all addresses of Silo's machine"
		}
		return trouble{"warn", fmt.Sprintf("CrowdSec's own port, %s, is open %s. It needs a key, but it's safer if strangers can't reach it.", other, where),
			[]step{{Text: "In the file .env in the crowdsec-for-silo folder, set LAPI_ADDRESS to 127.0.0.1. If you also block at a proxy on another machine, set it to the private address of Silo's machine instead. Then, in the same folder, run:", Command: "docker compose up -d"}}}
	case "own-profiles":
		return ownFile("/etc/crowdsec/profiles.yaml.local", "the ban length that you set on this page isn't used")
	case "own-config":
		return ownFile("/etc/crowdsec/config.yaml.local", "it may forget earlier bans after 7 days, and longer bans for whoever comes back may not work")
	case "lists-memory":
		return trouble{"warn", fmt.Sprintf("Silo's machine doesn't have enough free memory for the newest version of your blocklists. That needs about %s MB.", p.Detail),
			[]step{{Text: "Remove a big list under \"Blocklists\" on this page, or free up memory. It's tried again every hour."}}}
	case "lists-failed":
		return trouble{"warn", "The newest version of your blocklists couldn't be loaded into the firewall.",
			[]step{{Text: "It's tried again every hour. To see what went wrong, run this in the crowdsec-for-silo folder on Silo's machine:", Command: "docker compose logs --tail 50 bouncer"}}}
	case "blocking-stopped":
		return trouble{"bad", "Blocking was turned on, but the part that does it on this machine isn't running, so it blocks nobody.",
			[]step{{Text: here, Command: "docker compose --profile enforce up -d"}}}
	case "blocking-lost":
		return trouble{"bad", "The part that does the blocking on this machine isn't getting bans from CrowdSec, so new bans don't block anyone.",
			[]step{{Text: here, Command: "docker compose --profile enforce up -d"},
				{Text: "If that doesn't help, this shows why:", Command: "docker compose logs --tail 50 bouncer"}}}
	}
	return trouble{"warn", "There's a problem that this version of the plugin doesn't know. Updating the plugin in Silo helps.",
		[]step{{Text: "To see what it is now, run this in the crowdsec-for-silo folder on Silo's machine:", Command: "./check.sh"}}}
}

// wide is about an entry on the never-ban list that covers a big part of the internet.
func (h helperStatus) wide(address string) trouble {
	t := trouble{Class: "bad", Text: fmt.Sprintf("%s is never banned. That's so many addresses that CrowdSec would hardly ban anyone.", address)}
	from := ""
	for _, n := range h.Never {
		if n.Address == address {
			from = n.From
		}
	}
	list, inList := strings.CutPrefix(from, "CrowdSec's list ")
	switch {
	case from == "" && h.Changes:
		t.Steps = []step{{Text: "Remove it under \"Never banned\" on this page."}}
		return t
	case from == "":
		list, inList = "silo", true
	}
	switch {
	case !inList:
		t.Steps = []step{{Text: fmt.Sprintf("Remove it from crowdsec/parsers/%s. Then, in the crowdsec-for-silo folder on Silo's machine, run:", from), Command: restart}}
	case safeName.MatchString(list) && safeAddress(address):
		t.Steps = []step{{Text: here, Command: fmt.Sprintf("docker compose exec crowdsec cscli allowlists remove %s %s", list, address)}}
	default:
		t.Steps = []step{{Text: fmt.Sprintf("Remove it from the list %s in CrowdSec.", list)}}
	}
	return t
}

func ownFile(path, means string) trouble {
	return trouble{"warn", fmt.Sprintf("CrowdSec has its own settings in %s, which aren't from crowdsec-for-silo. Because of them, %s.", path, means),
		[]step{{Text: "If you don't need that file, this puts it aside. In the crowdsec-for-silo folder on Silo's machine, run:",
			Command: fmt.Sprintf("docker compose exec crowdsec mv %s %s.old && %s", path, path, restart)}}}
}
