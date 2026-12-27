package main

import (
	"cmp"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	portsFile      = "ports"      // what's open on this machine, from bouncer/ports.sh
	containersFile = "containers" // which ports Docker publishes, from crowdsec/start.sh
	portsFor       = 5 * time.Minute
	maxPorts       = 300
)

// Who can reach a port, as far as this machine is concerned.
const (
	byOthers     = "others"     // other machines
	byContainers = "containers" // only containers on this machine
	byMachine    = "machine"    // only this machine
)

// port is one that something on this machine listens on.
type port struct {
	Protocol  string   `json:"protocol"` // tcp or udp
	Port      int      `json:"port"`
	By        string   `json:"by"`        // the container or service, or empty
	Container bool     `json:"container"` // whether By is a container
	Reach     string   `json:"reach"`
	Addresses []string `json:"addresses"` // the ones that it's open at, or none if that's all
}

type container struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Ports []struct {
		Address  string `json:"address"`
		Port     int    `json:"port"`
		Protocol string `json:"protocol"`
	} `json:"ports"`
}

// recent reads a setting that gets renewed all the time.
func (c *crowdsec) recent(name string) (string, bool) {
	info, err := os.Stat(filepath.Join(c.settings, name))
	if err != nil || time.Since(info.ModTime()) > portsFor {
		return "", false
	}
	return c.setting(name), true
}

// ports returns nil if the bouncer on this machine isn't running.
func (c *crowdsec) ports() []port {
	text, ok := c.recent(portsFile)
	if !ok {
		return nil
	}
	var containers []container
	if text, ok := c.recent(containersFile); ok {
		_ = json.Unmarshal([]byte(text), &containers) // without it, Docker's ports belong to Docker
	}
	return openPorts(text, containers)
}

var (
	dockerBridge = regexp.MustCompile(`^(docker0|docker_gwbridge|br-[0-9a-f]{12})$`)
	containerID  = regexp.MustCompile(`[0-9a-f]{64}`)
)

func openPorts(text string, containers []container) []port {
	type place struct {
		protocol string
		address  netip.Addr
		port     int
	}
	published := map[place]string{} // the container's name
	names := map[string]string{}
	for _, c := range containers {
		name := strings.TrimPrefix(c.Name, "/")
		names[c.ID] = name
		for _, p := range c.Ports {
			if a, err := netip.ParseAddr(p.Address); err == nil {
				published[place{p.Protocol, a, p.Port}] = name
			}
		}
	}
	bridges := map[netip.Addr]bool{}
	found := map[place]string{} // the systemd service or container that opened it
	for line := range strings.Lines(text) {
		fields := strings.Fields(line)
		switch {
		case len(fields) == 3 && fields[0] == "address":
			if a, err := netip.ParseAddr(fields[2]); err == nil && dockerBridge.MatchString(fields[1]) {
				bridges[a] = true
			}
		case len(fields) >= 4 && fields[0] == "port":
			a, err := netip.ParseAddr(fields[2])
			number, err2 := strconv.Atoi(fields[3])
			if err == nil && err2 == nil {
				// A service's name can't have a space in it.
				found[place{fields[1], a, number}] = strings.Join(fields[4:], " ")
			}
		}
	}
	for p := range published { // Docker can also publish a port without listening on it
		if _, ok := found[p]; !ok {
			found[p] = ""
		}
	}

	all := []port{}
	for at, group := range found {
		p := port{Protocol: at.protocol, Port: at.port, Reach: byOthers}
		if at.address.IsLoopback() {
			p.Reach = byMachine
		} else if bridges[at.address] {
			p.Reach = byContainers
		}
		if name, ok := published[at]; ok {
			p.By, p.Container = name, true
		} else if id := containerID.FindString(group); id != "" {
			p.By, p.Container = names[id], true // in the machine's own network
		} else {
			p.By = service(group)
		}
		i := slices.IndexFunc(all, func(o port) bool {
			return o.Protocol == p.Protocol && o.Port == p.Port && o.By == p.By && o.Container == p.Container && o.Reach == p.Reach
		})
		if i < 0 {
			all = append(all, p)
			i = len(all) - 1
		}
		all[i].Addresses = append(all[i].Addresses, at.address.String())
	}
	for i := range all {
		slices.Sort(all[i].Addresses)
		if slices.ContainsFunc(all[i].Addresses, func(a string) bool { return a == "0.0.0.0" || a == "::" }) {
			all[i].Addresses = nil
		}
	}
	reach := []string{byOthers, byContainers, byMachine}
	slices.SortFunc(all, func(a, b port) int {
		return cmp.Or(slices.Index(reach, a.Reach)-slices.Index(reach, b.Reach), a.Port-b.Port,
			strings.Compare(a.Protocol, b.Protocol), strings.Compare(a.By, b.By))
	})
	return all[:min(len(all), maxPorts)]
}

// service makes ssh of /system.slice/ssh.service.
func service(group string) string {
	parts := strings.Split(group, "/")
	for _, part := range slices.Backward(parts) {
		switch name, kind, _ := cutLast(part, "."); kind {
		case "service", "socket":
			return name
		case "scope":
			if strings.HasPrefix(name, "session-") {
				return "a program that a signed-in user started"
			}
			return name
		}
	}
	return ""
}

func cutLast(text, separator string) (before, after string, found bool) {
	if i := strings.LastIndex(text, separator); i >= 0 {
		return text[:i], text[i+len(separator):], true
	}
	return text, "", false
}
