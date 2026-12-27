package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const web = "69d96495aa2366494b8e63096e275a7318025cb5e52e75518e676c68529b229a"

const portsText = `address lo 127.0.0.1
address eth0 192.0.2.5
address docker0 172.17.0.1
address br-0123456789ab 172.18.0.1
port tcp 0.0.0.0 22 /system.slice/ssh.socket
port tcp :: 22 /system.slice/ssh.socket
port tcp 127.0.0.53 53 /system.slice/systemd-resolved.service
port udp 127.0.0.53 53 /system.slice/systemd-resolved.service
port udp 127.0.0.54 53 /system.slice/systemd-resolved.service
port tcp 0.0.0.0 8090 /system.slice/docker.service
port tcp :: 8090 /system.slice/docker.service
port tcp 172.17.0.1 8082 /system.slice/docker.service
port tcp :: 9000 /system.slice/docker-` + web + `.scope
port tcp 192.0.2.5 5432 /user.slice/user-1000.slice/session-3.scope
port tcp 192.0.2.5 5433 /user.slice/user-1000.slice/user@1000.service/app.slice/db.service
port tcp 0.0.0.0 7000 /docker/1111111111111111111111111111111111111111111111111111111111111111
port tcp 0.0.0.0 7001
port tcp 0.0.0.0 x
port tcp nonsense 1
half
`

const containersText = `[{"id":"` + web + `","name":"/web","ports":[]},
	{"id":"2","name":"/silo","ports":[{"address":"0.0.0.0","port":8090,"protocol":"tcp"},{"address":"::","port":8090,"protocol":"tcp"}]},
	{"id":"3","name":"/helper","ports":[{"address":"172.17.0.1","port":8082,"protocol":"tcp"}]},
	{"id":"4","name":"/game","ports":[{"address":"0.0.0.0","port":27015,"protocol":"udp"}]}]`

func TestPorts(t *testing.T) {
	lines := 5
	c, dir := fake(t, &lines)
	if got := c.ports(); got != nil {
		t.Errorf("without the bouncer: %+v", got)
	}
	check := func(want ...string) {
		t.Helper()
		got := []string{}
		for _, p := range c.ports() {
			got = append(got, strings.TrimSpace(fmt.Sprint(p.Reach, " ", p.Port, "/", p.Protocol, " ", p.By, " ", p.Container, " ", strings.Join(p.Addresses, ","))))
		}
		if !slices.Equal(got, want) {
			t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
	write(t, dir, portsFile, portsText)
	write(t, dir, containersFile, containersText)
	check("others 22/tcp ssh false",
		"others 5432/tcp a program that a signed-in user started false 192.0.2.5",
		"others 5433/tcp db false 192.0.2.5",
		"others 7000/tcp  true", // a container that has just started
		"others 7001/tcp  false",
		"others 8090/tcp silo true",
		"others 9000/tcp web true",
		"others 27015/udp game true", // only Docker's firewall rules know about it
		"containers 8082/tcp helper true 172.17.0.1",
		"machine 53/tcp systemd-resolved false 127.0.0.53",
		"machine 53/udp systemd-resolved false 127.0.0.53,127.0.0.54")

	// If CrowdSec's container can't ask Docker, its ports are still there.
	old := time.Now().Add(-10 * time.Minute)
	if err := os.Chtimes(filepath.Join(dir, containersFile), old, old); err != nil {
		t.Fatal(err)
	}
	write(t, dir, portsFile, "port tcp 0.0.0.0 8090 /system.slice/docker.service\n")
	check("others 8090/tcp docker false")

	write(t, dir, portsFile, "")
	if s, err := c.status(t.Context()); err != nil || s.Ports == nil || len(s.Ports) != 0 {
		t.Errorf("nothing is open: %+v, %v", s, err)
	}
	if err := os.Chtimes(filepath.Join(dir, portsFile), old, old); err != nil {
		t.Fatal(err)
	}
	if got := c.ports(); got != nil {
		t.Errorf("the bouncer is gone: %+v", got)
	}
}
