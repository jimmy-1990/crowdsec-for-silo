package main

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestRelayable(t *testing.T) {
	for address, want := range map[string]bool{
		"192.168.1.10": true, "10.0.0.1": true, "172.16.0.1": true, "100.64.0.1": true,
		"0.0.0.0": false, "::": false, "203.0.113.9": false, "127.0.0.1": false, "100.128.0.1": false,
		"fd00::1": false, "vpn": false, "": false,
	} {
		if relayable(address) != want {
			t.Errorf("%q: %v", address, !want)
		}
	}
}

func TestListenEarly(t *testing.T) {
	l, err := listenEarly(t.Context(), "192.0.2.1:0") // nobody has that one
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
}

func TestRelay(t *testing.T) {
	listen := func() net.Listener {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		return l
	}
	target := listen()
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			go func() {
				text, _ := io.ReadAll(c) // until the other side is done
				_, _ = io.WriteString(c, "got "+string(text))
				_ = c.Close()
			}()
		}
	}()
	l, slots := listen(), make(chan struct{}, 2)
	go func() { _ = relay(l, target.Addr().String(), slots) }()
	dial := func() *net.TCPConn {
		c, err := net.Dial("tcp4", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		return c.(*net.TCPConn)
	}
	ask := func(c *net.TCPConn, text string) string {
		_, _ = io.WriteString(c, text)
		_ = c.CloseWrite()
		answer, _ := io.ReadAll(c)
		return string(answer)
	}
	big := strings.Repeat("x", 1<<20)
	if got := ask(dial(), big); got != "got "+big {
		t.Errorf("%d bytes came back", len(got))
	}
	free := func() {
		t.Helper()
		for until := time.Now().Add(5 * time.Second); len(slots) > 0; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(until) {
				t.Fatal("a connection is never given up")
			}
		}
	}
	free()
	one, two := dial(), dial()
	for until := time.Now().Add(5 * time.Second); len(slots) < 2 && time.Now().Before(until); {
		time.Sleep(10 * time.Millisecond)
	}
	if got := ask(dial(), "a"); got != "" {
		t.Errorf("too many at once, but got %q", got)
	}
	_ = one.Close()
	if got := ask(two, "b"); got != "got b" {
		t.Errorf("got %q", got)
	}
	free()
	_ = target.Close()
	if got := ask(dial(), "c"); got != "" {
		t.Errorf("nothing is there, but got %q", got)
	}
	free()
}
