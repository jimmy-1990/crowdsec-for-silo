package main

import (
	"context"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

// "helper relay" is for reverse proxies on more networks than the one that Docker opens CrowdSec's
// port on, such as a VPN. It passes their connections on to CrowdSec and to "helper lists". Docker
// itself can't start a container while one of its addresses is missing, so a VPN that comes up late
// would stop CrowdSec, and with it the bans everywhere. This can wait for an address.
//
// It runs on the machine's own network, without any rights there.
const (
	relayMost  = 256 // connections at the same time. A proxy needs about three.
	relayAgain = 30 * time.Second
)

// relayable says whether it's fine to listen on this address. It must never be a public one.
func relayable(address string) bool {
	a, err := netip.ParseAddr(address)
	return err == nil && a.Is4() && (a.IsPrivate() || sharedAddresses.Contains(a))
}

// listenEarly also works while this machine doesn't have the address yet.
func listenEarly(ctx context.Context, address string) (net.Listener, error) {
	early := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		if e := c.Control(func(fd uintptr) {
			err = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_FREEBIND, 1)
		}); e != nil {
			return e
		}
		return err
	}}
	return early.Listen(ctx, "tcp4", address)
}

// relay passes every connection on until the listener is closed.
func relay(l net.Listener, to string, slots chan struct{}) error {
	for {
		from, err := l.Accept()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				pass(from, to)
			}()
		default:
			_ = from.Close()
		}
	}
}

func pass(from net.Conn, to string) {
	defer func() { _ = from.Close() }()
	target, err := net.DialTimeout("tcp", to, 10*time.Second)
	if err != nil {
		log.Print(err) // the proxy tries again by itself
		return
	}
	defer func() { _ = target.Close() }()
	var wg sync.WaitGroup
	one := func(to, from net.Conn) {
		_, err := io.Copy(to, from)
		if half, ok := to.(*net.TCPConn); ok && err == nil {
			_ = half.CloseWrite() // the answer may still be on its way
			return
		}
		_ = to.Close()
		_ = from.Close()
	}
	wg.Go(func() { one(target, from) })
	wg.Go(func() { one(from, target) })
	wg.Wait()
}

func serveRelay() {
	target := os.Getenv("LAPI_ADDRESS")
	slots := make(chan struct{}, relayMost)
	var wg sync.WaitGroup
	for address := range strings.SplitSeq(os.Getenv("PROXY_ADDRESSES"), ",") {
		address = strings.TrimSpace(address)
		switch {
		case address == "" || address == target: // Docker has opened that one
			continue
		case !relayable(address):
			log.Printf("%q in PROXY_ADDRESSES isn't a private IPv4 address, so nothing listens there", address)
			continue
		}
		for _, port := range []string{os.Getenv("LAPI_PORT"), os.Getenv("LISTS_PORT")} {
			wg.Go(func() {
				for {
					l, err := listenEarly(context.Background(), net.JoinHostPort(address, port))
					if err == nil {
						log.Printf("listening on %s", l.Addr())
						err = relay(l, net.JoinHostPort(target, port), slots)
						_ = l.Close()
					}
					log.Print(err)
					time.Sleep(relayAgain)
				}
			})
		}
	}
	wg.Wait()
	for { // nothing to do. Stopping would only make Docker start it again.
		time.Sleep(time.Hour)
	}
}
