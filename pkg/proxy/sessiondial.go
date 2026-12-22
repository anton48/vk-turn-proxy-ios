package proxy

// The session clients' dialer: a host the app resolved before the tunnel is
// reached by those addresses, not by its name.
//
// 🚨 WHY. Every request for credentials — cookie mode, the VK Calls path, the
// WorkSpace guest join and the call's creation — goes through a session client
// (newVKSessionClient, newFreshSessionClient). The app resolves VK's hosts in
// its own process before the tunnel is up and hands the addresses over
// (SetVKHostIPs); for a long time only the browser-TLS transport read them
// (dialBrowserTLS), and that transport serves the captcha's PoW client alone.
// The session clients handed the NAME to the system's resolver. Inside the
// extension that resolver works on iOS with the tunnel up, which is why nobody
// saw it; where it does not — the iOS build run on macOS, issue #133: every
// lookup behind the first credential timed out and the pool stayed at one
// connection — a tunnel cannot mint its way to a second credential.
//
// So: a host the map knows is dialled address by address, in the map's order.
// The name still goes into TLS and into the Host header — the library takes
// both from the request, not from what was dialled. A host the map does not
// know (cookie mode is NAMED its call API by VK's answer), an address literal,
// and a host whose every address failed go to the resolver by name, exactly as
// before this file: the map is a way around the resolver, never a wall in
// front of it. The addresses are IPv4 and were true when the app resolved
// them; on a network with no IPv4 source they fail at once (EADDRNOTAVAIL) and
// the name is what remains.
//
// 🚨 The addresses TOGETHER have half the request's time, never all of it. An
// address that refuses costs nothing; one that is silent costs its five
// seconds, and a host has as many addresses as its name had — four silent ones
// would be the request's whole twenty seconds, every request, with the name
// never asked. Addresses go silent for good where the network changes under a
// long tunnel, and the name is what worked there before this file: its half
// is kept for it.
//
// 🚨 And the share is DIVIDED among the addresses still to be tried, each
// time anew: a silent address takes its part and no more, so the one behind
// it is reached — with the share handed out first come, first served, a
// ten-second request spent its five seconds on a silent first address and
// never dialled a second that would have answered, and where no resolver
// answers (what the map is for) that was the request. An address that refuses
// costs nothing, and its part goes to the rest; no address has more than
// sessionDialPerAddress, whatever its part.
//
// 🚨 "The request's time" is read off the request that DIALS (its context's
// deadline — the library puts the client's timeout there too), at the dial:
// a request may have less than its client (the cookie mode's ask-again has
// ten seconds), and a share computed once from the client's twenty was all of
// such a request. The client's own share (sessionDialAddressesShare) is the
// ceiling, and what a dial with no deadline at all goes by.
//
// The dialer underneath is vkDiagDialer's: the dial hook and the line that
// names the address are on every address tried (dialhook.go).

import (
	"context"
	"log"
	"net"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	tls_client "github.com/bogdanfinn/tls-client"
	"golang.org/x/net/proxy"
)

// sessionDialPerAddress is the most one pre-resolved address may take, however
// large its part of the share (DialContext): the dialer's own timeout.
const sessionDialPerAddress = 5 * time.Second

// sessionDialer is what the session clients dial with. known answers with the
// addresses the app resolved for a host (nil: none); byName is the dial this
// file replaced — the name, by the system's resolver; byAddress dials one
// address literal under sessionDialPerAddress.
type sessionDialer struct {
	known     func(host string) []string
	byName    func(ctx context.Context, network, addr string) (net.Conn, error)
	byAddress func(ctx context.Context, network, addr string) (net.Conn, error)
	addresses time.Duration // the most the addresses may take together, whatever the request (0: no ceiling)
}

// newSessionDialer builds the dialer for a client whose whole request may take
// timeout, from localAddr if the client was given one.
func newSessionDialer(timeout time.Duration, localAddr *net.TCPAddr) *sessionDialer {
	named, each := sessionDialers(timeout, localAddr)
	return &sessionDialer{known: resolvedVKHostIPs, byName: named.DialContext, byAddress: each.DialContext, addresses: sessionDialAddressesShare(timeout)}
}

// sessionDialAddressesShare is the ceiling on how long a host's pre-resolved
// addresses may be tried, all of them together, by a client whose requests may
// take timeout: half of it. A client with no timeout of its own gives them two
// addresses' worth. What one dial gets is shareOf's to say.
func sessionDialAddressesShare(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return 2 * sessionDialPerAddress
	}
	return timeout / 2
}

// sessionDialers are the two dialers under a sessionDialer, both vkDiagDialer's
// (the dial hook, the line that names the address): named has the request's
// whole time, as the library's own dialer had; each has an address's.
func sessionDialers(timeout time.Duration, localAddr *net.TCPAddr) (named, each net.Dialer) {
	named, each = vkDiagDialer(), vkDiagDialer()
	named.Timeout = timeout
	each.Timeout = sessionDialPerAddress
	if timeout > 0 && timeout < each.Timeout {
		each.Timeout = timeout
	}
	if localAddr != nil {
		named.LocalAddr, each.LocalAddr = localAddr, localAddr
	}
	return named, each
}

// sessionDialerFactory is the library's hook for the whole dialer
// (tls_client.WithProxyDialerFactory): it is asked with no proxy URL, and what
// it returns takes the place of the library's own direct dialer.
func sessionDialerFactory(_ string, timeout time.Duration, localAddr *net.TCPAddr, _ fhttp.Header, _ tls_client.Logger) (proxy.ContextDialer, error) {
	return newSessionDialer(timeout, localAddr), nil
}

func (s *sessionDialer) Dial(network, addr string) (net.Conn, error) {
	return s.DialContext(context.Background(), network, addr)
}

// shareOf is how long the addresses may be tried, together, in the dial that
// begins at now under ctx: half of what the request still has, and never more
// than the client's ceiling; 0 is no bound (no deadline, no ceiling). over: the
// request's deadline has passed.
func (s *sessionDialer) shareOf(ctx context.Context, now time.Time) (share time.Duration, over bool) {
	share = s.addresses
	end, ends := ctx.Deadline()
	if !ends {
		return share, false
	}
	left := end.Sub(now)
	if left <= 0 {
		return 0, true
	}
	if half := left / 2; share <= 0 || half < share {
		share = half
	}
	return share, false
}

func (s *sessionDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || net.ParseIP(host) != nil {
		return s.byName(ctx, network, addr)
	}
	ips := s.known(host)
	if len(ips) == 0 {
		return s.byName(ctx, network, addr)
	}
	share, over := s.shareOf(ctx, time.Now())
	if over {
		return nil, context.DeadlineExceeded // the request's time is up: nothing is dialled for it
	}
	spent := time.Time{} // where the addresses' stretch of the request ends
	if share > 0 {
		spent = time.Now().Add(share)
	}
	var last error
	tried := 0
	for i, ip := range ips {
		each, done := ctx, context.CancelFunc(func() {})
		if share > 0 {
			left := time.Until(spent)
			if left <= 0 {
				break // the addresses' share is spent: what is left of the request is the name's
			}
			// This address's part: what is left of the share, divided among
			// the addresses still to be tried, this one included.
			each, done = context.WithTimeout(ctx, left/time.Duration(len(ips)-i))
		}
		conn, derr := s.byAddress(each, network, net.JoinHostPort(ip, port))
		done()
		if derr == nil {
			return conn, nil
		}
		last, tried = derr, tried+1
		if ctx.Err() != nil {
			return nil, derr // the request itself is over: nothing is tried behind it
		}
	}
	log.Printf("session dial: none of the %d addresses tried (of %d resolved before the tunnel) answered for %s (the last: %v) — its name goes to the resolver", tried, len(ips), host, last)
	return s.byName(ctx, network, addr)
}
