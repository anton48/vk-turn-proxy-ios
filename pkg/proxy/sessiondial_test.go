package proxy

// The session clients reach a host the app resolved before the tunnel by its
// addresses, and everything else by name as they did (sessiondial.go; issue
// #133: with the name left to the resolver, a tunnel whose resolver does not
// answer never got its second credential).
//
// The order rules are asked of the dialer with both dials stood in for — no
// socket, no resolver; one test goes through the real sockets and the dial
// hook; two go through the session clients themselves: what they dial with,
// and a request to a name no resolver knows.

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
)

// dialScript stands in for the two dials of a sessionDialer: it records what
// each was asked for and answers by address from fail (absent: a connection).
type dialScript struct {
	mu        sync.Mutex
	byAddress []string
	byName    []string
	fail      map[string]error
	silent    map[string]bool // an address that never answers: its dial ends with its context
	onAddress func(addr string)
}

func (d *dialScript) dialer(known map[string][]string) *sessionDialer {
	return &sessionDialer{
		known: func(h string) []string { return known[h] },
		byAddress: func(ctx context.Context, _, addr string) (net.Conn, error) {
			d.mu.Lock()
			d.byAddress = append(d.byAddress, addr)
			d.mu.Unlock()
			if d.onAddress != nil {
				d.onAddress(addr)
			}
			if d.silent[addr] {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			if err := d.fail[addr]; err != nil {
				return nil, err
			}
			return scriptedConn{addr}, nil
		},
		byName: func(_ context.Context, _, addr string) (net.Conn, error) {
			d.mu.Lock()
			d.byName = append(d.byName, addr)
			d.mu.Unlock()
			if err := d.fail[addr]; err != nil {
				return nil, err
			}
			return scriptedConn{addr}, nil
		},
	}
}

// scriptedConn is a connection that only knows what it was dialled to.
type scriptedConn struct{ to string }

func (scriptedConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (scriptedConn) Write(b []byte) (int, error)      { return len(b), nil }
func (scriptedConn) Close() error                     { return nil }
func (scriptedConn) LocalAddr() net.Addr              { return nil }
func (scriptedConn) RemoteAddr() net.Addr             { return nil }
func (scriptedConn) SetDeadline(time.Time) error      { return nil }
func (scriptedConn) SetReadDeadline(time.Time) error  { return nil }
func (scriptedConn) SetWriteDeadline(time.Time) error { return nil }

var errDeadAddress = errors.New("the test's dead address")

func TestAHostTheAppResolvedIsDialledByItsAddressesInOrder(t *testing.T) {
	known := map[string][]string{"calls.test": {"192.0.2.10", "192.0.2.11", "192.0.2.12"}}

	// The first address answers: it alone is dialled, and nothing goes by name.
	s := &dialScript{}
	conn, err := s.dialer(known).DialContext(context.Background(), "tcp", "calls.test:443")
	if err != nil || conn.(scriptedConn).to != "192.0.2.10:443" {
		t.Fatalf("dialled %v, %v — want the first resolved address", conn, err)
	}
	if !reflect.DeepEqual(s.byAddress, []string{"192.0.2.10:443"}) || len(s.byName) != 0 {
		t.Fatalf("by address %v, by name %v — want the first address alone", s.byAddress, s.byName)
	}

	// A dead address leaves the next one, in the map's order, with the port asked for.
	s = &dialScript{fail: map[string]error{"192.0.2.10:8443": errDeadAddress, "192.0.2.11:8443": errDeadAddress}}
	conn, err = s.dialer(known).Dial("tcp", "calls.test:8443")
	if err != nil || conn.(scriptedConn).to != "192.0.2.12:8443" {
		t.Fatalf("dialled %v, %v — want the third address behind two dead ones", conn, err)
	}
	if !reflect.DeepEqual(s.byAddress, []string{"192.0.2.10:8443", "192.0.2.11:8443", "192.0.2.12:8443"}) || len(s.byName) != 0 {
		t.Fatalf("by address %v, by name %v — want the three in order and the name not asked", s.byAddress, s.byName)
	}
}

func TestWhatTheAppDidNotResolveGoesToTheResolverByName(t *testing.T) {
	known := map[string][]string{"calls.test": {"192.0.2.10"}}
	for _, addr := range []string{
		"other.test:443",     // a host the map does not know — cookie mode's call API is named by VK's answer
		"192.0.2.77:443",     // an address literal: nothing to look up
		"[2001:db8::7]:443",  // …of either family
		"calls.test",         // no port: not ours to mend
		"CALLS.test.:443",    // another spelling is another key — it resolves as it always did
		"sub.calls.test:443", // a name under a known one is not that name
	} {
		s := &dialScript{}
		d := s.dialer(known)
		if addr == "192.0.2.77:443" || addr == "[2001:db8::7]:443" || addr == "calls.test" {
			d.known = func(string) []string {
				t.Errorf("%s: the map was asked, though there is no host name to ask it about", addr)
				return nil
			}
		}
		if _, err := d.DialContext(context.Background(), "tcp", addr); err != nil {
			t.Fatalf("%s: %v", addr, err)
		}
		if len(s.byAddress) != 0 || !reflect.DeepEqual(s.byName, []string{addr}) {
			t.Errorf("%s: by address %v, by name %v — want the name alone, as given", addr, s.byAddress, s.byName)
		}
	}
}

func TestWhenEveryResolvedAddressFailsTheNameIsAsked(t *testing.T) {
	known := map[string][]string{"calls.test": {"192.0.2.10", "192.0.2.11"}}
	s := &dialScript{fail: map[string]error{"192.0.2.10:443": errDeadAddress, "192.0.2.11:443": errDeadAddress}}
	conn, err := s.dialer(known).DialContext(context.Background(), "tcp", "calls.test:443")
	if err != nil || conn.(scriptedConn).to != "calls.test:443" {
		t.Fatalf("dialled %v, %v — want the name behind two dead addresses (stale addresses, a network with no IPv4 source)", conn, err)
	}
	if !reflect.DeepEqual(s.byAddress, []string{"192.0.2.10:443", "192.0.2.11:443"}) || !reflect.DeepEqual(s.byName, []string{"calls.test:443"}) {
		t.Fatalf("by address %v, by name %v — want both addresses, then the name once", s.byAddress, s.byName)
	}

	// And the name's own failure is what the caller is told — not an address's.
	errNoSuchHost := errors.New("the test's resolver has no such host")
	s = &dialScript{fail: map[string]error{"192.0.2.10:443": errDeadAddress, "192.0.2.11:443": errDeadAddress, "calls.test:443": errNoSuchHost}}
	if _, err := s.dialer(known).DialContext(context.Background(), "tcp", "calls.test:443"); !errors.Is(err, errNoSuchHost) {
		t.Fatalf("the error is %v — want the resolver's own", err)
	}
}

// A request that is over is not carried on: behind its end nothing is dialled,
// by address or by name — a cancelled mint must not open a connection.
func TestBehindARequestsEndNothingMoreIsDialled(t *testing.T) {
	known := map[string][]string{"calls.test": {"192.0.2.10", "192.0.2.11"}}
	ctx, cancel := context.WithCancel(context.Background())
	s := &dialScript{fail: map[string]error{"192.0.2.10:443": errDeadAddress}}
	s.onAddress = func(string) { cancel() } // the request ends while its first address is being dialled
	_, err := s.dialer(known).DialContext(ctx, "tcp", "calls.test:443")
	if !errors.Is(err, errDeadAddress) {
		t.Fatalf("the error is %v — want the dial's own", err)
	}
	if !reflect.DeepEqual(s.byAddress, []string{"192.0.2.10:443"}) || len(s.byName) != 0 {
		t.Fatalf("by address %v, by name %v — want one address and nothing behind the request's end", s.byAddress, s.byName)
	}
}

// The two dialers underneath: both carry the dial hook; the name has the
// request's whole time (as the library's own dialer had), an address a short
// one of its own — never longer than the request's.
// A silent address costs time, and a host has as many addresses as its name
// had: together they have a share of the request, and behind it the name is
// asked while the request still lives — however many addresses were left.
func TestSilentAddressesLeaveTheNameItsShareOfTheRequest(t *testing.T) {
	known := map[string][]string{"calls.test": {"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"}}
	for _, c := range []struct {
		what    string
		fail    map[string]error
		silent  map[string]bool
		dialled []string
	}{
		{"the first address is silent", nil,
			map[string]bool{"192.0.2.1:443": true}, []string{"192.0.2.1:443"}},
		{"the first refuses, the second is silent", map[string]error{"192.0.2.1:443": errors.New("refused")},
			map[string]bool{"192.0.2.2:443": true}, []string{"192.0.2.1:443", "192.0.2.2:443"}},
	} {
		script := &dialScript{fail: c.fail, silent: c.silent}
		d := script.dialer(known)
		d.addresses = 40 * time.Millisecond
		// The request's own end bounds the test: with no share the silent
		// address would hold the dial until it.
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		conn, err := d.DialContext(ctx, "tcp", "calls.test:443")
		alive := ctx.Err() == nil
		cancel()
		if err != nil {
			t.Errorf("%s: the dial failed (%v) — the name was not reached inside the request", c.what, err)
			continue
		}
		if !alive {
			t.Errorf("%s: the request had ended by the time the dial returned", c.what)
		}
		if got := conn.(scriptedConn).to; got != "calls.test:443" {
			t.Errorf("%s: connected to %s, want the name", c.what, got)
		}
		if !reflect.DeepEqual(script.byAddress, c.dialled) {
			t.Errorf("%s: addresses dialled %v, want %v — behind the share's end no further address is tried", c.what, script.byAddress, c.dialled)
		}
		if !reflect.DeepEqual(script.byName, []string{"calls.test:443"}) {
			t.Errorf("%s: by name %v, want the name once", c.what, script.byName)
		}
	}
	for _, c := range []struct{ timeout, share time.Duration }{
		{20 * time.Second, 10 * time.Second}, // the session clients' own: two silent addresses, and ten seconds for the name
		{3 * time.Second, 1500 * time.Millisecond},
		{0, 2 * sessionDialPerAddress},
	} {
		if got := newSessionDialer(c.timeout, nil).addresses; got != c.share {
			t.Errorf("a client with timeout %v: its addresses have %v together, want %v", c.timeout, got, c.share)
		}
	}
}

func TestTheDialersUnderASessionDialer(t *testing.T) {
	seen := []string{}
	h := func(network, address string) error { seen = append(seen, address); return nil }
	SetDialHook(h)
	t.Cleanup(func() { SetDialHook(nil) })

	named, each := sessionDialers(20*time.Second, nil)
	if named.Timeout != 20*time.Second || each.Timeout != sessionDialPerAddress {
		t.Fatalf("timeouts %v / %v — want the request's 20s for the name and %v an address", named.Timeout, each.Timeout, sessionDialPerAddress)
	}
	if sessionDialPerAddress >= 20*time.Second/2 {
		t.Fatalf("an address's %v leaves no time for a second one inside a request's 20s", sessionDialPerAddress)
	}
	if named.LocalAddr != nil || each.LocalAddr != nil {
		t.Fatal("a local address appeared from nowhere")
	}
	if named.Control == nil || each.Control == nil {
		t.Fatal("a dialer without Control dials around the hook")
	}
	_ = named.Control("tcp4", "203.0.113.7:443", nil)
	_ = each.Control("tcp4", "203.0.113.8:443", nil)
	if !reflect.DeepEqual(seen, []string{"203.0.113.7:443", "203.0.113.8:443"}) {
		t.Fatalf("the hook saw %v — want both dialers' addresses", seen)
	}

	// A request shorter than an address's time bounds the address too.
	if _, each := sessionDialers(2*time.Second, nil); each.Timeout != 2*time.Second {
		t.Fatalf("an address has %v inside a 2s request", each.Timeout)
	}
	la := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}
	if named, each := sessionDialers(20*time.Second, la); named.LocalAddr != la || each.LocalAddr != la {
		t.Fatalf("the client's local address is not on both dialers: %v / %v", named.LocalAddr, each.LocalAddr)
	}
}

// Through real sockets: a name no resolver knows, resolved "by the app" to
// the loopback listener, is connected to — and the dial hook is told the
// address.
func TestANameIsReachedThroughItsResolvedAddress(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- struct{}{}
			_ = c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	var mu sync.Mutex
	var hooked []string
	SetDialHook(func(_, address string) error { mu.Lock(); hooked = append(hooked, address); mu.Unlock(); return nil })
	t.Cleanup(func() { SetDialHook(nil) })

	d := newSessionDialer(5*time.Second, nil)
	d.known = func(h string) []string {
		if h == "mint.test" {
			return []string{"127.0.0.1"}
		}
		return nil
	}
	d.byName = func(context.Context, string, string) (net.Conn, error) {
		t.Error("the name went to the resolver though the app had resolved it")
		return nil, errDeadAddress
	}
	conn, err := d.DialContext(context.Background(), "tcp", net.JoinHostPort("mint.test", port))
	if err != nil {
		t.Fatalf("a resolved name did not connect: %v", err)
	}
	_ = conn.Close()
	select {
	case <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("the listener at the resolved address saw no connection")
	}
	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(hooked, []string{"127.0.0.1:" + port}) {
		t.Fatalf("the dial hook saw %v — want the resolved address", hooked)
	}
}

// The session clients are BUILT with this dialer — both constructors — and it
// reads the map the app fills (SetVKHostIPs), not a copy of its own.
func TestTheSessionClientsDialWithTheSessionDialer(t *testing.T) {
	if vkSessionClientExtraOptions != nil {
		t.Fatal("a test seam is still set: this test is about the production options")
	}
	shared, err := newVKSessionClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	SetVKHostIPs(map[string][]string{"wiring.test": {"192.0.2.33", "192.0.2.34"}})
	t.Cleanup(func() { SetVKHostIPs(nil) })
	for name, dialer := range map[string]any{
		"newVKSessionClient":    shared.GetDialer(),
		"newFreshSessionClient": newFreshSessionClient().GetDialer(),
	} {
		d, ok := dialer.(*sessionDialer)
		if !ok {
			t.Errorf("%s dials with %T — want the session dialer: a host the app resolved would go to the resolver by name", name, dialer)
			continue
		}
		if got := d.known("wiring.test"); !reflect.DeepEqual(got, []string{"192.0.2.33", "192.0.2.34"}) {
			t.Errorf("%s's dialer knows %v for a host the app resolved", name, got)
		}
		if d.byName == nil || d.byAddress == nil {
			t.Errorf("%s's dialer lacks a dial", name)
		}
	}
}

// And end to end: a request by the session client to a name NO resolver knows
// arrives — at the address the app resolved — with the name in its Host
// header. Without the dialer this request has nowhere to go.
func TestARequestToAResolvedNameArrivesWithTheNameInItsHost(t *testing.T) {
	var mu sync.Mutex
	var hosts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hosts = append(hosts, r.Host)
		mu.Unlock()
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))

	SetVKHostIPs(map[string][]string{"mint.test": {"127.0.0.1"}})
	t.Cleanup(func() { SetVKHostIPs(nil) })

	client := newFreshSessionClient()
	req, err := fhttp.NewRequest("GET", "http://"+net.JoinHostPort("mint.test", port)+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("the request to a resolved name failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "ok" {
		t.Fatalf("answered %d %q", resp.StatusCode, body)
	}
	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(hosts, []string{"mint.test:" + port}) {
		t.Fatalf("the server saw Host %v — want the name, not the address dialled", hosts)
	}
}
