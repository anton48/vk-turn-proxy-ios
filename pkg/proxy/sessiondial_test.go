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
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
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
	silent    map[string]bool // an address that never answers: its dial ends with its context…
	silentFor time.Duration   // …or, if set, by itself after this long, as a dialer with a timeout does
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
				if d.silentFor <= 0 {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				gaveUp := time.NewTimer(d.silentFor)
				defer gaveUp.Stop()
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-gaveUp.C:
					return nil, errors.New("i/o timeout")
				}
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
// asked while the request still lives — every address having had its part.
func TestSilentAddressesLeaveTheNameItsShareOfTheRequest(t *testing.T) {
	known := map[string][]string{"calls.test": {"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"}}
	// On a clock the test owns: each address's part of the share is a few
	// milliseconds here, and on the machine's clock a loaded run did not get
	// through four of them in time (one processor and one busy goroutine: red
	// every time).
	for _, c := range []struct {
		what    string
		fail    map[string]error
		silent  map[string]bool
		dialled []string
	}{
		{"every address is silent", nil,
			map[string]bool{"192.0.2.1:443": true, "192.0.2.2:443": true, "192.0.2.3:443": true, "192.0.2.4:443": true},
			[]string{"192.0.2.1:443", "192.0.2.2:443", "192.0.2.3:443", "192.0.2.4:443"}},
		{"the first refuses, the rest are silent", map[string]error{"192.0.2.1:443": errors.New("refused")},
			map[string]bool{"192.0.2.2:443": true, "192.0.2.3:443": true, "192.0.2.4:443": true},
			[]string{"192.0.2.1:443", "192.0.2.2:443", "192.0.2.3:443", "192.0.2.4:443"}},
	} {
		t.Run(c.what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const share = 40 * time.Millisecond
				script := &dialScript{fail: c.fail, silent: c.silent}
				d := script.dialer(known)
				d.addresses = share
				// The request's own end bounds the test: with no share the
				// silent address would hold the dial until it.
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				start := time.Now()
				conn, err := d.DialContext(ctx, "tcp", "calls.test:443")
				took := time.Since(start)
				if err != nil {
					t.Fatalf("the dial failed (%v) — the name was not reached inside the request", err)
				}
				if ctx.Err() != nil {
					t.Errorf("the request had ended by the time the dial returned")
				}
				if got := conn.(scriptedConn).to; got != "calls.test:443" {
					t.Errorf("connected to %s, want the name", got)
				}
				if !reflect.DeepEqual(script.byAddress, c.dialled) {
					t.Errorf("addresses dialled %v, want %v — each once, inside the share", script.byAddress, c.dialled)
				}
				if !reflect.DeepEqual(script.byName, []string{"calls.test:443"}) {
					t.Errorf("by name %v, want the name once", script.byName)
				}
				if diff := took - share; diff < -time.Microsecond || diff > time.Microsecond {
					t.Errorf("the name was asked %v into the request, want at the share's end, %v", took, share)
				}
			})
		})
	}
	// An address that comes back LATE — behind the share's end — leaves the
	// rest nothing: they are not dialled, the name is.
	t.Run("an address that comes back late", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			late := &dialScript{fail: map[string]error{"192.0.2.1:443": errors.New("i/o timeout")}}
			late.onAddress = func(string) { time.Sleep(60 * time.Millisecond) }
			d := late.dialer(known)
			d.addresses = 40 * time.Millisecond
			conn, err := d.DialContext(context.Background(), "tcp", "calls.test:443")
			if err != nil {
				t.Fatal(err)
			}
			if got := conn.(scriptedConn).to; got != "calls.test:443" || !reflect.DeepEqual(late.byAddress, []string{"192.0.2.1:443"}) {
				t.Errorf("behind an address that overran the share: connected to %s with %v dialled, want the name and the first address alone", got, late.byAddress)
			}
		})
	})
	for _, c := range []struct{ timeout, share time.Duration }{
		{20 * time.Second, 10 * time.Second}, // the session clients' own: ten seconds for the addresses, ten for the name
		{3 * time.Second, 1500 * time.Millisecond},
		{0, 2 * sessionDialPerAddress},
	} {
		if got := newSessionDialer(c.timeout, nil).addresses; got != c.share {
			t.Errorf("a client with timeout %v: its addresses have %v together, want %v", c.timeout, got, c.share)
		}
	}
}

// The request that dials may have less time than its client: a context of its
// own (the cookie mode's ask-again has ten seconds, a caller's may have any).
// The addresses' share is of THAT time — whatever the request's end, the name
// is asked no later than half-way to it, and with a request that has no end
// of its own the client's share stands. Swept over the request's time and the
// number of silent addresses, on a clock the test owns; a silent address is
// given up by its own dialer after sessionDialPerAddress, as the real one's.
func TestTheNameIsAskedByHalfOfWhateverTimeTheRequestHas(t *testing.T) {
	const client = 20 * time.Second // the session clients' own timeout
	budgets := []time.Duration{0, 100 * time.Millisecond, 400 * time.Millisecond, time.Second, 4 * time.Second,
		9900 * time.Millisecond, 10 * time.Second, 10100 * time.Millisecond, 15 * time.Second,
		19900 * time.Millisecond, 20 * time.Second, 20100 * time.Millisecond, 30 * time.Second, 5 * time.Minute}
	// The ceiling: the session clients' own, and none (a dialer built without
	// one still owes the name half of a request that has an end).
	for _, ceiling := range []time.Duration{sessionDialAddressesShare(client), 0} {
		for _, budget := range budgets { // 0: the request has no end of its own
			for silent := 1; silent <= 5; silent++ {
				name := fmt.Sprintf("ceiling %v, request %v, %d silent addresses", ceiling, budget, silent)
				t.Run(name, func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						silentSweepCase(t, name, ceiling, budget, silent)
					})
				})
			}
		}
	}
}

func silentSweepCase(t *testing.T, name string, ceiling, budget time.Duration, silent int) {
	var ips []string
	quiet := map[string]bool{}
	for i := 1; i <= silent; i++ {
		ips = append(ips, fmt.Sprintf("192.0.2.%d", i))
		quiet[fmt.Sprintf("192.0.2.%d:443", i)] = true
	}
	script := &dialScript{silent: quiet, silentFor: sessionDialPerAddress}
	d := script.dialer(map[string][]string{"calls.test": ips})
	d.addresses = ceiling
	ctx, cancel := context.Background(), context.CancelFunc(func() {})
	if budget > 0 {
		ctx, cancel = context.WithTimeout(ctx, budget)
	}
	defer cancel()
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp", "calls.test:443")
	took := time.Since(start)
	if err != nil {
		t.Fatalf("%s: the dial failed (%v) after %v — the name was never asked", name, err, took)
	}
	if got := conn.(scriptedConn).to; got != "calls.test:443" {
		t.Errorf("%s: connected to %s, want the name", name, got)
	}
	// What the addresses may take: half the request's own time, never more
	// than the ceiling (0: no share at all — every address has its time);
	// the name is asked at that moment, or sooner if every address gave up
	// before it.
	share := ceiling
	if budget > 0 && (share == 0 || budget/2 < share) {
		share = budget / 2
	}
	want := time.Duration(silent) * sessionDialPerAddress
	if share > 0 && want > share {
		want = share
	}
	if took != want {
		t.Errorf("%s: the name was asked %v into the request, want %v", name, took, want)
	}
	if budget > 0 && took > budget/2 {
		t.Errorf("%s: the name was asked %v into a request of %v — later than half-way", name, took, budget)
	}
	if len(script.byAddress) != silent {
		t.Errorf("%s: %d addresses dialled, want every one of the %d — the share is divided among them", name, len(script.byAddress), silent)
	}
}

// The addresses' share is DIVIDED among the addresses still to be tried, so a
// silent one cannot take it all: an address that answers is reached wherever
// it stands in the list, and the name is not asked. (A request of ten seconds
// with a silent first address and a live second one went to the name after
// five — and where the name cannot be resolved, which is what the map is for,
// that was the request.) An address that refuses costs nothing and its time
// goes to the rest. Swept as the other: the ceiling, the request's time, the
// number of addresses, where the live one stands, a refusing one in front.
func TestAnAddressThatAnswersIsReachedBehindSilentOnes(t *testing.T) {
	const client = 20 * time.Second
	budgets := []time.Duration{0, 400 * time.Millisecond, time.Second, 4 * time.Second, 10 * time.Second,
		15 * time.Second, 20 * time.Second, 30 * time.Second, 5 * time.Minute}
	for _, ceiling := range []time.Duration{sessionDialAddressesShare(client), 0} {
		for _, budget := range budgets {
			for total := 1; total <= 5; total++ {
				for live := 0; live < total; live++ {
					for _, refusing := range []bool{false, true} {
						if refusing && live == 0 {
							continue // the refusing address stands first, the live one behind it
						}
						name := fmt.Sprintf("ceiling %v, request %v, %d addresses, the live one at %d, refusing first %v", ceiling, budget, total, live+1, refusing)
						t.Run(name, func(t *testing.T) {
							synctest.Test(t, func(t *testing.T) {
								liveBehindSilentCase(t, name, ceiling, budget, total, live, refusing)
							})
						})
					}
				}
			}
		}
	}
}

func liveBehindSilentCase(t *testing.T, name string, ceiling, budget time.Duration, total, live int, refusing bool) {
	var ips []string
	quiet, fail := map[string]bool{}, map[string]error{}
	for i := 0; i < total; i++ {
		ips = append(ips, fmt.Sprintf("192.0.2.%d", i+1))
		at := fmt.Sprintf("192.0.2.%d:443", i+1)
		switch {
		case i == 0 && refusing:
			fail[at] = errors.New("connection refused")
		case i != live:
			quiet[at] = true
		}
	}
	script := &dialScript{silent: quiet, fail: fail, silentFor: sessionDialPerAddress}
	d := script.dialer(map[string][]string{"calls.test": ips})
	d.addresses = ceiling
	ctx, cancel := context.Background(), context.CancelFunc(func() {})
	if budget > 0 {
		ctx, cancel = context.WithTimeout(ctx, budget)
	}
	defer cancel()
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp", "calls.test:443")
	took := time.Since(start)
	if err != nil {
		t.Fatalf("%s: the dial failed (%v) after %v", name, err, took)
	}
	if got, want := conn.(scriptedConn).to, fmt.Sprintf("192.0.2.%d:443", live+1); got != want {
		t.Fatalf("%s: connected to %s after %v, want the address that answers, %s (by name: %v)", name, got, took, want, script.byName)
	}
	if len(script.byName) != 0 {
		t.Errorf("%s: the name was asked (%v) though an address answered", name, script.byName)
	}
	// What each silent address in front of the live one cost: its equal part
	// of the share among the addresses that take time (a refusing one takes
	// none), and never more than an address's own five seconds.
	share := ceiling
	if budget > 0 && (share == 0 || budget/2 < share) {
		share = budget / 2
	}
	timed, before := total, live
	if refusing {
		timed, before = total-1, live-1
	}
	each := sessionDialPerAddress
	if share > 0 && share/time.Duration(timed) < each {
		each = share / time.Duration(timed)
	}
	want := time.Duration(before) * each
	if diff := took - want; diff < -time.Microsecond || diff > time.Microsecond {
		t.Errorf("%s: the live address answered %v into the request, want %v (%d silent in front, %v each)", name, took, want, before, each)
	}
	if len(script.byAddress) != live+1 {
		t.Errorf("%s: %d addresses dialled, want %d", name, len(script.byAddress), live+1)
	}
}

// And through the client cookie mode asks with, over real sockets: two
// addresses resolved by the app, the first silent, the second the server's;
// no resolver. A request with its own, shorter, time arrives all the same.
func TestARequestReachesTheSecondAddressWhenTheFirstIsSilentAndNoNameResolves(t *testing.T) {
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

	SetVKHostIPs(map[string][]string{"mint.test": {"192.0.2.1", "127.0.0.1"}})
	t.Cleanup(func() { SetVKHostIPs(nil) })

	client := newFreshSessionClient()
	d, ok := client.GetDialer().(*sessionDialer)
	if !ok {
		t.Fatalf("the client dials with %T, want the session dialer", client.GetDialer())
	}
	var silentDials, nameDials int
	real := d.byAddress
	d.byAddress = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == net.JoinHostPort("192.0.2.1", port) { // the silent one: never a packet, only its time
			mu.Lock()
			silentDials++
			mu.Unlock()
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return real(ctx, network, addr)
	}
	d.byName = func(context.Context, string, string) (net.Conn, error) {
		mu.Lock()
		nameDials++
		mu.Unlock()
		return nil, errors.New("no resolver answers in this test")
	}

	// The request's own time, as the cookie mode's ask-again has its own:
	// two seconds here, so its addresses have one and each of the two a half.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := fhttp.NewRequestWithContext(ctx, "GET", "http://"+net.JoinHostPort("mint.test", port)+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	resp, err := client.Do(req)
	took := time.Since(start)
	mu.Lock()
	silent, named := silentDials, nameDials
	mu.Unlock()
	if err != nil {
		t.Fatalf("the request failed after %v (%v) — the silent address was dialled %d time(s), the name %d: the second address was never reached", took, err, silent, named)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "ok" {
		t.Fatalf("status %d, body %q", resp.StatusCode, body)
	}
	if silent != 1 || named != 0 {
		t.Errorf("the silent address was dialled %d time(s) and the name %d, want 1 and 0", silent, named)
	}
	if took < 400*time.Millisecond || took > 1500*time.Millisecond {
		t.Errorf("the request took %v, want about the half second the silent address was given", took)
	}
	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(hosts, []string{"mint.test:" + port}) {
		t.Fatalf("the server saw the hosts %v, want the name once", hosts)
	}
}

// A request whose time is already over dials nothing at all.
func TestARequestWithNoTimeLeftDialsNothing(t *testing.T) {
	script := &dialScript{}
	d := script.dialer(map[string][]string{"calls.test": {"192.0.2.1"}})
	d.addresses = 10 * time.Second
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if conn, err := d.DialContext(ctx, "tcp", "calls.test:443"); err == nil {
		t.Errorf("a dial with the request over returned a connection to %s", conn.(scriptedConn).to)
	}
	if len(script.byAddress)+len(script.byName) != 0 {
		t.Errorf("dialled %v by address and %v by name behind the request's end", script.byAddress, script.byName)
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

// The map is a START's own: a start or a probe that carries none empties it,
// and the session clients then go by name. (The processes outlive a start —
// the extension's across connects, the app's across probes.)
func TestAStartWithNoAddressesEmptiesTheMapOfTheOneBefore(t *testing.T) {
	t.Cleanup(func() { SetVKHostIPs(nil) })
	SetVKHostIPs(map[string][]string{"earlier.test": {"192.0.2.9"}})
	for _, none := range []map[string][]string{nil, {}} {
		SetVKHostIPs(map[string][]string{"earlier.test": {"192.0.2.9"}})
		SetVKHostIPs(none)
		if got := resolvedVKHostIPs("earlier.test"); len(got) != 0 {
			t.Errorf("behind a start with no addresses (%#v) the earlier start's are still there: %v", none, got)
		}
	}
	script := &dialScript{}
	d := script.dialer(nil)
	d.known = resolvedVKHostIPs
	if _, err := d.DialContext(context.Background(), "tcp", "earlier.test:443"); err != nil {
		t.Fatal(err)
	}
	if len(script.byAddress) != 0 || !reflect.DeepEqual(script.byName, []string{"earlier.test:443"}) {
		t.Errorf("dialled %v by address and %v by name, want the name alone", script.byAddress, script.byName)
	}
}

// …and the bridge hands the map over at every start and every probe, whatever
// it holds: read on the AST of the bridge's two files — each call of
// proxy.SetVKHostIPs is a statement of its function's own body, under no
// condition (a call inside `if len(…) > 0` left the last start's map standing
// when a start carried none), and there are the three of them: the native
// start, the csqtt start, the probe.
func TestEveryStartAndProbeHandsItsAddressMapOver(t *testing.T) {
	fset := token.NewFileSet()
	found := map[string]int{}
	for _, name := range []string{"bridge.go", "csqtt_bridge.go"} {
		path := filepath.Join("..", "..", "WireGuardBridge", name)
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		isSet := func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return false
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "SetVKHostIPs" {
				return false
			}
			pkg, ok := sel.X.(*ast.Ident)
			return ok && pkg.Name == "proxy"
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			all := 0
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if isSet(n) {
					all++
				}
				return true
			})
			top := 0
			for _, stmt := range fn.Body.List {
				if es, ok := stmt.(*ast.ExprStmt); ok && isSet(es.X) {
					top++
				}
			}
			if all != top {
				t.Errorf("%s: %s calls proxy.SetVKHostIPs %d time(s) under a condition or in a nested block — a start that carries no addresses must still replace the map", name, fn.Name.Name, all-top)
			}
			if all > 0 {
				found[fn.Name.Name] += all
			}
		}
	}
	want := map[string]int{"wgStartVKBootstrap": 1, "wgProbeVKCreds": 1}
	csqttStarts := 0
	for fn, n := range found {
		if want[fn] == 0 {
			csqttStarts += n
			continue
		}
		if n != want[fn] {
			t.Errorf("%s hands the map over %d times, want %d", fn, n, want[fn])
		}
	}
	if len(found) != 3 || csqttStarts != 1 || found["wgStartVKBootstrap"] != 1 || found["wgProbeVKCreds"] != 1 {
		t.Errorf("the map is handed over by %v — want the native start, the probe and the csqtt start, once each", found)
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
