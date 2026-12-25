package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ── A relay that cannot reach the peer, and a start that is alone ────────────
//
// A field log of 2026-12-18 (cookie mode, one call): one of the call's two
// relays accepts every Allocate and never carries the handshake to that
// user's server. Behind a stop the other relay — the one everything ran on —
// stands under the cache file's stamp; the dead one, not used lately, is the
// only relay that is free. The bootstrap's connection is ALONE: nobody is up
// to witness the dead relay, the alternate the peer probe would explore is
// "not ready", and the start sat on the dead relay until the stamp ran out —
// past the app's two minutes, or to the bootstrap's last attempt.

// deadRelayStart is one such restart, told by what conn 0 was handed.
type deadRelayStart struct {
	dials []string      // "<relay>@<second>", in order
	at    time.Duration // when conn 0 was up
	up    bool
}

func (s deadRelayStart) on(relay string) (n int) {
	for _, d := range s.dials {
		if strings.HasPrefix(d, relay+"@") {
			n++
		}
	}
	return n
}

// deadRelayWorld is a restart beside a relay that does not reach the peer: a
// session on the relays `used` (six connections on each, a minute), a stop,
// and `gap` later a start on the saved file with the app's fresh seed naming
// `order`. A relay of `dead` accepts an Allocate and its handshake times out
// at 15 s — for good, or (heals) until that long behind the START, a failure
// that was the moment's and not the relay's; a relay of `held` refuses every
// Allocate until that long behind the STOP (it has not let the old seats go).
// VK names `order` at every mint.
type deadRelayWorld struct {
	order, used []string
	dead        map[string]bool
	heals       map[string]time.Duration
	gap         time.Duration
	held        map[string]time.Duration
}

func restartBesideADeadRelay(t *testing.T, order, used []string, dead map[string]bool, gap time.Duration, held map[string]time.Duration) deadRelayStart {
	t.Helper()
	return deadRelayWorld{order: order, used: used, dead: dead, gap: gap, held: held}.restart(t)
}

func (w deadRelayWorld) restart(t *testing.T) deadRelayStart {
	t.Helper()
	order, used, dead, gap, held := w.order, w.used, w.dead, w.gap, w.held
	path := filepath.Join(t.TempDir(), "creds-pool.json")
	mint := func(context.Context, string, string) (*TURNCreds, error) {
		return &TURNCreds{Username: futureUser("vk"), Password: "p", Address: order[0], Addresses: append([]string(nil), order...)}, nil
	}
	pool := func(ctx context.Context, seed string) *credPool {
		cookieTestMode(t)
		standInForVK(mint)
		var cp *credPool
		cp = newCredPool(ctx, 2, 2*time.Minute, path, func(_ bool, slot int) (string, *TURNCreds, error) {
			mctx, done := context.WithTimeout(context.Background(), 30*time.Second)
			defer done()
			c, err := cookieCredForSlot(mctx, slot, cp.overrideServers(), cp.heldRelaysExcept(slot), cp.quarantinedRelays(), cp.unansweredRelays())
			if err != nil {
				return "", nil, err
			}
			return c.Address, c, nil
		}, withControlTCP(true))
		cp.setColdStartTarget(6)
		cp.seedSlot(0, order[0], &TURNCreds{Username: futureUser(seed), Password: "p", Address: order[0], Addresses: append([]string(nil), order...)})
		return cp
	}

	// the session that ran
	ctx, cancel := context.WithCancel(context.Background())
	cp := pool(ctx, "first")
	type lease struct {
		slot  int
		creds *TURNCreds
		addr  string
	}
	var out []lease
	for conn := 0; conn < 20 && len(out) < 6*len(used); conn++ {
		addr, creds, slot, hand, err := cp.handOut(conn, false)
		if err != nil {
			t.Fatalf("the fixture's session: conn %d: %v", conn, err)
		}
		wanted := false
		for _, u := range used {
			wanted = wanted || u == addr
		}
		if !wanted {
			cp.release(slot, creds, addr) // never allocated: no use of the relay's seats
			continue
		}
		cp.noteAllocatedAt(slot, creds, addr, time.Now(), hand)
		out = append(out, lease{slot, creds, addr})
	}
	if len(out) != 6*len(used) {
		t.Fatalf("the fixture's session: %d leases on %v, want %d", len(out), used, 6*len(used))
	}
	time.Sleep(time.Minute)
	for _, l := range out {
		cp.release(l.slot, l.creds, l.addr)
	}
	stopped := time.Now()
	cancel()
	<-cp.saverDone
	time.Sleep(gap)

	// the restart
	ctx, cancel = context.WithCancel(context.Background())
	next := pool(ctx, "second")
	start := time.Now()
	var r deadRelayStart
	seated := make(chan struct{})
	_, done := bootstrapUnderTest(next, ctx, func(p *Proxy) error {
		addr, creds, slot, hand, err := next.handOut(0, false)
		if err != nil {
			return err
		}
		r.dials = append(r.dials, fmt.Sprintf("%s@%.0f", addr, time.Since(start).Seconds()))
		begun := time.Now()
		time.Sleep(40 * time.Millisecond)
		if time.Since(stopped) < held[addr] {
			next.markSaturatedAt(slot, creds, addr, begun, hand)
			next.release(slot, creds, addr)
			return errors.New("TURN allocate: Allocate error response (error 486: Allocation Quota Reached)")
		}
		next.noteAllocatedAt(slot, creds, addr, begun, hand)
		hs := time.Now()
		if heal, heals := w.heals[addr]; dead[addr] && (!heals || time.Since(start) < heal) {
			time.Sleep(15 * time.Second)
			next.notePeerHandshakeResult(ctx, 0, hand, addr, handshakeObservation{started: hs, lastRetry: hs.Add(7 * time.Second), ended: time.Now(), timedOut: true}, context.DeadlineExceeded, nil)
			next.release(slot, creds, addr)
			return fmt.Errorf("DTLS handshake: %w", context.DeadlineExceeded)
		}
		time.Sleep(200 * time.Millisecond)
		next.notePeerHandshakeResult(ctx, 0, hand, addr, handshakeObservation{started: hs, lastRetry: hs, ended: time.Now()}, nil, nil)
		close(seated)
		return nil
	})
	ended := false
	select {
	case <-seated:
		r.up = true
	case <-done:
		ended = true // the bootstrap gave up
	case <-time.After(15 * time.Minute):
	}
	r.at = time.Since(start)
	cancel()
	if !ended {
		<-done
	}
	<-next.saverDone
	return r
}

// The start gets off the dead relay at its next attempt, onto the relay the
// file's stamp bars — as an ask of that relay — whichever relay VK names
// first, whatever the session before had used, however soon behind the stop.
func TestAStartAloneGetsOffARelayThatCannotReachThePeer(t *testing.T) {
	good, dead := relayA, relayB
	for _, order := range [][]string{{good, dead}, {dead, good}} {
		for _, used := range [][]string{{good}, {good, dead}} {
			for _, gap := range []time.Duration{4 * time.Second, 30 * time.Second, 60 * time.Second, 100 * time.Second, 150 * time.Second} {
				name := fmt.Sprintf("VK names %v, the session used %d relay(s), %v behind the stop", order[0] == good, len(used), gap)
				inFakeTime(t, name, func(t *testing.T) {
					r := restartBesideADeadRelay(t, order, used, map[string]bool{dead: true}, gap, nil)
					if !r.up || r.at > 26*time.Second || r.on(dead) > 1 || r.on(good) != 1 {
						t.Fatalf("up=%v at %v, handed %v — want conn 0 on the good relay by its second attempt (25 s), the dead one dialled once at most", r.up, r.at.Round(100*time.Millisecond), r.dials)
					}
				})
			}
		}
	}
}

// Nothing barred (the stamp has run out): as ever — the good relay at once
// where it is named first; where the dead one is, the peer probe's alternate
// at the second attempt, an ordinary seat.
func TestAStartBesideADeadRelayWithNothingBarred(t *testing.T) {
	good, dead := relayA, relayB
	for _, c := range []struct {
		order []string
		by    time.Duration
		dead  int
	}{{[]string{good, dead}, time.Second, 0}, {[]string{dead, good}, 26 * time.Second, 1}} {
		inFakeTime(t, fmt.Sprint(c.order[0] == good), func(t *testing.T) {
			r := restartBesideADeadRelay(t, c.order, []string{good}, map[string]bool{dead: true}, 195*time.Second, nil)
			if !r.up || r.at > c.by || r.on(dead) != c.dead {
				t.Fatalf("up=%v at %v, handed %v — want up by %v, the dead relay dialled %d time(s)", r.up, r.at.Round(100*time.Millisecond), r.dials, c.by, c.dead)
			}
		})
	}
}

// ── The same rule in the pool, a step at a time ──────────────────────────────

// cookieFileOf writes a cookie-mode cache file over TCP: one slot a relay, in
// order; a relay of `used` was last used that long ago, any other never.
func cookieFileOf(t *testing.T, relays []string, used map[string]time.Duration, refused map[string]time.Duration) string {
	t.Helper()
	f := askFile{mode: credCacheModeCookie, leg: "tcp", age: time.Hour, relays: relays, refused: refused}
	path := f.write(t)
	// askFile stamps every relay alike: the stamps are rewritten a relay at a time.
	doc := readCacheJSON(t, path)
	at := map[string]int64{}
	for r, age := range used {
		at[r] = time.Now().Add(-age).Unix()
	}
	doc["relay_used_at"] = at
	for _, e := range doc["creds"].([]any) {
		e := e.(map[string]any)
		e["last_used_at"] = at[e["address"].(string)]
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// timesOutOn: connIdx is handed `want`, the relay accepts its Allocate, the
// handshake with the peer times out with nobody else up, the seat is given back.
func timesOutOn(t *testing.T, cp *credPool, connIdx int, want string) {
	t.Helper()
	addr, l, hand := asked(cp, connIdx)
	if addr != want {
		t.Fatalf("conn %d was handed %q, want %q", connIdx, addr, want)
	}
	begun := time.Now()
	cp.noteAllocatedAt(l.slot, l.creds, l.addr, begun, hand)
	time.Sleep(15 * time.Second)
	cp.notePeerHandshakeResult(context.Background(), connIdx, hand, addr, handshakeObservation{started: begun, lastRetry: begun.Add(7 * time.Second), ended: time.Now(), timedOut: true}, context.DeadlineExceeded, nil)
	cp.release(l.slot, l.creds, l.addr)
}

func probeOf(cp *credPool) relayHandshakeProbe {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return cp.peerProbe
}

// The relay that failed is free and the other under the file's stamp: the
// alternate is explored by an ASK of that relay — reserved at the failure,
// told to a waiter's look as an ask, handed ahead of the ordinary pick with
// the ask's own claim and lease, the probe's turn taken.
func TestTheProbesAlternateUnderAStampIsAnAsk(t *testing.T) {
	inFakeTime(t, "ask", func(t *testing.T) {
		cookieTestMode(t)
		cp := startPool(t, 2, cookieFileOf(t, []string{relayA, relayB}, map[string]time.Duration{relayB: 20 * time.Second}, nil), true)
		timesOutOn(t, cp, 0, relayA)
		if p := probeOf(cp); !p.pending || p.primary != relayA || p.alternate != relayB || p.slot != 1 || p.conn != 0 {
			t.Fatalf("behind the timeout the probe is %+v, want relay B reserved for conn 0", p)
		}
		if look := cp.lookOfWaiter(0); look.on != relayB || !look.ask {
			t.Fatalf("conn 0's look: %+v, want relay B, as an ask", look)
		}
		if look := cp.lookOfWaiter(1); look.on != relayA || look.ask {
			t.Fatalf("conn 1's look: %+v, want the free relay A, an ordinary seat: the reservation is conn 0's", look)
		}
		addr, l, hand := asked(cp, 0)
		cp.mu.Lock()
		out, st := 0, (*pathAsk)(nil)
		if addr == relayB {
			out, st = cp.asksOutLocked(l.slot, relayB), cp.askStateLocked(l.slot, relayB)
		}
		probe := cp.peerProbe
		cp.mu.Unlock()
		if addr != relayB || out != 1 || st == nil || st.outHand != hand || !time.Now().Before(st.outUntil) {
			t.Fatalf("conn 0 was handed %q (asks out there %d, the ask's state %+v), want relay B as an ask claimed by this hand-out", addr, out, st)
		}
		if probe.pending || probe.retries != 1 || !probe.next.After(time.Now()) {
			t.Fatalf("behind the hand-out the probe is %+v, want its turn taken", probe)
		}
		// One alternate a backoff: with the alternate failed too, the next attempts stay on the primary.
		cp.noteAllocatedAt(l.slot, l.creds, l.addr, time.Now(), hand)
		cp.notePeerHandshakeResult(context.Background(), 0, hand, relayB, handshakeObservation{started: time.Now(), lastRetry: time.Now().Add(7 * time.Second), ended: time.Now().Add(15 * time.Second), timedOut: true}, context.DeadlineExceeded, nil)
		cp.release(l.slot, l.creds, l.addr)
		time.Sleep(10 * time.Second)
		timesOutOn(t, cp, 0, relayA)
		if p := probeOf(cp); p.pending {
			t.Fatalf("inside its backoff the probe reserved an alternate again: %+v", p)
		}
		if look := cp.lookOfWaiter(0); look.on != relayA || look.ask {
			t.Fatalf("conn 0's look inside the backoff: %+v, want the primary", look)
		}
	})
}

// Every relay under the stamp — the session before had used both: a start
// that would park is handed its first ask where the slots' order has it, and
// behind THAT relay's timeout the other one, not the same again (its state
// open behind the acceptance, its next ask due at once).
func TestAnAskOnARelayThatTimedOutGoesToTheOtherRelay(t *testing.T) {
	inFakeTime(t, "both", func(t *testing.T) {
		cookieTestMode(t)
		both := map[string]time.Duration{relayA: 20 * time.Second, relayB: 20 * time.Second}
		cp := startPool(t, 2, cookieFileOf(t, []string{relayA, relayB}, both, nil), true)
		timesOutOn(t, cp, 0, relayA)
		time.Sleep(10 * time.Second) // the bootstrap's first backoff: relay A's second is long over, its next ask due
		if look := cp.lookOfWaiter(0); look.on != relayB || !look.ask {
			t.Fatalf("conn 0's look: %+v, want relay B, as an ask", look)
		}
		if addr, _, _ := asked(cp, 0); addr != relayB {
			t.Fatalf("conn 0 was handed %q, want relay B", addr)
		}
	})
}

// What is NOT explored by an ask — the relay that failed is dialled again, as before.
func TestWhatTheProbeDoesNotAsk(t *testing.T) {
	stamped := map[string]time.Duration{relayB: 20 * time.Second, relayC: 20 * time.Second} // (relay C: no slot's, until one case puts it into slot 1)
	for _, c := range []struct {
		name    string
		tcp     bool
		refused map[string]time.Duration
		before  func(t *testing.T, cp *credPool)
		planned bool // an alternate is reserved all the same
	}{
		{"a real refusal's cooldown stands on the alternate", true, map[string]time.Duration{relayB: 100 * time.Second}, nil, false},
		{"over UDP nothing is asked of a relay", false, nil, nil, false},
		{"an ask of the alternate is out already — another connection's", true, nil, func(t *testing.T, cp *credPool) {
			cp.mu.Lock()
			st := cp.askStateLocked(1, relayB)
			if st == nil {
				cp.mu.Unlock()
				t.Fatal("the fixture: no ask state on relay B")
			}
			st.outUntil, st.outHand = time.Now().Add(tcpAskClaim), 1<<40
			cp.mu.Unlock()
		}, true},
		{"the alternate is marked unreachable", true, nil, func(t *testing.T, cp *credPool) {
			cp.mu.Lock()
			cp.health.markPeerFailed(relayB)
			cp.mu.Unlock()
		}, true},
		{"the alternate's slot serves another relay now, under a stamp too", true, nil, func(t *testing.T, cp *credPool) {
			cp.mu.Lock()
			cp.placeLocked(1, credPoolEntry{addr: relayC, addrs: []string{relayC}, creds: &TURNCreds{Username: futureUser("renewed"), Password: "p", Address: relayC, Addresses: []string{relayC}}, ts: time.Now()})
			cp.mu.Unlock()
		}, true},
	} {
		inFakeTime(t, c.name, func(t *testing.T) {
			cookieTestMode(t)
			cp := startPool(t, 2, cookieFileOf(t, []string{relayA, relayB}, stamped, c.refused), c.tcp)
			timesOutOn(t, cp, 0, relayA)
			if p := probeOf(cp); p.pending != c.planned {
				t.Fatalf("the probe: %+v, want an alternate reserved: %v", p, c.planned)
			}
			if c.before != nil {
				c.before(t, cp)
			}
			if look := cp.lookOfWaiter(0); look.on != relayA || look.ask {
				t.Fatalf("conn 0's look: %+v, want relay A, an ordinary seat", look)
			}
			if addr, _, _ := asked(cp, 0); addr != relayA {
				t.Fatalf("conn 0 was handed %q, want relay A again", addr)
			}
		})
	}
}

// A slot the override list has switched off is asked nothing, as it is handed
// nothing (the ready alternate's rule, for an ask).
func TestTheProbeAsksNothingOfASlotSwitchedOff(t *testing.T) {
	inFakeTime(t, "off", func(t *testing.T) {
		cookieTestMode(t)
		cp := startPool(t, 2, cookieFileOf(t, []string{relayA, relayB}, map[string]time.Duration{relayB: 20 * time.Second}, nil), true)
		cp.mu.Lock()
		defer cp.mu.Unlock()
		if cp.peerRelayAskLocked(1, relayB, time.Now(), false) == nil {
			t.Fatal("the fixture: relay B under its stamp has no ask to be made")
		}
		cp.override.setServers([]string{relayA})
		if cp.peerRelayAskLocked(1, relayB, time.Now(), false) != nil {
			t.Fatal("an ask was to be made on a slot the list has switched off")
		}
	})
}

// A relay that is READY is explored before one that would have to be asked,
// whatever the slots' order — and as an ordinary seat.
func TestAReadyAlternateComesBeforeAnAsk(t *testing.T) {
	inFakeTime(t, "ready", func(t *testing.T) {
		cookieTestMode(t)
		cp := startPool(t, 3, cookieFileOf(t, []string{relayA, relayB, relayC}, map[string]time.Duration{relayB: 20 * time.Second}, nil), true)
		timesOutOn(t, cp, 0, relayA)
		if p := probeOf(cp); !p.pending || p.alternate != relayC {
			t.Fatalf("the probe: %+v, want the free relay C reserved, not relay B under its stamp", p)
		}
		if look := cp.lookOfWaiter(0); look.on != relayC || look.ask || look.left {
			t.Fatalf("conn 0's look: %+v, want relay C, an ordinary seat — and not the relay that failed", look)
		}
		addr, l, _ := asked(cp, 0)
		cp.mu.Lock()
		out := cp.asksOutLocked(l.slot, addr)
		cp.mu.Unlock()
		if addr != relayC || out != 0 {
			t.Fatalf("conn 0 was handed %q with %d ask(s) out there, want relay C and none", addr, out)
		}
	})
}

// A reservation made for the bootstrap's connection stands while that
// bootstrap lasts — its waits run to a minute, and a claim of 45 s had run
// out before the later attempts; for any other connection, and once the
// bootstrap is over, 45 s as before. By a seat and by an ask alike.
func TestAProbesReservationOutlivesTheBootstrapsWait(t *testing.T) {
	for _, c := range []struct {
		name  string
		stamp map[string]time.Duration
		boot  bool
		ends  bool // the bootstrap ends inside the wait…
		again bool // …and another begins (a ForceReconnect, the next start)
		want  string
	}{
		{"a seat, the bootstrap's", nil, true, false, false, relayB},
		{"an ask, the bootstrap's", map[string]time.Duration{relayB: 20 * time.Second}, true, false, false, relayB},
		{"a seat, no bootstrap", nil, false, false, false, relayA},
		{"an ask, no bootstrap", map[string]time.Duration{relayB: 20 * time.Second}, false, false, false, relayA},
		{"a seat, the bootstrap over", nil, true, true, false, relayA},
		{"an ask, the bootstrap over", map[string]time.Duration{relayB: 20 * time.Second}, true, true, false, relayA},
		{"a seat, another bootstrap's by then", nil, true, true, true, relayA},
		{"an ask, another bootstrap's by then", map[string]time.Duration{relayB: 20 * time.Second}, true, true, true, relayA},
		{"a seat, made before any bootstrap", nil, false, false, true, relayA},
	} {
		inFakeTime(t, c.name, func(t *testing.T) {
			cookieTestMode(t)
			cp := startPool(t, 2, cookieFileOf(t, []string{relayA, relayB}, c.stamp, nil), true)
			if c.boot {
				cp.beginBootstrap()
			}
			timesOutOn(t, cp, 0, relayA)
			if p := probeOf(cp); !p.pending || p.alternate != relayB {
				t.Fatalf("the probe: %+v, want relay B reserved", p)
			}
			if c.ends {
				cp.endBootstrap()
			}
			if c.again {
				cp.beginBootstrap()
			}
			time.Sleep(relayProbeClaim + 15*time.Second) // the bootstrap's sixth wait
			if look := cp.lookOfWaiter(0); look.on != c.want {
				t.Fatalf("conn 0's look a minute on: %+v, want %q", look, c.want)
			}
			if addr, _, _ := asked(cp, 0); addr != c.want {
				t.Fatalf("conn 0 was handed %q a minute on, want %q", addr, c.want)
			}
		})
	}
}

// ── A probe's turn that the relay refused for a while ────────────────────────
//
// A review of f963df4: the probe's ask of the alternate was refused with a
// 486 — the relay had not let the old seats go yet, twenty seconds into a
// quick restart — and the turn was spent all the same: the probe's minute on
// top of the ask's own wait, three more dials of the relay that cannot reach
// the peer, the first connection up at the 145th second with the good relay
// free from the 26th.

// The start is up at the bootstrap's first attempt behind the moment the good
// relay lets the old seats go — 45, 75, 115 s behind the start — not a probe's
// minute later.
func TestARefusedAskOfTheAlternateCostsTheStartNoMinute(t *testing.T) {
	good, dead := relayA, relayB
	for _, order := range [][]string{{good, dead}, {dead, good}} {
		for _, c := range []struct{ held, by time.Duration }{
			{30 * time.Second, 46 * time.Second}, {40 * time.Second, 46 * time.Second},
			{60 * time.Second, 76 * time.Second}, {100 * time.Second, 116 * time.Second},
		} {
			inFakeTime(t, fmt.Sprintf("VK names the good relay first: %v, held %v", order[0] == good, c.held), func(t *testing.T) {
				r := restartBesideADeadRelay(t, order, []string{good}, map[string]bool{dead: true}, 4*time.Second, map[string]time.Duration{good: c.held})
				if !r.up || r.at > c.by {
					t.Fatalf("up=%v at %v, handed %v — want conn 0 up by %v: the relay lets the old seats go %v behind the start", r.up, r.at.Round(100*time.Millisecond), r.dials, c.by, c.held-4*time.Second)
				}
			})
		}
	}
}

// probeTurnOn hands conn 0 its probe's turn on relay B behind a timeout on
// relay A (the cache file's stamps as given) and returns the lease.
func probeTurnOn(t *testing.T, cp *credPool) (askLease, uint64) {
	t.Helper()
	timesOutOn(t, cp, 0, relayA)
	addr, l, hand := asked(cp, 0)
	if p := probeOf(cp); addr != relayB || p.pending || p.retries != 1 || p.hand != hand {
		t.Fatalf("the fixture: conn 0 was handed %q on hand-out %d, the probe %+v — want its turn on relay B, taken by that hand-out", addr, hand, p)
	}
	return l, hand
}

// The turn is given back by a 486 that benches nothing — inside the window of
// the bar the ask was made under, or inside the relay's second — to the
// bootstrap's connection of the bootstrap under way, for the hand-out that
// took it, once. Not by a refusal that benches, not by another hand-out's.
func TestAProbesTurnRefusedForAWhileIsGivenBack(t *testing.T) {
	stamp := map[string]time.Duration{relayB: 20 * time.Second}
	for _, c := range []struct {
		name   string
		stamp  map[string]time.Duration
		boot   bool
		before func(cp *credPool)                          // behind the reservation's making, ahead of the turn
		answer func(cp *credPool, l askLease, hand uint64) // the relay's answer to the turn's Allocate
		back   bool
	}{
		{"a 486 inside the stamp's window, the bootstrap's", stamp, true, nil, nil, true},
		{"the same with no bootstrap under way", stamp, false, nil, nil, false},
		{"the same, another bootstrap's by then", stamp, true, nil, func(cp *credPool, l askLease, hand uint64) {
			cp.endBootstrap()
			cp.beginBootstrap()
			cp.markSaturatedAt(l.slot, l.creds, l.addr, time.Now(), hand)
		}, false},
		{"a 486 that names another hand-out", stamp, true, nil, func(cp *credPool, l askLease, hand uint64) {
			cp.markSaturatedAt(l.slot, l.creds, l.addr, time.Now(), hand+1000)
		}, false},
		{"a 486 that names none", stamp, true, nil, func(cp *credPool, l askLease, hand uint64) {
			cp.markSaturatedAt(l.slot, l.creds, l.addr, time.Now(), 0)
		}, false},
		{"the same 486 told twice", stamp, true, nil, func(cp *credPool, l askLease, hand uint64) {
			cp.markSaturatedAt(l.slot, l.creds, l.addr, time.Now(), hand)
			cp.markSaturatedAt(l.slot, l.creds, l.addr, time.Now(), hand)
		}, true},
		{"an Allocate accepted and the handshake timed out", stamp, true, nil, func(cp *credPool, l askLease, hand uint64) {
			begun := time.Now()
			cp.noteAllocatedAt(l.slot, l.creds, l.addr, begun, hand)
			cp.notePeerHandshakeResult(context.Background(), 0, hand, l.addr, handshakeObservation{started: begun, lastRetry: begun.Add(7 * time.Second), ended: begun.Add(15 * time.Second), timedOut: true}, context.DeadlineExceeded, nil)
		}, false},
		{"a ready alternate: a 486 inside the relay's second", nil, true, func(cp *credPool) {
			addr, creds, slot, hand, err := cp.handOut(10, false) // a seat of relay B's, given back a moment ahead of the turn
			if err != nil || addr != relayB {
				panic(fmt.Sprintf("the fixture: conn 10 was handed %q, %v", addr, err))
			}
			cp.noteAllocatedAt(slot, creds, addr, time.Now(), hand)
			cp.releaseGivenBack(slot, creds, addr, time.Now())
		}, nil, true},
		{"a ready alternate: a 486 that benches", nil, true, nil, nil, false},
	} {
		inFakeTime(t, c.name, func(t *testing.T) {
			cookieTestMode(t)
			cp := startPool(t, 2, cookieFileOf(t, []string{relayA, relayB}, c.stamp, nil), true)
			if c.boot {
				cp.beginBootstrap()
			}
			timesOutOn(t, cp, 0, relayA)
			if c.before != nil {
				c.before(cp)
			}
			addr, l, hand := asked(cp, 0)
			if p := probeOf(cp); addr != relayB || p.pending || p.retries != 1 || p.hand != hand {
				t.Fatalf("the fixture: conn 0 was handed %q on hand-out %d, the probe %+v — want its turn on relay B, taken by that hand-out", addr, hand, p)
			}
			if c.answer != nil {
				c.answer(cp, l, hand)
			} else {
				cp.markSaturatedAt(l.slot, l.creds, l.addr, time.Now(), hand)
			}
			cp.release(l.slot, l.creds, l.addr)
			p := probeOf(cp)
			if back := p.pending && p.retries == 0 && !p.next.After(time.Now()); back != c.back || !c.back && (p.pending || p.retries != 1 || !p.next.After(time.Now())) {
				t.Fatalf("behind the answer the probe is %+v — want the turn given back: %v (reserved again, no turn counted, no backoff), else spent whole", p, c.back)
			}
		})
	}
}

// Given back, the turn is taken again when the ask's own schedule has the
// relay asked next — and a later bootstrap, owed nothing of the reservation,
// is not kept waiting by a backoff the turn-back took away.
func TestATurnGivenBackIsTakenAtTheAsksNextPoint(t *testing.T) {
	inFakeTime(t, "next", func(t *testing.T) {
		cookieTestMode(t)
		cp := startPool(t, 2, cookieFileOf(t, []string{relayA, relayB}, map[string]time.Duration{relayB: 20 * time.Second}, nil), true)
		cp.beginBootstrap()
		l, hand := probeTurnOn(t, cp)
		cp.markSaturatedAt(l.slot, l.creds, l.addr, time.Now(), hand)
		cp.release(l.slot, l.creds, l.addr)
		if look := cp.lookOfWaiter(0); look.on != relayA || look.ask {
			t.Fatalf("conn 0's look right behind the refusal: %+v, want relay A — the ask's next point is not due", look)
		}
		time.Sleep(30 * time.Second)
		if look := cp.lookOfWaiter(0); look.on != relayB || !look.ask {
			t.Fatalf("conn 0's look half a minute on: %+v, want relay B, as an ask", look)
		}
		if addr, _, _ := asked(cp, 0); addr != relayB {
			t.Fatalf("conn 0 was handed %q half a minute on, want relay B", addr)
		}
	})
	inFakeTime(t, "the next bootstrap", func(t *testing.T) {
		cookieTestMode(t)
		cp := startPool(t, 2, cookieFileOf(t, []string{relayA, relayB}, map[string]time.Duration{relayB: 20 * time.Second}, nil), true)
		cp.beginBootstrap()
		l, hand := probeTurnOn(t, cp)
		cp.markSaturatedAt(l.slot, l.creds, l.addr, time.Now(), hand)
		cp.release(l.slot, l.creds, l.addr)
		cp.endBootstrap()
		cp.beginBootstrap()
		time.Sleep(relayProbeClaim) // the reservation's own 45 s are over: nothing of it is the new bootstrap's
		timesOutOn(t, cp, 0, relayA)
		if look := cp.lookOfWaiter(0); look.on != relayB || !look.ask {
			t.Fatalf("the next bootstrap's conn 0, behind its own timeout on relay A: %+v, want relay B reserved anew, as an ask", look)
		}
	})
}

// ── The alternate's asks while the bootstrap waits ───────────────────────────
//
// Behind a handshake that timed out the bootstrap's wait was deaf, and the
// alternate was asked at the scheduled attempts alone — 25, 45, 75, 115 s
// behind the start, the good relay free for up to forty seconds before the
// next one. With the probe's reservation standing the wait listens: the
// alternate is asked at each of the ask's own points as well, the scheduled
// attempts go on asking it at their moments, and the relay that failed is
// dialled once behind each of those refusals, as before.

// The start is up at the first ask behind the moment the good relay lets the
// old seats go — a point of the ask's or a scheduled attempt, whichever comes
// first — in both worlds: the relay that failed free (the session before ran
// on one relay), and both relays under the file's stamp.
func TestTheAlternateIsAskedAtItsPointsAndAtEveryScheduledAttempt(t *testing.T) {
	good, dead := relayA, relayB
	type row struct{ held, by time.Duration }
	free := []row{ // (the relay lets go 4 s sooner behind the START than `held` says)
		{10 * time.Second, 17 * time.Second}, {20 * time.Second, 21500 * time.Millisecond}, {25 * time.Second, 26500 * time.Millisecond},
		{30 * time.Second, 42 * time.Second}, {45 * time.Second, 46500 * time.Millisecond}, {60 * time.Second, 61500 * time.Millisecond},
		{75 * time.Second, 76500 * time.Millisecond}, {90 * time.Second, 91500 * time.Millisecond}, {100 * time.Second, 101500 * time.Millisecond},
		{115 * time.Second, 116500 * time.Millisecond},
	}
	parked := []row{
		{20 * time.Second, 31500 * time.Millisecond}, {35 * time.Second, 36500 * time.Millisecond}, {40 * time.Second, 51500 * time.Millisecond},
		{55 * time.Second, 61500 * time.Millisecond}, {65 * time.Second, 66500 * time.Millisecond}, {70 * time.Second, 81500 * time.Millisecond},
		{85 * time.Second, 101500 * time.Millisecond}, {105 * time.Second, 106500 * time.Millisecond},
	}
	for _, c := range []struct {
		name        string
		order, used []string
		rows        []row
	}{
		{"the relay that fails is free, VK names the good one first", []string{good, dead}, []string{good}, free},
		{"the relay that fails is free, VK names it first", []string{dead, good}, []string{good}, free},
		{"both under the stamp, VK names the dead one first", []string{dead, good}, []string{good, dead}, free},
		{"both under the stamp, VK names the good one first", []string{good, dead}, []string{good, dead}, parked},
	} {
		for _, r := range c.rows {
			inFakeTime(t, fmt.Sprintf("%s, held %v", c.name, r.held), func(t *testing.T) {
				s := deadRelayWorld{order: c.order, used: c.used, dead: map[string]bool{dead: true}, gap: 4 * time.Second, held: map[string]time.Duration{good: r.held}}.restart(t)
				if !s.up || s.at > r.by {
					t.Fatalf("up=%v at %v, handed %v — want conn 0 up by %v: the good relay lets the old seats go %v behind the start", s.up, s.at.Round(100*time.Millisecond), s.dials, r.by, r.held-4*time.Second)
				}
			})
		}
	}
}

// A relay whose failure was the moment's — it carries the handshake from the
// thirtieth second on, while the alternate still holds the old seats — is
// found by the one dial of it behind the scheduled attempt the alternate
// refused, not a scheduled attempt later.
func TestARelayWhoseFailureWasTheMomentsIsDialledBehindARefusedScheduledAsk(t *testing.T) {
	first, other := relayA, relayB
	for _, c := range []struct{ heals, held, by time.Duration }{
		{30 * time.Second, 60 * time.Second, 46500 * time.Millisecond},
		{30 * time.Second, 121 * time.Second, 46500 * time.Millisecond},
		{50 * time.Second, 121 * time.Second, 76500 * time.Millisecond},
	} {
		inFakeTime(t, fmt.Sprintf("heals at %v, the other held %v", c.heals, c.held), func(t *testing.T) {
			s := deadRelayWorld{order: []string{first, other}, used: []string{other}, dead: map[string]bool{first: true}, heals: map[string]time.Duration{first: c.heals},
				gap: 4 * time.Second, held: map[string]time.Duration{other: c.held}}.restart(t)
			if !s.up || s.at > c.by {
				t.Fatalf("up=%v at %v, handed %v — want conn 0 up by %v, on the first relay once it carries the handshake", s.up, s.at.Round(100*time.Millisecond), s.dials, c.by)
			}
		})
	}
}

// The server down — both relays accept and neither carries the handshake:
// the start is given up when it was, a few dials more and no storm of them.
func TestWithThePeerDownTheStartIsGivenUpAsItWas(t *testing.T) {
	a, b := relayA, relayB
	for _, used := range [][]string{{a}, {a, b}} {
		inFakeTime(t, fmt.Sprint(len(used)), func(t *testing.T) {
			s := deadRelayWorld{order: []string{a, b}, used: used, dead: map[string]bool{a: true, b: true}, gap: 4 * time.Second}.restart(t)
			if s.up || s.at < 314*time.Second || s.at > 325*time.Second || len(s.dials) > 10 {
				t.Fatalf("up=%v at %v, %d dials %v — want the start given up between 315 and 325 s, ten dials at most", s.up, s.at.Round(time.Second), len(s.dials), s.dials)
			}
		})
	}
}

// A relay that does not let the old seats go while the bootstrap lasts costs
// the start none of its scheduled attempts: what a wake brings to a wait that
// listens for the probe alone is an extra attempt. The good relay free from
// the 196th second — up by the 226th, as before the wait listened; never free
// — given up no sooner than it was, and the relay that failed dialled no
// oftener: once behind each scheduled attempt the good relay refused.
func TestAWakeInAWaitThatListensForTheProbeSpendsNoScheduledAttempt(t *testing.T) {
	good, dead := relayA, relayB
	for _, order := range [][]string{{good, dead}, {dead, good}} {
		for _, used := range [][]string{{good}, {good, dead}} {
			name := fmt.Sprintf("VK names the good relay first: %v, the session used %d", order[0] == good, len(used))
			inFakeTime(t, name+", free at 196 s", func(t *testing.T) {
				s := deadRelayWorld{order: order, used: used, dead: map[string]bool{dead: true}, gap: 4 * time.Second, held: map[string]time.Duration{good: 200 * time.Second}}.restart(t)
				if !s.up || s.at > 226*time.Second {
					t.Fatalf("up=%v at %v, handed %v — want conn 0 up by 226 s", s.up, s.at.Round(100*time.Millisecond), s.dials)
				}
			})
			inFakeTime(t, name+", never free", func(t *testing.T) {
				s := deadRelayWorld{order: order, used: used, dead: map[string]bool{dead: true}, gap: 4 * time.Second, held: map[string]time.Duration{good: 400 * time.Second}}.restart(t)
				if s.up || s.at < 214*time.Second || s.on(dead) > 6 {
					t.Fatalf("up=%v at %v, %d dials of the dead relay, handed %v — want the start given up no sooner than the 215th second, the dead relay dialled six times at most (once behind each scheduled attempt the good one refused)", s.up, s.at.Round(100*time.Millisecond), s.on(dead), s.dials)
				}
			})
		}
	}
}

// What a waiter is told of the relay that failed the peer: a seat on it, or an
// ask of it, is marked as left behind — while the probe's reservation stands,
// for the connection it was made for.
func TestAWaitersLookMarksTheRelayThatFailedThePeer(t *testing.T) {
	stampB := map[string]time.Duration{relayB: 20 * time.Second}
	both := map[string]time.Duration{relayA: 20 * time.Second, relayB: 20 * time.Second}
	for _, c := range []struct {
		name  string
		stamp map[string]time.Duration
		boot  bool
		wait  time.Duration
		want  waiterLook
	}{
		{"a seat on it, the reservation standing", stampB, true, 0, waiterLook{on: relayA, left: true}},
		{"a seat on it, the reservation run out", stampB, false, relayProbeClaim, waiterLook{on: relayA}},
		{"an ask of it, the reservation standing", both, true, 2 * time.Second, waiterLook{on: relayA, ask: true, left: true}},
		{"an ask of it, the reservation run out", both, false, relayProbeClaim, waiterLook{on: relayA, ask: true}},
	} {
		inFakeTime(t, c.name, func(t *testing.T) {
			cookieTestMode(t)
			cp := startPool(t, 2, cookieFileOf(t, []string{relayA, relayB}, c.stamp, nil), true)
			if c.boot {
				cp.beginBootstrap()
			}
			l, hand := probeTurnOn(t, cp) // relay A timed out for the peer, relay B asked…
			cp.markSaturatedAt(l.slot, l.creds, l.addr, time.Now(), hand)
			cp.release(l.slot, l.creds, l.addr) // …and refused: nothing of relay B's is to be had now
			time.Sleep(c.wait)
			if look := cp.lookOfWaiter(0); look != c.want {
				t.Fatalf("conn 0's look: %+v, want %+v", look, c.want)
			}
			if look := cp.lookOfWaiter(1); look.left {
				t.Fatalf("conn 1's look: %+v — the relay failed conn 0's handshake, not this connection's", look)
			}
		})
	}
}

// An ask of a THIRD relay — neither the one that failed nor the reserved
// alternate — is a waiter's to take, reservation or not.
func TestAWaitersLookLeavesAnAskOfAnotherRelayAlone(t *testing.T) {
	inFakeTime(t, "third", func(t *testing.T) {
		cookieTestMode(t)
		all := map[string]time.Duration{relayA: 20 * time.Second, relayB: 20 * time.Second, relayC: 20 * time.Second}
		cp := startPool(t, 3, cookieFileOf(t, []string{relayA, relayB, relayC}, all, nil), true)
		cp.beginBootstrap()
		l, hand := probeTurnOn(t, cp)
		cp.markSaturatedAt(l.slot, l.creds, l.addr, time.Now(), hand)
		cp.release(l.slot, l.creds, l.addr)
		cp.mu.Lock()
		st := cp.askStateLocked(0, relayA) // relay A's next ask is somebody's already
		st.outUntil, st.outHand = time.Now().Add(tcpAskClaim), 1<<40
		cp.mu.Unlock()
		if look := cp.lookOfWaiter(0); look != (waiterLook{on: relayC, ask: true}) {
			t.Fatalf("conn 0's look: %+v, want an ask of relay C, not marked", look)
		}
	})
}

// A scheduled attempt of the bootstrap asks the alternate between two of the
// ask's points — that attempt's hand-out alone, once; everything else an ask
// is bound by stands.
func TestAScheduledAttemptAsksTheAlternateBetweenTwoPoints(t *testing.T) {
	for _, c := range []struct {
		name   string
		before func(t *testing.T, cp *credPool, l askLease)
		want   string
	}{
		{"nothing in the way", nil, relayB},
		{"another connection's hand-out comes first: the token is not its", func(t *testing.T, cp *credPool, l askLease) {
			if addr, _, _ := asked(cp, 1); addr != relayA {
				t.Fatalf("the fixture: conn 1 was handed %q", addr)
			}
		}, relayB},
		{"conn 0's own hand-out came first: the token is spent", func(t *testing.T, cp *credPool, l askLease) {
			if addr, l2, _ := asked(cp, 0); addr != relayB {
				t.Fatalf("the fixture: the scheduled attempt was handed %q", addr)
			} else {
				cp.release(l2.slot, l2.creds, l2.addr)
			}
		}, relayA},
		{"a real refusal's cooldown stands on the alternate", func(t *testing.T, cp *credPool, l askLease) {
			cp.mu.Lock()
			cp.noteQuotaCooldownLocked(l.slot, l.creds, relayB, time.Now().Add(5*time.Minute))
			cp.mu.Unlock()
		}, relayA},
		{"an ask of the alternate is out", func(t *testing.T, cp *credPool, l askLease) {
			cp.mu.Lock()
			st := cp.askStateLocked(1, relayB)
			st.outUntil, st.outHand = time.Now().Add(tcpAskClaim), 1<<40
			cp.mu.Unlock()
		}, relayA},
		{"the bootstrap is over and the reservation run out", func(t *testing.T, cp *credPool, l askLease) {
			cp.endBootstrap()
			time.Sleep(relayProbeClaim)
			cp.noteScheduledBootAttempt()
		}, relayA},
	} {
		inFakeTime(t, c.name, func(t *testing.T) {
			cookieTestMode(t)
			cp := startPool(t, 2, cookieFileOf(t, []string{relayA, relayB}, map[string]time.Duration{relayB: 20 * time.Second}, nil), true)
			cp.beginBootstrap()
			l, hand := probeTurnOn(t, cp)
			cp.markSaturatedAt(l.slot, l.creds, l.addr, time.Now(), hand)
			cp.release(l.slot, l.creds, l.addr)
			if addr, l2, _ := asked(cp, 0); addr != relayA {
				t.Fatalf("with no scheduled attempt told, conn 0 was handed %q between two points, want relay A", addr)
			} else {
				cp.release(l2.slot, l2.creds, l2.addr)
			}
			cp.noteScheduledBootAttempt()
			if c.before != nil {
				c.before(t, cp, l)
			}
			addr, l3, h3 := asked(cp, 0)
			if addr != c.want {
				t.Fatalf("the hand-out was on %q, want %q", addr, c.want)
			}
			if addr == relayB {
				cp.mu.Lock()
				st, out := cp.askStateLocked(l3.slot, relayB), cp.asksOutLocked(l3.slot, relayB)
				cp.mu.Unlock()
				if st.open || st.outHand != h3 || out != 1 {
					t.Fatalf("the ask off its points: state %+v, asks out %d — want it claimed by this hand-out as an ask, the state not opened", st, out)
				}
			}
		})
	}
}
