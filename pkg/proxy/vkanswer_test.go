// SPDX-License-Identifier: GPL-3.0-only

package proxy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// The phone, 2026-12-24 (build 523, cookie mode, two links): awake in a place
// with no signal, every session ended by the wake probe, every re-dial silent.
// Three connections were handed a credential out of the cookie minter's cache —
// no request to VK, nothing sent — and each of those hand-outs was recorded as
// «VK's API answered: the network works». From then on every silent attempt was
// a verdict: sixty relay marks in fifteen seconds, every relay of every slot
// «unreachable» with nothing reachable at all. A path change ended the stretch
// and forgot the marks; with the same network coming back and no event they
// stand, each waiting for its re-try.

// A fetch that hands a credential the minter says VK did not answer for is no
// evidence against the relays that are silent beside it — at each of the pool's
// three fetches. The control: the same fetch, VK having answered, marks them.
func TestACredentialOutOfTheCacheIsNoEvidenceAgainstARelay(t *testing.T) {
	for _, site := range []string{"a connection's mint", "a mint into a slot that changed hands", "the grower's fill"} {
		for _, unasked := range []bool{true, false} {
			inFakeTime(t, fmt.Sprintf("%s, out of the cache %v", site, unasked), func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				var cp *credPool
				fetches := 0
				cp = newCredPool(ctx, 4, 2*time.Minute, "", func(_ bool, slot int) (string, *TURNCreds, error) {
					fetches++
					if site == "a mint into a slot that changed hands" {
						cp.invalidate() // a Resume while the mint is out: the slot is no longer this fetch's
					}
					return relayC, &TURNCreds{Username: futureUser(fmt.Sprintf("minted-%d", fetches)), Password: "p", Address: relayC, Addresses: []string{relayC}, unasked: unasked}, nil
				})
				cp.setColdStartTarget(40)
				seed := &TURNCreds{Username: futureUser("cached"), Password: "pw", Address: relayA, Addresses: []string{relayA}}
				cp.seedSlot(0, relayA, seed)
				// Ten attempts on A set out — and stay unanswered.
				type attempt struct {
					creds *TURNCreds
					slot  int
					hand  uint64
				}
				var out []attempt
				began := time.Now()
				for conn := 1; conn <= connsPerSlot; conn++ {
					addr, creds, slot := mustGet(t, cp, conn)
					if addr != relayA {
						t.Fatalf("conn %d handed %s, want A", conn, label(addr))
					}
					out = append(out, attempt{creds, slot, cp.handStampOf(conn)})
				}
				time.Sleep(2 * time.Second)
				// Beside them, a fetch.
				switch site {
				case "the grower's fill":
					if !cp.tryFill(1, false, 0) {
						t.Fatal("the fill brought nothing")
					}
				default:
					if addr, _, _ := mustGet(t, cp, 11); addr != relayC {
						t.Fatalf("conn 11 handed %s, want the minted C", label(addr))
					}
				}
				if fetches != 1 {
					t.Fatalf("%d fetches, want one", fetches)
				}
				time.Sleep(3 * time.Second)
				for i, a := range out {
					cp.release(a.slot, a.creds, relayA)
					cp.noteRelayFailureSeen(i+1, a.slot, a.creds, relayA, began, true, a.hand, false)
				}
				cp.mu.Lock()
				marked := cp.health.rec[relayA] != nil && cp.health.rec[relayA].dead
				cp.mu.Unlock()
				if marked == unasked {
					t.Fatalf("A marked unreachable: %v — VK answered beside its silence: %v", marked, !unasked)
				}
			})
		}
	}
}

// The property, in the source: the pool's fetches report VK's answer through the
// one function that asks whether VK answered, and nowhere straight.
func TestEveryFetchReportsVKsAnswerThroughTheOneQuestion(t *testing.T) {
	src, err := os.ReadFile("creds.go")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(src), "cp.noteVKAnsweredLocked("); n != 0 {
		t.Errorf("creds.go records VK's answer straight in %d place(s): a credential out of the cache would count", n)
	}
	if n := strings.Count(string(src), "cp.noteFetchAnsweredLocked(creds, fetchStart)"); n != 3 {
		t.Errorf("%d fetches report through noteFetchAnsweredLocked, want the pool's three", n)
	}
}

// What the minter is told to keep away from takes in a relay that left attempts
// unanswered with no verdict yet — so that a slot minted for is not handed the
// same silent relay out of the cache, and VK is asked once nothing else is
// known. Not a relay its own sessions hear (it is a candidate), and not a marked
// one (its re-try has a schedule of its own).
func TestTheMinterIsToldToAvoidARelayLeftUnanswered(t *testing.T) {
	cp, _, clock := relayPoolN(t, "", 4, relayC)
	heard := map[int]time.Time{}
	cp.heardAt = func(conn int) int64 {
		if at, ok := heard[conn]; ok {
			return at.UnixNano()
		}
		return 0
	}
	told := func() string {
		var names []string
		for _, a := range cp.quarantinedRelays() {
			names = append(names, label(a))
		}
		return strings.Join(names, " ")
	}
	cp.seedSlot(0, relayA, &TURNCreds{Username: futureUser("cached-0"), Password: "pw", Address: relayA, Addresses: []string{relayA}})
	cp.seedSlot(1, relayB, &TURNCreds{Username: futureUser("cached-1"), Password: "pw", Address: relayB, Addresses: []string{relayB}})
	establish(t, cp, clock, 0, relayA) // a session stands on A — and hears it
	*clock = clock.Add(30 * time.Second)
	if got := told(); got != "" {
		t.Fatalf("with nothing unanswered the minter is told to avoid %q", got)
	}
	miss := func(conn int, want string) {
		t.Helper()
		heard[0] = *clock
		addr, creds, slot := mustGet(t, cp, conn)
		if addr != want {
			t.Fatalf("conn %d handed %s, want %s", conn, label(addr), label(want))
		}
		gen, start := cp.handStampOf(conn), *clock
		*clock = clock.Add(5 * time.Second)
		heard[0] = *clock
		cp.release(slot, creds, addr)
		cp.noteRelayFailureSeen(conn, slot, creds, addr, start, true, gen, false)
	}
	miss(1, relayA) // heard beside its streak: a candidate still, not one to avoid
	if got := told(); got != "" {
		t.Fatalf("a relay its own session hears is told to the minter as one to avoid: %q", got)
	}
	miss(11, relayB) // conn 11's own slot: nobody hears B
	if got := told(); got != label(relayB) {
		t.Fatalf("the minter is told to avoid %q, want the unanswered B alone", got)
	}
	cp.mu.Lock()
	cp.noteVKAnsweredLocked(clock.Add(-2 * time.Second)) // an answer that was in flight beside B's silence: a verdict
	dead := cp.health.rec[relayB].dead
	cp.mu.Unlock()
	if got := told(); !dead || got != "" {
		t.Fatalf("B marked: %v; the minter is told to avoid %q — a marked relay has its own re-try, want nothing", dead, got)
	}
}

// A credential out of the cache whose relays have no candidate begins no pause
// for «VK keeps handing out the dead pair»: VK handed out nothing. One VK did
// answer with begins it, as it did.
func TestACredentialOutOfTheCacheBeginsNoDeadMintPause(t *testing.T) {
	for _, unasked := range []bool{true, false} {
		t.Run(fmt.Sprintf("out of the cache %v", unasked), func(t *testing.T) {
			cp, _, clock := relayPoolN(t, "", 4, relayC)
			cp.seedSlot(0, relayA, &TURNCreds{Username: futureUser("cached"), Password: "pw", Address: relayA, Addresses: []string{relayA}})
			addr, creds, slot := mustGet(t, cp, 1)
			gen, start := cp.handStampOf(1), *clock
			*clock = clock.Add(5 * time.Second)
			cp.release(slot, creds, addr)
			cp.noteRelayFailureSeen(1, slot, creds, addr, start, true, gen, false) // A: unanswered, no verdict
			cp.mu.Lock()
			cp.placeLocked(1, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: &TURNCreds{Username: futureUser("again"), Password: "p", Address: relayA, Addresses: []string{relayA}, unasked: unasked}, ts: time.Now(), minted: true})
			dialable := cp.noteMintLocked(1)
			paused := cp.health.now().Before(cp.deadMintUntil)
			cp.mu.Unlock()
			if dialable || paused == unasked {
				t.Fatalf("dialable %v, the dead-mint pause running %v — want not dialable, and the pause only where VK answered", dialable, paused)
			}
		})
	}
}

// An outage with NO path change, end to end over the real cookie minter: every
// session ends, every dial is silent, VK does not answer; then the same network
// is back, with no event. One link or two; none, one or two ordinary path
// changes before it (the minter knows more relays then, and has credentials in
// its cache for them); VK naming a new pair at each mint or the same for ever;
// one, eight and twenty minutes without the network.
//
// Nothing stands marked when it heals, and everybody is back within a minute
// and a half. Before: marks in 22 of the 36 worlds, and two to sixteen minutes
// behind the heal — each marked relay waited for its re-try.
func TestBehindAnOutageWithNoPathChangeNoRelayStandsMarked(t *testing.T) {
	for _, same := range []bool{false, true} {
		for _, w := range []struct{ links, changes int }{{1, 0}, {1, 1}, {1, 2}, {2, 0}, {2, 1}, {2, 2}} {
			for _, outage := range []time.Duration{time.Minute, 8 * time.Minute, 20 * time.Minute} {
				inFakeTime(t, fmt.Sprintf("links %d, changes %d, the same pair %v, %v", w.links, w.changes, same, outage), func(t *testing.T) {
					back, marked := outageWithNoPathChange(t, same, w.links, w.changes, outage)
					if marked != 0 || back < 0 || back > 90*time.Second {
						t.Errorf("%d relay(s) marked when the network came back, everybody up %v behind it — want none, and within 90 s", marked, back.Round(time.Second))
					}
				})
			}
		}
	}
}

// outageWithNoPathChange runs the pool over the cookie minter, ten connections a
// relay, through `changes` ordinary path changes and then an outage that ends
// with no event; it says how long behind the heal the last connection was up
// (-1: not in forty minutes) and how many relays stood marked at the heal.
func outageWithNoPathChange(t *testing.T, same bool, links, changes int, outage time.Duration) (back time.Duration, markedAtHeal int) {
	t.Helper()
	f := &fieldRelays{same: same}
	var urls []string
	for i := 0; i < links; i++ {
		urls = append(urls, "https://vk.com/call/join/"+strings.Repeat("x", i+1))
	}
	cookieTestMode(t, urls...)
	standInForVK(f.mint)
	f.inUse, f.heldTill = map[string]int{}, map[string][]time.Time{}
	conns := 20 * links
	ctx, cancel := context.WithCancel(context.Background())
	turn := make(chan struct{}, 1) // one mint at a time, as cookieMu has it
	var cp *credPool
	cp = newCredPool(ctx, 2*links, 2*time.Minute, "", func(_ bool, slot int) (string, *TURNCreds, error) {
		mctx, done := context.WithTimeout(context.Background(), 30*time.Second)
		defer done()
		turn <- struct{}{}
		defer func() { <-turn }()
		c, err := cookieCredForSlot(mctx, slot, cp.overrideServers(), cp.heldRelaysExcept(slot), cp.quarantinedRelays())
		if err != nil {
			return "", nil, err
		}
		return c.Address, c, nil
	}, withControlTCP(true))
	cp.setColdStartTarget(conns)
	cp.seedSlot(0, relayA, &TURNCreds{Username: futureUser("seed"), Password: "p", Address: relayA, Addresses: []string{relayA, relayB}})
	var mu sync.Mutex
	up, dark := 0, false
	lost := make(chan struct{}) // closed where every session ends
	var wg sync.WaitGroup
	for conn := 0; conn < conns; conn++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			time.Sleep(time.Duration(conn) * 20 * time.Millisecond)
			for ctx.Err() == nil {
				mu.Lock()
				kicked := lost
				mu.Unlock()
				addr, creds, slot, hand, err := cp.handOut(conn, false)
				if err != nil {
					wake := cp.slotAvailableChannel()
					var park *poolParkError
					var mint *mintFailedError
					if errors.As(err, &park) {
						wake = park.wake
					} else if errors.As(err, &mint) {
						wake = mint.wake
					}
					select {
					case <-wake:
					case <-time.After(30 * time.Second):
					case <-ctx.Done():
					}
					continue
				}
				begun := time.Now()
				mu.Lock()
				silent := dark
				mu.Unlock()
				if silent {
					select {
					case <-time.After(5 * time.Second): // the dial's own give-up
					case <-ctx.Done():
					}
					cp.release(slot, creds, addr)
					cp.noteRelayFailureSeen(conn, slot, creds, addr, begun, true, hand, false)
					time.Sleep(time.Second)
					continue
				}
				if !f.allocate(addr) {
					cp.markSaturatedAt(slot, creds, addr, begun, hand)
					cp.release(slot, creds, addr)
					continue
				}
				cp.noteAllocatedAt(slot, creds, addr, begun, hand)
				mu.Lock()
				up++
				mu.Unlock()
				select {
				case <-kicked:
				case <-ctx.Done():
				}
				f.lose(addr)
				mu.Lock()
				up--
				mu.Unlock()
				time.Sleep(time.Duration(conn) * 10 * time.Millisecond)
				cp.release(slot, creds, addr)
			}
		}()
	}
	endSessions := func() {
		mu.Lock()
		close(lost)
		lost = make(chan struct{})
		mu.Unlock()
	}
	time.Sleep(20 * time.Second)
	for i := 0; i < changes; i++ {
		cp.MarkInUseSlotsForPathChange()
		endSessions()
		time.Sleep(200 * time.Second)
	}
	mu.Lock()
	if up != conns {
		t.Errorf("before the outage %d of %d up", up, conns)
	}
	dark = true
	mu.Unlock()
	f.mu.Lock()
	f.down = true
	f.mu.Unlock()
	endSessions() // no path change: the network is simply gone
	time.Sleep(outage)
	mu.Lock()
	dark = false
	mu.Unlock()
	f.mu.Lock()
	f.down = false
	f.mu.Unlock()
	cp.mu.Lock()
	markedAtHeal = cp.deadCountLocked()
	cp.mu.Unlock()
	healed := time.Now()
	back = -1
	for time.Since(healed) < 40*time.Minute {
		time.Sleep(time.Second)
		mu.Lock()
		all := up == conns
		mu.Unlock()
		if all {
			back = time.Since(healed)
			break
		}
	}
	cancel()
	wg.Wait()
	return back, markedAtHeal
}
