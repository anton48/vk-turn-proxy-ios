// SPDX-License-Identifier: GPL-3.0-only

package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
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

// The wiring, in the source: both of the pool's cookie fetches tell the minter
// which relays were left unanswered — the list its asks for VK's word go by.
func TestThePoolsCookieFetchesNameTheRelaysLeftUnanswered(t *testing.T) {
	for _, f := range []string{"credpool.go", "proxy.go"} {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		calls, named := 0, 0
		for _, line := range strings.Split(string(src), "\n") {
			if strings.Contains(line, "cookieCredForSlot(ctx, slot,") {
				calls++
				if strings.Contains(line, ".quarantinedRelays(), ") && strings.Contains(line, ".unansweredRelays())") {
					named++
				}
			}
		}
		if calls != 1 || named != 1 {
			t.Errorf("%s: %d cookie fetch(es), %d of them naming the relays left unanswered — want one, and it does", f, calls, named)
		}
	}
}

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
// known. Not a relay its own sessions hear (it is a candidate). A marked one is
// told as well, till its re-try comes due.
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
	// 🗂️ Until 2026-12-27 a marked relay was none the minter is told of («its re-try has a schedule of its own»): the
	// mint made for a slot whose every relay is marked then handed that relay out of the cache, VK never asked. It is
	// one to keep away from now — until its re-try comes due (TestAMarkedRelayIsOneTheMinterIsToldToKeepAwayFrom).
	if got := told(); !dead || got != label(relayB) {
		t.Fatalf("B marked: %v; the minter is told to avoid %q — want the marked relay, its re-try not due", dead, got)
	}
	*clock = clock.Add(probeBackoff(0))
	if got := told(); got != "" {
		t.Fatalf("B's re-try due; the minter is told to avoid %q — want nothing: the pool wants it dialled", got)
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
	cookieTestMode(t, callURLs(links)...)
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
		c, err := cookieCredForSlot(mctx, slot, cp.overrideServers(), cp.heldRelaysExcept(slot), cp.quarantinedRelays(), cp.unansweredRelays())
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

// A review of 6d1d1c6, its second finding: the fetch's two ends are not the
// request's. The cookie minter asks VK one request at a time, and one mint may
// ask several calls — so what the pool was told as «VK answered, to a request
// begun at the fetch's start, now» could be an answer to a request sent after
// the relay's attempt had given up (the fetch had queued), or an answer that
// came before that attempt had set out (the mint went on to a call that did
// not answer). Either marked a relay that nothing had witnessed silent.
//
// The credential carries the request's own two ends, and the health lays THOSE
// against the streak. The controls: the same fetches with the ends where a mark
// is due.
func TestVKsAnswerIsLaidAgainstASilentRelayByTheRequestsOwnTwoEnds(t *testing.T) {
	const (
		voided = "untried again"
		open   = "its streak open"
		marked = "marked"
	)
	for _, w := range []struct {
		name string
		// in seconds behind T: the fetch begins and ends, the ten attempts on A begin and give up, the request to VK goes out and is answered (asked < 0: the credential names no ends of its own)
		fetch, told, attempt, gaveUp, asked, answered int
		errno                                         bool // the path's own answer (no route, refused), not silence
		want                                          string
	}{
		{"the fetch queued, its request went out behind the attempt's end", 1, 7, 0, 5, 6, 7, false, voided},
		{"the control: the fetch's own ends, begun beside the attempt", 1, 7, 0, 5, -1, -1, false, marked},
		{"the answer had come before the attempt set out, the mint went on to a call that failed", 0, 9, 3, 8, 0, 1, false, open},
		{"the control: answered beside the attempt", 0, 9, 3, 8, 4, 6, false, marked},
		{"the control: the fetch's own ends around the attempt", 0, 9, 3, 8, -1, -1, false, marked},
		// A review of cd56879: the path's own answer is laid against what was heard up to a minute before it —
		// told at once (failed finds it) or late (answeredAt is told of it), the same.
		{"the path's own answer two seconds behind VK's, told late", 0, 9, 3, 3, 0, 1, true, marked},
		{"the control: the path's own answer more than a minute behind VK's, told late", 0, 80, 70, 70, 0, 1, true, open},
	} {
		inFakeTime(t, w.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			T := time.Now()
			at := func(s int) time.Time { return T.Add(time.Duration(s) * time.Second) }
			cp := newCredPool(ctx, 4, 2*time.Minute, "", func(_ bool, slot int) (string, *TURNCreds, error) {
				time.Sleep(time.Until(at(w.told)))
				c := &TURNCreds{Username: futureUser("minted"), Password: "p", Address: relayC, Addresses: []string{relayC}}
				if w.asked >= 0 {
					c.vkAsked, c.vkAnswered = at(w.asked), at(w.answered)
				}
				return relayC, c, nil
			})
			cp.setColdStartTarget(40)
			cp.seedSlot(0, relayA, &TURNCreds{Username: futureUser("cached"), Password: "pw", Address: relayA, Addresses: []string{relayA}})
			filled := make(chan bool, 1)
			go func() {
				time.Sleep(time.Until(at(w.fetch)))
				filled <- cp.tryFill(1, false, 0)
			}()
			time.Sleep(time.Until(at(w.attempt)))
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
			time.Sleep(time.Until(at(w.gaveUp)))
			for i, a := range out {
				cp.release(a.slot, a.creds, relayA)
				cp.noteRelayFailureSeen(i+1, a.slot, a.creds, relayA, began, !w.errno, a.hand, false)
			}
			if !<-filled {
				t.Fatal("the fill brought nothing")
			}
			time.Sleep(time.Second)
			cp.mu.Lock()
			r := cp.health.rec[relayA]
			got := voided
			switch {
			case r != nil && r.dead:
				got = marked
			case r != nil && r.unanswered > 0:
				got = open
			}
			cp.mu.Unlock()
			if got != w.want {
				t.Errorf("A is %s, want %s", got, w.want)
			}
		})
	}
}

// …and the minter says those two ends as they were: the request's, taken where
// VK is asked — behind the wait for the minter's own lock, and of the call that
// answered, whatever was asked behind it.
func TestAMintSaysWhenVKWasAskedAndWhenItAnswered(t *testing.T) {
	// (On the machine's clock, and by order alone: a goroutine waiting for a mutex keeps a fake clock from moving.)
	t.Run("a mint that waited its turn", func(t *testing.T) {
		const takes = 20 * time.Millisecond
		cookieTestMode(t)
		standInForVK(func(ctx context.Context, linkID, _ string) (*TURNCreds, error) {
			time.Sleep(takes)
			return &TURNCreds{Username: futureUser("vk"), Password: "p", Address: relayA, Addresses: []string{relayA, relayB}}, nil
		})
		cookieMu.Lock() // another mint's request is out
		got := make(chan *TURNCreds, 1)
		go func() {
			c, err := cookieCredForSlot(context.Background(), 0, nil, nil, nil, nil)
			if err != nil {
				t.Error(err)
			}
			got <- c
		}()
		time.Sleep(50 * time.Millisecond)
		let := time.Now()
		cookieMu.Unlock()
		c := <-got
		if c == nil || c.unasked || c.vkAsked.Before(let) || c.vkAnswered.Sub(c.vkAsked) < takes || c.vkAnswered.After(time.Now()) {
			t.Fatalf("asked %v behind the moment the minter was let go, answered %v behind that, out of the cache %v — want the request's own ends", c.vkAsked.Sub(let), c.vkAnswered.Sub(c.vkAsked), c.unasked)
		}
		again, err := cookieCredForSlot(context.Background(), 0, nil, nil, nil, nil)
		if err != nil || !again.unasked || !again.vkAsked.IsZero() || !again.vkAnswered.IsZero() {
			t.Fatalf("the next mint, out of the cache: %v, unasked %v, ends %v %v — want none of its own", err, again.unasked, again.vkAsked, again.vkAnswered)
		}
	})
	inFakeTime(t, "a call that did not answer, asked behind one that did", func(t *testing.T) {
		cookieTestMode(t, "https://vk.ru/call/join/first", "https://vk.ru/call/join/second")
		standInForVK(func(ctx context.Context, linkID, _ string) (*TURNCreds, error) {
			if strings.Contains(linkID, "second") {
				time.Sleep(8 * time.Second)
				return nil, errors.New("web_token: the network is down")
			}
			time.Sleep(time.Second)
			return &TURNCreds{Username: futureUser("vk"), Password: "p", Address: relayA, Addresses: []string{relayA, relayB}}, nil
		})
		links := cookieLinks()
		T := time.Now()
		cookieMu.Lock()
		defer cookieMu.Unlock()
		before := cookieAnswers
		if _, err := cookieRefreshLocked(context.Background(), links[0], "remixsid=x"); err != nil {
			t.Fatal(err)
		}
		if _, err := cookieRefreshLocked(context.Background(), links[1], "remixsid=x"); err == nil {
			t.Fatal("the second call answered")
		}
		if cookieAnswers != before+1 || !cookieAnswerBegan.Equal(T) || !cookieAnswerEnded.Equal(T.Add(time.Second)) {
			t.Fatalf("%d answer(s), the latest asked %v and answered %v behind the start — want one, 0 s and 1 s: the call that answered", cookieAnswers-before, cookieAnswerBegan.Sub(T), cookieAnswerEnded.Sub(T))
		}
	})
}

// A review of 6d1d1c6, its first finding: under `O:0,$vkurls` in cookie mode a
// connection whose own slot is the list's FIXED one, with every relay it can
// dial left unanswered, was minted for again and again — slot 0, slot 0, slot
// 0 — and a fixed slot's mint is a credential out of the cache: VK never
// asked, no evidence, the streaks never ended. Behind an outage that ended
// with no path change the worker had no seat in twenty minutes (the build
// before came back on the cache's false «VK answered»).
//
// A fixed slot's mint asks VK when the pool says its relay was left
// unanswered: that answer is the evidence. One worker, asking every thirty
// seconds — whichever slot is its own.
func TestAWorkerIsBackBehindAnOutageWhicheverSlotIsItsOwn(t *testing.T) {
	mixed := []string{relayO + ":0", TURNServersVK}
	ok, dead, slow := vkCall{}, vkCall{takes: 900 * time.Millisecond, fails: true}, vkCall{takes: 11 * time.Second}
	for _, w := range []struct {
		name     string
		override []string
		worker   int
		calls    []vkCall // how VK answers for each call behind the heal
		within   time.Duration
	}{
		{"no override, the first relay's", nil, 0, []vkCall{ok}, 35 * time.Second}, {"no override, the second relay's", nil, 10, []vkCall{ok}, 35 * time.Second},
		{"O:0,$vkurls, the fixed slot's", mixed, 0, []vkCall{ok}, 35 * time.Second}, {"O:0,$vkurls, VK's first", mixed, 10, []vkCall{ok}, 35 * time.Second}, {"O:0,$vkurls, VK's second", mixed, 20, []vkCall{ok}, 35 * time.Second},
		// A review of cd56879: the fixed slot asked its own call alone — forty requests to a call that had stopped
		// answering, in twenty minutes, beside one that answered…
		{"two calls, O:0,$vkurls, the fixed slot's: the first call does not answer", mixed, 0, []vkCall{dead, ok}, 65 * time.Second},
		{"two calls, O:0,$vkurls, the fixed slot's: the second does not", mixed, 0, []vkCall{ok, dead}, 65 * time.Second},
		{"two calls, O:0,$vkurls, the fixed slot's: both answer", mixed, 0, []vkCall{ok, ok}, 35 * time.Second},
		// …and every ask for VK's word was cut at ten seconds «with a credential to fall back on»: a VK that takes
		// eleven was asked thirty times in twenty minutes and never heard — the fixed slot's and VK's slots alike.
		{"VK takes eleven seconds: O:0,$vkurls, the fixed slot's", mixed, 0, []vkCall{slow}, 45 * time.Second},
		{"VK takes eleven seconds: O:0,$vkurls, VK's first", mixed, 10, []vkCall{slow}, 45 * time.Second},
		{"VK takes eleven seconds: no override", nil, 0, []vkCall{slow}, 45 * time.Second},
	} {
		inFakeTime(t, w.name, func(t *testing.T) {
			back, asked, _ := workerBehindAnOutage(t, w.override, w.worker, w.calls, 30*time.Second)
			if back < 0 || back > w.within || !slices.ContainsFunc(asked, func(n int) bool { return n > 0 }) {
				t.Errorf("the worker had its seat %v behind the heal (-1: not in twenty minutes), VK asked %v time(s) by call — want within %v, VK asked", back, asked, w.within)
			}
		})
	}
}

// workerBehindAnOutage: cookie mode, one call, every slot filled and dialled;
// the worker's session ends, whatever it is handed is silent (five seconds a
// dial) and VK does not answer; then everything answers again, with no event,
// and the worker asks for a seat every thirty seconds. How long behind the
// heal it had one (-1: not in twenty minutes), and how often VK was asked
// behind it.
// The fourth review of one function in two days — so, every small world of it (Dec 16 §1156's rule). One worker
// behind an outage with no path change, every relay left unanswered: one to three calls, each of which — behind
// the heal — answers at once, answers slowly, fails at once, fails slowly or hangs; the worker's own slot the
// fixed one, one of VK's under the override, or with no override at all; asking again every thirty seconds, or
// every twelve (sooner than the minter's floor).
//
// Said from outside: where ANY call answers inside a mint's time, the worker has its seat within a few mints —
// whichever call that is, wherever it stands in the list, however long the others take to fail; and VK is asked
// no oftener than the floor lets a call be asked.
//
// Before (84da4a5), by this table: of the 696 worlds with a call that answers, 52 were never back in twenty
// minutes — on VK's slots a call that hangs, or two that fail slowly, ahead of the one that answers took the
// mint's whole time every time: asked twenty times each, the one that answers never.
func TestAnAskForVKsWordReachesACallThatAnswers(t *testing.T) {
	kinds := []struct {
		name string
		vkCall
	}{
		{"answers", vkCall{}}, {"answers in 11 s", vkCall{takes: 11 * time.Second}},
		{"fails", vkCall{takes: 900 * time.Millisecond, fails: true}}, {"fails in 16 s", vkCall{takes: 16 * time.Second, fails: true}}, {"hangs", vkCall{takes: time.Hour, fails: true}},
	}
	mixed := []string{"198.51.100.250:19302:0", TURNServersVK} // (not relayO: the stand-in VK names the third call's second relay at that address)
	slots := []struct {
		name     string
		override []string
		worker   int
	}{{"no override", nil, 0}, {"the fixed slot", mixed, 0}, {"VK's slot under the override", mixed, 10}}
	worlds, bad, never, answering := 0, 0, 0, 0
	for links := 1; links <= 3; links++ {
		n := 1
		for i := 0; i < links; i++ {
			n *= len(kinds)
		}
		for w := 0; w < n; w++ {
			var calls []vkCall
			var names []string
			answers := false
			for i, x := 0, w; i < links; i, x = i+1, x/len(kinds) {
				k := kinds[x%len(kinds)]
				calls, names = append(calls, k.vkCall), append(names, k.name)
				answers = answers || !k.fails
			}
			for _, sl := range slots {
				for _, every := range []time.Duration{30 * time.Second, 12 * time.Second} {
					worlds++
					answering += map[bool]int{true: 1}[answers]
					var back time.Duration
					var asked []int
					var soon int
					synctest.Test(t, func(t *testing.T) { back, asked, soon = workerBehindAnOutage(t, sl.override, sl.worker, calls, every) })
					within := time.Duration(links)*90*time.Second + 30*time.Second
					switch {
					case answers && (back < 0 || back > within):
						bad++
						never += map[bool]int{true: 1}[back < 0]
						if bad <= 8 {
							t.Errorf("%s, calls [%s], asking every %v: the worker had its seat %v behind the heal (-1: never) — want within %v; VK asked %v", sl.name, strings.Join(names, " · "), every, back, within, asked)
						}
					case soon > 0:
						bad++
						if bad <= 8 {
							t.Errorf("%s, calls %s, asking every %v: %d request(s) for a call sooner than thirty seconds behind the one before (asked %v)", sl.name, strings.Join(names, " · "), every, soon, asked)
						}
					}
				}
			}
		}
	}
	if bad > 0 {
		t.Errorf("%d of %d worlds wrong; of the %d with a call that answers, %d never back", bad, worlds, answering, never)
	}
}

// vkCall: how VK answers for one call behind the heal — after how long (0: a tenth of a second), and with what.
type vkCall struct {
	takes time.Duration
	fails bool
}

func workerBehindAnOutage(t *testing.T, override []string, worker int, calls []vkCall, every time.Duration) (back time.Duration, asked []int, soon int) {
	t.Helper()
	backs, asked, soon := workersBehindAnOutage(t, override, []int{worker}, calls, every, false)
	return backs[0], asked, soon
}

// workersBehindAnOutage: the same with SEVERAL workers, each with a slot of its own, asking behind the heal in
// the order given, a tenth of a second apart — and each again `every` behind its own failure, or, `together`,
// all of them again in that order `every` behind the last one's (the pool wakes the parked at once). A worker that
// came while another's mint was out stood in the minter's queue (cookieMu) with its own thirty seconds
// running: its mint is given the time that is left of them. (One goroutine: a wait for a mutex is none the
// bubble's clock moves in.) stale: the calls whose credential in the MINTER's cache is inside its last half hour
// at the heal — one the pool hands out no more, and the minter asks for anew when it is due. soon: the requests
// VK got for a call sooner behind the end of the one before for that call than its floor: thirty seconds while
// the cache holds a good credential for the call, five while it holds none (the fixture's own knowledge of it).
func workersBehindAnOutage(t *testing.T, override []string, workers []int, calls []vkCall, every time.Duration, together bool, stale ...int) (back []time.Duration, asked []int, soon int) {
	t.Helper()
	worker := workers[0]
	f := &fieldRelays{same: true}
	links := len(calls)
	cookieTestMode(t, callURLs(links)...)
	ids := cookieLinks()
	healed := time.Time{}
	asked = make([]int, links)
	ended := make([]time.Time, links) // when the latest request for each call ended
	good := make([]bool, links)       // whether the minter's cache holds a credential for the call that is good
	for c := range good {
		good[c] = !slices.Contains(stale, c)
	}
	var waiting time.Time // since when the worker now asking has stood in the minter's queue (zero: it has not)
	standInForVK(func(ctx context.Context, linkID, ck string) (*TURNCreds, error) {
		if healed.IsZero() {
			return f.mint(ctx, linkID, ck)
		}
		c := slices.Index(ids, linkID)
		asked[c]++
		floor := 30 * time.Second
		if !good[c] {
			floor = 5 * time.Second
		}
		if !ended[c].IsZero() && time.Since(ended[c]) < floor {
			soon++
		}
		defer func() { ended[c] = time.Now() }()
		takes := calls[c].takes
		if takes == 0 {
			takes = 100 * time.Millisecond
		}
		select {
		case <-time.After(takes):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if calls[c].fails {
			return nil, errors.New("this call does not answer")
		}
		good[c] = true
		return f.mint(ctx, linkID, ck)
	})
	f.inUse, f.heldTill = map[string]int{}, map[string][]time.Time{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fixed, _ := (turnOverride{servers: override}).cookieShape()
	size := 2*links + len(fixed)
	var cp *credPool
	cp = newCredPool(ctx, size, 2*time.Minute, "", func(_ bool, slot int) (string, *TURNCreds, error) {
		since := time.Now()
		if !waiting.IsZero() {
			since = waiting
		}
		mctx, done := context.WithDeadline(context.Background(), since.Add(30*time.Second))
		defer done()
		c, err := cookieCredForSlot(mctx, slot, cp.overrideServers(), cp.heldRelaysExcept(slot), cp.quarantinedRelays(), cp.unansweredRelays())
		if err != nil {
			return "", nil, err
		}
		return c.Address, c, nil
	}, withControlTCP(true))
	if len(override) > 0 {
		cp.setOverride(turnOverride{servers: override})
	}
	cp.setColdStartTarget(connsPerSlot * size)
	type seat struct {
		addr  string
		creds *TURNCreds
		slot  int
		hand  uint64
		begun time.Time
	}
	take := func(conn int) (seat, error) {
		addr, creds, slot, hand, err := cp.handOut(conn, false)
		return seat{addr, creds, slot, hand, time.Now()}, err
	}
	var mine seat
	for s := 0; s < size; s++ {
		conn := s * connsPerSlot
		if s == worker/connsPerSlot {
			conn = worker
		}
		st, err := take(conn)
		if err != nil {
			t.Fatalf("filling slot %d: %v", s, err)
		}
		time.Sleep(60 * time.Millisecond)
		cp.noteAllocatedAt(st.slot, st.creds, st.addr, st.begun, st.hand)
		if conn == worker {
			mine = st
			continue
		}
		time.Sleep(time.Second)
		cp.release(st.slot, st.creds, st.addr) // the slot stays filled, its seat free
	}
	for s := 0; s < size; s++ { // (an own relay without a quota takes every connection: the slots nobody was handed are filled as the grower fills them)
		cp.mu.Lock()
		empty := s >= len(cp.pool) || cp.pool[s].creds == nil
		cp.mu.Unlock()
		if empty && !cp.tryFill(s, false, 0) {
			t.Fatalf("filling slot %d: nothing minted", s)
		}
	}
	time.Sleep(20 * time.Second)
	f.mu.Lock()
	f.down = true
	f.mu.Unlock()
	cp.release(mine.slot, mine.creds, mine.addr)
	for round := 0; round < 6; round++ {
		st, err := take(worker)
		if err != nil {
			time.Sleep(30 * time.Second)
			continue
		}
		time.Sleep(5 * time.Second)
		cp.release(st.slot, st.creds, st.addr)
		cp.noteRelayFailureSeen(worker, st.slot, st.creds, st.addr, st.begun, true, st.hand, false)
		time.Sleep(time.Second)
	}
	// …and so is every relay the worker was not handed: the other connections met the same silence
	cp.mu.Lock()
	relays := map[string]bool{}
	for i := range cp.pool {
		for _, a := range cp.candidatesLocked(i) {
			relays[a] = true
			if r := cp.health.rec[a]; r == nil || r.unanswered == 0 {
				cp.health.failed(a, time.Now().Add(-5*time.Second), true)
			}
		}
	}
	streaks := 0
	for _, r := range cp.health.rec {
		if r.unanswered > 0 && !r.dead {
			streaks++
		}
	}
	cp.mu.Unlock()
	if streaks != len(relays) || len(relays) != size {
		t.Fatalf("%d relay(s) left unanswered behind the outage, of %d in %d slots — want every one", streaks, len(relays), size)
	}
	f.mu.Lock()
	f.down = false
	f.takes = time.Millisecond // (the call's own time is the stand-in's above)
	f.mu.Unlock()
	cookieMu.Lock()
	for _, c := range stale { // the same credential, ten minutes from its expiry
		staleInCacheLocked(t, ids[c])
	}
	cookieMu.Unlock()
	healed = time.Now()
	back, next, came := make([]time.Duration, len(workers)), make([]time.Time, len(workers)), make([]bool, len(workers))
	for i := range workers {
		back[i], next[i] = -1, healed.Add(time.Duration(i)*100*time.Millisecond)
	}
	for time.Since(healed) < 20*time.Minute {
		w := -1
		for i := range workers {
			if back[i] < 0 && (w < 0 || next[i].Before(next[w])) {
				w = i
			}
		}
		if w < 0 {
			break
		}
		time.Sleep(time.Until(next[w]))
		waiting = next[w] // it came then; whatever of another's mint was out since, it stood behind
		st, err := take(workers[w])
		waiting = time.Time{}
		if err == nil {
			time.Sleep(100 * time.Millisecond)
			cp.noteAllocatedAt(st.slot, st.creds, st.addr, st.begun, st.hand)
			back[w] = time.Since(healed)
		}
		next[w], came[w] = time.Now().Add(every), true
		if !together {
			continue
		}
		next[w] = time.Now().Add(24 * time.Hour) // …with the others, when the last of them has failed
		round := true
		for i := range workers {
			round = round && (came[i] || back[i] >= 0)
		}
		if round {
			for i := range workers {
				next[i], came[i] = time.Now().Add(every+time.Duration(i)*100*time.Millisecond), false
			}
		}
	}
	return back, asked, soon
}

// What the minter goes by: the pool names the relays left unanswered in a list
// of their own — never for a clock — and a fixed slot's mint asks VK only for
// its relay named there, no sooner than the floor; of the calls, one that
// answers; and with the mint's whole time.
func TestAFixedSlotsMintAsksVKOnlyForARelayLeftUnanswered(t *testing.T) {
	inFakeTime(t, "what the pool names", func(t *testing.T) {
		f := &fieldRelays{same: true}
		cookieTestMode(t, "https://vk.com/call/join/x")
		standInForVK(f.mint)
		f.inUse, f.heldTill = map[string]int{}, map[string][]time.Time{}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var cp *credPool
		cp = newCredPool(ctx, 3, 2*time.Minute, "", func(_ bool, slot int) (string, *TURNCreds, error) {
			c, err := cookieCredForSlot(context.Background(), slot, cp.overrideServers(), cp.heldRelaysExcept(slot), cp.quarantinedRelays(), cp.unansweredRelays())
			if err != nil {
				return "", nil, err
			}
			return c.Address, c, nil
		}, withControlTCP(true))
		cp.setOverride(turnOverride{servers: []string{relayO, TURNServersVK}}) // the own relay WITH a quota: one without has no clock at all
		cp.setColdStartTarget(30)
		// ten sessions on the own relay and one on VK's first; then all of them end: both relays under their clocks
		type seat struct {
			addr  string
			creds *TURNCreds
			slot  int
		}
		var seats []seat
		for conn := 0; conn <= connsPerSlot; conn++ {
			addr, creds, slot, hand, err := cp.handOut(conn, false)
			if err != nil {
				t.Fatal(err)
			}
			begun := time.Now()
			time.Sleep(60 * time.Millisecond)
			cp.noteAllocatedAt(slot, creds, addr, begun, hand)
			seats = append(seats, seat{addr, creds, slot})
		}
		own, vk := seats[0], seats[connsPerSlot]
		if own.addr != relayO || vk.addr == relayO {
			t.Fatalf("the fixture: conn 0 on %s, conn 10 on %s — want the own relay and one of VK's", label(own.addr), label(vk.addr))
		}
		time.Sleep(time.Second)
		for _, st := range seats {
			cp.release(st.slot, st.creds, st.addr)
		}
		if avoid := cp.quarantinedRelays(); !slices.Contains(avoid, own.addr) || !slices.Contains(avoid, vk.addr) {
			t.Fatalf("the control: with their leases just ended the minter is told to avoid %d relay(s) — want both", len(avoid))
		}
		if n := len(cp.unansweredRelays()); n != 0 {
			t.Errorf("%d relay(s) named as left unanswered for a clock — want none", n)
		}
		// …and, its clock run out, an attempt on the own relay that nobody answered
		time.Sleep(15 * time.Minute)
		addr, creds, slot, hand, err := cp.handOut(0, false)
		if err != nil || addr != own.addr {
			t.Fatalf("conn 0 handed %s (%v), want its own relay", label(addr), err)
		}
		begun := time.Now()
		time.Sleep(5 * time.Second)
		cp.release(slot, creds, addr)
		cp.noteRelayFailureSeen(0, slot, creds, addr, begun, true, hand, false)
		if got := cp.unansweredRelays(); len(got) != 1 || got[0] != own.addr {
			t.Errorf("%d relay(s) named as left unanswered — want the own relay alone", len(got))
		}
		if !slices.Contains(cp.quarantinedRelays(), own.addr) {
			t.Error("the minter is not told to avoid the relay left unanswered")
		}
	})
	inFakeTime(t, "when the minter asks", func(t *testing.T) {
		f := &fieldRelays{same: true}
		cookieTestMode(t, "https://vk.com/call/join/x")
		standInForVK(f.mint)
		list := []string{relayO, TURNServersVK}
		mint := func(avoid, unanswered []string) *TURNCreds {
			t.Helper()
			c, err := cookieCredForSlot(context.Background(), 0, list, nil, avoid, unanswered)
			if err != nil || c.Address != relayO {
				t.Fatalf("the fixed slot's mint: %v, on %s", err, label(c.Address))
			}
			return c
		}
		asks := func() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.asked) }
		if c := mint(nil, nil); asks() != 1 || c.unasked {
			t.Fatalf("the first mint: VK asked %d time(s), out of the cache %v", asks(), c.unasked)
		}
		time.Sleep(cookieAskAgainFloor + time.Second)
		if c := mint(nil, nil); asks() != 1 || !c.unasked {
			t.Errorf("nothing told: VK asked %d time(s), out of the cache %v — want the cache", asks(), c.unasked)
		}
		if c := mint([]string{relayO}, nil); asks() != 1 || !c.unasked {
			t.Errorf("its relay to avoid for a clock: VK asked %d time(s), out of the cache %v — want the cache", asks(), c.unasked)
		}
		if c := mint([]string{relayB}, []string{relayB}); asks() != 1 || !c.unasked {
			t.Errorf("another relay left unanswered: VK asked %d time(s), out of the cache %v — want the cache", asks(), c.unasked)
		}
		if c := mint([]string{relayO}, []string{relayO}); asks() != 2 || c.unasked || c.vkAnswered.IsZero() {
			t.Errorf("its relay left unanswered: VK asked %d time(s), out of the cache %v — want VK asked, and its answer's moment", asks(), c.unasked)
		}
		if c := mint([]string{relayO}, []string{relayO}); asks() != 2 || !c.unasked {
			t.Errorf("asked a moment ago: VK asked %d time(s), out of the cache %v — want the floor kept", asks(), c.unasked)
		}
	})
	// A review of cd56879: asked of the slot's own call alone, and never for longer than ten seconds.
	inFakeTime(t, "which call, and for how long", func(t *testing.T) {
		cookieTestMode(t, "https://vk.ru/call/join/first", "https://vk.ru/call/join/second")
		links := cookieLinks()
		var asked []string
		down := map[string]bool{}
		takes := 900 * time.Millisecond
		standInForVK(func(ctx context.Context, linkID, _ string) (*TURNCreds, error) {
			asked = append(asked, map[string]string{links[0]: "first", links[1]: "second"}[linkID])
			select {
			case <-time.After(takes):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			if down[linkID] {
				return nil, errors.New("this call does not answer")
			}
			return &TURNCreds{Username: futureUser("vk-" + linkID), Password: "p", Address: relayA, Addresses: []string{relayA, relayB}}, nil
		})
		list := []string{relayO, TURNServersVK}
		mint := func() *TURNCreds {
			t.Helper()
			ctx, done := context.WithTimeout(context.Background(), 30*time.Second)
			defer done()
			c, err := cookieCredForSlot(ctx, 0, list, nil, []string{relayO}, []string{relayO})
			if err != nil {
				t.Fatalf("the fixed slot's mint: %v", err)
			}
			return c
		}
		next := func() { time.Sleep(cookieAskAgainFloor + time.Second); asked = nil }
		if c := mint(); c.unasked || strings.Join(asked, " ") != "first" {
			t.Fatalf("the first mint asked %v, out of the cache %v — want the slot's own call, answered", asked, c.unasked)
		}
		next()
		down[links[0]] = true // the slot's own call stops answering
		if c := mint(); !c.unasked || strings.Join(asked, " ") != "first" {
			t.Fatalf("with its call just gone the mint asked %v, out of the cache %v — want its own call, in vain", asked, c.unasked)
		}
		next()
		if c := mint(); c.unasked || strings.Join(asked, " ") != "second" {
			t.Errorf("behind its own call's failure the mint asked %v, out of the cache %v — want the call that answers", asked, c.unasked)
		}
		next()
		down[links[1]] = true // …and with every call failing they take turns
		var turns []string
		for i := 0; i < 4; i++ {
			mint()
			turns = append(turns, asked...)
			next()
		}
		if got := strings.Join(turns, " "); got != "second first second first" && got != "first second first second" {
			t.Errorf("with every call failing the mints asked %q — want them in turn, the one that may be asked soonest", got)
		}
		down = map[string]bool{}
		takes = 11 * time.Second // a VK that answers, slowly
		if c := mint(); c.unasked {
			t.Errorf("a VK that takes eleven seconds was not heard: asked %v", asked)
		}
	})
	// A review of 84da4a5: behind another call's answer the slot's own call — nothing good in the cache — was asked
	// as well: the credential came thirty seconds behind VK's answer, the minter held all the while.
	inFakeTime(t, "one call a mint, and its credential the slot's", func(t *testing.T) {
		cookieTestMode(t, "https://vk.ru/call/join/first", "https://vk.ru/call/join/second")
		if len(cookieFirstTurnAt) != 0 {
			t.Fatalf("%d call(s) with a turn on record from the configuration before", len(cookieFirstTurnAt))
		}
		links := cookieLinks()
		var asked []string
		standInForVK(func(ctx context.Context, linkID, _ string) (*TURNCreds, error) {
			if linkID == links[0] { // the slot's own call hangs
				asked = append(asked, "first")
				<-ctx.Done()
				return nil, ctx.Err()
			}
			asked = append(asked, "second")
			time.Sleep(100 * time.Millisecond)
			return &TURNCreds{Username: futureUser("vk-second"), Password: "p", Address: relayA, Addresses: []string{relayA, relayB}}, nil
		})
		mint := func() (*TURNCreds, error, time.Duration) {
			ctx, done := context.WithTimeout(context.Background(), 30*time.Second)
			defer done()
			began := time.Now()
			c, err := cookieCredForSlot(ctx, 0, []string{relayO, TURNServersVK}, nil, []string{relayO}, []string{relayO})
			return c, err, time.Since(began)
		}
		if c, err, _ := mint(); err == nil || strings.Join(asked, " ") != "first" {
			t.Fatalf("the first mint, its own call hanging and nothing in the cache: asked %v, a credential %v — want its own call, and none", asked, c != nil)
		}
		time.Sleep(cookieAskAgainFloor + time.Second)
		asked = nil
		c, err, took := mint()
		if err != nil || c.unasked || strings.Join(asked, " ") != "second" || took > time.Second {
			t.Errorf("the next mint asked %v and took %v (%v, out of the cache %v) — want the call that answers, alone, and its credential at once", asked, took, err, c != nil && c.unasked)
		}
	})
}

// An answer told late — its own moment behind the telling — moves no clock of
// the health back: neither the path's latest answer nor VK's.
func TestAnOlderAnswerToldLateMovesNoClockBack(t *testing.T) {
	inFakeTime(t, "told behind a newer one", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cp := newCredPool(ctx, 2, 2*time.Minute, "", func(bool, int) (string, *TURNCreds, error) { return "", nil, errors.New("no mint") })
		T := time.Now()
		at := func(s int) time.Time { return T.Add(time.Duration(s) * time.Second) }
		cp.mu.Lock()
		defer cp.mu.Unlock()
		time.Sleep(5 * time.Second)
		cp.health.answered(relayB, at(4)) // a relay's answer, at +5 s
		time.Sleep(2 * time.Second)
		cp.health.answeredAt("", at(6), at(7)) // VK's, at +7 s
		time.Sleep(2 * time.Second)
		cp.health.answeredAt("", at(0), at(1)) // and an older one of VK's, told at +9 s
		if !cp.health.lastAnswer.Equal(at(7)) || !cp.health.lastVKAnswer.Equal(at(7)) {
			t.Errorf("the path's latest answer at +%v, VK's at +%v — want both at +7 s", cp.health.lastAnswer.Sub(T), cp.health.lastVKAnswer.Sub(T))
		}
	})
}

// The order by itself: from the slot's own call on while VK's last answer for it was no failure; behind a
// failure, first the call that may be asked NOW and has gone longest without the first turn — not one still
// under its floor, however long it has waited — and the others in their usual order.
func TestTheOrderOfCallsForVKsWord(t *testing.T) {
	inFakeTime(t, "three calls", func(t *testing.T) {
		cookieTestMode(t, "https://vk.ru/call/join/a", "https://vk.ru/call/join/b", "https://vk.ru/call/join/c")
		links := cookieLinks()
		name := map[string]string{links[0]: "a", links[1]: "b", links[2]: "c"}
		order := func(own int) string {
			var out []string
			asks, _ := cookieEvidenceOrderLocked(links, own)
			for _, l := range asks {
				out = append(out, name[l])
			}
			return strings.Join(out, " ")
		}
		cookieMu.Lock()
		defer cookieMu.Unlock()
		if got := order(1); got != "b c a" {
			t.Errorf("nothing asked yet: %q, want the list from the slot's own call on", got)
		}
		failed := errors.New("this call does not answer")
		now := time.Now()
		ago := func(d time.Duration) time.Time { return now.Add(-d) }
		cookieCache[links[0]] = &cookieCachedCred{at: ago(10 * time.Minute), err: failed} // own: failed, may be asked, had the first turn a minute ago
		cookieCache[links[1]] = &cookieCachedCred{at: ago(time.Second), err: failed}      // failed a second ago: under its floor, never had the turn
		cookieCache[links[2]] = &cookieCachedCred{at: ago(10 * time.Minute), err: failed} // failed, may be asked, had the turn five minutes ago
		cookieFirstTurnAt[links[0]], cookieFirstTurnAt[links[2]] = ago(time.Minute), ago(5*time.Minute)
		if got := order(0); got != "c a b" {
			t.Errorf("behind a failure of the slot's own call: %q, want first the call that may be asked now and has waited longest", got)
		}
		// …and NOBODY while a call keeps a turn it could not use, till that call may be asked (a review of abaf93e)
		in := func(own int) (out string) {
			asks, _ := cookieEvidenceOrderLocked(links, own)
			for _, l := range asks {
				out += name[l]
			}
			return out
		}
		if got := in(0); got != "cab" {
			t.Fatalf("the calls in the order %q before any turn is kept, want c a b", got)
		}
		cookieTurnKept[links[1]] = now.Add(29 * time.Second) // b: cut a second ago on a remainder, its floor thirty seconds
		if got := in(0); got != "" {
			t.Errorf("with a call keeping its turn under its floor the calls asked are %q, want none: the mint with the whole time goes back to one that has had its turn", got)
		}
		cookieTurnKept[links[2]] = now.Add(40 * time.Second) // …and with two kept, till the first of them may be asked
		if _, kept := cookieEvidenceOrderLocked(links, 0); !kept.Equal(now.Add(29 * time.Second)) {
			t.Errorf("with two turns kept nobody is asked till %v from now, want the earlier floor's end (29s)", kept.Sub(now))
		}
		delete(cookieTurnKept, links[2])
		cookieTurnKept["a call the list no longer names"] = now.Add(time.Hour)
		time.Sleep(29 * time.Second)
		if got := in(0); got != "bac" || len(cookieTurnKept) != 0 {
			t.Errorf("at the end of the kept call's floor the order is %q with %d turn(s) still kept, want b a c and none: the call is asked now, and a turn is kept for that one floor", got, len(cookieTurnKept))
		}
		cookieTurnKept[links[1]] = time.Now().Add(29 * time.Second)
		cookieCache[links[0]].err = nil
		if got := order(0); got != "a b c" {
			t.Errorf("the slot's own call answered last: %q, want the list's own order", got)
		}
	})
}

// Two workers. A review of abaf93e: every one of the worlds above has ONE worker — and a mint's thirty seconds begin
// before it has the minter's lock. With two connections asking, one stands in the queue while the other's request
// is out: it comes to its own first ask with what is left. The first turn was booked all the same — for a call
// not asked at all (under two seconds left), or asked with four seconds and cut by the caller's own deadline —
// and the next mint with its whole time went back to the call that does not answer.
//
// The same worlds, then, with two workers a tenth of a second apart, in either order: two slots of one call, slots
// of two calls, the fixed slot beside one of VK's, two of VK's under the override — and with three; each asking
// again behind its own failure, or all together (the pool wakes the parked at once); and one more way to fail —
// in twenty-six seconds, which leaves the call behind it four.
//
// Said from outside, as above: where any call answers inside a mint's time, EVERY worker has its seat within
// a few mints; and no call is asked sooner than thirty seconds behind its last request.
//
// Before (abaf93e), by this table: 30 of the 8 160 worlds of two workers never back in twenty minutes — the call
// that answers asked not once, or twenty times with four seconds. With the first turn booked only for a call that
// had it, and nothing more (the review's remedy as it stood): two — the request cut on a remainder has its floor,
// a call under its floor is passed over, and the mint with the whole time went back to the call that had just
// failed (asked twenty-eight times, never heard). With the turn KEPT for that floor: none.
func TestWorkersQueuedForTheMinterReachACallThatAnswers(t *testing.T) {
	kinds := []queueKind{
		{"answers", vkCall{}}, {"answers in 11s", vkCall{takes: 11 * time.Second}},
		{"fails", vkCall{takes: 900 * time.Millisecond, fails: true}}, {"fails in 16s", vkCall{takes: 16 * time.Second, fails: true}},
		{"fails in 26s", vkCall{takes: 26 * time.Second, fails: true}}, {"hangs", vkCall{takes: time.Hour, fails: true}},
	}
	// every credential in the minter's cache good: one call and two of every kind; three of four kinds (the
	// table of six kinds cubed is seventy seconds under the race detector, and found nothing these do not)
	worlds, answering := queuedWorlds(t, kinds, 1, 2, "")
	w1, a1 := queuedWorlds(t, []queueKind{kinds[1], kinds[2], kinds[4], kinds[5]}, 3, 3, "")
	// …and with a call's credential inside its last half hour — the first call's, or every call's: one call and two
	w2, a2 := queuedWorlds(t, kinds, 1, 2, "the first call's credential stale")
	w3, a3 := queuedWorlds(t, kinds, 1, 2, "every call's credential stale")
	t.Logf("%d worlds, %d with a call that answers", worlds+w1+w2+w3, answering+a1+a2+a3)
}

// The edge of a mint's time (a review of c2f44d0): a call that fails of itself in under two seconds leaves the worker
// behind it more than the whole time less the least — and a call that needs twenty-nine seconds, asked with
// twenty-eight and cut, was booked as having had its turn: asked ten times in ten minutes, each time with 28.3 s.
func TestWorkersQueuedAtTheEdgeOfAMintsTimeReachACallThatAnswers(t *testing.T) {
	worlds, answering := queuedWorlds(t, []queueKind{
		{"answers in 27s", vkCall{takes: 27 * time.Second}}, {"answers in 29s", vkCall{takes: 29 * time.Second}},
		{"fails in 1.8s", vkCall{takes: 1800 * time.Millisecond, fails: true}}, {"fails in 2.5s", vkCall{takes: 2500 * time.Millisecond, fails: true}},
		{"hangs", vkCall{takes: time.Hour, fails: true}},
	}, 1, 2, "")
	t.Logf("%d worlds, %d with a call that answers", worlds, answering)
}

type queueKind struct {
	name string
	vkCall
}

// queuedWorlds runs every world of minLinks to maxLinks calls of the kinds given, for each pair (or three) of workers
// and each way of asking again, with the minter's cache as said (""; the first call's credential stale; every
// call's), and fails the test for a world in which a call answers and a worker has no seat in time, or VK is asked
// for a call inside its floor.
func queuedWorlds(t *testing.T, kinds []queueKind, minLinks, maxLinks int, cache string) (worlds, answering int) {
	t.Helper()
	mixed := []string{"198.51.100.250:19302:0", TURNServersVK}
	mixed2 := []string{"198.51.100.250:19302:0", "198.51.100.251:19302:0", TURNServersVK}
	pairs := []struct {
		name     string
		override []string
		workers  []int
		links    int // the fewest calls that give every worker a slot
	}{
		{"no override, two slots of one call", nil, []int{0, 10}, 1}, {"no override, two slots of one call, the second first", nil, []int{10, 0}, 1},
		{"no override, slots of two calls", nil, []int{0, 20}, 2}, {"no override, slots of two calls, the second first", nil, []int{20, 0}, 2},
		{"the fixed slot, then one of VK's", mixed, []int{0, 10}, 1}, {"one of VK's slots, then the fixed", mixed, []int{10, 0}, 1},
		{"two of VK's slots under the override", mixed, []int{10, 30}, 2}, {"two of VK's slots under the override, the second first", mixed, []int{30, 10}, 2},
		{"three: the fixed slot and two of VK's", mixed, []int{0, 10, 20}, 1}, {"three: two of VK's slots and the fixed", mixed, []int{20, 10, 0}, 1},
		{"three, no override: slots of two calls", nil, []int{0, 10, 20}, 2}, {"three, no override: slots of two calls, the last first", nil, []int{20, 10, 0}, 2},
		{"one worker, a slot of VK's", nil, []int{0}, 1}, {"one worker, the fixed slot", mixed, []int{0}, 1},
		{"two fixed slots", mixed2, []int{0, 10}, 1}, {"two fixed slots, the second first", mixed2, []int{10, 0}, 1},
		{"a fixed slot of two, then one of VK's", mixed2, []int{0, 20}, 1}, {"one of VK's slots, then a fixed one of two", mixed2, []int{20, 0}, 1},
	}
	bad, never, worst, longest := 0, 0, time.Duration(0), time.Duration(0)
	for _, k := range kinds {
		if !k.fails {
			longest = max(longest, k.takes)
		}
	}
	for links := minLinks; links <= maxLinks; links++ {
		n := 1
		for i := 0; i < links; i++ {
			n *= len(kinds)
		}
		var stale []int
		switch cache {
		case "the first call's credential stale":
			stale = []int{0}
		case "every call's credential stale":
			for c := 0; c < links; c++ {
				stale = append(stale, c)
			}
		}
		for w := 0; w < n; w++ {
			var calls []vkCall
			var names []string
			answers := false
			for i, x := 0, w; i < links; i, x = i+1, x/len(kinds) {
				k := kinds[x%len(kinds)]
				calls, names = append(calls, k.vkCall), append(names, k.name)
				answers = answers || !k.fails
			}
			for _, p := range pairs {
				if links < p.links {
					continue
				}
				for _, cad := range []struct {
					every    time.Duration
					together bool
				}{{30 * time.Second, false}, {12 * time.Second, false}, {30 * time.Second, true}, {12 * time.Second, true}} {
					every := fmt.Sprintf("each every %v", cad.every)
					if cad.together {
						every = fmt.Sprintf("together every %v", cad.every)
					}
					if cache != "" {
						every += ", " + cache
					}
					worlds++
					answering += map[bool]int{true: 1}[answers]
					var back []time.Duration
					var asked []int
					var soon int
					synctest.Test(t, func(t *testing.T) {
						back, asked, soon = workersBehindAnOutage(t, p.override, p.workers, calls, cad.every, cad.together, stale...)
					})
					within := queuedWithin(links, len(p.workers), longest)
					late, out := slices.Max(back), slices.Min(back) < 0
					switch {
					case answers && (out || late > within):
						bad++
						never += map[bool]int{true: 1}[out]
						if bad <= 8 {
							t.Errorf("%s, calls %s, asking %s: the workers had their seats %v behind the heal (-1ns: never), want all within %v (VK asked %v)", p.name, strings.Join(names, " · "), every, back, within, asked)
						}
					case soon > 0:
						bad++
						if bad <= 8 {
							t.Errorf("%s, calls %s, asking %s: %d request(s) for a call inside its floor behind the one before (asked %v)", p.name, strings.Join(names, " · "), every, soon, asked)
						}
					}
					if answers && !out {
						worst = max(worst, late)
					}
				}
			}
		}
	}
	t.Logf("%q: %d worlds, %d with a call that answers; the latest seat %v behind the heal", cache, worlds, answering, worst)
	if bad > 0 {
		t.Errorf("%q: %d of %d worlds wrong (%d with a call that answers; a worker never back in %d)", cache, bad, worlds, answering, never)
	}
	return worlds, answering
}

// queuedWithin: as for one worker — a call that hangs may take a mint and the wait behind it before the turn has
// gone round — one mint more for each worker that stood in the queue, and the answer's own time.
func queuedWithin(links, workers int, answer time.Duration) time.Duration {
	return time.Duration(links)*90*time.Second + time.Duration(workers)*30*time.Second + answer
}

// callURLs: n call links, each of a length of its own — the stand-in VK names a call's pair of relays by it.
func callURLs(n int) (urls []string) {
	for i := 0; i < n; i++ {
		urls = append(urls, "https://vk.com/call/join/"+strings.Repeat("x", i+1))
	}
	return urls
}

// The booking by itself (a review of abaf93e): a first turn is a chance to answer with a mint's whole time — and
// the call has had it when it was asked and answered, or failed of itself, with whatever time; or was cut by its
// caller's deadline having had the whole. Not asked at all, nothing is booked; asked with what a wait had left and
// cut, the call keeps its turn — and till its floor is over nobody is asked in its place.
func TestTheFirstTurnIsBookedForACallThatHadIt(t *testing.T) {
	hangs := vkCall{takes: time.Hour, fails: true}
	for _, w := range []struct {
		name   string
		left   time.Duration // of the caller's time when the call is asked (0: no deadline)
		call   vkCall
		asked  bool
		booked bool          // the call has had its turn
		kept   bool          // it keeps it
		behind bool          // asked behind the call with the first turn, not as that call
		ended  time.Duration // a request to VK ended that long before this ask (0: none)
	}{
		{"not asked, with under two seconds left", 1900 * time.Millisecond, vkCall{}, false, false, false, false, 0},
		{"asked with four seconds and cut by the caller's deadline", 4 * time.Second, vkCall{takes: 11 * time.Second}, true, false, true, false, 0},
		{"asked with four seconds, failed of itself", 4 * time.Second, vkCall{takes: time.Second, fails: true}, true, true, false, false, 0},
		{"asked with four seconds, answered", 4 * time.Second, vkCall{takes: time.Second}, true, true, false, false, 0},
		{"asked with a mint's whole time and cut", cookieMintTime, hangs, true, true, false, false, 0},
		{"asked the least time short of a mint's and cut", 28 * time.Second, hangs, true, true, false, false, 0},
		{"asked a moment shorter than that and cut", 28*time.Second - time.Millisecond, hangs, true, false, true, false, 0},
		{"asked with no deadline at all, failed of itself", 0, vkCall{takes: time.Second, fails: true}, true, true, false, false, 0},
		// …and nothing short of a mint's time where a request is known to have ended inside this mint's own: 28.3 s
		// left, so the mint is 1.7 s old (a review of c2f44d0)
		{"asked with 28.3s, a request having ended a second before: cut", 28300 * time.Millisecond, hangs, true, false, true, false, time.Second},
		{"asked with 28.3s, a request having ended two seconds before — ahead of this mint: cut", 28300 * time.Millisecond, hangs, true, true, false, false, 2 * time.Second},
		// …and a call asked BEHIND the first: no turn to book, and cut on what the first left it keeps the next one
		{"behind the first: asked with four seconds and cut", 4 * time.Second, vkCall{takes: 11 * time.Second}, true, false, true, true, 0},
		{"behind the first: asked with four seconds, failed of itself", 4 * time.Second, vkCall{takes: time.Second, fails: true}, true, false, false, true, 0},
		{"behind the first: asked with four seconds, answered", 4 * time.Second, vkCall{takes: time.Second}, true, false, false, true, 0},
	} {
		inFakeTime(t, w.name, func(t *testing.T) {
			cookieTestMode(t, callURLs(1)...)
			link := cookieLinks()[0]
			asked := 0
			standInForVK(func(ctx context.Context, _, _ string) (*TURNCreds, error) {
				asked++
				select {
				case <-time.After(w.call.takes):
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				if w.call.fails {
					return nil, errors.New("VK does not answer")
				}
				return &TURNCreds{Username: futureUser("a"), Password: "p", Address: relayA, Addresses: []string{relayA, relayB}}, nil
			})
			ctx, done := context.Background(), func() {}
			if w.left > 0 {
				ctx, done = context.WithTimeout(context.Background(), w.left)
			}
			defer done()
			began := time.Now()
			cookieMu.Lock()
			defer cookieMu.Unlock()
			if w.ended > 0 {
				cookieRequestEnded = began.Add(-w.ended)
			}
			answered := cookieAskWordLocked(ctx, link, vkCookieHeader(), 0, !w.behind)
			at, booked := cookieFirstTurnAt[link]
			till, kept := cookieTurnKept[link]
			if (asked > 0) != w.asked || answered != (w.asked && !w.call.fails && !w.kept) {
				t.Fatalf("VK asked %d time(s), answered %v — not the row's world", asked, answered)
			}
			if booked != w.booked || kept != w.kept || booked && !at.Equal(began) {
				t.Fatalf("the turn booked %v (at +%v) and kept %v, want booked %v at the request's beginning and kept %v", booked, at.Sub(began), kept, w.booked, w.kept)
			}
			if !kept {
				return
			}
			// kept: for the floor behind the request that was cut, and no longer
			if floor := cookieCache[link].askFrom(); !till.Equal(floor) || !till.After(time.Now()) {
				t.Fatalf("the turn is kept till %v from now, the call's floor ends %v from now", time.Until(till), time.Until(floor))
			}
			if got, kept := cookieEvidenceOrderLocked([]string{link}, 0); got != nil || !kept.Equal(till) {
				t.Errorf("with its turn kept and its floor standing the calls to ask are %d, nobody till %v from now — want none, till the floor's end", len(got), time.Until(kept))
			}
			time.Sleep(time.Until(till))
			if got, kept := cookieEvidenceOrderLocked([]string{link}, 0); len(got) != 1 || !kept.IsZero() || len(cookieTurnKept) != 0 {
				t.Errorf("at the floor's end the calls to ask are %d with %d turn(s) kept, want the call and none", len(got), len(cookieTurnKept))
			}
			// …and booked at last, it is kept no more
			cookieTurnKept[link] = time.Now().Add(time.Hour)
			cookieAskWordLocked(context.Background(), link, vkCookieHeader(), 0, true)
			if _, still := cookieTurnKept[link]; still || !cookieFirstTurnAt[link].After(began) {
				t.Errorf("asked again with all the time there is, the turn is still kept (%v) or not booked", still)
			}
		})
	}
	// …and a new configuration knows of no turn kept under the one before
	inFakeTime(t, "a turn kept is forgotten with the configuration", func(t *testing.T) {
		cookieTestMode(t, callURLs(2)...)
		cookieMu.Lock()
		cookieTurnKept[cookieLinks()[0]] = time.Now().Add(time.Hour)
		cookieRequestEnded = time.Now()
		cookieMu.Unlock()
		cookieTestMode(t, callURLs(2)...)
		cookieMu.Lock()
		defer cookieMu.Unlock()
		if len(cookieTurnKept) != 0 || !cookieRequestEnded.IsZero() {
			t.Errorf("%d turn(s) kept from the configuration before, its last request's end on record: %v", len(cookieTurnKept), !cookieRequestEnded.IsZero())
		}
	})
}

// The wiring, in the source: whoever asks the minter for a credential gives it a mint's time — what a first turn's
// «whole time» is measured against (cookieAskWordLocked). A caller with less would never book a call that hangs.
func TestEveryCallerGivesTheMinterAMintsTime(t *testing.T) {
	for f, call := range map[string]string{"credpool.go": "cookieCredForSlot(ctx, ", "proxy.go": "cookieCredForSlot(ctx, ", "creds.go": "cookieSeedCred(ctx)"} {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		lines, calls := strings.Split(string(src), "\n"), 0
		for i, line := range lines {
			if !strings.Contains(line, call) || strings.HasPrefix(strings.TrimSpace(line), "//") {
				continue
			}
			calls++
			if i == 0 || !strings.Contains(lines[i-1], "context.WithTimeout(context.Background(), cookieMintTime)") {
				t.Errorf("%s:%d asks the minter on a context that is not made, the line before, with cookieMintTime", f, i+1)
			}
		}
		if calls != 1 {
			t.Errorf("%s: %d call(s) of the minter by %q, want the one this scan knows", f, calls, call)
		}
	}
}

// staleInCacheLocked puts the minter's cached credential for a call inside its last half hour: the same credential,
// ten minutes from its expiry — one the pool hands out no more. Caller holds cookieMu.
func staleInCacheLocked(t *testing.T, linkID string) {
	t.Helper()
	cc := cookieCache[linkID]
	if cc == nil || cc.creds == nil {
		t.Fatalf("no credential in the minter's cache for the call to make stale")
	}
	exp, ok := parseCredExpiry(cc.creds.Username)
	if !ok {
		t.Fatalf("the cached credential's name carries no expiry")
	}
	old := *cc.creds
	old.Username = strings.Replace(old.Username, fmt.Sprint(exp.Unix()), fmt.Sprint(time.Now().Add(10*time.Minute).Unix()), 1)
	if credsValid(&old) || !cookieCredStale(&old) {
		t.Fatalf("the credential made stale is one the pool would still hand out")
	}
	cc.creds = &old
	cookiePublishLocked() // (the pool reads what the minter knows from there)
}

// While a call keeps its first turn, a mint that looks for VK's word asks VK NOTHING — not for a credential that is
// due either (a review of c2f44d0: the slot's own call, with nothing good in the cache, was asked past the order
// that said «nobody»). What the cache holds is handed, any call's on a fixed slot; with nothing good there the
// mint is held off till the kept call's floor is over — not failed. The control: with no turn kept, VK is asked.
func TestWhileATurnIsKeptAMintForVKsWordAsksNothing(t *testing.T) {
	mixed := []string{"198.51.100.250:19302:0", TURNServersVK}
	for _, w := range []struct {
		name  string
		slot  int   // 0: the fixed slot; 1: VK's first
		stale []int // the calls with nothing good in the cache
		kept  bool
		asked bool // VK is asked
		cred  bool // a credential is handed
	}{
		{"the fixed slot, its own call's credential stale, another call's good", 0, []int{0}, true, false, true},
		{"the fixed slot, every call's credential stale", 0, []int{0, 1}, true, false, false},
		{"a slot of VK's, its relay's credential stale", 1, []int{0}, true, false, false},
		{"no turn kept: the fixed slot asks", 0, []int{0, 1}, false, true, true},
		{"no turn kept: a slot of VK's asks", 1, []int{0}, false, true, true},
	} {
		inFakeTime(t, w.name, func(t *testing.T) {
			f := &fieldRelays{same: true}
			f.inUse, f.heldTill = map[string]int{}, map[string][]time.Time{}
			cookieTestMode(t, callURLs(2)...)
			links := cookieLinks()
			asked := 0
			standInForVK(func(ctx context.Context, linkID, ck string) (*TURNCreds, error) {
				asked++
				return f.mint(ctx, linkID, ck)
			})
			var relays []string
			for slot := 0; slot <= 4; slot++ { // the fixed relay, then VK's four: every call in the cache
				var held []string
				held = append(held, relays...)
				c, err := cookieCredForSlot(context.Background(), slot, mixed, held, nil, nil)
				if err != nil {
					t.Fatalf("slot %d: %v", slot, err)
				}
				relays = append(relays, c.Address)
			}
			time.Sleep(time.Minute) // every floor over
			till := time.Now().Add(20 * time.Second)
			cookieMu.Lock()
			for _, c := range w.stale {
				staleInCacheLocked(t, links[c])
			}
			cookieCache[links[0]].err = errors.New("VK did not answer for the call last time") // behind a failure the turn goes round
			if w.kept {
				cookieTurnKept[links[1]] = till
			}
			cookieMu.Unlock()
			asked = 0
			var held []string
			for i, r := range relays {
				if i != w.slot {
					held = append(held, r)
				}
			}
			ctx, done := context.WithTimeout(context.Background(), cookieMintTime)
			defer done()
			c, err := cookieCredForSlot(ctx, w.slot, mixed, held, relays, relays)
			if (asked > 0) != w.asked {
				t.Errorf("VK was asked %d time(s); want asked: %v", asked, w.asked)
			}
			if (c != nil) != w.cred {
				t.Fatalf("a credential handed: %v (%v), want %v", c != nil, err, w.cred)
			}
			if c != nil && w.kept && !c.unasked {
				t.Errorf("the credential handed with a turn kept says VK answered for it")
			}
			if c == nil {
				var off *mintHeldOffError
				if !errors.As(err, &off) || off.late || !off.until.Equal(till) {
					t.Errorf("the mint ends with %v — want one held off till the kept call's floor is over, not failed", err)
				}
			}
		})
	}
}

// A mint that hands no credential and in which VK answered all the same says so with its error, and the pool takes
// VK's word with a failed fetch as with a credential (a review of c2f44d0). Two calls that name ONE pair, both
// relays held by the pool's first two slots, one of them left unanswered: the third slot's mint asks VK, is
// answered, finds no relay to hand and fails — and the streak ends on that answer. The control: VK not answering.
func TestVKsAnswerInAMintThatHandsNoCredentialReachesThePool(t *testing.T) {
	for _, vkDown := range []bool{false, true} {
		name := "VK answers"
		if vkDown {
			name = "the control: VK does not answer"
		}
		inFakeTime(t, name, func(t *testing.T) {
			cookieTestMode(t, callURLs(2)...)
			down := false
			pair := []string{relayA, relayB}
			standInForVK(func(ctx context.Context, linkID, _ string) (*TURNCreds, error) {
				select {
				case <-time.After(300 * time.Millisecond):
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				if down {
					return nil, errors.New("VK does not answer")
				}
				return &TURNCreds{Username: futureUser("of-" + linkID), Password: "p", Address: pair[0], Addresses: pair}, nil
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var cp *credPool
			var last error
			cp = newCredPool(ctx, 4, 2*time.Minute, "", func(_ bool, slot int) (string, *TURNCreds, error) {
				mctx, done := context.WithTimeout(context.Background(), cookieMintTime)
				defer done()
				c, err := cookieCredForSlot(mctx, slot, cp.overrideServers(), cp.heldRelaysExcept(slot), cp.quarantinedRelays(), cp.unansweredRelays())
				if err != nil {
					last = err
					return "", nil, fmt.Errorf("vk-cookie: %w", err)
				}
				return c.Address, c, nil
			}, withControlTCP(true))
			cp.setColdStartTarget(connsPerSlot * 4)
			for slot := 0; slot < 2; slot++ { // the pair's two relays, a slot each
				if !cp.tryFill(slot, false, 0) {
					t.Fatalf("slot %d not filled", slot)
				}
			}
			time.Sleep(time.Minute)
			cp.mu.Lock()
			cp.health.failed(relayA, time.Now().Add(-5*time.Second), true) // an attempt on A went unanswered
			open := cp.health.rec[relayA] != nil && cp.health.rec[relayA].unanswered > 0
			cp.mu.Unlock()
			if !open {
				t.Fatalf("the fixture left no streak open on the relay")
			}
			time.Sleep(time.Second)
			down = vkDown
			if cp.tryFill(2, false, 0) {
				t.Fatalf("the third slot was filled: both relays VK names are another slot's")
			}
			var heard *vkAnsweredError
			if got := errors.As(last, &heard); got == vkDown {
				t.Fatalf("the mint's error %q carries VK's answer: %v, want %v", last, got, !vkDown)
			}
			if heard != nil && (heard.asked.IsZero() || heard.answered.Sub(heard.asked) != 300*time.Millisecond || heard.Error() != heard.err.Error()) {
				t.Errorf("the answer's two ends are %v apart (want the request's own 300ms), the error reads %q for %q", heard.answered.Sub(heard.asked), heard.Error(), heard.err.Error())
			}
			cp.mu.Lock()
			r := cp.health.rec[relayA]
			still := r != nil && r.unanswered > 0
			cp.mu.Unlock()
			if still == !vkDown {
				t.Errorf("behind the failed mint the relay's streak is open: %v, want %v — VK's answer ends it, a credential or none", still, vkDown)
			}
		})
	}
}

// The wiring, in the source: both of the pool's fetch calls tell of a FAILED fetch through the one place that
// reads VK's answer out of its error — on the line behind taking the lock again, before anything is decided.
func TestBothFetchCallsReportAFailureThatHeardVK(t *testing.T) {
	src, err := os.ReadFile("creds.go")
	if err != nil {
		t.Fatal(err)
	}
	lines, fetches := strings.Split(string(src), "\n"), 0
	for i, line := range lines {
		if !strings.Contains(line, ":= cp.fetch(allowCaptchaBlock, ") {
			continue
		}
		fetches++
		errName := strings.TrimSpace(strings.Split(strings.Split(line, ":=")[0], ",")[2])
		want := []string{"", "cp.mu.Lock()", "if " + errName + " != nil {", "cp.noteFetchFailedLocked(" + errName + ")"}
		for j, w := range want {
			if i+1+j >= len(lines) || !strings.HasPrefix(strings.TrimSpace(lines[i+1+j]), w) || (w == "" && strings.TrimSpace(lines[i+1+j]) != "") {
				t.Errorf("creds.go:%d: behind the fetch, line +%d is not %q", i+1, j+1, w)
			}
		}
	}
	if fetches != 2 {
		t.Errorf("%d fetch call(s) of the pool in creds.go, want the two this scan knows", fetches)
	}
}

// …and the search for the slot's own relay asks nothing either (a review of a3fac4f): with a relay left unanswered
// in hand and a turn kept, a call still to be DISCOVERED was asked in front of the order that says «nobody» — one
// request more, and the worker behind it short of its time again. The call stays one to discover, by whoever comes
// next. The controls: no turn kept; a turn kept and the relay in hand avoided for its clock, not left unanswered —
// a search for other relays, which the turn does not hold.
func TestWhileATurnIsKeptTheSearchForTheSlotsOwnRelayAsksNothing(t *testing.T) {
	mixed2 := []string{"198.51.100.250:19302:0", "198.51.100.251:19302:0", TURNServersVK}
	for _, w := range []struct {
		name       string
		kept       bool
		unanswered bool // the relay in hand was left unanswered (else: avoided for its clock)
		asked      bool
	}{
		{"a turn kept, the relay in hand left unanswered", true, true, false},
		{"the control: no turn kept", false, true, true},
		{"the control: a turn kept, the relay in hand avoided for its clock", true, false, true},
	} {
		inFakeTime(t, w.name, func(t *testing.T) {
			cookieTestMode(t, callURLs(2)...)
			links := cookieLinks()
			asked := 0
			standInForVK(func(ctx context.Context, linkID, _ string) (*TURNCreds, error) {
				asked++
				pair := []string{relayA, relayB}
				if linkID == links[1] {
					pair = []string{relayC, relayD}
				}
				return &TURNCreds{Username: futureUser("of-" + linkID), Password: "p", Address: pair[0], Addresses: pair}, nil
			})
			var relays []string
			for slot := 2; slot <= 3; slot++ { // VK's first two slots, behind the two fixed ones: the first call's pair — the second call is still to discover
				c, err := cookieCredForSlot(context.Background(), slot, mixed2, relays, nil, nil)
				if err != nil {
					t.Fatalf("slot %d: %v", slot, err)
				}
				relays = append(relays, c.Address)
			}
			if asked != 1 || len(relays) != 2 || relays[0] != relayA || relays[1] != relayB {
				t.Fatalf("VK asked %d time(s) and named %d relay(s) — the fixture wants the first call alone, naming A and B", asked, len(relays))
			}
			time.Sleep(time.Minute)
			cookieMu.Lock()
			cookieCache[links[1]] = &cookieCachedCred{at: time.Now().Add(-10 * time.Minute), err: errors.New("VK did not answer for the call")}
			if w.kept {
				cookieTurnKept[links[0]] = time.Now().Add(30 * time.Second)
			}
			discovered := cookieDiscoverIdx
			cookieMu.Unlock()
			cookieAssignMu.Lock()
			delete(cookieRelayAssigned, 2) // A is no slot's any more: free, and the one in hand for the slot that asks
			cookieAssignMu.Unlock()
			asked = 0
			held, avoid := []string{relayB}, []string{relayA} // B another slot's; A free, and the one to keep away from (the fixed relays are the fixed slots' as it is)
			var unanswered []string
			if w.unanswered {
				unanswered = []string{relayA}
			}
			ctx, done := context.WithTimeout(context.Background(), cookieMintTime)
			defer done()
			_, _ = cookieCredForSlot(ctx, 4, mixed2, held, avoid, unanswered)
			cookieMu.Lock()
			now := cookieDiscoverIdx
			cookieMu.Unlock()
			want := discovered
			if w.asked {
				want++ // …asked by the search itself: the call is discovered
			}
			if (asked > 0) != w.asked || now != want {
				t.Errorf("VK was asked %d time(s), the calls discovered went %d → %d; want asked: %v and %d discovered — a call not asked stays one to discover, and where nothing holds the search it is the search that asks", asked, discovered, now, w.asked, want)
			}
		})
	}
}

// A fill whose slot changed hands while VK was asked (a Resume resets the pool) tells of VK's answer all the same
// (a review of a3fac4f): a fetch that FAILED behind VK's answer reported it, one that brought a credential into a
// slot no longer its own did not — the answer that came with more was worth less.
func TestAFillWhoseSlotChangedHandsStillReportsVKsAnswer(t *testing.T) {
	for _, reset := range []bool{false, true} {
		name := "the control: the slot stays the fill's"
		if reset {
			name = "the pool is reset while VK is asked"
		}
		inFakeTime(t, name, func(t *testing.T) {
			cookieTestMode(t, callURLs(2)...)
			links := cookieLinks()
			var during func()
			standInForVK(func(ctx context.Context, linkID, _ string) (*TURNCreds, error) {
				pair := []string{relayA, relayB}
				if linkID == links[1] {
					pair = []string{relayC, relayD}
				}
				select {
				case <-time.After(300 * time.Millisecond):
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				if during != nil {
					during()
				}
				return &TURNCreds{Username: futureUser("of-" + linkID), Password: "p", Address: pair[0], Addresses: pair}, nil
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var cp *credPool
			cp = newCredPool(ctx, 4, 2*time.Minute, "", func(_ bool, slot int) (string, *TURNCreds, error) {
				mctx, done := context.WithTimeout(context.Background(), cookieMintTime)
				defer done()
				c, err := cookieCredForSlot(mctx, slot, cp.overrideServers(), cp.heldRelaysExcept(slot), cp.quarantinedRelays(), cp.unansweredRelays())
				if err != nil {
					return "", nil, fmt.Errorf("vk-cookie: %w", err)
				}
				return c.Address, c, nil
			}, withControlTCP(true))
			cp.setColdStartTarget(connsPerSlot * 4)
			for slot := 0; slot < 2; slot++ {
				if !cp.tryFill(slot, false, 0) {
					t.Fatalf("slot %d not filled", slot)
				}
			}
			time.Sleep(time.Minute)
			cp.mu.Lock()
			cp.health.failed(relayA, time.Now().Add(-5*time.Second), true) // an attempt on A went unanswered
			cp.mu.Unlock()
			time.Sleep(time.Second)
			resets := 0
			if reset {
				during = func() { resets++; cp.invalidate() }
			}
			cp.tryFill(2, false, 0) // the second call is asked, and names a free pair
			cp.mu.Lock()
			r := cp.health.rec[relayA]
			open := r != nil && r.unanswered > 0
			cp.mu.Unlock()
			if reset && resets != 1 {
				t.Fatalf("the pool was reset %d time(s) while VK was asked, the fixture wants one", resets)
			}
			if open {
				t.Errorf("behind a fill VK answered for, the relay's streak is still open — VK's answer was not told")
			}
		})
	}
}

// The dead-mint pause — begun by VK's real answer naming only relays the pool cannot dial — holds a credential that
// WAITS on its relay's clock too. Behind each re-try of a marked relay its lease ends and the relay stands under
// its clock: the slot was then not «fresh», the park did not count it, and the minter — told to keep away from a
// relay under its clock — asked VK anew at its floor, both calls every half minute for as long as the clock ran:
// ten requests behind every re-try, each answer the same pair (a phone's night, 2026-12-25). The controls: the
// pause over — a mint; under its clock with nothing marked, a relay to dial — not the pause's to hold (no slot
// vacant: the hand-out parks for want of a seat, and is woken at the clock's end, not the pause's).
func TestTheDeadMintPauseHoldsASlotThatWaitsOnItsRelaysClock(t *testing.T) {
	for _, w := range []struct {
		name   string
		marked bool          // the slot's relay is marked (else: nothing is — a pool reset under the relay's clock)
		later  time.Duration // how long behind the mint that began the pause the next hand-out comes
		held   bool          // the pause holds the hand-out
		mints  bool
	}{
		{"its relay marked, the pause running", true, time.Second, true, false},
		{"the control: the pause over, the clock still running", true, deadMintPause + time.Second, false, true},
		{"the control: nothing marked, a relay to dial, no slot vacant — not the pause's to hold", false, time.Second, false, false},
	} {
		inFakeTime(t, w.name, func(t *testing.T) {
			cookieTestMode(t, callURLs(1)...)
			pair := []string{relayA, relayB}
			standInForVK(func(ctx context.Context, linkID, _ string) (*TURNCreds, error) {
				return &TURNCreds{Username: futureUser("of-" + linkID), Password: "p", Address: pair[0], Addresses: pair}, nil
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			fetches := 0
			var cp *credPool
			cp = newCredPool(ctx, 2, 2*time.Minute, "", func(_ bool, slot int) (string, *TURNCreds, error) {
				fetches++
				mctx, done := context.WithTimeout(context.Background(), cookieMintTime)
				defer done()
				c, err := cookieCredForSlot(mctx, slot, cp.overrideServers(), cp.heldRelaysExcept(slot), cp.quarantinedRelays(), cp.unansweredRelays())
				if err != nil {
					return "", nil, fmt.Errorf("vk-cookie: %w", err)
				}
				return c.Address, c, nil
			}, withControlTCP(true))
			cp.setColdStartTarget(connsPerSlot * 2)
			// the first relay: one session, ended — the relay under its clock; the second: all ten seats taken
			for s := 0; s < 2; s++ {
				if !cp.tryFill(s, false, 0) {
					t.Fatalf("slot %d not filled", s)
				}
			}
			addr, creds, slot, hand, err := cp.handOut(0, false)
			if err != nil || addr != relayA {
				t.Fatalf("conn 0 handed %q, %v — the fixture wants the first relay", addr, err)
			}
			cp.noteAllocatedAt(slot, creds, addr, time.Now(), hand)
			for conn := connsPerSlot; conn < 2*connsPerSlot; conn++ {
				a, c, s, h, err := cp.handOut(conn, false)
				if err != nil || a != relayB {
					t.Fatalf("conn %d handed %q, %v — the fixture wants the second relay", conn, a, err)
				}
				cp.noteAllocatedAt(s, c, a, time.Now(), h)
			}
			time.Sleep(31 * time.Second)  // (past the minter's floor: the mint below asks VK)
			cp.release(slot, creds, addr) // the lease ends: the relay stands under its clock
			time.Sleep(time.Second)
			if w.marked {
				// …and is marked. The next hand-out mints: VK answers with the same pair, the credential lands
				// under the relay's clock with no relay to dial — and the pause begins.
				cp.mu.Lock()
				cp.health.rec[relayA] = &relayRecord{dead: true, deadSince: cp.health.now(), retried: cp.health.now(), retries: 6} // (its next re-try half an hour off)
				cp.mu.Unlock()
				if _, _, _, _, err := cp.handOut(0, false); err == nil || fetches == 0 {
					t.Fatalf("the hand-out behind the mark ended with %v after %d fetch(es) — the fixture wants a mint that parks", err, fetches)
				}
			} else {
				cp.invalidate()          // a reset: the slot is filled anew under the relay's clock, with a relay to dial…
				for s := 0; s < 2; s++ { // …and the one beside it too, its ten seats still out: no slot stands vacant
					if !cp.tryFill(s, false, 0) {
						t.Fatalf("slot %d not filled anew", s)
					}
				}
				cp.mu.Lock()
				cp.deadMintPause, cp.deadMintUntil = deadMintPause, cp.health.now().Add(deadMintPause)
				cp.mu.Unlock()
			}
			time.Sleep(w.later)
			cp.mu.Lock()
			pending, relay, paused := cp.pendingLocked(0), cp.hasRelayLocked(0), cp.health.now().Before(cp.deadMintUntil)
			vacant, _ := cp.vacantSlotLocked()
			held := cp.healthParkLocked() != nil
			cp.mu.Unlock()
			if !pending || relay == w.marked || paused != (w.later < deadMintPause) || vacant {
				t.Fatalf("slot 0 waits on its relay's clock: %v, has a relay to dial: %v, the pause runs: %v, a slot vacant: %v — not the row's world", pending, relay, paused, vacant)
			}
			if held != w.held {
				t.Errorf("the pause holds the hand-out: %v, want %v", held, w.held)
			}
			fetches = 0
			_, _, _, _, err = cp.handOut(0, false)
			var park *poolParkError
			if (fetches > 0) != w.mints || (!w.mints && !errors.As(err, &park)) {
				t.Errorf("the hand-out made %d fetch(es) and ended with %v; want a mint: %v, and where none a park", fetches, err, w.mints)
			}
		})
	}
}

// …and holds it only where a mint would REPLACE it. Behind a Resume the pool is empty: the first mint asks VK, lands
// the marked relay under its clock and begins the pause — and the slot beside it stands vacant, the call's other
// relay free and its credential in the minter's hands. The next hand-out fills it with no word of VK's and is seated
// (held for the whole pause it waited two minutes — a review of 8a3aef5). The controls, each parked with no fetch:
// the other slot filled and its seats taken; under a fixed list, only slots beyond the list vacant; the vacant slot
// under a failed mint's pause; the vacant slot being minted for.
func TestTheDeadMintPauseLeavesAVacantSlotToItsMint(t *testing.T) {
	mixed, fixed := []string{relayO, TURNServersVK}, []string{relayO, relayC}
	for _, w := range []struct {
		name     string
		override []string
		tcp      bool
		stale    bool   // the minter's cached credential is due: behind the reset the first mint asks VK
		beside   string // the slot beside the waiting one: "vacant" · "taken" (filled, every seat out) · "paused" (a failed mint's pause) · "fetching"
		seated   bool
	}{
		{"no list, TCP", nil, true, false, "vacant", true},
		{"no list, UDP", nil, false, false, "vacant", true},
		{"a list with VK's relays, the credential due", mixed, true, true, "vacant", true},
		{"a fixed list, the credential due", fixed, true, true, "vacant", true},
		{"no vacant slot", nil, true, false, "taken", false},
		{"a fixed list, vacant only beyond it", fixed, true, true, "taken", false},
		{"the vacant slot under a failed mint's pause", nil, true, false, "paused", false},
		{"the vacant slot being minted for", nil, true, false, "fetching", false},
	} {
		inFakeTime(t, w.name, func(t *testing.T) {
			cookieTestMode(t, callURLs(1)...)
			pair := []string{relayA, relayB}
			asked := 0
			standInForVK(func(ctx context.Context, linkID, _ string) (*TURNCreds, error) {
				asked++
				return &TURNCreds{Username: futureUser(fmt.Sprintf("vacant-%s-%d", linkID, asked)), Password: "p", Address: pair[0], Addresses: pair}, nil
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			list, _ := (turnOverride{servers: w.override}).cookieShape()
			size := 2 + len(list)
			fetches := 0
			var cp *credPool
			cp = newCredPool(ctx, size, 2*time.Minute, "", func(_ bool, slot int) (string, *TURNCreds, error) {
				fetches++
				mctx, done := context.WithTimeout(context.Background(), cookieMintTime)
				defer done()
				c, err := cookieCredForSlot(mctx, slot, cp.overrideServers(), cp.heldRelaysExcept(slot), cp.quarantinedRelays(), cp.unansweredRelays())
				if err != nil {
					return "", nil, fmt.Errorf("mint: %w", err)
				}
				return c.Address, c, nil
			}, withControlTCP(w.tcp))
			if len(w.override) > 0 {
				cp.setOverride(turnOverride{servers: w.override})
			}
			cp.setColdStartTarget(connsPerSlot * size)
			for s := 0; s < 2; s++ {
				if !cp.tryFill(s, false, 0) {
					t.Fatalf("slot %d was not filled", s)
				}
			}
			// one session on the first slot's relay, ended — the relay under its clock — and the relay marked
			bad, creds, slot, hand, err := cp.handOut(0, false)
			if err != nil || slot != 0 {
				t.Fatalf("the first connection: slot %d, %v", slot, err)
			}
			cp.noteAllocatedAt(slot, creds, bad, time.Now(), hand)
			time.Sleep(31 * time.Second) // (past the minter's floor)
			cp.release(slot, creds, bad)
			time.Sleep(time.Second)
			cp.mu.Lock()
			cp.health.rec[bad] = &relayRecord{dead: true, deadSince: cp.health.now(), retried: cp.health.now(), retries: 6} // (its next re-try half an hour off)
			cp.mu.Unlock()
			if w.stale {
				cookieMu.Lock()
				for id := range cookieCache {
					staleInCacheLocked(t, id)
				}
				cookieMu.Unlock()
			}
			cp.invalidate() // a Resume: the pool empty, the minter's cache and its relays as they were
			asked = 0
			if _, _, _, _, err := cp.handOut(0, false); err == nil {
				t.Fatalf("the first hand-out behind the reset was seated")
			}
			cp.mu.Lock()
			waits, paused := cp.pendingLocked(0) && !cp.hasRelayLocked(0), cp.health.now().Before(cp.deadMintUntil)
			cp.mu.Unlock()
			if asked != 1 || !waits || !paused {
				t.Fatalf("the world is not the one named: VK asked %d (want 1), the first slot waits with no relay to dial %v, the pause runs %v", asked, waits, paused)
			}
			switch w.beside {
			case "taken": // (by its own connections: the first of them fills it — the grower mints nothing while the pause runs)
				for conn := connsPerSlot; conn < 2*connsPerSlot; conn++ {
					a, c, s, h, err := cp.handOut(conn, false)
					if err != nil || s != 1 {
						t.Fatalf("conn %d: slot %d, %v", conn, s, err)
					}
					cp.noteAllocatedAt(s, c, a, time.Now(), h)
				}
			case "paused":
				cp.mu.Lock()
				cp.pool[1].cooldownUntil = time.Now().Add(time.Minute)
				cp.mu.Unlock()
			case "fetching":
				cp.mu.Lock()
				cp.claimForFetchLocked(1)
				cp.mu.Unlock()
			}
			time.Sleep(time.Second)
			cp.mu.Lock()
			vacant, _ := cp.vacantSlotLocked()
			cp.mu.Unlock()
			if vacant != (w.beside == "vacant") {
				t.Fatalf("the world is not the one named: a vacant slot %v", vacant)
			}
			asked, fetches = 0, 0
			addr, _, _, _, err := cp.handOut(0, false)
			if w.seated {
				if err != nil || addr == bad || asked != 0 {
					t.Errorf("the next hand-out: %v, on the marked relay %v, VK asked %d — want a seat on another relay and VK not asked", err, addr == bad, asked)
				}
				return
			}
			var park *poolParkError
			if !errors.As(err, &park) || fetches != 0 || asked != 0 {
				t.Errorf("the next hand-out: %v, %d fetch(es), VK asked %d — want a park, no fetch", err, fetches, asked)
			}
		})
	}
}

// pausePool: cookie mode over the real minter — n calls, VK naming pair(call) for each — and a pool of two slots a
// call beside the list's fixed entries. asked counts the requests to VK, fetched lists the slots minted for.
func pausePool(t *testing.T, n int, override turnOverride, pair func(call int) []string) (cp *credPool, asked *int, fetched *[]int) {
	t.Helper()
	return pausePoolOver(t, true, n, override, pair)
}

// pausePoolOver is pausePool by the relay leg: tcp, or UDP — where a relay's quota clock runs ten minutes.
func pausePoolOver(t *testing.T, tcp bool, n int, override turnOverride, pair func(call int) []string) (cp *credPool, asked *int, fetched *[]int) {
	t.Helper()
	cookieTestMode(t, callURLs(n)...)
	ids := cookieLinks()
	asked, fetched = new(int), new([]int)
	standInForVK(func(ctx context.Context, linkID, _ string) (*TURNCreds, error) {
		*asked++
		p := pair(slices.Index(ids, linkID))
		return &TURNCreds{Username: futureUser(fmt.Sprintf("pause-%s-%d", linkID, *asked)), Password: "p", Address: p[0], Addresses: slices.Clone(p)}, nil
	})
	fixed, _ := override.cookieShape()
	size := 2*n + len(fixed)
	cp = newCredPool(context.Background(), size, 2*time.Minute, "", func(_ bool, slot int) (string, *TURNCreds, error) {
		*fetched = append(*fetched, slot)
		mctx, done := context.WithTimeout(context.Background(), cookieMintTime)
		defer done()
		c, err := cookieCredForSlot(mctx, slot, cp.overrideServers(), cp.heldRelaysExcept(slot), cp.quarantinedRelays(), cp.unansweredRelays())
		if err != nil {
			return "", nil, fmt.Errorf("mint: %w", err)
		}
		return c.Address, c, nil
	}, withControlTCP(tcp))
	if len(override.servers) > 0 {
		cp.setOverride(override)
	}
	cp.setColdStartTarget(connsPerSlot * size)
	return cp, asked, fetched
}

// markedFarOff: relay is marked, its next re-try half an hour off.
func markedFarOff(cp *credPool, relay string) {
	cp.mu.Lock()
	cp.health.rec[relay] = &relayRecord{dead: true, deadSince: cp.health.now(), retried: cp.health.now(), retries: 6}
	cp.mu.Unlock()
}

// Calls that name ONE pair leave the slots beyond that pair vacant for good — and a vacant slot the minter has
// nothing for is no way out of the dead-mint pause: its mint asks every call again, to be told what it was told.
// Behind a Resume, A marked and under its clock, B's ten seats out: the slots beyond the pair asked every call anew
// inside the pause, one slot a floor — four requests in the two minutes with two calls, nine with three (a review of
// 6553133). The controls: the pause over — the vacant slot is a mint's target again; and with one call, the slot
// beside the waiting one vacant and its relay free but MARKED — a mint would hand what the pool cannot dial: held.
func TestCallsThatNameOnePairAskNothingInsideTheDeadMintPause(t *testing.T) {
	for _, w := range []struct {
		name   string
		calls  int
		marked string // how the second relay is marked: "" · "dead" · "peer" · the same with a re-try due (the first one is marked and under its clock)
		seated bool   // …inside the pause: on the second relay, as its re-try
	}{
		{"one call", 1, "", false},
		{"two calls", 2, "", false},
		{"three calls", 3, "", false},
		{"one call, its other relay marked", 1, "dead", false},
		{"one call, its other relay refused by the peer", 1, "peer", false},
		{"one call, its other relay marked and its re-try due", 1, "dead, due", true},
		{"one call, its other relay refused by the peer and its check due", 1, "peer, due", true},
	} {
		inFakeTime(t, w.name, func(t *testing.T) {
			cp, asked, fetched := pausePool(t, w.calls, turnOverride{}, func(int) []string { return []string{relayA, relayB} })
			for s := 0; s < 2; s++ {
				if !cp.tryFill(s, false, 0) {
					t.Fatalf("slot %d was not filled", s)
				}
			}
			a, c, s, h, err := cp.handOut(0, false)
			if err != nil || a != relayA {
				t.Fatalf("the first connection: on the first relay %v, %v", a == relayA, err)
			}
			cp.noteAllocatedAt(s, c, a, time.Now(), h)
			if w.marked == "" { // the second relay's ten seats out
				for conn := connsPerSlot; conn < 2*connsPerSlot; conn++ {
					a, c, s, h, err := cp.handOut(conn, false)
					if err != nil || a != relayB {
						t.Fatalf("conn %d: on the second relay %v, %v", conn, a == relayB, err)
					}
					cp.noteAllocatedAt(s, c, a, time.Now(), h)
				}
			}
			time.Sleep(31 * time.Second) // (past the minter's floor)
			cp.release(s, c, a)
			time.Sleep(time.Second)
			markedFarOff(cp, relayA)
			switch w.marked {
			case "dead":
				markedFarOff(cp, relayB)
			case "peer":
				cp.mu.Lock()
				cp.health.peerFailed[relayB] = peerRelayMark{next: cp.health.now().Add(30 * time.Minute), retries: 6} // (its recovery check half an hour off)
				cp.mu.Unlock()
			case "dead, due":
				cp.mu.Lock()
				cp.health.rec[relayB] = &relayRecord{dead: true, deadSince: cp.health.now().Add(-time.Hour), retried: cp.health.now().Add(-time.Hour)}
				cp.mu.Unlock()
			case "peer, due":
				cp.mu.Lock()
				cp.health.peerFailed[relayB] = peerRelayMark{next: cp.health.now().Add(-time.Second)}
				cp.mu.Unlock()
			}
			cp.invalidate() // a Resume
			*asked = 0
			if _, _, _, _, err := cp.handOut(0, false); err == nil {
				t.Fatalf("the first hand-out behind the reset was seated")
			}
			cp.mu.Lock()
			paused := cp.health.now().Before(cp.deadMintUntil)
			cp.mu.Unlock()
			if *asked == 0 || !paused {
				t.Fatalf("the world is not the one named: VK asked %d time(s) (want a real answer), the pause runs %v", *asked, paused)
			}
			// the pause's two minutes, a hand-out every three seconds — by a connection whose own slot lies beyond the
			// pair where there is one: the mint's target is the slot it has something for, not that one
			*asked, *fetched = 0, nil
			seated := false
			for begun := time.Now(); !seated && time.Since(begun) < 117*time.Second; {
				time.Sleep(3 * time.Second)
				addr, _, _, _, err := cp.handOut((2*w.calls-1)*connsPerSlot, false)
				seated = err == nil && addr == relayB
				if err == nil && !seated {
					t.Fatalf("seated inside the pause, and not on the second relay")
				}
			}
			if seated != w.seated {
				t.Fatalf("seated inside the pause: %v, want %v (mints for the slots %v)", seated, w.seated, *fetched)
			}
			if w.seated {
				return
			}
			beyond := slices.ContainsFunc(*fetched, func(slot int) bool { return slot >= 2 })
			if *asked != 0 || beyond || (w.marked != "" && len(*fetched) != 0) {
				t.Errorf("inside the pause: VK asked %d time(s), mints for the slots %v — want VK not asked, no mint for a slot beyond the pair, and none at all where the relay beside is marked", *asked, *fetched)
			}
			if w.calls == 1 {
				return
			}
			// the control: the pause over — the vacant slot is a mint's target again
			time.Sleep(4 * time.Second)
			*fetched = nil
			cp.handOut(0, false)
			if !slices.ContainsFunc(*fetched, func(slot int) bool { return slot >= 2 }) {
				t.Errorf("behind the pause: mints for the slots %v — want one for a slot beyond the pair", *fetched)
			}
		})
	}
}

// What the pool is told of the minter's knowledge (cookieNothingToHand): nothing to hand only where every call was
// asked, each credential is one the pool hands out, and every relay named is no use to the slot or another's.
func TestWhenTheMinterHasNothingToHandASlot(t *testing.T) {
	two := []string{relayA, relayB}
	for _, w := range []struct {
		name     string
		calls    int
		ask      int // how many of the calls were asked
		due      bool
		slot     int
		override []string
		noUse    []string
		assigned map[int]string
		want     bool
		marked   []string // marked relays the pool will not dial yet
		waits    []string // …of them, those free for the slot: what the answer waits on
	}{
		{"every relay another slot's, and marked: none waits on its mark — it is not the slot's to be handed", 2, 2, false, 2, nil, two, nil, true, two, nil},
		{"one relay another slot's, the other free and marked: that one waits", 2, 2, false, 2, nil, []string{relayA}, nil, true, two, []string{relayB}},
		{"a relay free and marked, reserved for another slot: none waits", 2, 2, false, 2, nil, []string{relayA}, map[int]string{1: relayB}, true, two, nil},
		{"a relay free, another free and marked: something to hand", 2, 2, false, 2, nil, nil, nil, false, []string{relayB}, nil},
		{"every relay another slot's", 2, 2, false, 2, nil, two, nil, true, nil, nil},
		{"a relay free", 2, 2, false, 2, nil, []string{relayA}, nil, false, nil, nil},
		{"a relay free, reserved for another slot", 2, 2, false, 2, nil, []string{relayA}, map[int]string{1: relayB}, true, nil, nil},
		{"a relay free, reserved for this slot", 2, 2, false, 2, nil, []string{relayA}, map[int]string{2: relayB}, false, nil, nil},
		{"a call not asked yet", 2, 1, false, 2, nil, two, nil, false, nil, nil},
		{"a credential due", 2, 2, true, 2, nil, two, nil, false, nil, nil},
		{"a fixed entry's slot", 2, 2, false, 0, []string{relayO, TURNServersVK}, two, nil, false, nil, nil},
		{"under a fixed list", 2, 2, false, 2, []string{relayO, relayC}, two, nil, false, nil, nil},
		{"a VK slot under a list: a relay VK names that is a fixed entry is the fixed slot's", 2, 2, false, 2, []string{relayB, TURNServersVK}, []string{relayA}, nil, true, nil, nil},
		{"nothing known", 2, 0, false, 2, nil, two, nil, false, nil, nil},
		{"configured anew: what was known is gone", 2, -2, false, 2, nil, two, nil, false, nil, nil},
	} {
		t.Run(w.name, func(t *testing.T) {
			cookieTestMode(t, callURLs(w.calls)...)
			standInForVK(func(ctx context.Context, linkID, _ string) (*TURNCreds, error) {
				return &TURNCreds{Username: futureUser("known-" + linkID), Password: "p", Address: relayA, Addresses: two}, nil
			})
			ids := cookieLinks()
			cookieMu.Lock()
			for i := 0; i < max(w.ask, -w.ask); i++ {
				if _, err := cookieMintCachedLocked(context.Background(), ids[i], "c"); err != nil {
					t.Fatal(err)
				}
			}
			if w.due {
				staleInCacheLocked(t, ids[0])
			}
			cookiePublishLocked()
			cookieMu.Unlock()
			if w.ask < 0 { // every call asked — and the same calls configured anew
				SetVKCookieAuth(true, "c", callURLs(w.calls))
			}
			for s, a := range w.assigned {
				cookieNoteSlotRelay(s, a)
			}
			got, waits := cookieNothingToHand(w.slot, w.override, w.noUse, w.marked)
			if got != w.want || !slices.Equal(waits, w.waits) {
				t.Errorf("nothing to hand: %v, want %v; %d relay(s) wait on a mark, want %d", got, w.want, len(waits), len(w.waits))
			}
		})
	}
}

// The mint's target is never a slot the configuration gives no relay: under a fixed list of two a connection whose
// own slot lies beyond the list was minted for THERE — refused as «unfilled» — with a slot of the list vacant beside
// it; and the pause's leave to mint and the mint's choice of a target answered two different questions (a review of
// 6553133).
func TestAMintsTargetIsNeverASlotBeyondAFixedList(t *testing.T) {
	for _, conn := range []int{connsPerSlot, 2 * connsPerSlot, 3 * connsPerSlot} { // (their own slots: the vacant one of the list, and the two beyond it)
		inFakeTime(t, fmt.Sprintf("conn %d", conn), func(t *testing.T) {
			list := turnOverride{servers: []string{relayO, relayC}, quotas: map[string]int{relayC: 4 * connsPerSlot}}
			cp, _, fetched := pausePool(t, 1, list, func(int) []string { return []string{relayA, relayB} })
			if !cp.tryFill(0, false, 0) { // the list's first relay filled, its ten seats out: slot 1 vacant, slots 2 and 3 beyond the list
				t.Fatalf("slot 0 was not filled")
			}
			for c := 0; c < connsPerSlot; c++ {
				a, cr, s, h, err := cp.handOut(c, false)
				if err != nil || s != 0 {
					t.Fatalf("conn %d: slot %d, %v", c, s, err)
				}
				cp.noteAllocatedAt(s, cr, a, time.Now(), h)
			}
			*fetched = nil
			_, _, slot, _, err := cp.handOut(conn, false)
			if err != nil || slot != 1 || !slices.Equal(*fetched, []int{1}) {
				t.Errorf("the hand-out: slot %d, %v, minted for %v — want a seat in slot 1 and one mint, for slot 1", slot, err, *fetched)
			}
		})
	}
}

// A fixed entry's slot whose relay is MARKED is not minted for again: it is handed the same relay with every mint,
// out of the minter's cache, and no word of VK's ends a mark. Under `O,$vkurls`, every relay marked, VK ready to
// name another pair, the fixed slot's connection asking alone: standing first in that connection's order the slot
// was its mint's target at every hand-out — a mint a second for twenty minutes, VK not asked once, never seated —
// and the slots VK would have named other relays for never had their turn (a review of 6553133).
func TestAFixedSlotWhoseRelayIsMarkedIsNotMintedForAgain(t *testing.T) {
	inFakeTime(t, "the fixed slot's connection alone", func(t *testing.T) {
		pair := []string{relayA, relayB}
		cp, asked, fetched := pausePool(t, 1, turnOverride{servers: []string{relayO, TURNServersVK}}, func(int) []string { return pair })
		for s := 0; s < 3; s++ {
			if !cp.tryFill(s, false, 0) {
				t.Fatalf("slot %d was not filled", s)
			}
		}
		// one session on each relay, ended — every relay under its clock — and every relay marked
		type lease struct {
			slot  int
			creds *TURNCreds
			addr  string
		}
		var out []lease
		for s := 0; s < 3; s++ {
			a, c, slot, h, err := cp.handOut(s*connsPerSlot, false)
			if err != nil || slot != s {
				t.Fatalf("conn %d: slot %d, %v", s*connsPerSlot, slot, err)
			}
			cp.noteAllocatedAt(slot, c, a, time.Now(), h)
			out = append(out, lease{slot, c, a})
		}
		time.Sleep(31 * time.Second) // (past the minter's floor)
		for _, l := range out {
			cp.release(l.slot, l.creds, l.addr)
			markedFarOff(cp, l.addr)
		}
		time.Sleep(time.Second)
		// a connection of one of VK's slots asks: its slot is minted for anew, VK names the old pair — the pause begins
		if _, _, _, _, err := cp.handOut(connsPerSlot, false); err == nil || *asked < 2 {
			t.Fatalf("the hand-out that begins the pause: %v, VK asked %d time(s) in all (want a park behind a real answer)", err, *asked)
		}
		time.Sleep(2 * time.Second)
		cp.invalidate()                 // a Resume: every slot is filled again out of the minter's cache, VK asked a moment ago
		pair = []string{relayE, relayF} // VK names another pair from here on
		*asked, *fetched = 0, nil
		var seated string
		for begun := time.Now(); seated == "" && time.Since(begun) < 5*time.Minute; time.Sleep(time.Second) {
			if a, c, s, h, err := cp.handOut(0, false); err == nil {
				cp.noteAllocatedAt(s, c, a, time.Now(), h)
				seated = a
			}
		}
		fixed := 0
		for _, s := range *fetched {
			if s == 0 {
				fixed++
			}
		}
		if (seated != relayE && seated != relayF) || fixed > 1 {
			t.Errorf("the fixed slot's connection: seated on a relay of the new pair %v, VK asked %d time(s), %d mint(s) for the fixed slot of %d — want a seat there, and the fixed slot minted for once at most", seated == relayE || seated == relayF, *asked, fixed, len(*fetched))
		}
	})
}

// The second pass of a mint's target — a credential whose every relay is marked or left unanswered, nobody on it — is
// for a slot a mint brings something to (mintBringsLocked): a fixed entry's slot only while its relay is left
// UNANSWERED (its mint asks VK's word); any slot of a pool that is not cookie mode's (a fresh mint is a new identity,
// and under `O,$vkurls` may name other relays of VK's).
func TestAMintIsMadeForAFixedSlotOnlyWhereItBringsSomething(t *testing.T) {
	list := turnOverride{servers: []string{relayO, TURNServersVK}}
	for _, w := range []struct {
		name   string
		cookie bool
		state  string // of the list's own relay, slot 0: "marked" · "unanswered"
		want   int
	}{
		{"cookie mode: the fixed slot's relay marked", true, "marked", -1},
		{"cookie mode: the fixed slot's relay left unanswered", true, "unanswered", 0},
		{"not cookie mode: the list's relay and VK's all marked", false, "marked", 0},
	} {
		inFakeTime(t, w.name, func(t *testing.T) {
			var cp *credPool
			if w.cookie {
				cp, _, _ = pausePool(t, 1, list, func(int) []string { return []string{relayA, relayB} })
			} else {
				n := 0
				cp = newCredPool(context.Background(), 2, 2*time.Minute, "", func(bool, int) (string, *TURNCreds, error) {
					n++
					return relayA, &TURNCreds{Username: futureUser(fmt.Sprintf("anon-%d", n)), Password: "p", Address: relayA, Addresses: []string{relayA, relayB}}, nil
				}, withControlTCP(true))
				cp.setOverride(list)
				cp.setColdStartTarget(connsPerSlot * 2)
			}
			for s := 0; s < cp.size; s++ {
				if !cp.tryFill(s, false, 0) {
					t.Fatalf("slot %d was not filled", s)
				}
			}
			if w.cookie { // VK's slots: every seat out — no seat for the connection, nothing to mint into
				for conn := connsPerSlot; conn < 3*connsPerSlot; conn++ {
					a, c, s, h, err := cp.handOut(conn, false)
					if err != nil || s == 0 {
						t.Fatalf("conn %d: slot %d, %v", conn, s, err)
					}
					cp.noteAllocatedAt(s, c, a, time.Now(), h)
				}
			}
			switch {
			case w.state == "unanswered":
				time.Sleep(10 * time.Minute) // (no answer of anybody's near the attempt: a streak, not a mark)
				a, c, s, h, err := cp.handOut(0, false)
				if err != nil || s != 0 {
					t.Fatalf("the fixed slot's connection: slot %d, %v", s, err)
				}
				begun := time.Now()
				time.Sleep(5 * time.Second)
				cp.release(s, c, a)
				cp.noteRelayFailureSeen(0, s, c, a, begun, true, h, false)
			case w.cookie:
				markedFarOff(cp, relayO)
			default:
				for _, relay := range []string{relayO, relayA, relayB} {
					markedFarOff(cp, relay)
				}
			}
			time.Sleep(3 * time.Second) // (past the relay's second behind a give-back)
			cp.mu.Lock()
			noCandidate := !cp.health.hasCandidate(cp.candidatesLocked(0))
			marked := cp.health.rec[relayO] != nil && cp.health.rec[relayO].dead
			got := cp.mintTargetLocked(0, 0)
			cp.mu.Unlock()
			if !noCandidate || marked != (w.state == "marked") {
				t.Fatalf("the world is not the one named: slot 0's credential has no relay to dial %v, its relay marked %v", noCandidate, marked)
			}
			if got != w.want {
				t.Errorf("the mint's target for the connection of slot 0: %d, want %d", got, w.want)
			}
		})
	}
}

// A vacant slot the minter has nothing for but a relay under a mark: the parked are woken when that mark's re-try —
// or its check of the peer — comes due. The slot is vacant, so no credential's own re-try names the relay; held by
// the pause with nothing armed, a connection slept to its own timer past a relay it could have been handed half a
// minute earlier (a review of b7a5584: handed at the 60th second for the 31st). VK is not asked for it: a relay
// whose re-try is due is none the minter is told to keep away from.
func TestAVacantSlotIsWokenForWhenAMarksReTryComesDue(t *testing.T) {
	for _, w := range []struct {
		name  string
		calls int
		peer  bool
		due   time.Duration // the second relay may be tried again that long behind the Resume
		woke  time.Duration
		on    bool // …and is handed then
	}{
		{"a marked relay", 1, false, 31 * time.Second, 31 * time.Second, true},
		{"a relay the peer refused", 1, true, 31 * time.Second, 31 * time.Second, true},
		{"the control: its re-try due behind the pause's end — the pause's end wakes", 1, false, 5 * time.Minute, deadMintPause, false},
		{"two calls, a pair each, every relay marked: the earliest of the vacant slots' moments", 2, false, 31 * time.Second, 31 * time.Second, true},
		{"one call naming three relays: the earliest of the one vacant slot's marked relays", 3, false, 31 * time.Second, 31 * time.Second, true},
	} {
		inFakeTime(t, w.name, func(t *testing.T) {
			pairs := [][]string{{relayA, relayB}, {relayE, relayF}}
			calls, soonest := w.calls, relayB
			if w.calls == 3 { // ONE call, three relays: the third is no slot's own, and free for the vacant one beside the second
				calls, soonest, pairs = 1, relayC, [][]string{{relayA, relayB, relayC}}
			}
			cp, asked, _ := pausePool(t, calls, turnOverride{}, func(call int) []string { return pairs[call] })
			for s := 0; s < 2*calls; s++ {
				if !cp.tryFill(s, false, 0) {
					t.Fatalf("slot %d was not filled", s)
				}
			}
			a, c, s, h, err := cp.handOut(0, false)
			if err != nil || a != relayA {
				t.Fatalf("the first connection: on the first relay %v, %v", a == relayA, err)
			}
			cp.noteAllocatedAt(s, c, a, time.Now(), h)
			time.Sleep(31 * time.Second) // (past the minter's floor)
			cp.release(s, c, a)
			time.Sleep(time.Second)
			markedFarOff(cp, relayA)
			cp.mu.Lock()
			now := cp.health.now()
			switch {
			case w.peer:
				cp.health.peerFailed[relayB] = peerRelayMark{next: now.Add(w.due)}
			case w.calls == 3: // the slot's own relay due LATER than the one that is nobody's
				cp.health.rec[relayB] = &relayRecord{dead: true, deadSince: now.Add(-time.Hour), retried: now.Add(w.due + 20*time.Second - probeBackoff(0))}
				cp.health.rec[relayC] = &relayRecord{dead: true, deadSince: now.Add(-time.Hour), retried: now.Add(w.due - probeBackoff(0))}
			default:
				cp.health.rec[relayB] = &relayRecord{dead: true, deadSince: now.Add(-time.Hour), retried: now.Add(w.due - probeBackoff(0))}
			}
			if w.calls == 2 { // the second call's relays, each its own slot's: one due later than the first call's, one far off
				cp.health.rec[relayE] = &relayRecord{dead: true, deadSince: now.Add(-time.Hour), retried: now.Add(w.due + 20*time.Second - probeBackoff(0))}
				cp.health.rec[relayF] = &relayRecord{dead: true, deadSince: now, retried: now, retries: 6}
			}
			cp.mu.Unlock()
			cp.invalidate() // a Resume
			begun := time.Now()
			if _, _, _, _, err := cp.handOut(0, false); err == nil { // lands the first relay under its clock: the pause begins
				t.Fatalf("the first hand-out behind the reset was seated")
			}
			time.Sleep(time.Second)
			*asked = 0
			_, _, _, _, err = cp.handOut(0, false)
			var park *poolParkError
			if !errors.As(err, &park) {
				t.Fatalf("the second hand-out: %v, want a park", err)
			}
			select {
			case <-park.wake:
			case <-time.After(10 * time.Minute):
				t.Fatalf("never woken")
			}
			if at := time.Since(begun).Round(time.Second); at != w.woke {
				t.Errorf("woken %v behind the Resume, want %v", at, w.woke)
			}
			addr, _, _, _, err := cp.handOut(0, false)
			if on := err == nil && addr == soonest; on != w.on || (w.on && *asked != 0) {
				t.Errorf("behind the wake: handed the relay whose re-try came due %v (%v), VK asked %d — want %v, and VK not asked for it", on, err, *asked, w.on)
			}
		})
	}
}

// The second pass of a mint's target never takes a slot the list switched off: it may still hold a credential, names
// no relay — «every relay it names is marked» was true of it — and its mint is refused as «unfilled» (a review of
// b7a5584: four slots filled, then a fixed list of two, every seat on the list out, a connection of the third slot).
func TestTheSecondPassNeverTakesASlotTheListSwitchedOff(t *testing.T) {
	inFakeTime(t, "four slots, then a list of two", func(t *testing.T) {
		pairs := [][]string{{relayA, relayB}, {relayE, relayF}}
		cp, _, fetched := pausePool(t, 2, turnOverride{}, func(call int) []string { return pairs[call] })
		for s := 0; s < 4; s++ {
			if !cp.tryFill(s, false, 0) {
				t.Fatalf("slot %d was not filled", s)
			}
		}
		cp.setOverride(turnOverride{servers: []string{relayO, relayC}})
		for s := 0; s < 2; s++ {
			cp.tryFill(s, false, 0)
		}
		for conn := 0; conn < 2*connsPerSlot; conn++ {
			a, c, s, h, err := cp.handOut(conn, false)
			if err != nil || s > 1 {
				t.Fatalf("conn %d: slot %d, %v", conn, s, err)
			}
			cp.noteAllocatedAt(s, c, a, time.Now(), h)
		}
		cp.mu.Lock()
		off, holds, target := cp.configuredOffLocked(2), cp.pool[2].creds != nil, cp.mintTargetLocked(2*connsPerSlot, 2)
		cp.mu.Unlock()
		if !off || !holds {
			t.Fatalf("the world is not the one named: slot 2 switched off %v, holds a credential %v", off, holds)
		}
		*fetched = nil
		_, _, _, _, err := cp.handOut(2*connsPerSlot, false)
		var park *poolParkError
		if target != -1 || !errors.As(err, &park) || len(*fetched) != 0 {
			t.Errorf("the connection of slot 2: its mint's target %d, its hand-out %v, minted for %v — want no target, a park, no mint", target, err, *fetched)
		}
	})
}

// A marked relay is one the minter is told to keep away from, whether its clock runs or not — but for one whose
// re-try is due. A slot whose every relay is marked is minted for anew because a fresh mint may name others; a mint
// not told of the mark handed the same relay out of its cache: a mint a second, VK never asked, no seat with VK ready
// to name another pair (a review of b7a5584: 1 800 mints in thirty minutes). Told, it asks VK — and where VK names
// the same pair again the dead-mint pause is what bounds the asking: its steps, not the minter's floor.
func TestAMarkedRelayIsOneTheMinterIsToldToKeepAwayFrom(t *testing.T) {
	for _, newPair := range []bool{true, false} {
		inFakeTime(t, fmt.Sprintf("VK names another pair: %v", newPair), func(t *testing.T) {
			pair := []string{relayA, relayB}
			cp, asked, fetched := pausePool(t, 1, turnOverride{}, func(int) []string { return pair })
			for s := 0; s < 2; s++ {
				if !cp.tryFill(s, false, 0) {
					t.Fatalf("slot %d was not filled", s)
				}
			}
			for conn := connsPerSlot; conn < 2*connsPerSlot; conn++ { // the second relay's ten seats out
				a, c, s, h, err := cp.handOut(conn, false)
				if err != nil || a != relayB {
					t.Fatalf("conn %d: on the second relay %v, %v", conn, a == relayB, err)
				}
				cp.noteAllocatedAt(s, c, a, time.Now(), h)
			}
			time.Sleep(31 * time.Second) // (past the minter's floor)
			markedFarOff(cp, relayA)     // …and no session ever ended on it: no clock runs there
			if newPair {
				pair = []string{relayE, relayF}
			}
			*asked, *fetched = 0, nil
			seated := time.Duration(-1)
			for begun := time.Now(); seated < 0 && time.Since(begun) < 30*time.Minute; time.Sleep(time.Second) {
				if a, c, s, h, err := cp.handOut(0, false); err == nil {
					cp.noteAllocatedAt(s, c, a, time.Now(), h)
					seated = time.Since(begun)
				}
			}
			if newPair {
				if seated < 0 || seated > 5*time.Second || *asked != 1 {
					t.Errorf("seated %v behind the mark, VK asked %d time(s) — want a seat at once on what VK names anew, behind one request", seated, *asked)
				}
				return
			}
			// the same pair every time: asked at the mark and at each end of the pause — 2, 4, 8, 16 minutes
			if seated >= 0 || *asked != 4 || len(*fetched) != 4 {
				t.Errorf("thirty minutes with VK naming the same pair: seated %v, VK asked %d time(s), %d mint(s) — want no seat, four requests, four mints", seated >= 0, *asked, len(*fetched))
			}
		})
	}
	t.Run("what the minter is told", func(t *testing.T) {
		cookieTestMode(t, callURLs(1)...)
		cp := newCredPool(context.Background(), 2, 2*time.Minute, "", func(bool, int) (string, *TURNCreds, error) { return "", nil, errors.New("no mint here") }, withControlTCP(true))
		cp.mu.Lock()
		now := cp.health.now()
		cp.health.rec[relayA] = &relayRecord{dead: true, deadSince: now, retried: now, retries: 6}                     // marked, its re-try half an hour off
		cp.health.rec[relayB] = &relayRecord{dead: true, deadSince: now.Add(-time.Hour), retried: now.Add(-time.Hour)} // marked, its re-try due
		cp.health.peerFailed[relayE] = peerRelayMark{next: now.Add(30 * time.Minute)}                                  // refused by the peer, its check half an hour off
		cp.health.peerFailed[relayF] = peerRelayMark{next: now.Add(-time.Second)}                                      // refused by the peer, its check due
		cp.health.rec[relayG] = &relayRecord{}                                                                         // known, not marked
		cp.mu.Unlock()
		if got := cp.quarantinedRelays(); !slices.Equal(got, []string{relayA, relayE}) {
			t.Errorf("the minter is told to keep away from %d relay(s): the marked one %v, the one the peer refused %v — want those two alone", len(got), slices.Contains(got, relayA), slices.Contains(got, relayE))
		}
	})
}

// A relay marked before any allocation was made on it has no clock running: behind a Resume its credential lands FRESH and
// blocked by its marks — not «waiting» — and the pause it begins held the hand-out for its two minutes beside a vacant
// slot whose relay, free, its credential in the minter's hands, the next mint brings with no request (a review of
// decd3c7: the first mint keeps away from the marked relay, asks VK, is named the same pair, and lands it). The
// controls: the slot beside taken, every seat out — a park and no mint; the other relay marked too, far off — a park,
// VK not asked; marked, its re-try half a minute off — woken then and handed it, VK not asked.
//
// And beside the blocked credential the vacant slot must be READY — a relay the minter has that a connection can dial
// now — not merely worth a mint: due by its mark and still under its quota clock (or a refusal's bar), the other relay
// is one the minter keeps away from, the mint let through for it asked VK inside the pause, and a start spent its one
// early attempt on that (the tables: 248 worlds at the 60th second for the 36th or 38th). The hand-out parks, VK is
// not asked, and it is woken when the clock (the bar) is out — the moment that relay can be dialled; for a relay left
// unanswered no clock's end is such a moment. All of it while something DOES come due before the pause's end: with
// nothing due inside it a slot worth a mint is let through as it was — the hold would keep no attempt clear there,
// and cost the pause.
func TestTheDeadMintPauseLeavesAVacantSlotBesideAFreshCredentialBlockedByItsMarks(t *testing.T) {
	for _, w := range []struct {
		name   string
		peer   bool   // the first relay's mark is the peer's
		beside string // the second relay: "free" · "taken" (its slot filled, every seat out) · "marked" (far off) · "due" (marked, its re-try 31 s off) · the rows below
	}{
		{"a dial that failed before an Allocate; the other relay free", false, "free"},
		{"the peer's mark; the other relay free", true, "free"},
		{"the other relay free; the blocked one's re-try due inside the pause", false, "free, soon"}, // (where «ready» alone lets it through: with nothing due inside the pause «worth a mint» does too)
		{"the other relay's seats all out", false, "taken"},
		{"the other relay marked too, far off", false, "marked"},
		{"the other relay marked, its re-try half a minute off", false, "due"},
		{"the peer's mark; the other relay marked, its re-try half a minute off", true, "due"},
		// 🚫 Until 2026-12-28 the first of these pinned the opposite, on purpose: beside a credential the park armed the
		// MARK's moment though the relay stood under its quota clock, and the mint woken for then asked VK — a seat at
		// once where VK names a new pair, a request for nothing where it names the same. The leave now wants a ready
		// slot (the user's choice between the two, the tables beside it), so the moment armed is the one it opens at.
		{"the other relay due by its mark at the 31st second, its quota clock out behind the pause's end — nothing due inside it", false, "due, clocked"},
		{"the other relay due by its mark at the 31st second, its quota clock out inside the pause", false, "due, clocked 70"},
		{"the other relay due by its mark at the 31st second, a refusal's bar on it out inside the pause", false, "due, barred 70"},
		{"the other relay under no mark, its quota clock out inside the pause — and left unanswered: nothing due inside it", false, "silent, clocked 70"},
		{"two calls: one of three other relays due by its mark, its quota clock out inside the pause — the others' behind its end", false, "due, clocked 70, two calls"},
		{"the call names a third relay, due by its mark at the 40th second and under no clock — the second one's clock out later", false, "due, clocked 70, a third relay"},
	} {
		inFakeTime(t, w.name, func(t *testing.T) {
			calls := 1
			if strings.HasSuffix(w.beside, "two calls") {
				calls = 2
			}
			pairs := [][]string{{relayA, relayB}, {relayE, relayF}}
			third := strings.HasSuffix(w.beside, "a third relay")
			if third {
				pairs[0] = []string{relayA, relayB, relayE} // (two slots: the third is reserved for neither)
			}
			cp, asked, fetched := pausePool(t, calls, turnOverride{}, func(call int) []string { return pairs[call] })
			for s := 0; s < 2*calls; s++ {
				if !cp.tryFill(s, false, 0) {
					t.Fatalf("slot %d was not filled", s)
				}
			}
			time.Sleep(32 * time.Second)               // (past the minter's floor; no allocation is ever made on the first relay)
			if strings.Contains(w.beside, "clocked") { // a session of ours on the other relay, ended at the Resume — or a minute before it
				addr, creds, slot, hand, err := cp.handOut(connsPerSlot, false)
				if err != nil || addr != relayB {
					t.Fatalf("the other relay's session: on it %v, %v", addr == relayB, err)
				}
				cp.noteAllocatedAt(slot, creds, addr, time.Now(), hand)
				cp.release(slot, creds, addr)
				if w.beside != "due, clocked" {
					time.Sleep(time.Minute)
				}
				for conn := 2 * connsPerSlot; conn < 2*calls*connsPerSlot; conn += connsPerSlot { // (two calls: a session on each relay of the second, ended at the Resume)
					addr, creds, slot, hand, err := cp.handOut(conn, false)
					if err != nil || slot != conn/connsPerSlot {
						t.Fatalf("the second call's session: slot %d, %v", slot, err)
					}
					cp.noteAllocatedAt(slot, creds, addr, time.Now(), hand)
					cp.release(slot, creds, addr)
				}
			}
			cp.mu.Lock()
			now := cp.health.now()
			if w.peer {
				cp.health.peerFailed[relayA] = peerRelayMark{next: now.Add(30 * time.Minute), retries: 6}
			} else {
				cp.health.rec[relayA] = &relayRecord{dead: true, deadSince: now, retried: now, retries: 6}
			}
			if w.beside == "free, soon" {
				cp.health.rec[relayA] = &relayRecord{dead: true, deadSince: now.Add(-time.Hour), retried: now.Add(38*time.Second - probeBackoff(0))}
			}
			switch w.beside {
			case "marked":
				cp.health.rec[relayB] = &relayRecord{dead: true, deadSince: now, retried: now, retries: 6}
			case "due", "due, clocked", "due, clocked 70", "due, barred 70", "due, clocked 70, two calls", "due, clocked 70, a third relay":
				cp.health.rec[relayB] = &relayRecord{dead: true, deadSince: now.Add(-time.Hour), retried: now.Add(31*time.Second - probeBackoff(0))}
			}
			if third {
				cp.health.rec[relayE] = &relayRecord{dead: true, deadSince: now.Add(-time.Hour), retried: now.Add(40*time.Second - probeBackoff(0))}
			}
			if w.beside == "due, barred 70" {
				if cp.quotaUntil == nil {
					cp.quotaUntil = map[string]time.Time{}
				}
				cp.quotaUntil[relayB] = time.Now().Add(70 * time.Second)
			}
			cp.mu.Unlock()
			cp.invalidate() // a Resume: the pool empty, the minter's cache and its relays as they were
			begun := time.Now()
			*asked = 0
			if _, _, _, _, err := cp.handOut(0, false); err == nil {
				t.Fatalf("the first hand-out behind the Resume seated")
			}
			cp.mu.Lock()
			blocked, paused := cp.isFreshLocked(0) && !cp.hasRelayLocked(0), cp.health.now().Before(cp.deadMintUntil)
			cp.mu.Unlock()
			if *asked != calls || !blocked || !paused { // (the first mint asks every call)
				t.Fatalf("behind the first hand-out: VK asked %d (want 1), the first slot fresh and blocked %v, the pause running %v", *asked, blocked, paused)
			}
			if w.beside == "taken" { // (by its own connections: the first of them fills it — the grower mints nothing while the pause runs)
				for conn := connsPerSlot; conn < 2*connsPerSlot; conn++ {
					a, c, s, h, err := cp.handOut(conn, false)
					if err != nil || s != 1 {
						t.Fatalf("conn %d: slot %d, %v", conn, s, err)
					}
					cp.noteAllocatedAt(s, c, a, time.Now(), h)
				}
			}
			if w.beside == "silent, clocked 70" { // (behind VK's answer, which a silence older than its request would not outlive)
				cp.mu.Lock()
				cp.health.rec[relayB] = &relayRecord{unanswered: 1, unansweredSince: cp.health.now(), lastStart: cp.health.now()}
				cp.mu.Unlock()
			}
			time.Sleep(time.Second)
			*asked, *fetched = 0, nil
			addr, _, _, _, err := cp.handOut(0, false)
			var park *poolParkError
			switch w.beside {
			case "free", "free, soon":
				if err != nil || addr != relayB || *asked != 0 {
					t.Errorf("a second behind the Resume: %v, on the free relay %v, VK asked %d — want a seat there and no request", err, addr == relayB, *asked)
				}
			case "taken", "marked":
				if !errors.As(err, &park) || len(*fetched) != 0 || *asked != 0 {
					t.Errorf("with nothing for the vacant slot: %v, %d mint(s), VK asked %d — want a park, no mint, no request", err, len(*fetched), *asked)
				}
			case "due":
				if !errors.As(err, &park) {
					t.Fatalf("before the re-try is due: %v, want a park", err)
				}
				select {
				case <-park.wake:
				case <-time.After(10 * time.Minute):
					t.Fatalf("never woken")
				}
				if at := time.Since(begun).Round(time.Second); at != 31*time.Second {
					t.Errorf("woken %v behind the Resume, want 31s — the moment the other relay may be tried again", at)
				}
				if addr, _, _, _, err := cp.handOut(0, false); err != nil || addr != relayB || *asked != 0 {
					t.Errorf("woken: %v, on the other relay %v, VK asked %d", err, addr == relayB, *asked)
				}
			default: // the other relay cannot be dialled yet: its clock or a bar runs — or nobody has heard it
				cp.mu.Lock()
				silent := len(cp.unansweredRelaysLocked())
				out := cp.relayQuarantineUntilLocked(relayB) // when it can be dialled: its clock out, or the bar
				if bar := cp.relayBarLocked(relayB); bar.After(out) {
					out = bar
				}
				pauseEnd := cp.deadMintUntil
				cp.mu.Unlock()
				inside := out.After(begun.Add(31*time.Second)) && out.Before(pauseEnd)
				if inside != (w.beside != "due, clocked") || (silent == 1) != (w.beside == "silent, clocked 70") {
					t.Fatalf("the fixture: the relay can be dialled %v behind the Resume, the pause ends %v behind it; %d left unanswered", out.Sub(begun), pauseEnd.Sub(begun), silent)
				}
				want, on := out, relayB
				if third { // of the slot's two relays the one that can be dialled first
					want, on = begun.Add(40*time.Second), relayE
				}
				if !inside || silent == 1 {
					// NOTHING comes due before the pause's end — the blocked relay's re-try is half an hour off, this one
					// has no moment inside the pause: no attempt to keep clear, and the hold would cost the whole pause.
					// A slot worth a mint is let through, as before the hold.
					if silent == 1 { // worth a mint at once (under no mark)
						if !slices.Equal(*fetched, []int{1}) {
							t.Errorf("with nothing due inside the pause: minted for %v, want the vacant slot", *fetched)
						}
						return
					}
					if !errors.As(err, &park) || len(*fetched) != 0 { // not worth one before its mark's re-try: parked, woken then
						t.Fatalf("before the mark's re-try: a park %v, minted for %v", errors.As(err, &park), *fetched)
					}
					select {
					case <-park.wake:
					case <-time.After(10 * time.Minute):
						t.Fatalf("never woken")
					}
					if at := time.Since(begun).Round(time.Second); at != 31*time.Second {
						t.Fatalf("woken %v behind the Resume, want 31s — the mark's re-try, the moment the slot is worth a mint", at)
					}
					*asked, *fetched = 0, nil
					cp.handOut(0, false)
					if !slices.Equal(*fetched, []int{1}) || *asked != calls {
						t.Errorf("woken with nothing due inside the pause: minted for %v, VK asked %d — want the vacant slot minted for and every call asked", *fetched, *asked)
					}
					return
				}
				if !errors.As(err, &park) {
					t.Fatalf("beside a relay that cannot be dialled yet: %v, want a park", err)
				}
				select { // …not at the mark's re-try, the 31st second
				case <-park.wake:
					t.Fatalf("woken %v behind the Resume, with the relay not to be dialled before %v", time.Since(begun).Round(time.Second), out.Sub(begun).Round(time.Second))
				case <-time.After(31 * time.Second):
				}
				*asked, *fetched = 0, nil
				if _, _, _, _, err = cp.handOut(0, false); !errors.As(err, &park) || *asked != 0 || len(*fetched) != 0 { // due by its mark now: worth a mint, and no way out
					t.Fatalf("at the 32nd second: a park %v, VK asked %d, minted for %v — want a park and neither", errors.As(err, &park), *asked, *fetched)
				}
				select {
				case <-park.wake:
				case <-time.After(10 * time.Minute):
					t.Fatalf("never woken")
				}
				if at := time.Since(begun).Round(time.Second); at != want.Sub(begun).Round(time.Second) {
					t.Fatalf("woken %v behind the Resume, want %v (the relay can be dialled at %v, the pause ends at %v)", at, want.Sub(begun).Round(time.Second), out.Sub(begun).Round(time.Second), pauseEnd.Sub(begun).Round(time.Second))
				}
				if addr, _, _, _, err := cp.handOut(0, false); err != nil || addr != on || *asked != 0 {
					t.Errorf("woken: %v, on the relay that can be dialled %v, VK asked %d", err, addr == on, *asked)
				}
			}
		})
	}
}

// Under a FIXED list «a mint would name the same relays» is true of the blocked slot's re-mint, not of the list's next
// entry standing vacant: that mint brings another relay, out of the minter's cache. With the first entry marked, behind
// a Resume, conn 0 was parked beside it — and while conn 0 is brought up alone no grower fills that slot: the start
// was given up at its seventh attempt, 3 m 30 s on (seen in the table of a review of decd3c7; older than it). The
// controls: the next entry's seats all out — a park, no mint; the next entry marked too — ONE mint, the cache's, VK not
// asked, then a park and no mint more.
func TestUnderAFixedListAVacantEntryIsMintedForBesideABlockedOne(t *testing.T) {
	for _, w := range []struct {
		name string
		next string // the list's second entry: "free" · "taken" · "marked"
	}{
		{"the next entry free", "free"},
		{"the next entry's seats all out", "taken"},
		{"the next entry marked too", "marked"},
	} {
		inFakeTime(t, w.name, func(t *testing.T) {
			cp, asked, fetched := pausePool(t, 1, turnOverride{servers: []string{relayO, relayC}}, func(int) []string { return []string{relayA, relayB} })
			for s := 0; s < 2; s++ {
				if !cp.tryFill(s, false, 0) {
					t.Fatalf("slot %d was not filled", s)
				}
			}
			time.Sleep(32 * time.Second)
			markedFarOff(cp, relayO)
			if w.next == "marked" {
				markedFarOff(cp, relayC)
			}
			cp.invalidate() // a Resume
			*asked = 0
			if _, _, _, _, err := cp.handOut(0, false); err == nil { // lands the first entry, blocked, out of the cache
				t.Fatalf("the first hand-out behind the Resume seated")
			}
			cp.mu.Lock()
			blocked, paused := cp.isFreshLocked(0) && !cp.hasRelayLocked(0), cp.health.now().Before(cp.deadMintUntil)
			cp.mu.Unlock()
			if *asked != 0 || !blocked || paused {
				t.Fatalf("behind the first hand-out: VK asked %d (want 0), the first slot fresh and blocked %v, a pause running %v (want none)", *asked, blocked, paused)
			}
			if w.next == "taken" {
				for conn := connsPerSlot; conn < 2*connsPerSlot; conn++ {
					a, c, s, h, err := cp.handOut(conn, false)
					if err != nil || s != 1 || a != relayC {
						t.Fatalf("conn %d: slot %d, %v", conn, s, err)
					}
					cp.noteAllocatedAt(s, c, a, time.Now(), h)
				}
			}
			time.Sleep(time.Second)
			*fetched = nil
			addr, _, _, _, err := cp.handOut(0, false)
			var park *poolParkError
			switch w.next {
			case "free":
				if err != nil || addr != relayC || *asked != 0 {
					t.Errorf("a second behind the Resume: %v, on the list's next entry %v, VK asked %d — want a seat there and no request", err, addr == relayC, *asked)
				}
			case "taken":
				if !errors.As(err, &park) || len(*fetched) != 0 || *asked != 0 {
					t.Errorf("every seat of the next entry out: %v, %d mint(s), VK asked %d — want a park, no mint", err, len(*fetched), *asked)
				}
			case "marked":
				if err == nil || !slices.Equal(*fetched, []int{1}) || *asked != 0 {
					t.Errorf("the next entry marked: %v, minted for %v, VK asked %d — want no seat, one mint for the vacant slot, no request", err, *fetched, *asked)
				}
				*fetched = nil
				for i := 0; i < 3; i++ {
					time.Sleep(time.Second)
					if _, _, _, _, err := cp.handOut(0, false); !errors.As(err, &park) || len(*fetched) != 0 || *asked != 0 {
						t.Errorf("…and with no slot vacant any more: %v, %d mint(s), VK asked %d — want a park, no mint", err, len(*fetched), *asked)
					}
				}
			}
		})
	}
}

// The same through the real bootstrap (startConnections: conn 0 alone, its seven attempts and its wait): behind a
// Resume beside a relay marked before any allocation, conn 0 is up at its second attempt — the tenth second. It was up
// at the 120th, the pause's end, from the commit that told the minter of marked relays; under a fixed list the start
// was given up (a review of decd3c7).
func TestAStartComesUpBesideARelayMarkedBeforeAnyAllocation(t *testing.T) {
	for _, w := range []struct {
		name     string
		override []string
		peer     bool
		on       string
	}{
		{"a dial that failed before an Allocate", nil, false, relayB},
		{"the peer's mark", nil, true, relayB},
		{"a fixed list, its first entry marked", []string{relayO, relayC}, false, relayC},
	} {
		inFakeTime(t, w.name, func(t *testing.T) {
			cp, _, _ := pausePool(t, 1, turnOverride{servers: w.override}, func(int) []string { return []string{relayA, relayB} })
			for s := 0; s < 2; s++ {
				if !cp.tryFill(s, false, 0) {
					t.Fatalf("slot %d was not filled", s)
				}
			}
			time.Sleep(32 * time.Second)
			bad := relayA
			if len(w.override) > 0 {
				bad = w.override[0]
			}
			if w.peer {
				cp.mu.Lock()
				cp.health.peerFailed[bad] = peerRelayMark{next: cp.health.now().Add(30 * time.Minute), retries: 6}
				cp.mu.Unlock()
			} else {
				markedFarOff(cp, bad)
			}
			cp.invalidate() // a Resume
			ctx, cancel := context.WithCancel(context.Background())
			var on string
			start := time.Now()
			seen, done := bootstrapUnderTest(cp, ctx, func(p *Proxy) error {
				a, _, _, _, err := p.resolveTURNAddr(context.Background(), 0, false)
				if err == nil {
					on = a
				}
				return err
			})
			up, gaveUp := time.Duration(-1), false
			for time.Since(start) < 5*time.Minute && up < 0 && !gaveUp {
				time.Sleep(100 * time.Millisecond)
				if c := seen(); len(c) > 0 && c[len(c)-1].err == nil {
					up = c[len(c)-1].at.Sub(start).Round(time.Second)
				}
				select {
				case <-done:
					gaveUp = true
				default:
				}
			}
			cancel()
			if !gaveUp {
				<-done
			}
			if gaveUp || up < 0 || up > 15*time.Second || on != w.on {
				t.Errorf("the start: given up %v, conn 0 up at %v on the relay that works %v — want it up there inside 15s (its second attempt)", gaveUp, up, on == w.on)
			}
		})
	}
}

// The park's answer and its moment come out of ONE look at the marks. Asked as two questions — «is a vacant slot a
// target?» and then «from when?» — a re-try that came due between the two looks was «not yet» to the first and «nothing
// to wait for» to the second: a park with the wake left at the pause's end, two minutes on (a review of decd3c7). Here
// the pool's clock moves a microsecond at every reading, and the relay's re-try is put at each reading in turn: either
// there is no park, or the wake is armed for that moment.
func TestAParkBesideAVacantSlotArmsTheReTrysMomentWhicheverLookItComesDueBehind(t *testing.T) {
	for _, peer := range []bool{false, true} {
		parked, free := 0, 0
		for k := 0; k <= 80; k++ {
			inFakeTime(t, fmt.Sprintf("peer %v, due at reading %d", peer, k), func(t *testing.T) {
				cp, _, _ := pausePool(t, 1, turnOverride{}, func(int) []string { return []string{relayA, relayB} })
				for s := 0; s < 2; s++ {
					if !cp.tryFill(s, false, 0) {
						t.Fatalf("slot %d was not filled", s)
					}
				}
				a, c, s, h, err := cp.handOut(0, false)
				if err != nil || a != relayA {
					t.Fatalf("the first relay's session: %v", err)
				}
				cp.noteAllocatedAt(s, c, a, time.Now(), h)
				time.Sleep(31 * time.Second) // (past the minter's floor)
				cp.release(s, c, a)
				time.Sleep(time.Second)
				markedFarOff(cp, relayA)
				markedFarOff(cp, relayB)
				cp.invalidate()                                          // a Resume
				if _, _, _, _, err := cp.handOut(0, false); err == nil { // lands the first relay under its clock: the pause begins
					t.Fatalf("the first hand-out behind the Resume seated")
				}
				time.Sleep(time.Second)
				base := time.Now()
				due := base.Add(time.Duration(k) * time.Microsecond)
				cp.mu.Lock()
				if peer {
					delete(cp.health.rec, relayB)
					cp.health.peerFailed[relayB] = peerRelayMark{next: due}
				} else {
					cp.health.rec[relayB] = &relayRecord{dead: true, deadSince: base.Add(-time.Hour), retried: due.Add(-probeBackoff(0))}
				}
				n := 0
				cp.health.now = func() time.Time { n++; return base.Add(time.Duration(n) * time.Microsecond) }
				park := cp.healthParkLocked()
				wake := cp.healthWakeAt
				cp.health.now = time.Now
				cp.mu.Unlock()
				if park == nil {
					free++
					return
				}
				parked++
				if wake.IsZero() || wake.After(due.Add(time.Millisecond)) {
					t.Errorf("the re-try due at the pool's %d-th reading of its clock: parked, the wake %v behind that moment (zero: none) — the moment was lost", k, wake.Sub(due))
				}
			})
		}
		if parked == 0 || free == 0 {
			t.Errorf("peer %v: %d park(s) and %d way(s) out over the sweep — it must straddle the look", peer, parked, free)
		}
	}
}

// A Resume INSIDE the dead-mint pause leaves the pool empty and the minter's cache as it was: no credential stands in a
// slot for the pause to hold a hand-out beside, the hand-out goes on and finds no target — a vacant slot the minter has
// nothing for is none while the pause runs — and parks on «no slot», whose wake knows a relay's clock and a failed
// mint's pause. Nobody was woken when a mark's re-try gave a vacant slot its relay, nor at the pause's end (a review
// of 6a16db2: both relays marked, their re-tries 31 and 36 s off — the bootstrap up at the 60th second, by its own
// timer). Each row has an earlier wake of the pool's fire first: the one timer holds one moment, and the wake armed
// where the pause began is gone by then. The moment is the first at which a relay can be DIALLED: one due by its mark
// and still under its quota clock, or a refusal's bar, is passed over — woken for it, the bootstrap spent its one early
// attempt on a mint that asked VK and landed that relay to wait (the table of the same review).
func TestAPoolEmptiedInsideTheDeadMintPauseIsWokenAtAMarksReTryAndAtThePausesEnd(t *testing.T) {
	for _, w := range []struct {
		name  string
		peer  bool          // the relay due first is marked by the peer
		due   time.Duration // …and may be tried again that long behind the Resume (0: both marks half an hour off)
		held  string        // the relay due first: "" · "clock" (a session of ours ended on it at the Resume) · "bar" (a quota refusal's cooldown stands on it)
		three bool          // the call names a third relay, no slot's own and free for either: marked, due twenty seconds behind the first
	}{
		{"a re-try due 31 s behind the Resume", false, 31 * time.Second, "", false},
		{"the peer's check due 31 s behind the Resume", true, 31 * time.Second, "", false},
		{"both marks far off: the pause's end", false, 0, "", false},
		{"the relay due first under its quota clock: the other's moment", false, 31 * time.Second, "clock", false},
		{"the relay due first under a quota refusal's bar: the other's moment", false, 31 * time.Second, "bar", false},
		{"a call naming three relays: the earliest of a slot's", false, 31 * time.Second, "", true},
	} {
		inFakeTime(t, w.name, func(t *testing.T) {
			named := []string{relayA, relayB}
			if w.three {
				named = append(named, relayC)
			}
			cp, asked, _ := pausePool(t, 1, turnOverride{}, func(int) []string { return named })
			for s := 0; s < 2; s++ {
				if !cp.tryFill(s, false, 0) {
					t.Fatalf("slot %d was not filled", s)
				}
			}
			time.Sleep(32 * time.Second) // (past the minter's floor)
			var endSession func()
			if w.held == "clock" { // a session of ours on the second relay, ended at the Resume: its quota clock runs from there
				addr, creds, slot, hand, err := cp.handOut(connsPerSlot, false)
				if err != nil || addr != relayB {
					t.Fatalf("the second relay's session: on it %v, %v", addr == relayB, err)
				}
				cp.noteAllocatedAt(slot, creds, addr, time.Now(), hand)
				endSession = func() { cp.release(slot, creds, addr) }
			}
			for _, relay := range named {
				markedFarOff(cp, relay)
			}
			*asked = 0
			if _, _, _, _, err := cp.handOut(0, false); err == nil { // its re-mint asks VK, is named the same pair: the pause begins
				t.Fatalf("with both relays marked a hand-out seated")
			}
			cp.mu.Lock()
			pauseEnd := cp.deadMintUntil
			paused := cp.health.now().Before(pauseEnd)
			cp.mu.Unlock()
			if *asked != 1 || !paused {
				t.Fatalf("before the Resume: VK asked %d (want 1), the pause running %v", *asked, paused)
			}
			time.Sleep(2 * time.Second)
			if endSession != nil {
				endSession()
			}
			cp.invalidate() // a Resume inside the pause: the pool empty
			begun := time.Now()
			cp.mu.Lock()
			if w.held == "bar" {
				if cp.quotaUntil == nil {
					cp.quotaUntil = map[string]time.Time{}
				}
				cp.quotaUntil[relayB] = begun.Add(3 * time.Minute)
			}
			if w.three {
				cp.health.rec[relayC] = &relayRecord{dead: true, deadSince: begun.Add(-time.Hour), retried: begun.Add(w.due + 20*time.Second - probeBackoff(0))}
			}
			if w.due > 0 {
				if w.peer {
					delete(cp.health.rec, relayB)
					cp.health.peerFailed[relayB] = peerRelayMark{next: begun.Add(w.due)}
				} else {
					cp.health.rec[relayB] = &relayRecord{dead: true, deadSince: begun.Add(-time.Hour), retried: begun.Add(w.due - probeBackoff(0))}
				}
				cp.health.rec[relayA] = &relayRecord{dead: true, deadSince: begun.Add(-time.Hour), retried: begun.Add(w.due + 5*time.Second - probeBackoff(0))}
			}
			cp.armHealthWakeLocked(begun.Add(time.Second)) // an earlier end of something else: it fires, and the record comes down
			cp.mu.Unlock()
			time.Sleep(2 * time.Second)
			*asked = 0
			_, _, _, _, err := cp.handOut(0, false)
			var park *poolParkError
			if !errors.As(err, &park) || *asked != 0 {
				t.Fatalf("the pool empty inside the pause: %v, VK asked %d — want a park and no request", err, *asked)
			}
			select {
			case <-park.wake:
			case <-time.After(10 * time.Minute):
				t.Fatalf("never woken")
			}
			at := time.Since(begun).Round(time.Second)
			if w.due == 0 {
				if want := pauseEnd.Sub(begun).Round(time.Second); at != want {
					t.Errorf("woken %v behind the Resume, want %v — the pause's end", at, want)
				}
				return
			}
			want, on := w.due, relayB
			if w.held != "" { // the relay due first cannot be dialled yet: the other's moment, five seconds on
				want, on = w.due+5*time.Second, relayA
			}
			if at != want {
				t.Errorf("woken %v behind the Resume, want %v — the first moment a relay can be dialled again", at, want)
			}
			if addr, _, _, _, err := cp.handOut(0, false); err != nil || addr != on || *asked != 0 {
				t.Errorf("woken: %v, on the relay that can be dialled %v, VK asked %d", err, addr == on, *asked)
			}
		})
	}
}

// The same through the real bootstrap (startConnections): a Resume inside the pause, both relays marked, their re-tries
// 31 and 36 s off — conn 0 is up on the first of them at its moment, VK not asked. It was up at the 60th second, on the
// other one, by the wait's own timer (a review of 6a16db2).
func TestAStartInsideTheDeadMintPauseComesUpAtAMarksReTry(t *testing.T) {
	for _, peer := range []bool{false, true} {
		inFakeTime(t, fmt.Sprintf("the relay due first marked by the peer %v", peer), func(t *testing.T) {
			cp, asked, _ := pausePool(t, 1, turnOverride{}, func(int) []string { return []string{relayA, relayB} })
			for s := 0; s < 2; s++ {
				if !cp.tryFill(s, false, 0) {
					t.Fatalf("slot %d was not filled", s)
				}
			}
			time.Sleep(32 * time.Second)
			markedFarOff(cp, relayA)
			markedFarOff(cp, relayB)
			if _, _, _, _, err := cp.handOut(0, false); err == nil { // the pause begins
				t.Fatalf("with both relays marked a hand-out seated")
			}
			time.Sleep(2 * time.Second)
			cp.invalidate() // a Resume inside the pause
			start := time.Now()
			cp.mu.Lock()
			if peer {
				delete(cp.health.rec, relayB)
				cp.health.peerFailed[relayB] = peerRelayMark{next: start.Add(31 * time.Second)}
			} else {
				cp.health.rec[relayB] = &relayRecord{dead: true, deadSince: start.Add(-time.Hour), retried: start.Add(31*time.Second - probeBackoff(0))}
			}
			cp.health.rec[relayA] = &relayRecord{dead: true, deadSince: start.Add(-time.Hour), retried: start.Add(36*time.Second - probeBackoff(0))}
			cp.mu.Unlock()
			*asked = 0
			ctx, cancel := context.WithCancel(context.Background())
			var on string
			seen, done := bootstrapUnderTest(cp, ctx, func(p *Proxy) error {
				a, _, _, _, err := p.resolveTURNAddr(context.Background(), 0, false)
				if err == nil {
					on = a
				}
				return err
			})
			up, gaveUp := time.Duration(-1), false
			for time.Since(start) < 5*time.Minute && up < 0 && !gaveUp {
				time.Sleep(100 * time.Millisecond)
				if c := seen(); len(c) > 0 && c[len(c)-1].err == nil {
					up = c[len(c)-1].at.Sub(start).Round(time.Second)
				}
				select {
				case <-done:
					gaveUp = true
				default:
				}
			}
			cancel()
			if !gaveUp {
				<-done
			}
			if gaveUp || up != 31*time.Second || on != relayB || *asked != 0 {
				t.Errorf("the start: given up %v, conn 0 up at %v on the relay due first %v, VK asked %d — want it up there at 31s with no request", gaveUp, up, on == relayB, *asked)
			}
		})
	}
}

// While the dead-mint pause runs, a mint goes to the slot for which the minter has a relay a connection can dial NOW,
// when there is one — not to the first slot that is merely worth a mint. The pool emptied by a Resume inside the pause,
// both relays marked: the asker's own slot's relay due by its mark at the 31st second and still under its quota clock,
// the other one due at the 36th and free. Woken at the 36th — the right moment — the mint went to the own slot, first
// in the connection's order: a request to VK for the same pair, that relay landed to wait, the bootstrap's one early
// attempt spent, and the relay that could be dialled handed at the 60th second (the user's reading of the tables, a
// day behind 338927e). The controls: with no slot ready the first choice stands and its mint asks VK — which is what
// brings another pair when VK names one; and with no pause running the order is the connection's own, as ever.
func TestInsideTheDeadMintPauseAMintGoesToTheSlotWhoseRelayCanBeDialled(t *testing.T) {
	for _, w := range []struct {
		name  string
		pause bool   // the dead-mint pause runs (begun before the Resume)
		other string // the other slots' relays: "due" (their re-try 36 s behind the Resume, no clock) · "far" (marked, half an hour off) · "free" (not marked)
		calls int    // the call links, a pair each
	}{
		{"the own relay under its clock, the other due and free: the other slot", true, "due", 1},
		{"…and three other slots ready: the first of them in the connection's order", true, "due", 2},
		{"no slot ready: the first choice, and VK's new pair", true, "far", 1},
		{"no pause: the connection's own order", false, "free", 1},
	} {
		inFakeTime(t, w.name, func(t *testing.T) {
			pairs := [][]string{{relayA, relayB}, {relayE, relayF}}
			cp, asked, fetched := pausePool(t, w.calls, turnOverride{}, func(call int) []string { return pairs[call] })
			for s := 0; s < 2*w.calls; s++ {
				if !cp.tryFill(s, false, 0) {
					t.Fatalf("slot %d was not filled", s)
				}
			}
			time.Sleep(32 * time.Second)                         // (past the minter's floor)
			addr, creds, slot, hand, err := cp.handOut(0, false) // a session on the own slot's relay, ended at the Resume: its quota clock runs from there
			if err != nil || addr != relayA || slot != 0 {
				t.Fatalf("the own relay's session: slot %d, on it %v, %v", slot, addr == relayA, err)
			}
			cp.noteAllocatedAt(slot, creds, addr, time.Now(), hand)
			if w.pause {
				for _, pair := range pairs[:w.calls] {
					markedFarOff(cp, pair[0])
					markedFarOff(cp, pair[1])
				}
				*asked = 0
				if _, _, _, _, err := cp.handOut(connsPerSlot, false); err == nil { // the other slot's connection: its re-mint asks VK, is named the same pair — the pause begins
					t.Fatalf("with both relays marked a hand-out seated")
				}
				cp.mu.Lock()
				paused := cp.health.now().Before(cp.deadMintUntil)
				cp.mu.Unlock()
				if *asked < 1 || !paused {
					t.Fatalf("before the Resume: VK asked %d (want it asked), the pause running %v", *asked, paused)
				}
			}
			time.Sleep(2 * time.Second)
			cp.release(slot, creds, addr)
			cp.invalidate() // a Resume: the pool empty
			begun := time.Now()
			if w.pause {
				cp.mu.Lock()
				cp.health.rec[relayA] = &relayRecord{dead: true, deadSince: begun.Add(-time.Hour), retried: begun.Add(31*time.Second - probeBackoff(0))}
				if w.other == "due" {
					for _, relay := range []string{relayB, relayE, relayF}[:2*w.calls-1] {
						cp.health.rec[relay] = &relayRecord{dead: true, deadSince: begun.Add(-time.Hour), retried: begun.Add(36*time.Second - probeBackoff(0))}
					}
				}
				cp.mu.Unlock()
			}
			*asked, *fetched = 0, nil
			switch w.other {
			case "due":
				_, _, _, _, err := cp.handOut(0, false)
				var park *poolParkError
				if !errors.As(err, &park) {
					t.Fatalf("before either relay can be dialled: %v, want a park", err)
				}
				select {
				case <-park.wake:
				case <-time.After(10 * time.Minute):
					t.Fatalf("never woken")
				}
				if at := time.Since(begun).Round(time.Second); at != 36*time.Second {
					t.Fatalf("woken %v behind the Resume, want 36s — the first moment a relay can be dialled", at)
				}
				addr, _, _, _, err := cp.handOut(0, false)
				if err != nil || addr != relayB || *asked != 0 || !slices.Equal(*fetched, []int{1}) {
					t.Errorf("woken: %v, on the relay that can be dialled %v, VK asked %d, minted for %v — want a seat there out of a mint for the other slot, and no request", err, addr == relayB, *asked, *fetched)
				}
			case "far": // the own slot is worth a mint from the 31st second on (its relay due by its mark), none is ready: VK names another pair now
				pairs[0] = []string{relayE, relayF}
				time.Sleep(32 * time.Second)
				addr, _, _, _, err := cp.handOut(0, false)
				if err != nil || addr != relayE || *asked != 1 || !slices.Equal(*fetched, []int{0}) {
					t.Errorf("with no slot ready: %v, on the new pair's relay %v, VK asked %d, minted for %v — want the own slot minted for, VK asked once, a seat on what it names", err, addr == relayE, *asked, *fetched)
				}
			case "free": // no pause: the own slot first, though its relay is under its clock and the other slot's could be dialled
				_, _, _, _, _ = cp.handOut(0, false)
				if len(*fetched) == 0 || (*fetched)[0] != 0 {
					t.Errorf("with no pause running the first mint was for %v — want the connection's own slot first", *fetched)
				}
			}
		})
	}
}

// The same through the real bootstrap (startConnections): the pool emptied inside the pause, conn 0's own relay due
// at the 31st second and still under its quota clock, the other due at the 36th and free — conn 0 is up at the 36th
// on the one that can be dialled, VK not asked. It was up at the 60th: the early attempt the wake brought went into a
// mint for the own slot.
func TestAStartInsideTheDeadMintPauseTakesTheRelayThatCanBeDialled(t *testing.T) {
	inFakeTime(t, "the own relay under its clock, the other due and free", func(t *testing.T) {
		cp, asked, _ := pausePool(t, 1, turnOverride{}, func(int) []string { return []string{relayA, relayB} })
		for s := 0; s < 2; s++ {
			if !cp.tryFill(s, false, 0) {
				t.Fatalf("slot %d was not filled", s)
			}
		}
		time.Sleep(32 * time.Second)
		addr, creds, slot, hand, err := cp.handOut(0, false)
		if err != nil || addr != relayA {
			t.Fatalf("the own relay's session: on it %v, %v", addr == relayA, err)
		}
		cp.noteAllocatedAt(slot, creds, addr, time.Now(), hand)
		markedFarOff(cp, relayA)
		markedFarOff(cp, relayB)
		if _, _, _, _, err := cp.handOut(connsPerSlot, false); err == nil { // the pause begins
			t.Fatalf("with both relays marked a hand-out seated")
		}
		time.Sleep(2 * time.Second)
		cp.release(slot, creds, addr)
		cp.invalidate() // a Resume inside the pause
		start := time.Now()
		cp.mu.Lock()
		cp.health.rec[relayA] = &relayRecord{dead: true, deadSince: start.Add(-time.Hour), retried: start.Add(31*time.Second - probeBackoff(0))}
		cp.health.rec[relayB] = &relayRecord{dead: true, deadSince: start.Add(-time.Hour), retried: start.Add(36*time.Second - probeBackoff(0))}
		cp.mu.Unlock()
		*asked = 0
		ctx, cancel := context.WithCancel(context.Background())
		var on string
		seen, done := bootstrapUnderTest(cp, ctx, func(p *Proxy) error {
			a, _, _, _, err := p.resolveTURNAddr(context.Background(), 0, false)
			if err == nil {
				on = a
			}
			return err
		})
		up, gaveUp := time.Duration(-1), false
		for time.Since(start) < 5*time.Minute && up < 0 && !gaveUp {
			time.Sleep(100 * time.Millisecond)
			if c := seen(); len(c) > 0 && c[len(c)-1].err == nil {
				up = c[len(c)-1].at.Sub(start).Round(time.Second)
			}
			select {
			case <-done:
				gaveUp = true
			default:
			}
		}
		cancel()
		if !gaveUp {
			<-done
		}
		if gaveUp || up != 36*time.Second || on != relayB || *asked != 0 {
			t.Errorf("the start: given up %v, conn 0 up at %v on the relay that can be dialled %v, VK asked %d — want it up there at 36s with no request", gaveUp, up, on == relayB, *asked)
		}
	})
}

// The 248 small worlds, one of each kind as it was traced, through the real bootstrap (startConnections): two calls,
// a pair each; one relay marked before any allocation was made on it, its re-try some half a minute off; ten sessions
// on each of the three others, ended by the reset — those relays stand under their quota clocks. The first mint asks
// VK, is named the same pair and lands the marked relay, fresh and blocked: the pause begins, and beside it three
// slots stand vacant, each worth a mint and none ready.
//
//   - a Resume, the pause begun behind it: the scheduled attempt of the 10th second was let through to mint for a
//     vacant slot — its relay out of the cache, landed to wait — and the early one of the 30th asked the other call,
//     for the same pair; the blocked relay's re-try at the 38th found the bootstrap's one early attempt spent;
//   - the pause running, the other slots emptied one by one, their relays marked too and due at the 31st second: woken
//     then — a mark's moment, the relay still under its clock — the early attempt went into a mint that asked both
//     calls, and the blocked relay's own re-try came at the 36th.
//
// Both were up at the 60th second, by the schedule. The start now waits beside the blocked credential — no mint, no
// request — and is up at its re-try.
func TestAStartBesideABlockedCredentialIsUpAtItsReTry(t *testing.T) {
	for _, w := range []struct {
		name   string
		paused bool          // the pause runs before the reset (begun by the blocked slot's own connection); the others are emptied one by one and marked, due 33 s behind the marking
		up     time.Duration // the blocked relay's re-try, behind the start
		asked  int           // the requests to VK from the start on (they were four and two)
	}{
		{"a Resume, the pause begun behind it; the other relays under their clocks", false, 38 * time.Second, 2}, // (the first mint asks both calls)
		{"the pause running, the other slots emptied; their relays under their clocks and due by their marks first", true, 36 * time.Second, 0},
	} {
		inFakeTime(t, w.name, func(t *testing.T) {
			pairs := [][]string{{relayA, relayB}, {relayE, relayF}}
			cp, asked, _ := pausePool(t, 2, turnOverride{}, func(call int) []string { return pairs[call] })
			for s := 0; s < 4; s++ {
				if !cp.tryFill(s, false, 0) {
					t.Fatalf("slot %d not filled", s)
				}
			}
			time.Sleep(32 * time.Second) // (past the minter's floor; no allocation is ever made on the first relay)
			marked := time.Now()
			soon := func(relay string, in time.Duration) {
				cp.mu.Lock()
				cp.health.rec[relay] = &relayRecord{dead: true, deadSince: marked.Add(-time.Hour), retried: marked.Add(in - probeBackoff(0))}
				cp.mu.Unlock()
			}
			soon(relayA, 38*time.Second)
			type lease struct {
				slot  int
				creds *TURNCreds
				addr  string
			}
			var out []lease
			for conn := connsPerSlot; conn < 4*connsPerSlot; conn++ { // ten sessions on each of the three other relays
				a, c, s, h, err := cp.handOut(conn, false)
				if err != nil || s != conn/connsPerSlot {
					t.Fatalf("conn %d: slot %d, %v", conn, s, err)
				}
				cp.noteAllocatedAt(s, c, a, time.Now(), h)
				out = append(out, lease{s, c, a})
			}
			if w.paused {
				for _, relay := range []string{relayB, relayE, relayF} {
					soon(relay, 33*time.Second)
				}
				if _, _, _, _, err := cp.handOut(0, false); err == nil { // the blocked slot's own connection: its re-mint asks VK, is named the same pair — the pause begins
					t.Fatalf("the blocked slot's connection was seated")
				}
				time.Sleep(2 * time.Second)
			}
			for _, l := range out {
				cp.release(l.slot, l.creds, l.addr)
			}
			if w.paused {
				for s := 1; s < 4; s++ {
					cp.mu.Lock()
					c := cp.pool[s].creds
					cp.mu.Unlock()
					cp.invalidateEntry(s, c)
				}
			} else {
				cp.invalidate() // a Resume
			}
			start := time.Now()
			*asked = 0
			ctx, cancel := context.WithCancel(context.Background())
			var on string
			seen, done := bootstrapUnderTest(cp, ctx, func(p *Proxy) error {
				a, _, _, _, err := p.resolveTURNAddr(context.Background(), 0, false)
				if err == nil {
					on = a
				}
				return err
			})
			up, gaveUp := time.Duration(-1), false
			for time.Since(start) < 5*time.Minute && up < 0 && !gaveUp {
				time.Sleep(100 * time.Millisecond)
				if c := seen(); len(c) > 0 && c[len(c)-1].err == nil {
					up = c[len(c)-1].at.Sub(start).Round(time.Second)
				}
				select {
				case <-done:
					gaveUp = true
				default:
				}
			}
			cancel()
			if !gaveUp {
				<-done
			}
			if gaveUp || up != w.up || on != relayA || *asked != w.asked {
				t.Errorf("given up %v, up at %v, on the relay whose re-try came due %v, VK asked %d — want up at %v on it, asked %d", gaveUp, up, on == relayA, *asked, w.up, w.asked)
			}
		})
	}
}

// Beside a credential that WAITS on its relay's clock the pause's leave asks another question than beside a blocked
// one — a vacant slot WORTH a mint — and the park arms the moment that makes one worth it: a mark's re-try, though the
// relay stands under its quota clock still. LEFT so, measured (2026-12-28): put off to the moment the relay can be
// dialled, as beside a blocked credential, the tables read 282 worlds later and 22 sooner by the bootstrap — later
// than the tree before any of these leaves existed.
func TestBesideAWaitingCredentialTheParkArmsTheMarksMomentThoughTheRelaysClockRuns(t *testing.T) {
	inFakeTime(t, "", func(t *testing.T) {
		cp, asked, _ := pausePool(t, 1, turnOverride{}, func(int) []string { return []string{relayA, relayB} })
		for s := 0; s < 2; s++ {
			if !cp.tryFill(s, false, 0) {
				t.Fatalf("slot %d not filled", s)
			}
		}
		type lease struct {
			slot  int
			creds *TURNCreds
			addr  string
		}
		var out []lease
		for _, conn := range []int{0, connsPerSlot} { // a session on each relay, ended at the Resume: both under their clocks
			a, c, s, h, err := cp.handOut(conn, false)
			if err != nil || s != conn/connsPerSlot {
				t.Fatalf("conn %d: slot %d, %v", conn, s, err)
			}
			cp.noteAllocatedAt(s, c, a, time.Now(), h)
			out = append(out, lease{s, c, a})
		}
		time.Sleep(32 * time.Second) // (past the minter's floor)
		for _, l := range out {
			cp.release(l.slot, l.creds, l.addr)
		}
		markedFarOff(cp, relayA)
		cp.invalidate() // a Resume
		begun := time.Now()
		cp.mu.Lock()
		cp.health.rec[relayB] = &relayRecord{dead: true, deadSince: begun.Add(-time.Hour), retried: begun.Add(31*time.Second - probeBackoff(0))}
		cp.mu.Unlock()
		*asked = 0
		if _, _, _, _, err := cp.handOut(0, false); err == nil {
			t.Fatalf("the first hand-out behind the Resume was seated")
		}
		cp.mu.Lock()
		waiting, paused := cp.pendingLocked(0) && !cp.isFreshLocked(0), cp.health.now().Before(cp.deadMintUntil)
		clock := cp.relayQuarantineUntilLocked(relayB)
		cp.mu.Unlock()
		if *asked != 1 || !waiting || !paused || !clock.After(begun.Add(time.Minute)) {
			t.Fatalf("the world is not the one named: VK asked %d, the first relay's credential waits %v, the pause runs %v, the other relay's clock out %v behind the Resume", *asked, waiting, paused, clock.Sub(begun))
		}
		time.Sleep(time.Second)
		_, _, _, _, err := cp.handOut(0, false)
		var park *poolParkError
		if !errors.As(err, &park) {
			t.Fatalf("before the re-try is due: %v, want a park", err)
		}
		select {
		case <-park.wake:
		case <-time.After(10 * time.Minute):
			t.Fatalf("never woken")
		}
		if at := time.Since(begun).Round(time.Second); at != 31*time.Second {
			t.Errorf("woken %v behind the Resume, want 31s — the mark's re-try", at)
		}
	})
}

// With NOTHING due before the pause's end the hold beside a blocked credential kept no attempt clear and cost the
// whole pause: the blocked relay's re-try half an hour off, the three other relays under their quota clocks, and VK
// ready to name another pair. The mint of the 30th second — the minter's floor — asks VK and is named it: up at the
// 30th. Held, the start waited for the pause's end, the 118th (80 of the small worlds, one of them traced). The
// control, and the price: VK naming the same pair — up when the relays' clocks are out, the 130th second, as held,
// with four requests made for two.
func TestAStartWithNothingDueInsideThePauseStillAsksVK(t *testing.T) {
	for _, w := range []struct {
		name    string
		newPair bool
		up      time.Duration
		asked   int // the requests to VK from the start on
	}{
		{"VK names another pair from the reset on", true, 30 * time.Second, 1},
		{"VK names the same pair", false, 130 * time.Second, 4},
	} {
		inFakeTime(t, w.name, func(t *testing.T) {
			pairs := [][]string{{relayA, relayB}, {relayE, relayF}}
			cp, asked, _ := pausePool(t, 2, turnOverride{}, func(call int) []string { return pairs[call] })
			for s := 0; s < 4; s++ {
				if !cp.tryFill(s, false, 0) {
					t.Fatalf("slot %d not filled", s)
				}
			}
			time.Sleep(32 * time.Second) // (past the minter's floor; no allocation is ever made on the first relay)
			markedFarOff(cp, relayA)
			type lease struct {
				slot  int
				creds *TURNCreds
				addr  string
			}
			var out []lease
			for conn := connsPerSlot; conn < 4*connsPerSlot; conn++ { // ten sessions on each of the three other relays
				a, c, s, h, err := cp.handOut(conn, false)
				if err != nil || s != conn/connsPerSlot {
					t.Fatalf("conn %d: slot %d, %v", conn, s, err)
				}
				cp.noteAllocatedAt(s, c, a, time.Now(), h)
				out = append(out, lease{s, c, a})
			}
			if _, _, _, _, err := cp.handOut(0, false); err == nil { // the blocked slot's own connection: its re-mint is named the same pair — the pause begins
				t.Fatalf("the blocked slot's connection was seated")
			}
			time.Sleep(2 * time.Second)
			for _, l := range out {
				cp.release(l.slot, l.creds, l.addr)
			}
			for s := 1; s < 4; s++ {
				cp.mu.Lock()
				c := cp.pool[s].creds
				cp.mu.Unlock()
				cp.invalidateEntry(s, c)
			}
			if w.newPair {
				pairs[0], pairs[1] = []string{relayG, relayC}, []string{relayG, relayC}
			}
			cp.mu.Lock()
			pauseEnd := cp.deadMintUntil
			cp.mu.Unlock()
			start := time.Now()
			*asked = 0
			ctx, cancel := context.WithCancel(context.Background())
			var on string
			seen, done := bootstrapUnderTest(cp, ctx, func(p *Proxy) error {
				a, _, _, _, err := p.resolveTURNAddr(context.Background(), 0, false)
				if err == nil {
					on = a
				}
				return err
			})
			up, gaveUp := time.Duration(-1), false
			for time.Since(start) < 5*time.Minute && up < 0 && !gaveUp {
				time.Sleep(100 * time.Millisecond)
				if c := seen(); len(c) > 0 && c[len(c)-1].err == nil {
					up = c[len(c)-1].at.Sub(start).Round(time.Second)
				}
				select {
				case <-done:
					gaveUp = true
				default:
				}
			}
			cancel()
			if !gaveUp {
				<-done
			}
			if gaveUp || up != w.up || (on == relayG) != w.newPair || *asked != w.asked || !pauseEnd.After(start.Add(w.up)) == w.newPair {
				t.Errorf("given up %v, up at %v, on the new pair %v, VK asked %d; the pause ends %v behind the start — want up at %v, on the new pair %v, asked %d", gaveUp, up, on == relayG, *asked, pauseEnd.Sub(start).Round(time.Second), w.up, w.newPair, w.asked)
			}
		})
	}
}

// The user's own relay — a fixed entry without a quota, `O:0,$vkurls` — takes every connection while it answers: its
// slot standing vacant, that relay one to dial, is the first mint whoever asks. Inside the dead-mint pause the leave
// counted every fixed entry's vacant slot «ready» and the mint's target asked the minter, which knows no fixed entry:
// the hand-out was let through for the own relay and its mint went to VK's slot — its own connection and the blocked
// slot's were seated on VK's relay with the own one free (a review of fe6b831; since 444c96d). ONE answer a slot now,
// and the entry without a quota first. The controls: the own relay marked, or left unanswered — VK's relay, as before.
func TestTheOwnRelayWithoutAQuotaIsTheFirstMintWhoeverAsks(t *testing.T) {
	for _, w := range []struct {
		name   string
		conn   int
		pause  bool   // the dead-mint pause runs: VK's first relay marked, its slot's mint named the same pair
		own    string // the own relay: "free" · "marked" · "silent" (left unanswered) · "limited" (free, the list gives it VK's ten) · "cooling" (free; its slot's last mint failed)
		barred bool   // VK's other relay under a refusal's bar
		want   string
	}{
		{"inside the pause: the own slot's connection", 0, true, "free", false, relayO},
		{"inside the pause: the connection of VK's slot whose relay is marked", connsPerSlot, true, "free", false, relayO},
		{"inside the pause: the connection of VK's slot whose relay is free", 2 * connsPerSlot, true, "free", false, relayO},
		{"inside the pause: that connection, VK's relay under a refusal's bar", 2 * connsPerSlot, true, "free", true, relayO},
		{"no pause: the connection of VK's slot whose relay is free", 2 * connsPerSlot, false, "free", false, relayO},
		{"inside the pause, the entry has a quota: the connection's own slot, VK's", 2 * connsPerSlot, true, "limited", false, relayB},
		{"inside the pause, the entry has a quota: its own connection", 0, true, "limited", false, relayO},
		{"inside the pause, the own relay's slot under a failed mint's pause: VK's", 2 * connsPerSlot, true, "cooling", false, relayB},
		{"inside the pause, the own relay marked: VK's", 0, true, "marked", false, relayB},
		{"inside the pause, the own relay left unanswered: VK's", 0, true, "silent", false, relayB},
	} {
		inFakeTime(t, w.name, func(t *testing.T) {
			list := turnOverride{servers: []string{relayO + ":0", TURNServersVK}} // (setOverride reads the quota field off the entry)
			if w.own == "limited" {
				list = turnOverride{servers: []string{relayO, TURNServersVK}}
			}
			cp, asked, fetched := pausePool(t, 1, list, func(int) []string { return []string{relayA, relayB} })
			for s := 0; s < 3; s++ {
				if !cp.tryFill(s, false, 0) {
					t.Fatalf("slot %d not filled", s)
				}
			}
			time.Sleep(32 * time.Second) // (past the minter's floor)
			if w.pause {
				markedFarOff(cp, relayA)
				cp.mu.Lock()
				c := cp.pool[1].creds
				cp.mu.Unlock()
				cp.invalidateEntry(1, c)
				*asked = 0
				cp.tryFill(1, false, 0) // VK's first slot filled anew: VK asked, the same pair named — the pause begins
				cp.mu.Lock()
				paused := cp.health.now().Before(cp.deadMintUntil)
				cp.mu.Unlock()
				if *asked != 1 || !paused {
					t.Fatalf("the world is not the one named: VK asked %d, the pause runs %v", *asked, paused)
				}
			}
			cp.mu.Lock()
			switch w.own {
			case "marked":
				cp.health.rec[relayO] = &relayRecord{dead: true, deadSince: cp.health.now(), retried: cp.health.now(), retries: 6}
			case "silent":
				cp.health.rec[relayO] = &relayRecord{unanswered: 1, unansweredSince: cp.health.now(), lastStart: cp.health.now()}
			}
			if w.barred {
				if cp.quotaUntil == nil {
					cp.quotaUntil = map[string]time.Time{}
				}
				cp.quotaUntil[relayB] = time.Now().Add(10 * time.Minute)
			}
			cp.mu.Unlock()
			cp.invalidate() // a Resume: the pool empty — the pause, where it runs, outlives it
			if w.own == "cooling" {
				cp.mu.Lock()
				cp.pool[0].cooldownUntil = time.Now().Add(time.Minute)
				cp.mu.Unlock()
			}
			*asked, *fetched = 0, nil
			addr, _, _, _, err := cp.handOut(w.conn, false)
			cp.mu.Lock()
			unlimited := cp.override.unlimited(relayO)
			cp.mu.Unlock()
			if unlimited == (w.own == "limited") {
				t.Fatalf("the fixture: the own relay without a quota %v", unlimited)
			}
			if err != nil || addr != w.want || *asked != 0 {
				t.Fatalf("conn %d: seated %v, on the own relay %v, on VK's other relay %v, VK asked %d, minted for %v — want the own relay %v, no request", w.conn, err == nil, addr == relayO, addr == relayB, *asked, *fetched, w.want == relayO)
			}
			if (w.want == relayO) != slices.Equal(*fetched, []int{0}) {
				t.Errorf("minted for %v, want the own relay's slot alone", *fetched)
			}
		})
	}
}

// A credential stands blocked by a MARK — which has a re-try — or by relays left UNANSWERED, which have none: with
// nothing scheduled at all, «nothing comes due before the pause's end» is true, and a slot worth a mint is let
// through. The missing moment was read as one before the pause's end (the zero time is before everything): the
// pause running, both relays left unanswered, the first one's slot filled and the other vacant, VK ready to name
// another pair — and the hand-out held for the rest of the pause (a review of fe6b831: fifty-two seconds, where the
// trees before the hold asked at once). The control: VK naming the same pair — its answer is the evidence the
// relays' silence waited for; they are marked, and the first re-try seats the connection.
func TestWithNoReTryOnRecordASlotWorthAMintIsLetThroughInsideThePause(t *testing.T) {
	for _, newPair := range []bool{true, false} {
		inFakeTime(t, fmt.Sprintf("VK names another pair %v", newPair), func(t *testing.T) {
			pair := []string{relayA, relayB}
			cp, asked, _ := pausePool(t, 1, turnOverride{}, func(int) []string { return pair })
			for s := 0; s < 2; s++ {
				if !cp.tryFill(s, false, 0) {
					t.Fatalf("slot %d not filled", s)
				}
			}
			time.Sleep(32 * time.Second) // (past the minter's floor)
			markedFarOff(cp, relayA)
			markedFarOff(cp, relayB)
			cp.mu.Lock()
			c := cp.pool[0].creds
			cp.mu.Unlock()
			cp.invalidateEntry(0, c)
			cp.tryFill(0, false, 0) // VK asked, the same pair named — the pause begins
			time.Sleep(32 * time.Second)
			cp.mu.Lock()
			c = cp.pool[1].creds
			cp.mu.Unlock()
			cp.invalidateEntry(1, c) // the other relay's slot stands vacant
			cp.mu.Lock()
			for _, relay := range pair { // no mark any more: both relays left this path's attempts unanswered, with no verdict
				cp.health.rec[relay] = &relayRecord{unanswered: 1, unansweredSince: cp.health.now(), lastStart: cp.health.now()}
			}
			blocked := cp.isFreshLocked(0) && !cp.hasRelayLocked(0)
			_, _, due := cp.health.probe(cp.candidatesLocked(0))
			left := cp.deadMintUntil.Sub(cp.health.now())
			vacant, silent := cp.pool[1].creds == nil, len(cp.unansweredRelaysLocked())
			cp.mu.Unlock()
			if !blocked || !due.IsZero() || left < 30*time.Second || !vacant || silent != 2 {
				t.Fatalf("the world is not the one named: the first slot blocked %v, a re-try on record %v, the pause runs %v more, the other slot vacant %v, %d relays left unanswered", blocked, !due.IsZero(), left, vacant, silent)
			}
			if newPair {
				pair = []string{relayE, relayF} // VK names another pair now
			}
			*asked = 0
			begun := time.Now()
			addr, _, _, _, err := cp.handOut(0, false)
			if newPair {
				if err != nil || addr != relayE || *asked != 1 {
					t.Errorf("with nothing scheduled inside the pause: seated %v, on the new pair %v, VK asked %d — want a seat there at once, one request", err == nil, addr == relayE, *asked)
				}
				return
			}
			for err != nil && time.Since(begun) < 15*time.Minute {
				time.Sleep(time.Second)
				addr, _, _, _, err = cp.handOut(0, false)
			}
			if at := time.Since(begun).Round(time.Second); err != nil || at != time.Minute || addr != relayA || *asked != 1 { // (held to the pause's end it was the 148th second)
				t.Errorf("VK naming the same pair: seated %v, %v on, on the first relay %v, VK asked %d — want its answer to mark the relays and the first one's re-try to seat the connection a minute on, one request", err == nil, at, addr == relayA, *asked)
			}
		})
	}
}

// A marked relay's re-try is claimed for a connection that is SEATED, behind a mint as in every other hand-out. The
// pick behind a mint reserved the due re-try first and asked about the seat after: a relay due by its mark and still
// under its quota clock was claimed by a connection that parked — nobody dialled it, the claim ran out, the re-try
// was booked as failed, and when the clock was out the next one stood two minutes off.
func TestBehindAMintARetryIsClaimedOnlyForASeat(t *testing.T) {
	inFakeTime(t, "the relay under no clock: seated behind the mint, its re-try this connection's", func(t *testing.T) {
		cp, _, _ := pausePool(t, 1, turnOverride{}, func(int) []string { return []string{relayA, relayB} })
		for s := 0; s < 2; s++ {
			if !cp.tryFill(s, false, 0) {
				t.Fatalf("slot %d not filled", s)
			}
		}
		time.Sleep(32 * time.Second)
		for conn := 0; conn < connsPerSlot; conn++ {
			a, c, s, h, err := cp.handOut(conn, false)
			if err != nil || a != relayA {
				t.Fatalf("conn %d: on the first relay %v, seated %v", conn, a == relayA, err == nil)
			}
			cp.noteAllocatedAt(s, c, a, time.Now(), h)
		}
		cp.mu.Lock()
		c := cp.pool[1].creds
		cp.mu.Unlock()
		cp.invalidateEntry(1, c)
		cp.mu.Lock()
		cp.health.rec[relayB] = &relayRecord{dead: true, deadSince: time.Now().Add(-time.Hour), retried: time.Now().Add(-time.Hour)} // marked, its re-try due; no session ever ended on it
		cp.mu.Unlock()
		addr, _, _, _, err := cp.handOut(connsPerSlot, false)
		cp.mu.Lock()
		claimed := !cp.health.rec[relayB].claimedUntil.IsZero()
		cp.mu.Unlock()
		if err != nil || addr != relayB || !claimed {
			t.Errorf("seated %v, on the relay %v, its re-try claimed %v — want the seat and the claim", err == nil, addr == relayB, claimed)
		}
	})
	inFakeTime(t, "the relay under its quota clock: parked behind the mint, its re-try nobody's", func(t *testing.T) {
		cp, _, _ := pausePool(t, 1, turnOverride{}, func(int) []string { return []string{relayA, relayB} })
		for s := 0; s < 2; s++ {
			if !cp.tryFill(s, false, 0) {
				t.Fatalf("slot %d not filled", s)
			}
		}
		time.Sleep(32 * time.Second)
		for conn := 0; conn < connsPerSlot; conn++ { // the first relay's ten seats out: no seat there for anybody else
			a, c, s, h, err := cp.handOut(conn, false)
			if err != nil || a != relayA {
				t.Fatalf("conn %d: on the first relay %v, seated %v", conn, a == relayA, err == nil)
			}
			cp.noteAllocatedAt(s, c, a, time.Now(), h)
		}
		addr, creds, slot, hand, err := cp.handOut(connsPerSlot, false) // a session on the second relay, ended now: its quota clock runs
		if err != nil || addr != relayB || slot != 1 {
			t.Fatalf("the second relay's session: slot %d, on it %v, seated %v", slot, addr == relayB, err == nil)
		}
		cp.noteAllocatedAt(slot, creds, addr, time.Now(), hand)
		cp.release(slot, creds, addr)
		cp.mu.Lock()
		c := cp.pool[1].creds
		cp.mu.Unlock()
		cp.invalidateEntry(1, c) // its slot stands vacant
		begun := time.Now()
		cp.mu.Lock()
		cp.health.rec[relayB] = &relayRecord{dead: true, deadSince: begun.Add(-time.Hour), retried: begun.Add(-time.Hour)} // marked, its re-try due
		out := cp.relayQuarantineUntilLocked(relayB)
		cp.mu.Unlock()
		if !out.After(begun.Add(time.Minute)) {
			t.Fatalf("the fixture: the relay's clock is out %v on", out.Sub(begun))
		}
		_, _, _, _, err = cp.handOut(connsPerSlot, false) // mints for the vacant slot: the relay lands, due by its mark and under its clock
		var park *poolParkError
		cp.mu.Lock()
		landed := cp.pool[1].creds != nil && cp.dialNowLocked(1) == relayB
		claimed := !cp.health.rec[relayB].claimedUntil.IsZero()
		cp.mu.Unlock()
		if !errors.As(err, &park) || !landed {
			t.Fatalf("behind the mint: a park %v, the relay in its slot %v — want both", errors.As(err, &park), landed)
		}
		if claimed {
			t.Errorf("the parked connection holds the relay's re-try")
		}
		for time.Now().Before(out.Add(time.Second)) { // the connection waits its relay's clock out, asking on every wake and once a second
			select {
			case <-park.wake:
			case <-time.After(time.Second):
			}
			if addr, _, _, _, err = cp.handOut(connsPerSlot, false); err == nil {
				break
			}
			if !errors.As(err, &park) {
				t.Fatalf("waiting the clock out: no seat and no park")
			}
		}
		if at := time.Since(begun).Round(time.Second); err != nil || addr != relayB || at != out.Sub(begun).Round(time.Second) {
			t.Errorf("seated %v, on the relay %v, %v on — want its re-try dialled when its clock is out, %v on", err == nil, addr == relayB, at, out.Sub(begun).Round(time.Second))
		}
	})
}

// A start beside relays left unanswered, their re-tries then due under their quota clocks (the world traced: a mixed
// list, the own relay refused by the peer far off, VK's pair named again, the cached credentials in their last half
// hour): the mints let through inside the pause landed both relays under their clocks, each had its re-try claimed
// by an attempt that parked, and when the clocks ran out neither was due — the start was given up at its seventh
// attempt. It is up when the clocks are out.
func TestAStartIsUpWhenTheClocksOfRelaysDueByTheirMarksRunOut(t *testing.T) {
	inFakeTime(t, "", func(t *testing.T) {
		cp, _, _ := pausePool(t, 1, turnOverride{servers: []string{relayO + ":0", TURNServersVK}}, func(int) []string { return []string{relayA, relayB} })
		for s := 0; s < 3; s++ {
			if !cp.tryFill(s, false, 0) {
				t.Fatalf("slot %d not filled", s)
			}
		}
		time.Sleep(32 * time.Second)
		cp.mu.Lock()
		cp.health.peerFailed[relayO] = peerRelayMark{next: cp.health.now().Add(30 * time.Minute), retries: 6} // the own relay refused by the peer, its check half an hour off
		cp.mu.Unlock()
		type lease struct {
			slot  int
			creds *TURNCreds
			addr  string
		}
		var out []lease
		for conn := connsPerSlot; conn < 3*connsPerSlot; conn++ { // ten sessions on each of VK's relays
			a, c, s, h, err := cp.handOut(conn, false)
			if err != nil || s != conn/connsPerSlot {
				t.Fatalf("conn %d: slot %d, seated %v", conn, s, err == nil)
			}
			cp.noteAllocatedAt(s, c, a, time.Now(), h)
			out = append(out, lease{s, c, a})
		}
		cp.mu.Lock()
		for _, relay := range []string{relayA, relayB} { // …which then left this path's attempts unanswered, with no verdict
			cp.health.rec[relay] = &relayRecord{unanswered: 1, unansweredSince: cp.health.now(), lastStart: cp.health.now()}
		}
		cp.mu.Unlock()
		cookieMu.Lock()
		for id := range cookieCache {
			staleInCacheLocked(t, id)
		}
		cookieMu.Unlock()
		for _, l := range out {
			cp.release(l.slot, l.creds, l.addr)
		}
		cp.invalidate() // a Resume: the pool empty, VK's relays under their quota clocks
		start := time.Now()
		cp.mu.Lock()
		clock := cp.relayQuarantineUntilLocked(relayA)
		cp.mu.Unlock()
		ctx, cancel := context.WithCancel(context.Background())
		var on string
		seen, done := bootstrapUnderTest(cp, ctx, func(p *Proxy) error {
			a, _, _, _, err := p.resolveTURNAddr(context.Background(), 0, false)
			if err == nil {
				on = a
			}
			return err
		})
		up, gaveUp := time.Duration(-1), false
		for time.Since(start) < 6*time.Minute && up < 0 && !gaveUp {
			time.Sleep(100 * time.Millisecond)
			if c := seen(); len(c) > 0 && c[len(c)-1].err == nil {
				up = c[len(c)-1].at.Sub(start).Round(time.Second)
			}
			select {
			case <-done:
				gaveUp = true
			default:
			}
		}
		cancel()
		if !gaveUp {
			<-done
		}
		if want := clock.Sub(start).Round(time.Second); gaveUp || up != want || (on != relayA && on != relayB) {
			t.Errorf("given up %v, up at the clocks' end %v, on one of VK's relays %v — want up when their clocks are out, %v on", gaveUp, up == want, on == relayA || on == relayB, want)
		}
	})
}

// A credential that waits on its relay's clock with every relay it names MARKED has no relay to dial — whether the
// mark's re-try is due or not: the pause holds it, and a mint behind the pause may replace it. Over a UDP relay leg
// the clock runs ten minutes: the slot's relay due by its mark at the 15th second, the credential landed out of the
// cache, and VK ready to name another pair — the mint at the pause's end replaces it, asks VK and seats the start on
// the new pair. (Until the re-try's claim was taken only for a seat this held by a defect: the claim, run out, made
// the relay «not due». With the re-try intact and «due» read as a relay to dial, the start waited the clock out and
// was given up.) The control: VK naming the same pair — the asking bounded by the pause, as for any marked relay.
func TestACredentialWaitingOnAMarkedRelaysClockIsReplacedBehindThePause(t *testing.T) {
	for _, newPair := range []bool{true, false} {
		inFakeTime(t, fmt.Sprintf("VK names another pair %v", newPair), func(t *testing.T) {
			pair := []string{relayA, relayB}
			cp, asked, fetched := pausePoolOver(t, false, 1, turnOverride{}, func(int) []string { return pair })
			for s := 0; s < 2; s++ {
				if !cp.tryFill(s, false, 0) {
					t.Fatalf("slot %d not filled", s)
				}
			}
			a, c, s, h, err := cp.handOut(0, false) // a session on the first relay: its clock runs from its end
			if err != nil || a != relayA {
				t.Fatalf("the first relay's session: on it %v, seated %v", a == relayA, err == nil)
			}
			cp.noteAllocatedAt(s, c, a, time.Now(), h)
			time.Sleep(31 * time.Second)
			cp.release(s, c, a)
			time.Sleep(time.Second)
			marked := time.Now()
			soon := func(relay string, in time.Duration) {
				cp.mu.Lock()
				cp.health.rec[relay] = &relayRecord{dead: true, deadSince: marked.Add(-time.Hour), retried: marked.Add(in - probeBackoff(0))}
				cp.mu.Unlock()
			}
			soon(relayA, 20*time.Second)
			type lease struct {
				slot  int
				creds *TURNCreds
				addr  string
			}
			var out []lease
			for conn := connsPerSlot; conn < 2*connsPerSlot; conn++ { // ten sessions on the second relay
				a, c, s, h, err := cp.handOut(conn, false)
				if err != nil || s != 1 {
					t.Fatalf("conn %d: slot %d, seated %v", conn, s, err == nil)
				}
				cp.noteAllocatedAt(s, c, a, time.Now(), h)
				out = append(out, lease{s, c, a})
			}
			soon(relayB, 15*time.Second)
			if _, _, _, _, err := cp.handOut(0, false); err == nil { // the first slot's connection: its re-mint is named the same pair — the pause begins
				t.Fatalf("the first slot's connection was seated")
			}
			time.Sleep(2 * time.Second)
			for _, l := range out {
				cp.release(l.slot, l.creds, l.addr)
			}
			cp.mu.Lock()
			c = cp.pool[1].creds
			pauseEnd := cp.deadMintUntil
			cp.mu.Unlock()
			cp.invalidateEntry(1, c)
			if newPair {
				pair = []string{relayE, relayF}
			}
			start := time.Now()
			*asked, *fetched = 0, nil
			ctx, cancel := context.WithCancel(context.Background())
			var on string
			seen, done := bootstrapUnderTest(cp, ctx, func(p *Proxy) error {
				a, _, _, _, err := p.resolveTURNAddr(context.Background(), 0, false)
				if err == nil {
					on = a
				}
				return err
			})
			up, gaveUp := time.Duration(-1), false
			for time.Since(start) < 6*time.Minute && up < 0 && !gaveUp {
				time.Sleep(100 * time.Millisecond)
				if c := seen(); len(c) > 0 && c[len(c)-1].err == nil {
					up = c[len(c)-1].at.Sub(start).Round(time.Second)
				}
				select {
				case <-done:
					gaveUp = true
				default:
				}
			}
			cancel()
			if !gaveUp {
				<-done
			}
			if newPair {
				if want := pauseEnd.Sub(start).Round(time.Second); gaveUp || up != want || on != relayE || *asked != 1 {
					t.Errorf("given up %v, up at the pause's end %v, on the new pair %v, VK asked %d — want up at the pause's end, %v on, on the new pair, one request", gaveUp, up == want, on == relayE, *asked, want)
				}
				return
			}
			if !gaveUp || *asked > 2 || len(*fetched) > 6 { // (ten minutes of clocks: no seat inside a start's three and a half)
				t.Errorf("VK naming the same pair: given up %v, VK asked %d, minted %d times — want the asking bounded by the pause", gaveUp, *asked, len(*fetched))
			}
		})
	}
}

// The moment a credential that waits on a marked relay's clock can be dialled — the clock's end — is a moment the
// park knows: beside a blocked credential «nothing comes due before the pause's end» is false while such a clock
// runs out inside the pause, and no mint is let through to ask VK ahead of it. Two calls: the first relay's slot
// blocked, the second relay's credential due by its mark and under a clock that ends inside the pause, the other
// call's slots vacant with their relays under clocks that outlast it.
func TestAClockRunningOutInsideThePauseIsSomethingDue(t *testing.T) {
	inFakeTime(t, "", func(t *testing.T) {
		pairs := [][]string{{relayA, relayB}, {relayE, relayF}}
		cp, asked, fetched := pausePool(t, 2, turnOverride{}, func(call int) []string { return pairs[call] })
		for s := 0; s < 4; s++ {
			if !cp.tryFill(s, false, 0) {
				t.Fatalf("slot %d not filled", s)
			}
		}
		time.Sleep(32 * time.Second)
		session := func(conn int, relay string) { // a session of ours on the relay, ended now
			a, c, s, h, err := cp.handOut(conn, false)
			if err != nil || a != relay {
				t.Fatalf("conn %d: on its relay %v, seated %v", conn, a == relay, err == nil)
			}
			cp.noteAllocatedAt(s, c, a, time.Now(), h)
			cp.release(s, c, a)
		}
		session(connsPerSlot, relayB)
		time.Sleep(time.Minute)
		session(2*connsPerSlot, relayE)
		session(3*connsPerSlot, relayF)
		markedFarOff(cp, relayA)
		cp.mu.Lock()
		cp.health.rec[relayB] = &relayRecord{dead: true, deadSince: time.Now().Add(-time.Hour), retried: time.Now().Add(-time.Hour)} // marked, its re-try due
		cp.mu.Unlock()
		for _, s := range []int{2, 3, 1} { // the other call's slots vacant; the second relay's filled anew under its clock — VK asked, the same pair: the pause begins
			cp.mu.Lock()
			c := cp.pool[s].creds
			cp.mu.Unlock()
			cp.invalidateEntry(s, c)
		}
		cp.tryFill(1, false, 0)
		begun := time.Now()
		cp.mu.Lock()
		blocked := cp.isFreshLocked(0) && !cp.hasRelayLocked(0)
		waits := cp.waitsMarkedLocked(1)
		out, pauseEnd := cp.relayQuarantineUntilLocked(relayB), cp.deadMintUntil
		later := cp.relayQuarantineUntilLocked(relayE)
		cp.mu.Unlock()
		if !blocked || !waits || !out.After(begun.Add(40*time.Second)) || !out.Before(pauseEnd) || !later.After(pauseEnd) {
			t.Fatalf("the world is not the one named: the first slot blocked %v, the second waits on its marked relay's clock %v, that clock out %v on, the pause's end %v on, the other call's clocks out %v on", blocked, waits, out.Sub(begun), pauseEnd.Sub(begun), later.Sub(begun))
		}
		time.Sleep(31 * time.Second) // (past the minter's floor: a mint let through would ask VK)
		*asked, *fetched = 0, nil
		_, _, _, _, err := cp.handOut(0, false)
		var park *poolParkError
		if !errors.As(err, &park) || *asked != 0 || len(*fetched) != 0 {
			t.Fatalf("with a clock running out inside the pause: a park %v, VK asked %d, minted for %v — want a park and neither", errors.As(err, &park), *asked, *fetched)
		}
		select {
		case <-park.wake:
		case <-time.After(10 * time.Minute):
			t.Fatalf("never woken")
		}
		addr, _, _, _, err := cp.handOut(0, false)
		if at := time.Since(begun).Round(time.Second); err != nil || addr != relayB || at != out.Sub(begun).Round(time.Second) || *asked != 0 {
			t.Errorf("woken %v on: seated %v, on the second relay %v, VK asked %d — want its re-try dialled when its clock is out, %v on, no request", at, err == nil, addr == relayB, *asked, out.Sub(begun).Round(time.Second))
		}
	})
}

// twoRelayCache: an anonymous pool of ten connections whose every slot comes out of the cache file with ONE credential
// naming two relays, in `order` — each relay with its own history: relayA's seats last held a minute ago (nine minutes
// of its clock left over UDP), relayB never used.
func twoRelayCache(t *testing.T, order []string) *credPool {
	t.Helper()
	used := time.Now().Add(-time.Minute).Unix()
	var entries []any
	for slot := 0; slot < poolSizeForNumConns(10); slot++ {
		entries = append(entries, map[string]any{"slot": slot, "address": order[0], "addresses": order, "username": futureUser(fmt.Sprintf("two-%d", slot)), "password": "p",
			"last_used_at": used, "used_on": map[string]int64{relayA: used}})
	}
	b, err := json.Marshal(map[string]any{"version": credCacheVersion, "saved_at": time.Now().Unix(), "mode": credCacheModeAnon, "relay_leg": "udp", "creds": entries})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "creds-pool.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	down := func(bool, int) (string, *TURNCreds, error) { return "", nil, errors.New("the mint is down") }
	p := NewCredPool(context.Background(), CredPoolConfig{NumConns: 10, CachePath: path, ControlTCP: false, Fetch: down})
	t.Cleanup(func() { p.Close(); <-p.cp.saverDone })
	cp := p.cp
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if a, b := time.Until(cp.clockLocked(0, relayA)), cp.clockLocked(0, relayB); a < 8*time.Minute || !b.IsZero() || len(cp.candidatesLocked(0)) != 2 {
		t.Fatalf("the cache as loaded: relayA's clock %v left, relayB has one %v, slot 0 names %d relays — want nine minutes, none, two", a.Round(time.Second), !b.IsZero(), len(cp.candidatesLocked(0)))
	}
	return cp
}

// The relay a re-try dials is the marked candidate longest due — with none due yet the one FIRST due, with a re-try
// out the one it is out on — and the wait is judged on THAT relay's clock or bar, never on the first candidate's.
func TestTheRetrysOwnRelayIsTheOneJudged(t *testing.T) {
	mark := func(dueIn time.Duration) *relayRecord { // marked, its re-try `dueIn` off (negative: due that long)
		now := time.Now()
		return &relayRecord{dead: true, deadSince: now.Add(-2 * time.Hour), retried: now.Add(dueIn - probeBackoff(0))}
	}
	for _, c := range []struct {
		name      string
		a, b      *time.Duration // each relay's re-try (nil: not marked)
		claimA    bool
		relay     string
		due       time.Duration // the re-try's moment from now (0: now)
		waitsAB   bool          // relayA (under its clock) named first
		waitsBA   bool
		noRetries bool
	}{
		{name: "both due, relayB the longer", a: ptr(-time.Minute), b: ptr(-time.Hour), relay: relayB},
		{name: "both due, relayA the longer", a: ptr(-time.Hour), b: ptr(-time.Minute), relay: relayA, waitsAB: true, waitsBA: true},
		{name: "none due, relayB first", a: ptr(30 * time.Minute), b: ptr(31 * time.Second), relay: relayB, due: 31 * time.Second},
		{name: "none due, relayA first", a: ptr(31 * time.Second), b: ptr(30 * time.Minute), relay: relayA, due: 31 * time.Second, waitsAB: true, waitsBA: true},
		{name: "relayA due, relayB soon", a: ptr(-time.Minute), b: ptr(31 * time.Second), relay: relayA, waitsAB: true, waitsBA: true},
		{name: "a re-try out on relayA", a: ptr(-time.Minute), b: ptr(-time.Hour), claimA: true, relay: relayA, due: relayProbeClaim, waitsAB: true, waitsBA: true},
		{name: "relayB alone marked", b: ptr(-time.Minute), relay: relayB},
		{name: "relayA alone marked", a: ptr(-time.Minute), relay: relayA}, // (relayB unmarked: a relay to dial)
		{name: "nothing marked", noRetries: true},
	} {
		for _, aFirst := range []bool{true, false} {
			inFakeTime(t, fmt.Sprintf("%s, relayA first %v", c.name, aFirst), func(t *testing.T) {
				order := []string{relayA, relayB}
				if !aFirst {
					order = []string{relayB, relayA}
				}
				cp := twoRelayCache(t, order)
				cp.mu.Lock()
				defer cp.mu.Unlock()
				if c.a != nil {
					cp.health.rec[relayA] = mark(*c.a)
				}
				if c.b != nil {
					cp.health.rec[relayB] = mark(*c.b)
				}
				if c.claimA {
					cp.health.rec[relayA].claim(cp.health.now())
				}
				relay, due := cp.retryRelayLocked(0)
				var in time.Duration
				if !due.IsZero() {
					in = time.Until(due)
				}
				if relay != c.relay || in != c.due {
					t.Errorf("the re-try's relay: the one expected %v (relayA %v, relayB %v, none %v), due in %v — want due in %v", relay == c.relay, relay == relayA, relay == relayB, relay == "", in, c.due)
				}
				bothMarked := c.a != nil && c.b != nil
				want := bothMarked && (aFirst && c.waitsAB || !aFirst && c.waitsBA)
				if got := cp.waitsMarkedLocked(0); got != want {
					t.Errorf("waits on a marked relay's clock %v — want %v", got, want)
				}
			})
		}
	}
}

func ptr[T any](v T) *T { return &v }

// A park arms the moment of the re-try's OWN relay. One credential names two relays (anonymous mode; a WorkSpace
// guest's), each with its own history: relayA under its clock for nine minutes more, relayB never used; both marked,
// relayB's re-try 31 s off, the dead-mint pause running. With relayA's clock laid on relayB's re-try — the first
// candidate's, where relayA was named first — nobody was woken at the 31st second and the start came up at the
// bootstrap's own 60th (a review of b264daf; by the order of the addresses alone).
func TestTheParkArmsTheClockOfTheRelayTheRetryDials(t *testing.T) {
	for _, aFirst := range []bool{true, false} {
		inFakeTime(t, fmt.Sprintf("relayA named first %v", aFirst), func(t *testing.T) {
			order := []string{relayA, relayB}
			if !aFirst {
				order = []string{relayB, relayA}
			}
			cp := twoRelayCache(t, order)
			start := time.Now()
			cp.mu.Lock()
			cp.health.rec[relayA] = &relayRecord{dead: true, deadSince: start, retried: start, retries: 6}
			cp.health.rec[relayB] = &relayRecord{dead: true, deadSince: start.Add(-time.Hour), retried: start.Add(31*time.Second - probeBackoff(0))}
			cp.deadMintPause, cp.deadMintUntil = 2*time.Minute, start.Add(2*time.Minute) // a mint landed nothing to dial a moment ago
			cp.mu.Unlock()
			ctx, cancel := context.WithCancel(context.Background())
			var on string
			seen, done := bootstrapUnderTest(cp, ctx, func(p *Proxy) error {
				a, _, _, _, err := p.resolveTURNAddr(context.Background(), 0, false)
				if err == nil {
					on = a
				}
				return err
			})
			up, gaveUp := time.Duration(-1), false
			for time.Since(start) < 4*time.Minute && up < 0 && !gaveUp {
				time.Sleep(100 * time.Millisecond)
				if c := seen(); len(c) > 0 && c[len(c)-1].err == nil {
					up = c[len(c)-1].at.Sub(start).Round(time.Second)
				}
				select {
				case <-done:
					gaveUp = true
				default:
				}
			}
			cancel()
			if !gaveUp {
				<-done
			}
			if gaveUp || up != 31*time.Second || on != relayB {
				t.Errorf("given up %v, up %v on, on relayB %v — want up at relayB's re-try, 31 s on", gaveUp, up, on == relayB)
			}
		})
	}
}

// A quota's BAR keeps a credential as its clock does. A lease on relayA still held, a parallel attempt there refused
// (486: the account's seats on it barred for the cooldown), relayA marked; behind its re-try's moment the slot is
// invalidated and filled anew — VK names the same pair — and from then on VK is ready to name another. Over TCP the
// placement lays the relay's clock beside the bar; over UDP it lays none, and «pending» — the clock alone — read the
// credential as one with a relay to dial: no pause, no mint, and the connection was handed the old relay when the bar
// ran out, ten minutes on (a review of b264daf). The same over both legs: the pause begins at the fill, the mint at
// its end asks VK and seats the connection on the new pair.
func TestACredentialUnderAQuotasBarWithItsRelayMarkedHasNoRelayToDial(t *testing.T) {
	for _, tcp := range []bool{true, false} {
		inFakeTime(t, fmt.Sprintf("over TCP %v", tcp), func(t *testing.T) {
			pairs := [][]string{{relayA, relayB}}
			cp, asked, _ := pausePoolOver(t, tcp, 1, turnOverride{}, func(call int) []string { return pairs[call] })
			for s := 0; s < 2; s++ {
				if !cp.tryFill(s, false, 0) {
					t.Fatalf("slot %d not filled", s)
				}
			}
			time.Sleep(32 * time.Second)
			a0, c0, s0, h0, err := cp.handOut(0, false) // the old lease on relayA, held throughout
			if err != nil || a0 != relayA {
				t.Fatalf("the old lease: on relayA %v, seated %v", a0 == relayA, err == nil)
			}
			cp.noteAllocatedAt(s0, c0, a0, time.Now(), h0)
			a1, c1, s1, _, err := cp.handOut(1, false) // a parallel attempt: refused
			if err != nil || a1 != relayA {
				t.Fatalf("the parallel attempt: on relayA %v, seated %v", a1 == relayA, err == nil)
			}
			cp.markSaturated(s1, c1, a1)
			cp.release(s1, c1, a1)
			for conn := connsPerSlot; conn < 2*connsPerSlot; conn++ { // relayB's ten seats out
				a, c, s, h, err := cp.handOut(conn, false)
				if err != nil || a != relayB {
					t.Fatalf("conn %d: on relayB %v, seated %v", conn, a == relayB, err == nil)
				}
				cp.noteAllocatedAt(s, c, a, time.Now(), h)
			}
			marked := time.Now()
			cp.mu.Lock()
			cp.health.rec[relayA] = &relayRecord{dead: true, deadSince: marked.Add(-time.Hour), retried: marked.Add(20*time.Second - probeBackoff(0))}
			cp.mu.Unlock()
			time.Sleep(21 * time.Second) // the re-try is due
			cp.invalidateEntry(0, c0)
			*asked = 0
			filled := cp.tryFill(0, false, 0)
			start := time.Now()
			cp.mu.Lock()
			onA, barred := cp.dialNowLocked(0) == relayA, time.Until(cp.barredUntilLocked(0, relayA))
			pause := time.Until(cp.deadMintUntil).Round(time.Second)
			cp.mu.Unlock()
			if !filled || !onA || *asked != 1 || barred < 30*time.Second {
				t.Fatalf("the world is not the one named: filled anew %v, on relayA %v, VK asked %d, barred for %v", filled, onA, *asked, barred.Round(time.Second))
			}
			if pause != 2*time.Minute {
				t.Errorf("the pause behind the fill: %v left — want it begun, two minutes", pause)
			}
			pairs[0] = []string{relayE, relayC} // VK names another pair from here on
			*asked = 0
			seated, on := time.Duration(-1), ""
			for time.Since(start) < 12*time.Minute && seated < 0 { // a connection of that slot asks on every wake and once a second
				a, _, _, _, err := cp.handOut(2, false)
				if err == nil {
					seated, on = time.Since(start).Round(time.Second), a
					break
				}
				var park *poolParkError
				if !errors.As(err, &park) {
					time.Sleep(time.Second)
					continue
				}
				select {
				case <-park.wake:
				case <-time.After(time.Second):
				}
			}
			if seated != 2*time.Minute || on != relayE || *asked != 1 {
				t.Errorf("seated %v on, on the new pair %v, on relayA %v, VK asked %d — want the new pair at the pause's end, two minutes on, one request", seated, on == relayE, on == relayA, *asked)
			}
		})
	}
}

// The release that leaves a credential a mint may replace with NO holder is announced. Such a credential — every
// relay it names marked, VK ready to name another pair — is replaced by the mint's second pass only once nobody
// holds it, and its leases end one behind another: the first release takes the relay off its cap and wakes the
// connections that wait, which find the slot still held and sleep again; the LAST one made the slot a mint's target
// and woke nobody — a connection came back on its own timer, two to seven seconds or a dormancy of thirty to sixty
// (a phone, 2026-12-29, build 524: twenty sessions on two relays that could no longer reach the server; the pair
// the minter held was handed two seconds late, by one connection's timer). Told with the leases simply released,
// and given back — each seat counted its second more (the phone's case). And the pass's other reason the same: a
// credential the relay REFUSED (486 — benched; no seat is handed on it, so not even its first release wakes anyone).
func TestTheLastLeaseOfACredentialAMintMayReplaceIsAnnounced(t *testing.T) {
	for _, refused := range []bool{false, true} {
		for _, givenBack := range []bool{false, true} {
			inFakeTime(t, fmt.Sprintf("the relay refused %v, the leases given back %v", refused, givenBack), func(t *testing.T) {
				pair := []string{relayA, relayB}
				cp, asked, _ := pausePool(t, 1, turnOverride{}, func(int) []string { return pair })
				for s := 0; s < 2; s++ {
					if !cp.tryFill(s, false, 0) {
						t.Fatalf("slot %d not filled", s)
					}
				}
				time.Sleep(32 * time.Second)
				type lease struct {
					slot  int
					creds *TURNCreds
					addr  string
				}
				var onA []lease
				for conn := 0; conn < 2*connsPerSlot; conn++ { // ten sessions on each relay
					a, c, s, h, err := cp.handOut(conn, false)
					if err != nil {
						t.Fatalf("conn %d not seated", conn)
					}
					cp.noteAllocatedAt(s, c, a, time.Now(), h)
					if a == relayA {
						onA = append(onA, lease{s, c, a})
					}
				}
				if len(onA) != connsPerSlot {
					t.Fatalf("%d sessions on relayA — want ten", len(onA))
				}
				wakes := 2 // the relay off its cap; the slot nobody's
				if refused {
					cp.markSaturated(onA[0].slot, onA[0].creds, relayA) // relayA answers 486: its credential is benched
					wakes = 1
				} else {
					markedFarOff(cp, relayA) // relayA carries nothing any more: marked, its re-try half an hour off
				}
				pair = []string{relayE, relayF} // VK names another pair from here on
				*asked = 0
				start := time.Now()
				last := time.Second + time.Duration(len(onA)-1)*75*time.Millisecond // the last lease's end…
				if givenBack {
					last += seatCoolFor // …and the relay's second behind it
				}
				go func() {
					time.Sleep(time.Second)
					for i, l := range onA { // relayA's ten sessions end 75 ms apart
						if givenBack {
							cp.releaseGivenBack(l.slot, l.creds, l.addr, time.Now())
						} else {
							cp.release(l.slot, l.creds, l.addr)
						}
						if i < len(onA)-1 {
							time.Sleep(75 * time.Millisecond)
						}
					}
				}()
				woken, timers := 0, 0
				seated, on := time.Duration(-1), ""
				for time.Since(start) < 3*time.Minute { // a connection of that slot: it sleeps on the pool's wake, a timer of its own beside it
					a, _, _, _, err := cp.handOut(3, false)
					if err == nil {
						seated, on = time.Since(start), a
						break
					}
					var park *poolParkError
					if !errors.As(err, &park) {
						t.Fatalf("no seat and no park")
					}
					select {
					case <-park.wake:
						woken++
					case <-time.After(30 * time.Second):
						timers++
					}
				}
				if seated != last || on != relayE || woken != wakes || timers != 0 || *asked != 1 {
					t.Errorf("seated %v on (the last lease ended %v on), on the new pair %v, woken by the pool %d times, by its own timer %d, VK asked %d — want seated at the last lease's end, woken %d times, one request", seated, last, on == relayE, woken, timers, *asked, wakes)
				}
			})
		}
	}
}

// …and no other last lease is: a credential whose relay can be dialled is no mint's target when its leases end — a
// wake there sends every waiting connection to ask for nothing.
func TestTheLastLeaseOfACredentialWithARelayToDialWakesNobody(t *testing.T) {
	inFakeTime(t, "", func(t *testing.T) {
		cp, _, _ := pausePool(t, 1, turnOverride{}, func(int) []string { return []string{relayA, relayB} })
		for s := 0; s < 2; s++ {
			if !cp.tryFill(s, false, 0) {
				t.Fatalf("slot %d not filled", s)
			}
		}
		time.Sleep(32 * time.Second)
		type lease struct {
			slot  int
			creds *TURNCreds
			addr  string
		}
		var out []lease
		for conn := 0; conn < 5; conn++ { // five sessions on relayA: under its cap
			a, c, s, h, err := cp.handOut(conn, false)
			if err != nil || a != relayA {
				t.Fatalf("conn %d: on relayA %v, seated %v", conn, a == relayA, err == nil)
			}
			cp.noteAllocatedAt(s, c, a, time.Now(), h)
			out = append(out, lease{s, c, a})
		}
		wake := cp.slotAvailableChannel()
		for _, l := range out {
			cp.release(l.slot, l.creds, l.addr)
		}
		time.Sleep(time.Second)
		select {
		case <-wake:
			t.Errorf("the last lease of a credential whose relay can be dialled woke the connections that wait")
		default:
		}
	})
}

// …and only where a hand-out asked that moment would REACH the mint. A wake is not free: the bootstrap makes one
// attempt ahead of its schedule an interval for it. The dead-mint pause holds a re-mint — relayA marked, its one
// lease ending at the 31st second inside the pause, relayB's slot vacant with relayB's re-try due at the 36th: the
// release's wake brought an attempt that was refused, and none was left for the 36th — up at the 60th (a review of
// 6accf87). The attempts end at 0, 10, 30 and 36 s.
func TestALastLeaseInsideTheDeadMintPauseSpendsNoAttemptOfTheBootstraps(t *testing.T) {
	for _, givenBack := range []bool{false, true} {
		inFakeTime(t, fmt.Sprintf("the lease given back %v", givenBack), func(t *testing.T) {
			cp, asked, _ := pausePool(t, 1, turnOverride{}, func(int) []string { return []string{relayA, relayB} })
			if !cp.tryFill(0, false, 0) {
				t.Fatalf("slot 0 not filled")
			}
			time.Sleep(32 * time.Second)
			a, c, s, h, err := cp.handOut(5, false) // the one lease on relayA
			if err != nil || a != relayA {
				t.Fatalf("the lease: on relayA %v, seated %v", a == relayA, err == nil)
			}
			cp.noteAllocatedAt(s, c, a, time.Now(), h)
			start := time.Now()
			cp.mu.Lock()
			cp.health.rec[relayA] = &relayRecord{dead: true, deadSince: start.Add(-time.Hour), retried: start.Add(45*time.Second - probeBackoff(0))}
			cp.health.rec[relayB] = &relayRecord{dead: true, deadSince: start.Add(-time.Hour), retried: start.Add(36*time.Second - probeBackoff(0))}
			cp.deadMintPause, cp.deadMintUntil = 2*time.Minute, start.Add(2*time.Minute)
			vacant := cp.pool[1].creds == nil
			cp.mu.Unlock()
			if !vacant {
				t.Fatalf("relayB's slot is not vacant")
			}
			*asked = 0
			go func() {
				time.Sleep(31 * time.Second)
				if givenBack {
					cp.releaseGivenBack(s, c, a, time.Now().Add(-seatCoolFor))
				} else {
					cp.release(s, c, a)
				}
			}()
			ctx, cancel := context.WithCancel(context.Background())
			var on string
			seen, done := bootstrapUnderTest(cp, ctx, func(p *Proxy) error {
				x, _, _, _, err := p.resolveTURNAddr(context.Background(), 0, false)
				if err == nil {
					on = x
				}
				return err
			})
			up, gaveUp := false, false
			for time.Since(start) < 4*time.Minute && !up && !gaveUp {
				time.Sleep(100 * time.Millisecond)
				if cs := seen(); len(cs) > 0 && cs[len(cs)-1].err == nil {
					up = true
				}
				select {
				case <-done:
					gaveUp = true
				default:
				}
			}
			var ended []int
			for _, x := range seen() {
				ended = append(ended, int(x.at.Sub(start).Round(time.Second)/time.Second))
			}
			cancel()
			if !gaveUp {
				<-done
			}
			if !slices.Equal(ended, []int{0, 10, 30, 36}) || on != relayB || *asked != 0 {
				t.Errorf("the attempts ended at %v s, up on relayB %v, VK asked %d — want 0, 10, 30 and 36 s, relayB, no request", ended, on == relayB, *asked)
			}
		})
	}
}

// The gates, one a row: relayA marked, its ONE lease ending, relayB full, VK ready with another pair — the release
// wakes the connections that wait; and under each thing that keeps a hand-out from that mint, it wakes nobody.
func TestALastLeaseIsAnnouncedOnlyWhereAHandOutWouldReachItsMint(t *testing.T) {
	for _, c := range []struct {
		gate  string
		close func(cp *credPool, now time.Time)
	}{
		{"none", func(*credPool, time.Time) {}},
		{"a mint pause on the slot", func(cp *credPool, now time.Time) { cp.pool[0].cooldownUntil = now.Add(time.Minute) }},
		{"a fetch out for the slot", func(cp *credPool, now time.Time) { cp.pool[0].fetching = true }},
		{"the path-change pause", func(cp *credPool, now time.Time) { cp.pauseAcquireUntil = now.Add(30 * time.Second) }},
		{"the quota breaker's pause", func(cp *credPool, now time.Time) { cp.quota.pausedUntil = now.Add(time.Minute) }},
		{"the dead-mint pause", func(cp *credPool, now time.Time) {
			cp.deadMintPause, cp.deadMintUntil = 2*time.Minute, now.Add(2*time.Minute)
		}},
	} {
		inFakeTime(t, c.gate, func(t *testing.T) {
			pair := []string{relayA, relayB}
			cp, _, _ := pausePool(t, 1, turnOverride{}, func(int) []string { return pair })
			for s := 0; s < 2; s++ {
				if !cp.tryFill(s, false, 0) {
					t.Fatalf("slot %d not filled", s)
				}
			}
			time.Sleep(32 * time.Second)
			a, cr, s, h, err := cp.handOut(5, false) // the one lease on relayA
			if err != nil || a != relayA {
				t.Fatalf("the lease: on relayA %v, seated %v", a == relayA, err == nil)
			}
			cp.noteAllocatedAt(s, cr, a, time.Now(), h)
			for conn := connsPerSlot; conn < 2*connsPerSlot; conn++ { // relayB's ten seats out
				x, y, z, g, err := cp.handOut(conn, false)
				if err != nil || x != relayB {
					t.Fatalf("conn %d: on relayB %v, seated %v", conn, x == relayB, err == nil)
				}
				cp.noteAllocatedAt(z, y, x, time.Now(), g)
			}
			markedFarOff(cp, relayA)
			pair = []string{relayE, relayF}
			cp.mu.Lock()
			c.close(cp, time.Now())
			cp.mu.Unlock()
			wake := cp.slotAvailableChannel()
			cp.release(s, cr, a)
			woken := false
			select {
			case <-wake:
				woken = true
			default:
			}
			cp.mu.Lock()
			armed := cp.healthTimer != nil // (the release only LOOKS: the park it asks arms no wake of the pool's)
			cp.mu.Unlock()
			if woken != (c.gate == "none") || armed {
				t.Errorf("the connections that wait woken %v, a wake armed %v — want %v, none", woken, armed, c.gate == "none")
			}
		})
	}
}

// …nor for a slot the list switched off: it still holds a credential, names no relay, and no mint goes there (four
// slots filled, a lease out on the third, then a fixed list of two).
func TestTheLastLeaseOfASlotTheListSwitchedOffWakesNobody(t *testing.T) {
	inFakeTime(t, "", func(t *testing.T) {
		pairs := [][]string{{relayA, relayB}, {relayE, relayF}}
		cp, _, _ := pausePool(t, 2, turnOverride{}, func(call int) []string { return pairs[call] })
		for s := 0; s < 4; s++ {
			if !cp.tryFill(s, false, 0) {
				t.Fatalf("slot %d not filled", s)
			}
		}
		time.Sleep(32 * time.Second)
		a, c, s, h, err := cp.handOut(2*connsPerSlot, false) // a lease on the third slot's relay
		if err != nil || s != 2 {
			t.Fatalf("the lease: slot %d, seated %v", s, err == nil)
		}
		cp.noteAllocatedAt(s, c, a, time.Now(), h)
		cp.setOverride(turnOverride{servers: []string{relayO, relayC}})
		for i := 0; i < 2; i++ {
			cp.tryFill(i, false, 0)
		}
		for conn := 0; conn < 2*connsPerSlot; conn++ { // every seat of the list out
			x, y, z, g, err := cp.handOut(conn, false)
			if err != nil || z > 1 {
				t.Fatalf("conn %d: slot %d, seated %v", conn, z, err == nil)
			}
			cp.noteAllocatedAt(z, y, x, time.Now(), g)
		}
		cp.mu.Lock()
		off, holds := cp.configuredOffLocked(2), cp.pool[2].creds != nil
		cp.mu.Unlock()
		if !off || !holds {
			t.Fatalf("the world is not the one named: slot 2 switched off %v, holds a credential %v", off, holds)
		}
		wake := cp.slotAvailableChannel()
		cp.release(s, c, a)
		time.Sleep(time.Second)
		select {
		case <-wake:
			t.Errorf("the last lease of a slot the list switched off woke the connections that wait")
		default:
		}
	})
}

// A hand-out that would park behind its OWN mint asks the pool once more. The mint runs with the lock let go, for as
// long as VK takes — a second here. Inside that second the own relay's re-try comes due, another connection is seated
// on it, it answers, and the pool tells everyone who waits. The connection that was minting was not among them: its
// mint lands a VK relay it cannot be seated on yet — under its clock; or every seat of it still out — and it parked on
// THAT, with the wake channel of after the announcement: a seat stood free on the own relay and the connection came
// back on its own timer, thirty seconds on (the model of an outage: one connection of thirty, half a minute behind
// the rest). Not while the path-change pause runs — no seat is handed then.
//
// And so behind EVERY mint that does not seat its connection — the pool is asked in one place: a mint that lands relays
// marked by then (before it, or inside it; or refusing the peer inside it) has nothing to dial, begins the dead-mint
// pause — which stands: it holds mints, not seats — and its connection slept the thirty seconds out all the same (a
// review of 2269eb0). The credential that landed has its own tally of auth errors from there, whatever became of the
// hand-out (the seat elsewhere had left the old one standing), and the end of its relay's clock is armed whether the
// connection parks on it or sits elsewhere: one parked earlier knows nothing of what has just landed.
func TestBehindItsOwnMintAHandOutAsksThePoolOnceMore(t *testing.T) {
	const underClock, seatsOut, markedBefore, markedInside, peerInside, pauseInside = "the minted relay under its clock", "the minted relay full", "the minted relays marked before the mint",
		"the minted relays marked inside the mint", "the minted relays refusing the peer inside the mint", "the path-change pause begun inside the mint"
	for _, world := range []string{underClock, seatsOut, markedBefore, markedInside, peerInside, pauseInside} {
		inFakeTime(t, world, func(t *testing.T) {
			var cp *credPool
			pause := world == pauseInside
			marked := world == markedBefore || world == markedInside || world == peerInside
			cookieTestMode(t, callURLs(1)...)
			asked := 0
			standInForVK(func(ctx context.Context, linkID, _ string) (*TURNCreds, error) {
				asked++
				if asked > 1 { // (the fixture's own fills answer at once)
					time.Sleep(time.Second) // VK's answer takes a second
					switch world {
					case pauseInside:
						cp.mu.Lock()
						cp.pauseAcquireUntil = time.Now().Add(20 * time.Second) // a path change, inside the mint
						cp.mu.Unlock()
					case markedInside:
						markedFarOff(cp, relayA)
						markedFarOff(cp, relayB)
					case peerInside:
						cp.mu.Lock()
						cp.markPeerFailedLocked(relayA)
						cp.markPeerFailedLocked(relayB)
						cp.mu.Unlock()
					}
				}
				return &TURNCreds{Username: futureUser(fmt.Sprintf("%s-%d", linkID, asked)), Password: "p", Address: relayA, Addresses: []string{relayA, relayB}}, nil
			})
			cp = newCredPool(context.Background(), 3, 2*time.Minute, "", func(_ bool, slot int) (string, *TURNCreds, error) {
				mctx, done := context.WithTimeout(context.Background(), cookieMintTime)
				defer done()
				c, err := cookieCredForSlot(mctx, slot, cp.overrideServers(), cp.heldRelaysExcept(slot), cp.quarantinedRelays(), cp.unansweredRelays())
				if err != nil {
					return "", nil, fmt.Errorf("mint: %w", err)
				}
				return c.Address, c, nil
			}, withControlTCP(true))
			cp.setOverride(turnOverride{servers: []string{relayO + ":0", TURNServersVK}})
			cp.setColdStartTarget(30)
			for s := 0; s < 3; s++ {
				if !cp.tryFill(s, false, 0) {
					t.Fatalf("slot %d not filled", s)
				}
			}
			time.Sleep(32 * time.Second)
			markedFarOff(cp, relayO) // (the own relay takes every connection while it answers: out of the way for the fixture's sessions)
			full := world == seatsOut
			for s := 1; s <= 2; s++ {
				sessions := 1 // a session on each VK relay, ended now: its clock runs
				if full {
					sessions = connsPerSlot // …or ten, and they stay
				}
				var c *TURNCreds
				for i := 0; i < sessions; i++ {
					a, cr, slot, h, err := cp.handOut(s*connsPerSlot+i, false)
					if err != nil || slot != s {
						t.Fatalf("slot %d: conn %d handed slot %d, seated %v", s, s*connsPerSlot+i, slot, err == nil)
					}
					cp.noteAllocatedAt(slot, cr, a, time.Now(), h)
					if !full {
						cp.release(slot, cr, a)
					}
					c = cr
				}
				if s == 1 || !full {
					cp.invalidateEntry(s, c) // the slot vacant: the next ask for it goes to a mint
				}
			}
			cookieMu.Lock()
			for id := range cookieCache { // …and the minter's cached credential in its last half hour: that mint asks VK
				staleInCacheLocked(t, id)
			}
			cookieMu.Unlock()
			if world == markedBefore {
				markedFarOff(cp, relayA)
				markedFarOff(cp, relayB)
			}
			start := time.Now()
			cp.mu.Lock()
			cp.health.rec[relayO] = &relayRecord{dead: true, deadSince: start.Add(-time.Hour), retried: start.Add(500*time.Millisecond - probeBackoff(0))} // the own relay's re-try due in half a second
			cp.mu.Unlock()
			cp.recordAuthError(1) // the credential that stood in the slot the mint is for drew an auth error
			before := asked
			type seat struct {
				at time.Duration
				on string
			}
			ask := func(conn int, wait time.Duration) seat {
				time.Sleep(wait)
				for time.Since(start) < 3*time.Minute {
					a, c, s, h, err := cp.handOut(conn, false)
					if err == nil {
						cp.noteAllocatedAt(s, c, a, time.Now(), h) // the relay answers
						return seat{time.Since(start).Round(100 * time.Millisecond), a}
					}
					var park *poolParkError
					if !errors.As(err, &park) {
						t.Errorf("conn %d: no seat and no park", conn)
						return seat{-1, ""}
					}
					select {
					case <-park.wake:
					case <-time.After(30 * time.Second): // its own timer
					}
				}
				return seat{-1, ""}
			}
			minting, other := make(chan seat, 1), make(chan seat, 1)
			go func() { minting <- ask(connsPerSlot+5, 0) }()     // its own slot vacant: the ask goes into a mint at once
			go func() { other <- ask(0, 600*time.Millisecond) }() // the own relay's connection, asking as the re-try comes due
			x, y := <-minting, <-other
			if y.at != 600*time.Millisecond || y.on != relayO || asked-before != 1 {
				t.Fatalf("the world is not the one named: the other connection seated %v on, on the own relay %v, VK asked %d", y.at, y.on == relayO, asked-before)
			}
			want := time.Second // the moment its mint is back
			if pause {
				want = 31 * time.Second // …its own timer: nothing is handed inside the pause (and nothing announces this fixture's)
			}
			if x.at != want || x.on != relayO {
				t.Errorf("the connection that was minting: seated %v on, on the own relay %v — want %v on, on the own relay", x.at, x.on == relayO, want)
			}
			cp.mu.Lock()
			defer cp.mu.Unlock()
			if landed := cp.pool[1].creds != nil; !landed || cp.authErrorCount(1) != 0 {
				t.Errorf("the minted credential landed in its slot %v; the slot's tally of auth errors %d — want 0: the credential is a new one", landed, cp.authErrorCount(1))
			}
			if paused := cp.health.now().Before(cp.deadMintUntil); paused != marked {
				t.Errorf("the dead-mint pause runs %v — want %v (a mint that landed nothing to dial begins it, seat or no seat)", paused, marked)
			}
			if world == underClock {
				end := cp.barredUntilLocked(1, cp.dialNowLocked(1))
				if left := end.Sub(start); left < time.Minute || cp.healthWakeAt.IsZero() || cp.healthWakeAt.After(end) {
					t.Errorf("the minted relay's clock ends %v on; a wake on record %v, later than that end %v — want one for the clock's end though the connection sits elsewhere", left.Round(time.Second), !cp.healthWakeAt.IsZero(), cp.healthWakeAt.After(end))
				}
			}
		})
	}
}

// The last lease of a credential a mint may replace is announced whichever of its relays that lease was on. A
// credential that names two relays (anonymous mode, a WorkSpace guest) has its seats on each; the relay refused on
// one (486 — the credential benched THERE), and the mint's second pass replaces it for a connection whose cursor
// stands on that relay, once nobody holds it. The release asked the pass's question of the relay ITS lease was on:
// the last lease ending on the other relay woke nobody, and the waiter came back on its own timer, thirty seconds on
// (a review of f95965c). Either relay refused, the last lease on either; the cursors moved by assignment, and — one
// row — by their own writer, a dial that went unanswered. The control: no relay refused — a last lease is no news.
func TestTheLastLeaseIsAnnouncedWhicheverRelayOfTheCredentialItWasOn(t *testing.T) {
	other := map[string]string{relayA: relayB, relayB: relayA}
	for _, c := range []struct {
		refused, lastOn string
		written         bool
	}{{relayA, relayA, false}, {relayA, relayB, false}, {relayB, relayA, false}, {relayB, relayB, false}, {relayA, relayB, true}, {"", relayB, false}} {
		inFakeTime(t, fmt.Sprintf("relayA refused %v, relayB refused %v, the last lease on relayA %v, the cursor moved by its writer %v", c.refused == relayA, c.refused == relayB, c.lastOn == relayA, c.written), func(t *testing.T) {
			pair := []string{relayA, relayB}
			mints := 0
			var cp *credPool
			cp = newCredPool(context.Background(), 2, 2*time.Minute, "", func(bool, int) (string, *TURNCreds, error) {
				mints++
				p := slices.Clone(pair)
				return p[0], &TURNCreds{Username: futureUser(fmt.Sprintf("anon-%d", mints)), Password: "p", Address: p[0], Addresses: p}, nil
			}, withControlTCP(true))
			if cp.mode != credCacheModeAnon {
				t.Fatalf("the pool's mode is %q — want the anonymous one", cp.mode)
			}
			cp.setColdStartTarget(2 * connsPerSlot)
			for s := 0; s < 2; s++ {
				if !cp.tryFill(s, false, 0) {
					t.Fatalf("slot %d not filled", s)
				}
			}
			type lease struct {
				slot  int
				creds *TURNCreds
				addr  string
			}
			seatOn := func(conn int, relay string) lease { // conn's cursor on relay — the second of the two: moved — and a session there
				if relay == relayB {
					if c.written {
						a, cr, s, h, err := cp.handOut(conn, false)
						if err != nil || a != relayA {
							t.Fatalf("conn %d: its first dial seated %v, on relayA %v", conn, err == nil, a == relayA)
						}
						cp.noteRelayUnanswered(conn, s, cr, a, time.Now()) // h: the hand-out's stamp is the latest, none named
						_ = h
						cp.release(s, cr, a)
					} else {
						cp.mu.Lock()
						cp.cursor[conn] = 1
						cp.mu.Unlock()
					}
				}
				a, cr, s, h, err := cp.handOut(conn, false)
				if err != nil || a != relay {
					t.Fatalf("conn %d: seated %v, on the relay wanted %v", conn, err == nil, a == relay)
				}
				cp.noteAllocatedAt(s, cr, a, time.Now(), h)
				return lease{s, cr, a}
			}
			waits := c.refused // the waiter's relay: the one refused
			if waits == "" {
				waits = relayA
			}
			for conn := connsPerSlot; conn < 2*connsPerSlot; conn++ { // the other slot: its ten seats on the waiter's relay out
				if l := seatOn(conn, waits); l.slot != 1 {
					t.Fatalf("conn %d: handed slot %d — want slot 1", conn, l.slot)
				}
			}
			order := []lease{seatOn(1, c.lastOn), seatOn(2, other[c.lastOn]), seatOn(3, c.lastOn)} // slot 0: sessions on both relays, the last to end on c.lastOn
			for _, l := range order {
				if l.slot != 0 {
					t.Fatalf("the world is not the one named: a session of slot 0's on slot %d", l.slot)
				}
			}
			slices.Reverse(order)
			if c.refused != "" {
				cp.markSaturated(0, order[0].creds, c.refused) // the relay answers 486 on slot 0's credential: benched there
			}
			pair = []string{relayE, relayF} // VK names another pair from here on
			mints = 0
			start := time.Now()
			last := time.Second + time.Duration(len(order)-1)*75*time.Millisecond
			go func() {
				time.Sleep(time.Second)
				for i, l := range order { // slot 0's sessions end 75 ms apart
					cp.release(l.slot, l.creds, l.addr)
					if i < len(order)-1 {
						time.Sleep(75 * time.Millisecond)
					}
				}
			}()
			if c.refused == "" { // the control: nothing refused — nobody is told of the last lease
				wake := cp.slotAvailableChannel()
				time.Sleep(2 * time.Second)
				select {
				case <-wake:
					t.Errorf("the last lease of a credential no relay refused woke the connections that wait")
				default:
				}
				return
			}
			if waits == relayB {
				cp.mu.Lock()
				cp.cursor[0] = 1
				cp.mu.Unlock()
			}
			woken, timers := 0, 0
			seated, on := time.Duration(-1), ""
			for time.Since(start) < 3*time.Minute { // the waiter: its cursor on the relay refused, asleep on the pool's wake, a timer of its own beside it
				a, _, _, _, err := cp.handOut(0, false)
				if err == nil {
					seated, on = time.Since(start), a
					break
				}
				var park *poolParkError
				if !errors.As(err, &park) {
					t.Fatalf("no seat and no park")
				}
				select {
				case <-park.wake:
					woken++
				case <-time.After(30 * time.Second):
					timers++
				}
			}
			if seated != last || !slices.Contains(pair, on) || woken != 1 || timers != 0 || mints != 1 { // (on the new pair's relay its cursor names)
				t.Errorf("seated %v on (the last lease ended %v on), on the new pair %v, woken by the pool %d times, by its own timer %d, minted %d — want seated at the last lease's end, woken once, one mint", seated, last, slices.Contains(pair, on), woken, timers, mints)
			}
		})
	}
}

// slowCookiePool: cookie mode over the real minter, one call naming relayA and relayB, two slots, TCP. Once *slow is
// set VK takes a second to answer — `inside` runs 0.6 s into it — and fails where *fail says so.
func slowCookiePool(t *testing.T, slow, fail *bool, inside func()) *credPool {
	t.Helper()
	var cp *credPool
	cookieTestMode(t, callURLs(1)...)
	asked := 0
	standInForVK(func(ctx context.Context, linkID, _ string) (*TURNCreds, error) {
		asked++
		if *slow {
			time.Sleep(600 * time.Millisecond)
			inside()
			time.Sleep(400 * time.Millisecond)
			if *fail {
				return nil, errors.New("VK is down")
			}
		}
		return &TURNCreds{Username: futureUser(fmt.Sprintf("%s-%d", linkID, asked)), Password: "p", Address: relayA, Addresses: []string{relayA, relayB}}, nil
	})
	cp = newCredPool(context.Background(), 2, 2*time.Minute, "", func(_ bool, slot int) (string, *TURNCreds, error) {
		mctx, done := context.WithTimeout(context.Background(), cookieMintTime)
		defer done()
		c, err := cookieCredForSlot(mctx, slot, cp.overrideServers(), cp.heldRelaysExcept(slot), cp.quarantinedRelays(), cp.unansweredRelays())
		if err != nil {
			return "", nil, fmt.Errorf("mint: %w", err)
		}
		return c.Address, c, nil
	}, withControlTCP(true))
	cp.setColdStartTarget(2 * connsPerSlot)
	for s := 0; s < 2; s++ {
		if !cp.tryFill(s, false, 0) {
			t.Fatalf("slot %d not filled", s)
		}
	}
	time.Sleep(32 * time.Second)
	return cp
}

// seatedWhen: conn asks `wait` behind start and sleeps on the pool's wake between its asks, a timer of thirty seconds
// of its own beside it; the relay answers. When it is seated, and on which relay (-1: not in three minutes).
func seatedWhen(cp *credPool, start time.Time, conn int, wait time.Duration) (at time.Duration, on string) {
	time.Sleep(wait)
	for time.Since(start) < 3*time.Minute {
		a, c, s, h, err := cp.handOut(conn, false)
		if err == nil {
			cp.noteAllocatedAt(s, c, a, time.Now(), h)
			return time.Since(start).Round(100 * time.Millisecond), a
		}
		wake := cp.slotAvailableChannel()
		var park *poolParkError
		if errors.As(err, &park) {
			wake = park.wake
		}
		select {
		case <-wake:
		case <-time.After(30 * time.Second):
		}
	}
	return -1, ""
}

// A hand-out that is seated ELSEWHERE behind its own mint still arms what it would have armed had it seated nobody.
// The end of a hand-out arms the pool's wake for the nearest pending clock only where the hand-out parks; one that
// lands a credential and is then seated on another slot is no park — and the connection parked BEFORE that mint
// armed the ends there were then. relayA marked, its re-try due at 3 s, its quota clock out at 5 s; relayB's re-try
// due at 0.6 s, one seat left on it. Connection 0 mints for a second, connection 2 parks at 0.1 s; the mint lands
// relayA — nothing to dial — and connection 0 takes relayB's last seat. Connection 2 then sat its own timer out,
// 30.1 s, with the one wake on record at the dead-mint pause's end, two minutes off (a review of 544efc1; before the
// look at the pool reached that park both were seated at the fifth second).
func TestAConnectionParkedBeforeAMintIsWokenAtTheMintedRelaysClockEnd(t *testing.T) {
	inFakeTime(t, "", func(t *testing.T) {
		slow, fail := false, false
		cp := slowCookiePool(t, &slow, &fail, func() {})
		a, c, s, h, err := cp.handOut(0, false) // relayA: a session, ended — its quota clock runs; its slot vacant
		if err != nil || s != 0 || a != relayA {
			t.Fatalf("conn 0: seated %v, slot %d, on relayA %v", err == nil, s, a == relayA)
		}
		cp.noteAllocatedAt(s, c, a, time.Now(), h)
		cp.release(s, c, a)
		cp.invalidateEntry(s, c)
		for conn := connsPerSlot; conn < 2*connsPerSlot-1; conn++ { // relayB: nine seats out, one left
			a, c, s, h, err := cp.handOut(conn, false)
			if err != nil || s != 1 || a != relayB {
				t.Fatalf("conn %d: seated %v, slot %d, on relayB %v", conn, err == nil, s, a == relayB)
			}
			cp.noteAllocatedAt(s, c, a, time.Now(), h)
		}
		cp.mu.Lock()
		left := time.Until(cp.relayQuarantineUntilLocked(relayA))
		cp.mu.Unlock()
		time.Sleep(left - 5*time.Second) // five seconds of relayA's quota clock left
		cookieMu.Lock()
		for id := range cookieCache { // the minter's cached credential in its last half hour: the mint asks VK
			staleInCacheLocked(t, id)
		}
		cookieMu.Unlock()
		start := time.Now()
		cp.mu.Lock()
		cp.health.rec[relayA] = &relayRecord{dead: true, deadSince: start.Add(-time.Hour), retried: start.Add(3*time.Second - probeBackoff(0))}
		cp.health.rec[relayB] = &relayRecord{dead: true, deadSince: start.Add(-time.Hour), retried: start.Add(600*time.Millisecond - probeBackoff(0))}
		clock := time.Until(cp.relayQuarantineUntilLocked(relayA)).Round(time.Second)
		cp.mu.Unlock()
		if clock != 5*time.Second {
			t.Fatalf("the world is not the one named: relayA's quota clock has %v left", clock)
		}
		slow = true
		type seat struct {
			at time.Duration
			on string
		}
		minting, parked := make(chan seat, 1), make(chan seat, 1)
		go func() { at, on := seatedWhen(cp, start, 0, 0); minting <- seat{at, on} }()
		go func() { at, on := seatedWhen(cp, start, 2, 100*time.Millisecond); parked <- seat{at, on} }()
		x, y := <-minting, <-parked
		if x.at != time.Second || x.on != relayB {
			t.Fatalf("the world is not the one named: the minting connection seated %v on, on relayB %v — want relayB's last seat when its mint is back", x.at, x.on == relayB)
		}
		if y.at != 5*time.Second || y.on != relayA {
			t.Errorf("the connection parked before the mint: seated %v on, on relayA %v — want relayA when its clock is out, 5 s on", y.at, y.on == relayA)
		}
	})
}

// No seat is handed inside a path-change pause that BEGAN during the fetch. The pause is handOut's first gate — and
// the fetch behind it runs with the lock let go, a second here: a path change 0.6 s in (the pool's own writer, five
// seconds — what iOS's step through its own TUN between two interfaces sets) found the gate long passed, and the
// hand-out seated its connection 0.4 s into the pause: on the credential it had minted; on the slot beside, where the
// fetch failed; and there too where the slot had changed hands meanwhile (a review of 544efc1). Asked again behind the
// fetch: the connection parks — or takes its mint's failure — and is seated when the pause's own timer wakes it; a
// credential that landed stays.
func TestNoSeatIsHandedInsideAPathChangePauseBegunDuringAFetch(t *testing.T) {
	const minted, failed, changedHands = "the mint lands a credential that can be dialled", "the fetch fails, a seat free on the slot beside", "the slot changes hands, a seat free on the slot beside"
	for _, world := range []string{minted, failed, changedHands} {
		for _, change := range []bool{true, false} {
			inFakeTime(t, fmt.Sprintf("%s; a path change inside the fetch %v", world, change), func(t *testing.T) {
				slow, fail := false, false
				var cp *credPool
				var beside func()
				cp = slowCookiePool(t, &slow, &fail, func() {
					if change {
						cp.ExtendPauseAcquireForTransition(5 * time.Second)
					}
					if world != minted {
						beside() // a seat of the slot beside comes free inside the fetch
					}
					if world == changedHands {
						cp.mu.Lock()
						cp.pool[0] = credPoolEntry{gen: cp.pool[0].gen + 1}
						cp.mu.Unlock()
					}
				})
				for conn := connsPerSlot; conn < 2*connsPerSlot; conn++ { // the slot beside (relayB): its ten seats out
					a, c, s, h, err := cp.handOut(conn, false)
					if err != nil || s != 1 || a != relayB {
						t.Fatalf("conn %d: seated %v, slot %d, on relayB %v", conn, err == nil, s, a == relayB)
					}
					cp.noteAllocatedAt(s, c, a, time.Now(), h)
					beside = func() { cp.release(s, c, a) }
				}
				cp.mu.Lock()
				old := cp.pool[0].creds
				cp.mu.Unlock()
				cp.invalidateEntry(0, old) // relayA's slot vacant, no clock on relayA: the ask for it goes to a mint
				cookieMu.Lock()
				for id := range cookieCache {
					staleInCacheLocked(t, id)
				}
				cookieMu.Unlock()
				fail = world == failed
				start := time.Now()
				slow = true
				at, on := seatedWhen(cp, start, 0, 0)
				want, relay := time.Second, relayA // the moment the fetch is back
				if change {
					want = 5600 * time.Millisecond // …the pause's end
				}
				if world != minted {
					relay = relayB
				}
				if at != want || on != relay {
					t.Errorf("seated %v on, on the relay expected %v — want %v on", at, on == relay, want)
				}
				cp.mu.Lock()
				kept := cp.pool[0].creds != nil
				cp.mu.Unlock()
				if kept != (world == minted) {
					t.Errorf("relayA's slot holds a credential %v — want %v (a credential that landed stays, pause or no pause)", kept, world == minted)
				}
			})
		}
	}
}
