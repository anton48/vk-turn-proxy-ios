// SPDX-License-Identifier: GPL-3.0-only

package proxy

import (
	"context"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// 2026-12-23, the user's night on BUILD 522 (Dec 23 §1257): cookie mode, forty
// connections on four slots of ten, each slot ONE relay. A connection the wake
// probe had ended was handed its relay again 0.18 s behind the phone's sleep();
// the process did not run for 27.7 s; at the thaw the dial was reported timed
// out «after 28 s». That one silent failure opened a streak on the relay. A
// streak ends only inside relayHealth.answered — an accepted Allocate
// somewhere, or VK's API answering — and a quiet night has neither: the slot
// had no candidate for 2 h 12 min, with nine connections running on that very
// relay, until the credentials' renewal asked VK.
//
// Two silences are not the relay's (noteRelayFailureSeen): one the process
// slept through, and one beside the relay's own voice on a session it already
// carries. And an open streak ends when the relay is heard on such a session
// (settleHeardStreaksLocked, at every hand-out).

// asleepPool: a cookie-mode pool of one slot per relay, and a clock of what
// each connection last heard that the test sets.
func asleepPool(t *testing.T, relays ...string) (*credPool, *time.Time, map[int]time.Time) {
	t.Helper()
	cp, clock := peerHandshakePool(t, true, relays...)
	heard := map[int]time.Time{}
	cp.heardAt = func(conn int) int64 {
		if at, ok := heard[conn]; ok {
			return at.UnixNano()
		}
		return 0
	}
	return cp, clock, heard
}

// establish seats conn on the slot of relay and has its peer handshake succeed
// there — a session the pool knows to be up on that relay.
func establish(t *testing.T, cp *credPool, clock *time.Time, conn int, relay string) (int, *TURNCreds) {
	t.Helper()
	addr, creds, slot := mustGet(t, cp, conn)
	if addr != relay {
		t.Fatalf("conn %d was handed %s, want %s", conn, addr, relay)
	}
	cp.notePeerHandshakeResult(context.Background(), conn, cp.handStampOf(conn), relay,
		handshakeObservation{started: clock.Add(-2 * time.Second), ended: clock.Add(-time.Second)}, nil, nil)
	return slot, creds
}

func slotReady(cp *credPool, slot int) bool {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return cp.hasRelayLocked(slot)
}

func streakOpen(cp *credPool, relay string) bool {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	_, open := cp.health.openStreak(relay)
	return open
}

// A timeout the process slept through is no verdict: no streak, the cursor
// where it was, nothing «left unanswered» — the same relay is handed again.
// Awake, the same timeout opens the streak (the night's state); and the
// path's own answer is noted whoever slept.
func TestASilenceTheProcessSleptThroughIsNoVerdictOnTheRelay(t *testing.T) {
	for _, c := range []struct {
		what           string
		silent, asleep bool
		streak         bool
	}{
		{"a timeout, the process asleep inside the attempt", true, true, false},
		{"the same timeout, awake", true, false, true},
		{"the path's own answer, asleep or not", false, true, true},
	} {
		t.Run(c.what, func(t *testing.T) {
			cp, clock, _ := asleepPool(t, relayA)
			_, creds, slot := mustGet(t, cp, 0)
			gen := cp.handStampOf(0)
			cp.release(slot, creds, "")
			cp.mu.Lock()
			cursor := cp.cursor[0]
			cp.mu.Unlock()
			*clock = clock.Add(28 * time.Second)
			cp.noteRelayFailureSeen(0, slot, creds, relayA, clock.Add(-28*time.Second), c.silent, gen, c.asleep)
			if got := streakOpen(cp, relayA); got != c.streak {
				t.Fatalf("a streak open on the relay: %v, want %v", got, c.streak)
			}
			if got := slotReady(cp, slot); got == c.streak {
				t.Errorf("the slot has a relay to dial: %v, want %v", got, !c.streak)
			}
			cp.mu.Lock()
			moved := cp.cursor[0] != cursor
			cp.mu.Unlock()
			_, missed := cp.relayLeftUnanswered(0)
			if moved != c.streak || missed != c.streak {
				t.Errorf("the cursor moved: %v, the hand-out left unanswered: %v — want both %v", moved, missed, c.streak)
			}
			if !c.streak {
				if addr, _, _, err := cp.get(0, false); err != nil || addr != relayA {
					t.Errorf("the next ask was handed %q (%v), want the same relay again", addr, err)
				}
			}
		})
	}
}

// The night's shape at the pool, and its end: a slot of ONE relay, a session
// up on it, another connection's re-dial timing out awake with nobody heard —
// the streak opens and the slot has no candidate (as before). Then the session
// on that relay hears something: the next ask is handed the relay. What does
// not end it: something heard BEFORE the failure, a session on another relay,
// a connection that has since been handed out again, no clock of what is heard.
func TestARelayHeardOnASessionItCarriesIsACandidateAgain(t *testing.T) {
	for _, c := range []struct {
		what string
		back bool
	}{
		{"its session hears something behind the failure", true},
		{"nothing is heard", false},
		{"what was heard is older than the failure", false},
		{"what was heard is exactly as old as the failure", false},
		{"only a session on another relay hears", false},
		{"the connection that hears has been handed out anew", false},
		{"the pool has no clock of what is heard", false},
	} {
		t.Run(c.what, func(t *testing.T) {
			cp, clock, heard := asleepPool(t, relayA, relayB)
			slotA, credsA := establish(t, cp, clock, 0, relayA)
			cp.mu.Lock()
			cp.cursor[11], cp.cursor[12] = 0, 0
			cp.mu.Unlock()
			// Connection 11 lives on slot 1 — relay B — and is up there.
			if c.what == "only a session on another relay hears" {
				establish(t, cp, clock, 11, relayB)
			}
			// Connection 1's re-dial on A: begun 10 s ago, timed out now, awake.
			_, creds1, slot1 := mustGet(t, cp, 1)
			if slot1 != slotA {
				t.Fatalf("conn 1 was seated on slot %d, want slot %d (relay A's)", slot1, slotA)
			}
			gen1 := cp.handStampOf(1)
			cp.release(slot1, creds1, "")
			heard[0] = clock.Add(-30 * time.Second) // long before the attempt
			*clock = clock.Add(10 * time.Second)
			failedAt := *clock
			cp.noteRelayFailureSeen(1, slot1, creds1, relayA, failedAt.Add(-10*time.Second), true, gen1, false)
			if !streakOpen(cp, relayA) || slotReady(cp, slotA) {
				t.Fatal("the fixture: an awake timeout with nobody heard did not open a streak that leaves the slot without a relay")
			}
			*clock = clock.Add(3 * time.Second)
			switch c.what {
			case "its session hears something behind the failure":
				heard[0] = failedAt.Add(time.Second)
			case "what was heard is older than the failure":
				heard[0] = failedAt.Add(-time.Second)
			case "what was heard is exactly as old as the failure":
				heard[0] = failedAt
			case "only a session on another relay hears":
				heard[11] = failedAt.Add(time.Second)
			case "the connection that hears has been handed out anew":
				heard[0] = failedAt.Add(time.Second)
				cp.release(slotA, credsA, "")
				cp.mu.Lock()
				cp.handStamp[0]++ // conn 0's session of that handshake is over: its index names another hand-out
				cp.mu.Unlock()
			case "the pool has no clock of what is heard":
				heard[0] = failedAt.Add(time.Second)
				cp.heardAt = nil
			}
			addr, _, _, err := cp.get(1, false)
			if got := err == nil && addr == relayA; got != c.back {
				t.Fatalf("the next ask was handed %q (%v); handed relay A: %v, want %v", addr, err, got, c.back)
			}
			if got := streakOpen(cp, relayA); got == c.back {
				t.Errorf("the streak still open: %v, want %v", got, !c.back)
			}
		})
	}
}

// A MARK is not the streak: a relay marked unreachable stays marked whatever
// is heard on a session — it has its own re-tries.
func TestWhatIsHeardDoesNotLiftAMark(t *testing.T) {
	cp, clock, heard := asleepPool(t, relayA)
	establish(t, cp, clock, 0, relayA)
	// An open streak first — the fields a streak leaves — and then the mark.
	_, creds1, slot1 := mustGet(t, cp, 1)
	gen1 := cp.handStampOf(1)
	cp.release(slot1, creds1, "")
	*clock = clock.Add(10 * time.Second)
	cp.noteRelayFailureSeen(1, slot1, creds1, relayA, clock.Add(-10*time.Second), true, gen1, false)
	cp.mu.Lock()
	cp.health.markLocked(cp.health.record(relayA), *clock)
	cp.mu.Unlock()
	heard[0] = clock.Add(time.Second)
	*clock = clock.Add(2 * time.Second)
	cp.mu.Lock()
	_, open := cp.health.openStreak(relayA)
	voided := cp.health.voidStreak(relayA)
	cp.settleHeardStreaksLocked()
	cp.mu.Unlock()
	if open || voided {
		t.Errorf("a marked relay reads as having an open streak (%v) that can be voided (%v) — a mark is not a streak", open, voided)
	}
	if !cp.health.isDead(relayA) {
		t.Fatal("a marked relay was unmarked by what a session heard")
	}
}

// Silence beside the relay's own voice opens no streak: a session it carries
// heard from it during the attempt, or inside relayAnswerGrace before it
// began. Heard earlier than that, the timeout stands as it did.
func TestSilenceBesideTheRelaysOwnVoiceOpensNoStreak(t *testing.T) {
	for _, c := range []struct {
		what   string
		heard  time.Duration // against the attempt's START
		spoke  bool          // the failure is the path's own answer (an errno), not silence
		streak bool
	}{
		{"heard during the attempt", 4 * time.Second, false, false},
		{"heard at the attempt's start", 0, false, false},
		{"heard inside the grace before it", -relayAnswerGrace, false, false},
		{"heard just outside the grace", -relayAnswerGrace - time.Millisecond, false, true},
		{"heard a minute before", -time.Minute, false, true},
		{"heard during the attempt — on a session of ANOTHER relay", 4 * time.Second, false, true},
		{"heard during the attempt — by a connection handed out anew since", 4 * time.Second, false, true},
		{"heard during the attempt — and the failure is the path's own answer", 4 * time.Second, true, true},
	} {
		t.Run(c.what, func(t *testing.T) {
			cp, clock, heard := asleepPool(t, relayA, relayB)
			slotA, credsA := establish(t, cp, clock, 0, relayA)
			who := 0
			if strings.Contains(c.what, "ANOTHER relay") {
				cp.mu.Lock()
				cp.cursor[11] = 0
				cp.mu.Unlock()
				establish(t, cp, clock, 11, relayB)
				who = 11
			}
			_, creds1, slot1 := mustGet(t, cp, 1)
			gen1 := cp.handStampOf(1)
			cp.release(slot1, creds1, "")
			start := *clock
			heard[who] = start.Add(c.heard)
			if strings.Contains(c.what, "handed out anew") {
				cp.release(slotA, credsA, "")
				cp.mu.Lock()
				cp.handStamp[0]++
				cp.mu.Unlock()
			}
			*clock = clock.Add(10 * time.Second)
			cp.noteRelayFailureSeen(1, slot1, creds1, relayA, start, !c.spoke, gen1, false)
			if got := streakOpen(cp, relayA); got != c.streak {
				t.Fatalf("a streak open: %v, want %v", got, c.streak)
			}
			if got := slotReady(cp, slotA); got == c.streak {
				t.Errorf("the slot has a relay to dial: %v, want %v", got, !c.streak)
			}
		})
	}
}

// The relay leg tells the pool what its watch saw: through relayUnanswered a
// timeout slept through leaves the relay as it was, the same timeout awake
// does not.
func TestTheRelayLegSaysWhetherItSleptThroughItsAttempt(t *testing.T) {
	for _, asleep := range []bool{true, false} {
		cp, clock, _ := asleepPool(t, relayA)
		p := &Proxy{credPool: cp}
		_, creds, slot := mustGet(t, cp, 0)
		gen := cp.handStampOf(0)
		cp.release(slot, creds, "")
		start := *clock
		*clock = clock.Add(28 * time.Second)
		var err error = &net.OpError{Op: "dial", Net: "tcp", Err: &os.SyscallError{Syscall: "connect", Err: syscall.ETIMEDOUT}}
		if got := p.relayUnanswered(0, slot, gen, creds, relayA, start, asleep, err); got != err {
			t.Fatal("the error did not come back as it was")
		}
		if got := streakOpen(cp, relayA); got == asleep {
			t.Errorf("asleep %v: a streak open on the relay: %v", asleep, got)
		}
	}
}

// The watch itself, on a clock the test owns: an attempt that runs is not
// «asleep» however long it takes; one whose end comes more than a freeze step
// behind the last look is — the suspension right before the deadline fires,
// which no tick has seen yet. The answer is given once and kept; the watcher
// goroutine is gone behind end (a bubble with one left blocked fails).
func TestAnAttemptsWatchTellsASuspensionFromALongAttempt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		ran := watchAttempt(start)
		time.Sleep(28 * time.Second) // the ticker runs all the while
		if ran.end(time.Now()) {
			t.Error("an attempt of 28 s that ran throughout reads as slept through")
		}
		slept := watchAttempt(time.Now())
		if !slept.end(time.Now().Add(wakeProbeFreezeStep + time.Millisecond)) {
			t.Error("an end a freeze step behind the last look does not read as a suspension")
		}
		if !slept.end(time.Now()) || ran.end(time.Now().Add(time.Hour)) {
			t.Error("a second end changed the answer")
		}
		edge := watchAttempt(time.Now())
		if edge.end(time.Now().Add(wakeProbeFreezeStep)) {
			t.Error("an end exactly a freeze step behind the last look reads as a suspension")
		}
	})
}

// The wiring, read in the source: both relay legs watch their attempt from
// its first line and hand what the watch saw to every relayUnanswered; the
// watch ends at the Allocate's answer and, whatever the way out, at the
// function's end; the proxy gives the pool its clock of what is heard; and
// the hand-out settles the heard streaks before it asks anything.
func TestBothRelayLegsWatchTheirAttemptAndThePoolHearsTheSessions(t *testing.T) {
	for _, leg := range []struct {
		sig, call string
		calls     int
	}{
		{"func (p *Proxy) runTURN(", "p.relayUnanswered(connIdx, slotIdx, generation, creds, turnAddr, attempt, watch.end(time.Now()), ", 4},
		{"func (p *Proxy) setupSRTPSession(", "p.relayUnanswered(connIdx, credSlot, generation, creds, turnAddr, attempt, watch.end(time.Now()), ", 3},
	} {
		body := goFuncBody(t, "proxy.go", leg.sig)
		if n := strings.Count(body, leg.call); n != leg.calls || strings.Count(body, "p.relayUnanswered(") != leg.calls {
			t.Errorf("%s: %d of its %d reports of an unanswered relay carry what the watch saw, want %d", leg.sig, n, strings.Count(body, "p.relayUnanswered("), leg.calls)
		}
		start := strings.Index(body, "attempt := time.Now()")
		watch := strings.Index(body, "watch := watchAttempt(attempt)\n\tdefer func() { watch.end(time.Now()) }()\n")
		if start < 0 || watch < start || strings.Count(body, "watchAttempt(") != 1 {
			t.Errorf("%s: the attempt is not watched once, from its start, with the watch ended at the function's end", leg.sig)
		}
		alloc := strings.Index(body, ".Allocate()")
		ended := strings.Index(body[alloc:], "\twatch.end(time.Now())\n")
		told := strings.Index(body[alloc:], "p.relayAllocatedAt(")
		if alloc < 0 || ended < 0 || told < 0 || ended > told {
			t.Errorf("%s: the watch is not ended at the Allocate's answer, ahead of the relay's acceptance being told", leg.sig)
		}
	}
	src, err := os.ReadFile("proxy.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "p.credPool.heardAt = func(conn int) int64 {") || !strings.Contains(string(src), "return p.lastRxAt[conn].Load()") {
		t.Error("the proxy does not give the pool its clock of what each connection last heard")
	}
	handOut := goFuncBody(t, "creds.go", "func (cp *credPool) handOut(")
	lock := strings.Index(handOut, "cp.mu.Lock()\n")
	if lock < 0 || !strings.HasPrefix(handOut[lock:], "cp.mu.Lock()\n\tcp.settleHeardStreaksLocked()") {
		t.Error("the hand-out does not settle the heard streaks first thing under its lock")
	}
}
