// SPDX-License-Identifier: GPL-3.0-only

package proxy

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync/atomic"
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
// What changed, and what a review of the first cut (7f8ad6a) changed again:
//
//   - a silence the process SLEPT through is no verdict at all
//     (noteRelayFailureSeen): no streak, no cursor move, and a marked relay's
//     re-try that was slept through is given back uncounted;
//   - a relay with an open streak that is HEARD on a session it already
//     carries (relayHealth.heardBeside) is not MARKED, whatever evidence
//     arrives, and is still a CANDIDATE — dialled last, behind every untried
//     relay. The streak itself stays: it is what sends the next hand-out to
//     another relay first, and old sessions that live say nothing of whether
//     the relay takes new ones. (The first cut ended the streak on what was
//     heard: with a relay that served its standing sessions and dropped new
//     ones, every new connection dialled it for ever.)
//   - «heard» counts a pong on the SRTP leg, and only what came behind the
//     session's own handshake.

// asleepPool: a pool of the given relays — cookie mode: one slot per relay;
// otherwise one credential naming them all — and a clock of what each
// connection last heard that the test sets.
func asleepPool(t *testing.T, cookie bool, relays ...string) (*credPool, *time.Time, map[int]time.Time) {
	t.Helper()
	cp, clock := peerHandshakePool(t, cookie, relays...)
	heard := map[int]time.Time{}
	cp.heardAt = func(conn int) int64 {
		if at, ok := heard[conn]; ok {
			return at.UnixNano()
		}
		return 0
	}
	return cp, clock, heard
}

// establish seats conn on relay and has its peer handshake succeed there, a
// second ago — a session the pool knows to be up on that relay.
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

// streakOpen: relay has unanswered attempts on record and no mark.
func streakOpen(cp *credPool, relay string) bool {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	r := cp.health.rec[relay]
	return r != nil && !r.dead && r.unanswered > 0
}

// failOn has conn asked for a seat and its attempt — begun now, given up took
// later — fail silently on what it was handed; it says what that was.
func failOn(t *testing.T, cp *credPool, clock *time.Time, conn int, took time.Duration, asleep bool) (addr string, slot int, start time.Time) {
	t.Helper()
	addr, creds, slot := mustGet(t, cp, conn)
	gen := cp.handStampOf(conn)
	cp.release(slot, creds, "")
	start = *clock
	*clock = clock.Add(took)
	cp.noteRelayFailureSeen(conn, slot, creds, addr, start, true, gen, asleep)
	return addr, slot, start
}

// A timeout the process slept through is no verdict: no streak, the cursor
// where it was, nothing «left unanswered» — the same relay is handed again.
// Awake, the same timeout opens the streak; and the path's own answer is noted
// whoever slept.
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
			cp, clock, _ := asleepPool(t, true, relayA)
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

// The night's shape at the pool: a slot of ONE relay, a session up on it,
// another connection's re-dial timing out awake. The streak opens — and stays —
// but a relay heard on its session since that attempt began (less the grace)
// is still handed out, where before the slot had no candidate at all. What
// does not count: nothing heard, something heard before the attempt's window,
// a session on another relay, a connection handed out anew, a stamp older than
// the session's own handshake, no clock.
func TestASilentRelayHeardOnItsSessionsIsStillHandedOut(t *testing.T) {
	for _, c := range []struct {
		what  string
		ready bool
	}{
		{"its session hears something behind the failure", true},
		{"its session heard something during the attempt", true},
		{"its session heard something inside the grace before the attempt", true},
		{"nothing is heard", false},
		{"what was heard is older than the attempt's window", false},
		{"only a session on another relay hears", false},
		{"the connection that hears has been handed out anew", false},
		{"what was heard is older than that session's own handshake", false},
		{"the pool has no clock of what is heard", false},
	} {
		t.Run(c.what, func(t *testing.T) {
			relays := []string{relayA}
			if strings.Contains(c.what, "another relay") {
				relays = append(relays, relayB)
			}
			cp, clock, heard := asleepPool(t, true, relays...)
			slotA, credsA := establish(t, cp, clock, 0, relayA)
			if len(relays) == 2 {
				establish(t, cp, clock, connsPerSlot, relayB)
			}
			*clock = clock.Add(30 * time.Second)
			_, _, start := failOn(t, cp, clock, 1, 10*time.Second, false)
			failedAt := *clock
			*clock = clock.Add(3 * time.Second)
			switch c.what {
			case "its session hears something behind the failure":
				heard[0] = failedAt.Add(time.Second)
			case "its session heard something during the attempt":
				heard[0] = start.Add(4 * time.Second)
			case "its session heard something inside the grace before the attempt":
				heard[0] = start.Add(-relayAnswerGrace)
			case "what was heard is older than the attempt's window":
				heard[0] = start.Add(-relayAnswerGrace - time.Millisecond)
			case "only a session on another relay hears":
				heard[connsPerSlot] = failedAt.Add(time.Second)
			case "the connection that hears has been handed out anew":
				heard[0] = failedAt.Add(time.Second)
				cp.release(slotA, credsA, "")
				cp.mu.Lock()
				cp.handStamp[0]++ // conn 0's session of that handshake is over: its index names another hand-out
				cp.mu.Unlock()
			case "what was heard is older than that session's own handshake":
				heard[0] = failedAt.Add(time.Second)
				cp.notePeerHandshakeResult(context.Background(), 0, cp.handStampOf(0), relayA,
					handshakeObservation{started: failedAt.Add(time.Second), ended: failedAt.Add(2 * time.Second)}, nil, nil)
			case "the pool has no clock of what is heard":
				heard[0] = failedAt.Add(time.Second)
				cp.heardAt = nil
			}
			if got := slotReady(cp, slotA); got != c.ready {
				t.Fatalf("the slot has a relay to dial: %v, want %v", got, c.ready)
			}
			if !streakOpen(cp, relayA) {
				t.Error("the streak is gone: what a session hears must not end it — it is what sends new hand-outs elsewhere first")
			}
			if len(relays) == 1 {
				addr, _, _, err := cp.get(1, false)
				if got := err == nil && addr == relayA; got != c.ready {
					t.Errorf("the next ask was handed %q (%v); handed relay A: %v, want %v", addr, err, got, c.ready)
				}
			}
		})
	}
}

// A relay that serves its standing sessions and takes no NEW ones: old
// sessions hear from it all the while, every new attempt on it times out, and
// another relay is free. The new connection moves on after ONE timeout, as it
// did before — in each layout of the pool: two relays of one credential, two
// cookie slots, the user's own relay without a quota ahead of VK's.
func TestANewConnectionLeavesARelayThatOnlyServesItsOldSessions(t *testing.T) {
	for _, c := range []struct {
		what      string
		cookie    bool
		unlimited bool
	}{
		{"two relays of one credential", false, false},
		{"two cookie slots", true, false},
		{"the own relay without a quota, ahead of VK's", false, true},
	} {
		t.Run(c.what, func(t *testing.T) {
			cp, clock, heard := asleepPool(t, c.cookie, relayA, relayB)
			if c.unlimited {
				servers, err := ParseTURNServers(relayA + ":0," + relayB)
				if err != nil {
					t.Fatal(err)
				}
				cp.setOverride(turnOverride{servers: servers})
			}
			establish(t, cp, clock, 0, relayA)
			var dialled []string
			for attempt := 0; attempt < 8; attempt++ {
				*clock = clock.Add(time.Second)
				heard[0] = *clock // the standing session on A hears all the while
				addr, creds, slot, err := cp.get(1, false)
				if err != nil {
					dialled = append(dialled, "none")
					break
				}
				dialled = append(dialled, map[string]string{relayA: "A", relayB: "B"}[addr])
				gen := cp.handStampOf(1)
				start := *clock
				*clock = clock.Add(8 * time.Second)
				heard[0] = *clock
				if addr == relayA { // no new allocation on A: silence
					cp.release(slot, creds, "")
					cp.noteRelayFailureSeen(1, slot, creds, addr, start, true, gen, false)
					continue
				}
				cp.noteAllocatedAt(slot, creds, addr, start, gen)
				break
			}
			if got := strings.Join(dialled, " "); got != "A B" {
				t.Fatalf("the new connection dialled %q, want A once and then B", got)
			}
			if cp.health.isDead(relayA) {
				t.Error("the relay its old sessions hear was marked unreachable — the mark ends those sessions")
			}
		})
	}
}

// A relay heard on its sessions is not MARKED by someone else's answer — by
// either source of evidence, and wherever the evidence stands when the failure
// arrives. Unheard, the same sequence marks it (the rule as it was).
func TestARelayHeardOnItsSessionsIsNotMarkedOnSomeoneElsesAnswer(t *testing.T) {
	for _, source := range []string{"another relay's Allocate, answered behind the failure", "VK's API, answered behind the failure", "another relay's Allocate, answered before the failure arrives"} {
		for _, hears := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, heard %v", source, hears), func(t *testing.T) {
				cp, clock, heard := asleepPool(t, true, relayA, relayB)
				establish(t, cp, clock, 0, relayA)
				*clock = clock.Add(30 * time.Second)
				T := *clock
				// T+0: an Allocate on A begins; T+4: one on B.
				_, credsA, slotA := mustGet(t, cp, 1)
				genA := cp.handStampOf(1)
				cp.release(slotA, credsA, "")
				addrB, credsB, slotB := mustGet(t, cp, connsPerSlot)
				if addrB != relayB {
					t.Fatalf("the second connection was handed %s, want relay B", addrB)
				}
				genB := cp.handStampOf(connsPerSlot)
				fail := func() { cp.noteRelayFailureSeen(1, slotA, credsA, relayA, T, true, genA, false) }
				hear := func(at time.Duration) {
					if hears {
						heard[0] = T.Add(at)
					}
				}
				switch source {
				case "another relay's Allocate, answered behind the failure":
					*clock = T.Add(5 * time.Second)
					fail()
					hear(5100 * time.Millisecond)
					*clock = T.Add(5200 * time.Millisecond)
					cp.noteAllocatedAt(slotB, credsB, relayB, T.Add(4*time.Second), genB)
				case "VK's API, answered behind the failure":
					*clock = T.Add(5 * time.Second)
					fail()
					hear(5100 * time.Millisecond)
					*clock = T.Add(5200 * time.Millisecond)
					cp.mu.Lock()
					cp.noteVKAnsweredLocked(T.Add(4 * time.Second))
					cp.mu.Unlock()
				case "another relay's Allocate, answered before the failure arrives":
					hear(2 * time.Second)
					*clock = T.Add(3 * time.Second)
					cp.noteAllocatedAt(slotB, credsB, relayB, T.Add(time.Second), genB)
					*clock = T.Add(5 * time.Second)
					fail()
				}
				if got := cp.health.isDead(relayA); got == hears {
					t.Fatalf("relay A marked unreachable: %v, want %v", got, !hears)
				}
				if hears && !streakOpen(cp, relayA) {
					t.Error("the streak is gone with the mark: new hand-outs are no longer sent elsewhere first")
				}
			})
		}
	}
}

// A marked relay's re-try that the process slept through is given back: the
// mark stands, the count of re-tries stands, and the re-try is due at once —
// where the claim used to run out by itself and be booked as a failed re-try,
// the next one a backoff away. Awake, the same timeout is a failed re-try.
func TestAMarkedRelaysRetrySleptThroughIsGivenBackUncounted(t *testing.T) {
	for _, asleep := range []bool{true, false} {
		t.Run(fmt.Sprintf("asleep %v", asleep), func(t *testing.T) {
			cp, clock, _ := asleepPool(t, true, relayA)
			cp.mu.Lock()
			cp.health.markLocked(cp.health.record(relayA), *clock)
			cp.mu.Unlock()
			*clock = clock.Add(relayProbeBackoffMin + time.Second) // the first re-try is due
			addr, _, _ := failOn(t, cp, clock, 0, 28*time.Second, asleep)
			if addr != relayA {
				t.Fatalf("the re-try was handed %q, want the marked relay", addr)
			}
			cp.mu.Lock()
			r := cp.health.rec[relayA]
			dead, retries, claimed := r.dead, r.retries, !r.claimedUntil.IsZero()
			cp.mu.Unlock()
			if !dead {
				t.Fatal("the mark is gone")
			}
			if claimed {
				t.Error("the re-try is still claimed behind its attempt's end")
			}
			if want := map[bool]int{true: 0, false: 1}[asleep]; retries != want {
				t.Errorf("re-tries counted: %d, want %d", retries, want)
			}
			next, _, _, err := cp.get(0, false)
			if got := err == nil && next == relayA; got != asleep {
				t.Errorf("asked again at once, the relay is handed out: %v, want %v (a failed re-try waits its backoff)", got, asleep)
			}
		})
	}
}

// A re-try belongs to the attempt it was handed to: an OLDER attempt on the
// marked relay, reporting that it slept, does not free the re-try a later
// connection holds.
func TestAnOlderAttemptsSleepDoesNotFreeALaterRetry(t *testing.T) {
	cp, clock, _ := asleepPool(t, true, relayA)
	_, oldCreds, oldSlot := mustGet(t, cp, 0)
	oldGen := cp.handStampOf(0)
	cp.release(oldSlot, oldCreds, "")
	oldStart := *clock
	cp.mu.Lock()
	cp.health.markLocked(cp.health.record(relayA), clock.Add(time.Second))
	cp.mu.Unlock()
	*clock = clock.Add(relayProbeBackoffMin + 2*time.Second)
	if addr, _, _ := mustGet(t, cp, 1); addr != relayA { // the re-try, claimed now
		t.Fatalf("the re-try was handed %q", addr)
	}
	*clock = clock.Add(time.Second)
	cp.noteRelayFailureSeen(0, oldSlot, oldCreds, relayA, oldStart, true, oldGen, true)
	cp.mu.Lock()
	claimed := !cp.health.rec[relayA].claimedUntil.IsZero()
	cp.mu.Unlock()
	if !claimed {
		t.Fatal("an attempt begun before the re-try was handed out freed it")
	}
}

// A MARK is not a streak: a marked relay is not brought back by what a session
// on it hears — it waits for its re-try.
func TestWhatIsHeardDoesNotBringAMarkedRelayBack(t *testing.T) {
	cp, clock, heard := asleepPool(t, true, relayA)
	slotA, _ := establish(t, cp, clock, 0, relayA)
	*clock = clock.Add(30 * time.Second)
	failOn(t, cp, clock, 1, 10*time.Second, false) // the fields a streak leaves
	cp.mu.Lock()
	cp.health.markLocked(cp.health.record(relayA), *clock)
	cp.mu.Unlock()
	heard[0] = clock.Add(time.Second)
	*clock = clock.Add(2 * time.Second)
	if slotReady(cp, slotA) {
		t.Fatal("a marked relay is handed out on what a session heard, ahead of its re-try")
	}
	if !cp.health.isDead(relayA) {
		t.Fatal("the mark is gone")
	}
}

// The rule as an ORACLE over small worlds — a session up on A; a new
// connection's attempt on A, asleep or awake; A's session hearing never,
// before the attempt's window, during the attempt or behind its failure;
// then nothing, VK's answer that overlaps the attempt, one that does not, or
// another relay's Allocate that overlaps it; with or without another slot to
// go to. For each: is A marked, is its streak open, and what is the next ask
// handed.
func TestTheRelaysSilenceOverSmallWorlds(t *testing.T) {
	const (
		never = iota
		beforeWindow
		during
		behind
	)
	const (
		nothing = iota
		vkOverlaps
		vkLater
		allocateOverlaps
	)
	worlds := 0
	for _, alt := range []bool{false, true} {
		for _, asleep := range []bool{false, true} {
			for hears := never; hears <= behind; hears++ {
				for evidence := nothing; evidence <= allocateOverlaps; evidence++ {
					if evidence == allocateOverlaps && !alt {
						continue // no other relay to allocate on
					}
					worlds++
					name := fmt.Sprintf("another slot %v, asleep %v, hears %d, evidence %d", alt, asleep, hears, evidence)
					relays := []string{relayA}
					if alt {
						relays = append(relays, relayB)
					}
					cp, clock, heard := asleepPool(t, true, relays...)
					establish(t, cp, clock, 0, relayA)
					*clock = clock.Add(30 * time.Second)
					S := *clock
					_, credsA, slotA := mustGet(t, cp, 1)
					genA := cp.handStampOf(1)
					cp.release(slotA, credsA, "")
					var credsB *TURNCreds
					var slotB int
					var genB uint64
					if evidence == allocateOverlaps {
						_, credsB, slotB = mustGet(t, cp, connsPerSlot)
						genB = cp.handStampOf(connsPerSlot)
					}
					switch hears {
					case beforeWindow:
						heard[0] = S.Add(-relayAnswerGrace - time.Millisecond)
					case during:
						heard[0] = S.Add(2 * time.Second)
					}
					*clock = S.Add(5 * time.Second)
					cp.noteRelayFailureSeen(1, slotA, credsA, relayA, S, true, genA, asleep)
					if hears == behind {
						heard[0] = S.Add(5100 * time.Millisecond)
					}
					switch evidence {
					case vkOverlaps:
						*clock = S.Add(5200 * time.Millisecond)
						cp.mu.Lock()
						cp.noteVKAnsweredLocked(S.Add(4 * time.Second))
						cp.mu.Unlock()
					case vkLater:
						*clock = S.Add(7 * time.Second)
						cp.mu.Lock()
						cp.noteVKAnsweredLocked(S.Add(6 * time.Second))
						cp.mu.Unlock()
					case allocateOverlaps:
						*clock = S.Add(5200 * time.Millisecond)
						cp.noteAllocatedAt(slotB, credsB, relayB, S.Add(4*time.Second), genB)
					}
					*clock = S.Add(8 * time.Second)

					// The oracle, from the rule's own words.
					isHeard := hears == during || hears == behind
					wantDead, wantStreak := false, false
					if !asleep {
						switch {
						case evidence == vkLater:
							// an answer that does not overlap ends the streak, no verdict
						case evidence == nothing:
							wantStreak = true
						default: // evidence in flight beside the silence
							wantDead, wantStreak = !isHeard, isHeard
						}
					}
					wantNext := "none"
					switch {
					case !wantDead && !wantStreak:
						wantNext = "A" // untried: its own slot
					case alt:
						wantNext = "B" // an untried relay first
					case wantStreak && isHeard:
						wantNext = "A" // nothing else, and A is heard: dialled last, not left out
					}

					gotDead, gotStreak := cp.health.isDead(relayA), streakOpen(cp, relayA)
					gotNext := "none"
					if addr, _, _, err := cp.get(1, false); err == nil {
						gotNext = map[string]string{relayA: "A", relayB: "B"}[addr]
					}
					if gotDead != wantDead || gotStreak != wantStreak || gotNext != wantNext {
						t.Errorf("%s: marked %v, streak %v, next %s — want marked %v, streak %v, next %s", name, gotDead, gotStreak, gotNext, wantDead, wantStreak, wantNext)
					}
				}
			}
		}
	}
	if worlds != 56 {
		t.Fatalf("%d worlds were built, want 56", worlds)
	}
}

// What the pool is told a connection «heard» is the later of its data stamp
// and — on the SRTP leg — the stamp of everything its relay delivered, a
// probe's pong included: in a tunnel at rest the pongs are all there is.
func TestWhatAConnectionHeardCountsAPongOnTheSRTPLeg(t *testing.T) {
	p := &Proxy{lastRxAt: make([]atomic.Int64, 2), relayHeardAt: make([]atomic.Int64, 2)}
	if got := p.lastHeardFromRelay(0); got != 0 {
		t.Errorf("a connection that never heard anything reads %d", got)
	}
	p.lastRxAt[0].Store(100)
	p.relayHeardAt[0].Store(250) // a pong, behind the last data
	p.lastRxAt[1].Store(400)
	p.relayHeardAt[1].Store(300)
	if a, b := p.lastHeardFromRelay(0), p.lastHeardFromRelay(1); a != 250 || b != 400 {
		t.Errorf("heard at %d and %d, want the later stamp of each: 250 and 400", a, b)
	}
	if p.lastHeardFromRelay(-1) != 0 || p.lastHeardFromRelay(2) != 0 {
		t.Error("a connection index outside the table does not read as never heard")
	}
	// Read in the source: the SRTP leg stamps what it read from the relay
	// AHEAD of the pong's recognition, whose branch never reaches lastRxAt.
	body := goFuncBody(t, "proxy.go", "func (p *Proxy) runSRTPSession(")
	stamp := strings.Index(body, "p.relayHeardAt[connIdx].Store(heard.UnixNano())")
	pong := strings.Index(body, "if isProbePacket(buf[:n]) {")
	data := strings.Index(body, "p.lastRxAt[connIdx].Store(")
	if stamp < 0 || pong < 0 || data < 0 || !(stamp < pong && pong < data) {
		t.Errorf("the SRTP leg does not stamp what the relay delivered ahead of the pong's branch (stamp %d, pong %d, data %d)", stamp, pong, data)
	}
	if strings.Count(body, "p.relayHeardAt[connIdx].Store(") != 1 {
		t.Error("the stamp of what the relay delivered is written in more than one place of the SRTP leg — a reset or a freeze must not write it")
	}
}

// The relay leg tells the pool what its watch saw: through relayUnanswered a
// timeout slept through leaves the relay as it was, the same timeout awake
// does not.
func TestTheRelayLegSaysWhetherItSleptThroughItsAttempt(t *testing.T) {
	for _, asleep := range []bool{true, false} {
		cp, clock, _ := asleepPool(t, true, relayA)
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
// function's end; the proxy gives the pool its clock of what is heard, and
// the pool gives it to the relay health.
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
	if !strings.Contains(string(src), "p.credPool.heardAt = p.lastHeardFromRelay\n") {
		t.Error("the proxy does not give the pool its clock of what each connection last heard")
	}
	cp, _, _ := asleepPool(t, true, relayA)
	if cp.health.heardOn == nil {
		t.Error("a new pool does not give the relay health its clock of a relay's voice")
	}
}
