// SPDX-License-Identifier: GPL-3.0-only

package proxy

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A review of 0cc31e0 (2026-12-23), four findings on «a relay heard on its
// sessions is not marked and is a last-resort candidate, its streak stays»:
//
//  1. the voice made a candidate of a relay with NO streak open — one that
//     had just accepted an Allocate and then refused the peer: ready by the
//     voice, peer-marked for the pick, the connection parked;
//  2. a streak the voice had spared from an answer kept its old beginning, so
//     a later failure — the relay gone for good — was laid against the old
//     series: marked or not by which of two overlapping events came first,
//     and with a first failure that was the path's own answer never judged
//     again at all;
//  3. the candidate the voice gave was the relay without a quota, which the
//     pick left out while another candidate was left — the other one, silent,
//     was dialled for ever; and a relay that only its old sessions hear was
//     handed to each next connection with an untried one beside it;
//  4. a re-try slept through for longer than its claim was given back or
//     booked as failed by who ran first behind the thaw.

// 1. Ready means there is an address to hand: a relay that accepted an
// Allocate and then refused a permission for the peer is peer-marked, and what
// its standing session hears changes nothing about that.
func TestTheVoiceMakesNoCandidateOfARelayWithNoStreak(t *testing.T) {
	outcome := func(rx bool) string {
		cp, mints, clock := peerHandshakePoolMints(t, true, relayA)
		heard := map[int]time.Time{}
		cp.heardAt = func(conn int) int64 {
			if at, ok := heard[conn]; ok {
				return at.UnixNano()
			}
			return 0
		}
		slotA, _ := establish(t, cp, clock, 0, relayA)
		*clock = clock.Add(30 * time.Second)
		addr, creds, slot := mustGet(t, cp, 1)
		if addr != relayA {
			t.Fatalf("conn 1 was handed %s, want A", addr)
		}
		gen := cp.handStampOf(1)
		start := *clock
		*clock = clock.Add(300 * time.Millisecond)
		cp.noteAllocatedAt(slot, creds, relayA, start, gen) // the Allocate is accepted…
		cp.notePeerRefused(1, relayA, start)                // …and the permission for the peer refused
		cp.release(slot, creds, addr)
		*clock = clock.Add(time.Second)
		if rx {
			heard[0] = *clock
		}
		*clock = clock.Add(time.Second)
		before := mints.Load()
		_, _, _, err := cp.get(2, false)
		return fmt.Sprintf("peerFailed=%v ready=%v handed=%v minted=%d",
			cp.health.isPeerFailed(relayA), slotReady(cp, slotA), err == nil, mints.Load()-before)
	}
	quiet, hearing := outcome(false), outcome(true)
	if !strings.Contains(quiet, "peerFailed=true ready=false") {
		t.Fatalf("with nothing heard: %s", quiet)
	}
	if hearing != quiet {
		t.Fatalf("the standing session's traffic changed the outcome:\n  nothing heard: %s\n  heard:         %s", quiet, hearing)
	}
}

// streakWorld: a cookie slot of ONE relay, a session up on it (conn 0), and
// the moves a history is made of.
type streakWorld struct {
	t     *testing.T
	cp    *credPool
	clock *time.Time
	heard map[int]time.Time
	T     time.Time
	slotA int
}

func newStreakWorld(t *testing.T) *streakWorld {
	cp, clock, heard := asleepPool(t, true, relayA)
	w := &streakWorld{t: t, cp: cp, clock: clock, heard: heard}
	w.slotA, _ = establish(t, cp, clock, 0, relayA)
	*clock = clock.Add(30 * time.Second)
	w.T = *clock
	return w
}

func (w *streakWorld) at(d time.Duration) { *w.clock = w.T.Add(d) }

// attempt: conn 1 is handed A at `from` and its attempt fails at `to` —
// silently, or with the path's own answer. False: the pool handed nothing.
func (w *streakWorld) attempt(from, to time.Duration, silent bool) bool {
	w.t.Helper()
	w.at(from)
	addr, creds, slot, err := w.cp.get(1, false)
	if err != nil {
		return false
	}
	if addr != relayA {
		w.t.Fatalf("conn 1 was handed %s, want A", addr)
	}
	gen := w.cp.handStampOf(1)
	w.cp.release(slot, creds, addr)
	w.at(to)
	w.cp.noteRelayFailureSeen(1, slot, creds, relayA, w.T.Add(from), silent, gen, false)
	return true
}

// vk: VK's API answers at `at` a request begun at `began`.
func (w *streakWorld) vk(began, at time.Duration) {
	w.at(at)
	w.cp.mu.Lock()
	w.cp.noteVKAnsweredLocked(w.T.Add(began))
	w.cp.mu.Unlock()
}

func (w *streakWorld) state() string {
	return fmt.Sprintf("dead=%v ready=%v open=%v", w.cp.health.isDead(relayA), slotReady(w.cp, w.slotA), streakOpen(w.cp, relayA))
}

// 2. The reviewer's sequence: an attempt that times out beside the relay's
// voice is spared by VK's answer; a minute and a half later the relay is gone
// for good — the next attempt times out, nobody hears it — and VK answers a
// request that was in flight beside that second timeout. The relay is marked,
// whichever of the two comes first.
func TestAStreakTheVoiceSparedIsNoPartOfTheNextVerdict(t *testing.T) {
	for _, vkFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("VK's answer before the second timeout=%v", vkFirst), func(t *testing.T) {
			w := newStreakWorld(t)
			w.heard[0] = w.T.Add(4 * time.Second)
			if !w.attempt(0, 5*time.Second, true) {
				t.Fatal("the first attempt was not handed")
			}
			w.vk(4*time.Second, 6*time.Second)
			if got := w.state(); got != "dead=false ready=true open=true" {
				t.Fatalf("behind the spared streak: %s", got)
			}
			// T+96: the relay has gone; the standing session hears nothing more.
			if vkFirst {
				w.at(96 * time.Second)
				addr, creds, slot := mustGet(t, w.cp, 1)
				gen := w.cp.handStampOf(1)
				w.cp.release(slot, creds, addr)
				w.vk(98*time.Second, 100*time.Second)
				w.at(101 * time.Second)
				w.cp.noteRelayFailureSeen(1, slot, creds, addr, w.T.Add(96*time.Second), true, gen, false)
			} else {
				if !w.attempt(96*time.Second, 101*time.Second, true) {
					t.Fatal("the second attempt was not handed")
				}
				w.vk(100*time.Second, 102*time.Second)
			}
			if !w.cp.health.isDead(relayA) {
				t.Fatalf("a relay silent to an attempt with VK answering beside it, nobody hearing it, is not marked: %s", w.state())
			}
		})
	}
}

// 2, the worse variant: the spared streak began with the PATH's own answer.
// The relay then goes for good, the next attempt times out — and an answer of
// VK's an hour later, overlapping nothing, must not leave the relay neither
// marked nor ready: an answer never leaves an unheard streak pending.
func TestAnAnswerNeverLeavesAnUnheardStreakPending(t *testing.T) {
	w := newStreakWorld(t)
	w.heard[0] = w.T.Add(4 * time.Second)
	if !w.attempt(0, 5*time.Second, false) { // an errno: the path spoke
		t.Fatal("the first attempt was not handed")
	}
	w.vk(4*time.Second, 6*time.Second)
	if !w.attempt(96*time.Second, 101*time.Second, true) {
		t.Fatal("the second attempt was not handed")
	}
	w.vk(3699*time.Second, 3700*time.Second)
	w.at(3701 * time.Second)
	if got := w.state(); got != "dead=false ready=true open=false" {
		t.Fatalf("an hour later, behind VK's answer: %s — want the verdict void and the relay untried", got)
	}
}

// 3. The user's own relay without a quota ahead of VK's (O:0,$vkurls), one
// credential: O carries its old sessions and they hear it, a new connection
// times out on it and then on VK's relay too. O is what makes the credential
// ready — so O is dialled again, as two ordinary relays are: A, B, one ask
// refused (both just found silent by this connection: the time for another
// slot or a mint — there is none here), then A.
func TestTheRelayThatMakesACredentialReadyIsDialled(t *testing.T) {
	for _, c := range []struct {
		what    string
		servers string
		first   string
	}{
		{"two relays of VK's", "", relayA},
		{"the own relay without a quota, ahead of VK's", relayA + ":0," + TURNServersVK, relayA},
	} {
		t.Run(c.what, func(t *testing.T) {
			var cp *credPool
			var clock *time.Time
			var heard map[int]time.Time
			if c.servers == "" {
				cp, clock, heard = asleepPool(t, false, relayA, relayB)
			} else {
				cp, clock, heard = asleepPool(t, false, relayB)
				servers, err := ParseTURNServers(c.servers)
				if err != nil {
					t.Fatal(err)
				}
				cp.setOverride(turnOverride{servers: servers})
			}
			establish(t, cp, clock, 0, c.first)
			var dialled []string
			for attempt, asks := 0, 0; attempt < 8 && asks < 12; asks++ {
				*clock = clock.Add(time.Second)
				heard[0] = *clock // the standing session on the first relay hears all the while
				addr, creds, slot, err := cp.get(1, false)
				if err != nil {
					dialled = append(dialled, "wait") // both relays just found silent by this very connection: refused once (silentRun)
					continue
				}
				attempt++
				dialled = append(dialled, map[string]string{relayA: "A", relayB: "B"}[addr])
				gen := cp.handStampOf(1)
				start := *clock
				*clock = clock.Add(8 * time.Second)
				heard[0] = *clock
				if attempt <= 2 { // the first relay, then the second: silence to a new connection
					cp.release(slot, creds, addr)
					cp.noteRelayFailureSeen(1, slot, creds, addr, start, true, gen, false)
					continue
				}
				if addr == c.first { // from the third attempt on the first relay takes new connections again
					cp.noteAllocatedAt(slot, creds, addr, start, gen)
					break
				}
				cp.release(slot, creds, addr)
				cp.noteRelayFailureSeen(1, slot, creds, addr, start, true, gen, false)
			}
			if got := strings.Join(dialled, " "); got != "A B wait A" {
				t.Fatalf("dialled %s, want A B wait A", got)
			}
		})
	}
}

// 3, beside it: a relay that is heard on its sessions and silent to a new
// connection — which nothing will ever mark — is not what the NEXT connection
// is handed while another relay of the credential is untried. With nobody
// hearing it the rule of issue #98 stands as it was: the cursor is the
// connection's own, and the next connection tries the relay for itself (the
// attempts side by side are what the evidence is laid against).
func TestTheNextConnectionIsNotHandedARelayOnlyItsOldSessionsHear(t *testing.T) {
	for _, hears := range []bool{true, false} {
		t.Run(fmt.Sprintf("heard on its session=%v", hears), func(t *testing.T) {
			cp, clock, heard := asleepPool(t, false, relayA, relayB)
			establish(t, cp, clock, 0, relayA)
			*clock = clock.Add(30 * time.Second)
			if addr, _, _ := failOn(t, cp, clock, 1, 8*time.Second, false); addr != relayA {
				t.Fatalf("conn 1 was handed %s, want A", addr)
			}
			if hears {
				heard[0] = *clock
			}
			*clock = clock.Add(time.Second)
			want := map[bool]string{true: relayB, false: relayA}[hears]
			addr, creds, slot := mustGet(t, cp, 2)
			if addr != want {
				t.Fatalf("conn 2, its cursor at zero, was handed %s, want %s", addr, want)
			}
			if !hears {
				return
			}
			// B is silent to conn 2 as well: its next address is the heard A —
			// not B once more, where the cursor's place fell when A came back
			// into the round.
			gen := cp.handStampOf(2)
			cp.release(slot, creds, addr)
			start := *clock
			*clock = clock.Add(8 * time.Second)
			heard[0] = *clock
			cp.noteRelayFailureSeen(2, slot, creds, relayB, start, true, gen, false)
			if addr, _, _ := mustGet(t, cp, 2); addr != relayA {
				t.Fatalf("behind B's silence conn 2 was handed %s, want the heard A", addr)
			}
		})
	}
}

// 4. A marked relay's re-try slept through for LONGER than its claim: at the
// thaw the claim has run out, and whoever looks at the relay first — its
// owner reporting, or a count for the screen — must not decide whether the
// re-try is given back. Swept over the sleep's length, past every clock of
// the re-try (the claim's 45 s, the first backoffs).
func TestARetrySleptThroughIsGivenBackWhoeverLooksFirst(t *testing.T) {
	wrong := 0
	for sleep := 5 * time.Second; sleep <= 300*time.Second; sleep += 5 * time.Second {
		var outcomes []string
		for _, first := range []string{"its owner", "a count for the screen", "another connection's look"} {
			cp, clock, _ := asleepPool(t, true, relayA)
			cp.mu.Lock()
			cp.health.markLocked(cp.health.record(relayA), *clock)
			cp.mu.Unlock()
			*clock = clock.Add(relayProbeBackoffMin + time.Second) // the first re-try is due
			addr, creds, slot := mustGet(t, cp, 0)
			if addr != relayA {
				t.Fatalf("the re-try went to %s", addr)
			}
			gen := cp.handStampOf(0)
			cp.release(slot, creds, addr)
			start := *clock
			*clock = clock.Add(sleep)
			switch first {
			case "a count for the screen":
				cp.mu.Lock()
				cp.countAvailableLocked()
				cp.mu.Unlock()
			case "another connection's look":
				cp.lookForWaiter(1)
			}
			cp.noteRelayFailureSeen(0, slot, creds, relayA, start, true, gen, true)
			cp.mu.Lock()
			r := cp.health.rec[relayA]
			out := fmt.Sprintf("retries=%d claimed=%v", r.retries, !r.claimedUntil.IsZero())
			cp.mu.Unlock()
			next, _, _, err := cp.get(0, false)
			out += fmt.Sprintf(" next-at-once=%v", err == nil && next == relayA)
			outcomes = append(outcomes, out)
		}
		for i, out := range outcomes {
			if out != "retries=0 claimed=false next-at-once=true" {
				if wrong++; wrong <= 3 {
					t.Errorf("slept %v, first to look — %s: %s", sleep, []string{"its owner", "a count for the screen", "another connection's look"}[i], out)
				}
			}
		}
	}
	if wrong > 0 {
		t.Errorf("%d of 180 (a sleep's length × who looks first) wrong", wrong)
	}
}

// The streak's rule over TWO-PHASE histories, at the health itself (one relay,
// VK's API the only other voice): a first failure — silent or the path's own
// answer, beside the relay's voice or not —, an answer of VK's that overlaps
// it, comes later, or none; then, a minute and a half on, nothing, or a second
// attempt that times out with the relay unheard, or with it heard again; and
// VK answering a second before that timeout, a second behind it, an hour
// later, or not at all (and, with no second attempt, the relay's session over
// by then — its voice gone). 192 histories.
//
// For the histories in which the relay is NEVER heard the outcome is the
// rule as it was before the voice counted — a model of a dozen lines. For the
// rest, what the rule says in so many words:
//
//   - an answer never leaves an unheard streak pending: behind an answer the
//     relay is marked, or untried, or heard — never open and no candidate;
//   - a silence nobody heard, with VK answering a request in flight beside
//     it, is a mark — whichever of the two is reported first;
//   - a relay heard beside every failure is never marked.
func TestTheStreakOverTwoPhaseHistories(t *testing.T) {
	const (
		none = iota
		overlaps
		later
	)
	const (
		noSecond = iota
		unheard
		heardAgain
		voiceGone // no second attempt: the session that heard the relay is over — its connection handed out anew
	)
	const (
		noAnswer = iota
		before
		behind
		hourLater
	)
	sec := func(n int) time.Duration { return time.Duration(n) * time.Second }
	histories, wrong := 0, 0
	for _, silent1 := range []bool{true, false} {
		for _, hear1 := range []bool{false, true} {
			for ans1 := none; ans1 <= later; ans1++ {
				for second := noSecond; second <= voiceGone; second++ {
					for ans2 := noAnswer; ans2 <= hourLater; ans2++ {
						histories++
						name := fmt.Sprintf("silent1=%v hear1=%v ans1=%d second=%d ans2=%d", silent1, hear1, ans1, second, ans2)
						h := newRelayHealth()
						T := time.Now()
						now := T
						h.now = func() time.Time { return now }
						var heardAt time.Time
						h.heardOn = func(string) time.Time { return heardAt }
						m := struct { // the rule before the voice: for the histories with nothing heard
							open, silent, dead  bool
							since, lastFail, vk time.Time
						}{}
						everHeard, answerBehindLastFailure := hear1 || second == heardAgain, false
						fail := func(start, end int, silent bool) {
							now = T.Add(sec(end))
							h.failed(relayA, T.Add(sec(start)), silent)
							answerBehindLastFailure = false
							if m.dead {
								return
							}
							if !m.open {
								m.open, m.since, m.silent = true, T.Add(sec(start)), silent
							} else {
								m.silent = m.silent && silent
							}
							m.lastFail = now
							if !m.vk.IsZero() {
								from := T.Add(sec(start) - relayEvidenceWindow)
								if m.silent {
									from = T.Add(sec(start))
								}
								if !m.vk.Before(from) {
									m.dead, m.open = true, false
								}
							}
						}
						vk := func(began, at int) {
							now = T.Add(sec(at))
							h.answered("", T.Add(sec(began)))
							answerBehindLastFailure = true
							prev := m.vk
							m.vk = now
							if !m.open {
								return
							}
							m.open = false
							if m.silent && T.Add(sec(began)).After(m.lastFail) {
								return // no overlap: void
							}
							if prev.IsZero() || !m.since.Before(prev) {
								m.dead = true
							}
						}
						if hear1 {
							heardAt = T.Add(sec(4))
						}
						fail(0, 5, silent1)
						switch ans1 {
						case overlaps:
							vk(4, 6)
						case later:
							vk(7, 8)
						}
						attempt2 := second == unheard || second == heardAgain
						switch second {
						case heardAgain:
							heardAt = T.Add(sec(99))
						case voiceGone:
							heardAt = time.Time{}
						}
						if ans2 == before {
							vk(98, 100)
						}
						if attempt2 {
							fail(96, 101, true)
						}
						switch ans2 {
						case behind:
							vk(100, 102)
						case hourLater:
							vk(3699, 3700)
						}
						now = now.Add(time.Second)
						r := h.rec[relayA]
						dead := r != nil && r.dead
						open := r != nil && !r.dead && r.unanswered > 0
						ready := h.hasCandidate([]string{relayA})
						heardNow := h.heardBeside(relayA, r)
						bad := ""
						switch {
						case !everHeard && (dead != m.dead || open != m.open):
							bad = fmt.Sprintf("nothing ever heard: dead=%v open=%v, the rule before the voice says dead=%v open=%v", dead, open, m.dead, m.open)
						case answerBehindLastFailure && open && !ready:
							bad = "behind an answer the streak is open and the relay no candidate"
						case open && ready != heardNow:
							bad = fmt.Sprintf("an open streak: candidate=%v, heard=%v", ready, heardNow)
						case hear1 && second == unheard && (ans2 == before || ans2 == behind) && !dead:
							bad = "the relay gone, a timeout nobody heard beside VK's answer — and no mark"
						case hear1 && second != unheard && dead:
							bad = "marked, though heard beside every failure"
						}
						if bad != "" {
							if wrong++; wrong <= 6 {
								t.Errorf("%s: %s", name, bad)
							}
						}
					}
				}
			}
		}
	}
	if histories != 192 {
		t.Fatalf("%d histories, want 192", histories)
	}
	if wrong > 0 {
		t.Errorf("%d of %d histories wrong", wrong, histories)
	}
}

// What the pool calls READY it can hand, and the relay that makes a
// credential ready is dialled — over every pair of states two relays can be
// in, in each layout that names two: two relays of one credential, the
// user's own relay without a quota ahead of VK's, a fixed list, two cookie
// slots. A state: untried · an open streak nobody hears · an open streak
// heard on the relay's session · marked, its re-try not due · marked and due
// · peer-marked · peer-marked behind an accepted Allocate, and heard ·
// peer-marked over a streak, and heard. 256 worlds; in each a new connection asks, and what it is handed times out,
// four times over.
//
//   - a ready slot hands an address — no park behind «ready»;
//   - nothing peer-marked and nothing marked-and-not-due is handed;
//   - with an untried relay beside it, a relay heard beside its streak is
//     not handed;
//   - with none untried and a relay heard beside its streak, that relay is
//     dialled within two asks.
func TestWhatIsReadyIsHandedOverSmallWorlds(t *testing.T) {
	const (
		untried = iota
		streak
		streakHeard
		markedLater
		markedDue
		peerMarked
		peerMarkedHeard
		peerMarkedStreakHeard
		states
	)
	layouts := []string{"one credential", "own relay without a quota, then VK's", "a fixed list", "two cookie slots"}
	worlds, wrong := 0, 0
	for _, layout := range layouts {
		for sa := 0; sa < states; sa++ {
			for sb := 0; sb < states; sb++ {
				worlds++
				name := fmt.Sprintf("%s: A=%d B=%d", layout, sa, sb)
				var cp *credPool
				var clock *time.Time
				var heard map[int]time.Time
				switch layout {
				case "one credential":
					cp, clock, heard = asleepPool(t, false, relayA, relayB)
				case "own relay without a quota, then VK's":
					cp, clock, heard = asleepPool(t, false, relayB)
					servers, err := ParseTURNServers(relayA + ":0," + TURNServersVK)
					if err != nil {
						t.Fatal(err)
					}
					cp.setOverride(turnOverride{servers: servers})
				case "a fixed list":
					cp, clock, heard = asleepPool(t, false, relayC)
					cp.setOverride(turnOverride{servers: []string{relayA, relayB}})
				case "two cookie slots":
					cp, clock, heard = asleepPool(t, true, relayA, relayB)
				}
				*clock = clock.Add(10 * time.Minute)
				T := *clock
				listener := map[string]int{relayA: 20, relayB: 21} // the connection whose session hears the relay
				cp.mu.Lock()
				if cp.handStamp == nil {
					cp.handStamp = map[int]uint64{}
				}
				if cp.peerHandshakes == nil {
					cp.peerHandshakes = map[int]peerHandshake{}
				}
				for relay, st := range map[string]int{relayA: sa, relayB: sb} {
					hears := func() {
						conn := listener[relay]
						cp.handStamp[conn] = uint64(1000 + conn)
						cp.peerHandshakes[conn] = peerHandshake{generation: uint64(1000 + conn), relay: relay,
							window: handshakeObservation{started: T.Add(-5 * time.Minute), ended: T.Add(-5*time.Minute + time.Second)}}
						heard[conn] = T
					}
					switch st {
					case streak:
						cp.health.failed(relay, T.Add(-20*time.Second), true)
					case streakHeard:
						cp.health.failed(relay, T.Add(-20*time.Second), true)
						hears()
					case markedLater:
						cp.health.markLocked(cp.health.record(relay), T)
					case markedDue:
						cp.health.markLocked(cp.health.record(relay), T.Add(-relayProbeBackoffMin-time.Second))
					case peerMarked:
						cp.health.markPeerFailed(relay)
					case peerMarkedHeard:
						*cp.health.record(relay) = relayRecord{answeredAt: T.Add(-10 * time.Second)}
						cp.health.markPeerFailed(relay)
						hears()
					case peerMarkedStreakHeard:
						cp.health.failed(relay, T.Add(-20*time.Second), true)
						cp.health.markPeerFailed(relay)
						hears()
					}
				}
				stateOf := func(relay string) int {
					r := cp.health.rec[relay]
					switch {
					case cp.health.isPeerFailed(relay):
						return peerMarked
					case r != nil && r.dead && r.dueAt().After(cp.health.now()):
						return markedLater
					case r != nil && r.dead:
						return markedDue
					case r != nil && r.unanswered > 0 && cp.health.heardBeside(relay, r):
						return streakHeard
					case r != nil && r.unanswered > 0:
						return streak
					}
					return untried
				}
				anyReady := false
				for slot := 0; slot < cp.size && slot < len(cp.pool); slot++ {
					anyReady = anyReady || cp.usableLocked(slot)
				}
				cp.mu.Unlock()

				bad := ""
				heardAsks, heardDialled := 0, false
				for ask := 0; ask < 4 && bad == ""; ask++ {
					cp.mu.Lock()
					before := map[string]int{relayA: stateOf(relayA), relayB: stateOf(relayB)}
					cp.mu.Unlock()
					oneUntried := before[relayA] == untried || before[relayB] == untried
					oneHeard := before[relayA] == streakHeard || before[relayB] == streakHeard
					addr, creds, slot, err := cp.get(1, false)
					switch {
					case err != nil && ask == 0 && anyReady:
						bad = "a slot read as ready, and the connection was handed nothing"
					case err != nil:
						// nothing to hand: said so above the ask, or the states have run out
					case before[addr] == peerMarked || before[addr] == markedLater:
						bad = fmt.Sprintf("ask %d was handed a relay in state %d", ask, before[addr])
					case oneUntried && before[addr] == streakHeard:
						bad = fmt.Sprintf("an untried relay beside it, and ask %d was handed the one heard beside its streak", ask)
					}
					if err != nil {
						break
					}
					if !oneUntried && oneHeard && heardAsks < 2 {
						heardAsks++
						heardDialled = heardDialled || before[addr] == streakHeard
					}
					gen := cp.handStampOf(1)
					start := *clock
					*clock = clock.Add(8 * time.Second)
					for _, conn := range listener {
						if _, ok := heard[conn]; ok {
							heard[conn] = *clock // the standing sessions hear all the while
						}
					}
					cp.release(slot, creds, addr)
					cp.noteRelayFailureSeen(1, slot, creds, addr, start, true, gen, false)
				}
				if bad == "" && heardAsks == 2 && !heardDialled {
					bad = "no untried relay, one heard beside its streak — and it was not dialled in two asks"
				}
				if bad != "" {
					if wrong++; wrong <= 8 {
						t.Errorf("%s: %s", name, bad)
					}
				}
			}
		}
	}
	if worlds != 256 {
		t.Fatalf("%d worlds, want 256", worlds)
	}
	if wrong > 0 {
		t.Errorf("%d of %d worlds wrong", wrong, worlds)
	}
}

// The commonest state there is — a relay that has ANSWERED and carries a
// session that hears it — is no «relay heard beside its streak»: it has no
// streak. It stays the first address of the next connection, an untried relay
// beside it or not.
func TestAHealthyRelayHeardOnItsSessionsStaysTheFirstAddress(t *testing.T) {
	cp, clock, heard := asleepPool(t, false, relayA, relayB)
	slot, creds := establish(t, cp, clock, 0, relayA)
	cp.noteAllocatedAt(slot, creds, relayA, clock.Add(-3*time.Second), cp.handStampOf(0))
	*clock = clock.Add(30 * time.Second)
	heard[0] = *clock
	*clock = clock.Add(time.Second)
	if addr, _, _ := mustGet(t, cp, 1); addr != relayA {
		t.Fatalf("the next connection was handed %s, want A", addr)
	}
}

// Whose sleep takes a booking back: only the attempt the run-out re-try was
// handed to. An OLDER attempt on the marked relay, reporting that it slept,
// leaves the booking; and once another re-try has been handed out the booking
// is final — the first re-try's owner, reporting late, moves nothing.
func TestARunOutRetrysBookingIsTakenBackOnlyByItsOwnerAndOnlyInTime(t *testing.T) {
	type world struct {
		cp       *credPool
		clock    *time.Time
		oldStart time.Time
		oldGen   uint64
		oldSlot  int
		oldCreds *TURNCreds
		start    time.Time
		gen      uint64
		slot     int
		creds    *TURNCreds
	}
	// An attempt begun before the mark; then the mark; then the first re-try,
	// handed to conn 1 and slept through for 70 s — its claim run out and
	// booked by a count for the screen.
	build := func(t *testing.T) *world {
		cp, clock, _ := asleepPool(t, true, relayA)
		w := &world{cp: cp, clock: clock}
		_, w.oldCreds, w.oldSlot = mustGet(t, cp, 0)
		w.oldGen = cp.handStampOf(0)
		cp.release(w.oldSlot, w.oldCreds, "attempt over")
		w.oldStart = *clock
		cp.mu.Lock()
		cp.health.markLocked(cp.health.record(relayA), clock.Add(time.Second))
		cp.mu.Unlock()
		*clock = clock.Add(relayProbeBackoffMin + 2*time.Second)
		var addr string
		addr, w.creds, w.slot = mustGet(t, cp, 1)
		if addr != relayA {
			t.Fatalf("the re-try went to %s", addr)
		}
		w.gen = cp.handStampOf(1)
		cp.release(w.slot, w.creds, addr)
		w.start = *clock
		*clock = clock.Add(70 * time.Second)
		cp.mu.Lock()
		cp.countAvailableLocked()
		cp.mu.Unlock()
		return w
	}
	retries := func(w *world) int {
		w.cp.mu.Lock()
		defer w.cp.mu.Unlock()
		return w.cp.health.rec[relayA].retries
	}
	t.Run("an older attempt's sleep", func(t *testing.T) {
		w := build(t)
		if got := retries(w); got != 1 {
			t.Fatalf("the run-out re-try is booked as %d, want 1", got)
		}
		w.cp.noteRelayFailureSeen(0, w.oldSlot, w.oldCreds, relayA, w.oldStart, true, w.oldGen, true)
		if got := retries(w); got != 1 {
			t.Fatalf("an older attempt's sleep took the booking back: %d re-tries", got)
		}
	})
	t.Run("another re-try handed out since", func(t *testing.T) {
		w := build(t)
		*w.clock = w.clock.Add(probeBackoff(1)) // the second re-try is due
		addr, creds, slot := mustGet(t, w.cp, 2)
		if addr != relayA {
			t.Fatalf("the second re-try went to %s", addr)
		}
		gen := w.cp.handStampOf(2)
		w.cp.release(slot, creds, addr)
		start := *w.clock
		*w.clock = w.clock.Add(8 * time.Second)
		w.cp.noteRelayFailureSeen(2, slot, creds, relayA, start, true, gen, false) // awake: a failed re-try
		if got := retries(w); got != 2 {
			t.Fatalf("two failed re-tries are booked as %d", got)
		}
		w.cp.noteRelayFailureSeen(1, w.slot, w.creds, relayA, w.start, true, w.gen, true) // the first one's owner, late
		if got := retries(w); got != 2 {
			t.Fatalf("the first re-try's late word moved the count to %d", got)
		}
	})
}

// A review of 5d895e7, three findings on the pick's new order.

// 1. A relay heard beside its streak stands aside for an untried one only
// where the slot can SEAT a connection on what is handed in its place. With
// the other relay's quota full, or benched behind a 486, the heard relay —
// its seats free — is the address, as it was before the order changed; a
// park, with a seat at hand, is not.
func TestAHeardRelayStandsAsideOnlyForAnAddressWithASeat(t *testing.T) {
	for _, c := range []struct {
		what   string
		relays []string
		want   string
	}{
		{"the other relay free", []string{relayA, relayB}, "B"},
		{"the other relay's quota full", []string{relayA, relayB}, "A"},
		{"the other relay benched behind a 486", []string{relayA, relayB}, "A"},
		{"three relays: the second full, the third free", []string{relayA, relayB, relayC}, "A"},
	} {
		t.Run(c.what, func(t *testing.T) {
			cp, clock, heard := asleepPool(t, false, c.relays...)
			establish(t, cp, clock, 0, relayA)
			*clock = clock.Add(30 * time.Second)
			if addr, _, _ := failOn(t, cp, clock, 1, 8*time.Second, false); addr != relayA {
				t.Fatalf("conn 1 was handed %s, want A", addr)
			}
			heard[0] = *clock
			*clock = clock.Add(time.Second)
			switch {
			case strings.Contains(c.what, "full"):
				for conn := 2; conn < 2+connsPerSlot; conn++ { // ten seats on B, held
					if addr, _, _ := mustGet(t, cp, conn); addr != relayB {
						t.Fatalf("conn %d was handed %s, want B", conn, addr)
					}
				}
			case strings.Contains(c.what, "486"):
				addr, creds, slot := mustGet(t, cp, 2)
				if addr != relayB {
					t.Fatalf("conn 2 was handed %s, want B", addr)
				}
				cp.release(slot, creds, addr)
				cp.markSaturated(slot, creds, relayB)
			}
			if !streakOpen(cp, relayA) {
				t.Fatal("the fixture: A's streak is not open")
			}
			got := "park"
			if addr, _, _, err := cp.get(20, false); err == nil {
				got = map[string]string{relayA: "A", relayB: "B", relayC: "C"}[addr]
			}
			if got != c.want {
				t.Fatalf("the next connection: %s, want %s", got, c.want)
			}
		})
	}
}

// 2. What a connection found silent on the OLD network says nothing of where
// it dials on the new one: a path change clears the miss with the cursor, and
// a failure of an attempt begun before the change — reported behind it —
// moves neither.
func TestARelayFoundSilentOnTheOldNetworkIsNoMissOnTheNew(t *testing.T) {
	for _, late := range []bool{false, true} {
		t.Run(fmt.Sprintf("the failure reported behind the change=%v", late), func(t *testing.T) {
			cp, clock, _ := asleepPool(t, false, relayA, relayB)
			*clock = clock.Add(time.Second)
			addr, creds, slot := mustGet(t, cp, 1)
			if addr != relayA {
				t.Fatalf("conn 1 was handed %s, want A", addr)
			}
			gen := cp.handStampOf(1)
			cp.release(slot, creds, addr)
			start := *clock
			*clock = clock.Add(8 * time.Second)
			if !late {
				cp.noteRelayFailureSeen(1, slot, creds, relayA, start, true, gen, false)
			}
			cp.MarkInUseSlotsForPathChange()
			*clock = clock.Add(time.Second)
			if late {
				cp.noteRelayFailureSeen(1, slot, creds, relayA, start, true, gen, false)
			}
			cp.mu.Lock()
			cp.pauseAcquireUntil = time.Time{} // the change's own pause is over
			cursor := cp.cursor[1]
			cp.mu.Unlock()
			_, missed := cp.relayLeftUnanswered(1)
			if cursor != 0 || missed {
				t.Errorf("behind the path change: cursor %d, a miss on record %v — want 0 and none", cursor, missed)
			}
			if addr, _, _ := mustGet(t, cp, 1); addr != relayA {
				t.Fatalf("on the new network conn 1 was handed %s, want the credential's first", addr)
			}
		})
	}
}

// 3. A booking is taken back once: its owner's word, said twice, does not
// take a re-try off the count that was never booked.
func TestARunOutRetrysBookingIsTakenBackOnce(t *testing.T) {
	cp, clock, _ := asleepPool(t, true, relayA)
	cp.mu.Lock()
	cp.health.markLocked(cp.health.record(relayA), *clock)
	cp.mu.Unlock()
	*clock = clock.Add(relayProbeBackoffMin + time.Second)
	_, creds, slot := mustGet(t, cp, 0)
	gen := cp.handStampOf(0)
	cp.release(slot, creds, "attempt over")
	start := *clock
	*clock = clock.Add(70 * time.Second)
	var seen []int
	count := func() {
		cp.mu.Lock()
		cp.countAvailableLocked()
		seen = append(seen, cp.health.rec[relayA].retries)
		cp.mu.Unlock()
	}
	count() // the claim has run out: booked
	cp.noteRelayFailureSeen(0, slot, creds, relayA, start, true, gen, true)
	count()
	cp.noteRelayFailureSeen(0, slot, creds, relayA, start, true, gen, true)
	count()
	if fmt.Sprint(seen) != "[1 0 0]" {
		t.Fatalf("re-tries booked, taken back, taken back again: %v, want [1 0 0]", seen)
	}
}

// The pick inside one credential over small worlds — two relays or three; the
// first untried, with a streak nobody hears, or with a streak heard on its
// session; every relay's seats free, full, or (the others) benched behind a
// 486; the connection's cursor at 0, 1 or 2. 216 worlds. What the pick hands
// is the cursor's address of the whole walk — as it was before the heard
// relay stood aside — except where the first relay is heard beside its
// streak: then the cursor's address of the OTHERS where that has a seat, else
// the walk's own where that has one, else an address that has a seat. Where
// the address so found has a seat, the hand-out hands it; and, said from
// outside the rule, with the first relay heard and a seat anywhere the
// connection is seated.
func TestThePickInsideOneCredentialOverSmallWorlds(t *testing.T) {
	const (
		untried = iota
		streak
		streakHeard
	)
	const (
		free = iota
		full
		benched
	)
	worlds, wrong := 0, 0
	for _, relays := range [][]string{{relayA, relayB}, {relayA, relayB, relayC}} {
		others := relays[1:]
		combos := 1
		for range others {
			combos *= 3
		}
		for stateA := untried; stateA <= streakHeard; stateA++ {
			for seatA := free; seatA <= full; seatA++ {
				for combo := 0; combo < combos; combo++ {
					for cursor := 0; cursor < 3; cursor++ {
						worlds++
						seat := map[string]int{relayA: seatA}
						for i, c := 0, combo; i < len(others); i, c = i+1, c/3 {
							seat[others[i]] = c % 3
						}
						name := fmt.Sprintf("%d relays: A state %d, seats %v, cursor %d", len(relays), stateA, seat, cursor)
						cp, clock, heard := asleepPool(t, false, relays...)
						*clock = clock.Add(10 * time.Minute)
						T := *clock
						cp.mu.Lock()
						creds := cp.pool[0].creds
						cp.mu.Unlock()
						for relay, st := range seat {
							switch st {
							case full:
								cp.mu.Lock()
								for n := 0; n < connsPerSlot; n++ {
									cp.seatLocked(0, relay)
								}
								cp.mu.Unlock()
							case benched:
								cp.markSaturated(0, creds, relay)
							}
						}
						cp.mu.Lock()
						if stateA != untried {
							cp.health.failed(relayA, T.Add(-20*time.Second), true)
						}
						if stateA == streakHeard {
							if cp.handStamp == nil {
								cp.handStamp = map[int]uint64{}
							}
							cp.handStamp[20] = 1020
							cp.peerHandshakes[20] = peerHandshake{generation: 1020, relay: relayA,
								window: handshakeObservation{started: T.Add(-5 * time.Minute), ended: T.Add(-5*time.Minute + time.Second)}}
							heard[20] = T
						}
						cp.cursor[30] = cursor
						for relay, st := range seat { // the fixture is what it says
							if got := cp.seatableOnLocked(0, relay); got != (st == free) {
								t.Fatalf("%s: the fixture — %s seatable=%v", name, relay, got)
							}
						}
						walk := relays[cursor%len(relays)] // the cursor's address of the whole walk: the pick as it always was
						var seats []string
						for _, relay := range relays {
							if seat[relay] == free {
								seats = append(seats, relay)
							}
						}
						want := walk
						if stateA == streakHeard {
							switch in := others[cursor%len(others)]; {
							case seat[in] == free:
								want = in // the heard relay stands aside for an address with a seat
							case seat[walk] == free:
								// nothing stands aside: the walk's own address
							case len(seats) > 0:
								want = seats[cursor%len(seats)] // no seat on the walk's address: one that has a seat
							}
						}
						got := cp.peekAddrLocked(0, 30)
						cp.mu.Unlock()
						addr, _, _, err := cp.get(30, false)
						bad := ""
						switch {
						case got != want:
							bad = fmt.Sprintf("the pick is %s, want %s", got, want)
						case seat[want] == free && (err != nil || addr != want):
							bad = fmt.Sprintf("%s has a seat, and the hand-out gave %q (%v)", want, addr, err)
						// Stated from OUTSIDE the rule: a relay heard beside its streak
						// makes the credential ready, so with a seat anywhere on it the
						// connection is seated — on an address that has one.
						case stateA == streakHeard && len(seats) > 0 && (err != nil || seat[addr] != free):
							bad = fmt.Sprintf("A is heard and %d address(es) have a seat, and the hand-out gave %q (%v)", len(seats), addr, err)
						}
						if bad != "" {
							if wrong++; wrong <= 6 {
								t.Errorf("%s: %s", name, strings.NewReplacer(relayA, "A", relayB, "B", relayC, "C").Replace(bad))
							}
						}
					}
				}
			}
		}
	}
	if worlds != 216 {
		t.Fatalf("%d worlds, want 216", worlds)
	}
	if wrong > 0 {
		t.Errorf("%d of %d worlds wrong", wrong, worlds)
	}
}

// A review of 14625b4: the walk over the whole round could hand the very
// address that had just been found to have no seat. One connection times out
// on A — heard on its session — is handed B and meets a 486 there; its cursor
// stands on B, B is benched, and A has seats: it is handed A, not parked. So
// under the user's own relay without a quota ahead of VK's; and with three
// relays, the first two full and the third free, the third.
func TestAConnectionIsNotParkedBesideASeatWhereARelayIsHeard(t *testing.T) {
	for _, c := range []struct {
		what    string
		servers string
	}{
		{"two relays of VK's", ""},
		{"the own relay without a quota, ahead of VK's", relayA + ":0," + TURNServersVK},
	} {
		t.Run(c.what, func(t *testing.T) {
			var cp *credPool
			var clock *time.Time
			var heard map[int]time.Time
			if c.servers == "" {
				cp, clock, heard = asleepPool(t, false, relayA, relayB)
			} else {
				cp, clock, heard = asleepPool(t, false, relayB)
				servers, err := ParseTURNServers(c.servers)
				if err != nil {
					t.Fatal(err)
				}
				cp.setOverride(turnOverride{servers: servers})
			}
			establish(t, cp, clock, 0, relayA)
			*clock = clock.Add(30 * time.Second)
			if addr, _, _ := failOn(t, cp, clock, 1, 8*time.Second, false); addr != relayA {
				t.Fatalf("conn 1 was handed %s, want A", addr)
			}
			heard[0] = *clock
			*clock = clock.Add(time.Second)
			addr, creds, slot := mustGet(t, cp, 1)
			if addr != relayB {
				t.Fatalf("behind A's silence conn 1 was handed %s, want B", addr)
			}
			cp.release(slot, creds, addr)
			cp.markSaturated(slot, creds, relayB)
			for ask := 0; ask < 3; ask++ {
				*clock = clock.Add(time.Second)
				heard[0] = *clock
				addr, creds, slot, err := cp.get(1, false)
				if err != nil || addr != relayA {
					t.Fatalf("ask %d behind B's 486: handed %q (%v), want A — it is heard and has seats", ask, addr, err)
				}
				cp.release(slot, creds, addr)
			}
		})
	}
	t.Run("three relays: the first two full, the third free", func(t *testing.T) {
		cp, clock, heard := asleepPool(t, false, relayA, relayB, relayC)
		establish(t, cp, clock, 0, relayA)
		*clock = clock.Add(30 * time.Second)
		if addr, _, _ := failOn(t, cp, clock, 1, 8*time.Second, false); addr != relayA {
			t.Fatalf("conn 1 was handed %s, want A", addr)
		}
		heard[0] = *clock
		cp.mu.Lock()
		for n := 0; n < connsPerSlot; n++ {
			cp.seatLocked(0, relayB)
		}
		for cp.roomOnLocked(0, relayA) {
			cp.seatLocked(0, relayA)
		}
		cp.mu.Unlock()
		*clock = clock.Add(time.Second)
		if addr, _, _, err := cp.get(20, false); err != nil || addr != relayC {
			t.Fatalf("A and B full, C free: handed %q (%v), want C", addr, err)
		}
	})
}

// …and where the heard relay takes no NEW connections at all: behind the
// other relay's 486 the connection is handed it once more — and behind THAT
// timeout not again. With a slot to mint into, a fresh credential seats it;
// handed its silent relay over and over it would never have asked for one.
// With nothing to mint into the ask is refused once — a wait — and the relay
// is all there is: handed again.
func TestAHeardRelayThatTakesNoNewConnectionsIsNotHandedOverAndOver(t *testing.T) {
	for _, c := range []struct {
		what  string
		slots int
		want  string
		mints int32
	}{
		{"a slot to mint into", 3, "A B", 1},
		{"no slot to mint into", 1, "A park A", 0},
	} {
		t.Run(c.what, func(t *testing.T) {
			cp, mints, clock := relayPoolN(t, "", c.slots, relayA, relayB)
			heard := map[int]time.Time{}
			cp.heardAt = func(conn int) int64 {
				if at, ok := heard[conn]; ok {
					return at.UnixNano()
				}
				return 0
			}
			cp.seedSlot(0, relayA, &TURNCreds{Username: futureUser("old sessions only"), Password: "pw", Address: relayA, Addresses: []string{relayA, relayB}})
			establish(t, cp, clock, 0, relayA)
			*clock = clock.Add(30 * time.Second)
			if addr, _, _ := failOn(t, cp, clock, 1, 8*time.Second, false); addr != relayA {
				t.Fatalf("conn 1 was handed %s, want A", addr)
			}
			heard[0] = *clock
			*clock = clock.Add(time.Second)
			addr, creds, slot := mustGet(t, cp, 1)
			if addr != relayB {
				t.Fatalf("behind A's silence conn 1 was handed %s, want B", addr)
			}
			cp.release(slot, creds, addr)
			cp.markSaturated(slot, creds, relayB)
			var handed []string
			before := mints.Load()
			for ask := 0; ask < 3; ask++ {
				*clock = clock.Add(time.Second)
				heard[0] = *clock
				addr, creds, slot, err := cp.get(1, false)
				if err != nil {
					handed = append(handed, "park")
					continue
				}
				handed = append(handed, map[string]string{relayA: "A", relayB: "B"}[addr])
				gen := cp.handStampOf(1)
				start := *clock
				*clock = clock.Add(8 * time.Second)
				heard[0] = *clock
				if addr == relayB { // a fresh credential's seat on B
					cp.noteAllocatedAt(slot, creds, addr, start, gen)
					break
				}
				cp.release(slot, creds, addr)
				cp.noteRelayFailureSeen(1, slot, creds, addr, start, true, gen, false)
			}
			if got := strings.Join(handed, " "); got != c.want || mints.Load()-before != c.mints {
				t.Fatalf("handed %s with %d minted, want %s with %d", got, mints.Load()-before, c.want, c.mints)
			}
		})
	}
}

// A review of 374dafa: one address of memory guards against a loop of one.
// A serves its old sessions and takes no new ones; B answers 486 on the
// credential in hand and is free on a fresh one; every other relay of the
// credential is silent — two to six addresses, B at each place behind A: 15
// worlds, on the pool's own hand-out and a clock the test owns (an attempt
// five seconds, a second between two; a hundred asks at most). In each the
// connection comes up — on a fresh credential's B — where with one address
// remembered it went round the silent ones for the whole ten minutes and
// asked VK for nothing.
func TestBesideAHeardRelayAConnectionDoesNotGoRoundTheSilentOnes(t *testing.T) {
	worlds, stuck := 0, 0
	for n := 2; n <= 6; n++ {
		for placeB := 1; placeB < n; placeB++ {
			worlds++
			relays := make([]string, n)
			name := map[string]string{}
			for i := range relays {
				relays[i] = fmt.Sprintf("203.0.113.%d:19302", 40+i)
				name[relays[i]] = fmt.Sprintf("s%d", i) // a silent one
			}
			a, b := relays[0], relays[placeB]
			name[a], name[b] = "A", "B"
			cp, mints, clock := relayPoolN(t, "", 4, relays...)
			heard := map[int]time.Time{}
			cp.heardAt = func(conn int) int64 {
				if at, ok := heard[conn]; ok {
					return at.UnixNano()
				}
				return 0
			}
			old := futureUser("in hand")
			cp.seedSlot(0, a, &TURNCreds{Username: old, Password: "pw", Address: a, Addresses: relays})
			establish(t, cp, clock, 0, a)
			*clock = clock.Add(30 * time.Second)
			began := *clock
			before := mints.Load()
			var seq []string
			up := false
			for ask := 0; ask < 100 && !up; ask++ {
				*clock = clock.Add(time.Second)
				heard[0] = *clock // the standing session on A hears all the while
				addr, creds, slot, err := cp.get(1, false)
				if err != nil {
					seq = append(seq, "park")
					*clock = clock.Add(5 * time.Second)
					continue
				}
				seq = append(seq, fmt.Sprintf("%s%d", name[addr], slot))
				gen := cp.handStampOf(1)
				start := *clock
				switch {
				case addr == b && creds.Username != old:
					cp.noteAllocatedAt(slot, creds, addr, start, gen)
					up = true
				case addr == b:
					cp.release(slot, creds, addr)
					cp.markSaturated(slot, creds, addr)
				default:
					*clock = clock.Add(5 * time.Second)
					heard[0] = *clock
					cp.release(slot, creds, addr)
					cp.noteRelayFailureSeen(1, slot, creds, addr, start, true, gen, false)
				}
			}
			if len(seq) > 12 {
				seq = append(seq[:12], "…")
			}
			t.Logf("SWEEP %d relays, B at %d: up=%v after %v, %d minted: %s", n, placeB, up, clock.Sub(began).Round(time.Second), mints.Load()-before, strings.Join(seq, " "))
			if !up || mints.Load()-before != 1 || len(seq) > 2*n+2 {
				stuck++
			}
		}
	}
	if worlds != 15 {
		t.Fatalf("%d worlds, want 15", worlds)
	}
	if stuck > 0 {
		t.Errorf("in %d of %d worlds the connection did not come up on ONE mint within 2n+2 asks", stuck, worlds)
	}
}

// Whom a run of silent relays keeps out, and whom not: the connection that
// found them silent — once; not another connection; not in cookie mode, nor
// under a fixed list (there a mint brings no other seat); and not once
// something answered the connection in between.
func TestARunOfSilentRelaysKeepsOutOnlyTheConnectionThatFoundThem(t *testing.T) {
	// A heard, B silent; conn 1 times out on both — its run is {A, B}.
	both := func(t *testing.T, cp *credPool, clock *time.Time, heard map[int]time.Time) {
		t.Helper()
		establish(t, cp, clock, 0, relayA)
		*clock = clock.Add(30 * time.Second)
		for i, want := range []string{relayA, relayB} {
			heard[0] = *clock
			if addr, _, _ := failOn(t, cp, clock, 1, 5*time.Second, false); addr != want {
				t.Fatalf("attempt %d of conn 1 was handed %s", i, addr)
			}
			heard[0] = *clock
			*clock = clock.Add(time.Second)
		}
	}
	handed := func(cp *credPool, conn int) string {
		addr, creds, slot, err := cp.get(conn, false)
		if err != nil {
			return "refused"
		}
		cp.release(slot, creds, addr)
		return map[string]string{relayA: "A", relayB: "B"}[addr]
	}
	t.Run("the connection itself, once; another connection not at all", func(t *testing.T) {
		cp, clock, heard := asleepPool(t, false, relayA, relayB)
		both(t, cp, clock, heard)
		if got := handed(cp, 2); got == "refused" {
			t.Fatal("conn 2, which found nothing silent itself, was refused")
		}
		if got := handed(cp, 1); got != "refused" {
			t.Fatalf("conn 1, both relays just silent to it, was handed %s", got)
		}
		if got := handed(cp, 1); got == "refused" {
			t.Fatal("conn 1 was refused a second time: the run outlived its one refusal")
		}
	})
	t.Run("a fixed list", func(t *testing.T) {
		cp, clock, heard := asleepPool(t, false, relayC)
		cp.setOverride(turnOverride{servers: []string{relayA, relayB}})
		both(t, cp, clock, heard)
		if got := handed(cp, 1); got == "refused" {
			t.Fatal("under a fixed list — nothing to mint for — conn 1 was refused")
		}
	})
	t.Run("an answer in between", func(t *testing.T) {
		cp, clock, heard := asleepPool(t, false, relayA, relayB, relayC)
		establish(t, cp, clock, 0, relayA)
		*clock = clock.Add(30 * time.Second)
		heard[0] = *clock
		failOn(t, cp, clock, 1, 5*time.Second, false) // A: silent
		heard[0] = *clock
		addr, creds, slot := mustGet(t, cp, 1) // then an address that ANSWERS, with a 486
		cp.release(slot, creds, addr)
		cp.markSaturated(slot, creds, addr)
		third := map[string]string{relayB: relayC, relayC: relayB}[addr]
		if got, _, _ := failOn(t, cp, clock, 1, 5*time.Second, false); got != third { // the third: silent
			t.Fatalf("behind the 486 conn 1 was handed %s, want the third relay", got)
		}
		heard[0] = *clock
		// The run is the third relay alone: A, silent to it BEFORE the answer, is handed.
		if got := handed(cp, 1); got != "A" {
			t.Fatalf("behind an answer and one more silence conn 1 was handed %s, want A", got)
		}
	})
	t.Run("nobody heard", func(t *testing.T) {
		// Both relays silent to conn 1 and heard by no session; VK then
		// answers a later request — both streaks void, both relays untried.
		// The connection is handed one at once, as it always was: the run
		// keeps a connection out only where a relay's VOICE keeps the
		// credential ready with nothing to end the walk.
		cp, clock, _ := asleepPool(t, false, relayA, relayB)
		*clock = clock.Add(30 * time.Second)
		for range 2 {
			failOn(t, cp, clock, 1, 5*time.Second, false)
			*clock = clock.Add(time.Second)
		}
		cp.mu.Lock()
		cp.noteVKAnsweredLocked(*clock)
		cp.mu.Unlock()
		*clock = clock.Add(time.Second)
		if got := handed(cp, 1); got == "refused" {
			t.Fatal("with nobody heard conn 1 was refused the relays an answer had just made untried")
		}
	})
	t.Run("a path change", func(t *testing.T) {
		cp, clock, heard := asleepPool(t, false, relayA, relayB)
		both(t, cp, clock, heard)
		cp.MarkInUseSlotsForPathChange()
		cp.mu.Lock()
		cp.pauseAcquireUntil = time.Time{}
		runs := len(cp.silentRuns)
		cp.mu.Unlock()
		if runs != 0 {
			t.Fatalf("%d run(s) outlived the path change", runs)
		}
	})
}

// A run refuses ONCE, whatever the credentials. Where a fresh credential does
// not help either — it names the same relays, the heard one that takes no new
// connections and a silent one — the pool is asked once, not once a pass: the
// run, spent, only sorts the pick, the connection goes on over the relays of
// both credentials as it went on over one before, and VK is left alone.
func TestARunRefusesOnceAndAFreshCredentialThatDoesNotHelpIsNotMintedForAgain(t *testing.T) {
	cp, mints, clock := relayPoolN(t, "", 12, relayA, relayC)
	heard := map[int]time.Time{}
	cp.heardAt = func(conn int) int64 {
		if at, ok := heard[conn]; ok {
			return at.UnixNano()
		}
		return 0
	}
	cp.seedSlot(0, relayA, &TURNCreds{Username: futureUser("in hand"), Password: "pw", Address: relayA, Addresses: []string{relayA, relayC}})
	establish(t, cp, clock, 0, relayA)
	*clock = clock.Add(30 * time.Second)
	before := mints.Load()
	var slots []int
	for ask := 0; ask < 12; ask++ {
		*clock = clock.Add(time.Second)
		heard[0] = *clock
		addr, creds, slot, err := cp.get(1, false)
		if err != nil {
			slots = append(slots, -1)
			continue
		}
		slots = append(slots, slot)
		gen := cp.handStampOf(1)
		start := *clock
		*clock = clock.Add(5 * time.Second)
		heard[0] = *clock
		cp.release(slot, creds, addr)
		cp.noteRelayFailureSeen(1, slot, creds, addr, start, true, gen, false)
	}
	onFresh, backOnFirst, refused := -1, 0, 0
	for i, slot := range slots {
		switch {
		case slot < 0:
			refused++
		case slot != 0 && onFresh < 0:
			onFresh = i
		case slot == 0 && onFresh >= 0:
			backOnFirst++
		}
	}
	if got := mints.Load() - before; got != 1 || onFresh != 2 || backOnFirst == 0 || refused != 0 {
		t.Fatalf("slots %v, %d minted — want two tries on the first credential, ONE mint, and the connection back on the first credential's relays behind it, no ask refused", slots, got)
	}
}

// Before a credential is refused to a connection for its run, the walk goes
// to every seat the connection has NOT itself found silent: here the cursor's
// address and one more are of its run, a third relay — silent to somebody
// else, never to this connection — has a seat. It is handed that one; nothing
// is refused and nothing minted.
func TestTheWalkTriesASeatOutsideTheRunBeforeTheCredentialIsRefused(t *testing.T) {
	cp, mints, clock := relayPoolN(t, "", 3, relayA, relayB, relayC)
	heard := map[int]time.Time{}
	cp.heardAt = func(conn int) int64 {
		if at, ok := heard[conn]; ok {
			return at.UnixNano()
		}
		return 0
	}
	cp.seedSlot(0, relayA, &TURNCreds{Username: futureUser("in hand"), Password: "pw", Address: relayA, Addresses: []string{relayA, relayB, relayC}})
	establish(t, cp, clock, 0, relayA)
	*clock = clock.Add(30 * time.Second)
	// Conn 1: A (heard, silent to it), then one of the other two (silent) —
	// its run is those two.
	heard[0] = *clock
	if addr, _, _ := failOn(t, cp, clock, 1, 5*time.Second, false); addr != relayA {
		t.Fatalf("conn 1 was handed %s first, want A", addr)
	}
	heard[0] = *clock
	*clock = clock.Add(time.Second)
	second, _, _ := failOn(t, cp, clock, 1, 5*time.Second, false)
	third := map[string]string{relayB: relayC, relayC: relayB}[second]
	if third == "" {
		t.Fatalf("conn 1 was handed %s second", second)
	}
	heard[0] = *clock
	*clock = clock.Add(time.Second)
	cp.mu.Lock()
	cp.health.failed(third, clock.Add(-time.Second), true) // the third: silent to ANOTHER connection, never to this one
	cp.cursor[1] = 3                                       // the walk's own address is A again — of the run
	cp.mu.Unlock()
	before := mints.Load()
	addr, _, slot, err := cp.get(1, false)
	if err != nil || addr != third || slot != 0 || mints.Load() != before {
		t.Fatalf("handed %q on slot %d (%v), %d minted — want the third relay on the credential in hand, nothing minted", map[string]string{relayA: "A", second: "the second", third: "the third"}[addr], slot, err, mints.Load()-before)
	}
}

// Moving to another credential the connection leaves its run behind — but not
// the relay its latest attempt has just found silent: where the other
// credential's walk would hand that very relay, it hands the next.
func TestTheRelayJustFoundSilentIsNotTheFirstAddressOnAnotherCredential(t *testing.T) {
	cp, _, clock := relayPoolN(t, "", 2, relayA, relayB)
	heard := map[int]time.Time{}
	cp.heardAt = func(conn int) int64 {
		if at, ok := heard[conn]; ok {
			return at.UnixNano()
		}
		return 0
	}
	for slot := 0; slot < 2; slot++ {
		cp.seedSlot(slot, relayA, &TURNCreds{Username: futureUser(fmt.Sprintf("credential %d", slot)), Password: "pw", Address: relayA, Addresses: []string{relayA, relayB}})
	}
	establish(t, cp, clock, 0, relayA)
	*clock = clock.Add(30 * time.Second)
	cp.mu.Lock()
	cp.health.failed(relayA, clock.Add(-10*time.Second), true) // A: silent to a new connection…
	for cp.roomOnLocked(0, relayA) {                           // …and full on the first credential
		cp.seatLocked(0, relayA)
	}
	cp.mu.Unlock()
	heard[0] = *clock // …and heard on its session
	*clock = clock.Add(time.Second)
	if addr, slot, _ := failOn(t, cp, clock, 1, 5*time.Second, false); addr != relayB || slot != 0 {
		t.Fatalf("conn 1 was handed %s on slot %d, want B on its own slot", addr, slot)
	}
	heard[0] = *clock
	*clock = clock.Add(time.Second)
	addr, _, slot, err := cp.get(1, false)
	if err != nil || slot != 1 || addr != relayA {
		t.Fatalf("behind B's silence on the first credential: %q on slot %d (%v) — want A on the other credential, not B again", map[string]string{relayA: "A", relayB: "B"}[addr], slot, err)
	}
}

// A review of a4a881f, three findings on the run of silent relays.

// heardPool: a pool of `slots` slots whose mint names relays, `cached`
// credentials of those relays seeded into the first slots, conn 0's session
// up on the first relay and a clock of what each connection last heard.
func heardPool(t *testing.T, slots, cached int, relays ...string) (*credPool, *atomic.Int32, *time.Time, map[int]time.Time) {
	t.Helper()
	cp, mints, clock := relayPoolN(t, "", slots, relays...)
	heard := map[int]time.Time{}
	cp.heardAt = func(conn int) int64 {
		if at, ok := heard[conn]; ok {
			return at.UnixNano()
		}
		return 0
	}
	for slot := 0; slot < cached; slot++ {
		cp.seedSlot(slot, relays[0], &TURNCreds{Username: futureUser(fmt.Sprintf("cached %d", slot)), Password: "pw", Address: relays[0], Addresses: relays})
	}
	return cp, mints, clock, heard
}

// asksOf runs conn 1's asks: what it is handed (a letter and the slot), every
// attempt on `silent` relays timing out, `answers486` answering 486 on a
// cached credential and accepting on a fresh one. It stops when the
// connection is up, or after `asks`.
func asksOf(t *testing.T, cp *credPool, clock *time.Time, heard map[int]time.Time, names map[string]string, answers486 string, asks int) string {
	t.Helper()
	var seq []string
	for ask := 0; ask < asks; ask++ {
		*clock = clock.Add(time.Second)
		heard[0] = *clock
		addr, creds, slot, err := cp.get(1, false)
		if err != nil {
			seq = append(seq, "park")
			*clock = clock.Add(5 * time.Second)
			continue
		}
		seq = append(seq, fmt.Sprintf("%s%d", names[addr], slot))
		gen := cp.handStampOf(1)
		start := *clock
		switch {
		case addr == answers486 && !strings.Contains(creds.Username, "cached"):
			cp.noteAllocatedAt(slot, creds, addr, start, gen)
			return strings.Join(seq, " ")
		case addr == answers486:
			cp.release(slot, creds, addr)
			cp.markSaturated(slot, creds, addr)
		default:
			*clock = clock.Add(5 * time.Second)
			heard[0] = *clock
			cp.release(slot, creds, addr)
			cp.noteRelayFailureSeen(1, slot, creds, addr, start, true, gen, false)
		}
	}
	return strings.Join(seq, " ")
}

// 1. Several cached credentials of the same relays: A heard and silent to
// every new attempt, B benched behind a 486 on each of them and free on a
// fresh one, a slot to mint into. A relay's silence is the relay's, whatever
// credential the attempt was made on: the run is the connection's. Kept per
// credential it went A, A, A… between the credentials, each handing its only
// seat, and the mint that seats it at once was never asked for — and with a
// third, silent relay in each, A, C on the one and A, C on the other.
func TestBetweenCachedCredentialsAConnectionIsNotHandedTheRelayItJustFoundSilent(t *testing.T) {
	names := map[string]string{relayA: "A", relayB: "B"}
	for _, c := range []struct {
		what    string
		cached  int
		servers string
		want    string
	}{
		{"two cached credentials", 2, "", "A0 B2"},
		{"three cached credentials", 3, "", "A0 B3"},
		{"the own relay without a quota, ahead of VK's", 2, relayA + ":0," + TURNServersVK, "A0 B2"},
		{"two cached credentials of three relays", 2, "three", "A0 C0 B2"},
	} {
		t.Run(c.what, func(t *testing.T) {
			var cp *credPool
			var mints *atomic.Int32
			var clock *time.Time
			var heard map[int]time.Time
			switch c.servers {
			case "":
				cp, mints, clock, heard = heardPool(t, c.cached+1, c.cached, relayA, relayB)
			case "three":
				names[relayC] = "C" // silent
				cp, mints, clock, heard = heardPool(t, c.cached+1, c.cached, relayA, relayB, relayC)
			default:
				cp, mints, clock, heard = heardPool(t, c.cached+1, c.cached, relayB)
				servers, err := ParseTURNServers(c.servers)
				if err != nil {
					t.Fatal(err)
				}
				cp.setOverride(turnOverride{servers: servers})
			}
			establish(t, cp, clock, 0, relayA)
			*clock = clock.Add(30 * time.Second)
			cp.mu.Lock()
			var creds []*TURNCreds
			for slot := 0; slot < c.cached; slot++ {
				creds = append(creds, cp.pool[slot].creds)
			}
			cp.mu.Unlock()
			for slot, cr := range creds {
				// B took this credential's ten once, and answers 486 now: its quota —
				// not a fresh credential's refusal, which would pause the minting.
				cp.noteAllocatedAt(slot, cr, relayB, *clock, 0)
				cp.markSaturated(slot, cr, relayB)
			}
			before := mints.Load()
			got := asksOf(t, cp, clock, heard, names, relayB, 8)
			if got != c.want || mints.Load()-before != 1 {
				t.Fatalf("handed %s with %d minted, want %s with 1", got, mints.Load()-before, c.want)
			}
		})
	}
}

// 2. Under a fixed list a run keeps nobody out — and so it does not sort the
// pick either: the connection goes on over the list's relays, as it did, with
// one slot or with three, and nothing is minted for the list's silence.
func TestUnderAFixedListTheRunNeitherRefusesNorSorts(t *testing.T) {
	names := map[string]string{relayA: "A", relayB: "B", relayC: "C"}
	for _, first := range []string{relayA, relayA + ":0"} {
		for _, slots := range []int{1, 3} {
			t.Run(fmt.Sprintf("quota of the first %q, %d slot(s)", strings.TrimPrefix(first, relayA), slots), func(t *testing.T) {
				cp, mints, clock, heard := heardPool(t, slots, 1, relayA, relayB, relayC)
				servers, err := ParseTURNServers(first + "," + relayB + "," + relayC)
				if err != nil {
					t.Fatal(err)
				}
				cp.setOverride(turnOverride{servers: servers})
				establish(t, cp, clock, 0, relayA)
				*clock = clock.Add(30 * time.Second)
				before := mints.Load()
				got := asksOf(t, cp, clock, heard, names, relayB, 9)
				// A, the two others in the cursor's order, then A and C in turn for good.
				if (got != "A0 B0 C0 A0 C0 A0 C0 A0 C0" && got != "A0 C0 B0 C0 A0 C0 A0 C0 A0") || mints.Load() != before {
					t.Fatalf("handed %s with %d minted, want the list gone over — A, B and C once, then A and C in turn — and none minted", got, mints.Load()-before)
				}
			})
		}
	}
}

// 3. An ask that ends with no seat ends the run IT saw — not the run a newer
// attempt of the same connection has begun meanwhile (a Resume or a
// ForceReconnect starts the new session without waiting for the old one): an
// old ask is still out for a credential; the new one is handed A and finds it
// silent; the old ask's mint fails — and the new run stands.
func TestAnOlderAsksEndDoesNotEndANewerRun(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	cp := newCredPool(ctx, 2, 2*time.Minute, "", func(bool, int) (string, *TURNCreds, error) {
		close(started)
		<-release
		return "", nil, fmt.Errorf("the mint failed")
	})
	clock := time.Now()
	cp.health.now = func() time.Time { return clock }
	done := make(chan error, 1)
	go func() {
		_, _, _, err := cp.get(1, false) // the OLD ask: an empty pool, a mint under way
		done <- err
	}()
	<-started
	cp.seedSlot(0, relayA, &TURNCreds{Username: futureUser("in hand"), Password: "pw", Address: relayA, Addresses: []string{relayA, relayB}})
	addr, creds, slot := mustGet(t, cp, 1) // the NEW attempt of the same connection
	gen := cp.handStampOf(1)
	cp.release(slot, creds, addr)
	cp.noteRelayFailureSeen(1, slot, creds, addr, clock, true, gen, false)
	cp.mu.Lock()
	for _, relay := range []string{relayA, relayB} { // nothing left for the old ask to be seated on
		for cp.roomOnLocked(0, relay) {
			cp.seatLocked(0, relay)
		}
	}
	cp.mu.Unlock()
	close(release)
	if err := <-done; err == nil {
		t.Fatal("the fixture: the old ask was seated")
	}
	cp.mu.Lock()
	run := cp.silentRuns[1]
	cp.mu.Unlock()
	if run == nil || !run.addrs[addr] {
		t.Fatal("the older ask's end took the newer attempt's run with it")
	}
}

// A review of 2084480 (2026-12-24), two findings on the run of silent relays:
//
//  1. a run that had had its one refusal still kept its relays OUT of the
//     pick's last step: with every seat of a credential on a relay of the run,
//     the pick came back to an address with no seat (B, benched), the slot was
//     passed over for the bench before anybody asked whether the run was
//     spent, and a credential was minted at every second ask — fifty in a
//     hundred where the fresh ones name another silent relay;
//  2. the refusal was noted by WHOEVER found no slot: an older ask of the same
//     connection, out for a mint since before the run began, came back from
//     its failed mint, found no slot and marked the newer attempt's run
//     refused — the next cached credential handed to it spent the run, and the
//     mint that would have seated the connection was never asked for.

// The table of the run's worlds: what the cached credentials name × what a
// fresh one names (the same relays again, or — as VK does in December — new
// ones at every mint) × how many are cached × where the connection's cursor
// stands × whether B's bench stands already or is met in the walk × WHEN the
// mint's answer comes: beside the silence, or behind it. A carries its old
// session and takes no new one; B answers 486 on a cached credential and
// accepts on a fresh one; every other relay is silent.
//
// 🚫 The last dimension is the fixture's own, and every other test of this
// file has it at ONE value: the pool reads a mint's start off the machine's
// clock and a test stamps its failures with a fake one. A fake clock AHEAD of
// the machine's (every other test) puts each mint's start before the
// failures — an answer in flight beside the silence: the heard relay's streak
// is spared, the unheard ones are marked. A fake clock an hour BEHIND puts it
// after them — the ordinary order for one connection (it times out, asks, and
// the pool mints): the answer ends every silent streak, the heard relay's
// too, and nothing is heard beside a streak until the next miss. The review's
// fifty mints live there.
//
// Said from outside the rule's steps:
//
//   - a fresh credential that names B brings the connection up, on ONE mint;
//   - where the pool never leaves the connection without an address, VK is
//     asked three times at most, all in the first dozen asks — a mint for a
//     bench under the cursor, the run's one refusal, and once more where the
//     first answer ended the streak the run is read beside;
//   - the pool leaves it without an address only in the dead-mint pause's
//     worlds (the same relays minted again, their marks made by a mint's
//     answer beside the silence), at that pause's pace.
func TestTheRunsWorldsCostOneMint(t *testing.T) {
	relayOf := map[rune]string{'A': relayA, 'B': relayB, 'C': relayC, 'D': relayD}
	names := map[string]string{relayA: "A", relayB: "B", relayC: "C", relayD: "D"}
	list := func(s string) []string {
		var out []string
		for _, c := range s {
			out = append(out, relayOf[c])
		}
		return out
	}
	type world struct {
		old, fresh      string
		cached, cursor  int
		benched         bool
		newEach, behind bool
	}
	type outcome struct {
		up                            bool
		asks, minted, lastMint, parks int
		seq                           string
	}
	run := func(w world) outcome {
		var mints atomic.Int32
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cp := newCredPool(ctx, 12, 2*time.Minute, "", func(_ bool, slot int) (string, *TURNCreds, error) {
			n := mints.Add(1)
			var relays []string
			for _, c := range w.fresh {
				switch {
				case w.newEach && c == 'C':
					relays = append(relays, fmt.Sprintf("198.51.100.%d:19302", 10+2*n))
				case w.newEach && c == 'D':
					relays = append(relays, fmt.Sprintf("198.51.100.%d:19302", 11+2*n))
				default:
					relays = append(relays, relayOf[c])
				}
			}
			return relays[0], &TURNCreds{Username: futureUser(fmt.Sprintf("fresh-%d-%d", slot, n)), Password: "p", Address: relays[0], Addresses: relays}, nil
		})
		clock := time.Now()
		if w.behind {
			clock = clock.Add(-time.Hour)
		}
		cp.health.now = func() time.Time { return clock }
		heard := map[int]time.Time{}
		cp.heardAt = func(conn int) int64 {
			if at, ok := heard[conn]; ok {
				return at.UnixNano()
			}
			return 0
		}
		var creds []*TURNCreds
		for slot := 0; slot < w.cached; slot++ {
			cr := &TURNCreds{Username: futureUser(fmt.Sprintf("cached-%d", slot)), Password: "pw", Address: relayA, Addresses: list(w.old)}
			cp.seedSlot(slot, relayA, cr)
			creds = append(creds, cr)
		}
		establish(t, cp, &clock, 0, relayA)
		clock = clock.Add(30 * time.Second)
		for slot, cr := range creds {
			// B took this credential's ten once: its 486 is its quota — not a
			// fresh credential's refusal, which would pause the minting.
			cp.noteAllocatedAt(slot, cr, relayB, clock, 0)
			if w.benched {
				cp.markSaturated(slot, cr, relayB)
			}
		}
		cp.mu.Lock()
		cp.cursor[1] = w.cursor
		cp.mu.Unlock()
		var seq []string
		o := outcome{lastMint: -1}
		for ; o.asks < 100 && !o.up; o.asks++ {
			clock = clock.Add(time.Second)
			heard[0] = clock
			had := mints.Load()
			addr, cr, slot, err := cp.get(1, false)
			if mints.Load() != had {
				o.lastMint = o.asks
			}
			if err != nil {
				o.parks++
				seq = append(seq, "park")
				clock = clock.Add(5 * time.Second)
				continue
			}
			name := names[addr]
			if name == "" {
				name = "n" // a relay new with this mint
			}
			seq = append(seq, fmt.Sprintf("%s%d", name, slot))
			gen := cp.handStampOf(1)
			clock = clock.Add(time.Millisecond) // the attempt begins behind the hand-out
			start := clock
			switch {
			case addr == relayB && !strings.Contains(cr.Username, "cached"):
				cp.noteAllocatedAt(slot, cr, addr, start, gen)
				o.up = true
			case addr == relayB:
				cp.release(slot, cr, addr)
				cp.markSaturated(slot, cr, addr)
			default:
				clock = clock.Add(5 * time.Second)
				heard[0] = clock
				cp.release(slot, cr, addr)
				cp.noteRelayFailureSeen(1, slot, cr, addr, start, true, gen, false)
			}
		}
		o.minted = int(mints.Load())
		if len(seq) > 14 {
			seq = append(seq[:14], "…")
		}
		o.seq = strings.Join(seq, " ")
		return o
	}

	// The review's own rows, in the order it met them: the mint behind the
	// silence, one cached credential, B's bench standing. Fifty and twenty-five
	// mints in a hundred asks for the second and the third before the fix.
	for _, row := range []struct{ old, fresh string }{{"AC", "AC"}, {"AB", "C"}, {"AB", "CD"}, {"AB", "AC"}} {
		o := run(world{old: row.old, fresh: row.fresh, cached: 1, benched: strings.Contains(row.old, "B"), behind: true})
		if o.minted != 1 || o.parks != 0 {
			t.Errorf("cached %s, fresh %s: %d minted in %d asks, %d parks — want one mint: %s", row.old, row.fresh, o.minted, o.asks, o.parks, o.seq)
		}
	}

	worlds, wrong := 0, 0
	for _, newEach := range []bool{false, true} {
		for _, behind := range []bool{false, true} {
			for _, old := range []string{"AB", "AC", "ABC", "ACB"} {
				for _, fresh := range []string{"C", "CD", "AC", "ACD", "AB", "B", "DB"} {
					for cached := 1; cached <= 2; cached++ {
						for cursor := 0; cursor < 3; cursor++ {
							for _, benched := range []bool{false, true} {
								if benched && !strings.Contains(old, "B") || newEach && !strings.ContainsAny(fresh, "CD") {
									continue
								}
								worlds++
								w := world{old, fresh, cached, cursor, benched, newEach, behind}
								o := run(w)
								var why string
								switch helps := strings.Contains(fresh, "B"); {
								case o.up != helps:
									why = "up, or not, against what a fresh credential brings"
								case helps && (o.minted != 1 || o.asks > 2*(len(old)*cached+len(fresh))+2):
									why = "up late, or on more than one mint"
								case o.parks == 0 && (o.minted > 3 || o.lastMint > 12):
									why = "VK asked again and again"
								case o.parks > 0 && (behind || newEach || o.minted > 4):
									why = "left without an address outside the dead-mint pause's worlds"
								}
								if why != "" {
									wrong++
									if wrong <= 12 {
										t.Logf("%s — %+v: up=%v after %d asks, %d minted (the last at ask %d), %d parks: %s", why, w, o.up, o.asks, o.minted, o.lastMint, o.parks, o.seq)
									}
								}
							}
						}
					}
				}
			}
		}
	}
	if worlds != 1008 {
		t.Fatalf("the table has %d worlds, want 1008", worlds)
	}
	if wrong > 0 {
		t.Errorf("%d of %d worlds wrong", wrong, worlds)
	}
}

// 2. Only the ask that was refused for a run, and was handed the credential it
// then minted, spends the run — not another ask of the same connection that
// happens to find no slot. Here an older ask, out for a mint since before the
// run began, fails; behind it a cached credential naming C turns up and C is
// silent too. The connection's own next ask must still be refused once: a
// fresh credential, B on it, and the connection is up. Whenever the old mint
// ends — before the run began, or behind it (then, spent by the cached
// credential's hand-out, the run handed A for ever and VK was never asked).
// And where the older ask's mint SUCCEEDS behind the run's first miss and it
// is handed what it minted — C, silent: that credential was asked for before
// the run began and is no answer to its refusal either.
func TestAnOlderAsksFailedMintDoesNotSpendANewerRun(t *testing.T) {
	names := map[string]string{relayA: "A", relayB: "B", relayC: "C"}
	for _, when := range []string{"before the run began", "behind the run's first miss", "behind it, minting C"} {
		t.Run(when, func(t *testing.T) {
			started, release := make(chan struct{}), make(chan struct{})
			var calls atomic.Int32
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			cp := newCredPool(ctx, 4, 2*time.Minute, "", func(bool, int) (string, *TURNCreds, error) {
				n := calls.Add(1)
				if n == 1 { // the OLD ask's mint: held, then failing — or naming C
					close(started)
					<-release
					if when == "behind it, minting C" {
						return relayC, &TURNCreds{Username: futureUser("fresh-1"), Password: "p", Address: relayC, Addresses: []string{relayC}}, nil
					}
					return "", nil, fmt.Errorf("the old ask's mint fails")
				}
				return relayA, &TURNCreds{Username: futureUser(fmt.Sprintf("fresh-%d", n)), Password: "p", Address: relayA, Addresses: []string{relayA, relayB}}, nil
			})
			clock := time.Now()
			cp.health.now = func() time.Time { return clock }
			heard := map[int]time.Time{}
			cp.heardAt = func(conn int) int64 {
				if at, ok := heard[conn]; ok {
					return at.UnixNano()
				}
				return 0
			}
			type seat struct {
				addr  string
				creds *TURNCreds
				slot  int
				err   error
			}
			done := make(chan seat, 1)
			go func() {
				addr, creds, slot, err := cp.get(1, false) // the OLD ask: an empty pool, a mint under way
				done <- seat{addr, creds, slot, err}
			}()
			<-started
			cp.seedSlot(0, relayA, &TURNCreds{Username: futureUser("cached-0"), Password: "pw", Address: relayA, Addresses: []string{relayA}})
			establish(t, cp, &clock, 0, relayA)
			clock = clock.Add(30 * time.Second)
			endOld := func() {
				close(release)
				s := <-done
				switch {
				case s.err != nil:
				case when == "behind it, minting C": // handed what it minted — and that attempt runs: C is silent to it
					if s.addr != relayC {
						t.Fatalf("the older ask was handed %s, want the C it minted", names[s.addr])
					}
					gen, start := cp.handStampOf(1), clock
					clock = clock.Add(5 * time.Second)
					heard[0] = clock
					cp.release(s.slot, s.creds, s.addr)
					cp.noteRelayFailureSeen(1, s.slot, s.creds, s.addr, start, true, gen, false)
				default: // seated after all: that attempt is long over, its seat goes back
					cp.release(s.slot, s.creds, s.addr)
				}
			}
			miss := func(want string) {
				t.Helper()
				clock = clock.Add(time.Second)
				heard[0] = clock
				addr, creds, slot := mustGet(t, cp, 1)
				if addr != want {
					t.Fatalf("handed %s, want %s", names[addr], names[want])
				}
				gen, start := cp.handStampOf(1), clock
				clock = clock.Add(5 * time.Second)
				heard[0] = clock
				cp.release(slot, creds, addr)
				cp.noteRelayFailureSeen(1, slot, creds, addr, start, true, gen, false)
			}
			if when == "before the run began" {
				endOld()
			}
			miss(relayA) // the NEW attempt of the same connection: its run begins
			if when != "before the run began" {
				endOld()
			}
			if when != "behind it, minting C" {
				cp.seedSlot(1, relayC, &TURNCreds{Username: futureUser("cached-1"), Password: "pw", Address: relayC, Addresses: []string{relayC}})
				miss(relayC)
			}
			var seq []string
			up := false
			for ask := 0; ask < 12 && !up; ask++ {
				clock = clock.Add(time.Second)
				heard[0] = clock
				addr, creds, slot, err := cp.get(1, false)
				if err != nil {
					seq = append(seq, "park")
					clock = clock.Add(5 * time.Second)
					continue
				}
				seq = append(seq, fmt.Sprintf("%s%d", names[addr], slot))
				gen, start := cp.handStampOf(1), clock
				if addr == relayB && strings.Contains(creds.Username, "fresh") {
					cp.noteAllocatedAt(slot, creds, addr, start, gen)
					up = true
					continue
				}
				clock = clock.Add(5 * time.Second)
				heard[0] = clock
				cp.release(slot, creds, addr)
				cp.noteRelayFailureSeen(1, slot, creds, addr, start, true, gen, false)
			}
			if got := calls.Load() - 1; !up || got != 1 || len(seq) != 1 {
				t.Fatalf("behind A and C: %s, up=%v, %d minted — want B on a fresh credential at once, one mint", strings.Join(seq, " "), up, got)
			}
		})
	}
}
