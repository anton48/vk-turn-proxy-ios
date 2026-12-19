package proxy

// One ask of the relay behind a lost path (issue #118, the second stage of the
// TCP hold; tcphold.go is the first).
//
// A path change over a TCP relay leg benches the seats it ended for
// tcpLostPathHold — the LONGEST the relay was measured to go on holding a
// vanished client's seat. Most of the time it lets go far sooner: at once
// where the old connection's close reached it (the old network was still up
// when the sessions ended — Wi-Fi coming back under LTE), about eight seconds
// behind data it could not get acknowledged. The pool cannot know which; with
// one identity and one call it has nothing else to hand out, and waited the
// whole hold out — 130 s without a tunnel behind every change of network.
//
// So a connection that would otherwise PARK is handed one of those seats as an
// ASK: at tcpAskPoints behind the event, ONE ask out at a time for the seats
// of one identity on one relay. The hold itself stands to its end; while it
// stands, those seats are handed out as asks and no other way.
//
//   - The relay ACCEPTS an Allocate that began behind the path change: it has
//     let a seat go. The parked are woken and the NEXT ask is due at once —
//     one seat at a time, each acceptance releasing the next.
//   - The relay REFUSES (a 486 inside the window, tcphold.go): the points that
//     have passed are spent, the next ask waits for the next point. Nothing is
//     benched beyond what stands.
//   - Neither — the ask's dial failed, its session ended otherwise: the claim
//     runs out (tcpAskClaim) and the same ask is due again.
//
// The claim is the ASK's own — the hand-out it was made on (outHand). An
// answer comes late from a process that was suspended, or from a worker that
// waited at its start gate with the credential in hand: the first ask's
// acceptance, heard when its claim has run out and a second ask is out, is a
// seat the relay gave — and the second ask is still out. Taken for the
// current ask's answer it handed a third one out beside it.
//
// Three things are kept APART here, and each was once read off another:
//
//   - CONFIRMED USE (seatsGiven): the relay accepted an Allocate on these
//     seats since the last path change. Those are allocations of the network
//     that is up now; the next change loses them, and benches them — whatever
//     stands on the slot already, and however lately their sessions ended.
//     It has no window: read off the ask's state it ran out with that state's
//     180 s, and sessions that died a moment before the event of a change
//     three or five minutes behind the last went unbenched.
//   - THE PATH'S HOLD: tcpLostPathHold behind the loss, with this file's asks.
//   - A QUOTA COOLDOWN (quotaUntil): a real 486's — saturation. No ask
//     overcomes it while it stands; where it ends is not a reason to take it
//     for the hold. It does not stop a hold from being set beside it: nine
//     allocations lost with ninety seconds of a cooldown left are held by the
//     relay PAST the cooldown's end.
//
// A path event with nothing confirmed since the last one leaves the hold as it
// stands — the same trouble reported twice must not keep moving it
// (MarkInUseSlotsForPathChange).
//
// 🚫 One acceptance does NOT open the hold to everybody. The first cut did:
// the relay lets the old connections go one by one, and behind an ask that
// found ONE seat free nine parked connections dialled at once and drew nine
// refusals (a phone, build 515, twice in two runs).
//
// 🚫 A pool with anything else to hand out never asks: the ask is made behind
// a hand-out that ended in a park, nowhere else. 🚫 Never inside the pause
// that follows a path event. 🚫 Never on a seat barred by more than the hold
// (a cache file's ten minutes, a bench that outlives the window), and never
// against a real 486's cooldown, wherever it ends (quotaUntil).

import (
	"log"
	"time"
)

// tcpAskPoints: how long behind the event an ask is due while the relay has
// accepted none — the relay's second behind a close that reached it
// (seatcool.go) with a margin; the eight seconds of a give-up that began with
// data, with a margin; and on through the first minute. On a phone (build 515)
// the relay let the old seats go one by one between the thirtieth second and
// the sixtieth — eight seconds, it seems, behind the first packet it had for
// each vanished connection — and with nothing asked between ten seconds and
// sixty the seats stood free and untaken.
var tcpAskPoints = [...]time.Duration{2200 * time.Millisecond, 10 * time.Second, 20 * time.Second, 30 * time.Second, 45 * time.Second, 60 * time.Second}

// tcpAskClaim is how long one ask keeps the others out: a dial's five seconds,
// an Allocate's retransmissions, and a margin.
const tcpAskClaim = 20 * time.Second

// pathAsk is what a path change — or, at a start, a stamp of the cache file
// (fileask.go) — left to ask about the seats of one identity on one relay.
type pathAsk struct {
	event     time.Time // the moment the seats were last known to be in use — what the hold and the points are measured from (behind a file's stamp: the start — fileask.go)
	next      int       // the next ask point not yet spent
	outUntil  time.Time // an ask is out until then; zero: none
	open      bool      // the latest answer on these seats was an ACCEPTANCE — the point the ask was made at is still the current one, so the next ask is due at once; a refusal closes it and moves to the next point
	closed    time.Time // the latest moment an allocation on these seats was GIVEN BACK — a close that reached the relay (releaseGivenBack)
	refused   time.Time // the latest 486 on these seats inside the window: an Allocate that began before it opens nothing
	stamp     time.Time // a cache file's stamp of use left this state, not a path change (fileask.go); zero: a path change did
	fileClock time.Time // the end of a file's clock that stands on these seats, beside a path change's hold or alone (holdEnds)
	outHand   uint64    // the stamp of the hand-out the ask that is out was made on (handOutLocked): the claim is THAT ask's, and an answer that names another hand-out leaves it standing
}

// seatsKeyLocked names whose seats on relay slot's credential stands for: in
// cookie mode one identity is behind every credential — the relay alone; else
// the credential's own identity. A relay not known ("") stands for the one the
// slot dials. Caller holds cp.mu.
func (cp *credPool) seatsKeyLocked(slot int, username, relay string) string {
	if relay == "" {
		relay = cp.dialNowLocked(slot)
	}
	if cp.mode == credCacheModeCookie {
		return relay
	}
	return username + "@" + relay
}

// openPathAskLocked: a path change at `now` benched the seats of slot's
// credential on relay, last known in use at event. Over UDP nothing is noted —
// there nothing tells the relay, and the hold is the allocation's lifetime.
// Caller holds cp.mu.
func (cp *credPool) openPathAskLocked(slot int, relay string, event, now time.Time) {
	if !cp.controlTCP || slot < 0 || slot >= len(cp.pool) || cp.pool[slot].creds == nil {
		return
	}
	for k, st := range cp.pathAsks {
		if !now.Before(st.windowEnds()) {
			delete(cp.pathAsks, k)
		}
	}
	if cp.pathAsks == nil {
		cp.pathAsks = map[string]*pathAsk{}
	}
	if relay == "" {
		relay = cp.dialNowLocked(slot)
	}
	key := cp.seatsKeyLocked(slot, cp.pool[slot].creds.Username, relay)
	st := &pathAsk{event: event}
	if old := cp.askStateLocked(slot, relay); old != nil {
		st.fileClock = old.fileClock // a start's asks gave these seats: the file's clock goes on standing beside this hold (holdEnds)
	}
	cp.pathAsks[key] = st
}

// askDueLocked: when st's next ask is due — its point behind the event, and
// never sooner than seatCoolFor behind the latest CLOSE of an old session on
// those seats. The first point is "the close reached the relay": the relay
// keeps a deallocated seat for one second more (seatcool.go), and that second
// runs from the close, which comes behind the path event by as long as the
// sessions took to end — a second on a phone. 🚫 From the CLOSE itself
// (pathAskNoteCloseLocked), never from the lease's end: a lease given back is
// released seatCoolFor LATER already, and counted from there the second was
// waited twice (a stand: all back at 3.8 s where 2.6 s was due). Caller holds
// cp.mu; st.next is in range unless st is open.
//
// An OPEN state — the relay's latest answer was an acceptance — waits for no
// point: its next ask is due at once (the zero time), the relay's second
// aside. 🚫 Not "its point is past anyway": an earlier ask's late refusal
// spends the points that have passed and leaves `next` at one seconds ahead,
// or at none — and the acceptance that followed it then waited for the 30th
// second at the 24th, or, with six points of six spent, asked no more and sat
// the hold out.
func (cp *credPool) askDueLocked(st *pathAsk) time.Time {
	var due time.Time
	if !st.open {
		due = st.event.Add(st.points()[st.next])
	}
	if cooled := st.closed.Add(seatCoolFor); !st.closed.IsZero() && cooled.After(due) {
		due = cooled
	}
	return due
}

// askReadyAtLocked: the earliest moment an ask may be handed for st's seats
// (key), a claim aside — its due moment, and not before a real 486's cooldown
// on those seats is over: no ask overcomes one. 🚫 The ONE answer, behind the
// ask's choice (askPeekLocked) and behind the wake for the parked
// (armPathAskWakeLocked): a bar the choice knew and the wake did not left a
// parked connection asleep past the cooldown's end — the hold set beside the
// cooldown replaces the cooldown's own timer — to the end of the hold.
// Caller holds cp.mu; st.next is in range unless st is open.
func (cp *credPool) askReadyAtLocked(key string, st *pathAsk) time.Time {
	ready := cp.askDueLocked(st)
	if until := cp.quotaUntil[key]; until.After(ready) {
		ready = until
	}
	return ready
}

// pathAskNoteCloseLocked: an allocation on creds at relay was given back at
// `at` — its close reached the relay. Kept for the seats' ask, if a path
// change left one. Caller holds cp.mu.
func (cp *credPool) pathAskNoteCloseLocked(slot int, creds *TURNCreds, relay string, at time.Time) {
	if creds == nil || len(cp.pathAsks) == 0 {
		return
	}
	if st := cp.pathAsks[cp.seatsKeyLocked(slot, creds.Username, relay)]; st != nil && at.After(st.closed) {
		st.closed = at
	}
}

// askPeekLocked names the seat connIdx would be handed as an ASK at `now` —
// a slot barred by a path change's hold ALONE, whose next ask is due and has
// none out — and takes nothing: the one choice behind the hand-out's ask
// (askChoiceLocked) and behind a waiter's look (lookForWaiterOn). 🚫 The two
// must not differ: the bootstrap's conn 0 runs alone, and an ask its look does
// not see is an ask nobody makes — with relay A refusing and relay B's seats
// free, B was not dialled once in two minutes. ok=false: none. Caller holds
// cp.mu.
func (cp *credPool) askPeekLocked(connIdx int, now time.Time) (slot int, addr string, st *pathAsk, ok bool) {
	if !cp.pauseAcquireUntil.IsZero() && now.Before(cp.pauseAcquireUntil) {
		return -1, "", nil, false
	}
	for i := 0; i < cp.size && i < len(cp.pool); i++ {
		if cp.pool[i].creds == nil || !cp.credValidLocked(i) || !cp.hasRelayLocked(i) {
			continue
		}
		relay := cp.peekAddrLocked(i, connIdx)
		if st := cp.askOnLocked(i, relay, now); st != nil {
			return i, relay, st, true
		}
	}
	return -1, "", nil, false
}

// askOnLocked: the state of the ask that may be handed on slot's seats on relay
// at `now`; nil: none may — nothing to ask about, one is out, not due, barred by
// more than the hold, or no room. What is asked of the moment a path event's
// pause ends is the caller's. Caller holds cp.mu.
func (cp *credPool) askOnLocked(i int, relay string, now time.Time) *pathAsk {
	if i < 0 || i >= len(cp.pool) || cp.pool[i].creds == nil || !cp.credValidLocked(i) ||
		relay == "" || cp.override.unlimited(relay) || cp.health.isDead(relay) {
		return nil
	}
	key := cp.seatsKeyLocked(i, cp.pool[i].creds.Username, relay)
	st := cp.askStateLocked(i, relay)
	if st == nil || now.Before(st.outUntil) || (!st.open && st.next >= len(st.points())) { // (an open state asks on whatever the points say — askDueLocked)
		return nil
	}
	bound := st.windowEnds()
	if now.Before(cp.askReadyAtLocked(key, st)) || !now.Before(bound) {
		return nil // not due yet, or a real 486's cooldown stands on these seats — whatever hold stands beside it
	}
	clock, mark := cp.clockLocked(i, relay), cp.markLocked(i, relay)
	if !now.Before(clock) && !now.Before(mark) {
		return nil // nothing bars it: an ordinary hand-out's seat
	}
	if clock.After(bound) || mark.After(bound) {
		return nil // barred by more than the hold: a cache file's ten minutes, a bench that outlives the window
	}
	if !cp.roomOnLocked(i, relay) {
		return nil
	}
	return st
}

// askOnOffPointsLocked is askOnLocked for an ask that does not wait for its
// state's next POINT: everything else an ask is bound by stands — one out, the
// relay's second behind a close, a real refusal's cooldown, the bar's window,
// room, the relay not marked. For the peer probe's alternate at a scheduled
// attempt of the bootstrap alone (relayhandshake.go).
//
// The ONE body of the rule answers: an open state's ask waits for no point
// (askDueLocked), so the state is read as open for this one question, under
// the lock, and left as it was. Caller holds cp.mu.
func (cp *credPool) askOnOffPointsLocked(i int, relay string, now time.Time) *pathAsk {
	st := cp.askStateLocked(i, relay)
	if st == nil || st.open {
		return cp.askOnLocked(i, relay, now)
	}
	st.open = true
	defer func() { st.open = false }()
	return cp.askOnLocked(i, relay, now)
}

// handsOutOnLocked: would a connection that dials relay be handed a seat on
// slot's credential at `now` — an ordinary one, or an ask of the relay: the two
// ways a seat is given. What a seat's return asks before it wakes the parked.
// 🚫 Not "is the credential ready there" alone: under a bar the asks are the ONE
// way, ten of them fill the relay, and the end of one of those sessions woke
// nobody — the next wake was the bar's own end, minutes on (a review of 3db7e26).
// Caller holds cp.mu.
func (cp *credPool) handsOutOnLocked(slot int, relay string, now time.Time) bool {
	if cp.freshOnLocked(slot, relay) && !now.Before(cp.markLocked(slot, relay)) {
		return true
	}
	return !now.Before(cp.pauseAcquireUntil) && cp.askOnLocked(slot, relay, now) != nil // (the pause's end wakes them itself)
}

// askChoiceLocked is askPeekLocked with the CLAIM taken: the seat connIdx is
// handed as an ask at `now`. Caller holds cp.mu.
func (cp *credPool) askChoiceLocked(connIdx int, now time.Time) (slot int, addr string, st *pathAsk, ok bool) {
	i, relay, st, ok := cp.askPeekLocked(connIdx, now)
	if !ok {
		return -1, "", nil, false
	}
	st.outUntil = now.Add(tcpAskClaim)
	if !st.stamp.IsZero() {
		sayFileAsk(connIdx, i, st, now)
	} else if st.open {
		log.Printf("credpool: conn %d asks the relay for the next seat a path change benched (slot %d, %s behind the change) — the last one was given",
			connIdx, i, now.Sub(st.event).Round(100*time.Millisecond))
	} else {
		log.Printf("credpool: conn %d asks the relay for a seat a path change benched (slot %d, ask %d of %d, %s behind the change) — everything else is held",
			connIdx, i, st.next+1, len(tcpAskPoints), now.Sub(st.event).Round(100*time.Millisecond))
	}
	return i, relay, st, true
}

// askBehindPark is handOut's last word: a hand-out that ended in a park takes
// an ask's seat if one is due — and is then no park. Any other ending passes
// through. Runs BEFORE the wake for an unseated hand-out is armed.
func (cp *credPool) askBehindPark(connIdx int, addr string, creds *TURNCreds, slot int, hand uint64, parked error) (string, *TURNCreds, int, uint64, error) {
	if parked == nil {
		return addr, creds, slot, hand, nil
	}
	if connIdx < 0 {
		return addr, creds, slot, hand, parked // a hand-out for no session (the captcha probe's): it carries no traffic to bring back
	}
	cp.mu.Lock()
	i, relay, st, ok := cp.askChoiceLocked(connIdx, time.Now())
	if !ok {
		cp.mu.Unlock()
		return addr, creds, slot, hand, parked
	}
	stamp := cp.handOutLocked(connIdx, i, relay)
	cp.noteAskLeaseLocked(i, relay) // what the lease is, for as long as it is out (fileask.go)
	st.outHand = stamp              // the claim is THIS hand-out's: an answer that names another one leaves it (answered)
	c := cp.pool[i].creds
	cp.mu.Unlock()
	return relay, c, i, stamp, nil
}

// answered: the relay answered the ask made on the hand-out stamped hand (0:
// the caller names none — taken for the ask that is out, as before the claim
// had an owner). If that IS the ask that is out, its claim is over. 🚫 Not
// otherwise: an earlier ask's late answer says nothing of the one that is out
// now. Reports whether an ask is out at now.
func (st *pathAsk) answered(hand uint64, now time.Time) (out bool) {
	if hand == 0 || hand == st.outHand {
		st.outUntil, st.outHand = time.Time{}, 0
	}
	return now.Before(st.outUntil)
}

// pathAskAcceptedLocked: the relay accepted an Allocate on creds at relay that
// began at start, on the hand-out stamped hand. Behind the latest path change
// that is the relay having let a seat go: the state is OPEN — the next ask is
// due at once. Reports whether that is news to the parked (the caller wakes
// them). Caller holds cp.mu.
func (cp *credPool) pathAskAcceptedLocked(slot int, creds *TURNCreds, relay string, start time.Time, hand uint64) bool {
	if creds == nil || len(cp.pathAsks) == 0 {
		return false
	}
	st := cp.pathAsks[cp.seatsKeyLocked(slot, creds.Username, relay)]
	if st == nil {
		return false
	}
	// An Allocate that began before the LATEST path change proves nothing —
	// the one that benched these seats, or a newer one that passed the benched
	// slots over: its relay answered on a network that is gone (the relay
	// health refuses that answer by the same moment).
	if start.Before(cp.health.pathChangedAt) {
		return false
	}
	now := time.Now()
	wasOut := now.Before(st.outUntil)
	out := st.answered(hand, now)
	// Nor does one that began before the latest REFUSAL on these seats open
	// anything: the relay let some go, this Allocate took the last of them
	// itself, and heard behind the 486 it opened what the 486 had closed —
	// more connections sent into refusals. (If it was the ask that is out, its
	// claim is over all the same — news to the parked, who were to be woken at
	// the claim's end.)
	if !start.After(st.refused) {
		return wasOut && !out
	}
	st.open = true
	if out {
		return false // an EARLIER ask's seat, answered late: counted, and the ask that is out is still out — no other is handed beside it
	}
	if !cp.seatsBarredLocked(slot, relay, now) {
		return false // what barred them has run out by itself: every seat is an ordinary hand-out's
	}
	log.Printf("credpool: the relay gave a seat %s behind %s (slot %d) — the next one is asked for at once",
		now.Sub(st.event).Round(100*time.Millisecond), st.eventSaid(), slot)
	return true
}

// pathAskRefusedLocked: a 486 inside a path change's window on creds' seats at
// relay, for an Allocate made on the hand-out stamped hand. The state is no
// longer open, the ask points that have passed are spent, the claim of the
// ask it answers is over (answered), and the refusal's moment is kept (an
// Allocate that began before it opens nothing). Caller holds cp.mu.
func (cp *credPool) pathAskRefusedLocked(slot int, creds *TURNCreds, relay string, now time.Time, hand uint64) {
	st := cp.pathAsks[cp.seatsKeyLocked(slot, creds.Username, relay)]
	if st == nil {
		return
	}
	st.open, st.refused = false, now
	st.answered(hand, now)
	for points := st.points(); st.next < len(points) && !now.Before(st.event.Add(points[st.next])); {
		st.next++
	}
	// The next ask's moment has moved — and the pool's wake with it, BEHIND
	// the state change: the connections parked behind this ask's claim were to
	// be woken at the claim's end, twenty seconds on, past the next point.
	cp.armPathAskWakeLocked(now)
}

// pathAskClaimEndsLocked: a 486 on creds' seats at relay that says nothing of
// the old seats — it came inside the relay's second behind a seat this side
// gave back (seatcool.go), which is refused whatever the old seats are. If an
// ask was out there, its point is NOT spent and its claim is cut to the end of
// that second (`over`): the next hand-out that parks behind it asks again. Seen on a stand: read as an answer never given, such
// a refusal left the claim standing its twenty seconds and the ten-second
// point was asked at the twenty-second. Caller holds cp.mu.
func (cp *credPool) pathAskClaimEndsLocked(slot int, creds *TURNCreds, relay string, over time.Time, hand uint64) {
	if st := cp.pathAsks[cp.seatsKeyLocked(slot, creds.Username, relay)]; st != nil && !st.outUntil.IsZero() && (hand == 0 || hand == st.outHand) { // the ask that is out, not an earlier one answered late
		// `over` is where the pool stops COUNTING the given-back seat; a 486
		// on the credential goes on being read as the relay's second to
		// seatLagGrace behind the give-back. The claim stands to there — cut
		// sooner, every parked connection asked in turn and each drew the
		// same refusal (a stand: ten in a second) — and the parked, who were
		// to be woken at the old claim's end, are woken then.
		until := over.Add(seatLagGrace - seatCoolFor)
		st.outUntil = until
		cp.armHealthWakeLocked(until)
	}
}

// noteSeatsGivenLocked: the relay accepted an Allocate on creds at relay that
// began at start — CONFIRMED USE of those seats on the network that is up
// (an Allocate begun before the latest path change confirms nothing: its
// relay answered on a network that is gone). Noted whether or not a path
// change has left an ask's state there: the FIRST change of a session asks it
// too. 🚫 Over TCP alone — over UDP a path change keeps the rule it had.
// Caller holds cp.mu.
func (cp *credPool) noteSeatsGivenLocked(slot int, creds *TURNCreds, relay string, start time.Time) {
	if !cp.controlTCP || creds == nil || start.Before(cp.health.pathChangedAt) {
		return
	}
	if cp.seatsGiven == nil {
		cp.seatsGiven = map[string]bool{}
	}
	cp.seatsGiven[cp.seatsKeyLocked(slot, creds.Username, relay)] = true
}

// takeSeatsGivenLocked hands a path change the seats confirmed since the last
// one, and forgets them: what is accepted from here on is confirmed against
// THIS change. Caller holds cp.mu.
func (cp *credPool) takeSeatsGivenLocked() map[string]bool {
	given := cp.seatsGiven
	cp.seatsGiven = nil
	return given
}

// noteQuotaCooldownLocked: a 486 that IS saturation benched slot's credential
// on relay until `until` — kept for those seats apart from whatever mark
// stands on them, so that an ask of the relay can tell it from the path's
// hold (askReadyAtLocked), and — cookie mode — so that it bars the relay for
// whichever slot serves it (relayBarLocked). creds is the credential the refused
// Allocate was made on. Caller holds cp.mu.
func (cp *credPool) noteQuotaCooldownLocked(slot int, creds *TURNCreds, relay string, until time.Time) {
	now := time.Now()
	for k, t := range cp.quotaUntil {
		if !now.Before(t) {
			delete(cp.quotaUntil, k)
		}
	}
	if cp.quotaUntil == nil {
		cp.quotaUntil = map[string]time.Time{}
	}
	if k := cp.seatsKeyLocked(slot, creds.Username, relay); until.After(cp.quotaUntil[k]) {
		cp.quotaUntil[k] = until
	}
}

// armPathAskWakeLocked arms the pool's wake for the nearest moment behind
// `asked` at which a parked connection may be handed an ask: the end of the
// claim of an ask that is out, else the moment the next ask may be handed
// (askReadyAtLocked — the choice's own answer). The states it looks at are all
// there are for whoever is parked: the choice that found nothing for them made
// each (askStateLocked). Caller holds cp.mu.
func (cp *credPool) armPathAskWakeLocked(asked time.Time) {
	var next time.Time
	nearer := func(t time.Time) {
		if t.After(asked) && (next.IsZero() || t.Before(next)) {
			next = t
		}
	}
	for key, st := range cp.pathAsks {
		bound := st.windowEnds()
		if !asked.Before(bound) {
			continue
		}
		if st.outUntil.After(asked) {
			nearer(st.outUntil)
		} else if st.open || st.next < len(st.points()) {
			if ready := cp.askReadyAtLocked(key, st); ready.Before(bound) { // (past the window no ask is handed: nothing to wake for)
				nearer(ready)
			}
		}
	}
	cp.armHealthWakeLocked(next) // the zero time: nothing due, nothing armed
}
