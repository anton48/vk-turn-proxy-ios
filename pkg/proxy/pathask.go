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
// ASK: at tcpAskPoints behind the event, one ask out at a time for the seats
// of one identity on one relay.
//
//   - The relay ACCEPTS an Allocate that began behind the path change: it has
//     let go. The hold is lifted — the slot's mark, and in cookie mode the
//     relay's clock under every slot that dials it — and the parked are woken.
//   - The relay REFUSES (a 486 inside the window, tcphold.go): the points that
//     have passed are spent, the next ask waits for the next point. No bench
//     beyond what stands. A refusal that comes behind a lifted hold — the relay
//     let SOME of the old connections go, the ones with data in flight, and
//     not yet the silent ones — puts the hold back to its own end: the seats
//     still held wait it out, the asks go on.
//   - Neither — the ask's dial failed, its session ended otherwise: the claim
//     runs out (tcpAskClaim) and the same point is due again.
//
// 🚫 A pool with anything else to hand out never asks: the ask is made behind
// a hand-out that ended in a park, nowhere else. 🚫 Never inside the pause
// that follows a path event. 🚫 Never on a seat barred by more than the hold
// (a real 486's cooldown, a cache file's clock): those end beyond the window.

import (
	"log"
	"time"
)

// tcpAskPoints: how long behind the event an ask is due — the relay's second
// behind a close that reached it (seatcool.go) with a margin; the eight
// seconds of a give-up that began with data, with a margin; and a give-up that
// began with data which came later.
var tcpAskPoints = [...]time.Duration{2200 * time.Millisecond, 10 * time.Second, 60 * time.Second}

// tcpAskClaim is how long one ask keeps the others out: a dial's five seconds,
// an Allocate's retransmissions, and a margin.
const tcpAskClaim = 20 * time.Second

// pathAsk is what a path change left to ask about the seats of one identity on
// one relay.
type pathAsk struct {
	since    time.Time // when the path change was noted: an Allocate that began before it proves nothing
	event    time.Time // the moment the seats were last known to be in use — what the hold and the points are measured from
	next     int       // the next ask point not yet spent
	outUntil time.Time // an ask is out until then; zero: none
	lifted   bool      // the relay accepted an Allocate begun behind `since`: the hold is lifted
	slot     int       // where the seats' credential sits, and
	relay    string    // the relay they are on — for asking when the old sessions ended there (askDueLocked)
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
		if !now.Before(st.event.Add(tcpLostPathWindow)) {
			delete(cp.pathAsks, k)
		}
	}
	if cp.pathAsks == nil {
		cp.pathAsks = map[string]*pathAsk{}
	}
	if relay == "" {
		relay = cp.dialNowLocked(slot)
	}
	cp.pathAsks[cp.seatsKeyLocked(slot, cp.pool[slot].creds.Username, relay)] = &pathAsk{since: now, event: event, slot: slot, relay: relay}
}

// askDueLocked: when st's next ask is due — its point behind the event, and
// never sooner than seatCoolFor behind the END of the old sessions on those
// seats. The first point is "the close reached the relay": the relay keeps a
// deallocated seat for one second more (seatcool.go), and that second runs
// from the CLOSE, which comes behind the path event by as long as the
// sessions took to end — a second on a phone. Asked by the event's clock
// alone, a close that came 1.3 s behind it was answered with a refusal, and
// the next point is eight seconds on. Caller holds cp.mu; st.next is in range.
func (cp *credPool) askDueLocked(st *pathAsk) time.Time {
	due := st.event.Add(tcpAskPoints[st.next])
	ended := cp.histLocked(st.slot, st.relay).lastUsedAt
	if cp.mode == credCacheModeCookie {
		ended = cp.relayUsedAt[st.relay] // the relay's own stamp: moved only by a lease that HELD a seat there (tcphold.go)
	}
	if cooled := ended.Add(seatCoolFor); ended.After(st.since) && cooled.After(due) {
		due = cooled
	}
	return due
}

// askChoiceLocked picks the seat connIdx may be handed as an ASK at `now`, and
// takes the claim: a slot barred by a path change's hold ALONE, whose next ask
// point is due and has no ask out. ok=false: none. Caller holds cp.mu.
func (cp *credPool) askChoiceLocked(connIdx int, now time.Time) (slot int, addr string, ok bool) {
	if !cp.pauseAcquireUntil.IsZero() && now.Before(cp.pauseAcquireUntil) {
		return -1, "", false
	}
	for i := 0; i < cp.size && i < len(cp.pool); i++ {
		e := cp.pool[i]
		if e.creds == nil || !cp.credValidLocked(i) || !cp.hasRelayLocked(i) {
			continue
		}
		relay := cp.peekAddrLocked(i, connIdx)
		if relay == "" || cp.override.unlimited(relay) || cp.health.isDead(relay) {
			continue
		}
		st := cp.pathAsks[cp.seatsKeyLocked(i, e.creds.Username, relay)]
		if st == nil || st.lifted || st.next >= len(tcpAskPoints) || now.Before(st.outUntil) {
			continue
		}
		bound := st.event.Add(tcpLostPathWindow)
		if now.Before(cp.askDueLocked(st)) || !now.Before(bound) {
			continue
		}
		clock, mark := cp.clockLocked(i, relay), cp.markLocked(i, relay)
		if !now.Before(clock) && !now.Before(mark) {
			continue // nothing bars it: an ordinary hand-out's seat
		}
		if clock.After(bound) || mark.After(bound) {
			continue // barred by more than the hold: a real 486's cooldown, a cache file's clock
		}
		if !cp.roomOnLocked(i, relay) {
			continue
		}
		st.outUntil = now.Add(tcpAskClaim)
		log.Printf("credpool: conn %d asks the relay for a seat a path change benched (slot %d, ask %d of %d, %s behind the change) — everything else is held",
			connIdx, i, st.next+1, len(tcpAskPoints), now.Sub(st.event).Round(100*time.Millisecond))
		return i, relay, true
	}
	return -1, "", false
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
	i, relay, ok := cp.askChoiceLocked(connIdx, time.Now())
	if !ok {
		cp.mu.Unlock()
		return addr, creds, slot, hand, parked
	}
	stamp := cp.handOutLocked(connIdx, i, relay)
	c := cp.pool[i].creds
	cp.mu.Unlock()
	return relay, c, i, stamp, nil
}

// pathAskAcceptedLocked: the relay accepted an Allocate on creds at relay that
// began at start. Behind a path change's `since` that is the relay having let
// the old seats go: the hold is lifted. Reports whether it was — the caller
// wakes the parked. Caller holds cp.mu.
func (cp *credPool) pathAskAcceptedLocked(slot int, creds *TURNCreds, relay string, start time.Time) bool {
	if creds == nil || len(cp.pathAsks) == 0 {
		return false
	}
	st := cp.pathAsks[cp.seatsKeyLocked(slot, creds.Username, relay)]
	if st == nil || st.lifted || !start.After(st.since) {
		return false
	}
	now := time.Now()
	st.lifted, st.outUntil = true, time.Time{}
	if !now.Before(st.event.Add(tcpLostPathHold)) {
		return false // the hold had run out by itself: nothing to lift
	}
	if relay == "" {
		relay = cp.dialNowLocked(slot)
	}
	bound := st.event.Add(tcpLostPathWindow)
	lift := func(i int) {
		e := &cp.pool[i]
		if !e.saturatedUntil.After(bound) {
			e.saturatedUntil = time.Time{}
		}
		if h := e.on[relay]; h != nil && !h.saturatedUntil.After(bound) {
			h.saturatedUntil = time.Time{}
		}
	}
	if cp.mode == credCacheModeCookie {
		for i := range cp.pool {
			if c := cp.candidatesLocked(i); cp.pool[i].creds == nil || len(c) != 1 || c[0] != relay {
				continue
			}
			lift(i)
			if !cp.pool[i].availableAt.After(bound) {
				cp.pool[i].availableAt = time.Time{}
			}
		}
		if !cp.relayBenchUntil[relay].After(bound) {
			delete(cp.relayBenchUntil, relay)
		}
		if t, has := cp.relayUsedAt[relay]; has && !t.After(start) {
			delete(cp.relayUsedAt, relay) // the clock a refilled slot would read: leases that ended before this Allocate began — their seats are let go
		}
	} else if slot >= 0 && slot < len(cp.pool) && cp.pool[slot].creds != nil && cp.pool[slot].creds.Username == creds.Username {
		lift(slot)
	}
	log.Printf("credpool: the relay gave a seat %s behind the path change — it has let the old seats go: the hold on slot %d is lifted",
		now.Sub(st.event).Round(100*time.Millisecond), slot)
	return true
}

// pathAskRefusedLocked: a 486 inside a path change's window on slot's seats at
// relay. The ask points that have passed are spent and no ask is out. Behind a
// LIFTED hold it returns the hold's own end — the bench to put back: the relay
// let some of the old connections go and not the others. The zero time
// otherwise: what stands, stands. Caller holds cp.mu.
func (cp *credPool) pathAskRefusedLocked(slot int, relay string, now time.Time) time.Time {
	if slot < 0 || slot >= len(cp.pool) || cp.pool[slot].creds == nil || len(cp.pathAsks) == 0 {
		return time.Time{}
	}
	st := cp.pathAsks[cp.seatsKeyLocked(slot, cp.pool[slot].creds.Username, relay)]
	if st == nil {
		return time.Time{}
	}
	st.outUntil = time.Time{}
	for st.next < len(tcpAskPoints) && !now.Before(st.event.Add(tcpAskPoints[st.next])) {
		st.next++
	}
	if !st.lifted {
		return time.Time{}
	}
	st.lifted = false
	return st.event.Add(tcpLostPathHold)
}

// pathAskClaimEndsLocked: a 486 on slot's seats at relay that says nothing of
// the old seats — it came inside the relay's second behind a seat this side
// gave back (seatcool.go), which is refused whatever the old seats are. If an
// ask was out there it is over; its point is NOT spent, and the next hand-out
// that parks asks again. Seen on a stand: read as an answer never given, such
// a refusal left the claim standing its twenty seconds and the ten-second
// point was asked at the twenty-second. Caller holds cp.mu.
func (cp *credPool) pathAskClaimEndsLocked(slot int, relay string) {
	if slot < 0 || slot >= len(cp.pool) || cp.pool[slot].creds == nil || len(cp.pathAsks) == 0 {
		return
	}
	if st := cp.pathAsks[cp.seatsKeyLocked(slot, cp.pool[slot].creds.Username, relay)]; st != nil {
		st.outUntil = time.Time{}
	}
}

// armPathAskWakeLocked arms the pool's wake for the nearest moment behind
// `asked` at which a parked connection may be handed an ask: the next ask
// point of a hold not lifted, or the end of the claim of an ask that is out.
// Caller holds cp.mu.
func (cp *credPool) armPathAskWakeLocked(asked time.Time) {
	var next time.Time
	nearer := func(t time.Time) {
		if t.After(asked) && (next.IsZero() || t.Before(next)) {
			next = t
		}
	}
	for _, st := range cp.pathAsks {
		if st.lifted || !asked.Before(st.event.Add(tcpLostPathWindow)) {
			continue
		}
		if st.outUntil.After(asked) {
			nearer(st.outUntil)
		} else if st.next < len(tcpAskPoints) {
			nearer(cp.askDueLocked(st))
		}
	}
	cp.armHealthWakeLocked(next) // the zero time: nothing due, nothing armed
}
