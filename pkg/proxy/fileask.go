package proxy

// The ask of the relay behind a cache file's stamp (issue #118; beside the
// three stages of the TCP hold — tcphold.go, pathask.go).
//
// A stamp of use in the cache file bars its seats for tcpFileStampHold over
// TCP: the LONGEST the relay may go on holding them, for a process that was
// killed a whole save interval behind its last save with its flows left to the
// relay's own TCP. The usual case is the other end of the scale — a clean stop:
// every allocation was given back, every connection closed, and the seats are
// free a second later. The file cannot say which it was (a deallocate written
// is not one that arrived: it was written the same way onto a network that was
// gone), and the pool waited the longest case out. In the field that cost a
// start on the cache of a minute ago its first minutes — all of them where VK
// named the old relays to the fresh credential too, and the app gives a start
// up at two (waitReady in PacketTunnelProvider).
//
// So the relay is asked, as behind a path change and by the same machinery
// (pathask.go): a connection that would otherwise PARK is handed ONE of those
// seats; an acceptance makes the next ask due at once, a refusal spends the
// point. The stamp's clock itself stands to its end — nothing here trusts the
// file more than before, it asks.
//
// What differs from a path change:
//
//   - the points are measured from the START, not from the stamp
//     (fileAskPoints): a stamp may be minutes old when it is read, and points
//     behind it would all have passed — one ask, one refusal, and nothing more
//     to the clock's end;
//   - the first ask waits out the relay's second behind the STAMP
//     (fileAskYoungest), for a stop and a start within the same seconds;
//   - the window in which a 486 is "not let go yet" is the stamp's clock and
//     the margin a path change's window has behind its hold
//     (tcpFileStampWindow). Without it a refused ask benched the slot for
//     eleven minutes, as saturation.
//
// 🚫 Only a stamp written AND read over TCP leaves an ask. A file of another
// leg, or one that names none, holds the ten minutes of an allocation nobody
// gave back over UDP: there the relay has nothing to find out by.
// 🚫 And never against a refusal the file tells of (relay_refused_at): the
// account's quota on that relay, which another device may hold — a quota
// cooldown (noteFileRefusalLocked), and no ask overcomes one (askReadyAtLocked).

import (
	"log"
	"time"
)

// tcpFileStampWindow is how long behind a stamp of use from a file written over
// TCP a 486 on its seats is read as "not let go yet": the stamp's hold, and the
// margin tcpLostPathWindow keeps behind tcpLostPathHold — for a relay whose
// limit is longer than the one measured, and for an ask made at the hold's very
// end.
const tcpFileStampWindow = tcpFileStampHold + askWindowMargin

// askWindowMargin is what a window has behind its hold — a path change's, a
// stamp's, or the later of the two where both stand on the same seats.
const askWindowMargin = tcpLostPathWindow - tcpLostPathHold

// fileAskPoints: when, behind a start, the seats under a file's stamp are asked
// for while the relay has accepted none. At once — a clean stop has long freed
// them; about eight seconds on, with a margin — the give-up that began with
// data; and on to the end of the longest clock a start can meet: a relay left by
// a killed process lets go inside two minutes, and the app gives a start up at as
// many — but the connections beside a bootstrap that came up on another relay
// wait on. A point costs one refused Allocate a relay.
var fileAskPoints = [...]time.Duration{0, 10 * time.Second, 20 * time.Second, 30 * time.Second, 45 * time.Second, 60 * time.Second, 80 * time.Second, 100 * time.Second, 120 * time.Second, 140 * time.Second, 160 * time.Second}

// fileAskYoungest: no ask sooner than this behind the stamp. The relay keeps a
// deallocated seat for one second (seatcool.go; the first of tcpAskPoints is
// that second with a margin), and the stamp is a WHOLE second: the moment it
// names may lie almost one later.
const fileAskYoungest = 2200*time.Millisecond + time.Second

// fileWindowLocked: until when a 486 on seats last held at `at`, by the cache
// file, is "not let go yet" — the zero time where the file's stamps leave
// nothing to ask about (another leg, a pool over UDP, no stamp). Caller holds
// cp.mu.
func (cp *credPool) fileWindowLocked(at time.Time) time.Time {
	if at.IsZero() || !cp.controlTCP || !cp.fileLegTCP {
		return time.Time{}
	}
	return at.Add(tcpFileStampWindow)
}

// askStateLocked: what there is to ask about the seats of slot's credential on
// relay — what a path change left, or a stamp of the cache file; nil: nothing.
//
// Cookie mode: the file's stamps are the relays' own, and each leaves its state
// as it is read (loadFromDisk). Anonymous mode: the file tells of a credential's
// use by relay, and of a use whose relay is NOT KNOWN ("*", a file from before
// the records by relay) — which stands for every relay the credential dials,
// the user's own (a TURN override) included, and that one is known only when it
// is dialled. So the state is made HERE, of the clock that bars the seats on
// that relay: the credential's whole history there, the later of the two.
// 🚫 Not at the load, of each record by itself: the relays VK named stood in
// for the relay not known, the user's relay was never asked for, and a fresh
// use not known where was asked about by an older record's points (a review of
// 5f39dcf). In anonymous mode that clock is written by the load, and by a seed
// taking its twin's, alone (carriesAnotherLegsStampLocked) — a clock still
// ahead IS the file's stamp and its hold. Caller holds cp.mu.
func (cp *credPool) askStateLocked(slot int, relay string) *pathAsk {
	if slot < 0 || slot >= len(cp.pool) || cp.pool[slot].creds == nil {
		return nil
	}
	user := cp.pool[slot].creds.Username
	key := cp.seatsKeyLocked(slot, user, relay)
	if st := cp.pathAsks[key]; st != nil {
		return st
	}
	if cp.mode == credCacheModeCookie || !cp.controlTCP || !cp.fileLegTCP {
		return nil
	}
	if clock := cp.clockLocked(slot, relay); time.Now().Before(clock) {
		cp.openFileAskLocked(user, relay, clock.Add(-tcpFileStampHold))
	}
	return cp.pathAsks[key]
}

// openFileAskLocked: the cache file says that seats of username's identity (in
// cookie mode: the account's) were held on relay at `at` — what a start may ask
// the relay about them. Of two stamps on the same seats the later stands. The
// points run from the pool's birth. Caller holds cp.mu.
func (cp *credPool) openFileAskLocked(username, relay string, at time.Time) {
	until := cp.fileWindowLocked(at)
	if relay == "" || !time.Now().Before(until) {
		return
	}
	key := cp.seatsKeyLocked(-1, username, relay)
	if st := cp.pathAsks[key]; st != nil && !at.After(st.stamp) {
		return
	}
	event := cp.born
	if first := at.Add(fileAskYoungest); first.After(event) {
		event = first
	}
	if cp.pathAsks == nil {
		cp.pathAsks = map[string]*pathAsk{}
	}
	cp.pathAsks[key] = &pathAsk{event: event, stamp: at, fileClock: at.Add(tcpFileStampHold)}
	if cp.mode != credCacheModeCookie {
		return // the window is the credential's own history's there (loadFromDisk)
	}
	if cp.relayAssumedUntil == nil {
		cp.relayAssumedUntil = map[string]time.Time{}
	}
	cp.relayAssumedUntil[relay] = until
}

// points: when, behind its event, st's seats are asked for.
func (st *pathAsk) points() []time.Duration {
	if !st.stamp.IsZero() {
		return fileAskPoints[:]
	}
	return tcpAskPoints[:]
}

// holdEnds: the moment from which st's seats are ordinary hand-outs again — the
// LATER end of the bars that stand on them. A path change behind a start's asks
// leaves two: its own hold, and the file's clock, which goes on standing
// whatever the network does. 🚫 Not the path's alone: behind its window an open
// run of asks broke off with the clock running on (a review of 5f39dcf).
func (st *pathAsk) holdEnds() time.Time {
	if !st.stamp.IsZero() {
		return st.fileClock
	}
	if path := st.event.Add(tcpLostPathHold); path.After(st.fileClock) {
		return path
	}
	return st.fileClock
}

// windowEnds: the moment from which nothing is asked for st's sake, and a 486
// is saturation again.
func (st *pathAsk) windowEnds() time.Time {
	return st.holdEnds().Add(askWindowMargin)
}

// eventSaid: what st's points are measured from, for a line that counts behind it.
func (st *pathAsk) eventSaid() string {
	if !st.stamp.IsZero() {
		return "a start under the cache file's stamp"
	}
	return "the path change"
}

// voidAsksOutLocked: the network changed under the asks that are OUT. Whatever
// the relay answers them is an answer to the old network and counts for nothing
// (pathAskAcceptedLocked, markSaturatedAt) — so nothing is left to wait for: the
// claims are over, and the same points are due behind the event's pause. A
// start sees such an event often: the tunnel's own report of the network it
// came up on, with the bootstrap's first ask in flight — and the nineteen
// others waited twenty seconds for an answer already thrown away. Caller holds
// cp.mu; the pause behind the event wakes the parked.
func (cp *credPool) voidAsksOutLocked() {
	for _, st := range cp.pathAsks {
		st.outUntil, st.outHand = time.Time{}, 0
	}
}

// seatsBarredLocked: something bars slot's seats on relay at `now` — the clock
// or a bench, whichever set them: the seats there are handed out as asks, or not
// at all. 🚫 What an acceptance asks before it wakes the parked is THIS, and not
// whether some hold has run out: three things bar such seats — a path change's
// hold, the file's clock, the step behind a refused ask (tcpNotLetGoStep, which
// may outlive both) — and with the moment computed of one of them the next ask
// was due and nobody was told (a review of 5f39dcf; the step was found by
// TestNobodySleepsThroughASeatOfAStart). Asked of the slot that serves the relay
// now (servingLocked) — the one the answer names may dial another, whose clock
// says nothing of these seats. Caller holds cp.mu.
func (cp *credPool) seatsBarredLocked(slot int, relay string, now time.Time) bool {
	for _, i := range cp.servingLocked(slot, relay) {
		if now.Before(cp.clockLocked(i, relay)) || now.Before(cp.markLocked(i, relay)) {
			return true
		}
	}
	return false
}

// askCauseLocked: what barred creds' seats on relay, for the lines about a
// refusal there. Caller holds cp.mu.
func (cp *credPool) askCauseLocked(slot int, creds *TURNCreds, relay string) string {
	if st := cp.pathAsks[cp.seatsKeyLocked(slot, creds.Username, relay)]; st != nil && !st.stamp.IsZero() {
		return "the cache file's stamp"
	} else if st == nil && cp.health.pathChangedAt.IsZero() {
		return "the cache file's stamp" // its clock is out and only the window is left: no path has changed since the start
	}
	return "a path change"
}

// sayFileAsk: a connection is handed a seat as an ask behind a file's stamp.
func sayFileAsk(connIdx, slot int, st *pathAsk, now time.Time) {
	used := now.Sub(st.stamp).Round(time.Second)
	if st.open {
		log.Printf("credpool: conn %d: slot %d — the next seat under the cache file's stamp (last use %s ago), the relay having given one; one at a time", connIdx, slot, used)
		return
	}
	log.Printf("credpool: conn %d: slot %d — asking the relay for a seat under the cache file's stamp (last use %s ago), ask %d of %d", connIdx, slot, used, st.next+1, len(fileAskPoints))
}

// What a lease is to the seats it is out on. Three kinds, told apart over TCP
// for whoever asks "were these seats in USE" — the last use the pool stamps at
// a lease's end, and what the cache file says of a lease still out:
//
//   - HELD: the relay accepted an Allocate there (relaySeated). A use, from then
//     to the end of the last lease on those seats;
//   - an ASK of the relay (askSeats): handed out while something barred the
//     seats. Refused, unanswered or under way it is no use of them — the stamp
//     that bars them already says more than it knows;
//   - any other, with no answer yet: "in use now" to the file, the conservative
//     word for a process that cannot ask — and nothing once it has ended.
//
// 🚫 An ask is told by its LEASE, not by the claim of the ask that is out
// (pathAsk.outUntil): the claim is the right to keep others from asking, and
// ends before the lease — at a refusal, with the release a moment behind it; at
// its twenty seconds; at a path event — or outlives it, over an ordinary lease
// handed out when the clock has run out (a review of f68f1da: each way the next
// start's clock was wrong by minutes).

// noteAskLeaseLocked: the lease just taken on slot's credential on relay is an
// ask of the relay. Caller holds cp.mu.
func (cp *credPool) noteAskLeaseLocked(slot int, relay string) {
	k := leaseKeyOf(slot, cp.pool[slot].creds)
	if cp.askSeats == nil {
		cp.askSeats = map[leaseKey]map[string]int{}
	}
	if cp.askSeats[k] == nil {
		cp.askSeats[k] = map[string]int{}
	}
	cp.askSeats[k][relay]++
}

// askLeaseEndedLocked: one of the leases k on relay has ended. A release does
// not say WHICH, so with asks and others out together an ask is taken to have
// ended: whoever is left then reads as a use — the conservative side; and there
// are never more asks than leases. Caller holds cp.mu.
func (cp *credPool) askLeaseEndedLocked(k leaseKey, relay string) {
	n := cp.askSeats[k][relay]
	if n == 0 {
		return
	}
	if n--; n > 0 {
		cp.askSeats[k][relay] = n
		return
	}
	delete(cp.askSeats[k], relay)
	if len(cp.askSeats[k]) == 0 {
		delete(cp.askSeats, k)
	}
}

// asksOutLocked: how many of the leases out on slot's credential on relay are
// asks and nothing more — none once the relay has accepted an Allocate there.
// Caller holds cp.mu; the slot holds a credential.
func (cp *credPool) asksOutLocked(slot int, relay string) int {
	creds := cp.pool[slot].creds
	if cp.relaySeated[cp.seatsKeyLocked(slot, creds.Username, relay)] {
		return 0
	}
	return cp.askSeats[leaseKeyOf(slot, creds)][relay]
}

// inUseForFileLocked: how many of the leases out on slot's credential the cache
// file reads as a use of its seats — all but the asks. Caller holds cp.mu.
func (cp *credPool) inUseForFileLocked(slot int) int {
	n := cp.pool[slot].active
	if cp.pool[slot].creds == nil {
		return n
	}
	for relay := range cp.askSeats[leaseKeyOf(slot, cp.pool[slot].creds)] {
		n -= cp.asksOutLocked(slot, relay)
	}
	return n
}

// seatWasHeldLocked: the last lease on creds' seats on relay has just ended —
// was a seat HELD there since the last such end? 🚫 A lease the relay refused,
// or that never reached it, is no use of the seats: an ask of a start was
// refused, its release stamped "used now", and the next start's clock began
// anew — each failed start put the ordinary hand-outs off by another 190 s (a
// review of 5f39dcf). Over UDP every lease's end is a use, as before: an
// Allocate whose answer was lost leaves an allocation behind there. Asked of
// every such end, whatever the slot holds by now: the record ends with it.
// Caller holds cp.mu.
func (cp *credPool) seatWasHeldLocked(slot int, creds *TURNCreds, relay string) bool {
	if !cp.controlTCP {
		return true
	}
	key := cp.seatsKeyLocked(slot, creds.Username, relay)
	held := cp.relaySeated[key]
	if cp.mode != credCacheModeCookie {
		delete(cp.relaySeated, key) // (cookie mode: relayLeaseEndedLocked takes it down, with the last lease of any credential)
	}
	return held
}

// noteSeatHeldLocked: the relay accepted an Allocate on a lease of creds taken in
// slot, on relay — the seats there are HELD until the last lease on them ends.
// relay "": the caller does not name it (CredPool.NoteAllocated) — every relay a
// lease of that credential is out on.
//
// 🚫 Asked of the LEASE the answer belongs to — that credential's, on that relay
// — and of nothing else: not whether the slot holds the credential still (it may
// have been renewed under the lease), nor whether some lease is out there (it may
// be another's, not answered yet). An acceptance heard when its own lease is over
// holds nothing (a review of 3db7e26). Over UDP in cookie mode alone, for the
// refusal breaker (noteQuotaRefusalLocked: has the relay accepted the account);
// in anonymous mode nobody asks there, and nobody would take the record down.
// Caller holds cp.mu.
func (cp *credPool) noteSeatHeldLocked(slot int, creds *TURNCreds, relay string) {
	if !cp.controlTCP && cp.mode != credCacheModeCookie {
		return
	}
	for r, n := range cp.seats[leaseKeyOf(slot, creds)] {
		if n == 0 || (relay != "" && r != relay) {
			continue
		}
		if cp.relaySeated == nil {
			cp.relaySeated = map[string]bool{}
		}
		cp.relaySeated[cp.seatsKeyLocked(slot, creds.Username, r)] = true
	}
}
