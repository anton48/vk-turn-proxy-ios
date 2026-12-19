package proxy

import (
	"context"
	"log"
	"time"
)

type peerHandshake struct {
	generation uint64
	relay      string
	window     handshakeObservation
}

// One alternate is explored on a path, with the existing relay probe backoff.
// If both routes fail, normal retries stay on the primary instead of using
// every cookie slot while the VPN server may be unavailable.
type relayHandshakeProbe struct {
	primary, alternate string
	slot, conn         int
	pending            bool
	claimedUntil       time.Time
	hand               uint64    // the hand-out that took the probe's turn on its alternate (claimPeerProbeLocked); what a refusal names to give the turn back
	turnNext           time.Time // `next` as it stood before that turn
	boot               uint64    // the pool's bootstrap number (bootSeq) when it was planned: made under a bootstrap, the claim stands while THAT bootstrap lasts (peerProbeClaimedLocked)
	next               time.Time
	retries            int
}

func (cp *credPool) notePeerHandshakeResult(ctx context.Context, connIdx int, generation uint64, relay string, window handshakeObservation, err error, received []int64) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if ctx.Err() != nil || window.suspended || window.started.Before(cp.health.pathChangedAt) || cp.handStamp[connIdx] != generation {
		return
	}
	if err == nil {
		if cp.health.isPeerFailed(relay) {
			delete(cp.health.peerFailed, relay)
			// Said: until 2026-11-18 a relay's return to use left no line —
			// peer-hs-marked counts marks SET and never falls.
			log.Printf("credpool: conn %d: relay %s passed its peer handshake recovery check — the mark is cleared, it is handed out again", connIdx, relay)
			go cp.broadcastSlotAvailable()
		}
		cp.peerHandshakes[connIdx] = peerHandshake{generation: generation, relay: relay, window: window}
		delete(cp.peerFailures, relay)
		if cp.peerProbe.primary == relay {
			cp.peerProbe = relayHandshakeProbe{}
		}
		for failed, failure := range cp.peerFailures {
			if failed != relay && failure.hasEvidenceAt(window.ended) {
				cp.markPeerFailedLocked(failed)
			}
		}
		return
	}
	if !window.timedOut {
		return
	}
	cp.peerTimeouts++
	if cp.health.isPeerFailed(relay) {
		return // Recovery hand-outs already schedule their next check.
	}
	cp.peerFailures[relay] = window
	for conn, success := range cp.peerHandshakes {
		if success.relay == relay || cp.health.isPeerFailed(success.relay) || cp.handStamp[conn] != success.generation {
			continue
		}
		overlap := window.hasEvidenceAt(success.window.ended)
		if conn >= 0 && conn < len(received) && received[conn] != 0 {
			at := time.Unix(0, received[conn])
			overlap = overlap || window.hasEvidenceAt(at) && !at.Before(success.window.ended)
		}
		if overlap {
			cp.markPeerFailedLocked(relay)
			return
		}
	}
	cp.planPeerProbeLocked(connIdx, relay)
}

// A path may have recovered at the end of the deadline without the
// failed handshake having sent anything since that recovery.
func (h handshakeObservation) hasEvidenceAt(at time.Time) bool {
	return !at.Before(h.started) && at.Before(h.lastRetry)
}

func (cp *credPool) markPeerFailedLocked(relay string) {
	if !cp.peerMarkLocked(relay) {
		return
	}
	log.Printf("credpool: relay %s peer handshake failed while another relay carried the peer connection — deferring new attempts except for recovery probes", relay)
}

// peerMarkLocked sets the peer mark on relay — the ONE body for both ways a
// relay comes by it: a handshake that failed while another relay carried the
// peer (markPeerFailedLocked) and the relay's own refusal of a permission for
// the peer (notePeerRefused). False: the relay was marked already.
func (cp *credPool) peerMarkLocked(relay string) bool {
	if cp.health.isPeerFailed(relay) {
		return false
	}
	cp.health.markPeerFailed(relay)
	cp.peerMarks++
	delete(cp.peerFailures, relay)
	if cp.peerProbe.primary == relay {
		cp.peerProbe = relayHandshakeProbe{}
	}
	return true
}

func (cp *credPool) peerRelayReadyLocked(slot int, relay string) bool {
	if slot < 0 || slot >= len(cp.pool) || cp.configuredOffLocked(slot) || len(cp.health.untried([]string{relay})) == 0 {
		return false
	}
	return cp.freshOnLocked(slot, relay) && !cp.health.now().Before(cp.markLocked(slot, relay)) && cp.roomOnLocked(slot, relay)
}

func (cp *credPool) planPeerProbeLocked(connIdx int, relay string) {
	now := cp.health.now()
	probe := &cp.peerProbe
	if probe.primary != "" && !cp.hasPeerRelayLocked(probe.primary) {
		*probe = relayHandshakeProbe{}
	}
	if probe.alternate != "" && !cp.hasPeerRelayLocked(probe.alternate) {
		*probe = relayHandshakeProbe{primary: probe.primary}
	}
	if probe.primary == "" {
		probe.primary = relay
	}
	if probe.primary != relay || now.Before(probe.next) || cp.peerProbeClaimedLocked() {
		return
	}
	// A relay that is READY first; else one that an ASSUMED clock bars and an
	// ask may be made of (peerRelayAskLocked).
	for _, byAsk := range []bool{false, true} {
		for slot := 0; slot < cp.size && slot < len(cp.pool); slot++ {
			for _, candidate := range cp.candidatesLocked(slot) {
				if candidate == relay || probe.alternate != "" && candidate != probe.alternate {
					continue
				}
				if byAsk && cp.peerRelayAskLocked(slot, candidate, time.Now(), false) == nil || !byAsk && !cp.peerRelayReadyLocked(slot, candidate) {
					continue
				}
				probe.alternate, probe.slot, probe.conn = candidate, slot, connIdx
				probe.pending, probe.claimedUntil, probe.boot = true, now.Add(relayProbeClaim), cp.bootSeq
				return
			}
		}
	}
}

// peerRelayAskLocked: the ask of the relay by which an alternate that is NOT
// ready may still be explored — a relay barred by an ASSUMED clock alone (a
// path change's hold, the cache file's stamp of a use: pathask.go, fileask.go)
// whose next ask is due and has none out. nil: no such ask. A relay marked
// unreachable is asked nothing by askOnLocked's own rule.
//
// 🚫 Without it a start that is ALONE could not get off a relay that never
// carries the handshake (a field log, 2026-12-18; cookie mode, one call): the
// relay everything had run on stood under the file's stamp of the stop, the
// dead one — not used lately — was the only relay free, so conn 0 was SEATED
// on it (no park, hence no ask), nobody was up to witness it, and "ready" was
// asked of the alternate: the dead relay seven times, the start given up, or
// up when the stamp ran out — minutes on, past the app's own two.
// Caller holds cp.mu.
func (cp *credPool) peerRelayAskLocked(slot int, relay string, now time.Time, offPoints bool) *pathAsk {
	if cp.configuredOffLocked(slot) {
		return nil
	}
	if offPoints {
		return cp.askOnOffPointsLocked(slot, relay, now)
	}
	return cp.askOnLocked(slot, relay, now)
}

// peerProbeClaimedLocked: an alternate is reserved for the probe's connection
// and the reservation stands — for relayProbeClaim, and, planned for the
// bootstrap's connection, for as long as that bootstrap lasts: conn 0 is
// alone and comes back at its next attempt, 10 to 60 s behind the failure
// that planned it — a claim of 45 s had run out before the bootstrap's sixth
// and seventh attempts (waits of 50 and 60 s), and each of them dialled the
// relay that had just failed with its alternate free. THAT bootstrap, by its
// number: a later one (a
// ForceReconnect, the next start) is not owed an earlier one's reservation.
// Caller holds cp.mu.
func (cp *credPool) peerProbeClaimedLocked() bool {
	probe := cp.peerProbe
	return probe.pending && (cp.health.now().Before(probe.claimedUntil) || cp.bootstraps > 0 && probe.boot == cp.bootSeq)
}

// peerProbeReservedLocked: the peer probe has an alternate reserved for
// connIdx, and the reservation stands. Caller holds cp.mu.
func (cp *credPool) peerProbeReservedLocked(connIdx int) bool {
	return cp.peerProbe.conn == connIdx && cp.peerProbeClaimedLocked()
}

// noteScheduledBootAttempt: the bootstrap is about to make a SCHEDULED attempt
// (Proxy.startConnections). That attempt's hand-out may ask the probe's
// alternate between two of the ask's points (handOutPeerProbeAskLocked).
//
// 🚫 Without it the wait's asks at the pool's points cost more than they
// bought: an ask taken at a point leaves the next scheduled attempt with none
// due, so that attempt went to the relay that had just failed — fifteen
// seconds in which the next point passed. Measured over 216 restarts with the
// good relay letting the old seats go every five seconds: 42 later than with
// no asks in the wait at all, 9 of them out of the app's 120 s; with this,
// none later and 156 sooner. The price is asks: about half as many again.
func (cp *credPool) noteScheduledBootAttempt() {
	cp.mu.Lock()
	cp.bootAskToken = true
	cp.mu.Unlock()
}

// peerProbeReserved: the same, for a waiter that is not asking for a hand-out
// — the bootstrap behind an attempt whose handshake with the peer timed out
// (Proxy.bootstrapWait): with an alternate reserved the pool HAS something to
// say behind that failure — the alternate's seat, its ask of the relay, or
// the moment of its next ask, which the pool's wake announces (a look arms
// it: armPathAskWakeLocked).
func (cp *credPool) peerProbeReserved(connIdx int) bool {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return cp.peerProbeReservedLocked(connIdx)
}

// peerProbeAskLocked names the seat connIdx is handed as the probe's ASK at
// `now` — its reserved alternate, not ready, with an ask to be made of it —
// and takes nothing: the one choice behind the hand-out (handOut, ahead of
// the ordinary pick, which would seat the connection on the relay that has
// just failed) and behind a waiter's look (lookOfWaiter). A reserved
// alternate that IS ready is the ordinary pick's (peerProbeChoiceLocked).
// offPoints: the ask does not wait for its next point (the bootstrap's
// scheduled attempt; never a look). ok=false: none. Caller holds cp.mu.
func (cp *credPool) peerProbeAskLocked(connIdx int, now time.Time, offPoints bool) (int, string, *pathAsk, bool) {
	probe := cp.peerProbe
	if !cp.peerProbeReservedLocked(connIdx) {
		return -1, "", nil, false
	}
	for _, relay := range cp.candidatesLocked(probe.slot) {
		if relay == probe.alternate {
			if st := cp.peerRelayAskLocked(probe.slot, relay, now, offPoints); st != nil {
				return probe.slot, relay, st, true
			}
		}
	}
	return -1, "", nil, false
}

// handOutPeerProbeAskLocked hands connIdx its probe's ask, if one is to be
// made now: the ask's claim, the seat and the stamp, and the lease marked as
// an ask's — what askBehindPark does for a hand-out that parked. Caller holds
// cp.mu.
func (cp *credPool) handOutPeerProbeAskLocked(connIdx int, now time.Time) (string, *TURNCreds, int, uint64, bool) {
	// The bootstrap's scheduled attempt (noteScheduledBootAttempt) asks the
	// alternate whether or not the ask's next point is due: its own moments
	// are ask moments too, as they were before the wait took asks at the
	// points in between. The token is the scheduled attempt's own hand-out's,
	// whatever that is handed.
	offPoints := cp.bootAskToken && connIdx == cp.peerProbe.conn
	if offPoints {
		cp.bootAskToken = false
	}
	slot, relay, st, ok := cp.peerProbeAskLocked(connIdx, now, offPoints)
	if !ok {
		return "", nil, -1, 0, false
	}
	log.Printf("credpool: conn %d peer handshake probe asks %s for a seat under its bar (slot %d), in place of %s", connIdx, relay, slot, cp.peerProbe.primary)
	st.outUntil = now.Add(tcpAskClaim)
	stamp := cp.handOutLocked(connIdx, slot, relay) // (it takes the probe's reservation: claimPeerProbeLocked)
	cp.noteAskLeaseLocked(slot, relay)
	st.outHand = stamp
	return relay, cp.pool[slot].creds, slot, stamp, true
}

func (cp *credPool) hasPeerRelayLocked(relay string) bool {
	for slot := 0; slot < cp.size && slot < len(cp.pool); slot++ {
		for _, candidate := range cp.candidatesLocked(slot) {
			if candidate == relay {
				return true
			}
		}
	}
	return false
}

// Peek and allocation use the same reservation, consumed by handOutLocked.
func (cp *credPool) peerProbeChoiceLocked(connIdx int) (int, string, bool) {
	probe := cp.peerProbe
	if !cp.peerProbeReservedLocked(connIdx) || !cp.peerRelayReadyLocked(probe.slot, probe.alternate) {
		return 0, "", false
	}
	for _, relay := range cp.candidatesLocked(probe.slot) {
		if relay == probe.alternate {
			return probe.slot, relay, true
		}
	}
	return 0, "", false
}

func (cp *credPool) claimPeerProbeLocked(connIdx, slot int, relay string) {
	probe := &cp.peerProbe
	if probe.pending && probe.conn == connIdx && probe.slot == slot && probe.alternate == relay {
		probe.pending = false
		probe.hand, probe.turnNext = cp.handSeq+1, probe.next // the stamp this hand-out gets next, under the same hold of the lock (handOutLocked)
		probe.next = cp.health.now().Add(probeBackoff(probe.retries))
		probe.retries++
		log.Printf("credpool: conn %d: probing relay %s after a peer handshake timeout via %s", connIdx, relay, probe.primary)
	}
}

// peerProbeTurnBackLocked: the Allocate made on the hand-out stamped hand was
// refused FOR A WHILE — inside the relay's second, or as "not let go yet"
// inside a hold's window (markSaturatedAt's two branches that bench nothing).
// If that hand-out was the peer probe's turn on its alternate, the turn is
// given back: the reservation stands again, the probe's backoff and its count
// are as they were. Whether the relay carries the handshake was never tried,
// and WHEN it may be asked again is the ask's own schedule (pathask.go).
//
// 🚫 Without it one such 486 — the relay everything had run on not having let
// the old seats go at the bootstrap's second attempt, which a restart within
// half a minute of a stop meets — cost the alternate the probe's whole minute
// on top of the ask's own wait: the relay that cannot reach the peer was
// dialled three more times and the first connection was up at the 145th
// second, the relay having let go at the 26th (a review of f963df4).
//
// For the bootstrap's connection of the bootstrap under way alone — its
// reservation then stands without a clock (peerProbeClaimedLocked) — and for
// THAT hand-out alone, once: a late 486 of an earlier one restores nothing.
// A handshake that timed out on the alternate keeps its minute. Caller holds
// cp.mu.
func (cp *credPool) peerProbeTurnBackLocked(hand uint64) {
	probe := &cp.peerProbe
	if hand == 0 || probe.hand != hand || probe.pending || cp.bootstraps == 0 || probe.boot != cp.bootSeq {
		return
	}
	probe.pending = true
	probe.next, probe.retries = probe.turnNext, probe.retries-1
	log.Printf("credpool: conn %d peer handshake probe: %s refused its seat for a while — the probe's turn is given back", probe.conn, probe.alternate)
}

func (cp *credPool) peerHandshakeStats() (timeouts, marked uint64) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return cp.peerTimeouts, cp.peerMarks
}
