package proxy

// The hold behind a lost path, by transport (issue #118; the transport's way
// into the pool follows pull request #120).
//
// A path change ends every session on the old network, and their deallocates
// leave through an interface that may be gone: the relay is not told. How long
// it then goes on holding their seats depends on the relay leg's transport.
//
// Over UDP nothing tells it: the allocation runs out its lifetime, 600 s behind
// its last refresh — the window the path-change mark, the cookie relay clock
// and the cache's stamps have always used, and still use there.
//
// Over TCP the relay's own TCP finds out. MEASURED on a stand (2026-12-12, ten
// allocations of one identity filling one relay, the client's packets dropped
// both ways, a prober asking for an eleventh seat):
//
//   - a close that reaches the relay: the seats are free at once;
//   - the client gone with the relay's data unacknowledged: six copies of the
//     segment (the first, then 0.25, 0.51, 1.01, 2.04 and 4.08 s behind it), a
//     silent give-up where the seventh was due — the seats free about 8 s
//     behind the first copy;
//   - the client gone in silence: a keepalive probe 60 s behind the
//     connection's last packet, five more 10.2 s apart, a reset 10.2 s behind
//     the sixth — the seats free about 121 s behind that last packet.
//
// The seat is free the moment the relay gives the connection up; never the
// allocation's 600 s. So over TCP:
//
//   - a path change benches the seats it ended for tcpLostPathHold, and the
//     cookie relay clock of a lease that ended in THIS process runs as long
//     (a stamp read from the cache file keeps the old window: what is known
//     of the process that wrote it is the file's to say, not this rule's);
//   - a 486 met on such seats inside tcpLostPathWindow is the relay not having
//     let them go YET — the limit above is one relay's on one day, and a
//     give-up that began with late data ends later than one that began in
//     silence. It is not saturation: the slot is not benched for minutes, the
//     refusal breaker's freshness test does not see it, and the seats are
//     asked for again tcpNotLetGoStep later (markSaturated).
//
// Cookie mode keeps all of it on the RELAY as well: one identity stands behind
// every credential there, a benched slot with no lease out is refilled with a
// new credential of that identity, and what the old entry knew goes with it.
// So the window and the step's bench are the relay's too (relayAssumedUntil,
// relayBenchUntil — read by the relay's clock), and the relay's clock is NOT
// moved by leases that held no seat: seen on a stand (2026-12-12), ten leases
// refused inside the window ended, their end read as "the relay was used
// now", and the step of fifteen seconds became a whole new hold.
//
// 🚫 Not 2.2 s — the relay's second (seatcool.go) is what a close that REACHED
// the relay owes. Where the old path was lost the seats are still held then,
// the Allocate is refused, and a refusal outside this file's window benches
// the slot for eleven minutes.

import (
	"log"
	"time"
)

// tcpLostPathHold is how long, over TCP, a seat whose session ended with its
// path may still be held at the relay: the relay's keepalive limit (60 s and
// six probes 10.2 s apart, the reset 10.2 s behind the last — about 121.5 s
// behind the connection's last packet) and the eight seconds a give-up takes
// that began with data.
const tcpLostPathHold = 130 * time.Second

// tcpLostPathWindow is how long behind a path change a 486 on the seats it
// ended is read as "not let go yet" (see above).
const tcpLostPathWindow = 180 * time.Second

// tcpNotLetGoStep is the bench such a 486 leaves: the wait before those seats
// are asked for again.
const tcpNotLetGoStep = 15 * time.Second

// credPoolOption tunes a pool at construction — applied BEFORE the cache file
// is read.
type credPoolOption func(*credPool)

// withControlTCP says the relay leg is TCP (proxy.Config.UseUDP false — the
// app's default; CredPoolConfig.ControlTCP for a pool of its own). Without it
// the pool keeps the UDP windows: a caller that does not know its transport
// gets the conservative answer.
func withControlTCP(tcp bool) credPoolOption {
	return func(cp *credPool) { cp.controlTCP = tcp }
}

// pathChangeHold is how long a path change benches the seats it ended:
// udpHold — the allocation's lifetime and the caller's margin — or, over TCP,
// tcpLostPathHold.
func (cp *credPool) pathChangeHold(udpHold time.Duration) time.Duration {
	if cp.controlTCP {
		return tcpLostPathHold
	}
	return udpHold
}

// relayClockHold is how long the cookie relay clock runs behind a lease that
// ended at `at`: over TCP tcpLostPathHold for a lease this process saw end;
// the old window for a stamp from before the pool's birth — it was read from
// the cache file — and over UDP.
func (cp *credPool) relayClockHold(at time.Time) time.Duration {
	if cp.controlTCP && !at.Before(cp.born) {
		return tcpLostPathHold
	}
	return credSaturationCooldown
}

// openPathWindowLocked: a path change benched the seats of slot's credential
// on relay — until `until` a 486 on them is "not let go yet". Kept where the
// seats' identity lives: on the credential's own history, and in cookie mode
// on the RELAY as well — there one identity stands behind every credential, and
// the slot is refilled with a new one while the old seats are still held.
// Over UDP nothing is noted. Caller holds cp.mu.
func (cp *credPool) openPathWindowLocked(slot int, relay string, until time.Time) {
	if !cp.controlTCP {
		return
	}
	if h := cp.histPtrLocked(slot, relay); h != nil && until.After(h.assumedUntil) {
		h.assumedUntil = until
	}
	if cp.mode != credCacheModeCookie {
		return
	}
	if relay == "" {
		relay = cp.dialNowLocked(slot) // a history that names no relay stands for the one the slot dials
	}
	now := time.Now()
	for r, t := range cp.relayAssumedUntil {
		if !now.Before(t) {
			delete(cp.relayAssumedUntil, r)
		}
	}
	if cp.relayAssumedUntil == nil {
		cp.relayAssumedUntil = map[string]time.Time{}
	}
	if until.After(cp.relayAssumedUntil[relay]) {
		cp.relayAssumedUntil[relay] = until
	}
}

// notLetGoYetLocked reports whether a 486 on slot's credential from relay at
// `now` falls inside a path change's window. Both stores are written by
// openPathWindowLocked alone — over TCP, the relay's in cookie mode — so
// neither condition is asked again here. Caller holds cp.mu.
func (cp *credPool) notLetGoYetLocked(slot int, relay string, now time.Time) bool {
	if now.Before(cp.histLocked(slot, relay).assumedUntil) {
		return true
	}
	if relay == "" {
		relay = cp.dialNowLocked(slot)
	}
	return now.Before(cp.relayAssumedUntil[relay])
}

// lastLeaseEndedLocked: the last lease on slot's credential ended at `at` —
// the cookie relay clock moves (noteRelayUsedLocked). Over TCP only if a seat
// was HELD on that relay since the clock last moved — an allocation the relay
// accepted (noteRelaySeatedLocked): leases it refused, or that never reached
// it, held nothing there, and their end says nothing of its seats. Over UDP
// every lease's end moves it, as before: an Allocate whose answer was lost
// leaves an allocation behind there. Caller holds cp.mu.
func (cp *credPool) lastLeaseEndedLocked(slot int, at time.Time) {
	if cp.controlTCP && cp.mode == credCacheModeCookie {
		c := cp.candidatesLocked(slot)
		if len(c) != 1 || !cp.relaySeated[c[0]] {
			return
		}
		delete(cp.relaySeated, c[0])
	}
	cp.noteRelayUsedLocked(slot, at)
}

// noteRelaySeatedLocked: the relay slot dials accepted an allocation on its
// credential. Noted whatever the mode and the transport; lastLeaseEndedLocked
// alone reads it. Caller holds cp.mu.
func (cp *credPool) noteRelaySeatedLocked(slot int) {
	if c := cp.candidatesLocked(slot); len(c) == 1 {
		if cp.relaySeated == nil {
			cp.relaySeated = map[string]bool{}
		}
		cp.relaySeated[c[0]] = true
	}
}

// relayClockLocked is the cookie relay clock: until when a credential placed
// on relay must wait — the seats of leases that ended may still be held
// (relayClockHold behind the last such end), or a 486 inside a path change's
// window benched the relay for the step. The zero time: no wait. Caller holds
// cp.mu.
func (cp *credPool) relayClockLocked(relay string, now time.Time) time.Time {
	var until time.Time
	if t, ok := cp.relayUsedAt[relay]; ok {
		until = t.Add(cp.relayClockHold(t))
	}
	if b := cp.relayBenchUntil[relay]; b.After(until) {
		until = b
	}
	if until.After(now) {
		return until
	}
	return time.Time{}
}

// noteNotLetGoLocked books a 486 that fell inside a path change's window: it
// IS a 486 the pool was told of, so the session's total carries it; it says
// that the relay still holds the old seats, nothing about the credential's
// quota or the relay's will — the breaker's freshness test does not see it and
// the slot is benched for tcpNotLetGoStep, not for minutes. 🚫 A longer mark
// already standing on those seats is never shortened by it. In cookie mode the
// step benches the RELAY too — the slot's refill would otherwise drop it.
// Returns the bench that stands. Caller holds cp.mu.
func (cp *credPool) noteNotLetGoLocked(slot int, relay string, now time.Time) time.Duration {
	cp.quota.refusals++
	cp.seat.pathRefusals++
	if left := cp.markLocked(slot, relay).Sub(now); left >= tcpNotLetGoStep {
		log.Printf("credpool: a 486 on slot %d inside a path change's window — the relay has not let the old seats go yet, not saturation: the mark already standing (%s more) is kept (%d such since the start)",
			slot, left.Round(time.Second), cp.seat.pathRefusals)
		return left
	}
	cp.applySaturationLocked(slot, relay, tcpNotLetGoStep, "the relay has not let the old seats go yet (a path change's window, TCP; not saturation)")
	if cp.mode == credCacheModeCookie {
		if relay == "" {
			relay = cp.dialNowLocked(slot)
		}
		if cp.relayBenchUntil == nil {
			cp.relayBenchUntil = map[string]time.Time{}
		}
		cp.relayBenchUntil[relay] = now.Add(tcpNotLetGoStep)
	}
	return tcpNotLetGoStep
}
