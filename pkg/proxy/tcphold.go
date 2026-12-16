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
// Two things follow from a clock that asks for a held seat, both found in
// review of the first cut:
//
//   - a SAVE of the cache must ask the same: it used to move the clock of
//     every slot with a lease out, and a lease still waiting for the relay's
//     answer is out — a save taken with relay B's Allocates in flight turned
//     B's step back into a hold. The pool's own clock moves at a save only
//     where a seat is held (noteRelayInUseLocked); the FILE goes on saying
//     "in use now" for every slot with a lease out — the conservative word
//     for the process that reads it (an ask of the relay not answered yet
//     aside: the stamp that bars its seats stands — fileask.go);
//   - a 486 OUTSIDE any window is saturation, and in cookie mode it is the
//     account's quota on that relay. Its cooldown used to outlive the slot's
//     refill only because the refused leases' end moved the relay's clock;
//     with that gone the pool handed the same relay out again at once. So
//     the cooldown benches the RELAY as well, and its moment goes into the
//     file as the clock's did (noteRelayRefusedLocked).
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
// ended at `at`: over TCP tcpLostPathHold for a lease this process saw end; a
// stamp from before the pool's birth was read from the cache file and holds
// what the file's stamps hold (fileStampHoldLocked); over UDP the old window.
// Caller holds cp.mu.
func (cp *credPool) relayClockHold(at time.Time) time.Duration {
	if cp.controlTCP && !at.Before(cp.born) {
		return tcpLostPathHold
	}
	return cp.fileStampHoldLocked()
}

// The cache file's stamps (stage 3 of the hold; the user's decision of
// 2026-12-12 for TCP — over UDP, and for a file that names no leg, the stamps
// keep the ten minutes they always had).
//
// A stamp of USE in the file says "seats of this identity were held on this
// relay at that moment" — by a process that is gone. What became of its
// connections the file cannot say: closed (the seats free at once), or the
// process killed with its flows left to the relay's own TCP — free within
// tcpLostPathHold. And the stamp itself may be a save interval older than the
// last moment the seats were held: a slot in use is stamped at each save, and
// a kill comes any time behind the last one. So a stamp of use written over
// TCP and read by a pool over TCP holds tcpLostPathHold and a save interval
// more — not the allocation's ten minutes, which are UDP's truth. In the field
// (builds 513, 514) a reconnect 71 s and 272 s behind a clean stop made no
// dial at all: both slots waited on the file's ten minutes, and iOS ended the
// start at 121 s. (And what this clock bars is ASKED for meanwhile, a seat at a
// time: fileask.go.)
//
// 🚫 A stamp of a REFUSAL is another thing (relay_refused_at, cookie mode): a
// 486 that was saturation is the account's quota on that relay — held, it may
// be, by another device — and nothing the relay's TCP does ends it. It keeps
// the ten minutes, and is recorded as a quota cooldown: no ask of the relay
// overcomes it (pathask.go).
//
// 🚫 And a stamp is not laundered through a save: a pool over TCP that loaded
// a file of another leg holds those stamps ten minutes and writes them back —
// the file it writes names no leg while it carries one that still bars
// (carriesAnotherLegsStampLocked), or the next pool would cut a UDP process's stamps to
// tcpFileStampHold with its allocations still running out their lifetime.
const (
	credCacheLegTCP = "tcp"
	credCacheLegUDP = "udp"
)

// tcpFileStampHold: how long a stamp of use from a cache file written over TCP
// bars its seats for a pool over TCP.
const tcpFileStampHold = tcpLostPathHold + credPeriodicSaveInterval

// fileStampHoldLocked: how long a stamp of use read from the cache file bars
// its seats. Caller holds cp.mu.
func (cp *credPool) fileStampHoldLocked() time.Duration {
	if cp.controlTCP && cp.fileLegTCP {
		return tcpFileStampHold
	}
	return credSaturationCooldown
}

// noteFileStampLocked (cookie mode): a RELAY's stamp of use at `at` was read
// from the cache file. One of another leg — or of a file that did not say —
// is carried in the relays' clocks, and saved back, for as long as it bars
// anything, whoever dials that relay; whether the file WAS of another leg is
// asked where the moment is read (carriesAnotherLegsStampLocked). Caller
// holds cp.mu.
func (cp *credPool) noteFileStampLocked(at time.Time) {
	if until := at.Add(credSaturationCooldown); until.After(cp.otherLegStampsUntil) {
		cp.otherLegStampsUntil = until
	}
}

// carriesAnotherLegsStampLocked: the pool still carries a stamp of use read
// from a cache file of another leg (or one that named none) that bars seats —
// the file written at `now` must not call its stamps TCP's.
//
// Anonymous mode: asked of the entries that ARE in the pool. An entry's clock
// (availableAt — its own and each relay's) is written by the load and by a
// seed taking its twin's, by nothing else: a clock still ahead IS such a
// stamp. 🚫 Not a moment kept apart from the entries: it outlived the entry —
// one left beyond a smaller pool, one the seed displaced with no slot to move
// to — and the file named no leg, its every stamp the pool's own, the next
// start ten minutes behind a use over TCP (the user's reviews of 0a7a6bd and
// b345fc7).
//
// Cookie mode: the clocks are the relays' (relayUsedAt), kept apart from the
// entries and saved back whoever dials them — the moment noted when they were
// read. Caller holds cp.mu.
func (cp *credPool) carriesAnotherLegsStampLocked(now time.Time) bool {
	if cp.fileLegTCP {
		return false // what was read holds 190 s over TCP, or was read by a pool over UDP: nothing to launder
	}
	if cp.mode == credCacheModeCookie {
		return now.Before(cp.otherLegStampsUntil)
	}
	for i := range cp.pool {
		e := &cp.pool[i]
		if e.availableAt.After(now) {
			return true
		}
		for _, h := range e.on {
			if h.availableAt.After(now) {
				return true
			}
		}
	}
	return false
}

// legForFileLocked: the leg the file written at `now` names for its stamps —
// none while the pool still carries another leg's. Caller holds cp.mu.
func (cp *credPool) legForFileLocked(now time.Time) string {
	if cp.carriesAnotherLegsStampLocked(now) {
		return ""
	}
	if cp.controlTCP {
		return credCacheLegTCP
	}
	return credCacheLegUDP
}

// noteFileRefusalLocked (cookie mode): the cache file tells of a 486 on relay
// that was saturation, at `unix`. Held the ten minutes from that moment, as a
// stamp always was: the relay is benched (over TCP — over UDP the file's
// merged stamp already holds it that long), the moment is kept for the next
// save, and the cooldown is recorded where an ask of the relay looks.
// Caller holds cp.mu.
func (cp *credPool) noteFileRefusalLocked(relay string, unix int64, now time.Time) {
	if relay == "" || unix <= 0 {
		return
	}
	at := time.Unix(unix, 0)
	until := at.Add(credSaturationCooldown)
	if !now.Before(until) {
		return
	}
	if cp.relayRefusedAt == nil {
		cp.relayRefusedAt = map[string]time.Time{}
	}
	if at.After(cp.relayRefusedAt[relay]) {
		cp.relayRefusedAt[relay] = at
	}
	cp.benchRelayLocked(-1, relay, until)
	if cp.quotaUntil == nil {
		cp.quotaUntil = map[string]time.Time{}
	}
	if until.After(cp.quotaUntil[relay]) { // cookie mode: the seats' key is the relay (seatsKeyLocked)
		cp.quotaUntil[relay] = until
	}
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

// noteRelayInUseLocked: a save of the cache found leases out on slot at `at`.
// The pool's own relay clock reads that as "used now" — over TCP only where
// a seat is HELD: leases still waiting for the relay's answer hold none, and
// if the answer is a 486 inside a window the step must stay the step. Over
// UDP as before. (What the FILE says of such a slot is saveToDisk's own
// affair.) Caller holds cp.mu.
func (cp *credPool) noteRelayInUseLocked(slot int, at time.Time) {
	if cp.controlTCP {
		if c := cp.candidatesLocked(slot); len(c) != 1 || !cp.relaySeated[c[0]] {
			return
		}
	}
	cp.noteRelayUsedLocked(slot, at)
}

// benchRelayLocked (cookie mode over TCP): the relay slot's credential was
// refused on is benched until `until` — whatever credential of the identity
// is placed on it meanwhile waits (relayClockLocked). 🚫 Never shortened: a
// step inside a window does not cut an eleven-minute cooldown down, nor a
// short cooldown a long one. Over UDP the clock itself carries a refusal
// (every lease's end moves it) and nothing is benched here. 🚫 And never in
// anonymous mode: there every credential is its own identity, and a bench of
// the RELAY's would be one identity's refusal answered to another — a 486
// inside the other's window saw the foreign eleven minutes and left its own
// slot unbenched (noteNotLetGoLocked reads this map whatever the mode).
// Caller holds cp.mu.
func (cp *credPool) benchRelayLocked(slot int, relay string, until time.Time) {
	if !cp.controlTCP || cp.mode != credCacheModeCookie {
		return
	}
	if relay == "" {
		relay = cp.dialNowLocked(slot)
	}
	if cp.relayBenchUntil == nil {
		cp.relayBenchUntil = map[string]time.Time{}
	}
	if until.After(cp.relayBenchUntil[relay]) {
		cp.relayBenchUntil[relay] = until
	}
}

// noteRelayRefusedLocked: a 486 that IS saturation benched slot's credential
// on relay for cooldown. In cookie mode over TCP the relay is benched as long
// — the quota is the account's there, and the slot's refill would drop the
// credential's own mark — and the moment is kept for the cache file, where
// the relay's clock used to carry it (over UDP it still does, and the moment
// kept here is the same one). Caller holds cp.mu.
func (cp *credPool) noteRelayRefusedLocked(slot int, relay string, now time.Time, cooldown time.Duration) {
	if relay == "" {
		relay = cp.dialNowLocked(slot) // a refusal that names no relay is the relay's the slot dials
	}
	cp.benchRelayLocked(slot, relay, now.Add(cooldown))
	if cp.relayRefusedAt == nil {
		cp.relayRefusedAt = map[string]time.Time{}
	}
	cp.relayRefusedAt[relay] = now
}

// relayStampsForFileLocked is what the cache file says of the relays' clocks
// at `now`: for each relay the latest of the pool's own clock, a refusal that
// benched it, and "now" where a slot dialling it has a lease out — held or
// still in flight, an unanswered ask of the relay aside (inUseForFileLocked).
// Caller holds cp.mu.
func (cp *credPool) relayStampsForFileLocked(now time.Time) map[string]time.Time {
	stamps := map[string]time.Time{}
	later := func(relay string, at time.Time) {
		if at.After(stamps[relay]) {
			stamps[relay] = at
		}
	}
	for relay, at := range cp.relayUsedAt {
		later(relay, at)
	}
	for relay, at := range cp.relayRefusedAt {
		later(relay, at)
	}
	for slot, entry := range cp.pool {
		if entry.creds == nil || cp.inUseForFileLocked(slot, now) == 0 { // (none out — or an ask of the relay alone, not answered yet: fileask.go)
			continue
		}
		if c := cp.candidatesLocked(slot); len(c) == 1 {
			later(c[0], now)
		}
	}
	return stamps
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
// hand is the stamp of the hand-out the refused Allocate was made on (0: not
// named) — the ask of the relay asks it. Returns the bench that stands. Caller
// holds cp.mu.
func (cp *credPool) noteNotLetGoLocked(slot int, relay string, now time.Time, hand uint64) time.Duration {
	cp.quota.refusals++
	cp.seat.pathRefusals++
	left := cp.markLocked(slot, relay).Sub(now)
	if b := cp.relayBenchUntil[relay].Sub(now); b > left {
		left = b // the relay's own bench (cookie mode): a refilled slot has no mark of its own
	}
	if c := cp.clockLocked(slot, relay).Sub(now); c > left {
		left = c // …nor has one that waits on the relay's clock: an ask refused there (pathask.go) benches nothing more
	}
	cause := cp.askCauseLocked(slot, relay)
	step := tcpNotLetGoStep
	cp.pathAskRefusedLocked(slot, relay, now, hand) // an ask of the relay hears of it: its point is spent, the next one waits (pathask.go)
	if left >= step {
		log.Printf("credpool: a 486 on slot %d inside %s's window — the relay has not let the old seats go yet, not saturation: the mark already standing (%s more) is kept (%d such since the start)",
			slot, cause, left.Round(time.Second), cp.seat.pathRefusals)
		return left
	}
	cp.applySaturationLocked(slot, relay, step, "the relay has not let the old seats go yet (the window behind "+cause+", TCP; not saturation)")
	cp.benchRelayLocked(slot, relay, now.Add(step))
	return step
}
