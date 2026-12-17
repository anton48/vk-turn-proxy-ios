package proxy

import "time"

// The seats of one account on one relay (cookie mode).
//
// VK's quota is per (identity, relay). In anonymous mode an identity IS a
// credential: the leases out on the credential in a slot are all there is to
// count. In cookie mode one account stands behind every credential, and a slot's
// credential is renewed UNDER its sessions — the grower does it about half an
// hour before the expiry, and the relay goes on refreshing the allocations made
// on the old one. The slot then holds a credential with no lease of its own,
// and everything asked of "the slot's leases" answered as if the relay were
// empty (a review of b08aaa5, and what stood beside it):
//
//   - the old session's end moved no clock, and a saved cache did not tell of
//     it: the next start handed ten seats out at once;
//   - so did this pool: ten more seats beside eight of the account's;
//   - a path change held nothing for the sessions it ended there;
//   - a 486 inside the relay's second behind an old session's give-back was
//     read as saturation, and one heard for an old session's Allocate as
//     nobody's (a review of 3db7e26);
//   - an answer was judged by the slot its lease was taken in, which may serve
//     ANOTHER relay by then, or none: a quota refusal benched that slot and not
//     the one serving the relay now (a review of 197ab64).
//
// So in cookie mode the leases are counted by the RELAY they were handed out
// for, over every credential they were taken on (credPool.seats keeps both).
// 🚫 What is noted of the seats — a give-back, a clock, a hold, a refusal — is
// noted under their owner: the relay here, the credential in anonymous mode.
// What belongs to a CREDENTIAL stays with it: its expiry, a 401, and which
// lease an answer belongs to (seats, by slot and credential and relay).
// 🚫 And what is asked of the seats — are they barred, would one be handed out —
// is asked of the slot that serves the relay NOW (servingLocked), a bar on the
// relay being read where it is asked for (relayBarLocked), not copied to a slot.

// seatsOnRelayLocked: the leases out on relay, on whatever credential. Caller
// holds cp.mu.
func (cp *credPool) seatsOnRelayLocked(relay string) int {
	n := 0
	for _, by := range cp.seats {
		n += by[relay]
	}
	return n
}

// leasedRelaysLocked: the relays with a lease out, on whatever credential.
// Caller holds cp.mu.
func (cp *credPool) leasedRelaysLocked() map[string]int {
	out := map[string]int{}
	for _, by := range cp.seats {
		for relay, n := range by {
			if relay != "" && n > 0 {
				out[relay] += n
			}
		}
	}
	return out
}

// asksOnRelayLocked: how many of them are asks of the relay and nothing more
// (fileask.go). Caller holds cp.mu.
func (cp *credPool) asksOnRelayLocked(relay string) int {
	if cp.relaySeated[relay] {
		return 0
	}
	n := 0
	for _, by := range cp.askSeats {
		n += by[relay]
	}
	return n
}

// relayLeaseEndedLocked (cookie mode): a lease on relay ended at `at`. With the
// LAST one, on whatever credential, the relay's clock moves and the record of a
// held seat comes down. Over TCP only if a seat was HELD there (noteSeatHeldLocked):
// leases the relay refused, or that never reached it, say nothing of its seats.
// Over UDP every lease's end moves it: an Allocate whose answer was lost leaves
// an allocation behind there. Caller holds cp.mu.
func (cp *credPool) relayLeaseEndedLocked(relay string, at time.Time) {
	if cp.seatsOnRelayLocked(relay) > 0 {
		return
	}
	held := cp.relaySeated[relay]
	delete(cp.relaySeated, relay)
	if cp.controlTCP && !held {
		return
	}
	if at.After(cp.relayUsedAt[relay]) {
		cp.relayUsedAt[relay] = at
	}
}

// servingLocked: the slots a seat on relay is handed out through now. Anonymous
// mode: slot itself — its credential's seats are nobody else's. Cookie mode:
// whichever slots dial that relay, one as a rule and not always the one a lease
// or an answer names: a renewal may have put another relay there, and this one
// into another slot. Caller holds cp.mu.
func (cp *credPool) servingLocked(slot int, relay string) []int {
	if cp.mode != credCacheModeCookie || relay == "" {
		return []int{slot}
	}
	var out []int
	for i := range cp.pool {
		if cp.pool[i].creds != nil && cp.dialNowLocked(i) == relay {
			out = append(out, i)
		}
	}
	return out
}

// seatFreedLocked: a lease taken in slot has ended on relay, which was at its cap
// — would a parked connection be handed that seat at `now`? Asked of handsOutOnLocked,
// the hand-out's own answer. If NOT YET — under a bar a seat is given as an ask of the
// relay, and the next may have to wait out the relay's second behind a close that
// came after this lease's — the pool's wake is armed for that moment: with the
// relay full there was none to arm, and the end of the next lease is no news of
// room (a review of 197ab64: two seats given back half a second apart, and the
// parked slept two minutes beside both). Caller holds cp.mu.
func (cp *credPool) seatFreedLocked(slot int, relay string, now time.Time) bool {
	for _, i := range cp.servingLocked(slot, relay) {
		if cp.handsOutOnLocked(i, relay, now) {
			return true
		}
	}
	cp.armPathAskWakeLocked(now)
	return false
}

// relayBarLocked (cookie mode): until when the account's seats on relay are barred
// by its REFUSALS — a quota's cooldown (quotaUntil, over either transport) or the
// step inside a window (relayBenchUntil, TCP). Read by whoever asks of a bench
// (markLocked) and whoever announces its end (barredUntilLocked): the slot that
// serves the relay when the refusal is heard need not be the one it was made in,
// and the one that will may not be filled yet. (In anonymous mode neither map holds
// anything under a relay's name: a refusal there is the credential's.) Zero: no such
// bar. Caller holds cp.mu.
func (cp *credPool) relayBarLocked(relay string) time.Time {
	if cp.override.unlimited(relay) {
		return time.Time{}
	}
	if q := cp.quotaUntil[relay]; q.After(cp.relayBenchUntil[relay]) {
		return q
	}
	return cp.relayBenchUntil[relay]
}

// refusedSinceFilledLocked: slot's credential is benched on relay at `now` by
// something that came BEHIND its placement — a mark of its own, or (cookie mode) a
// refusal of the account's there heard since, whatever lease it was for. What the
// saturation count asks: a credential placed under a standing bar is pending, and
// the bootstrap does not wait a bench out for it. Caller holds cp.mu.
func (cp *credPool) refusedSinceFilledLocked(slot int, relay string, now time.Time) bool {
	if !now.Before(cp.markLocked(slot, relay)) {
		return false
	}
	return now.Before(cp.histLocked(slot, relay).saturatedUntil) ||
		(cp.mode == credCacheModeCookie && cp.relayRefusedAt[relay].After(cp.pool[slot].ts))
}

// mintMayHelpLocked: slot's credential is barred on relay at `now`, and no mint has
// answered that bar yet — VK may name another relay. What a mint asks before it
// replaces a credential nobody holds: each slot gets ONE for a bar. So: one refused
// since it was placed; and one this pool did not mint — read from the cache file, or
// a seed — under a bar that outlived the process it came from with it (a review of
// ff9e70e: both relays refused, forty seconds later a start on the file asked VK for
// nothing and was given up at 210 s, with two free relays to be named).
//
// 🚫 Not markLocked alone, which tells of the relay's bar whoever came under it: the
// slot of a fixed TURN override entry gets the SAME relay with every mint, read as
// benched again, and was minted into until the bootstrap's attempts were spent — the
// slots VK would have named other relays for never had their turn (a review of
// 4a7a02f). Caller holds cp.mu.
func (cp *credPool) mintMayHelpLocked(slot int, relay string, now time.Time) bool {
	return cp.refusedSinceFilledLocked(slot, relay, now) ||
		(!cp.pool[slot].minted && now.Before(cp.markLocked(slot, relay)))
}

// barredUntilLocked: the end of the bars on slot's seats on relay that have no
// timer of their own: the relay's clock, and its refusals' (a credential's own
// bench has one — applySaturationLocked). Caller holds cp.mu.
func (cp *credPool) barredUntilLocked(slot int, relay string) time.Time {
	until := cp.clockLocked(slot, relay)
	if bar := cp.relayBarLocked(relay); bar.After(until) {
		return bar
	}
	return until
}

// lastUseOnLocked: when slot's seats on relay were last given back — in cookie
// mode by any session of the account in this process, whatever credential it ran
// on. Caller holds cp.mu.
func (cp *credPool) lastUseOnLocked(slot int, relay string) time.Time {
	at := cp.histLocked(slot, relay).lastUsedAt
	if u := cp.relayUsedAt[relay]; cp.mode == credCacheModeCookie && u.After(cp.born) && u.After(at) {
		return u
	}
	return at
}

// giveBackKeyLocked: whose seats a give-back's note is about (seatcool.go) — the
// account's on relay in cookie mode, the lease's credential otherwise. Caller
// holds cp.mu.
func (cp *credPool) giveBackKeyLocked(slot int, creds *TURNCreds, relay string) leaseKey {
	if cp.mode == credCacheModeCookie && relay != "" {
		return leaseKey{slot: -1, username: relay}
	}
	return leaseKeyOf(slot, creds)
}

// accountsRefusalLocked (cookie mode): the relay refused an Allocate made on a
// credential its slot no longer holds. It is the relay's word about the ACCOUNT's
// seats there all the same — it answers the ask it was made for, and a quota bars
// the relay and is told in the file — whatever the slot holds by now: another
// credential, another relay's, or nothing. Caller holds cp.mu.
func (cp *credPool) accountsRefusalLocked(creds *TURNCreds, relay string) bool {
	return cp.mode == credCacheModeCookie && creds != nil && creds.Username != "" && relay != ""
}
