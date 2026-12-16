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
//   - a path change held nothing for the sessions it ended there.
//
// So in cookie mode the leases are counted by the RELAY they were handed out
// for, over every credential they were taken on (credPool.seats keeps both).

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
// held seat comes down. Over TCP only if a seat was HELD there (noteRelaySeatedLocked):
// leases the relay refused, or that never reached it, say nothing of its seats.
// Over UDP every lease's end moves it: an Allocate whose answer was lost leaves
// an allocation behind there. Caller holds cp.mu.
func (cp *credPool) relayLeaseEndedLocked(relay string, at time.Time) {
	if cp.seatsOnRelayLocked(relay) > 0 {
		return
	}
	if cp.controlTCP {
		if !cp.relaySeated[relay] {
			return
		}
		delete(cp.relaySeated, relay)
	}
	if at.After(cp.relayUsedAt[relay]) {
		cp.relayUsedAt[relay] = at
	}
}

// relayGotRoomLocked (cookie mode): a lease of a credential its slot no longer
// holds has ended on relay, which was at its cap — is there a slot now that a
// parked connection could take that seat through? Caller holds cp.mu.
func (cp *credPool) relayGotRoomLocked(relay string, now time.Time) bool {
	for slot := range cp.pool {
		if cp.pool[slot].creds != nil && cp.dialNowLocked(slot) == relay &&
			cp.freshOnLocked(slot, relay) && !now.Before(cp.markLocked(slot, relay)) {
			return true
		}
	}
	return false
}
