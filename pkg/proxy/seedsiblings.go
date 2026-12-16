package proxy

import (
	"log"
	"math"
	"slices"
	"sort"
	"time"
)

// Cookie mode: the seed's credential on every relay VK named with it.
//
// In anonymous mode the relays VK names with a credential are that slot's
// candidates, so a seed that carries the list can fail over on a cold cache.
// In cookie mode a slot IS a relay — one (account, relay) quota of its own —
// and a slot dials its credential's ONE relay: the seed's list was read by
// nothing, and a cold pool knew one relay. Behind a peer handshake timeout
// through it there was no alternate to plan; behind a silent one, no second
// slot without a mint.
//
// The minter serves both relays of one call from ONE credential into two
// slots (cookieCredForSlot); the seed's further relays are slots of that very
// kind, made here from the answer the app's probe already holds: no VK
// request, and there before the first connection asks. A cold start then
// looks like a warm one.
//
// The relay each slot dials is the PLACEMENT's word (candidatesForSlot), as
// for every credential: without an override list the relay VK named; under a
// list its free entry for a fixed slot, VK's own for a slot behind `$vkurls`,
// nothing beyond the list.
//
// 🚫 A relay a filled slot already dials gets no second slot — loaded from
// disk, relocated, minted, a sibling placed a moment ago: two slots on one
// relay are one quota. The sibling yields to whoever dials its relay.
// 🚫 A slot with a fetch in flight for it is not taken, nor one whose
// credential can be used — now, or by a lease that is out.
//
// A slot whose credential WAITS on its relay's clock gives way — when no
// empty slot is left, to a relay of the seed's that is usable SOONER (free
// now, or waiting less). A restart a
// minute behind a stop (the phone, build 517): both cached slots on their
// clocks, a fresh credential from the app's probe with two relays VK had not
// named before; slot 0 took the first and the second was dialled by nobody,
// ten connections waiting 92 s and 158 s beside it. The credential that gives
// way could not be used before its clock ran out, and the clock is the
// relay's — it stays, in the pool and in the file, for whoever dials that
// relay next.

// seedSibling: a slot filled with the seed's credential, and the relay it
// dials. replaced: the slot held a credential that gave way — one that dialled
// gaveWay and had `wait` to go before it could be handed out (neverUsable: it
// would not have been). ready: how long the relay it dials now is from free.
type seedSibling struct {
	slot     int
	relay    string
	replaced bool
	gaveWay  string
	wait     time.Duration
	ready    time.Duration
}

// seedSiblingsLocked places the seed's credential into the slots that may
// dial a relay nobody dials yet: the empty ones first, then those whose
// credential is still some way from being handed out (slotWaitLocked), the
// longest wait first — these only for a relay that waits less than they do. Each slot
// takes the relay usable soonest. Caller holds cp.mu.
func (cp *credPool) seedSiblingsLocked(seed *TURNCreds) []seedSibling {
	if cp.mode != credCacheModeCookie || seed == nil {
		return nil
	}
	named := append([]string{seed.Address}, seed.Addresses...) // its own relay first: a fixed slot of a list asks for no more
	now := time.Now()
	var placed []seedSibling
	type candidate struct {
		slot    int
		gaveWay string
		wait    time.Duration
	}
	for _, filled := range []bool{false, true} { // every EMPTY slot, then the filled ones: where an empty one is left, nobody gives way
		var slots []candidate
		for slot := range cp.pool[:min(cp.size, len(cp.pool))] { // never a slot beyond the pool's size: nothing counts or refills one
			if cp.pool[slot].fetching {
				continue
			}
			if filled == (cp.pool[slot].creds == nil) {
				continue
			}
			gaveWay, wait := cp.slotWaitLocked(slot, now)
			slots = append(slots, candidate{slot, gaveWay, wait})
		}
		// Of the slots that wait, the LONGEST wait gives way first — not the
		// lowest number: with A ten seconds from usable and B a hundred and
		// sixty, the seed's free relay took A's slot (the seed's own) and
		// left B — ten seats for 160 s, none if the new relay stayed silent
		// (the user's review of c04b40e). Equal waits, and the empty slots:
		// by number.
		sort.SliceStable(slots, func(i, j int) bool { return slots[i].wait > slots[j].wait })
		for _, c := range slots {
			slot, gaveWay, wait := c.slot, c.gaveWay, c.wait
			// Of the relays the seed names, the one usable SOONEST in this
			// slot — not the one VK happened to name first (equal: the
			// earlier named). A slot that waits takes only a relay that
			// waits LESS than it does; and the seed's credential must be
			// good at the moment that relay is free (credsValidAt).
			pick, pickWait := -1, time.Duration(0)
			var pickDial []string
			var pickSib *TURNCreds
			for n, relay := range named {
				sib := &TURNCreds{Username: seed.Username, Password: seed.Password, Address: relay, Addresses: []string{relay}}
				dial := cp.candidatesForSlot(slot, sib)
				if len(dial) != 1 || cp.heldByAnotherLocked(slot, dial[0]) {
					continue
				}
				left := max(0, cp.relayQuarantineUntilLocked(dial[0]).Sub(now))
				if filled && left >= wait {
					continue // no sooner than what stands there — the slot's own relay among them, and every relay for a credential that does not wait: nothing is gained
				}
				if !credsValidAt(seed, now.Add(left)) {
					continue
				}
				if pick < 0 || left < pickWait {
					pick, pickWait, pickDial, pickSib = n, left, dial, sib
				}
			}
			if pick < 0 {
				continue
			}
			cp.nextGen++
			cp.placeLocked(slot, credPoolEntry{addr: named[pick], addrs: pickDial, creds: pickSib, ts: time.Now(), active: cp.outstandingLocked(slot, pickSib), gen: cp.nextGen})
			placed = append(placed, seedSibling{slot: slot, relay: pickDial[0], replaced: filled, gaveWay: gaveWay, wait: wait, ready: pickWait})
		}
	}
	return placed
}

// neverUsable: the wait of a credential the pool will not hand out when its
// relay's clock runs out, or at all.
const neverUsable = time.Duration(math.MaxInt64)

// slotWaitLocked: how long the credential standing in slot is from being
// handed out — what a newcomer must beat to take the slot — and the relay it
// dials. What is left on the relay's clock (zero or less: it can be handed
// out now, and gives way to nothing), or neverUsable for one that will be
// inside the half hour kept clear of its expiry by then (credsValidAt — the
// question every newcomer is asked, asked of what stands in the slot too).
// Zero for an empty slot, and for somebody's seat: a slot with a lease out
// is that whatever its clock says — the clock moves when ONE of its leases
// ends. Caller holds cp.mu.
func (cp *credPool) slotWaitLocked(slot int, now time.Time) (relay string, left time.Duration) {
	e := &cp.pool[slot]
	if e.creds == nil || cp.outstandingLocked(slot, e.creds) != 0 {
		return "", 0
	}
	relay = cp.dialNowLocked(slot)
	left = cp.clockLocked(slot, relay).Sub(now)
	if !credsValidAt(e.creds, now.Add(max(0, left))) {
		left = neverUsable
	}
	return relay, left
}

// longestWaitLocked: the longest of the pool's waits (slotWaitLocked) — what a
// newcomer to the seed's slot must not exceed; neverUsable while a slot is
// empty. Caller holds cp.mu.
func (cp *credPool) longestWaitLocked(now time.Time) time.Duration {
	var longest time.Duration
	for i := range cp.pool {
		if cp.pool[i].creds == nil {
			return neverUsable
		}
		_, left := cp.slotWaitLocked(i, now)
		longest = max(longest, left)
	}
	return longest
}

// waitSaid: a slot's wait for a line of the log.
func waitSaid(d time.Duration) string {
	if d == neverUsable {
		return "that would be too near its expiry to hand out"
	}
	return "waiting " + d.Round(time.Second).String() + " more"
}

// readySaid: how far a relay just taken is from free, for a line of the log.
func readySaid(d time.Duration) string {
	if d <= 0 {
		return "free now"
	}
	return "usable in " + d.Round(time.Second).String()
}

// longerWaitSlotLocked: where a credential the seed displaced may go in a pool
// with no empty slot — the slot, other than the seed's, whose credential waits
// LONGEST before it can be handed out (slotWaitLocked; no fetch in flight for
// it), if that wait is longer than the displaced one's own `wait`. Only a
// displaced credential the pool will hand out when that wait of its own is
// over (credsValidAt), and only a slot
// in which it would dial what it dialled in its own — under an override list
// a slot's relay is the list's word. Equal waits: the lower number. -1: none
// — the displaced credential is dropped, as it always was. Caller holds cp.mu.
func (cp *credPool) longerWaitSlotLocked(seedSlot int, displaced *credPoolEntry, wait time.Duration) (slot int, relay string, longest time.Duration) {
	slot, longest = -1, wait
	now := time.Now()
	if !credsValidAt(displaced.creds, now.Add(max(0, wait))) { // good when ITS wait is over, not merely now
		return slot, "", 0
	}
	for i := range cp.pool {
		if i == seedSlot || cp.pool[i].fetching {
			continue
		}
		on, left := cp.slotWaitLocked(i, now)
		if left <= longest || !slices.Equal(cp.candidatesForSlot(i, displaced.creds), displaced.addrs) {
			continue
		}
		slot, relay, longest = i, on, left
	}
	return slot, relay, longest
}

// dialsAnotherRelayLocked (cookie mode): slot's credential dials one relay and
// `creds`, placed there, would dial another — the slot's content is not the
// credential being placed, whatever their usernames. Caller holds cp.mu.
func (cp *credPool) dialsAnotherRelayLocked(slot int, creds *TURNCreds) bool {
	if cp.mode != credCacheModeCookie {
		return false
	}
	now, then := cp.candidatesLocked(slot), cp.candidatesForSlot(slot, creds)
	return len(now) == 1 && len(then) == 1 && now[0] != then[0]
}

// seedSiblingsPlaced: what follows a placement outside the lock — the line
// (its own for a slot that changed hands),
// and each slot's auth-error tally begun anew for the credential it now holds.
func (cp *credPool) seedSiblingsPlaced(placed []seedSibling) {
	for _, s := range placed {
		if s.replaced {
			log.Printf("credpool: slot %d: the credential %s on relay %s gives way to the seed's on relay %s (cookie mode: a relay VK has just named, %s — no VK request; the other relay keeps its clock)",
				s.slot, waitSaid(s.wait), s.gaveWay, s.relay, readySaid(s.ready))
		} else {
			log.Printf("credpool: slot %d takes the seed's credential on relay %s (cookie mode: every relay VK named with the seed is a slot of its own — no VK request)", s.slot, s.relay)
		}
		if s.slot < len(cp.authErrors) {
			cp.authErrors[s.slot].Store(0)
		}
	}
}
