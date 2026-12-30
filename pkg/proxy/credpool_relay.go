// SPDX-License-Identifier: GPL-3.0-only

package proxy

// The pool's side of the relay health (relayhealth.go): which address of a
// credential a connection is handed, what an unanswered Allocate does, what
// an allocation proves, and when a pool whose relays are all marked waits
// instead of minting. Everything here runs under cp.mu unless said otherwise.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"sort"
	"strings"
	"time"
)

// setOverride installs the user's TURN relay setting and recomputes every
// loaded credential's candidates by it (the cache was read before the
// setting arrived). Not under cp.mu.
func (cp *credPool) setOverride(o turnOverride) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if o.raw == nil {
		o.raw = o.servers
	}
	o.setServers(o.servers) // the quota fields apart from the addresses
	// `$vkurls` alone — VK's own relays and nothing else — is no override.
	if len(o.servers) == 1 && o.servers[0] == TURNServersVK {
		o.servers, o.raw, o.quotas = nil, nil, nil
	}
	if fixed, vkTail := o.cookieShape(); cp.mode == credCacheModeCookie && vkTail && len(o.servers) > len(fixed)+1 {
		log.Printf("credpool: TURN relay override: cookie mode — %s takes every slot after the %d fixed entr(ies); the %d entr(ies) after it are not used", TURNServersVK, len(fixed), len(o.servers)-len(fixed)-1)
	}
	cp.override = o
	cp.peerProbe = relayHandshakeProbe{}
	cp.growForListLocked() // the fixed entries add to the VK slots
	// Cookie mode under a list: every slot asks the list afresh, in order —
	// its stored address when the list names it and no slot holds it, else a
	// free entry (candidatesForSlot). Cleared first: a slot BEYOND the list
	// whose stored address is a list entry would otherwise hold that entry
	// from the slot whose index it is while that slot is computed, and the
	// entry sat idle (the user's review of 455).
	if cp.mode == credCacheModeCookie && len(o.servers) > 0 {
		for i := range cp.pool {
			cp.pool[i].addrs = nil
		}
	}
	for i := range cp.pool {
		if cp.pool[i].creds != nil {
			cp.pool[i].addrs = cp.candidatesForSlot(i, cp.pool[i].creds)
			// The marks and the last use are the RELAY's the seats were on
			// (relayhist.go): a slot re-pointed to another relay starts there
			// with neither, and keeps the old relay's for the fallback.
			cp.applyRelayQuarantineLocked(i) // the clock of the relay the slot dials NOW (cookie mode)
			cp.sayReadyDespiteTheClockLocked(i, "TURN relay override")
			cp.syncMinterLocked(i)
		}
	}
	if o.set() {
		var quotas []string
		for _, a := range o.servers {
			if q, ok := o.quota(a); ok {
				if q == 0 {
					quotas = append(quotas, a+" no quota")
				} else {
					quotas = append(quotas, fmt.Sprintf("%s quota %d", a, q))
				}
			}
		}
		qs := ""
		if len(quotas) > 0 {
			qs = " (" + strings.Join(quotas, ", ") + ")"
		}
		log.Printf("credpool: TURN relay override: %s%s — applied to every credential, cached ones included, when it is handed out", strings.Join(o.candidatesFor(&TURNCreds{Addresses: []string{"<vk-relay>:19302"}}), ", "), qs)
	}
}

// candidatesForSlot is the list a credential in `slot` may be dialled on in
// THIS pool: the override's shape of VK's addresses — except in cookie mode,
// where a slot IS a relay (cookieCredForSlot: one (identity, relay) quota per
// slot): with an override list, an entry of the list no OTHER slot holds —
// the credential's own relay when the list names it (the minter's choice),
// else the slot's index's, else the first free, else nothing; without a list
// the credential's own address. Asked under cp.mu at the PLACEMENT, against
// the list and the slots as they are THEN (the user's review of 455: a mint
// begun under [A, B] for B was placed after the list became [C, A] — by
// index, onto A, the slot 0 holds ten leases on; the user's review of 454:
// a list resolved in another order made the index a twin). slot < 0: no
// slot yet (a credential looked at before it is placed).
func (cp *credPool) candidatesForSlot(slot int, creds *TURNCreds) []string {
	if cp.mode == credCacheModeCookie {
		if n := len(cp.override.servers); n > 0 && slot >= 0 {
			fixed, vkTail := cp.override.cookieShape()
			if slot < len(fixed) {
				if creds != nil && cp.inOverrideListLocked(creds.Address) && !cp.heldByAnotherLocked(slot, creds.Address) {
					return []string{creds.Address}
				}
				if next := cp.freeListRelayLocked(slot); next != "" {
					return []string{next}
				}
				return nil // every entry held: the slot dials nothing until one is free (rebindOverrideSlotsLocked)
			}
			if vkTail {
				// A VK slot (`$vkurls`): the credential's own relay — one of
				// VK's, the minter's discovery — unless a fixed entry names it
				// or another slot dials it (one okcdn user id, one quota).
				if creds != nil && creds.Address != "" && !cp.inOverrideListLocked(creds.Address) && !cp.heldByAnotherLocked(slot, creds.Address) {
					return []string{creds.Address}
				}
				return nil
			}
			// Beyond the list: nothing to dial. A slot loaded from disk keeps
			// its stored address, which may be one of the list's own relays
			// (2026-10-20, the user's run 10: slot 8 held the list's third) —
			// a second slot on one relay, one quota.
			return nil
		}
		// The slot's ONE relay (an (identity, relay) quota of its own): never
		// the credential's whole list — the same username sits in other slots
		// for other relays (the user's review: a merged list let two slots
		// allocate on one relay under one identity, 20 where 10 is the quota).
		if creds != nil && creds.Address != "" {
			return []string{creds.Address}
		}
		return (turnOverride{}).candidatesFor(creds)
	}
	return cp.override.candidatesFor(creds)
}

// candidatesLocked is the list slot's credential may be dialled on.
func (cp *credPool) candidatesLocked(slot int) []string {
	if slot < 0 || slot >= len(cp.pool) {
		return nil
	}
	e := cp.pool[slot]
	if len(e.addrs) > 0 {
		return e.addrs
	}
	// Cookie mode under a list: a slot the list gives no relay — beyond the
	// list, or no entry free for it (rebindSlotLocked) — dials nothing, not
	// its stored address either (candidatesForSlot).
	if cp.mode == credCacheModeCookie && len(cp.override.servers) > 0 {
		return nil
	}
	if e.addr != "" {
		return []string{e.addr}
	}
	return nil
}

// usableLocked: the slot's credential is fresh AND has a relay to dial — a
// candidate not yet unanswered, or a marked one due for a re-try. 🚫 A
// credential whose every relay is marked unreachable, or went unanswered with
// no evidence either way, is NOT READY, not dropped: the pool mints (a mint
// that answers is the evidence), a network outage marks everything, and the
// marks are cleared at the path change. With the override LIST there is no
// other relay to mint for: its unmarked entries are cycled through again.
func (cp *credPool) usableLocked(slot int) bool {
	return cp.isFreshLocked(slot) && cp.hasRelayLocked(slot)
}

// hasRelayLocked: the slot's credential has a relay to dial — the second half
// of usableLocked, asked on its own by a hand-out that judges the freshness
// on the relay picked for the connection (pickAcquireSlotLocked).
func (cp *credPool) hasRelayLocked(slot int) bool {
	if slot < 0 || slot >= len(cp.pool) || cp.pool[slot].creds == nil {
		return false
	}
	if cp.configuredOffLocked(slot) { // no relay by configuration: the list dropped its own, or gives it none
		return false
	}
	cands := cp.candidatesLocked(slot)
	if cp.health.hasCandidate(cands) {
		return true
	}
	return len(cp.override.servers) > 0 && !cp.override.hasVK() && len(cp.health.alive(cands)) > 0
}

// pickAddrLocked chooses the address connIdx dials on slot's credential: the
// relay without a quota while it answers (unlimitedFirstLocked), else the
// unmarked candidate at the connection's cursor (an unanswered attempt moves
// the cursor on, so the next attempt takes the next candidate even before any
// mark), or — with every candidate marked — the one longest due for a re-try,
// reserved for this connection. ok=false: nothing to dial now.
func (cp *credPool) pickAddrLocked(slot, connIdx int) (string, bool) {
	if probeSlot, addr, ok := cp.peerProbeChoiceLocked(connIdx); ok && probeSlot == slot {
		return addr, true
	}
	if _, addr, _ := cp.peerRecoveryChoiceLocked(slot); addr != "" {
		return addr, true
	}
	cands := cp.candidatesLocked(slot)
	if alive := cp.health.alive(cands); len(alive) > 0 {
		if addr, ok := cp.unlimitedFirstLocked(alive); ok {
			return addr, true
		}
		return cp.cursorPickLocked(slot, alive, connIdx), true
	}
	addr, ok, _ := cp.health.probe(cands)
	if ok {
		log.Printf("credpool: conn %d: every relay of slot %d is marked unreachable (%s) — trying %s again", connIdx, slot, cp.health.deadList(cands), addr)
	}
	return addr, ok
}

// peerRecoveryChoiceLocked gives the earliest due peer mark one new attempt
// from a usable credential. Pass -1 to look across the pool. Only hand-out
// advances the backoff, so selection and logging cannot consume an attempt.
// A single connection cannot corroborate its own failure. It can use the
// initial alternate probe, subject to that probe's backoff on reconnects.
//
// 🚫 Not for a bootstrap's connection while the slot has another relay it
// can SEAT a connection on (cp.bootstraps, beginBootstrap): that connection
// is ALONE — every other one waits for it — so a check of a relay that is
// still broken costs the whole tunnel the handshake's deadline and the
// bootstrap's pause (a phone, 2026-11-18: behind a ForceReconnect the due
// check went to conn 0 and forty connections came up 21 s later instead of
// one). With nothing else the slot can dial NOW the check is still the only
// way up, and is given: an unmarked relay that is full, benched behind a 486
// or inside its clock is no alternative (a review of the first cut, which
// asked only whether one was unmarked — the bootstrap parked, or minted,
// with a due check in hand).
func (cp *credPool) peerRecoveryChoiceLocked(onlySlot int) (slot int, relay string, nextDue time.Time) {
	if len(cp.health.peerFailed) == 0 {
		return -1, "", time.Time{}
	}
	now := cp.health.now()
	first, end := 0, min(len(cp.pool), cp.size)
	if onlySlot >= 0 {
		first, end = onlySlot, min(end, onlySlot+1)
	}
	slot = -1
	for i := first; i < end; i++ {
		if cp.configuredOffLocked(i) {
			continue
		}
		cands := cp.candidatesLocked(i)
		if cp.bootstraps > 0 && cp.hasSeatableAliveLocked(i, cands) {
			continue
		}
		for _, candidate := range cands {
			due := cp.health.peerRecoveryDueAt(candidate)
			if due.IsZero() || !cp.freshOnLocked(i, candidate) || now.Before(cp.markLocked(i, candidate)) || !cp.roomOnLocked(i, candidate) {
				continue
			}
			if nextDue.IsZero() || due.Before(nextDue) {
				slot, relay, nextDue = i, candidate, due
			}
		}
	}
	if nextDue.After(now) {
		return -1, "", nextDue
	}
	return slot, relay, time.Time{}
}

// hasSeatableAliveLocked: one of cands is unmarked AND slot's credential can
// seat a connection on it now (seatableOnLocked: its clock, its bench, its
// room there). Caller holds cp.mu.
func (cp *credPool) hasSeatableAliveLocked(slot int, cands []string) bool {
	for _, a := range cp.health.alive(cands) {
		if cp.seatableOnLocked(slot, a) {
			return true
		}
	}
	return false
}

// beginBootstrap and endBootstrap bracket the stretch in which ONE connection
// is brought up alone and every other waits for it (Proxy.startConnections: a
// start, a ForceReconnect). A count, not a flag: a ForceReconnect may begin a
// second bootstrap before the first has returned. While it is above zero the
// recovery check stands back (peerRecoveryChoiceLocked, pickAcquireSlotLocked).
func (cp *credPool) beginBootstrap() {
	cp.mu.Lock()
	cp.bootstraps++
	cp.bootSeq++
	cp.mu.Unlock()
}

func (cp *credPool) endBootstrap() {
	cp.mu.Lock()
	if cp.bootstraps > 0 {
		cp.bootstraps--
	}
	cp.mu.Unlock()
}

// bootstrapBracket is ONE bootstrap, ended exactly once however often its end
// is asked for — startConnections ends it where conn 0's attempts end AND by
// a defer, and a second end must not close a bootstrap another
// startConnections has begun meanwhile.
type bootstrapBracket struct {
	cp   *credPool
	open bool
}

func (cp *credPool) bootstrap() *bootstrapBracket {
	cp.beginBootstrap()
	return &bootstrapBracket{cp: cp, open: true}
}

func (b *bootstrapBracket) end() {
	if b.open {
		b.open = false
		b.cp.endBootstrap()
	}
}

// relayPace: the pace the override list gives the relay at addr, in KiB/s
// (0 = no pacer), ok false = the direction's default; the session asks it at
// its hand-out (resolveTURNAddr → uplinkpace.go), the hello carries it to
// the server. Under the pool's lock: setOverride replaces the list.
func (cp *credPool) relayPace(addr string) (int, bool) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return cp.override.pace(addr)
}

// unlimitedFirstLocked: the relay without a quota that takes every connection
// NOW — the list's first unmarked candidate when it has no quota and no attempt
// on it went unanswered on this path since the last answer (relayHealth.untried).
// That is what "while it answers" means: a mark needs evidence that something
// ELSE answered, and with a ready credential nothing else is dialled (the
// stands, 2026-11-01: a silent own relay held every connection for good). A
// silent one is passed by every connection at once; VK's first answer marks it;
// its own answer, or a path change, puts it first again. ok=false: none. The ONE
// rule behind pickAddrLocked and peekAddrLocked.
func (cp *credPool) unlimitedFirstLocked(alive []string) (string, bool) {
	if len(alive) == 0 || !cp.override.unlimited(alive[0]) {
		return "", false
	}
	if len(cp.health.untried(alive[:1])) == 0 {
		return "", false
	}
	return alive[0], true
}

// cursorPickLocked: the unmarked candidate at connIdx's cursor. The cursor is
// the CONNECTION's: a relay that went unanswered to another connection, with
// no evidence either way, is still this one's to try (issue #98 — the attempts
// side by side are what the evidence is laid against). Two things stand aside:
//
//   - the silent relay without a quota, while another candidate is left (it
//     is not cycled back to by the cursor: it comes back when it answers or
//     the path changes) — unless its own sessions HEAR it (heardBeside): then
//     it is what makes the credential ready (hasCandidate), and it has its
//     turn like any other;
//   - a relay heard beside its streak, while a candidate with NO streak is
//     left AND what the cursor hands in its place is an address the slot
//     can seat this connection on (seatableOnLocked): nothing will ever mark
//     it, so the cursor of every connection that comes would pay its timeout
//     there first — it is dialled last, behind every untried relay, as the
//     hand-out orders the slots (pickAcquireSlotLocked's two rounds).
//
// And with a heard relay among the candidates the pick ends in
// besideHeardLocked: an address that has a seat and that this connection has
// not just found silent itself.
//
// Alone, a relay is dialled again (nothing else to dial).
//
// A review of 0cc31e0, both halves: under `O:0,$vkurls` with O silent to a
// new connection and heard on its old ones, and VK's relay silent too, the
// credential read as ready by O's voice and the pick dialled VK's relay for
// ever (O, B, B, B… where two ordinary relays go A, B, A); and a relay that
// serves its old sessions and takes no new ones was handed to each NEXT
// connection, its cursor at zero, with an untried relay beside it.
func (cp *credPool) cursorPickLocked(slot int, alive []string, connIdx int) string {
	heard := func(a string) bool { return cp.health.heardBeside(a, cp.health.rec[a]) }
	round := alive
	if len(alive) > 1 && cp.override.unlimited(alive[0]) && !heard(alive[0]) {
		round = alive[1:]
	}
	found := ""
	if len(cp.health.untried(round)) > 0 {
		ahead := make([]string, 0, len(round))
		for _, a := range round {
			if !heard(a) {
				ahead = append(ahead, a)
			}
		}
		// 🚫 Only for an address the slot can SEAT this connection on now.
		// «Untried» says nothing of that: with the untried relay's quota
		// full, or benched behind a 486, the heard relay — its seats free —
		// stood aside for an address the hand-out then refused, and the
		// connection parked beside a seat (a review of 5d895e7). Where what
		// would be handed in the heard relay's place has no seat, nothing
		// stands aside: the walk is over the whole round, as it was.
		if len(ahead) > 0 { // (always: an untried relay has no streak to be heard beside — and an empty walk would be a division by zero in the hand-out)
			if addr := cp.cursorAtLocked(ahead, connIdx); cp.seatableOnLocked(slot, addr) {
				found = addr
			}
		}
	}
	if found == "" {
		found = cp.cursorAtLocked(round, connIdx)
	}
	for _, a := range round {
		if heard(a) {
			return cp.besideHeardLocked(slot, round, connIdx, found)
		}
	}
	return found
}

// besideHeardLocked ends the pick where a relay heard beside its streak is
// among the candidates — where the credential reads as READY by that relay's
// voice, with nothing to mark the silent ones and so nothing to end the walk
// over them. found is what the walk came to.
//
// The connection is handed an address that has a SEAT for it and that it has
// not itself found silent in its run of consecutive hand-outs (silentRun): found, where it is such a one; else the cursor over
// those that are. With none, found stays — and where it is a relay of the
// connection's own run the hand-out refuses the slot for this connection
// (silentRunBarsLocked): another slot, a mint, a wait.
//
// Three reviews in this function's history: the whole walk came back to the
// very address just found without a seat — a park beside a heard relay with
// seats free (14625b4); handed the heard relay again and again, a connection
// beside one that takes no NEW connections never got a mint (the first cut of
// this step); and with ONE address remembered it went round two silent ones —
// A, C, A, C… for the ten minutes of the other relay's bench, nothing asked
// of VK, in 10 of 15 small worlds (374dafa).
func (cp *credPool) besideHeardLocked(slot int, round []string, connIdx int, found string) string {
	off := cp.silentRunOffLocked(connIdx)
	if cp.seatableOnLocked(slot, found) && !off(found) {
		return found
	}
	seats := make([]string, 0, len(round))
	for _, a := range round {
		if cp.seatableOnLocked(slot, a) && !off(a) {
			seats = append(seats, a)
		}
	}
	if len(seats) > 0 {
		return cp.cursorAtLocked(seats, connIdx)
	}
	if !cp.silentRunSpentLocked(connIdx) {
		return found
	}
	// The run has had its one refusal: from here on it only SORTS — a seat
	// outside it first (above), and with none, a seat on one of its own
	// relays, by the cursor. 🚫 Not found as it is: the walk may have come to
	// an address with no seat (benched behind a 486), the slot was then
	// passed over for that bench before anybody asked whether the run was
	// spent, and a credential was minted at every second ask (a review of
	// 2084480).
	for _, a := range round {
		if cp.seatableOnLocked(slot, a) {
			seats = append(seats, a)
		}
	}
	if len(seats) > 0 {
		return cp.cursorAtLocked(seats, connIdx)
	}
	return found
}

// silentRun: the relays that left ONE connection's consecutive hand-outs
// unanswered — what the connection itself has found silent since something
// last answered it. It stands while the hand-out of its latest miss is still
// the connection's latest: a hand-out that ended any other way — an Allocate
// accepted, a 486, an attempt slept through — is no part of it, and the next
// hand-out ends it (stampHandOutLocked); so does a path change, and an ask of
// the connection's that ends with no seat (endSilentRunUnseated).
//
// 🚫 The run is the CONNECTION's, by relay — not a credential's. A relay's
// silence to a new attempt is the relay's, whatever credential the attempt
// was made on; kept per credential, with only the latest miss carried across,
// two cached credentials of three relays went A, C on the one, A, C on the
// other and round again — no slot ever refused, nothing minted (measured; a
// review of a4a881f found the same with two relays, where nothing at all was
// carried across). 🚫 relayMiss is not it: that is the LATEST miss alone, what
// the bootstrap's wait reads.
type silentRun struct {
	addrs map[string]bool
	hand  uint64
	// spent: the run has had its ONE refusal — an ask that began with this
	// run standing found no slot, minted, and was handed the credential it
	// minted (spendSilentRunLocked, at that hand-out). A spent run still
	// sorts the pick; it refuses no slot again: a fresh credential that does
	// not help either would otherwise be minted for at every ask — ten in a
	// row, measured. 🚫 Not spent where a slot is looked for and none found:
	// that look is made by any ask of the connection — an older one too,
	// back from a mint it went out for before the run began — and by an ask
	// that goes on to count the slots available FOR THIS CONNECTION for the
	// cold-start cap, which with the bar lifted counted the refused ones and
	// parked. 🚫 And not by a hand-out of a credential that was merely in the
	// pool: that is no answer to the run's refusal (a review of 2084480 — an
	// older ask's failed mint marked the newer run refused, a cached
	// credential then spent it, and the mint that would have seated the
	// connection was never asked for).
	spent bool
}

// noteSilentRunLocked: addr left connIdx's hand-out `hand` unanswered.
func (cp *credPool) noteSilentRunLocked(connIdx int, addr string, hand uint64) {
	r := cp.silentRuns[connIdx]
	if r == nil {
		r = &silentRun{addrs: map[string]bool{}}
		if cp.silentRuns == nil {
			cp.silentRuns = map[int]*silentRun{}
		}
		cp.silentRuns[connIdx] = r
	}
	r.addrs[addr], r.hand = true, hand
}

// maySilentRunBarLocked: a run of silent relays may keep a connection off a
// credential here at all — a FRESH credential can bring another seat. Not in
// cookie mode (the account's quota is one whatever credential it is taken
// on: the night of 2026-12-23 was a slot of ONE relay, handed again) and not
// under a fixed list (nothing is minted for the list's silence: its entries
// are gone over again). 🚫 The ONE answer for the pick's order and for the
// slot's refusal: asked by the refusal alone, a fixed list's pick was still
// SORTED by the run — the connection parked, or was minted for (a review of
// a4a881f).
func (cp *credPool) maySilentRunBarLocked() bool {
	return cp.mode != credCacheModeCookie && (len(cp.override.servers) == 0 || cp.override.hasVK())
}

// silentRunOffLocked: the relays connIdx's run keeps it off — none where the
// connection has no run, its latest hand-out was no miss, or a run bars
// nobody here (maySilentRunBarLocked).
func (cp *credPool) silentRunOffLocked(connIdx int) func(addr string) bool {
	r := cp.silentRuns[connIdx]
	if r == nil || r.hand != cp.handStamp[connIdx] || !cp.maySilentRunBarLocked() {
		return func(string) bool { return false }
	}
	return func(addr string) bool { return r.addrs[addr] }
}

// silentRunBarsLocked: addr — what slot's credential hands connIdx — is a
// relay the connection's run keeps it off (silentRunOffLocked), and the
// credential stands ready by a heard relay's voice. Then this credential has
// nothing for THIS connection: what the pick could offer it, it has just
// found silent itself. Other connections are handed it as before.
func (cp *credPool) silentRunBarsLocked(connIdx, slot int, addr string) bool {
	if cp.silentRunSpentLocked(connIdx) {
		return false // refused once already: the relays of the run are handed again
	}
	if !cp.silentRunOffLocked(connIdx)(addr) {
		return false
	}
	for _, a := range cp.health.alive(cp.candidatesLocked(slot)) {
		if cp.health.heardBeside(a, cp.health.rec[a]) {
			return true
		}
	}
	return false
}

// silentRunSpentLocked: connIdx's run has had its one refusal — it sorts the
// pick and refuses nothing more. The ONE answer for the pick's last step
// (besideHeardLocked) and the slot's refusal (silentRunBarsLocked).
func (cp *credPool) silentRunSpentLocked(connIdx int) bool {
	r := cp.silentRuns[connIdx]
	return r != nil && r.spent
}

// spendSilentRunLocked: the ask that began with the run `seen` standing is
// about to be handed the credential it has just minted — that mint was the
// answer to the run's one refusal, and the run refuses nothing more. Only
// the run that ask SAW: another attempt of the same connection may have
// added a miss to it while the mint was out, and a credential minted by an
// ask that knew nothing of that miss is no answer to it. (A run that no
// longer stands — the connection's latest hand-out is not its latest miss —
// needs no word here: the hand-out this call stands in front of ends it,
// stampHandOutLocked.)
func (cp *credPool) spendSilentRunLocked(connIdx int, seen uint64) {
	if r := cp.silentRuns[connIdx]; r != nil && r.hand == seen {
		r.spent = true
	}
}

// silentRunHandLocked: the hand-out of connIdx's run's latest miss (0: no
// run) — what names the run to the ask that may end it (endSilentRunUnseated).
func (cp *credPool) silentRunHandLocked(connIdx int) uint64 {
	if r := cp.silentRuns[connIdx]; r != nil {
		return r.hand
	}
	return 0
}

// endSilentRunUnseated: connIdx's ask ended with no seat (err) — the run it
// SAW when it began (seen, silentRunHandLocked under the lock) is over. A
// credential is refused to a connection for its run ONCE
// (silentRunBarsLocked): the refusal was the time for another slot or a
// mint; neither came, and the relays of the run are all there is — a run
// that only the connection's own next hand-out could end would keep it out
// for good. 🚫 Only the run this ask saw: a Resume or a ForceReconnect
// starts the connection's new attempt without waiting for the old one, and
// an old ask, out for a mint all the while, ended the NEW attempt's run when
// its mint failed (a review of a4a881f).
func (cp *credPool) endSilentRunUnseated(connIdx int, seen uint64, err error) {
	if err == nil {
		return
	}
	cp.mu.Lock()
	if r := cp.silentRuns[connIdx]; r != nil && r.hand == seen {
		delete(cp.silentRuns, connIdx)
	}
	cp.mu.Unlock()
}

// cursorAtLocked: the address of round at connIdx's cursor.
func (cp *credPool) cursorAtLocked(round []string, connIdx int) string {
	i := cp.cursor[connIdx] % len(round)
	if i < 0 {
		i = -i
	}
	// The relay this connection's OWN latest attempt has just found silent is
	// not its next address while the round holds another: where the round
	// changes under the cursor (a heard relay stood aside for an untried one,
	// then came back in) the cursor's place may fall on that very relay — B,
	// then B again with a heard A beside it. A steady walk never meets this:
	// its consecutive addresses differ.
	if missed, ok := cp.relayMissLocked(connIdx); ok && missed == round[i] {
		i = (i + 1) % len(round)
	}
	return round[i]
}

// relayParkLocked: a hand-out found no address to dial on slot's credential
// after all (every relay marked, no re-try due or one already out) — the
// connection parks until the next re-try comes due; no seat is taken.
func (cp *credPool) relayParkLocked(connIdx, slot int) *poolParkError {
	cands := cp.candidatesLocked(slot)
	_, _, due := cp.health.probe(cands)
	_, _, peerDue := cp.peerRecoveryChoiceLocked(slot)
	if !peerDue.IsZero() && (due.IsZero() || peerDue.Before(due)) {
		due = peerDue
	}
	cp.armHealthWakeLocked(due)
	wait := "a re-try is out on another connection"
	if !due.IsZero() {
		wait = fmt.Sprintf("the next re-try in %s", due.Sub(cp.health.now()).Round(time.Second))
	}
	log.Printf("credpool: conn %d: slot %d has no relay to dial (%s marked) — parking, %s", connIdx, slot, cp.health.deadList(cands), wait)
	return &poolParkError{msg: fmt.Sprintf("credpool: slot %d has no relay to dial — parking, %s", slot, wait), wake: cp.slotAvailableCh}
}

// noteRelayUnanswered: connIdx's Allocate on addr (slot's credential) got no
// answer; the attempt began at start. The connection's cursor moves on; the
// address is marked only with evidence that the network works (relayhealth.go).
func (cp *credPool) noteRelayUnanswered(connIdx, slot int, creds *TURNCreds, addr string, start time.Time) {
	cp.noteRelayFailure(connIdx, slot, creds, addr, start, false, 0)
}

// noteRelayFailure is noteRelayUnanswered with the failure's kind — silent
// (a timeout) or the path's own answer (an errno) — which the health reads
// (relayhealth.go, failed) — and the hand-out the dial was made ON:
// generation is the stamp the session got with its address and carries (0: the
// caller names none). Both things this says about the CONNECTION are said only
// by the connection's latest hand-out: its "latest hand-out left unanswered"
// (relayMiss), and the move of its cursor — "the next attempt takes the next
// relay" is one move a hand-out; behind a ForceReconnect the old conn 0 and the
// new one both timed out on relay A, and two moves over two relays came back
// to A. A caller that names no hand-out moves the cursor as it always did (the
// csqtt bridge) and leaves no relayMiss. What it says about the RELAY — the
// health's evidence — is about the address, whoever dialled it.
// 🚫 Never stamped with whatever the table holds when the failure arrives: a
// dial outlives its session's context, and after a Resume the old conn 0's
// timeout came back while the new conn 0 held an allocation — the new
// session's failure behind that allocation was then read as this relay's
// silence (stampHandOutLocked tells the same story of the same table).
func (cp *credPool) noteRelayFailure(connIdx, slot int, creds *TURNCreds, addr string, start time.Time, silent bool, generation uint64) {
	cp.noteRelayFailureSeen(connIdx, slot, creds, addr, start, silent, generation, false)
}

// noteRelayFailureSeen is noteRelayFailure with what the session that made
// the attempt saw of its own listening: asleep — the process did not run for a
// stretch of the attempt (handshakeclock.go's clock over the dial and the
// Allocate; false where nobody watched).
//
// 🚨 Silence while WE were not listening is not the relay's: it opens no
// streak, moves no cursor, leaves no relayMiss, and where the attempt was a
// marked relay's re-try the re-try is given back uncounted (releaseClaim) —
// the connection's next attempt takes the same relay again. The user's night
// of 2026-12-23: a connection was handed its relay 0.18 s behind the phone's
// sleep(), the process did not run for 27.7 s, and at the thaw the dial was
// reported timed out «after 28 s». Nothing had been asked of the relay. (The
// peer handshake's verdict has left such a window out since November —
// notePeerHandshakeResult; the Allocate's had not.)
//
// Only a SILENT failure is weighed so: the path's own answer (an errno) is a
// fact about this attempt whoever slept, and keeps its rule. What the relay's
// sessions HEAR is the health's own question (relayhealth.go, heardBeside).
func (cp *credPool) noteRelayFailureSeen(connIdx, slot int, creds *TURNCreds, addr string, start time.Time, silent bool, generation uint64, asleep bool) {
	if cp == nil || addr == "" {
		return
	}
	cp.mu.Lock()
	if start.Before(cp.health.pathChangedAt) {
		// The OLD network's failure, reported behind the path change: it says
		// nothing of this one — not to the health (failed leaves it out), and
		// not to the connection either: its cursor and its miss were cleared
		// at the change, and moved here they sent the new network's first
		// dial to the second relay (a review of 5d895e7; the cursor's half is
		// older than that commit).
		cp.mu.Unlock()
		log.Printf("credpool: conn %d: the relay's silence belongs to the network before the path change — not counted", connIdx)
		return
	}
	if silent && asleep {
		freed := cp.health.releaseClaim(addr, start)
		cp.mu.Unlock()
		log.Printf("relay %s: conn %d's attempt got no answer, but the process did not run for part of it — no verdict on the relay, it is tried again", addr, connIdx)
		if freed {
			cp.broadcastSlotAvailable() // the re-try is due again: whoever waits for it may take it
		}
		return
	}
	if generation == 0 || generation == cp.handStamp[connIdx] {
		cp.cursor[connIdx]++
	}
	if generation != 0 && generation == cp.handStamp[connIdx] {
		cp.relayMiss[connIdx] = relayMiss{addr: addr, hand: generation}
		cp.noteSilentRunLocked(connIdx, addr, generation)
	}
	before := cp.deadAddrsLocked()
	marked := cp.health.failed(addr, start, silent)
	switch {
	case marked:
		log.Printf("credpool: conn %d: relay %s did not answer — marked UNREACHABLE (another relay or VK answered meanwhile); the connections move to the next address", connIdx, addr)
	case cp.health.answeredAround(addr, start):
		log.Printf("credpool: conn %d: relay %s answered its neighbours around this attempt — no verdict on it; the next attempt takes the next address", connIdx, addr)
	default:
		log.Printf("credpool: conn %d: relay %s did not answer — not marked (nothing else has answered since); the next attempt takes the next address", connIdx, addr)
	}
	newly := cp.newlyDeadLocked(before)
	stamp := cp.stampLocked()
	cp.mu.Unlock()
	cp.fireRelayMarked(newly, stamp)
}

// relayMiss: a relay that did not answer a connection's Allocate, and the
// hand-out it was dialled on.
type relayMiss struct {
	addr string
	hand uint64
}

// relayLeftUnanswered reports whether connIdx's LATEST hand-out ended with its
// relay not answering, and which relay that was. For a caller that ran the
// attempt itself and has it back (the bootstrap, behind its early attempt):
// "the network's class of failure" is then ONE relay's silence — the pool has
// moved the connection's cursor on, and another relay may answer.
func (cp *credPool) relayLeftUnanswered(connIdx int) (addr string, ok bool) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return cp.relayMissLocked(connIdx)
}

// relayMissLocked: relayLeftUnanswered under the caller's hold of cp.mu.
func (cp *credPool) relayMissLocked(connIdx int) (addr string, ok bool) {
	m, has := cp.relayMiss[connIdx]
	return m.addr, has && m.hand == cp.handStamp[connIdx]
}

// deadAddrsLocked: the relays marked UNREACHABLE now.
func (cp *credPool) deadAddrsLocked() map[string]bool {
	out := map[string]bool{}
	for a, r := range cp.health.rec {
		if r.dead {
			out[a] = true
		}
	}
	return out
}

// newlyDeadLocked: the relays marked since `before` was taken; each records
// the hand-out stamp its mark saw (relayMarkedSince reads it).
func (cp *credPool) newlyDeadLocked(before map[string]bool) []string {
	var out []string
	for a, r := range cp.health.rec {
		if r.dead && !before[a] {
			r.markSeq = cp.handSeq
			out = append(out, a)
		}
	}
	return out
}

// heardOnRelayLocked is the relay health's clock of a relay's own voice
// (relayHealth.heardOn): the latest moment a session the pool knows to be
// ESTABLISHED on relay received anything — its peer handshake succeeded there,
// the connection is still on that hand-out, and the packet came BEHIND that
// handshake (the stamp is the connection's, and a connection's earlier session
// may have heard on another relay a moment before). Zero: no such session, it
// has heard nothing, or the proxy gives no clock (heardAt nil: the csqtt
// bridge). Caller holds cp.mu.
func (cp *credPool) heardOnRelayLocked(relay string) time.Time {
	var latest time.Time
	if cp.heardAt == nil {
		return latest
	}
	for conn, hs := range cp.peerHandshakes {
		if hs.relay != relay || cp.handStamp[conn] != hs.generation {
			continue
		}
		if ns := cp.heardAt(conn); ns != 0 {
			if at := time.Unix(0, ns); !at.Before(hs.window.ended) && at.After(latest) {
				latest = at
			}
		}
	}
	return latest
}

// fireRelayMarked tells the hook of every newly marked relay, with the
// hand-out stamp read at the mark — OUTSIDE the pool's lock: the hook ends
// sessions whose re-dials ask the pool (relaymarkend.go).
func (cp *credPool) fireRelayMarked(addrs []string, stamp uint64) {
	if cp.onRelayMarked == nil {
		return
	}
	for _, a := range addrs {
		cp.onRelayMarked(a, stamp)
	}
}

// noteAllocatedAt: the relay at addr accepted slot's credential — the pool's
// quota bookkeeping (noteAllocated) and the health's evidence: the address
// is alive, the network works, and every address left unanswered since the
// previous answer is marked now. hand is the stamp of the hand-out the
// Allocate was made on (0: the caller names none): an ask of the relay is
// answered by its own acceptance (pathask.go).
func (cp *credPool) noteAllocatedAt(slot int, creds *TURNCreds, addr string, start time.Time, hand uint64) {
	if cp == nil {
		return
	}
	cp.noteAllocatedOn(slot, creds, addr)
	cp.mu.Lock()
	cp.noteSeatsGivenLocked(slot, creds, addr, start)                  // confirmed use: the next path change benches these seats (pathask.go)
	lifted := cp.pathAskAcceptedLocked(slot, creds, addr, start, hand) // behind a path change: the relay has let the old seats go (pathask.go)
	before := cp.deadAddrsLocked()
	cp.health.answered(addr, start)
	newly := cp.newlyDeadLocked(before)
	if len(newly) > 0 {
		log.Printf("credpool: relay %s answered — %d relay(s) unanswered since the previous answer marked UNREACHABLE", addr, len(newly))
	}
	stamp := cp.stampLocked()
	cp.mu.Unlock()
	cp.fireRelayMarked(newly, stamp)
	if lifted {
		cp.broadcastSlotAvailable()
	}
}

// stampLocked: the hand-out counter as it stands now, under the lock — the
// notice of a mark carries it (relaymarkend.go). The counter is the POOL's
// and moves where an address is handed out, under this same lock (get →
// stampHandOutLocked): a hand-out and a mark are thereby ordered — a stamp
// at or below the mark's was made before it (the user's review of 6e86895:
// a counter moved after get returned let a mark in between read a stamp
// below the hand-out's own, and the notice spared the session).
func (cp *credPool) stampLocked() uint64 {
	return cp.handSeq
}

// handOutLocked is THE hand-out: the seat taken on slot's credential at addr
// and the connection's stamp moved, under the lock, as one body — get's
// three ways of handing an address out (a ready slot, a fresh mint, the slot
// found after a failed fetch) all go through it (the user's review of
// b220706: the stamp behind the first of the three alone left a hand-out
// after a mint with the connection's previous stamp, and a late notice of an
// old mark ended the new session). A scan pins that get seats nothing bare.
func (cp *credPool) handOutLocked(connIdx, slot int, addr string) uint64 {
	cp.claimPeerProbeLocked(connIdx, slot, addr)
	if cp.health.claimPeerRecovery(addr) {
		log.Printf("credpool: conn %d: checking peer handshake recovery via relay %s", connIdx, addr)
	}
	cp.seatLocked(slot, addr)
	return cp.stampHandOutLocked(connIdx)
}

// stampHandOutLocked moves the hand-out counter for connIdx's hand-out, under
// the lock, at the moment the address is handed out (handOutLocked), and
// returns THIS hand-out's stamp — the session's generation (the user's review
// of af80e3c: read back from the table later, the stamp was whatever the
// LATEST hand-out on the index had left there, another session's after a
// Resume or a ForceReconnect, which start new sessions without waiting for
// the old ones).
func (cp *credPool) stampHandOutLocked(connIdx int) uint64 {
	if r := cp.silentRuns[connIdx]; r != nil && r.hand != cp.handStamp[connIdx] {
		delete(cp.silentRuns, connIdx) // the hand-out before this one was no miss of the run's: the run is over (silentRun)
	}
	cp.handSeq++
	if cp.handStamp == nil {
		cp.handStamp = map[int]uint64{}
	}
	cp.handStamp[connIdx] = cp.handSeq
	return cp.handSeq
}

// handStampOf: the stamp of connIdx's latest hand-out (0 = none).
func (cp *credPool) handStampOf(connIdx int) uint64 {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return cp.handStamp[connIdx]
}

// relayMarkedSince: whether addr is marked UNREACHABLE now and the stamp its
// mark saw — the record of a hand-out asks it (recordHandOut): a hand-out
// stamped at or below it was made before the mark and is ended there.
func (cp *credPool) relayMarkedSince(addr string) (uint64, bool) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	r := cp.health.rec[addr]
	if r == nil || !r.dead {
		return 0, false
	}
	return r.markSeq, true
}

func (cp *credPool) deadCountLocked() int {
	n := 0
	for _, r := range cp.health.rec {
		if r.dead {
			n++
		}
	}
	return n
}

// noteFetchAnsweredLocked: a fetch begun at start brought creds. That is VK's
// API answering — the network works (noteVKAnsweredLocked) — only if VK
// answered IN that fetch. 🚫 Not for a credential the minter handed out of its
// cache (TURNCreds.unasked): no packet left for it, and a verdict on a relay
// needs somebody to have answered. The phone, 2026-12-24: awake with no
// signal, every re-dial silent, three credentials handed from the cache — and
// sixty relay marks in fifteen seconds, every relay of every slot
// «unreachable» with nothing reachable at all. The ONE place the pool's three
// fetches report through.
func (cp *credPool) noteFetchAnsweredLocked(creds *TURNCreds, start time.Time) {
	if creds != nil && creds.unasked {
		return
	}
	if creds != nil && !creds.vkAnswered.IsZero() {
		cp.noteVKAnsweredAtLocked(creds.vkAsked, creds.vkAnswered) // the request's own two ends, not the fetch's (relayHealth.answeredAt)
		return
	}
	cp.noteVKAnsweredLocked(start)
}

// noteFetchFailedLocked: a fetch brought no credential. VK may have answered in
// it all the same — the cookie minter says so with its error (vkAnsweredError),
// and the network works by that word as by a credential's: a silent relay's
// streak ends on it. 🚫 The pool heard of VK's answer only with a credential in
// hand; a mint that asked, was answered and found no relay to hand left every
// streak open (a review of c2f44d0). Both of the pool's fetch calls report a
// failure through here.
func (cp *credPool) noteFetchFailedLocked(err error) {
	var heard *vkAnsweredError
	if errors.As(err, &heard) {
		cp.noteVKAnsweredAtLocked(heard.asked, heard.answered)
	}
}

// noteVKAnsweredLocked: VK's API minted a credential (the fetch begun at
// start) — the network works.
func (cp *credPool) noteVKAnsweredLocked(start time.Time) {
	cp.noteVKAnsweredAtLocked(start, time.Time{})
}

// noteVKAnsweredAtLocked: …to a request that went out at start and was
// answered at end (zero: now).
func (cp *credPool) noteVKAnsweredAtLocked(start, end time.Time) {
	before := cp.deadAddrsLocked()
	cp.health.answeredAt("", start, end)
	newly := cp.newlyDeadLocked(before)
	if len(newly) == 0 {
		return
	}
	log.Printf("credpool: VK answered — %d relay(s) unanswered since the previous answer marked UNREACHABLE", len(newly))
	// The third way a relay gets marked fires the hook too (the user's review
	// of 589dfb2) — from a goroutine, since this runs under the lock inside
	// get and tryFill, across several of their returns; the stamp is read
	// here, under the lock, as on the other two paths.
	stamp := cp.stampLocked()
	go cp.fireRelayMarked(newly, stamp)
}

// noteMintLocked: a fresh credential landed in slot. With no candidate to
// dial (every relay it names is marked), the pool pauses its minting — VK
// keeps handing out the dead pair — for a growing while; a mint with a live
// relay ends the pause. It reports whether the credential can be dialled.
func (cp *credPool) noteMintLocked(slot int) bool {
	cands := cp.candidatesLocked(slot)
	recoverySlot, _, peerDue := cp.peerRecoveryChoiceLocked(slot)
	if (cp.health.hasCandidate(cands) && !cp.waitsMarkedLocked(slot)) || recoverySlot >= 0 {
		cp.deadMintPause = 0
		return true
	}
	if c := cp.pool[slot].creds; c != nil && c.unasked {
		// Out of the minter's cache: VK named nothing just now, so this is not
		// «VK keeps handing out the dead pair» — no pause begins or grows for
		// it. (The pause it began stood for up to sixteen minutes behind an
		// outage that had ended, with VK never asked in all that time.)
		return false
	}
	if cp.deadMintPause == 0 {
		cp.deadMintPause = deadMintPause
	} else if cp.deadMintPause < deadMintPauseMax {
		cp.deadMintPause *= 2
	}
	cp.deadMintUntil = cp.health.now().Add(cp.deadMintPause)
	cp.armHealthWakeLocked(peerDue)
	log.Printf("credpool: the fresh credential in slot %d names only relays marked unreachable (%s) — kept, and no mint for %s", slot, cp.health.deadList(cands), cp.deadMintPause)
	cp.armHealthWakeLocked(cp.deadMintUntil)
	return false
}

// healthParkLocked: with every fresh credential blocked by its marks, a mint
// is no way out when the override list is set (the mint would name the same
// list) or while the dead-mint pause runs; the connections wait for a re-try
// to come due, a mark to clear or the pause to end. nil: carry on to a mint.
//
// 🚫 The pause holds a credential that WAITS on its relay's clock as well, where
// every relay it names is marked. Behind each re-try of a marked relay its
// lease ends and the relay stands under its clock: the slot is then not
// «fresh», was not counted here, and the pause — begun by VK's real answer
// naming that very pair again — held nobody. The minter is told to keep
// away from a relay under its clock and asks VK anew at its floor: both calls
// every half minute for as long as the clock runs, five times behind every
// re-try, each answer the same pair (a phone's night, 2026-12-25: a relay that
// carried no handshake — eighty-four requests in four and a half hours in the
// model of it, where two a re-try say all there is to hear). One real answer
// that names nothing the pool can use ends the asking till the pause is over.
//
// 🚫 …and holds it only where a mint would REPLACE it (mintTargetLocked's second
// pass — the re-mint that made the bursts). While a slot stands vacant a mint
// goes there, and may need no word of VK's at all: behind a Resume the pool is
// empty, the first mint asks VK and lands the marked relay under its clock —
// the pause begins — and the call's OTHER relay, free, its credential in the
// minter's hands, belongs in the slot beside it. Held for the whole pause that
// connection waited two minutes for what the next hand-out brings at once.
//
// 🚫 …and beside a FRESH credential blocked by its marks the same, in cookie
// mode — there the minter knows what VK has named, and the pool can ask
// whether a mint brings a vacant slot anything else (vacantSlotLocked). A
// relay marked before any allocation was made on it has no clock running: its
// credential is not «waiting», it is fresh and blocked. Behind a Resume the
// first mint keeps away from that relay, asks VK, is named the same pair and
// lands it in its slot — the pause begins — and the call's other relay, free,
// its credential in the minter's hands, stood beside it for the two minutes
// (a review of decd3c7: the bootstrap up at the 120th second for the 10th —
// from the commit that told the minter of marked relays). Under a FIXED list
// the same question is put with the pause or without it: «a mint would name
// the same relays» is true of the blocked slot's re-mint, not of the list's
// next entry standing vacant — and while conn 0 is brought up alone no grower
// fills that slot. In the other modes a mint is a new identity and a request
// to VK whatever slot it is for: there the holds stand whole.
//
// 🚫 …but beside a BLOCKED credential the vacant slot must be READY, not merely
// worth a mint (readyVacantLocked): a fixed entry's, or one of VK's for which
// the minter has a relay a connection can dial NOW. «Worth» is wider — a call
// still to ask, a credential due, a relay due by its mark and still under its
// quota clock — and the mint let through for such a slot asks VK first, inside
// the pause that the same answer began, and lands that relay to wait. The
// bootstrap makes ONE attempt ahead of its schedule an interval: spent on that
// mint, it was gone when the blocked relay's own re-try came due six seconds
// later, and the start came up at its next scheduled attempt (the tables of
// small worlds: 248 of 30 784 at the 60th second for the 36th or the 38th —
// each beside VK naming the same pair again, which is the pause's premise).
// The price, measured and chosen (the user's word): where VK WOULD have named
// another pair to that request, the start waits for the re-try instead — 192
// worlds later, by five or six seconds.
//
// 🚫 …and only while something DOES come due before the pause's end. With
// nothing due inside it — the blocked relay's re-try half an hour off, every
// other relay under a clock that outlasts the pause — the hold protected no
// attempt and cost the whole pause: 80 worlds up at the 118th second for the
// 30th, each with VK naming another pair to the request of the 30th. There a
// slot worth a mint is let through, as before the hold.
//
// The rows, by the two counts (fresh and blocked · waiting on a clock, every
// relay marked):
//
//	0, 0   nobody is parked here. Inside the pause the wake is armed for the
//	       first moment a vacant slot has a relay to dial, the pause's end at
//	       the latest (vacantSeatMomentLocked).
//	0, >0  outside the pause: no park, a mint is the way. Inside: no park while
//	       a vacant slot is WORTH a mint (vacantSlotLocked); else parked, woken
//	       at the earliest of the credentials' re-tries, a mark's re-try that
//	       makes a vacant slot worth one, the pause's end.
//	>0, *  under a fixed list, or inside the pause: no park while a vacant
//	       slot is READY (cookie mode; in the others none is) — nor, inside
//	       the pause in cookie mode, while one is WORTH a mint and nothing
//	       comes due before the pause's end; else parked, woken at the
//	       earliest of the credentials' re-tries, the moment a vacant slot
//	       will be ready (or worth a mint, where that is the question), the
//	       pause's end (a fixed list outside the pause has none). Outside the
//	       pause with no fixed list: no park, a mint is the way.
//
// 🚫 The two rows ask different questions on purpose. Beside a WAITING
// credential «ready» was measured too and is worse: 282 worlds later and 22
// sooner by the bootstrap, later than the tree before any of these leaves.
func (cp *credPool) healthParkLocked() error {
	now := cp.health.now()
	_, _, nextDue := cp.peerRecoveryChoiceLocked(-1)
	blocked, waiting := 0, 0 // fresh and blocked by its marks · waiting on its relay's clock, every relay it names marked
	for i := range cp.pool {
		if cp.configuredOffLocked(i) || (cp.hasRelayLocked(i) && !cp.waitsMarkedLocked(i)) {
			continue
		}
		switch {
		case cp.isFreshLocked(i): // (a quota's bar is no clock: one barred so, its relay marked, is fresh by its clock and counted here)
			blocked++
		case cp.pendingLocked(i):
			waiting++
		default:
			continue
		}
		// When it will have a relay to dial: a mark's re-try coming due — and
		// THAT relay's clock or bar running out, where it ends later. 🚫 The
		// re-try's own relay (retryRelayLocked), never the one the slot's
		// other questions are asked of (dialNowLocked — the first candidate):
		// a credential may name several, each with its own history, and with
		// the first one's clock laid on another's re-try a start waited for
		// the bootstrap's own timer where that re-try, half a minute off, was
		// free to be dialled (a review of b264daf: 60 s for 31, by the order of
		// the addresses alone). 🚫 Asked without a claim (dueCandidate, not
		// probe): a park reserves no re-try.
		relay, due := cp.retryRelayLocked(i)
		if relay != "" {
			if until := cp.barredUntilLocked(i, relay); until.After(due) {
				due = until
			}
		}
		if !due.IsZero() && (nextDue.IsZero() || due.Before(nextDue)) {
			nextDue = due
		}
	}
	inPause := now.Before(cp.deadMintUntil)
	// way: a slot stands vacant for a mint that has something to bring there —
	// the way out the holds below leave open. With none: a vacant slot the
	// minter has nothing for but a relay under a mark — the mark's next re-try
	// is a moment to wake at (the slot is vacant, so no credential's own
	// re-try, above, names that relay).
	way := func() bool {
		worth, due := cp.vacantSlotLocked()
		if !worth && !due.IsZero() && (nextDue.IsZero() || due.Before(nextDue)) {
			nextDue = due
		}
		return worth
	}
	if blocked == 0 && waiting == 0 {
		// No credential stands in a slot for the pause to hold a hand-out
		// beside — the pool emptied by a Resume INSIDE the pause, the minter's
		// cache as it was. The hand-out goes on, and finds no target: while
		// the pause runs a vacant slot the minter has nothing for is none
		// (worthMintingLocked). It parks on «no slot», whose wake knows a
		// relay's clock and a failed mint's pause, not this: nobody was woken
		// when a mark's re-try gave a vacant slot a relay to dial — the
		// bootstrap up at the 60th second, by its own timer, for the 31st (a
		// review of 6a16db2) — nor at the pause's end, whose own wake, armed
		// where the pause began, is gone with the first earlier one (the pool
		// keeps ONE moment). Armed here; no park of this function's — the
		// search for a seat goes on as it did.
		if inPause {
			cp.armHealthWakeLocked(cp.vacantSeatMomentLocked())
		}
		return nil
	}
	if blocked == 0 && (!inPause || way()) {
		return nil
	}
	if len(cp.override.servers) > 0 && !cp.health.looking {
		go cp.reresolveOverride("every relay of the list marked unreachable", true) // DNS may name another relay by now (#105)
	}
	fixedList := blocked > 0 && len(cp.override.servers) > 0 && !cp.override.hasVK()
	if blocked > 0 && (inPause || fixedList) { // (cookie mode's alone: elsewhere no slot is ready — readyVacantLocked)
		ready, at := cp.readyVacantLocked()
		if ready {
			return nil
		}
		if !at.IsZero() && (nextDue.IsZero() || at.Before(nextDue)) {
			nextDue = at
		}
		// …unless NOTHING comes due before the pause's end — no credential's
		// re-try, no moment a vacant slot will be ready: then a mint spoils
		// nothing by going first, and a slot worth one is let through as it
		// was (way; with none, its mark's re-try is the moment to wake at).
		// 🚫 NO moment on record is «nothing due» too: a credential stands
		// blocked by a mark — which has a re-try — or by relays left UNANSWERED,
		// which have none. Read as «a moment before the pause's end» (the zero
		// time is before everything), a pool with nothing scheduled at all was
		// held for the rest of the pause with VK ready to name another pair (a
		// review of fe6b831: fifty-two seconds, where the trees before the
		// hold asked at once). (Outside the pause — a fixed list — the pause's
		// end is long past: a slot worth a mint is let through, as ever.)
		if cp.mode == credCacheModeCookie && (nextDue.IsZero() || !nextDue.Before(cp.deadMintUntil)) && way() {
			return nil // (cookie mode alone: elsewhere every vacant slot is «worth» a mint — a new identity and a request)
		}
	}
	var why string
	switch {
	case fixedList:
		// A FIXED list: a mint would name the same relays. With `$vkurls` in
		// it a fresh credential may come with other VK relays — a mint is the
		// way out, as without an override (the cases below).
		why = "every relay of the TURN override list is marked unreachable"
	case now.Before(cp.deadMintUntil):
		why = fmt.Sprintf("no relay answers and minting is paused for %s more", cp.deadMintUntil.Sub(now).Round(time.Second))
		if nextDue.IsZero() || cp.deadMintUntil.Before(nextDue) {
			nextDue = cp.deadMintUntil
		}
	default:
		return nil
	}
	cp.armHealthWakeLocked(nextDue)
	wait := "a re-try is due"
	if !nextDue.IsZero() {
		wait = fmt.Sprintf("the next re-try in %s", nextDue.Sub(now).Round(time.Second))
	}
	return &poolParkError{msg: fmt.Sprintf("credpool: %s (%d credential(s) held) — parking, %s", why, blocked+waiting, wait), wake: cp.slotAvailableCh}
}

// retryRelayLocked: of the marked relays slot's credential names, the one a
// re-try dials and when its mark lets it — the one longest due (the zero
// moment: now), or with none due yet the one FIRST due, which is the one a
// pick names from that moment on (dueCandidate takes the longest due); with a
// re-try out on one of them, that one and the end of its claim. No relay:
// nothing is marked (peer marks apart — they come back by their own check).
// What decides whether THAT relay can be dialled then — its clock, a bar — is
// asked of it by name (barredUntilLocked). Caller holds cp.mu.
func (cp *credPool) retryRelayLocked(slot int) (relay string, due time.Time) {
	cands := cp.candidatesLocked(slot)
	relay, now, due := cp.health.dueCandidate(cands)
	if now || due.IsZero() {
		return relay, time.Time{}
	}
	for _, c := range cands { // whose moment it is
		if _, _, own := cp.health.dueCandidate([]string{c}); own.Equal(due) {
			return c, due
		}
	}
	return "", due
}

// waitsMarkedLocked: every relay slot's credential names is marked, and the
// one a re-try dials (retryRelayLocked) is under its clock or a bar — due by
// its mark or not, the credential cannot be dialled before that is out. Such
// a credential has no relay to dial, for the three that act on that: the
// dead-mint pause's count (healthParkLocked), whether a mint just landed
// anything (noteMintLocked), and whether a mint may replace the credential
// (mintTargetLocked's second pass) — ONE answer beside each one's own «no
// candidate».
//
// 🚫 «A re-try is due» alone was a relay to dial for all three, the clock
// notwithstanding. It was told from «no relay» only by a defect: the pick
// behind a mint claimed that re-try for a connection that then parked, the
// claim ran out, the re-try was booked as failed and no longer due — and so
// the pause held the credential, and a mint behind the pause replaced it and
// asked VK, which is what a relay marked and barred for minutes wants. With
// the claim taken only for a seat (handOut) the re-try stays due, and without
// this the credential waited its clock out — ten minutes over UDP — with VK
// ready to name another pair: a start given up (the tables: 8 worlds, and 8
// more nine seconds later, at one moment of the marks' re-try).
//
// 🚫 The question is the hand-out's own — barredUntilLocked, of the relay it
// would be handed — not «pending» (pendingLocked): that reads the credential's
// clock alone, on the slot's first candidate. A quota's bar is no clock: a
// credential placed under one — the account's refusal on that relay, a lease
// of it still held — is fresh by its clock and barred all the same, and over
// UDP, where the placement lays no clock beside the bar, it read as a relay
// to dial: no pause, no mint, the connection handed the old relay when the
// bar ran out ten minutes on, with VK ready to name another pair (a review of
// b264daf; over TCP the clock stood in for the bar — two minutes).
// (Asked of a slot that holds a credential: its three callers see to that.)
// Caller holds cp.mu.
func (cp *credPool) waitsMarkedLocked(slot int) bool {
	if len(cp.health.alive(cp.candidatesLocked(slot))) > 0 {
		return false
	}
	relay, _ := cp.retryRelayLocked(slot)
	return relay != "" && time.Now().Before(cp.barredUntilLocked(slot, relay))
}

// blockedForMintLocked: slot's credential has no relay to dial — every relay it
// names marked and none due, or the re-try's own relay under its clock or a bar
// (waitsMarkedLocked) — and a mint has something to bring there (mintBringsLocked).
// One of the two reasons the mint's second pass replaces a credential nobody
// holds (replaceableLocked). (Asked of a slot that holds a credential: its
// caller sees to that.) Caller holds cp.mu.
func (cp *credPool) blockedForMintLocked(slot int, unanswered []string) bool {
	return (!cp.health.hasCandidate(cp.candidatesLocked(slot)) || cp.waitsMarkedLocked(slot)) && cp.mintBringsLocked(slot, unanswered)
}

// seatElsewhereLocked: a hand-out about to PARK behind its own mint — the
// credential it minted cannot seat it: nothing on it to dial (its relays
// marked, by the mint's end), its relay under its clock or a bar, or full —
// asks the pool's pick once more, as the path of a failed mint does.
// The mint ran with the lock let go, for as long as VK took. A seat that came
// meanwhile — the own relay answering again, a relay's clock run out — was
// announced to the connections that WAITED, and this one was not among them:
// its park took the wake channel of AFTER that announcement, and it came back
// on its own timer — two to seven seconds, or a dormancy — with a seat
// standing free all the while (the model of an outage: one connection of
// thirty, thirty seconds behind the rest). 🚫 Not while the path-change pause
// runs: no seat is handed then (handOut's first gate). ok=false: no seat —
// the caller parks as it was about to. Caller holds cp.mu.
func (cp *credPool) seatElsewhereLocked(connIdx, ownSlot int) (addr string, creds *TURNCreds, slot int, hand uint64, ok bool) {
	if time.Now().Before(cp.pauseAcquireUntil) {
		return "", nil, -1, 0, false
	}
	slot, addr, _, ok = cp.pickForHandOutLocked(connIdx, ownSlot, false)
	if slot < 0 || !ok {
		return "", nil, -1, 0, false
	}
	hand = cp.handOutLocked(connIdx, slot, addr)
	return addr, cp.pool[slot].creds, slot, hand, true
}

// replaceableLocked: slot's credential is one the mint's second pass replaces
// for a connection that would dial one of relaysOf() on it — nobody holds it,
// no fetch is out for the slot, no mint pause runs on it, and it is BLOCKED
// (no relay to dial, a mint has something to bring: blockedForMintLocked) or
// BENCHED under a bar a mint may answer (mintMayHelpLocked, on such a relay).
// The pass's own test (mintTargetLocked: the one relay its connection would
// dial) and what the release of a last lease asks (lastLeaseOpensMintLocked:
// every relay the credential names) — ONE answer for both. Caller holds cp.mu.
func (cp *credPool) replaceableLocked(slot int, relaysOf func() []string, unanswered []string, now time.Time) bool {
	e := cp.pool[slot]
	blocked := cp.blockedForMintLocked(slot, unanswered)
	benched := false
	if e.creds != nil {
		for _, relay := range relaysOf() {
			benched = benched || cp.mintMayHelpLocked(slot, relay, now)
		}
	}
	return e.creds != nil && (benched || blocked) && e.active == 0 && !e.fetching && !now.Before(e.cooldownUntil)
}

// lastLeaseOpensMintLocked: the release of slot's last lease has opened the
// slot for a mint: the second pass would take it now (replaceableLocked) for
// a connection that would dial SOME relay the credential names — the pass
// asks of the one relay ITS connection would dial, and who waits, with a
// cursor on which relay, a release does not know — and a hand-out asked this
// moment REACHES that pass: not while the path-change pause runs, nor behind
// the relay-health park (the dead-mint pause holds a re-mint) or the quota
// breaker's pause (mintGatesOpenLocked). Caller holds cp.mu.
func (cp *credPool) lastLeaseOpensMintLocked(slot int, now time.Time) bool {
	if cp.configuredOffLocked(slot) || now.Before(cp.pauseAcquireUntil) {
		return false
	}
	if !cp.replaceableLocked(slot, func() []string { return cp.candidatesLocked(slot) }, cp.unansweredRelaysLocked(), now) {
		return false
	}
	return cp.mintGatesOpenLocked(now)
}

// vacantSlotLocked: some slot stands vacant for a mint that has something to
// bring there (worthMintingLocked — the mint's own choice of a target); with
// none, `due` is the earliest moment a vacant slot will have one by a mark's
// re-try coming due (zero: no such moment). Caller holds cp.mu.
func (cp *credPool) vacantSlotLocked() (worth bool, due time.Time) {
	now := time.Now() // (the clock the mint pause and the fetch flag are written by)
	for i := 0; i < min(cp.size, len(cp.pool)); i++ {
		is, at := cp.worthMintingLocked(i, now) // 🚫 one look a slot: its answer and its moment together
		if is {
			return true, time.Time{}
		}
		if !at.IsZero() && (due.IsZero() || at.Before(due)) {
			due = at
		}
	}
	return false, due
}

// readyVacantLocked: some slot stands vacant for a mint that needs no new word
// of VK's to bring it a relay a connection can dial NOW (readyToMintLocked —
// ONE answer a slot, a fixed entry's and VK's alike; such a slot is worth a
// mint). With none, `at`: the first moment one will be so by itself (zero: no
// such moment) — the park's to arm: nobody else announces a quota clock's end
// on a relay no credential in the pool names. What the dead-mint pause asks
// before it holds a hand-out beside a BLOCKED credential (healthParkLocked);
// the mint let through goes to that slot (mintTargetLocked's first pass, the
// same question of each slot). Cookie mode's: in the others a mint is a new
// identity and a request whatever slot it is for, and none is ever ready — a
// fixed entry's slot is cookie mode's by its definition (fixedSlotLocked), and
// with cookie auth off the minter knows no call and no relay (SetVKCookieAuth
// empties both). Caller holds cp.mu.
func (cp *credPool) readyVacantLocked() (ready bool, at time.Time) {
	now := time.Now() // (the clock the mint pause and the fetch flag are written by)
	for i := 0; i < min(cp.size, len(cp.pool)); i++ {
		if !cp.vacantForMintLocked(i, now) {
			continue
		}
		is, when := cp.readyToMintLocked(i) // 🚫 one look a slot: its answer and its moment together
		if is {
			return true, time.Time{}
		}
		if !when.IsZero() && (at.IsZero() || when.Before(at)) {
			at = when
		}
	}
	return false, at
}

// unlimitedReadyLocked: the slot of a fixed entry WITHOUT A QUOTA (the list's
// host:port:0 — the user's own relay) that stands vacant for a mint, its
// relay one a connection can dial now; -1: none. A mint's first target
// whoever asks (mintTargetLocked) — the hand-out's own Priority 0
// (pickAcquireSlotLocked: such a relay takes every connection while it
// answers) for a slot that is still to be filled. Caller holds cp.mu.
func (cp *credPool) unlimitedReadyLocked(now time.Time) int {
	if cp.mode != credCacheModeCookie {
		return -1
	}
	fixed, _ := cp.override.cookieShape()
	for i, relay := range fixed {
		if i >= min(cp.size, len(cp.pool)) || !cp.override.unlimited(relay) || !cp.vacantForMintLocked(i, now) {
			continue
		}
		if ready, _ := cp.readyToMintLocked(i); ready {
			return i
		}
	}
	return -1
}

// vacantSeatMomentLocked: inside the dead-mint pause, the first moment a slot
// that stands vacant and is no mint's target (worthMintingLocked) will have a
// relay a connection can DIAL — a marked relay the minter knows, free for that
// slot, its re-try (or the peer's check) due and its quota clock out — and the
// pause's end at the latest, where every such slot is a target again. Zero:
// none stands so, or one is a target now (the hand-out that goes on takes it).
// ONE look a slot: the answer and the moments together. 🚫 Not the mark's
// moment alone, which is what the park beside a WAITING credential arms (way;
// beside a blocked one the park arms the moment a slot is ready): due by
// its mark, a relay whose seats may still be held is one the minter keeps away
// from — woken then, the bootstrap spent its one early attempt on a mint that
// asked VK and landed that relay to wait, and came up at its next scheduled
// attempt, later than with no wake at all (the table of the same review:
// eighteen worlds, 60 s for 36). Caller holds cp.mu.
func (cp *credPool) vacantSeatMomentLocked() time.Time {
	now := time.Now() // (the clock the mint pause and the fetch flag are written by)
	var at time.Time
	for i := 0; i < min(cp.size, len(cp.pool)); i++ {
		if !cp.vacantForMintLocked(i, now) {
			continue
		}
		nothing, _, seat := cp.nothingToMintLocked(i)
		if !nothing {
			return time.Time{}
		}
		if seat.IsZero() || cp.deadMintUntil.Before(seat) {
			seat = cp.deadMintUntil
		}
		if at.IsZero() || seat.Before(at) {
			at = seat
		}
	}
	return at
}

// nothingToMintLocked: the minter has nothing to hand slot that the pool could
// dial, and no request to make that VK has not answered (cookie mode:
// cookieNothingToHand, told the relays that are no use to this slot — the
// other slots' own, and the marked ones no re-try is due on: handed one of
// those the slot would wait as the credential beside it does, and the mint
// that hands it asks VK first, the relay being one to keep away from). In the
// other modes a mint is a new identity and always a request: the cookie
// minter has discovered nothing there, and says so.
//
// due: when that changes by itself — the earliest re-try, or check of the
// peer, of a marked relay the minter knows that is free for this slot (zero:
// none). seat: the earliest moment one of those relays can be DIALLED — its
// mark's moment, and not before its quota clock, or a refusal's bar, is out
// (zero: none). Caller holds cp.mu.
func (cp *credPool) nothingToMintLocked(slot int) (nothing bool, due, seat time.Time) {
	marks := cp.markedNotDueLocked()
	marked := make([]string, 0, len(marks))
	for relay := range marks {
		marked = append(marked, relay)
	}
	nothing, waits := cookieNothingToHand(slot, cp.override.servers, cp.heldRelaysExceptLocked(slot), marked)
	for _, relay := range waits {
		at := marks[relay]
		if due.IsZero() || at.Before(due) {
			due = at
		}
		if until := cp.relayQuarantineUntilLocked(relay); until.After(at) {
			at = until
		}
		if until := cp.relayBarLocked(relay); until.After(at) {
			at = until
		}
		if seat.IsZero() || at.Before(seat) {
			seat = at
		}
	}
	return nothing, due, seat
}

// markedNotDueLocked: the marked relays the pool will not dial NOW — no re-try
// due on them (none yet, or one out), no check of the peer due — each with the
// moment it may be tried again. One reading for what a vacant slot has no use
// for (nothingToMintLocked) and what the minter is told to keep away from
// (quarantinedRelays); with no claim taken on the re-try (dueCandidate,
// peerRecoveryDueAt). 🚫 Not a marked relay whose re-try IS due: the pool wants
// it dialled, and a minter told to keep away asks VK first. Caller holds cp.mu.
func (cp *credPool) markedNotDueLocked() map[string]time.Time {
	now := cp.health.now()
	marks := map[string]time.Time{}
	for relay := range cp.health.peerFailed {
		if at := cp.health.peerRecoveryDueAt(relay); at.After(now) {
			marks[relay] = at
		}
	}
	for relay, r := range cp.health.rec {
		if r == nil || !r.dead || cp.health.isPeerFailed(relay) {
			continue
		}
		if _, ok, at := cp.health.dueCandidate([]string{relay}); !ok {
			marks[relay] = at
		}
	}
	return marks
}

// fixedSlotLocked: slot is a FIXED entry's of an override list in cookie mode
// (turnOverride.cookieShape) — it dials that entry whatever VK names. Caller
// holds cp.mu.
func (cp *credPool) fixedSlotLocked(slot int) bool {
	fixed, _ := cp.override.cookieShape() // (no list: none)
	return cp.mode == credCacheModeCookie && slot < len(fixed)
}

// mintBringsLocked: a mint for slot, whose every relay is marked or left
// unanswered, has something to bring: other relays (any slot but a fixed
// entry's — VK may name others), or VK's word for a relay left unanswered (the
// fixed entry's slot: its mint asks for it — cookieCredForSlot).
//
// 🚫 Not a fixed entry's slot whose relay is MARKED: it is handed the same relay
// with every mint, out of the minter's cache, and no word of VK's ends a mark.
// Standing first in its own connection's order it was the target at every
// hand-out — a mint a second for twenty minutes, VK not asked once — and the
// slots VK would have named other relays for never had their turn (a review of
// 6553133; under `O,$vkurls`, every relay marked, the fixed slot's connection
// asking alone). Caller holds cp.mu.
func (cp *credPool) mintBringsLocked(slot int, unanswered []string) bool {
	if !cp.fixedSlotLocked(slot) {
		return true
	}
	for _, relay := range cp.candidatesLocked(slot) {
		for _, u := range unanswered {
			if u == relay {
				return true
			}
		}
	}
	return false
}

// armHealthWakeLocked wakes the parked connections at `at` (a re-try due, a
// pause's end, a clock's end), keeping the earliest moment asked for. A moment
// already past is armed a millisecond ahead.
//
// 🚫 The record (healthTimer, healthWakeAt) is of a wake that has NOT BEEN
// GIVEN yet, and only the timer's own callback takes it down — under the
// lock, before it broadcasts. Two earlier shapes lost a wake:
//
//   - healthWakeAt held the moment ASKED for: a wake asked for at once was on
//     record as a moment in the past, the next call took its timer for one
//     long fired, stopped it and armed its own half a minute later;
//   - healthWakeAt held the moment the timer fires, and "is an earlier wake
//     armed" was asked as "is that moment still ahead": a timer whose moment
//     had come but whose callback the runtime had not run yet read as done —
//     and was still stoppable.
//
// So the question is asked of the record alone: a wake on record for `fire` or
// earlier stands, however long ago its moment was. One on record for later is
// stopped and replaced; should the stop find it already fired (on the stock
// runtime it cannot — it was set for a moment still ahead; the app's runtime
// counts sleep in its clock and that is not shown there), its callback is on
// its way and nothing is armed over it.
func (cp *credPool) armHealthWakeLocked(at time.Time) {
	if at.IsZero() || cp.health.looking { // (a look arms nothing: relayHealth.look)
		return
	}
	now := time.Now()
	fire := at
	if !fire.After(now) {
		fire = now.Add(time.Millisecond)
	}
	if cp.healthTimer != nil {
		if !cp.healthWakeAt.After(fire) || !cp.healthTimer.Stop() {
			return // an earlier wake is on record — armed, or due and about to be given
		}
	}
	cp.healthWakeAt = fire
	cp.healthTimer = time.AfterFunc(fire.Sub(now), cp.healthWakeFired)
}

// healthWakeFired is the wake timer's callback: the record comes down, then
// the parked connections are woken. A timer on record is never replaced once
// it has fired (armHealthWakeLocked), so the record it clears is its own.
func (cp *credPool) healthWakeFired() {
	cp.mu.Lock()
	cp.healthTimer, cp.healthWakeAt = nil, time.Time{}
	cp.mu.Unlock()
	cp.broadcastSlotAvailable()
}

// wakeUnseatedAtNextEnd is the END of every hand-out (handOut defers it): when
// the hand-out seated nobody — whatever the park, or the mint's own failure —
// the pool's wake is armed for the nearest end of a pending relay clock and of
// a mint pause.
//
// A bench has its own timer (applySaturationLocked), a seat's return and a
// finished mint their broadcast, the breaker's and the relay health's parks
// their own moments; a relay's CLOCK had only the wake of a connection parked
// on a freshly minted credential — for that credential, and only the earliest
// moment asked for. On a phone (2026-12-12; two slots on two relays whose
// clocks ran out a moment apart) the one wake came at the FIRST clock, and a
// connection that asked before the second was out was told "no slot", drew
// its third short failure and slept a 55-s dormancy through.
//
// 🚫 One place, not a call in each park: there are ten of them, in two files,
// and a connection can sit in any while a clock runs (the breaker's pause with
// a slot a second from usable; the relay-health park; a fresh credential that
// is itself pending for minutes while another slot's clock ends first).
// 🚫 And `asked` is taken before the hand-out asks anything: with the moment
// read here instead, a clock that ran out between the readiness check and the
// park was "already out" — no wake, and a usable slot beside a parked
// connection.
//
// 🚫 "Seated nobody", not "parked": the hand-out that ends in its mint's own
// failure returns that error, no park — and its connection waits all the same,
// 2–7 s or a dormancy, on the pool's channel.
func (cp *credPool) wakeUnseatedAtNextEnd(connIdx int, asked time.Time, err error) {
	if err == nil {
		return // seated: this connection waits for nothing
	}
	cp.mu.Lock()
	cp.armNextEndsLocked(connIdx, asked)
	cp.mu.Unlock()
}

// armNextEndsLocked arms the pool's wake for the nearest end — of a relay
// clock on the relay connIdx would dial, of a mint pause — that was still
// running at `asked`. Whoever is left without a seat calls it: the hand-out's
// end, and a waiter's look. Caller holds cp.mu.
func (cp *credPool) armNextEndsLocked(connIdx int, asked time.Time) {
	cp.armClockWakeLocked(connIdx, asked)
	cp.armMintPauseWakeLocked(asked)
	cp.armPathAskWakeLocked(asked)
}

// lookForWaiter tells a waiter that is NOT asking for a hand-out now — the
// bootstrap between its attempts — what a hand-out asked for connIdx this
// moment would come to, and arms the pool's next wake as a hand-out that
// seats nobody does.
//
//   - seat: the pool holds a credential that would seat THIS connection — the
//     hand-out's own pick (pickAcquireSlotLocked: on the relay the connection's
//     cursor names, by that relay's clock, bench and room), and none while the
//     path-change pause runs. 🚫 Not snapshotSize's count, which judges a slot
//     on the relay the SLOT dials first: one credential on two relays, the
//     first benched, the connection's cursor on the second — "nothing
//     available" with a seat in hand.
//   - mint: with no seat, a slot is open for a mint — behind the hand-out's own
//     gates, in its order: the relay-health park (asked as a parked hand-out
//     asks it: its re-try's moment is armed), the breaker's pause, the mint
//     target. The cold-start cap is not asked — it parks a connection to share
//     what is in flight, and a waiter told "open" loses at most the attempt
//     that finds the cap.
//
// 🚫 The arming is not a courtesy: the pool keeps ONE wake timer and only a
// hand-out re-armed it. A waiter that passes a wake over without a hand-out
// left the next end — another slot's clock, another pause — unannounced.
func (cp *credPool) lookForWaiter(connIdx int) (seat, mint bool) {
	on, mint := cp.lookForWaiterOn(connIdx)
	return on != "", mint
}

// lookForWaiterOn is lookForWaiter with the ADDRESS the seat is on — the relay
// a hand-out would dial for this connection now ("" for no seat): a waiter
// that has just met a silent relay takes no seat on that very address.
func (cp *credPool) lookForWaiterOn(connIdx int) (seatOn string, mint bool) {
	look := cp.lookOfWaiter(connIdx)
	return look.on, look.mint
}

// waiterLook is what a waiter is told of the pool (lookForWaiter).
type waiterLook struct {
	on   string // the relay the seat is on; "": no seat
	ask  bool   // the seat is an ASK of the relay (pathask.go): the relay may well refuse it, and the pool will have another at the next point — no news that a slot is ready
	left bool   // the seat — or the ask — is on the relay this connection's handshake with the peer has just timed out on, the peer probe's alternate reserved (relayhandshake.go): what a waiter waits for then is the alternate, whose asks the pool announces
	mint bool   // no seat, and a slot is open for a mint
}

// lookOfWaiter is the look itself, the kind of the seat told.
func (cp *credPool) lookOfWaiter(connIdx int) waiterLook {
	asked := time.Now()
	cp.mu.Lock()
	defer cp.mu.Unlock()
	defer cp.armNextEndsLocked(connIdx, asked)
	if asked.Before(cp.pauseAcquireUntil) {
		return waiterLook{} // the pause's end has a timer of its own
	}
	// The peer probe's ask (relayhandshake.go) is what a hand-out takes first.
	if _, addr, _, ok := cp.peerProbeAskLocked(connIdx, asked, false); ok {
		return waiterLook{on: addr, ask: true}
	}
	ownSlot := cp.ownSlotLocked(connIdx)
	if slot, addr, _ := cp.pickAcquireSlotLocked(connIdx, ownSlot, false); slot >= 0 {
		return waiterLook{on: addr, left: addr == cp.peerProbe.primary && cp.peerProbeReservedLocked(connIdx)}
	}
	// …or the seat a hand-out would be given as an ask of the relay behind a
	// path change (pathask.go) — the same choice, and no claim taken by a look.
	if _, addr, _, ok := cp.askPeekLocked(connIdx, asked); ok {
		return waiterLook{on: addr, ask: true, left: addr == cp.peerProbe.primary && cp.peerProbeReservedLocked(connIdx)}
	}
	return waiterLook{mint: cp.mintGatesOpenLocked(asked) && cp.mintTargetLocked(connIdx, ownSlot) >= 0}
}

// mintGatesOpenLocked: the gates a hand-out passes before it chooses a mint's
// target, in its order — the relay-health park (asked as a parked hand-out
// asks it: its wake is armed) and the quota breaker's pause. What a waiter is
// told (lookOfWaiter) and what a release asks before it announces a slot
// opened for a mint (lastLeaseOpensMintLocked). Caller holds cp.mu.
func (cp *credPool) mintGatesOpenLocked(asked time.Time) bool {
	if cp.healthParkLocked() != nil {
		return false
	}
	_, paused := cp.mintPausedLocked(asked)
	return !paused
}

// beginMintPauseLocked is the ONE place a mint pause begins: a mint into slot
// failed (a connection's own, or the grower's fill), no new one goes there for
// cp.cooldown — and the pool's wake is armed for the pause's end. Until
// 2026-12-12 nothing announced that end: a connection parked because every
// slot it could mint into was paused came back on its own timer, 2–7 s or a
// 30–60-s dormancy behind it.
//
// 🚫 Armed HERE, where the pause begins, and not only behind a hand-out: the
// grower's failed fill begins a pause while the connections are already
// parked (on the cap, for that very fetch) — they asked before there was a
// pause to arm for.
// 🚫 The failed mint itself is NOT announced: it is no news that lets anyone
// succeed, and a broadcast there would send the herd into the next slot at
// once — one failure turned into a pool's worth of mints in a row.
//
// 🚫 A mint that was HELD OFF has not failed (mintHeldOffError): nobody asked VK for
// this slot, and its pause ends when VK may be asked. It returns how long the pause is.
func (cp *credPool) beginMintPauseLocked(slot int, why error) time.Duration {
	now := time.Now()
	until := now.Add(cp.cooldown)
	var off *mintHeldOffError
	if errors.As(why, &off) && off.until.Before(until) {
		until = off.until
	}
	cp.pool[slot].cooldownUntil = until
	cp.armHealthWakeLocked(until)
	return max(0, until.Sub(now))
}

// armMintPauseWakeLocked arms the wake for the NEAREST end of a mint pause
// that was still running at `asked`, over every slot — the timer keeps one
// moment, so whoever is woken at one pause's end and still has no seat arms
// the next. A pause out since `asked` is armed for at once; one out BEFORE it
// was no reason for the wait. Whether the slot is a mint target then is the
// woken hand-out's to judge, not asked here. Caller holds cp.mu.
func (cp *credPool) armMintPauseWakeLocked(asked time.Time) {
	var next time.Time
	for slot := range cp.pool {
		until := cp.pool[slot].cooldownUntil
		if until.After(asked) && (next.IsZero() || until.Before(next)) {
			next = until
		}
	}
	cp.armHealthWakeLocked(next) // the zero time: no pause running, nothing armed
}

// armClockWakeLocked arms the wake for the NEAREST end of a relay clock — or of
// a bar the relay's refusals left (barredUntilLocked) — that was still running
// at `asked`, over every slot, on the relay connIdx would dial. A clock out since then is armed for at once (armHealthWakeLocked's
// millisecond); one out BEFORE `asked` was no reason for the park. The timer
// keeps the earliest moment asked for; whoever is woken and parks again arms
// the next. Caller holds cp.mu.
func (cp *credPool) armClockWakeLocked(connIdx int, asked time.Time) {
	var next time.Time
	for slot := range cp.pool {
		until := cp.barredUntilLocked(slot, cp.peekAddrLocked(slot, connIdx))
		if until.After(asked) && (next.IsZero() || until.Before(next)) {
			next = until
		}
	}
	cp.armHealthWakeLocked(next) // the zero time: nothing pending, nothing armed
}

// pathChangedHealthLocked: the network changed — every mark and every
// cursor was about the old one.
func (cp *credPool) pathChangedHealthLocked() {
	if n := cp.deadCountLocked(); n > 0 {
		log.Printf("credpool: path changed — %d relay mark(s) cleared (they were about the old network)", n)
	}
	if n := len(cp.health.peerFailed); n > 0 {
		log.Printf("credpool: path changed — %d peer handshake mark(s) cleared (they were about the old network)", n)
	}
	cp.health.pathChanged()
	cp.cursor = map[int]int{}
	cp.relayMiss = map[int]relayMiss{} // read by the pick now (cursorAtLocked): what a connection found silent on the old network is no miss on this one
	cp.silentRuns = map[int]*silentRun{}
	cp.peerHandshakes = map[int]peerHandshake{}
	cp.peerFailures = map[string]handshakeObservation{}
	cp.peerProbe = relayHandshakeProbe{}
	cp.deadMintUntil, cp.deadMintPause = time.Time{}, 0
	go cp.reresolveOverride("path change", false) // the new network may see another DNS answer (#105)
}

// overrideServers is the override list as the pool dials it — the ONE list
// the cookie minter is handed too (the user's review of 453: the minter was
// given the configured names while the pool held their IPs; a name resolving
// to two IPs left slot 1 "unfilled" with the second IP in the pool).
func (cp *credPool) overrideServers() []string {
	if cp == nil {
		return nil
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return append([]string(nil), cp.override.servers...)
}

// overrideResolveMinGap: how often the exhaustion trigger may resolve the
// names again (the park fires on every hand-out while the list is dead).
const overrideResolveMinGap = 30 * time.Second

// reresolveOverride resolves the override list's names again — when every
// relay of the list is marked (limited: once per overrideResolveMinGap), at a
// path change and on an invalidate (unlimited): a DNS change to another relay
// reaches the client (the user's review of 453: one resolution for the pool's
// whole life). Runs without the lock (DNS I/O); a lookup that leaves a name
// unresolved keeps the list as it was; a changed list recomputes every slot's
// candidates and wakes the parked connections.
func (cp *credPool) reresolveOverride(reason string, limited bool) {
	cp.mu.Lock()
	o := cp.override
	now := time.Now()
	if !o.hasName() || cp.overrideResolving || (limited && !cp.overrideResolvedAt.IsZero() && now.Sub(cp.overrideResolvedAt) < overrideResolveMinGap) {
		cp.mu.Unlock()
		return
	}
	cp.overrideResolving = true
	cp.overrideResolvedAt = now
	raw := append([]string(nil), o.raw...)
	cp.mu.Unlock()

	// 🚫 Not the app's pre-resolved map (resolvedVKHostIPs): it is the
	// start's snapshot of these very names — read first, it answered every
	// re-resolution with the start's IPs and no lookup was ever made (the
	// user's review of 454). DNS, bounded (ResolveTURNServers).
	servers := ResolveTURNServers(context.Background(), raw, nil)

	cp.mu.Lock()
	cp.overrideResolving = false
	before := strings.Join(cp.override.servers, ", ")
	var next turnOverride
	next.setServers(servers)
	switch {
	case !allIPs(servers):
		cp.mu.Unlock()
		log.Printf("credpool: TURN relay override not resolved again (%s): a name did not resolve — the list stays %s", reason, before)
		return
	case strings.Join(next.servers, ", ") == before:
		cp.mu.Unlock()
		return
	}
	cp.override.servers, cp.override.quotas, cp.override.paces = next.servers, next.quotas, next.paces // the name's fields on its new IPs — the paces too (the user's review of 9d58dda)
	cp.peerProbe = relayHandshakeProbe{}
	servers = next.servers
	if cp.mode == credCacheModeCookie {
		cp.growForListLocked()               // more fixed entries: more slots, VK's kept
		cp.rebindOverrideSlotsLocked(reason) // the slot's relay is its own, not the list's i-th
	}
	for i := range cp.pool {
		if cp.pool[i].creds == nil || cp.mode == credCacheModeCookie {
			continue
		}
		cp.pool[i].addrs = cp.candidatesForSlot(i, cp.pool[i].creds)
		cp.applyRelayQuarantineLocked(i)
	}
	cp.mu.Unlock()
	log.Printf("credpool: TURN relay override resolved again (%s): %s → %s", reason, before, strings.Join(servers, ", "))
	cp.broadcastSlotAvailable()
}

// cookiePoolSize: the cookie pool's slots — two per call link (one per VK
// relay of the link's answer) PLUS the list's fixed entries: a fixed entry
// took one of the link's two slots and the VK fallback lost a relay for each
// (the user's review, 2026-10-31: three links, six VK relays, one own relay —
// sixty connections on it, fifty found a VK slot when it died). The ONE rule,
// applied by setOverride at the pool's creation and at every later list
// (growForListLocked); the constructors size two per link.
func cookiePoolSize(links int, o turnOverride) int {
	fixed, _ := o.cookieShape()
	return 2*links + len(fixed)
}

// growForListLocked (cookie mode): the pool has at least cookiePoolSize slots
// for the list it holds now — a list that gained fixed entries (a name
// resolving to more IPs, a changed setting) takes none of VK's slots. The pool
// never shrinks: a slot beyond the list dials nothing (candidatesForSlot).
func (cp *credPool) growForListLocked() {
	if cp.mode != credCacheModeCookie {
		return
	}
	want := cookiePoolSize(len(cookieLinks()), cp.override)
	for len(cp.pool) < want {
		cp.pool = append(cp.pool, credPoolEntry{})
	}
	if want > cp.size {
		log.Printf("credpool: cookie mode — the pool grows %d → %d slots for the list's %d fixed entr(ies)", cp.size, want, want-2*len(cookieLinks()))
		cp.size = want
	}
}

// unlimitedCap: a slot's cap on a relay without a quota.
const unlimitedCap = math.MaxInt32

// unlimitedRelayLocked: the relay slot's connections dial now, when the list
// says it has no quota (pickAddrLocked hands it out ahead of the cursor), ""
// otherwise.
func (cp *credPool) unlimitedRelayLocked(slot int) string {
	if relay := cp.dialNowLocked(slot); relay != "" && cp.override.unlimited(relay) {
		return relay
	}
	return ""
}

// capLocked is how many connections slot's credential may seat on the relay
// its connections dial now: the relay's configured quota when it has one (0 =
// no limit — the user's own relay), else VK's ten (connsPerSlot). For the
// logs and the counts; a hand-out asks of the relay picked for the connection
// (capOnLocked, roomOnLocked).
func (cp *credPool) capLocked(slot int) int {
	return cp.capOnLocked(cp.dialNowLocked(slot))
}

// quarantinedRelays: the relays the minter is told to keep away from (cookie
// mode) — those whose quota clock is running, those left unanswered, and those
// that are MARKED: another relay is preferred, and with none VK is asked
// again. Not under cp.mu.
func (cp *credPool) quarantinedRelays() []string {
	if cp == nil {
		return nil
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return cp.quarantinedRelaysLocked()
}

// readyToMintLocked: a mint for slot brings a relay a connection can dial NOW
// (cookie mode) — for one of VK's slots a relay the minter knows that is free
// for it (cookieRelaysFor), for a fixed entry's slot the entry itself,
// whatever VK has named — and none of those the minter is told to keep away
// from (keepAwayLocked — the very list it is told: marked, left unanswered,
// under a quota clock or a bar). What a mint's target prefers while the
// dead-mint pause runs (mintTargetLocked) and what that pause's leave beside
// a blocked credential asks (readyVacantLocked) — ONE answer for both.
// 🚫 Asked as two — the leave counting every fixed entry's vacant slot ready,
// the target asking the minter, which knows no fixed entry — the hand-out was
// let through for the user's own relay and its mint went to VK's slot: under
// `O:0,$vkurls`, inside the pause, every connection was seated on VK's relay
// with the own one free (a review of fe6b831; since 444c96d).
//
// at, with «not now»: the first moment one of those relays can be dialled —
// its mark's re-try (or the peer's check) due, its quota clock and any bar out
// (zero: none; a relay left UNANSWERED has no such moment — only an answer
// from somewhere ends that). 🚫 The answer and the moments come out of ONE
// reading of the marks and ONE of the clock (two readings of a clock are two
// moments: a relay on the list by a clock that ran out before its moment was
// asked would have none, and nobody woken for it). Caller holds cp.mu.
func (cp *credPool) readyToMintLocked(slot int) (ready bool, at time.Time) {
	var free []string
	if fixed, _ := cp.override.cookieShape(); cp.fixedSlotLocked(slot) {
		free = fixed[slot : slot+1]
	} else {
		free = cookieRelaysFor(slot, cp.override.servers, cp.heldRelaysExceptLocked(slot))
	}
	if len(free) == 0 {
		return false, time.Time{}
	}
	marks, now := cp.markedNotDueLocked(), time.Now()
	away := map[string]bool{}
	for _, relay := range cp.keepAwayLocked(marks, now) {
		away[relay] = true
	}
	silent := map[string]bool{}
	for _, relay := range cp.unansweredRelaysLocked() {
		silent[relay] = true
	}
	for _, relay := range free {
		if !away[relay] {
			return true, time.Time{}
		}
		if silent[relay] {
			continue
		}
		until := marks[relay] // (on the list and not silent: a mark, a clock or a bar holds it — one of the three is ahead)
		if q := cp.relayQuarantineAtLocked(relay, now); q.After(until) {
			until = q
		}
		if bar := cp.relayBarLocked(relay); bar.After(until) {
			until = bar
		}
		if at.IsZero() || until.Before(at) {
			at = until
		}
	}
	return false, at
}

// quarantinedRelaysLocked is quarantinedRelays for a caller that holds cp.mu.
func (cp *credPool) quarantinedRelaysLocked() []string {
	return cp.keepAwayLocked(cp.markedNotDueLocked(), time.Now())
}

// keepAwayLocked is that list over the marks and the moment its caller has
// read — for one who asks the marks' and the clocks' moments too
// (readyToMintLocked). Caller holds cp.mu.
func (cp *credPool) keepAwayLocked(marks map[string]time.Time, now time.Time) []string {
	// A relay's clock runs behind a lease that ended there OR behind a 486 that
	// benched it (tcphold.go) — a relay that refused its FIRST allocation has
	// the bench and no lease that ever ended: both sets of keys are asked.
	seen := map[string]bool{}
	var out []string
	add := func(relay string) {
		if !seen[relay] && (!cp.relayQuarantineAtLocked(relay, now).IsZero() || now.Before(cp.relayBarLocked(relay))) {
			seen[relay] = true
			out = append(out, relay)
		}
	}
	for relay := range cp.relayUsedAt {
		add(relay)
	}
	for relay := range cp.relayBenchUntil {
		add(relay)
	}
	for relay := range cp.quotaUntil { // over UDP a refusal benches no relay, and moves no clock while other sessions run there
		add(relay)
	}
	// …and a relay that left this path's attempts UNANSWERED, with no verdict
	// yet and nobody hearing it: its streak ends only with an answer from
	// somewhere, and the slot that names it alone is minted for meanwhile. A
	// mint that hands the same relay out of the cache is no answer; told to
	// avoid it, the minter hands another relay it knows — and once it knows
	// none, ASKS VK: that answer is the evidence the streak waits for. Without
	// this, behind an outage that ended with no path change the pool was
	// handed its silent relays out of the cache for ever, nothing ever
	// answered, and nobody came back (measured: not in forty minutes).
	out = append(out, cp.unansweredRelaysLocked()...) // (one under its clock as well is named twice: the minter reads a set)
	// …and a MARKED relay, whether its clock runs or not. A slot whose every
	// relay is marked is minted for anew because a fresh mint may name others
	// (mintTargetLocked's second pass) — and a mint not told of the mark hands
	// the same relay out of the cache, with no request: a mint a second, VK
	// never asked, for as long as no clock happened to run on that relay, with
	// VK ready to name another pair (a review of b7a5584: 1 800 mints in thirty
	// minutes, no seat). Told, the minter hands another relay it knows, and
	// once it knows none asks VK — at its floor; an answer that names the same
	// relays begins the dead-mint pause, which is what bounds the asking.
	// (Not one whose re-try is due: markedNotDueLocked.)
	for relay := range marks {
		out = append(out, relay)
	}
	sort.Strings(out)
	return out
}

// unansweredRelays: the relays that left this path's attempts unanswered,
// with no verdict yet and nobody hearing them — told to the minter BY NAME,
// beside what it is to avoid: for these a credential it has in hand is no
// way on, on that relay or any other the pool is waiting on — what the pool
// lacks is word that the network works, and only VK's own answer is that.
// The minter asks for it with the mint's whole time, and for a FIXED slot —
// which has no other relay to be handed — asks at all (two reviews: under
// `O:0,$vkurls` a connection whose own slot is the fixed one was minted for
// out of the cache for ever; and an ask cut at ten seconds «with a
// credential to fall back on» never heard a VK that takes eleven). Not
// under cp.mu.
func (cp *credPool) unansweredRelays() []string {
	if cp == nil {
		return nil
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	out := cp.unansweredRelaysLocked()
	sort.Strings(out)
	return out
}

func (cp *credPool) unansweredRelaysLocked() []string {
	var out []string
	for relay, r := range cp.health.rec {
		if r.unanswered > 0 && !r.dead && !cp.health.heardBeside(relay, r) {
			out = append(out, relay)
		}
	}
	return out
}

// heldRelaysExcept lists the relays the pool's slots hold — every filled
// slot's candidates but slot's own — for the cookie mint: in cookie mode a
// relay held by one slot must not be minted for another (one okcdn user id,
// one quota of ten per relay; 2026-10-20, the user's run 9: two slots on one
// relay, 486 on the second). nil pool, no slots: nothing.
func (cp *credPool) heldRelaysExcept(slot int) []string {
	if cp == nil {
		return nil
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return cp.heldRelaysExceptLocked(slot)
}

func (cp *credPool) heldRelaysExceptLocked(slot int) []string {
	var out []string
	for i := range cp.pool {
		if i == slot || cp.pool[i].creds == nil {
			continue
		}
		out = append(out, cp.candidatesLocked(i)...)
	}
	return dedupeAddrs(out)
}

// cookieRelayTwinLocked: in cookie mode, the other filled slot whose one relay
// is the same as slot's would be — two slots on one relay under one okcdn
// user id are one quota of ten (the user's run 9: 486 on the second). -1: none.
func (cp *credPool) cookieRelayTwinLocked(slot int, creds *TURNCreds) int {
	if cp.mode != credCacheModeCookie || creds == nil {
		return -1
	}
	key := cp.candidatesForSlot(slot, creds)
	if len(key) != 1 {
		return -1
	}
	for i := range cp.pool {
		if i == slot || cp.pool[i].creds == nil {
			continue
		}
		if c := cp.candidatesLocked(i); len(c) == 1 && c[0] == key[0] {
			return i
		}
	}
	return -1
}

// configuredOffLocked: the slot has no relay by CONFIGURATION — cookie mode
// under an override list: a slot beyond the list, a filled slot whose relay
// the list no longer names (rebindSlotLocked keeps it there while leases are
// live on it) or one the list has no free entry for — not because its relays
// are unreachable: it holds nothing back (the user's review of 449: the only
// cached credential beyond the list made healthParkLocked park every
// connection before the first mint), and it is handed out no more.
func (cp *credPool) configuredOffLocked(slot int) bool {
	if cp.mode != credCacheModeCookie || len(cp.override.servers) == 0 {
		return false
	}
	fixed, vkTail := cp.override.cookieShape()
	if slot >= len(fixed) && !vkTail {
		return true
	}
	if slot >= len(cp.pool) || cp.pool[slot].creds == nil {
		return false
	}
	c := cp.candidatesLocked(slot)
	if slot >= len(fixed) {
		return len(c) != 1 // a VK slot: its own relay, or nothing
	}
	return len(c) != 1 || !cp.inOverrideListLocked(c[0])
}

// inOverrideListLocked: a FIXED entry of the list names this relay.
func (cp *credPool) inOverrideListLocked(relay string) bool {
	if relay == "" {
		return false
	}
	fixed, _ := cp.override.cookieShape()
	for _, s := range fixed {
		if s == relay {
			return true
		}
	}
	return false
}

// freeListRelayLocked (cookie mode under a list): the entry of the list no
// OTHER filled slot dials — slot's own index preferred, else the first free;
// "" when every entry is held.
func (cp *credPool) freeListRelayLocked(slot int) string {
	held := map[string]bool{}
	for i := range cp.pool {
		if i == slot || cp.pool[i].creds == nil {
			continue
		}
		for _, a := range cp.candidatesLocked(i) {
			held[a] = true
		}
	}
	list, _ := cp.override.cookieShape() // the fixed entries; a VK slot takes none
	if slot >= len(list) {
		return ""
	}
	if !held[list[slot]] {
		return list[slot]
	}
	for _, a := range list {
		if !held[a] {
			return a
		}
	}
	return ""
}

// rebindSlotLocked (cookie mode under a list): the list changed under a
// filled slot — its relay is ITS OWN, not the list's s-th entry (the user's
// review of 454: a DNS answer in the other order re-pointed slot 0, ten leases
// on A, to B by index, and slot 1, now "on A" with none, was handed an
// eleventh). The slot keeps its relay while the list still names it. A slot
// whose relay the list dropped keeps it while leases are live on it — the
// seats are that relay's, its releases move that relay's clock, and the slot
// is handed out no more (configuredOffLocked) — and takes the free entry of
// the list once none is: here, or at the release that frees the last seat
// (rebindOverrideSlotsLocked). Beyond the list the slot dials nothing once
// its leases are gone.
//
// Two passes over the pool (rebindOverrideSlotsLocked): first every slot that
// LOSES its relay lets go of it — beyond the list, or a dropped relay with no
// lease left — then every slot of the list without a relay takes a free entry.
// In one pass, slot 0 found B still slot 1's while slot 1 was yet to be
// switched off as beyond the shrunk list [B]: both ended without a relay and
// B sat idle (the user's review of 455).
func (cp *credPool) rebindSlotLocked(slot int, reason string) {
	cp.releaseStaleRelayLocked(slot, reason)
	cp.takeFreeEntryLocked(slot, reason)
}

// releaseStaleRelayLocked — the first pass: the slot lets go of a relay the
// list no longer gives it, unless leases are live on it.
func (cp *credPool) releaseStaleRelayLocked(slot int, reason string) {
	if cp.mode != credCacheModeCookie || len(cp.override.servers) == 0 || slot < 0 || slot >= len(cp.pool) || cp.pool[slot].creds == nil {
		return
	}
	e := &cp.pool[slot]
	if len(e.addrs) != 1 {
		return
	}
	cur := e.addrs[0]
	if e.active > 0 {
		return // leases live on its relay: the slot stays that relay's
	}
	fixed, vkTail := cp.override.cookieShape()
	if slot >= len(fixed) && vkTail {
		return // a VK slot: its relay is VK's, not the list's to drop
	}
	if slot < len(fixed) && cp.inOverrideListLocked(cur) {
		return // the list still names it
	}
	e.addrs = nil
	cp.applyRelayQuarantineLocked(slot)
	cp.syncMinterLocked(slot)
	if slot >= len(fixed) {
		log.Printf("credpool: slot %d: beyond the TURN override list (%s) and its leases on %s are gone — the slot dials nothing", slot, reason, cur)
	} else {
		log.Printf("credpool: slot %d: the TURN override list (%s) no longer names its relay %s — the slot lets it go", slot, reason, cur)
	}
}

// takeFreeEntryLocked — the second pass: a slot of the list without a relay
// takes a free entry, when there is one.
func (cp *credPool) takeFreeEntryLocked(slot int, reason string) {
	fixed, _ := cp.override.cookieShape()
	if cp.mode != credCacheModeCookie || slot < 0 || slot >= len(fixed) || slot >= len(cp.pool) || cp.pool[slot].creds == nil || len(cp.pool[slot].addrs) > 0 {
		return
	}
	next := cp.freeListRelayLocked(slot)
	if next == "" {
		log.Printf("credpool: slot %d: the TURN override list (%s) has no free entry — the slot dials nothing until one is free", slot, reason)
		return
	}
	cp.pool[slot].addrs = []string{next}
	cp.pool[slot].addr = next
	cp.applyRelayQuarantineLocked(slot)
	cp.syncMinterLocked(slot)
	log.Printf("credpool: slot %d: the TURN override list (%s) has a free entry — the slot dials %s", slot, reason, next)
}

// rebindOverrideSlotsLocked: the two passes over every filled slot — at a
// re-resolution of the list and at the release that frees the last seat of a
// slot the list switched off (its relay dropped).
func (cp *credPool) rebindOverrideSlotsLocked(reason string) {
	if cp.mode != credCacheModeCookie || len(cp.override.servers) == 0 {
		return
	}
	for i := range cp.pool {
		cp.releaseStaleRelayLocked(i, reason)
	}
	for i := range cp.pool {
		cp.takeFreeEntryLocked(i, reason)
	}
}

// relayQuarantineUntilLocked: until when the relay's seats may still be held
// by leases that ended (cookie mode: one okcdn user id, the quota the
// relay's) — the zero time when the relay was not used within the cooldown.
func (cp *credPool) relayQuarantineUntilLocked(relay string) time.Time {
	return cp.relayQuarantineAtLocked(relay, time.Now())
}

// relayQuarantineAtLocked is relayQuarantineUntilLocked by a moment its caller
// has read (one who lays several clocks side by side: readyToMintLocked).
func (cp *credPool) relayQuarantineAtLocked(relay string, now time.Time) time.Time {
	if cp.mode != credCacheModeCookie || relay == "" || cp.override.unlimited(relay) {
		return time.Time{} // a relay without a quota holds no seats
	}
	return cp.relayClockLocked(relay, now)
}

// applyRelayQuarantineLocked (cookie mode): slot's availableAt IS the clock
// of the relay it dials now — not of a relay it dialled under an earlier
// override, not of a twin on another relay (the user's review of 450: A's
// quarantine carried onto a never-used B; a twin's quarantine lost with it).
// The slot's own history lives in the clock already (relayLeaseEndedLocked,
// loadFromDisk). Anonymous mode: the entry's own availableAt, untouched.
func (cp *credPool) applyRelayQuarantineLocked(slot int) {
	if cp.mode != credCacheModeCookie || slot < 0 || slot >= len(cp.pool) || cp.pool[slot].creds == nil {
		return
	}
	var until time.Time
	if c := cp.candidatesLocked(slot); len(c) == 1 {
		until = cp.relayQuarantineUntilLocked(c[0])
	}
	cp.pool[slot].availableAt = until
}

// placeLocked puts an entry into slot and applies the relay's quota clock to
// it (cookie mode) — the ONE way an entry with a credential enters the pool.
func (cp *credPool) placeLocked(slot int, e credPoolEntry) {
	for len(cp.pool) <= slot {
		cp.pool = append(cp.pool, credPoolEntry{})
	}
	cp.pool[slot].stopSaturationTimers()
	cp.pool[slot] = e
	cp.applyRelayQuarantineLocked(slot)
	cp.syncMinterLocked(slot)
}

// syncMinterLocked (cookie mode under a list): the minter's reservation of a
// relay for slot follows what the slot dials NOW — the placement may have put
// the credential on another entry than the minter chose (candidatesForSlot),
// a re-binding may have moved or emptied it; a reservation left behind kept
// the next mint from that entry ("every one held" — the user's review of
// 455, with the list shrunk under two filled slots).
func (cp *credPool) syncMinterLocked(slot int) {
	if cp.mode != credCacheModeCookie || len(cp.override.servers) == 0 {
		return
	}
	relay := ""
	if c := cp.candidatesLocked(slot); len(c) == 1 {
		relay = c[0]
	}
	cookieNoteSlotRelay(slot, relay)
}

// heldByAnotherLocked: a filled slot other than slot dials relay.
func (cp *credPool) heldByAnotherLocked(slot int, relay string) bool {
	for i := range cp.pool {
		if i == slot || cp.pool[i].creds == nil {
			continue
		}
		for _, a := range cp.candidatesLocked(i) {
			if a == relay {
				return true
			}
		}
	}
	return false
}
