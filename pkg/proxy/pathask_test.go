package proxy

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// askPool: a pool over a TCP relay leg (or UDP) with two slots — one call's
// two relays in cookie mode — whose minter answers slot s with a credential
// for relay s%2 (down=true: the mint fails).
func askPool(t *testing.T, tcp, down bool) (*credPool, *atomic.Int32) {
	t.Helper()
	var mints atomic.Int32
	relays := []string{relayA, relayB}
	fetch := func(_ bool, slot int) (string, *TURNCreds, error) {
		n := mints.Add(1)
		if down {
			return "", nil, errors.New("mint: the network is down")
		}
		r := relays[slot%2]
		return r, &TURNCreds{Username: futureUser(fmt.Sprintf("minted-%d-%d", slot, n)), Password: "p", Address: r, Addresses: []string{r}}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	cp := newCredPool(ctx, 2, 2*time.Minute, "", fetch, withControlTCP(tcp))
	cp.setColdStartTarget(2)
	return cp, &mints
}

// losePath: ten sessions on each of the given slots (slot s on relay s%2),
// accepted by the relay; then the path changes and they end.
func losePath(t *testing.T, cp *credPool, slots ...int) {
	t.Helper()
	relays := []string{relayA, relayB}
	held := map[int]*TURNCreds{}
	for _, s := range slots {
		held[s] = seatTen(t, cp, s, relays[s%2], fmt.Sprintf("old-%d", s))
		cp.noteAllocatedAt(s, held[s], relays[s%2], time.Now()) // before the change: a seat was held there
	}
	time.Sleep(2 * time.Millisecond)
	cp.MarkInUseSlotsForPathChange()
	for _, s := range slots {
		for i := 0; i < connsPerSlot; i++ {
			cp.release(s, held[s], relays[s%2])
		}
	}
}

// rewind moves everything a path change left `d` into the past — its ask
// state, the holds, the windows — and ends the pause behind the event: the
// state the pool is in `d` later.
func rewind(cp *credPool, d time.Duration) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	back := func(t *time.Time) {
		if !t.IsZero() {
			*t = t.Add(-d)
		}
	}
	for _, st := range cp.pathAsks {
		back(&st.event)
		back(&st.since)
		back(&st.outUntil)
	}
	for i := range cp.pool {
		e := &cp.pool[i]
		back(&e.availableAt)
		back(&e.saturatedUntil)
		back(&e.assumedUntil)
		back(&e.lastUsedAt)
		for _, h := range e.on {
			back(&h.lastUsedAt)
			back(&h.saturatedUntil)
			back(&h.assumedUntil)
			back(&h.availableAt)
		}
	}
	for _, m := range []map[string]time.Time{cp.relayUsedAt, cp.relayBenchUntil, cp.relayAssumedUntil} {
		for k, v := range m {
			m[k] = v.Add(-d)
		}
	}
	cp.born = cp.born.Add(-d) // the stamps stay this process's own (a stamp from before the pool's birth reads as a cache file's)
	cp.pauseAcquireUntil = time.Time{}
}

func askOf(cp *credPool, key string) pathAsk {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if st := cp.pathAsks[key]; st != nil {
		return *st
	}
	return pathAsk{next: -1}
}

// Cookie mode, one call, both relays' seats benched by a path change: a
// connection that would park is handed ONE seat as an ask when an ask point is
// due; the relay's acceptance lifts the hold for everybody.
func TestBehindAPathChangeAParkedConnectionAsksTheRelay(t *testing.T) {
	cookieTestMode(t)
	cp, _ := askPool(t, true, false)
	losePath(t, cp, 0, 1)
	rewind(cp, time.Second) // one second behind the change: no ask point yet
	if addr, _, _, err := cp.get(0, false); err == nil {
		t.Fatalf("one second behind the path change conn 0 was seated on %q — the first ask point is %s", label(addr), tcpAskPoints[0])
	}
	if st := askOf(cp, relayA); st.next != 0 || !st.outUntil.IsZero() {
		t.Fatalf("the precondition: relay A's ask state untouched before its first point (%+v)", st)
	}
	rewind(cp, 2*time.Second) // three seconds behind it: the first point is due
	addr, creds, slot, err := cp.get(0, false)
	if err != nil {
		t.Fatalf("3 s behind the path change conn 0 parked (%v) — an ask of the relay was due", err)
	}
	if left := time.Until(func() time.Time { cp.mu.Lock(); defer cp.mu.Unlock(); return cp.clockLocked(slot, addr) }()); left < 100*time.Second {
		t.Fatalf("the precondition: the seat conn 0 got is still held by the clock (%s left)", left.Round(time.Second))
	}
	// One ask out for these seats: the next connection is not handed a second
	// one there. (It may ask the OTHER relay — its seats are another ask's.)
	addr1, creds1, slot1, err := cp.get(1, false)
	if err != nil || addr1 == addr {
		t.Fatalf("conn 1 got %q, %v — want the other relay's ask, never a second one on %q", label(addr1), err, label(addr))
	}
	if a, _, _, err := cp.get(2, false); err == nil {
		t.Fatalf("conn 2 was seated on %q with an ask out on both relays", label(a))
	}
	woke := cp.slotAvailableChannel()
	cp.noteAllocatedAt(slot, creds, addr, time.Now()) // the relay accepts conn 0's Allocate
	select {
	case <-woke:
	default:
		t.Fatal("the relay accepted the ask and the parked connections were not woken")
	}
	cp.mu.Lock()
	clock := cp.relayQuarantineUntilLocked(addr)
	other := cp.relayQuarantineUntilLocked(addr1)
	cp.mu.Unlock()
	if !clock.IsZero() {
		t.Fatalf("relay %q's clock still runs %s behind its acceptance", label(addr), time.Until(clock).Round(time.Second))
	}
	if other.IsZero() {
		t.Fatalf("relay %q's hold was lifted by relay %q's answer", label(addr1), label(addr))
	}
	for conn := 2; conn < 2+connsPerSlot-1; conn++ { // the other nine seats there, at once
		if a, _, _, err := cp.get(conn, false); err != nil || a != addr {
			t.Fatalf("conn %d behind the lifted hold: %q, %v — want a seat on %q", conn, label(a), err, label(addr))
		}
	}
	_, _ = creds1, slot1
}

// The relay refuses the ask: nothing is benched beyond what stands, the point
// is spent, the next ask waits for the next point.
func TestARefusedAskWaitsForTheNextPoint(t *testing.T) {
	cookieTestMode(t)
	cp, _ := askPool(t, true, false)
	losePath(t, cp, 0, 1)
	rewind(cp, 3*time.Second)
	addr, creds, slot, err := cp.get(0, false)
	if err != nil {
		t.Fatalf("the precondition: an ask at 3 s (%v)", err)
	}
	cd := cp.markSaturated(slot, creds, addr) // 486: the relay has not let go
	cp.release(slot, creds, addr)
	if cd < 100*time.Second || cd > tcpLostPathHold {
		t.Fatalf("a refused ask left a bench of %s — want what stood: the hold's rest (about %s)", cd.Round(time.Second), (tcpLostPathHold - 3*time.Second).Round(time.Second))
	}
	if st := askOf(cp, addr); st.next != 1 || !st.outUntil.IsZero() || st.lifted {
		t.Fatalf("behind the refusal: %+v — want the first point spent, no ask out", st)
	}
	for conn := 2; conn < 5; conn++ {
		if a, _, _, err := cp.get(conn, false); err == nil && a == addr {
			t.Fatalf("conn %d was handed %q again 3 s behind the change — the next point is %s", conn, label(a), tcpAskPoints[1])
		}
	}
	rewind(cp, 8*time.Second) // eleven seconds behind the change
	found := false
	for conn := 5; conn < 8 && !found; conn++ {
		a, _, _, err := cp.get(conn, false)
		found = err == nil && a == addr
	}
	if !found {
		t.Fatalf("11 s behind the change nobody was handed the second ask on %q", label(addr))
	}
}

// The relay lets SOME of the old connections go: an ask is accepted, the hold
// lifted, and a later Allocate there is refused. The hold goes back to its own
// end — not fifteen seconds, not eleven minutes — and the asks go on.
func TestARefusalBehindALiftedHoldPutsTheHoldBack(t *testing.T) {
	cookieTestMode(t)
	cp, _ := askPool(t, true, false)
	losePath(t, cp, 0, 1)
	rewind(cp, 3*time.Second)
	addr, creds, slot, err := cp.get(0, false)
	if err != nil {
		t.Fatal(err)
	}
	cp.noteAllocatedAt(slot, creds, addr, time.Now())
	a2, c2, s2, err := cp.get(4, false)
	if err != nil || a2 != addr {
		t.Fatalf("the precondition: a seat on %q behind the lifted hold (%q, %v)", label(addr), label(a2), err)
	}
	cd := cp.markSaturated(s2, c2, a2) // …refused: three of the ten are still held
	cp.release(s2, c2, a2)
	if cd < 100*time.Second || cd > tcpLostPathHold {
		t.Fatalf("a refusal behind a lifted hold benched for %s — want the hold's own rest (about %s)", cd.Round(time.Second), (tcpLostPathHold - 3*time.Second).Round(time.Second))
	}
	cp.mu.Lock()
	clock := cp.relayQuarantineUntilLocked(addr)
	cp.mu.Unlock()
	if left := time.Until(clock); left < 100*time.Second || left > tcpLostPathHold {
		t.Fatalf("the relay's clock behind that refusal: %s — want the hold's rest (a refilled slot must wait it too)", left.Round(time.Second))
	}
	if st := askOf(cp, addr); st.lifted || st.next != 1 {
		t.Fatalf("behind that refusal: %+v — want the hold standing again, the next ask at the second point", st)
	}
}

// Neither answer: the ask's claim runs out and the SAME point is due again.
func TestAnAskWithNoAnswerLeavesItsPointDue(t *testing.T) {
	cookieTestMode(t)
	cp, _ := askPool(t, true, false)
	losePath(t, cp, 0)
	rewind(cp, 3*time.Second)
	// slot 1 is empty: keep the minter from making a reserve of it.
	cp.mu.Lock()
	cp.pool[1].cooldownUntil = time.Now().Add(time.Hour)
	cp.mu.Unlock()
	addr, creds, slot, err := cp.get(0, false)
	if err != nil || addr != relayA {
		t.Fatalf("the precondition: an ask on relay A at 3 s (%q, %v)", label(addr), err)
	}
	cp.release(slot, creds, addr) // its dial failed: no acceptance, no refusal
	if _, _, _, err := cp.get(1, false); err == nil {
		t.Fatal("a second ask was handed inside the first one's claim")
	}
	cp.mu.Lock()
	wakeAt, claim := cp.healthWakeAt, cp.pathAsks[relayA].outUntil
	cp.mu.Unlock()
	if wakeAt.IsZero() || wakeAt.After(claim.Add(50*time.Millisecond)) {
		t.Fatalf("a connection parked behind an ask's claim has its wake at %v — want the claim's end (%s)", wakeAt, tcpAskClaim)
	}
	rewind(cp, tcpAskClaim+time.Second)
	if a, _, _, err := cp.get(1, false); err != nil || a != relayA {
		t.Fatalf("behind the claim's end conn 1 got %q, %v — want the ask on relay A, the same point", label(a), err)
	}
	if st := askOf(cp, relayA); st.next != 0 {
		t.Fatalf("the point was spent with no answer from the relay (next=%d)", st.next)
	}
}

// What an ask is NOT.
func TestWhereNoAskIsMade(t *testing.T) {
	t.Run("an Allocate begun before the path change lifts nothing", func(t *testing.T) {
		cookieTestMode(t)
		cp, _ := askPool(t, true, false)
		begun := time.Now()
		time.Sleep(2 * time.Millisecond)
		losePath(t, cp, 0, 1)
		rewind(cp, 3*time.Second)
		_, creds, slot, err := cp.get(0, false)
		if err != nil {
			t.Fatal(err)
		}
		cp.noteAllocatedAt(slot, creds, relayA, begun.Add(-3*time.Second)) // an old session's late answer
		if st := askOf(cp, relayA); st.lifted {
			t.Fatal("an Allocate that began before the path change lifted its hold")
		}
	})
	t.Run("a pool with another seat to hand out does not ask", func(t *testing.T) {
		cookieTestMode(t)
		cp, _ := askPool(t, true, false)
		losePath(t, cp, 0) // relay B's slot is empty: the minter fills it
		rewind(cp, 3*time.Second)
		addr, _, _, err := cp.get(0, false)
		if err != nil || addr != relayB {
			t.Fatalf("conn 0 got %q, %v — want the free relay's seat", label(addr), err)
		}
		if st := askOf(cp, relayA); !st.outUntil.IsZero() {
			t.Fatal("an ask was taken on relay A with relay B's seats free")
		}
	})
	t.Run("not inside the pause behind a path event", func(t *testing.T) {
		cookieTestMode(t)
		cp, _ := askPool(t, true, false)
		losePath(t, cp, 0, 1)
		rewind(cp, 3*time.Second)
		cp.mu.Lock()
		cp.pauseAcquireUntil = time.Now().Add(time.Minute) // a cascade's pause
		cp.mu.Unlock()
		if a, _, _, err := cp.get(0, false); err == nil {
			t.Fatalf("conn 0 was seated on %q inside the pause behind a path event", label(a))
		}
		if st := askOf(cp, relayA); !st.outUntil.IsZero() {
			t.Fatal("an ask was taken inside the pause")
		}
	})
	t.Run("not on a seat barred by more than the hold", func(t *testing.T) {
		cookieTestMode(t)
		cp, _ := askPool(t, true, false)
		losePath(t, cp, 0, 1)
		rewind(cp, 3*time.Second)
		cp.mu.Lock()
		if cp.relayBenchUntil == nil {
			cp.relayBenchUntil = map[string]time.Time{}
		}
		for r := range cp.relayUsedAt {
			cp.relayBenchUntil[r] = time.Now().Add(vkSaturationCooldown) // a real 486's cooldown on each relay
		}
		for i := range cp.pool {
			cp.applyRelayQuarantineLocked(i)
		}
		cp.mu.Unlock()
		for conn := 0; conn < 3; conn++ {
			if a, _, _, err := cp.get(conn, false); err == nil {
				t.Fatalf("conn %d was handed %q under a real refusal's cooldown", conn, label(a))
			}
		}
	})
	t.Run("not while the old sessions' leases are still out", func(t *testing.T) {
		cookieTestMode(t)
		cp, _ := askPool(t, true, true)
		seatTen(t, cp, 0, relayA, "still-out") // ten leases out, none given back yet
		cp.MarkInUseSlotsForPathChange()
		cp.mu.Lock()
		cp.pool[1].cooldownUntil = time.Now().Add(time.Hour)
		cp.mu.Unlock()
		rewind(cp, 3*time.Second)
		if a, _, _, err := cp.get(0, false); err == nil {
			t.Fatalf("conn 0 was handed %q as an eleventh lease on a full credential", label(a))
		}
		if st := askOf(cp, relayA); !st.outUntil.IsZero() {
			t.Fatal("an ask was taken with no room on the credential")
		}
	})
	t.Run("not of a relay marked unreachable", func(t *testing.T) {
		cookieTestMode(t)
		cp, _ := askPool(t, true, false)
		losePath(t, cp, 0, 1)
		rewind(cp, 3*time.Second)
		// Marked long ago: a re-try of each is DUE, so the slots still "have a
		// relay" — and the re-try is the relay health's own to hand out, under
		// its own claim, never an ask's.
		cp.mu.Lock()
		cp.health.markLocked(cp.health.record(relayA), time.Now().Add(-time.Hour))
		cp.health.markLocked(cp.health.record(relayB), time.Now().Add(-time.Hour))
		has := cp.hasRelayLocked(0) && cp.hasRelayLocked(1)
		cp.mu.Unlock()
		if !has {
			t.Fatal("the precondition: with a re-try due the slots still have a relay to dial")
		}
		for conn := 0; conn < 2; conn++ {
			a, c, sl, err := cp.get(conn, false) // the health's own re-try may be handed out; that is not an ask
			if err == nil {
				cp.release(sl, c, a)
			}
		}
		if a, b := askOf(cp, relayA), askOf(cp, relayB); !a.outUntil.IsZero() || !b.outUntil.IsZero() {
			t.Fatal("an ask was taken on a relay marked unreachable")
		}
	})
	t.Run("not for a hand-out that has no session", func(t *testing.T) {
		cookieTestMode(t)
		cp, _ := askPool(t, true, false)
		losePath(t, cp, 0, 1)
		rewind(cp, 3*time.Second)
		if a, _, _, err := cp.get(-1, false); err == nil {
			t.Fatalf("a hand-out for no connection was given %q as an ask", label(a))
		}
		if a, b := askOf(cp, relayA), askOf(cp, relayB); !a.outUntil.IsZero() || !b.outUntil.IsZero() {
			t.Fatal("an ask's claim was taken by a hand-out that has no session")
		}
	})
	t.Run("a hold that has run out by itself is not lifted: nobody is woken", func(t *testing.T) {
		cookieTestMode(t)
		cp, _ := askPool(t, true, false)
		losePath(t, cp, 0, 1)
		rewind(cp, tcpLostPathHold+time.Second)
		addr, creds, slot, err := cp.get(0, false)
		if err != nil {
			t.Fatalf("the precondition: behind the hold's end a seat is an ordinary hand-out's (%v)", err)
		}
		woke := cp.slotAvailableChannel()
		cp.noteAllocatedAt(slot, creds, addr, time.Now())
		select {
		case <-woke:
			t.Fatal("an acceptance behind a hold that had already run out woke the pool as a lift does")
		default:
		}
	})
	t.Run("not over UDP", func(t *testing.T) {
		cookieTestMode(t)
		cp, _ := askPool(t, false, false)
		losePath(t, cp, 0, 1)
		cp.mu.Lock()
		n := len(cp.pathAsks)
		cp.pauseAcquireUntil = time.Time{}
		cp.mu.Unlock()
		if n != 0 {
			t.Fatalf("%d ask states over a UDP relay leg — nothing tells the relay there", n)
		}
	})
}

// A parked connection is woken at the next ask point.
func TestAParkedConnectionIsWokenAtTheNextAskPoint(t *testing.T) {
	cookieTestMode(t)
	cp, _ := askPool(t, true, false)
	losePath(t, cp, 0, 1)
	rewind(cp, time.Second)
	if _, _, _, err := cp.get(0, false); err == nil {
		t.Fatal("the precondition: a park one second behind the change")
	}
	cp.mu.Lock()
	wakeAt, due := cp.healthWakeAt, cp.pathAsks[relayA].event.Add(tcpAskPoints[0])
	cp.mu.Unlock()
	if d := wakeAt.Sub(due); wakeAt.IsZero() || d < -50*time.Millisecond || d > 50*time.Millisecond {
		t.Fatalf("the pool's wake is at %v — want the first ask point, %s behind the change (off by %s)", wakeAt, tcpAskPoints[0], d)
	}
}

// Not cookie mode: the seats are one credential's on one relay. With no mint
// to be had, its slot is asked about; the acceptance lifts THAT credential's
// mark and no other's.
func TestOutsideCookieModeTheAskIsTheCredentials(t *testing.T) {
	cp, mints := askPool(t, true, true) // the minter is down: nothing else to hand out
	losePath(t, cp, 0, 1)
	rewind(cp, 3*time.Second)
	addr, creds, slot, err := cp.get(0, false)
	if err != nil {
		t.Fatalf("3 s behind the path change, the minter down: conn 0 parked (%v) — an ask was due", err)
	}
	if mints.Load() == 0 {
		t.Fatal("the precondition: the hand-out tried its mint before it asked")
	}
	other := 1 - slot
	cp.noteAllocatedAt(slot, creds, addr, time.Now())
	if left := markLeft(cp, slot, addr); left > 0 {
		t.Fatalf("slot %d's mark stands %s behind the relay's acceptance", slot, left.Round(time.Second))
	}
	if left := markLeft(cp, other, []string{relayA, relayB}[other%2]); left < 100*time.Second {
		t.Fatalf("the OTHER credential's mark was lifted too (%s left)", left.Round(time.Second))
	}
}

// The ask is handOut's last word and runs before the wake for an unseated
// hand-out is armed: pinned by the order of the two defers.
func TestTheAskRunsBeforeTheUnseatedWakeIsArmed(t *testing.T) {
	body := goFuncBody(t, "creds.go", "func (cp *credPool) handOut(")
	wake := strings.Index(body, "defer func() { cp.wakeUnseatedAtNextEnd(connIdx, asked, parked) }()")
	ask := strings.Index(body, "cp.askBehindPark(connIdx, seatAddr, seatCreds, seatSlot, seatHand, parked)")
	if wake < 0 || ask < 0 || ask < wake {
		t.Fatalf("handOut: the wake's defer at %d, the ask's at %d — the ask's must be registered behind the wake's (it then runs first)", wake, ask)
	}
	if n := strings.Count(body, "defer "); n != 2 {
		t.Fatalf("handOut has %d defers, want the two", n)
	}
}

// An ask's refusal that says nothing of the OLD seats — it fell inside the
// relay's second behind a seat this side gave back — ends the ask's claim and
// spends no point: the next hand-out that parks asks again. Seen on a stand:
// left standing, the claim kept everyone out for its twenty seconds and the
// ten-second point was asked at the twenty-second.
func TestARefusalInsideTheRelaysSecondEndsTheAskAndSpendsNoPoint(t *testing.T) {
	cp, _ := askPool(t, true, true) // not cookie mode, the minter down: the ask is on the old credential itself
	losePath(t, cp, 0, 1)
	rewind(cp, 3*time.Second)
	addr, creds, slot, err := cp.get(0, false)
	if err != nil {
		t.Fatalf("the precondition: an ask 3 s behind the change (%v)", err)
	}
	key := creds.Username + "@" + addr
	cp.mu.Lock()
	if cp.gaveBackAt == nil {
		cp.gaveBackAt = map[leaseKey]time.Time{}
	}
	cp.gaveBackAt[leaseKeyOf(slot, creds)] = time.Now() // a seat of this credential was given back a moment ago
	_, second := cp.relaysSecondLocked(slot, creds, time.Now())
	cp.mu.Unlock()
	if !second {
		t.Fatal("the precondition: a 486 now reads as the relay's second")
	}
	if cd := cp.markSaturated(slot, creds, addr); cd != 0 {
		t.Fatalf("the precondition: the relay's second benches nothing (%s)", cd)
	}
	cp.release(slot, creds, addr)
	if st := askOf(cp, key); !st.outUntil.IsZero() || st.next != 0 {
		t.Fatalf("behind a refusal inside the relay's second: %+v — want the claim ended and the first point still due", st)
	}
}

// The first ask waits for the old sessions' END, not only for the path event:
// the relay's second runs from the close.
func TestTheAskWaitsOutTheRelaysSecondBehindTheOldSessionsEnd(t *testing.T) {
	cookieTestMode(t)
	cp, _ := askPool(t, true, false)
	losePath(t, cp, 0, 1)
	rewind(cp, 3*time.Second) // three seconds behind the event…
	cp.mu.Lock()
	for r := range cp.relayUsedAt {
		cp.relayUsedAt[r] = time.Now().Add(-500 * time.Millisecond) // …but the old sessions ended half a second ago
	}
	for i := range cp.pool {
		cp.applyRelayQuarantineLocked(i)
	}
	cp.mu.Unlock()
	if a, _, _, err := cp.get(0, false); err == nil {
		t.Fatalf("conn 0 was handed %q as an ask half a second behind the old sessions' end — the relay holds a closed seat a second more", label(a))
	}
	cp.mu.Lock()
	wakeAt := cp.healthWakeAt
	cp.mu.Unlock()
	if in := time.Until(wakeAt); wakeAt.IsZero() || in < 400*time.Millisecond || in > 900*time.Millisecond {
		t.Fatalf("the wake for that ask is %s away — want the rest of %s behind the old sessions' end (about 0.7 s)", in.Round(10*time.Millisecond), seatCoolFor)
	}
	cp.mu.Lock()
	for r := range cp.relayUsedAt {
		cp.relayUsedAt[r] = time.Now().Add(-seatCoolFor - 100*time.Millisecond)
	}
	for i := range cp.pool {
		cp.applyRelayQuarantineLocked(i)
	}
	cp.mu.Unlock()
	if _, _, _, err := cp.get(0, false); err != nil {
		t.Fatalf("%s behind the old sessions' end conn 0 parked (%v) — the ask was due", seatCoolFor+100*time.Millisecond, err)
	}
}
