package proxy

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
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
		cp.noteAllocatedAt(s, held[s], relays[s%2], time.Now(), 0) // before the change: a seat was held there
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
		back(&st.outUntil)
		back(&st.closed)
		back(&st.refused)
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
	for _, m := range []map[string]time.Time{cp.relayUsedAt, cp.relayBenchUntil, cp.relayAssumedUntil, cp.quotaUntil} {
		for k, v := range m {
			m[k] = v.Add(-d)
		}
	}
	back(&cp.health.pathChangedAt) // an Allocate is judged against it
	cp.born = cp.born.Add(-d)      // the stamps stay this process's own (a stamp from before the pool's birth reads as a cache file's)
	cp.pauseAcquireUntil = time.Time{}
	if at := cp.healthWakeAt.Add(-d); cp.healthTimer != nil && cp.healthTimer.Stop() { // the pool's wake: given by then, or that much nearer
		cp.healthTimer, cp.healthWakeAt = nil, time.Time{}
		if time.Now().Before(at) {
			cp.armHealthWakeLocked(at)
		}
	}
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
// due. The relay's acceptance does not open the hold to everybody — the relay
// lets the old connections go one by one, and nine connections dialling behind
// one free seat drew nine refusals: it makes the NEXT ask due at once. One
// seat at a time, each acceptance releasing the next, the hold standing.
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
	clockLeft := func(relay string) time.Duration {
		cp.mu.Lock()
		defer cp.mu.Unlock()
		return time.Until(cp.relayQuarantineUntilLocked(relay))
	}
	if left := clockLeft(addr); left < 100*time.Second {
		t.Fatalf("the precondition: the seat conn 0 got is held by the relay's clock (%s left)", left.Round(time.Second))
	}
	// One ask out for these seats: the next connection is not handed a second
	// one there. (It may ask the OTHER relay — its seats are another ask's.)
	addr1, _, _, err := cp.get(1, false)
	if err != nil || addr1 == addr {
		t.Fatalf("conn 1 got %q, %v — want the other relay's ask, never a second one on %q", label(addr1), err, label(addr))
	}
	if a, _, _, err := cp.get(2, false); err == nil {
		t.Fatalf("conn 2 was seated on %q with an ask out on both relays", label(a))
	}
	// The relay accepts: the parked are woken, the hold STANDS, and the next
	// seat there is asked for at once — by one connection.
	next := 2
	for seat := 1; seat < connsPerSlot; seat++ {
		woke := cp.slotAvailableChannel()
		cp.noteAllocatedAt(slot, creds, addr, time.Now(), 0)
		select {
		case <-woke:
		default:
			t.Fatalf("seat %d on %q accepted and the parked connections were not woken", seat, label(addr))
		}
		if left := clockLeft(addr); left < 100*time.Second {
			t.Fatalf("seat %d accepted and the hold on %q was opened to everybody (%s left) — one seat at a time", seat, label(addr), left.Round(time.Second))
		}
		a, c, sl, err := cp.get(next, false)
		if err != nil || a != addr {
			t.Fatalf("behind accepted seat %d conn %d got %q, %v — want the next seat on %q at once, no point waited for", seat, next, label(a), err, label(addr))
		}
		if b, _, _, err := cp.get(next+1, false); err == nil && b == addr {
			t.Fatalf("behind accepted seat %d TWO connections were handed %q at once", seat, label(addr))
		}
		creds, slot = c, sl
		next++
	}
	cp.noteAllocatedAt(slot, creds, addr, time.Now(), 0) // the tenth
	if a, _, _, err := cp.get(next, false); err == nil && a == addr {
		t.Fatalf("an eleventh seat was handed on %q", label(addr))
	}
	if st := askOf(cp, addr1); st.open {
		t.Fatalf("relay %q's state was opened by relay %q's answers", label(addr1), label(addr))
	}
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
	if st := askOf(cp, addr); st.next != 1 || !st.outUntil.IsZero() || st.open {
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

// The relay lets SOME of the old connections go: an ask is accepted, the next
// one is asked at once — and refused. The state is no longer open: the ask
// after that waits for the next point, and nothing was benched meanwhile.
func TestARefusalClosesWhatAnAcceptanceOpened(t *testing.T) {
	cookieTestMode(t)
	cp, _ := askPool(t, true, false)
	losePath(t, cp, 0)
	cp.mu.Lock()
	cp.pool[1].cooldownUntil = time.Now().Add(time.Hour) // one relay: nothing else to hand out
	cp.mu.Unlock()
	rewind(cp, 3*time.Second)
	addr, creds, slot, err := cp.get(0, false)
	if err != nil {
		t.Fatal(err)
	}
	cp.noteAllocatedAt(slot, creds, addr, time.Now(), 0)
	if st := askOf(cp, addr); !st.open {
		t.Fatal("the precondition: an accepted ask opens the next one")
	}
	a2, c2, s2, err := cp.get(4, false)
	if err != nil || a2 != addr {
		t.Fatalf("the precondition: the next seat on %q asked for at once (%q, %v)", label(addr), label(a2), err)
	}
	cd := cp.markSaturated(s2, c2, a2) // …refused: the others are still held
	cp.release(s2, c2, a2)
	if cd < 100*time.Second || cd > tcpLostPathHold {
		t.Fatalf("that refusal left a bench of %s — want what stood: the hold's rest (about %s)", cd.Round(time.Second), (tcpLostPathHold - 3*time.Second).Round(time.Second))
	}
	if st := askOf(cp, addr); st.open || st.next != 1 || !st.outUntil.IsZero() {
		t.Fatalf("behind that refusal: %+v — want the state closed, the first point spent, no ask out", st)
	}
	if a, _, _, err := cp.get(5, false); err == nil {
		t.Fatalf("conn 5 was handed %q right behind the refusal — the next point is %s", label(a), tcpAskPoints[1])
	}
	rewind(cp, 8*time.Second) // eleven seconds behind the change: the second point
	if a, _, _, err := cp.get(5, false); err != nil || a != addr {
		t.Fatalf("11 s behind the change conn 5 got %q, %v — want the ask at the second point", label(a), err)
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
	t.Run("an Allocate begun before the path change opens nothing", func(t *testing.T) {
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
		cp.noteAllocatedAt(slot, creds, relayA, begun.Add(-3*time.Second), 0) // an old session's late answer
		if st := askOf(cp, relayA); st.open {
			t.Fatal("an Allocate that began before the path change opened the next ask")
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
	t.Run("an acceptance behind a hold that has run out is no news: nobody is woken", func(t *testing.T) {
		cookieTestMode(t)
		cp, _ := askPool(t, true, false)
		losePath(t, cp, 0, 1)
		rewind(cp, tcpLostPathHold+time.Second)
		addr, creds, slot, err := cp.get(0, false)
		if err != nil {
			t.Fatalf("the precondition: behind the hold's end a seat is an ordinary hand-out's (%v)", err)
		}
		woke := cp.slotAvailableChannel()
		cp.noteAllocatedAt(slot, creds, addr, time.Now(), 0)
		select {
		case <-woke:
			t.Fatal("an acceptance behind a hold that had already run out woke the pool")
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
// to be had, its slot is asked about; the acceptance opens THAT credential's
// next ask and no other's, and its mark stands.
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
	otherRelay := []string{relayA, relayB}[other%2]
	cp.mu.Lock()
	otherKey := cp.seatsKeyLocked(other, cp.pool[other].creds.Username, otherRelay)
	cp.mu.Unlock()
	cp.noteAllocatedAt(slot, creds, addr, time.Now(), 0)
	if left := markLeft(cp, slot, addr); left < 100*time.Second {
		t.Fatalf("slot %d's mark was dropped by one acceptance (%s left) — one seat at a time", slot, left.Round(time.Second))
	}
	if st := askOf(cp, creds.Username+"@"+addr); !st.open {
		t.Fatal("the credential's own state is not open behind its acceptance")
	}
	if st := askOf(cp, otherKey); st.open || st.next != 0 {
		t.Fatalf("the OTHER credential's ask state was touched: %+v", st)
	}
}

// The ask is handOut's last word and runs before the wake for an unseated
// hand-out is armed: pinned by the order of the defers. Both ends of an
// unseated hand-out — the wake, and the end of the connection's run of silent
// relays (credpool_relay.go, endSilentRunUnseated) — are registered ahead of
// the ask's, so they run behind it and see what it made of the park.
func TestTheAskRunsBeforeTheUnseatedWakeIsArmed(t *testing.T) {
	body := goFuncBody(t, "creds.go", "func (cp *credPool) handOut(")
	run := strings.Index(body, "defer func() { cp.endSilentRunUnseated(connIdx, runSeen, parked) }()")
	wake := strings.Index(body, "defer func() { cp.wakeUnseatedAtNextEnd(connIdx, asked, parked) }()")
	ask := strings.Index(body, "cp.askBehindPark(connIdx, seatAddr, seatCreds, seatSlot, seatHand, parked)")
	if wake < 0 || ask < 0 || ask < wake {
		t.Fatalf("handOut: the wake's defer at %d, the ask's at %d — the ask's must be registered behind the wake's (it then runs first)", wake, ask)
	}
	if run < 0 || ask < run {
		t.Fatalf("handOut: the run's end at %d, the ask's defer at %d — the ask's must be registered behind it", run, ask)
	}
	if n := strings.Count(body, "defer "); n != 3 {
		t.Fatalf("handOut has %d defers, want the three", n)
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
	_, second := cp.relaysSecondLocked(slot, creds, cp.dialNowLocked(slot), time.Now())
	cp.mu.Unlock()
	if !second {
		t.Fatal("the precondition: a 486 now reads as the relay's second")
	}
	if cd := cp.markSaturated(slot, creds, addr); cd != 0 {
		t.Fatalf("the precondition: the relay's second benches nothing (%s)", cd)
	}
	cp.release(slot, creds, addr)
	st := askOf(cp, key)
	if left := time.Until(st.outUntil); st.next != 0 || left <= 0 || left > seatLagGrace+100*time.Millisecond {
		t.Fatalf("behind a refusal inside the relay's second: next=%d, the claim %s more — want the first point still due and the claim cut to the relay's second (within %s), not its twenty seconds and not zero", st.next, left.Round(10*time.Millisecond), seatLagGrace)
	}
	if a, _, _, err := cp.get(1, false); err == nil && a == addr { // the OTHER relay's ask is its own
		t.Fatal("a second ask was handed on the same seats inside the relay's second — it would draw the same refusal")
	}
	// …and the parked, who were to be woken at the claim's end, are woken when
	// the relay's second is over.
	cp.mu.Lock()
	wakeAt := cp.healthWakeAt
	cp.mu.Unlock()
	if in := time.Until(wakeAt); wakeAt.IsZero() || in <= 0 || in > seatLagGrace+100*time.Millisecond {
		t.Fatalf("behind that refusal the pool's wake is %s away — want the end of the relay's second (within %s)", in.Round(10*time.Millisecond), seatLagGrace)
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
	for _, st := range cp.pathAsks {
		st.closed = time.Now().Add(-500 * time.Millisecond) // …but the old sessions' closes reached the relay half a second ago
	}
	cp.mu.Unlock()
	if a, _, _, err := cp.get(0, false); err == nil {
		t.Fatalf("conn 0 was handed %q as an ask half a second behind the old sessions' close — the relay holds a closed seat a second more", label(a))
	}
	cp.mu.Lock()
	wakeAt := cp.healthWakeAt
	cp.mu.Unlock()
	if in := time.Until(wakeAt); wakeAt.IsZero() || in < 400*time.Millisecond || in > 900*time.Millisecond {
		t.Fatalf("the wake for that ask is %s away — want the rest of %s behind the old sessions' end (about 0.7 s)", in.Round(10*time.Millisecond), seatCoolFor)
	}
	cp.mu.Lock()
	for _, st := range cp.pathAsks {
		st.closed = time.Now().Add(-seatCoolFor - 100*time.Millisecond)
	}
	cp.mu.Unlock()
	if _, _, _, err := cp.get(0, false); err != nil {
		t.Fatalf("%s behind the old sessions' end conn 0 parked (%v) — the ask was due", seatCoolFor+100*time.Millisecond, err)
	}
}

// The waiter's look and the hand-out give ONE answer: a seat that handOut
// would hand as an ask is a seat for lookForWaiterOn too — and a look takes no
// claim. The bootstrap of conn 0 runs alone: an ask it does not see is an ask
// nobody makes. With relay A refusing, relay B's seats free and no mint to be
// had, B was not dialled once in 120 s.
func TestTheWaitersLookSeesAnAskThatIsDue(t *testing.T) {
	t.Run("the look", func(t *testing.T) {
		cookieTestMode(t)
		cp, _ := askPool(t, true, true)
		losePath(t, cp, 0, 1)
		rewind(cp, time.Second)
		if on, _ := cp.lookForWaiterOn(0); on != "" {
			t.Fatalf("one second behind the change the look names a seat on %q", label(on))
		}
		rewind(cp, 2*time.Second)
		on, _ := cp.lookForWaiterOn(0)
		if on == "" {
			t.Fatal("3 s behind the change an ask is due and the waiter's look names no seat — the hand-out would hand one")
		}
		if a, b := askOf(cp, relayA), askOf(cp, relayB); !a.outUntil.IsZero() || !b.outUntil.IsZero() {
			t.Fatal("a look took an ask's claim")
		}
		if addr, _, _, err := cp.get(0, false); err != nil || addr != on {
			t.Fatalf("the hand-out behind that look: %q, %v — want the seat the look named (%q)", label(addr), err, label(on))
		}
	})
	t.Run("the bootstrap: relay A refuses, relay B is asked at once", func(t *testing.T) {
		cookieTestMode(t)
		cp, _ := askPool(t, true, true) // no mint to be had
		losePath(t, cp, 0, 1)
		rewind(cp, time.Second) // the bootstrap starts one second behind the change: its first attempt parks, the first ask point wakes it
		ctx, cancel := context.WithCancel(context.Background())
		var mu sync.Mutex
		var dialled []string
		seen, done := bootstrapUnderTest(cp, ctx, func(p *Proxy) error {
			start := time.Now()
			addr, creds, slot, _, err := p.resolveTURNAddr(context.Background(), 0, false)
			if err != nil {
				return err
			}
			mu.Lock()
			dialled = append(dialled, label(addr))
			mu.Unlock()
			if addr == relayA { // A has not let the old seats go
				p.credPool.markSaturated(slot, creds, addr)
				p.credPool.release(slot, creds, addr)
				return errors.New("TURN allocate: Allocate error response (error 486: Allocation Quota Reached)")
			}
			p.credPool.noteAllocatedAt(slot, creds, addr, start, 0) // B has
			return nil
		})
		var got []string
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			mu.Lock()
			got = append([]string(nil), dialled...)
			mu.Unlock()
			if len(got) > 0 && got[len(got)-1] == "B" {
				break
			}
		}
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("the bootstrap did not return after its context ended")
		}
		if len(got) == 0 || got[len(got)-1] != "B" {
			t.Fatalf("dialled %v in 5 s (%d attempts) — relay B's seats are free and the bootstrap never asked it", got, len(seen()))
		}
	})
}

// A success that is OLDER than a refusal opens nothing: two answers about the
// same seats are ordered by when their Allocates began. An ask whose answer is
// slow loses its claim; the next ask is refused; then the slow one's
// acceptance arrives — it took the last free seat itself, and the state stays
// closed.
func TestAnAllocateBegunBeforeARefusalOpensNothing(t *testing.T) {
	cookieTestMode(t)
	cp, _ := askPool(t, true, false)
	losePath(t, cp, 0)
	cp.mu.Lock()
	cp.pool[1].cooldownUntil = time.Now().Add(time.Hour)
	cp.mu.Unlock()
	rewind(cp, 3*time.Second)
	a1, c1, s1, err := cp.get(0, false)
	if err != nil {
		t.Fatal(err)
	}
	begun1 := time.Now() // …its answer will be slow
	rewind(cp, tcpAskClaim+time.Second)
	begun1 = begun1.Add(-tcpAskClaim - time.Second)
	a2, c2, s2, err := cp.get(1, false) // the claim ran out: the same ask again
	if err != nil || a2 != a1 {
		t.Fatalf("the precondition: a second ask on %q behind the first one's claim (%q, %v)", label(a1), label(a2), err)
	}
	cp.markSaturated(s2, c2, a2) // the second one's 486 is heard first
	cp.release(s2, c2, a2)
	if st := askOf(cp, a1); st.open || st.refused.IsZero() {
		t.Fatalf("the precondition: the refusal is on record (%+v)", st)
	}
	woke := cp.slotAvailableChannel()
	cp.noteAllocatedAt(s1, c1, a1, begun1, 0) // the first one's acceptance arrives now
	if st := askOf(cp, a1); st.open {
		t.Fatal("an Allocate that began BEFORE the refusal opened the next ask — it took the last free seat itself")
	}
	select {
	case <-woke:
		t.Fatal("…and woke the parked connections")
	default:
	}
}

// An ask begun before a NEWER path change proves nothing: its relay answered
// on a network that is gone (the relay health refuses such an answer too).
func TestAnAskBegunBeforeANewerPathChangeOpensNothing(t *testing.T) {
	cookieTestMode(t)
	cp, _ := askPool(t, true, false)
	losePath(t, cp, 0, 1)
	rewind(cp, 3*time.Second)
	addr, creds, slot, err := cp.get(0, false)
	if err != nil {
		t.Fatal(err)
	}
	begun := time.Now()
	time.Sleep(2 * time.Millisecond)
	cp.MarkInUseSlotsForPathChange() // the network changes again; the benched slots are passed over
	woke := cp.slotAvailableChannel()
	cp.noteAllocatedAt(slot, creds, addr, begun, 0) // the previous network's answer
	if st := askOf(cp, addr); st.open {
		t.Fatal("an Allocate begun before the newer path change opened the next ask")
	}
	select {
	case <-woke:
		t.Fatal("…and woke the parked connections")
	default:
	}
}

// A refusal moves the next ask's moment — and the pool's wake with it: armed
// for the claim's end (twenty seconds), the wake slept through the ten-second
// point.
func TestARefusedAskReArmsTheWakeForTheNextPoint(t *testing.T) {
	cookieTestMode(t)
	cp, _ := askPool(t, true, false)
	losePath(t, cp, 0, 1)
	rewind(cp, 3*time.Second)
	a0, c0, s0, err0 := cp.get(0, false)
	a1, c1, s1, err1 := cp.get(1, false)
	if err0 != nil || err1 != nil || a0 == a1 {
		t.Fatalf("the precondition: an ask on each relay (%q %v, %q %v)", label(a0), err0, label(a1), err1)
	}
	if _, _, _, err := cp.get(2, false); err == nil {
		t.Fatal("the precondition: a third connection parks behind the two claims")
	}
	cp.mu.Lock()
	before := time.Until(cp.healthWakeAt)
	cp.mu.Unlock()
	if before < 15*time.Second {
		t.Fatalf("the precondition: the wake stands at the claims' end (%s away)", before.Round(time.Second))
	}
	cp.markSaturated(s0, c0, a0)
	cp.release(s0, c0, a0)
	cp.markSaturated(s1, c1, a1)
	cp.release(s1, c1, a1)
	cp.mu.Lock()
	after := time.Until(cp.healthWakeAt)
	cp.mu.Unlock()
	if after < 6*time.Second || after > 8*time.Second {
		t.Fatalf("behind both refusals the pool's wake is %s away — want the second ask point, 10 s behind the change (about 7 s from here)", after.Round(100*time.Millisecond))
	}
}

// The relay's second is waited ONCE: it runs from the allocation's close, and
// the lease's own end already comes that second later (seatcool.go). A close
// 1.3 s ago is behind it — the ask is due.
func TestTheRelaysSecondIsCountedFromTheCloseOnce(t *testing.T) {
	cookieTestMode(t)
	cp, _ := askPool(t, true, false)
	held := map[int]*TURNCreds{0: seatTen(t, cp, 0, relayA, "old-0"), 1: seatTen(t, cp, 1, relayB, "old-1")}
	relays := []string{relayA, relayB}
	for s, c := range held {
		cp.noteAllocatedAt(s, c, relays[s], time.Now(), 0)
	}
	time.Sleep(2 * time.Millisecond)
	cp.MarkInUseSlotsForPathChange()
	rewind(cp, 3*time.Second) // the path changed three seconds ago…
	closed := time.Now().Add(-seatCoolFor - 100*time.Millisecond)
	for s, c := range held {
		for i := 0; i < connsPerSlot; i++ {
			cp.releaseGivenBack(s, c, relays[s], closed) // …and the old sessions' closes reached the relay 1.3 s ago
		}
	}
	if a, b := askOf(cp, relayA), askOf(cp, relayB); !a.closed.Equal(closed.Round(0)) || !b.closed.Equal(closed.Round(0)) {
		t.Fatalf("the closes are not on the asks' record (%v, %v) — want the moment the allocations were given back", a.closed, b.closed)
	}
	if _, _, _, err := cp.get(0, false); err != nil {
		t.Fatalf("1.3 s behind the old sessions' close conn 0 parked (%v) — the relay's second is over, the ask was due", err)
	}
}

// A 486 is ordered by when its Allocate BEGAN, as an acceptance is: one that
// began before the latest path change is the old network's answer — an
// Allocate outlives its session's end — and says nothing of the seats now. It
// is counted, and changes nothing: heard BEFORE the new ask's acceptance it
// barred the next ask's opening (the acceptance began before "the latest refusal"); heard
// BEHIND it, it closed what the acceptance had opened.
func TestA486FromBeforeThePathChangeChangesNothing(t *testing.T) {
	setup := func(t *testing.T) (*credPool, string, *TURNCreds, int, time.Time) {
		cookieTestMode(t)
		cp, _ := askPool(t, true, false)
		old := time.Now() // an Allocate of the old network begins…
		time.Sleep(2 * time.Millisecond)
		losePath(t, cp, 0, 1) // …the path changes…
		rewind(cp, 3*time.Second)
		addr, creds, slot, err := cp.get(0, false) // …and the new network's ask goes out
		if err != nil {
			t.Fatalf("the precondition: an ask 3 s behind the change (%v)", err)
		}
		return cp, addr, creds, slot, old.Add(-3 * time.Second)
	}
	t.Run("heard before the new acceptance", func(t *testing.T) {
		cp, addr, creds, slot, old := setup(t)
		begun := time.Now()
		counted := func() int64 { cp.mu.Lock(); defer cp.mu.Unlock(); return int64(cp.quota.refusals) }
		refusals := counted()
		if cd := cp.markSaturatedAt(slot, creds, addr, old, 0); cd != 0 {
			t.Fatalf("the old network's 486 benched for %s", cd)
		}
		if got := counted(); got != refusals+1 {
			t.Fatalf("the old network's 486 is not counted (%d → %d)", refusals, got)
		}
		if st := askOf(cp, addr); st.next != 0 || st.outUntil.IsZero() || !st.refused.IsZero() {
			t.Fatalf("the old network's 486 changed the ask's state: %+v", st)
		}
		time.Sleep(2 * time.Millisecond)
		cp.noteAllocatedAt(slot, creds, addr, begun, 0)
		if st := askOf(cp, addr); !st.open {
			t.Fatal("the new ask's acceptance did not open the next ask behind the old network's 486")
		}
	})
	t.Run("heard behind the new acceptance", func(t *testing.T) {
		cp, addr, creds, slot, old := setup(t)
		cp.noteAllocatedAt(slot, creds, addr, time.Now(), 0)
		if st := askOf(cp, addr); !st.open {
			t.Fatal("the precondition: the accepted ask opened the next one")
		}
		cp.markSaturatedAt(slot, creds, addr, old, 0)
		if st := askOf(cp, addr); !st.open || st.next != 0 {
			t.Fatalf("the old network's 486 closed what the new acceptance had opened: %+v", st)
		}
	})
	// The refused arm: a 486 for an Allocate begun BEHIND the path change is
	// this network's, and acts as before; so does one whose caller names no
	// start.
	t.Run("this network's 486 acts", func(t *testing.T) {
		for _, named := range []bool{true, false} {
			cp, addr, creds, slot, _ := setup(t)
			start := time.Time{}
			if named {
				start = time.Now()
			}
			cp.markSaturatedAt(slot, creds, addr, start, 0)
			if st := askOf(cp, addr); st.next != 1 || st.refused.IsZero() {
				t.Fatalf("a 486 of this network (start named: %v) left the ask's state as it was: %+v", named, st)
			}
		}
	})
}

// A refusal behind an OPEN state closes it — and the wake for the next ask
// point is armed BEHIND that: armed before the state said so, the wake's own
// walk read the state as open ("due now, nothing to arm") and armed nothing.
func TestARefusalBehindAnAcceptanceArmsTheNextAsk(t *testing.T) {
	cookieTestMode(t)
	cp, _ := askPool(t, true, false)
	losePath(t, cp, 0) // one relay: nothing else arms a wake
	cp.mu.Lock()
	cp.pool[1].cooldownUntil = time.Now().Add(time.Hour)
	cp.mu.Unlock()
	rewind(cp, 3*time.Second)
	addr, creds, slot, err := cp.get(0, false)
	if err != nil {
		t.Fatal(err)
	}
	cp.noteAllocatedAt(slot, creds, addr, time.Now(), 0) // accepted: the next ask is due at once
	a2, c2, s2, err := cp.get(4, false)
	if err != nil || a2 != addr {
		t.Fatalf("the precondition: the next ask handed at once (%q, %v)", label(a2), err)
	}
	cp.mu.Lock()
	if cp.healthTimer != nil {
		cp.healthTimer.Stop()
	}
	cp.healthTimer, cp.healthWakeAt = nil, time.Time{} // no wake stands
	cp.mu.Unlock()
	time.Sleep(2 * time.Millisecond)
	cp.markSaturated(s2, c2, a2) // …refused
	cp.mu.Lock()
	wakeAt := cp.healthWakeAt
	cp.mu.Unlock()
	if in := time.Until(wakeAt); wakeAt.IsZero() || in < 6*time.Second || in > 8*time.Second {
		t.Fatalf("behind the refusal that closed the state the pool's wake is %s away (zero: none) — want the next ask point, 10 s behind the change (about 7 s from here)", in.Round(100*time.Millisecond))
	}
}

// "Is this 486 the old network's" and "act on it" are ONE step under the
// pool's lock. Judged in one critical section and handled in the next, a path
// change that came between the two made the old 486 the new path's: it was
// written into the ask the new change had just made. No detector sees that —
// every access is under the mutex — and no test can hold the window open, so
// the placement is pinned: the handler takes the lock once, asks the path
// change's moment behind it, and delegates to nothing that locks again.
func TestA486IsJudgedAndHandledUnderOneLock(t *testing.T) {
	at := goFuncBody(t, "creds.go", "func (cp *credPool) markSaturatedAt(")
	lock, judge := strings.Index(at, "cp.mu.Lock()"), strings.Index(at, "start.Before(cp.health.pathChangedAt)")
	if n := strings.Count(at, "cp.mu.Lock()"); n != 1 || lock < 0 {
		t.Fatalf("markSaturatedAt takes the pool's lock %d times, want once", n)
	}
	if judge < lock {
		t.Fatalf("markSaturatedAt: the path change's moment is asked at %d, the lock taken at %d — it must be asked under the lock the 486 is handled under", judge, lock)
	}
	if strings.Contains(at, "cp.markSaturated(") || strings.Contains(at, "cp.mu.Unlock()\n\tcp.mu.Lock()") {
		t.Fatal("markSaturatedAt hands the 486 on to a function that takes the lock anew — a path change fits between the two")
	}
	for _, step := range []string{"cp.holdsLocked(slot, creds)", "cp.relaysSecondLocked(slot, creds, addr, time.Now())", "cp.notLetGoYetLocked(slot, addr, now)", "cp.noteQuotaRefusalLocked(slot, time.Now())"} {
		if i := strings.Index(at, step); i < judge {
			t.Fatalf("markSaturatedAt: %q at %d is not behind the old-network check (%d) in the same function", step, i, judge)
		}
	}
	plain := goFuncBody(t, "creds.go", "func (cp *credPool) markSaturated(")
	if !strings.Contains(plain, "return cp.markSaturatedAt(slot, creds, addr, time.Time{}, 0)") || strings.Contains(plain, "cp.mu") {
		t.Fatal("markSaturated is not the one-line form of markSaturatedAt with no start named")
	}
}

// The ask points cover the first minute: the relay lets the old connections go
// one by one through it (a phone, build 515: between the thirtieth second and
// the sixtieth), and with nothing asked between ten seconds and sixty the
// seats stood free. Behind the pool's 30-s pause after a second path event the
// first ask comes at the pause's end; its refusal leaves the next at 45 s.
func TestTheAskPointsCoverTheFirstMinute(t *testing.T) {
	want := []time.Duration{2200 * time.Millisecond, 10 * time.Second, 20 * time.Second, 30 * time.Second, 45 * time.Second, 60 * time.Second}
	if len(tcpAskPoints) != len(want) {
		t.Fatalf("%d ask points, want %d", len(tcpAskPoints), len(want))
	}
	for i, d := range want {
		if tcpAskPoints[i] != d {
			t.Fatalf("ask point %d is %s, want %s", i+1, tcpAskPoints[i], d)
		}
	}
	cookieTestMode(t)
	cp, _ := askPool(t, true, false)
	losePath(t, cp, 0)
	cp.mu.Lock()
	cp.pool[1].cooldownUntil = time.Now().Add(time.Hour)
	cp.mu.Unlock()
	rewind(cp, 31*time.Second) // the pause behind a second path event has just ended
	addr, creds, slot, err := cp.get(0, false)
	if err != nil {
		t.Fatalf("31 s behind the change conn 0 parked (%v) — the first ask was due long ago", err)
	}
	cp.markSaturated(slot, creds, addr)
	cp.release(slot, creds, addr)
	st := askOf(cp, addr)
	if st.next >= len(tcpAskPoints) || tcpAskPoints[st.next] != 45*time.Second {
		t.Fatalf("behind a refusal 31 s behind the change the next point is index %d — want the 45-s one", st.next)
	}
	cp.mu.Lock()
	wakeAt := cp.healthWakeAt
	cp.mu.Unlock()
	if in := time.Until(wakeAt); in < 13*time.Second || in > 15*time.Second {
		t.Fatalf("the wake for it is %s away — want 45 s behind the change (about 14 s from here)", in.Round(100*time.Millisecond))
	}
}

// askLease is one seat a test holds.
type askLease struct {
	slot  int
	creds *TURNCreds
	addr  string
}

// askAllBack: every seat a path change benched is asked for and given by the
// relay, one at a time — n connections up again, the hold still standing.
func askAllBack(t *testing.T, cp *credPool, n int) []askLease {
	t.Helper()
	var out []askLease
	for conn := 0; conn < n; conn++ {
		addr, creds, slot, err := cp.get(conn, false)
		if err != nil {
			t.Fatalf("seat %d of %d was not handed out as an ask: %v", conn+1, n, err)
		}
		cp.noteAllocatedAt(slot, creds, addr, time.Now(), 0)
		out = append(out, askLease{slot, creds, addr})
	}
	return out
}

// askOn: the ask's state for the seats on relay — the only one there in a
// pool of one credential a relay (the key is the relay in cookie mode, the
// credential's identity at the relay otherwise).
func askOn(cp *credPool, relay string) pathAsk {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	for k, st := range cp.pathAsks {
		if strings.HasSuffix(k, relay) {
			return *st
		}
	}
	return pathAsk{next: -1}
}

// givenOn: whether the pool holds a confirmation — an Allocate the relay
// accepted since the last path change — for seats on relay.
func givenOn(cp *credPool, relay string) bool {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	for k, ok := range cp.seatsGiven {
		if ok && strings.HasSuffix(k, relay) {
			return true
		}
	}
	return false
}

// handedAtOnce: how many of the connections from..from+n-1 are handed a seat
// on relay in one go.
func handedAtOnce(cp *credPool, relay string, from, n int) int {
	got := 0
	for conn := from; conn < from+n; conn++ {
		if a, _, _, err := cp.get(conn, false); err == nil && a == relay {
			got++
		}
	}
	return got
}

// The network changes AGAIN inside the first change's hold, behind seats the
// relay has given since: those are new allocations on a network that is gone
// now, and the relay holds them as it held the first ones. The hold, its
// window and the asks begin anew at the second change. Left standing (an
// acceptance no longer drops the mark), the first change's hold was passed
// over as "benched already": it ran out 49 s behind the second change and the
// pool handed all ten seats out at once; its window closed 99 s behind it;
// and the first 486, 111 s behind the OLD event, had every ask point behind
// it — no ask was made again.
func TestAPathChangeBehindSeatsTheRelayGaveBeginsTheHoldAnew(t *testing.T) {
	for _, c := range []struct{ mode, order string }{
		{"cookie mode", "the event first"}, {"cookie mode", "the sessions' end first"},
		{"a credential its own identity", "the event first"}, {"a credential its own identity", "the sessions' end first"},
	} {
		order := c.order
		t.Run(c.mode+", "+order, func(t *testing.T) {
			var cp *credPool
			if c.mode == "cookie mode" {
				cookieTestMode(t)
				cp, _ = askPool(t, true, false)
			} else {
				cp, _ = askPool(t, true, true) // the minter down: the asks are on the old credentials themselves, each mark its slot's own
			}
			losePath(t, cp, 0, 1)
			rewind(cp, 3*time.Second)
			leases := askAllBack(t, cp, 2*connsPerSlot)
			rewind(cp, 81*time.Second) // the phone's own interval
			end := func() {
				for _, l := range leases {
					cp.release(l.slot, l.creds, l.addr)
				}
			}
			if order == "the event first" {
				cp.MarkInUseSlotsForPathChange()
				end()
			} else {
				end()
				cp.MarkInUseSlotsForPathChange()
			}
			for _, relay := range []string{relayA, relayB} {
				st := askOn(cp, relay)
				if age := time.Since(st.event); age > 5*time.Second || st.next != 0 || givenOn(cp, relay) {
					t.Fatalf("relay %s: the ask's state behind the second change is %v old, at point %d, seats given=%v — want a new one (the event's own moment, the first point, nothing given yet)",
						label(relay), age.Round(time.Second), st.next, givenOn(cp, relay))
				}
			}
			// Thirty-one seconds on (the cascade pause is over): the relay still
			// holds the seats and refuses the ask. The next point is asked.
			rewind(cp, 31*time.Second)
			addr, creds, slot, err := cp.get(30, false)
			if err != nil {
				t.Fatalf("31 s behind the second change no ask was handed out: %v", err)
			}
			if cd := cp.markSaturatedAt(slot, creds, addr, time.Now(), 0); cd > tcpLostPathHold {
				t.Fatalf("a 486 31 s behind the second change benched the seats for %v — it is the relay not having let go yet", cd.Round(time.Second))
			}
			cp.release(slot, creds, addr)
			if st := askOn(cp, addr); st.next >= len(tcpAskPoints) {
				t.Fatalf("behind the refusal no ask point is left (%d of %d): the points were counted from the FIRST change", st.next, len(tcpAskPoints))
			}
			// Forty-nine seconds on — where the first change's hold ran out: the
			// seats are still handed out one at a time, as asks.
			rewind(cp, 18*time.Second)
			if n := handedAtOnce(cp, addr, 40, connsPerSlot); n > 1 {
				t.Fatalf("49 s behind the second change %d connections were handed a seat on relay %s at once — the first change's hold ran out there; want one ask", n, label(addr))
			}
			// A hundred seconds on — past the FIRST change's window: a 486 there
			// is still the relay not having let go, no bench of minutes.
			cp.mu.Lock()
			for _, st := range cp.pathAsks {
				st.outUntil = time.Time{}
			}
			cp.mu.Unlock()
			rewind(cp, 51*time.Second)
			a, c, s, err := cp.get(60, false)
			if err != nil {
				t.Fatalf("100 s behind the second change no ask was handed out: %v", err)
			}
			if cd := cp.markSaturatedAt(s, c, a, time.Now(), 0); cd > tcpLostPathHold {
				t.Fatalf("a 486 100 s behind the second change benched the seats for %v — its window is open to the 180th second", cd.Round(time.Second))
			}
		})
	}
}

// The refused arm: a path event behind which NOTHING was given — the same
// network trouble reported twice, an ask out and unanswered — leaves the hold,
// its window and the asks as they stand. Re-marked at every such event, the
// hold would never run out.
func TestAPathEventWithNothingGivenSinceLeavesTheHoldAsItStands(t *testing.T) {
	cookieTestMode(t)
	cp, _ := askPool(t, true, false)
	losePath(t, cp, 0, 1)
	rewind(cp, 3*time.Second)
	addr, creds, slot, err := cp.get(0, false) // an ask is out: a lease, and no answer
	if err != nil {
		t.Fatal(err)
	}
	rewind(cp, 20*time.Second)
	before := askOf(cp, addr)
	leftBefore := markLeft(cp, slot, addr)
	cp.MarkInUseSlotsForPathChange()
	after := askOf(cp, addr)
	if !after.event.Equal(before.event) || after.next != before.next {
		t.Fatalf("a path event with nothing given since moved the ask's state: event %v → %v, point %d → %d",
			before.event.Format("05.000"), after.event.Format("05.000"), before.next, after.next)
	}
	if left := markLeft(cp, slot, addr); left > leftBefore+time.Second {
		t.Fatalf("a path event with nothing given since extended the hold: %v → %v", leftBefore.Round(time.Second), left.Round(time.Second))
	}
	cp.release(slot, creds, addr)
}

// An ask's claim is that ask's own. The first ask's answer is slow; its claim
// runs out and a second ask goes out; then the first one's acceptance arrives.
// It IS a seat the relay gave — and the second ask is still out: no third one
// is handed beside it. (A process held in a suspension, or a csqtt worker
// waiting at its start gate with the credential in hand, answers this late.)
func TestALateAnswerOfAnEarlierAskLeavesTheCurrentAsksClaim(t *testing.T) {
	for _, answer := range []string{"accepted", "refused"} {
		t.Run(answer, func(t *testing.T) {
			cookieTestMode(t)
			cp, _ := askPool(t, true, false)
			losePath(t, cp, 0)
			cp.mu.Lock()
			cp.pool[1].cooldownUntil = time.Now().Add(time.Hour) // one relay: nothing else to hand out
			cp.mu.Unlock()
			rewind(cp, 3*time.Second)
			a1, c1, s1, err := cp.get(0, false)
			if err != nil {
				t.Fatal(err)
			}
			h1 := cp.handStampOf(0)
			rewind(cp, tcpAskClaim+time.Second)
			begun1 := time.Now().Add(-time.Second) // its Allocate began late and is answered late
			a2, c2, s2, err := cp.get(1, false)    // the claim ran out: the same ask again
			if err != nil || a2 != a1 {
				t.Fatalf("with the first ask's claim run out, the second connection was handed %q, err %v", label(a2), err)
			}
			h2 := cp.handStampOf(1)
			if h1 == 0 || h2 == 0 || h1 == h2 {
				t.Fatalf("the two asks' hand-out stamps are %d and %d", h1, h2)
			}
			if answer == "accepted" {
				woke := cp.slotAvailableChannel()
				cp.noteAllocatedAt(s1, c1, a1, begun1, h1)
				select {
				case <-woke:
					t.Fatal("the first ask's late acceptance woke the parked — for an ask nobody can be handed while the second is out")
				default:
				}
				if st := askOf(cp, a1); !st.open || !givenOn(cp, a1) {
					t.Fatalf("the first ask's late acceptance is a seat the relay gave: open=%v, seats given=%v, want both", st.open, givenOn(cp, a1))
				}
			} else {
				cp.markSaturatedAt(s1, c1, a1, begun1, h1)
				cp.release(s1, c1, a1)
				if st := askOf(cp, a1); st.open || st.refused.IsZero() {
					t.Fatalf("the first ask's late refusal is a refusal: open=%v refused=%v", st.open, st.refused)
				}
				rewind(cp, 8*time.Second) // past the next ask point
			}
			if st := askOf(cp, a1); st.outUntil.IsZero() {
				t.Fatalf("the first ask's late answer (%s) took the SECOND ask's claim down", answer)
			}
			if a, _, _, err := cp.get(2, false); err == nil {
				t.Fatalf("a third ask was handed out (%s) while the second is still out", label(a))
			}
			// The second ask's own answer ends its claim.
			woke := cp.slotAvailableChannel()
			cp.noteAllocatedAt(s2, c2, a2, time.Now(), h2)
			select {
			case <-woke:
			default:
				t.Fatal("the second ask's own acceptance woke nobody")
			}
			if a, _, _, err := cp.get(2, false); err != nil || a != a1 {
				t.Fatalf("behind the second ask's own acceptance the next ask was not handed out: %q, %v", label(a), err)
			}
		})
	}
}

// Behind seats given, a path change benches them anew — and never SHORTENS a
// longer mark that stands there: a real 486's cooldown of eleven minutes is
// not cut down to the hold's two.
func TestAPathChangeBehindSeatsGivenShortensNoLongerMark(t *testing.T) {
	cp, _ := askPool(t, true, true)
	losePath(t, cp, 0, 1)
	rewind(cp, 3*time.Second)
	addr, creds, slot, err := cp.get(0, false)
	if err != nil {
		t.Fatal(err)
	}
	cp.noteAllocatedAt(slot, creds, addr, time.Now(), 0) // a seat the relay gave
	cp.mu.Lock()
	cp.applySaturationLocked(slot, addr, 11*time.Minute, "a real 486's cooldown (the test's)")
	cp.mu.Unlock()
	rewind(cp, 10*time.Second)
	cp.MarkInUseSlotsForPathChange()
	if left := markLeft(cp, slot, addr); left < 10*time.Minute {
		t.Fatalf("a path change behind seats given cut the mark of eleven minutes down to %v", left.Round(time.Second))
	}
	if st := askOn(cp, addr); time.Since(st.event) > 5*time.Second || givenOn(cp, addr) {
		t.Fatalf("…and the ask's state was not made anew: %+v", st)
	}
}

// An earlier ask's LATE refusal that falls inside the relay's second says
// nothing of the old seats — and nothing of the ask that is out now: its claim
// is not cut to that second's end.
func TestALateRefusalInsideTheRelaysSecondLeavesTheCurrentAsksClaim(t *testing.T) {
	cp, _ := askPool(t, true, true)
	losePath(t, cp, 0)
	cp.mu.Lock()
	cp.pool[1].cooldownUntil = time.Now().Add(time.Hour)
	cp.mu.Unlock()
	rewind(cp, 3*time.Second)
	a1, c1, s1, err := cp.get(0, false)
	if err != nil {
		t.Fatal(err)
	}
	h1 := cp.handStampOf(0)
	rewind(cp, tcpAskClaim+time.Second)
	if a2, _, _, err := cp.get(1, false); err != nil || a2 != a1 {
		t.Fatalf("the second ask was not handed out: %q, %v", label(a2), err)
	}
	h2 := cp.handStampOf(1)
	cp.mu.Lock()
	if cp.gaveBackAt == nil {
		cp.gaveBackAt = map[leaseKey]time.Time{}
	}
	cp.gaveBackAt[leaseKeyOf(s1, c1)] = time.Now() // a seat of this credential was given back a moment ago
	cp.mu.Unlock()
	if cd := cp.markSaturatedAt(s1, c1, a1, time.Now().Add(-time.Second), h1); cd != 0 {
		t.Fatalf("the fixture's 486 was not read as the relay's second (cooldown %v)", cd)
	}
	if left := time.Until(askOn(cp, a1).outUntil); left < tcpAskClaim-2*time.Second {
		t.Fatalf("the FIRST ask's late refusal cut the second ask's claim to %v", left.Round(10*time.Millisecond))
	}
	// The refused arm: the second ask's own such refusal does end its claim.
	if cd := cp.markSaturatedAt(s1, c1, a1, time.Now(), h2); cd != 0 {
		t.Fatalf("the fixture's 486 was not read as the relay's second (cooldown %v)", cd)
	}
	if left := time.Until(askOn(cp, a1).outUntil); left > seatLagGrace+100*time.Millisecond {
		t.Fatalf("the second ask's own refusal inside the relay's second left its claim standing %v", left.Round(10*time.Millisecond))
	}
}

// The ask that is out began before an EARLIER ask's late refusal was heard,
// and is accepted. It opens nothing (an Allocate begun before the latest
// refusal took the last free seat itself) — and its claim is over: the parked,
// who were to be woken at the claim's end, are woken now.
func TestAnAskAcceptedBehindAnEarlierAsksLateRefusalEndsItsClaim(t *testing.T) {
	cookieTestMode(t)
	cp, _ := askPool(t, true, false)
	losePath(t, cp, 0)
	cp.mu.Lock()
	cp.pool[1].cooldownUntil = time.Now().Add(time.Hour)
	cp.mu.Unlock()
	rewind(cp, 3*time.Second)
	a1, c1, s1, err := cp.get(0, false)
	if err != nil {
		t.Fatal(err)
	}
	h1 := cp.handStampOf(0)
	rewind(cp, tcpAskClaim+time.Second)
	begun1 := time.Now().Add(-time.Second)
	a2, c2, s2, err := cp.get(1, false)
	if err != nil || a2 != a1 {
		t.Fatalf("the second ask was not handed out: %q, %v", label(a2), err)
	}
	h2, begun2 := cp.handStampOf(1), time.Now()
	time.Sleep(2 * time.Millisecond)
	cp.markSaturatedAt(s1, c1, a1, begun1, h1) // the first ask's refusal, late
	cp.release(s1, c1, a1)
	if st := askOf(cp, a1); st.outUntil.IsZero() || st.refused.IsZero() {
		t.Fatalf("behind the first ask's late refusal: %+v — want the refusal kept and the second ask's claim standing", st)
	}
	woke := cp.slotAvailableChannel()
	cp.noteAllocatedAt(s2, c2, a2, begun2, h2) // the second ask's own answer: accepted, begun before that refusal
	st := askOf(cp, a1)
	if st.open {
		t.Fatal("an Allocate begun before the latest refusal opened the state")
	}
	if !st.outUntil.IsZero() {
		t.Fatal("the second ask was answered and its claim still stands")
	}
	select {
	case <-woke:
	default:
		t.Fatal("the parked were not woken when the answered ask's claim ended: they sleep to the end of a claim nobody holds")
	}
}

// What is asked at the next path change is whether the relay GAVE anything —
// not whether its latest answer was an acceptance: three seats given and the
// fourth ask refused, the state is closed, and those three are still
// allocations of a network that is gone.
func TestAPathChangeBehindSeatsGivenAndARefusalBeginsTheHoldAnew(t *testing.T) {
	cookieTestMode(t)
	cp, _ := askPool(t, true, false)
	losePath(t, cp, 0)
	cp.mu.Lock()
	cp.pool[1].cooldownUntil = time.Now().Add(time.Hour)
	cp.mu.Unlock()
	rewind(cp, 3*time.Second)
	leases := askAllBack(t, cp, 3)
	addr, creds, slot, err := cp.get(3, false)
	if err != nil {
		t.Fatal(err)
	}
	cp.markSaturatedAt(slot, creds, addr, time.Now(), cp.handStampOf(3))
	cp.release(slot, creds, addr)
	if st := askOf(cp, addr); st.open || !givenOn(cp, addr) {
		t.Fatalf("three seats given and the fourth ask refused: open=%v, seats given=%v, want closed and given", st.open, givenOn(cp, addr))
	}
	rewind(cp, 60*time.Second)
	cp.MarkInUseSlotsForPathChange()
	for _, l := range leases {
		cp.release(l.slot, l.creds, l.addr)
	}
	if st := askOf(cp, addr); time.Since(st.event) > 5*time.Second || st.next != 0 {
		t.Fatalf("behind the second change the ask's state is %v old at point %d — want a new one", time.Since(st.event).Round(time.Second), st.next)
	}
}

// twoAsksOneLate: the first ask goes out `first` behind the path change and is
// slow; its claim runs out and a second ask goes out; then the first one's 486
// is heard (the points that have passed are spent), and the second ask — begun
// behind that refusal — is accepted. Returns the relay, the second ask's lease
// and the state.
func twoAsksOneLate(t *testing.T, first time.Duration) (*credPool, string, askLease) {
	t.Helper()
	cookieTestMode(t)
	cp, _ := askPool(t, true, false)
	losePath(t, cp, 0)
	cp.mu.Lock()
	cp.pool[1].cooldownUntil = time.Now().Add(time.Hour) // one relay: nothing else to hand out
	cp.mu.Unlock()
	rewind(cp, first)
	a1, c1, s1, err := cp.get(0, false)
	if err != nil {
		t.Fatalf("%v behind the change no ask was handed out: %v", first, err)
	}
	h1 := cp.handStampOf(0)
	rewind(cp, tcpAskClaim+time.Second)
	a2, c2, s2, err := cp.get(1, false)
	if err != nil || a2 != a1 {
		t.Fatalf("the second ask was not handed out: %q, %v", label(a2), err)
	}
	h2 := cp.handStampOf(1)
	cp.markSaturatedAt(s1, c1, a1, time.Now().Add(-time.Second), h1) // the first ask's refusal, late
	cp.release(s1, c1, a1)
	time.Sleep(2 * time.Millisecond)
	woke := cp.slotAvailableChannel()
	cp.noteAllocatedAt(s2, c2, a2, time.Now(), h2) // the second ask, begun behind that refusal: accepted
	if st := askOf(cp, a1); !st.open || !st.outUntil.IsZero() {
		t.Fatalf("the second ask was accepted: open=%v, claim out=%v — want open and no claim", st.open, !st.outUntil.IsZero())
	}
	select {
	case <-woke:
	default:
		t.Fatal("the second ask's acceptance woke nobody")
	}
	return cp, a1, askLease{s2, c2, a2}
}

// The relay's latest answer is an ACCEPTANCE: the next ask is due at once,
// whatever the ask POINTS say. An earlier ask's late refusal had spent the
// points that had passed — and the acceptance that followed it found the next
// point seconds ahead (24 s behind the change: wait for the 30th), or none at
// all (67 s behind it, six points of six spent: no ask again, the hold sat
// out to its end).
func TestBehindAnAcceptanceTheNextAskIsDueWhateverThePointsSay(t *testing.T) {
	for _, c := range []struct {
		name  string
		first time.Duration
		next  int
	}{
		{"the next point seconds ahead", 3 * time.Second, 3},
		{"every point spent", 46 * time.Second, len(tcpAskPoints)},
	} {
		t.Run(c.name, func(t *testing.T) {
			cp, relay, _ := twoAsksOneLate(t, c.first)
			if st := askOf(cp, relay); st.next != c.next {
				t.Fatalf("the fixture: the late refusal left the state at point %d, want %d", st.next, c.next)
			}
			if a, _, _, err := cp.get(2, false); err != nil || a != relay {
				t.Fatalf("behind an accepted ask the next one was not handed out (%q, %v): the state is open and waits for a point", label(a), err)
			}
			if a, _, _, err := cp.get(3, false); err == nil && a == relay {
				t.Fatal("a second ask was handed out beside the one that is out")
			}
		})
	}
}

// …and still not inside the relay's second behind a seat given back on those
// seats: the ask waits it out, and the parked are woken at its end — with
// every point spent too.
func TestAnOpenStateWithEveryPointSpentWaitsOutTheRelaysSecondAndIsWoken(t *testing.T) {
	cp, relay, lease := twoAsksOneLate(t, 46*time.Second)
	cp.releaseGivenBack(lease.slot, lease.creds, lease.addr, time.Now()) // that session ended and gave its seat back
	if a, _, _, err := cp.get(2, false); err == nil && a == relay {
		t.Fatal("an ask was handed out inside the relay's second behind a seat given back")
	}
	cp.mu.Lock()
	wakeAt := cp.healthWakeAt
	cp.mu.Unlock()
	if in := time.Until(wakeAt); wakeAt.IsZero() || in <= 0 || in > seatCoolFor+200*time.Millisecond {
		t.Fatalf("the parked connection's wake is %v away (zero=%v), want the end of the relay's second (%v)", in.Round(10*time.Millisecond), wakeAt.IsZero(), seatCoolFor)
	}
}

// A path change does not turn a REAL cooldown into a hold that may be asked
// about. The relay gave a seat behind a first change; its window passed; a
// 486 then was saturation and benched the seats for minutes. A second change
// with 150 s of that cooldown left found the old state «seated», made a new
// one — and the ask's choice, which takes a mark ending inside the window for
// the path's hold, handed a seat out against 147 s of real cooldown.
func TestAPathChangeBehindAnExpiredStateLeavesARealCooldownUnasked(t *testing.T) {
	cookieTestMode(t)
	cp, _ := askPool(t, true, false)
	losePath(t, cp, 0)
	cp.mu.Lock()
	cp.pool[1].cooldownUntil = time.Now().Add(time.Hour)
	cp.mu.Unlock()
	rewind(cp, 3*time.Second)
	leases := askAllBack(t, cp, 2)
	rewind(cp, tcpLostPathWindow+time.Second) // the window is over, and the hold with it
	l := leases[0]
	cd := cp.markSaturatedAt(l.slot, l.creds, l.addr, time.Now(), 0) // saturation: a real cooldown
	if cd < 170*time.Second {
		t.Fatalf("the fixture's 486 behind the window benched the seats for %v — want a real cooldown of minutes", cd.Round(time.Second))
	}
	rewind(cp, cd-150*time.Second) // 150 s of it are left
	cp.MarkInUseSlotsForPathChange()
	for _, x := range leases {
		cp.release(x.slot, x.creds, x.addr)
	}
	rewind(cp, 3*time.Second)         // the pause is over, the first ask point behind
	barLeft := func() time.Duration { // the slot's own mark, or the relay's bench that carries it across a refill
		cp.mu.Lock()
		defer cp.mu.Unlock()
		until := cp.markLocked(l.slot, l.addr)
		if c := cp.clockLocked(l.slot, l.addr); c.After(until) {
			until = c
		}
		return time.Until(until)
	}
	if left := barLeft(); left < 140*time.Second {
		t.Fatalf("the real cooldown was cut down to %v", left.Round(time.Second))
	}
	if a, _, _, err := cp.get(5, false); err == nil && a == l.addr {
		t.Fatalf("a seat on relay %s was handed out against a real cooldown with %v left", label(a), barLeft().Round(time.Second))
	}
}

// A path change long behind the last one — past its window — finds twenty
// sessions the relay gave since. They are allocations the relay ACCEPTED,
// whenever that was: they are benched however lately their sessions ended. A
// last use under two seconds old is passed over only where nothing was
// confirmed (acquire-and-fail cycles of a path already gone — build 76); read
// off the previous change's ask state, the confirmation ran out with that
// state's window, and sessions that died 100 ms before the event of a change
// 181 s or 300 s behind the first went unbenched: ten seats handed out at once
// on each relay, the 486 behind them eleven minutes of bench.
func TestAPathChangeBenchesTheSeatsTheRelayGaveHoweverLongAgo(t *testing.T) {
	for _, c := range []struct {
		gap  time.Duration // between the two changes
		lead time.Duration // the sessions end this long BEFORE the second event; negative: behind it
	}{
		{179 * time.Second, 100 * time.Millisecond},
		{181 * time.Second, 100 * time.Millisecond},
		{300 * time.Second, 100 * time.Millisecond},
		{300 * time.Second, 3 * time.Second},
		{300 * time.Second, -1},
	} {
		t.Run(fmt.Sprintf("%v apart, the sessions end %v before the event", c.gap, c.lead), func(t *testing.T) {
			cookieTestMode(t)
			cp, _ := askPool(t, true, false)
			losePath(t, cp, 0, 1)
			rewind(cp, 3*time.Second)
			leases := askAllBack(t, cp, 2*connsPerSlot)
			end := func() {
				for _, l := range leases {
					cp.release(l.slot, l.creds, l.addr)
				}
			}
			if c.lead > 0 {
				rewind(cp, c.gap-3*time.Second-c.lead)
				end()
				rewind(cp, c.lead)
				cp.MarkInUseSlotsForPathChange()
			} else {
				rewind(cp, c.gap-3*time.Second)
				cp.MarkInUseSlotsForPathChange()
				end()
			}
			rewind(cp, 3*time.Second)
			a, b := handedAtOnce(cp, relayA, 100, 2*connsPerSlot), handedAtOnce(cp, relayB, 200, 2*connsPerSlot)
			if a > 1 || b > 1 {
				t.Fatalf("3 s behind the second change %d / %d seats were handed out on the two relays — want one ask each: the seats the relay gave are still held there", a, b)
			}
			if addr, _, _, err := cp.get(300, false); err == nil {
				t.Fatalf("a further seat was handed out on relay %s", label(addr))
			}
			st := askOn(cp, relayA)
			if age := time.Since(st.event); age > 10*time.Second {
				t.Fatalf("relay A's ask state is %v old — the second change made none", age.Round(time.Second))
			}
		})
	}
}

// Two bars that do not know each other. Nine allocations work on the relay and
// a tenth is refused — saturation, eleven minutes. With ninety seconds of that
// cooldown left the path changes and the nine are lost: the relay holds them
// for up to two minutes more, PAST the cooldown's end. The path's hold is set
// beside the cooldown (passed over as "benched already", the slot came free at
// the 91st second, ten seats were handed out and the 486 was eleven minutes
// again) — and no ask overcomes the cooldown while it stands.
func TestARealCooldownAndAPathsHoldStandSideBySide(t *testing.T) {
	cookieTestMode(t)
	cp, _ := askPool(t, true, false)
	cp.mu.Lock()
	cp.pool[1].cooldownUntil = time.Now().Add(time.Hour) // one relay: nothing else to hand out
	cp.mu.Unlock()
	var nine []askLease
	for conn := 0; conn < connsPerSlot-1; conn++ {
		addr, creds, slot, err := cp.get(conn, false)
		if err != nil {
			t.Fatalf("seat %d: %v", conn+1, err)
		}
		cp.noteAllocatedAt(slot, creds, addr, time.Now(), cp.handStampOf(conn))
		nine = append(nine, askLease{slot, creds, addr})
	}
	relay := nine[0].addr
	addr, creds, slot, err := cp.get(9, false)
	if err != nil {
		t.Fatal(err)
	}
	cd := cp.markSaturatedAt(slot, creds, addr, time.Now(), cp.handStampOf(9)) // the tenth: saturation
	cp.release(slot, creds, addr)
	if cd < 10*time.Minute {
		t.Fatalf("the fixture's 486 with nine seats held benched the slot for %v, want eleven minutes", cd.Round(time.Second))
	}
	rewind(cp, cd-90*time.Second) // ninety seconds of it are left
	cp.MarkInUseSlotsForPathChange()
	for _, l := range nine {
		cp.release(l.slot, l.creds, l.addr)
	}
	rewind(cp, 3*time.Second)
	if n := handedAtOnce(cp, relay, 20, 2*connsPerSlot); n != 0 {
		t.Fatalf("3 s behind the path change %d seats were handed out against a real cooldown with 87 s left", n)
	}
	rewind(cp, 88*time.Second) // the cooldown is over; the relay may hold the nine for half a minute more
	var asks []askLease
	for conn := 60; conn < 60+2*connsPerSlot; conn++ {
		if a, c, sl, err := cp.get(conn, false); err == nil && a == relay {
			asks = append(asks, askLease{sl, c, a})
		}
	}
	if len(asks) != 1 {
		t.Fatalf("91 s behind the path change %d seats were handed out — want ONE, as an ask: the path's hold stands to the 130th second", len(asks))
	}
	ask := asks[0]
	// The relay still holds the nine: the ask is refused — the relay not having
	// let go yet, not saturation again.
	if cd := cp.markSaturatedAt(ask.slot, ask.creds, ask.addr, time.Now(), 0); cd > tcpLostPathHold {
		t.Fatalf("the ask's 486, 91 s behind the path change, benched the seats for %v — it is the relay not having let go yet", cd.Round(time.Second))
	}
}

// freshSeats: n connections up on a new pool's first slot, each Allocate
// accepted by the relay (accepted=false: handed a seat, and no more — the
// acquire-and-fail cycle of a path already gone). The other slot is out of play.
func freshSeats(t *testing.T, tcp bool, n int, accepted bool) (*credPool, []askLease) {
	t.Helper()
	cookieTestMode(t)
	cp, _ := askPool(t, tcp, false)
	cp.mu.Lock()
	cp.pool[1].cooldownUntil = time.Now().Add(time.Hour)
	cp.mu.Unlock()
	var out []askLease
	for conn := 0; conn < n; conn++ {
		addr, creds, slot, err := cp.get(conn, false)
		if err != nil {
			t.Fatalf("seat %d: %v", conn+1, err)
		}
		if accepted {
			cp.noteAllocatedAt(slot, creds, addr, time.Now(), cp.handStampOf(conn))
		}
		out = append(out, askLease{slot, creds, addr})
	}
	return cp, out
}

// The FIRST path change of a session asks the same question: sessions that
// died a moment before the event held seats the relay had accepted — they are
// benched, with a window and asks. And build 76's rule stands beside it: seats
// that were only handed out and given back, no Allocate accepted (the retry
// loop of a path already gone), are not.
func TestTheFirstPathChangeBenchesAcceptedSeatsWhoseSessionsJustEnded(t *testing.T) {
	for _, accepted := range []bool{true, false} {
		t.Run(fmt.Sprintf("accepted=%v", accepted), func(t *testing.T) {
			cp, leases := freshSeats(t, true, connsPerSlot, accepted)
			for _, l := range leases {
				cp.release(l.slot, l.creds, l.addr)
			}
			rewind(cp, 100*time.Millisecond)
			cp.MarkInUseSlotsForPathChange()
			left, state := markLeft(cp, leases[0].slot, leases[0].addr), askOn(cp, leases[0].addr)
			if accepted && (left < 120*time.Second || state.next != 0) {
				t.Fatalf("ten accepted seats whose sessions ended 100 ms before the event: benched for %v, an ask state %v — want the hold and a state", left.Round(time.Second), state.next == 0)
			}
			if !accepted && (left != 0 || state.next != -1) {
				t.Fatalf("ten seats handed out and given back with no Allocate accepted, 100 ms before the event: benched for %v, an ask state %v — want neither", left.Round(time.Second), state.next == 0)
			}
		})
	}
}

// Over UDP a path change keeps the rule it had: no confirmed use is noted
// there, and the two-second filter is as it was.
func TestOverUDPNoConfirmedUseIsNoted(t *testing.T) {
	cp, leases := freshSeats(t, false, connsPerSlot, true)
	if givenOn(cp, leases[0].addr) {
		t.Fatal("over UDP an accepted Allocate was noted as confirmed use")
	}
	for _, l := range leases {
		cp.release(l.slot, l.creds, l.addr)
	}
	rewind(cp, 100*time.Millisecond)
	cp.MarkInUseSlotsForPathChange()
	if left := markLeft(cp, leases[0].slot, leases[0].addr); left != 0 {
		t.Fatalf("over UDP, seats whose sessions ended 100 ms before the event were benched for %v — the old rule passes them over", left.Round(time.Second))
	}
}

// An acceptance is confirmed use of the network that is UP: the old network's
// answer, heard behind the path change, confirms nothing — and a path change
// takes what was confirmed, so the next event starts from none.
func TestConfirmedUseIsOfThePathThatIsUp(t *testing.T) {
	cp, leases := freshSeats(t, true, 3, true)
	relay := leases[0].addr
	if !givenOn(cp, relay) {
		t.Fatal("three accepted Allocates left no confirmed use")
	}
	begun := time.Now()
	time.Sleep(2 * time.Millisecond)
	cp.MarkInUseSlotsForPathChange()
	if givenOn(cp, relay) {
		t.Fatal("the path change left the confirmation standing: the next event would bench again with nothing given since")
	}
	cp.noteAllocatedAt(leases[0].slot, leases[0].creds, relay, begun, 0) // an Allocate of the old network, answered late
	if givenOn(cp, relay) {
		t.Fatal("an Allocate begun before the path change confirmed use of the new path")
	}
}

// The record of a real cooldown is never shortened by a later, shorter one —
// the relay's bench beside it is not either — and what has run out is dropped.
func TestAQuotaCooldownsRecordIsNeverShortened(t *testing.T) {
	cp, leases := freshSeats(t, true, 1, true)
	l := leases[0]
	cp.mu.Lock()
	defer cp.mu.Unlock()
	key := cp.seatsKeyLocked(l.slot, l.creds.Username, l.addr)
	cp.quotaUntil = map[string]time.Time{"gone": time.Now().Add(-time.Second)}
	cp.noteQuotaCooldownLocked(l.slot, l.creds, l.addr, time.Now().Add(11*time.Minute))
	cp.noteQuotaCooldownLocked(l.slot, l.creds, l.addr, time.Now().Add(3*time.Minute))
	if left := time.Until(cp.quotaUntil[key]); left < 10*time.Minute {
		t.Fatalf("a later cooldown of three minutes cut the record of eleven down to %v", left.Round(time.Second))
	}
	if _, kept := cp.quotaUntil["gone"]; kept || len(cp.quotaUntil) != 1 {
		t.Fatalf("a record that had run out was kept: %d entries", len(cp.quotaUntil))
	}
}

// cooldownThenPathChange: nine allocations work on one relay, a tenth is
// refused (saturation), and with `left` of that cooldown to run the path
// changes and the nine sessions end. Returns the pool three seconds behind the
// change — the pause over, the first ask point behind.
func cooldownThenPathChange(t *testing.T, left time.Duration) (*credPool, string) {
	t.Helper()
	cp, nine := freshSeats(t, true, connsPerSlot-1, true)
	relay := nine[0].addr
	addr, creds, slot, err := cp.get(9, false)
	if err != nil {
		t.Fatal(err)
	}
	cd := cp.markSaturatedAt(slot, creds, addr, time.Now(), cp.handStampOf(9))
	cp.release(slot, creds, addr)
	if cd < 10*time.Minute {
		t.Fatalf("the fixture's 486 with nine seats held benched the slot for %v, want eleven minutes", cd.Round(time.Second))
	}
	rewind(cp, cd-left)
	cp.MarkInUseSlotsForPathChange()
	for _, l := range nine {
		cp.release(l.slot, l.creds, l.addr)
	}
	rewind(cp, 3*time.Second)
	return cp, relay
}

// The cooldown's end is a moment an ask becomes possible — and the parked are
// woken AT it. The ask's choice knew of the cooldown and the wake did not: the
// hold set beside the cooldown had replaced the cooldown's own timer, a
// connection that parked at the third second was to be woken at the hold's
// end, and the seat the relay may have let go by the 90th second waited there
// unasked. (The test of the two bars side by side asked at the 91st second
// itself, and so saw nothing.)
func TestAParkedConnectionIsWokenWhenACooldownEndsUnderThePathsHold(t *testing.T) {
	cp, relay := cooldownThenPathChange(t, 90*time.Second)
	if a, _, _, err := cp.get(20, false); err == nil {
		t.Fatalf("a seat was handed out (%s) against a real cooldown", label(a))
	}
	cp.mu.Lock()
	wakeAt := cp.healthWakeAt
	cp.mu.Unlock()
	if in := time.Until(wakeAt); wakeAt.IsZero() || in < 80*time.Second || in > 88*time.Second {
		t.Fatalf("the parked connection's wake is %v away (zero=%v) — want the cooldown's end, 87 s on: relay %s may be asked then", in.Round(time.Second), wakeAt.IsZero(), label(relay))
	}
}

// …and a cooldown that ends PAST the path's window is no moment for an ask:
// the wake for asks arms nothing there.
func TestTheAsksWakeArmsNothingForACooldownThatOutlivesTheWindow(t *testing.T) {
	cp, _ := cooldownThenPathChange(t, 300*time.Second)
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if cp.healthTimer != nil {
		cp.healthTimer.Stop()
	}
	cp.healthTimer, cp.healthWakeAt = nil, time.Time{}
	cp.armPathAskWakeLocked(time.Now())
	if !cp.healthWakeAt.IsZero() {
		t.Fatalf("the asks' wake is armed %v on — no ask can be handed there: the window closes first", time.Until(cp.healthWakeAt).Round(time.Second))
	}
}
