package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// A pool that parks every caller: the path-change pause is in force. The
// fetcher must never be reached.
func parkingPool(t *testing.T) *credPool {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	cp := newCredPool(ctx, 12, 2*time.Minute, "", func(bool, int) (string, *TURNCreds, error) {
		t.Fatal("the fetcher was reached — the pool did not park")
		return "", nil, nil
	})
	cp.mu.Lock()
	for len(cp.pool) < cp.size {
		cp.pool = append(cp.pool, credPoolEntry{})
	}
	cp.pauseAcquireUntil = time.Now().Add(time.Minute)
	cp.mu.Unlock()
	return cp
}

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// THE GAP, made explicit. get() parks a conn and returns; a broadcast lands
// before the conn asks for a channel to wait on (in the app: the "session
// ended" log line and the failure bookkeeping sit in between, and the
// cold-start herd's mints land exactly then). The channel the park error
// CARRIES is the one that broadcast closed — the conn wakes at once; the
// channel a later slotAvailableChannel() hands out is the NEXT one — the
// conn would sleep its 2–7 s timer or the 30–60 s dormancy for a broadcast
// that already happened. Sabotage seen red: the park returned as a plain
// fmt.Errorf (no channel) — errors.As finds nothing.
func TestAParkCarriesTheChannelTheNextBroadcastCloses(t *testing.T) {
	cp := parkingPool(t)
	_, _, slot, err := cp.get(3, false)
	if err == nil || slot != -1 || !strings.Contains(err.Error(), "paused for path-change settle") {
		t.Fatalf("get on a paused pool = (slot %d, %v), want the pause park", slot, err)
	}
	var park *poolParkError
	if !errors.As(err, &park) || park.wake == nil {
		t.Fatalf("the park error carries no channel: %T %v", err, err)
	}
	if isClosed(park.wake) {
		t.Fatal("the carried channel is already closed before any broadcast")
	}

	// The broadcast in the gap.
	cp.broadcastSlotAvailable()

	if !isClosed(park.wake) {
		t.Fatal("the carried channel was not the one the broadcast closed — the park captured a stale or future channel")
	}
	if isClosed(cp.slotAvailableChannel()) {
		t.Fatal("the channel handed out AFTER the broadcast is closed — the broadcast did not replace it")
	}
}

// The three parks — the pause, the cold-start cap, no slot — all carry the
// channel, and the text of each is exactly what the log lines and the older
// tests read.
func TestEveryParkCarriesTheChannel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const relay = "203.0.113.11:19302"
	full := func(slot int) credPoolEntry {
		return credPoolEntry{addr: relay, ts: time.Now(), active: 10,
			creds: &TURNCreds{Username: fmt.Sprintf("%d:s%d", time.Now().Add(8*time.Hour).Unix(), slot), Password: "p", Address: relay, Addresses: []string{relay}}}
	}
	cases := []struct {
		name, want string
		arrange    func(cp *credPool)
	}{
		{"the pause", "paused for path-change settle", func(cp *credPool) { cp.pauseAcquireUntil = time.Now().Add(time.Minute) }},
		{"the cold-start cap", "cold-start cap", func(cp *credPool) {
			// Three full slots meet the target of 3 (12 slots, no NumConns: the
			// old inverse ceil(12/4)); a fourth caller must park, not mint.
			cp.pool[0], cp.pool[1], cp.pool[2] = full(0), full(1), full(2)
		}},
		{"no slot", "no slot available", func(cp *credPool) {
			// Every slot is empty and on its per-relay cooldown: nothing to hand
			// out, nothing ready or in flight (so the cap does not fire first),
			// and no slot to mint into.
			for i := range cp.pool {
				cp.pool[i].cooldownUntil = time.Now().Add(time.Hour)
			}
		}},
	}
	for _, c := range cases {
		cp := newCredPool(ctx, 12, 2*time.Minute, "", func(bool, int) (string, *TURNCreds, error) {
			return "", nil, errors.New("the fetcher must not be reached by a parked caller")
		})
		cp.mu.Lock()
		for len(cp.pool) < cp.size {
			cp.pool = append(cp.pool, credPoolEntry{})
		}
		c.arrange(cp)
		cp.mu.Unlock()
		_, _, _, err := cp.get(5, false)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: get = %v, want an error containing %q", c.name, err, c.want)
		}
		var park *poolParkError
		if !errors.As(err, &park) || park.wake == nil {
			t.Fatalf("%s: the park carries no channel: %T %v", c.name, err, err)
		}
		if park.wake != cp.slotAvailableChannel() {
			t.Fatalf("%s: the carried channel is not the pool's current one", c.name)
		}
	}
}

// wakeChannelFor hands a retry the park's own channel — also through a
// wrapping — and the pool's current channel for any other error. Sabotage
// seen red: wakeChannelFor always answering slotAvailableChannel().
func TestWakeChannelForPrefersTheParkErrorsChannel(t *testing.T) {
	cp := parkingPool(t)
	p := &Proxy{credPool: cp}
	_, _, _, err := cp.get(7, false)
	var park *poolParkError
	if !errors.As(err, &park) {
		t.Fatalf("not a park: %v", err)
	}
	if got := p.wakeChannelFor(err); got != park.wake {
		t.Fatal("wakeChannelFor did not return the park error's channel")
	}
	if got := p.wakeChannelFor(fmt.Errorf("session: %w", err)); got != park.wake {
		t.Fatal("wakeChannelFor did not find the park error through a wrapping")
	}
	// After a broadcast the park's channel is closed and the pool's current one
	// is not: the two answers must differ, and the park's must be the closed one.
	cp.broadcastSlotAvailable()
	if got := p.wakeChannelFor(err); !isClosed(got) {
		t.Fatal("after the broadcast, the park's channel must read closed")
	}
	if got := p.wakeChannelFor(errors.New("some other session error")); got != cp.slotAvailableChannel() || isClosed(got) {
		t.Fatal("for a non-park error wakeChannelFor must return the pool's current (open) channel")
	}
}

// The retry waits use the helper, not the pool's channel directly — pinned by
// spelling, because the gap is a matter of WHEN the channel is read and no
// unit test can drive runConnection's select. Three sites: the bootstrap
// wait on a saturated pool, the dormancy, the 2–7 s retry delay. And every
// park in creds.go captures the channel BEFORE it releases the lock.
// Sabotage seen red: one retry site back on p.credPool.slotAvailableChannel();
// a park capturing the channel after Unlock.
func TestRetryWaitsTakeTheParkErrorsChannel(t *testing.T) {
	src, err := os.ReadFile("proxy.go")
	if err != nil {
		t.Fatal(err)
	}
	code := string(src)
	if n := strings.Count(code, "p.wakeChannelFor(err)"); n != 3 {
		t.Errorf("proxy.go has %d retry sites on p.wakeChannelFor(err), want 3 (the bootstrap's wait, the dormancy, the retry delay)", n)
	}
	if n := strings.Count(code, "p.credPool.slotAvailableChannel()"); n != 1 {
		t.Errorf("proxy.go reads p.credPool.slotAvailableChannel() %d times, want 1 — inside wakeChannelFor only; a retry site that reads it directly reopens the gap", n)
	}
	creds, err := os.ReadFile("creds.go")
	if err != nil {
		t.Fatal(err)
	}
	c := string(creds)
	parks := regexp.MustCompile(`&poolParkError\{`).FindAllStringIndex(c, -1)
	if len(parks) != 8 {
		t.Fatalf("creds.go constructs poolParkError %d times, want 8 (the pause, the relay-refusal breaker's mint pause, the cold-start cap, no slot; and behind a successful mint: the pause begun inside the fetch, a fresh credential naming only relays marked unreachable, one pending on its relay's quota clock, one issued again with all its previous holders still out)", len(parks))
	}
	// The parks behind a successful mint are made in ONE stretch that never lets
	// the lock go — each takes the channel in its own literal — and leave through
	// one place (TestEveryParkBehindASuccessfulMintLeavesThroughOnePlace).
	mint := strings.Index(c, "\tif fetchErr == nil {\n\t\tgot, why := target, ")
	from, to := mint+strings.Index(c[max(0, mint):], "var park *poolParkError"), mint+strings.Index(c[max(0, mint):], "if park != nil {")
	if mint < 0 || from < mint || to < from || strings.Contains(c[from:to], "cp.mu.Unlock()") {
		t.Fatalf("creds.go: the stretch that makes the parks behind a successful mint (`var park *poolParkError` … `if park != nil {`) not found, or it lets the lock go")
	}
	behindMint := 0
	for _, m := range parks {
		if m[0] > from && m[0] < to {
			behindMint++
			if line := c[m[0] : m[0]+strings.Index(c[m[0]:], "\n")]; !strings.HasSuffix(line, "wake: cp.slotAvailableCh}") {
				t.Errorf("a park behind a successful mint at creds.go offset %d does not take the channel in its own literal (`wake: cp.slotAvailableCh}`), under the lock", m[0])
			}
			continue
		}
		window := c[max(0, m[0]-400):m[0]]
		capture := strings.LastIndex(window, "wake := cp.slotAvailableCh")
		unlock := strings.LastIndex(window, "cp.mu.Unlock()")
		if capture < 0 || unlock < 0 || capture > unlock {
			t.Errorf("a park at creds.go offset %d does not capture the channel (`wake := cp.slotAvailableCh`) BEFORE cp.mu.Unlock() — a channel read after the unlock can already be the next one", m[0])
		}
	}
	if behindMint != 4 {
		t.Errorf("%d parks are made behind a successful mint — want 4", behindMint)
	}
	// The hand-out that ends in its mint's own failure: one site, the channel
	// captured before the unlock like a park's.
	mints := regexp.MustCompile(`&mintFailedError\{`).FindAllStringIndex(c, -1)
	if len(mints) != 1 {
		t.Fatalf("creds.go constructs mintFailedError %d times, want 1 — handOut's last return", len(mints))
	}
	window := c[max(0, mints[0][0]-400):mints[0][0]]
	if capture, unlock := strings.LastIndex(window, "wake := cp.slotAvailableCh"), strings.LastIndex(window, "cp.mu.Unlock()"); capture < 0 || unlock < 0 || capture > unlock {
		t.Error("the failed mint's return does not capture the channel BEFORE cp.mu.Unlock()")
	}
	if strings.Contains(c, "-1, 0, fetchErr\n") {
		t.Error("handOut still returns the mint's error bare — a wait with no channel from the moment of the decision")
	}
	for _, msg := range []string{"paused for path-change settle", "cold-start cap", "no slot available"} {
		if strings.Contains(c, `fmt.Errorf("credpool: `+msg) {
			t.Errorf("creds.go still returns %q as a plain fmt.Errorf — a park without its channel", msg)
		}
	}
}

// Every way a successful mint ends WITHOUT a seat for the connection that made it
// leaves handOut through one place — the one that asks the pool once more first
// (seatElsewhereLocked) — and the minted slot's tally of auth errors is cleared
// in one place too, where the credential lands. Pinned by spelling: the look
// stood before two of the parks only, and the tally was cleared at three of the
// exits and missed at the others (a review of 2269eb0); a park added with a
// return of its own is the next one without either.
// Sabotage seen red: a park behind the mint returning by itself; the tally
// cleared at an exit again.
func TestEveryParkBehindASuccessfulMintLeavesThroughOnePlace(t *testing.T) {
	src, err := os.ReadFile("creds.go")
	if err != nil {
		t.Fatal(err)
	}
	c := string(src)
	from, to := strings.Index(c, "\tif fetchErr == nil {\n\t\tgot, why := target, "), strings.Index(c, "\t// Fetch failed.")
	if from < 0 || to < from {
		t.Fatal("creds.go: handOut's stretch behind a successful mint not found")
	}
	mint := c[from:to]
	if n := strings.Count(c, "cp.seatElsewhereLocked("); n != 1 || strings.Count(mint, "cp.seatElsewhereLocked(") != 1 {
		t.Errorf("creds.go asks the pool once more (cp.seatElsewhereLocked) in %d places — want 1, behind the successful mint", n)
	}
	if n := strings.Count(mint, "return \"\", nil, -1, 0, "); n != 1 || !strings.Contains(mint, "return \"\", nil, -1, 0, park\n") {
		t.Errorf("handOut returns without a seat %d times behind a successful mint — want 1: `return \"\", nil, -1, 0, park`, behind the look at the pool", n)
	}
	look, out := strings.Index(mint, "cp.seatElsewhereLocked("), strings.Index(mint, "return \"\", nil, -1, 0, park\n")
	if look < 0 || out < look {
		t.Error("the park's return does not stand behind the look at the pool")
	}
	if n := strings.Count(mint, "cp.clearAuthErrors(got)"); n != 1 || strings.Contains(mint, "cp.authErrors[") {
		t.Errorf("the minted slot's tally of auth errors is cleared %d times behind a successful mint (and by hand: %v) — want once, where the credential lands", n, strings.Contains(mint, "cp.authErrors["))
	}
	if landed, first := strings.Index(mint, "cp.clearAuthErrors(got)"), strings.Index(mint, "var park *poolParkError"); landed < 0 || first < landed {
		t.Error("the tally is not cleared BEFORE the first way the hand-out can end")
	}
}

// A connection that parks on "no slot available" because the only slot with
// room is PENDING on its relay's clock must be woken when that clock runs out.
// Seen on a phone (2026-12-12, two slots, two relays): the pool's one wake
// came at the first relay's clock; a connection that asked a moment later —
// the first slot's seats gone, the second's clock not yet out — was told "no
// slot", drew a dormancy of 55 s and slept it through: nothing announced the
// second clock's end.
func TestAParkOnNoSlotIsWokenAtTheNextPendingClocksEnd(t *testing.T) {
	cookieTestMode(t, "https://vk.ru/call/join/abcdef", "https://vk.ru/call/join/ghijkl")
	pendingFor := func(cp *credPool, slot int, relay, tag string, d time.Duration) {
		c := &TURNCreds{Username: futureUser(tag), Password: "p", Address: relay, Addresses: []string{relay}}
		cp.mu.Lock()
		cp.placeLocked(slot, credPoolEntry{addr: relay, addrs: []string{relay}, creds: c, ts: time.Now()})
		cp.pool[slot].availableAt = time.Now().Add(d)
		cp.mu.Unlock()
	}
	const noSlot, capPark = "no slot available", "cold-start cap"
	park := func(t *testing.T, cp *credPool, conn int, which string) *poolParkError {
		t.Helper()
		_, _, _, err := cp.get(conn, false)
		var p *poolParkError
		if !errors.As(err, &p) || !strings.Contains(p.msg, which) {
			t.Fatalf("conn %d: want the «%s» park, got %v", conn, which, err)
		}
		return p
	}
	woken := func(p *poolParkError, within time.Duration) (time.Duration, bool) {
		start := time.Now()
		select {
		case <-p.wake:
			return time.Since(start), true
		case <-time.After(within):
			return within, false
		}
	}
	// conns: the connection count the cold-start cap is sized by — twenty and
	// more put the cap above one ready slot, and the park is the generic one.
	fullSlot0 := func(t *testing.T, size, conns int) *credPool {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		cp := newCredPool(ctx, size, 2*time.Minute, "", nil)
		if conns > 0 {
			cp.setColdStartTarget(conns)
		}
		c := &TURNCreds{Username: futureUser("full"), Password: "p", Address: relayA, Addresses: []string{relayA}}
		cp.mu.Lock()
		cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: c, ts: time.Now()})
		for i := 0; i < connsPerSlot; i++ {
			cp.seatLocked(0, relayA)
		}
		cp.mu.Unlock()
		return cp
	}
	// Two parks can hold a connection while a clock runs — "no slot available"
	// and the cold-start cap (the ready slot is full, the cap counts it): each
	// arms the wake.
	for _, tc := range []struct {
		name, which string
		conns       int
	}{{"one pending slot, the no-slot park", noSlot, 20}, {"one pending slot, the cold-start cap's park", capPark, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			cp := fullSlot0(t, 2, tc.conns)
			pendingFor(cp, 1, relayB, "pending", 400*time.Millisecond)
			took, ok := woken(park(t, cp, 15, tc.which), 3*time.Second)
			if !ok {
				t.Fatal("the parked connection was not woken when the pending credential's clock ran out")
			}
			if took < 300*time.Millisecond {
				t.Fatalf("woken after %s — before the clock ran out (400 ms)", took.Round(time.Millisecond))
			}
			if _, _, slot, err := cp.get(15, false); err != nil || slot != 1 {
				t.Fatalf("after the wake: slot %d, %v — want a seat on slot 1", slot, err)
			}
		})
	}
	// The phone's shape: the wake at the first clock's end, the seats of that
	// slot gone, a second clock still running — the park is woken at ITS end.
	t.Run("the next clock behind the first", func(t *testing.T) {
		cp := fullSlot0(t, 3, 30)
		pendingFor(cp, 1, relayB, "pending-first", 300*time.Millisecond)
		pendingFor(cp, 2, relayC, "pending-second", 900*time.Millisecond)
		took, ok := woken(park(t, cp, 25, noSlot), 3*time.Second)
		if !ok || took > 600*time.Millisecond {
			t.Fatalf("the first wake: woken=%v after %s — want the NEAREST clock's end, about 300 ms", ok, took.Round(time.Millisecond))
		}
		cp.mu.Lock()
		for i := 0; i < connsPerSlot; i++ {
			cp.seatLocked(1, relayB) // the first slot's seats go at once to the others
		}
		cp.mu.Unlock()
		if took, ok := woken(park(t, cp, 25, noSlot), 3*time.Second); !ok {
			t.Fatal("parked again with the second clock still running, the connection was not woken at its end")
		} else if took < 300*time.Millisecond {
			t.Fatalf("the second wake came after %s — before the second clock ran out", took.Round(time.Millisecond))
		}
	})
	// The arm that must NOT wake: nothing is pending — the other slot's clock
	// ran out a second ago and it is benched by a real 486 for minutes.
	t.Run("nothing pending", func(t *testing.T) {
		cp := fullSlot0(t, 2, 20)
		pendingFor(cp, 1, relayB, "benched", -time.Second)
		cp.mu.Lock()
		creds := cp.pool[1].creds
		for i := 0; i < connsPerSlot; i++ {
			cp.seatLocked(1, relayB)
		}
		cp.mu.Unlock()
		cp.markSaturated(1, creds, relayB)
		if took, ok := woken(park(t, cp, 15, noSlot), 700*time.Millisecond); ok {
			t.Fatalf("woken after %s with no clock running — a wake for a clock already out", took.Round(time.Millisecond))
		}
	})
}

// The wake at a pending clock's end is armed behind EVERY park of a hand-out,
// not in the two where it was first missed — and from the moment the hand-out
// was ASKED: a clock that runs out while it is under way is announced at once.
func TestEveryParkIsWokenAtAPendingClocksEnd(t *testing.T) {
	cookieTestMode(t, "https://vk.ru/call/join/abcdef", "https://vk.ru/call/join/ghijkl")
	pool := func(t *testing.T, size, conns int, fetch func(bool, int) (string, *TURNCreds, error)) *credPool {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		cp := newCredPool(ctx, size, 2*time.Minute, "", fetch)
		cp.setColdStartTarget(conns)
		c := &TURNCreds{Username: futureUser("full"), Password: "p", Address: relayA, Addresses: []string{relayA}}
		cp.mu.Lock()
		cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: c, ts: time.Now()})
		for i := 0; i < connsPerSlot; i++ {
			cp.seatLocked(0, relayA)
		}
		cp.mu.Unlock()
		return cp
	}
	pending := func(cp *credPool, slot int, relay string, d time.Duration) {
		c := &TURNCreds{Username: futureUser("pending"), Password: "p", Address: relay, Addresses: []string{relay}}
		cp.mu.Lock()
		cp.placeLocked(slot, credPoolEntry{addr: relay, addrs: []string{relay}, creds: c, ts: time.Now()})
		cp.pool[slot].availableAt = time.Now().Add(d)
		cp.mu.Unlock()
	}
	// parkAndWait asks for conn, wants the park named, and says how long the
	// park's own channel stayed open.
	parkAndWait := func(t *testing.T, cp *credPool, conn int, which string) time.Duration {
		t.Helper()
		_, _, _, err := cp.get(conn, false)
		var p *poolParkError
		if !errors.As(err, &p) || !strings.Contains(p.msg, which) {
			t.Fatalf("want the «%s» park, got %v", which, err)
		}
		start := time.Now()
		select {
		case <-p.wake:
			return time.Since(start)
		case <-time.After(3 * time.Second):
			t.Fatalf("parked on «%s» with a credential's clock running out: not woken in 3 s", which)
			return 0
		}
	}
	atTheClock := func(t *testing.T, took time.Duration) {
		t.Helper()
		if took < 300*time.Millisecond || took > 900*time.Millisecond {
			t.Fatalf("woken after %s — want the pending clock's end, about 400 ms", took.Round(time.Millisecond))
		}
	}
	minted := func(delay time.Duration) func(bool, int) (string, *TURNCreds, error) {
		return func(bool, int) (string, *TURNCreds, error) {
			time.Sleep(delay)
			return relayC, &TURNCreds{Username: futureUser("minted"), Password: "p", Address: relayC, Addresses: []string{relayC}}, nil
		}
	}
	// The relay-refusal breaker's pause: its own timer is half a minute away.
	t.Run("the breaker's park", func(t *testing.T) {
		cp := pool(t, 2, 20, nil)
		pending(cp, 1, relayB, 400*time.Millisecond)
		cp.mu.Lock()
		cp.quota.pausedUntil = time.Now().Add(30 * time.Second)
		cp.mu.Unlock()
		atTheClock(t, parkAndWait(t, cp, 15, "minting paused"))
	})
	// The relay-health park: the next re-try is a minute away.
	t.Run("the relay-health park", func(t *testing.T) {
		cp := pool(t, 2, 20, nil)
		pending(cp, 1, relayB, 400*time.Millisecond)
		cp.mu.Lock()
		cp.health.answered("", time.Time{})
		cp.health.unanswered(relayA, time.Now())
		cp.deadMintUntil = time.Now().Add(time.Minute)
		cp.mu.Unlock()
		atTheClock(t, parkAndWait(t, cp, 15, "held) — parking"))
	})
	// A fresh credential that is itself pending for minutes: the wake it armed
	// was for ITS clock; another slot's ends first.
	t.Run("a fresh credential pending, another slot's clock nearer", func(t *testing.T) {
		cp := pool(t, 3, 30, minted(0))
		cp.mu.Lock()
		cp.relayUsedAt[relayC] = time.Now()
		cp.mu.Unlock()
		pending(cp, 1, relayB, 400*time.Millisecond)
		atTheClock(t, parkAndWait(t, cp, 25, "fresh credential is pending"))
	})
	// The clock runs out while the hand-out is under way (here: during its
	// mint). The hand-out, about to park behind that mint, asks the pool once
	// more and is seated there — no park at all. (Until 2026-12-30 it parked
	// and was woken at once, the clock's end armed from the moment it was
	// ASKED — and asked again: a seat by two asks. What it parked on, though,
	// was the wake channel of AFTER whatever was announced during the mint.)
	t.Run("the clock runs out inside the hand-out", func(t *testing.T) {
		cp := pool(t, 3, 30, minted(150*time.Millisecond))
		cp.mu.Lock()
		cp.relayUsedAt[relayC] = time.Now()
		cp.mu.Unlock()
		pending(cp, 1, relayB, 50*time.Millisecond)
		if _, _, slot, err := cp.get(25, false); err != nil || slot != 1 {
			t.Fatalf("slot %d, seated %v — want the slot whose clock ran out inside the mint, at once", slot, err == nil)
		}
	})
	// A hand-out that SEATS the connection wakes nobody, whatever else pends.
	t.Run("a seat taken arms nothing", func(t *testing.T) {
		cp := pool(t, 3, 30, nil)
		pending(cp, 1, relayB, -time.Second) // usable
		pending(cp, 2, relayC, time.Minute)  // pending
		if _, _, slot, err := cp.get(15, false); err != nil || slot != 1 {
			t.Fatalf("the precondition: slot %d, %v — want a seat on slot 1", slot, err)
		}
		cp.mu.Lock()
		armed := !cp.healthWakeAt.IsZero()
		cp.mu.Unlock()
		if armed {
			t.Fatal("a hand-out that seated its connection armed a wake for another slot's clock")
		}
	})
}

// One place arms the clock's wake — the end of handOut, with the moment the
// hand-out was asked. A park that armed it itself would read its own clock,
// after the readiness check: the gap the review found.
func TestTheClockWakeIsArmedInOnePlace(t *testing.T) {
	calls := 0
	for _, f := range []string{"creds.go", "credpool_relay.go", "tcphold.go", "relayhist.go", "seatcool.go", "quotabreaker.go", "credpool.go"} {
		calls += strings.Count(goFile(t, f), "cp.armClockWakeLocked(")
	}
	if calls != 1 {
		t.Fatalf("armClockWakeLocked is called from %d places — want one, wakeUnseatedAtNextEnd", calls)
	}
	if !strings.Contains(goFile(t, "credpool_relay.go"), "\tcp.armClockWakeLocked(connIdx, asked)\n") {
		t.Fatal("wakeUnseatedAtNextEnd does not hand the hand-out's own moment to armClockWakeLocked")
	}
}

// The pool has ONE wake timer, and it keeps the earliest moment asked for. A
// moment already past is armed a millisecond ahead — and must then be known as
// THAT moment: recorded as the past one, the next connection's later wake took
// it for a timer long fired and replaced it. Two connections whose cursors
// name different relays of one credential: the first's relay became usable
// while its hand-out was under way (a wake at once), the second parks on a
// relay half a minute from usable — and the first slept on.
func TestAnImmediateWakeIsNotReplacedByALaterOne(t *testing.T) {
	newPool := func(t *testing.T) *credPool {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		return newCredPool(ctx, 2, 2*time.Minute, "", nil)
	}
	// arm runs under ONE hold of the lock — the timer cannot fire between the
	// calls — and returns the channel a broadcast behind them closes.
	arm := func(cp *credPool, calls func()) <-chan struct{} {
		cp.mu.Lock()
		defer cp.mu.Unlock()
		ch := cp.slotAvailableCh
		calls()
		return ch
	}
	woken := func(ch <-chan struct{}, within time.Duration) (time.Duration, bool) {
		start := time.Now()
		select {
		case <-ch:
			return time.Since(start), true
		case <-time.After(within):
			return within, false
		}
	}
	past := func() time.Time { return time.Now().Add(-10 * time.Millisecond) }
	in := func(d time.Duration) time.Time { return time.Now().Add(d) }
	t.Run("at once, then a later one", func(t *testing.T) {
		cp := newPool(t)
		ch := arm(cp, func() { cp.armHealthWakeLocked(past()); cp.armHealthWakeLocked(in(30 * time.Second)) })
		if took, ok := woken(ch, time.Second); !ok {
			t.Fatal("a wake asked for at once was replaced by one half a minute away")
		} else if took > 200*time.Millisecond {
			t.Fatalf("the wake came after %s — want it at once", took.Round(time.Millisecond))
		}
	})
	t.Run("a later one, then at once", func(t *testing.T) {
		cp := newPool(t)
		ch := arm(cp, func() { cp.armHealthWakeLocked(in(30 * time.Second)); cp.armHealthWakeLocked(past()) })
		if took, ok := woken(ch, time.Second); !ok || took > 200*time.Millisecond {
			t.Fatalf("woken=%v after %s — a wake at once must take a later one's place", ok, took.Round(time.Millisecond))
		}
	})
	t.Run("an earlier one is kept", func(t *testing.T) {
		cp := newPool(t)
		ch := arm(cp, func() {
			cp.armHealthWakeLocked(in(300 * time.Millisecond))
			cp.armHealthWakeLocked(in(30 * time.Second))
		})
		if took, ok := woken(ch, 2*time.Second); !ok || took < 200*time.Millisecond {
			t.Fatalf("woken=%v after %s — want the earlier moment, about 300 ms", ok, took.Round(time.Millisecond))
		}
	})
	t.Run("an earlier one takes a later one's place", func(t *testing.T) {
		cp := newPool(t)
		ch := arm(cp, func() {
			cp.armHealthWakeLocked(in(30 * time.Second))
			cp.armHealthWakeLocked(in(300 * time.Millisecond))
		})
		if took, ok := woken(ch, 2*time.Second); !ok || took < 200*time.Millisecond {
			t.Fatalf("woken=%v after %s — want the earlier moment, about 300 ms", ok, took.Round(time.Millisecond))
		}
	})
	// The arm that must NOT wake: a later moment alone.
	t.Run("a later one alone", func(t *testing.T) {
		cp := newPool(t)
		ch := arm(cp, func() { cp.armHealthWakeLocked(in(30 * time.Second)) })
		if took, ok := woken(ch, 400*time.Millisecond); ok {
			t.Fatalf("woken after %s with the only wake half a minute away", took.Round(time.Millisecond))
		}
	})
	// The narrower window: the wake's moment has COME and the runtime has not
	// run its callback yet. With one P and this goroutine spinning, nothing
	// else can run — the timer is due and still stoppable when the later wake
	// is asked for.
	t.Run("due and not yet run, then a later one", func(t *testing.T) {
		defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
		cp := newPool(t)
		ch := arm(cp, func() {
			cp.armHealthWakeLocked(past())
			for start := time.Now(); time.Since(start) < 5*time.Millisecond; {
			}
			cp.armHealthWakeLocked(in(30 * time.Second))
		})
		if took, ok := woken(ch, time.Second); !ok {
			t.Fatal("a wake that was due and had not run yet was stopped and replaced by one half a minute away")
		} else if took > 200*time.Millisecond {
			t.Fatalf("the wake came after %s — want it at once", took.Round(time.Millisecond))
		}
	})
	// A wake that was GIVEN leaves nothing on record: the next one, later, is
	// armed and given too.
	t.Run("given, then asked again", func(t *testing.T) {
		cp := newPool(t)
		if _, ok := woken(arm(cp, func() { cp.armHealthWakeLocked(in(50 * time.Millisecond)) }), time.Second); !ok {
			t.Fatal("the precondition: the first wake was not given")
		}
		time.Sleep(20 * time.Millisecond) // the callback has let go of the lock
		cp.mu.Lock()
		left := cp.healthTimer != nil || !cp.healthWakeAt.IsZero()
		cp.mu.Unlock()
		if left {
			t.Fatal("a wake that was given is still on record as armed")
		}
		if took, ok := woken(arm(cp, func() { cp.armHealthWakeLocked(in(150 * time.Millisecond)) }), time.Second); !ok || took < 100*time.Millisecond {
			t.Fatalf("the next wake: woken=%v after %s — want it about 150 ms on", ok, took.Round(time.Millisecond))
		}
	})
	// The shape it was found in: one credential, two relays, two connections.
	t.Run("two connections on two relays of one credential", func(t *testing.T) {
		cp := newPool(t)
		c := &TURNCreds{Username: futureUser("two-relays"), Password: "p", Address: relayA, Addresses: []string{relayA, relayB}}
		asked := time.Now().Add(-50 * time.Millisecond) // conn 10's hand-out began then
		cp.mu.Lock()
		cp.placeLocked(1, credPoolEntry{addr: relayA, addrs: []string{relayA, relayB}, creds: c, ts: time.Now()})
		cp.histPtrLocked(1, relayA).availableAt = time.Now().Add(-10 * time.Millisecond) // out while that hand-out was under way
		cp.histPtrLocked(1, relayB).availableAt = time.Now().Add(30 * time.Second)
		cp.cursor[11] = 1 // conn 11 dials the second relay
		a, b := cp.peekAddrLocked(1, 10), cp.peekAddrLocked(1, 11)
		cp.mu.Unlock()
		if a != relayA || b != relayB {
			t.Fatalf("the precondition: conn 10 would dial %q and conn 11 %q — want the two relays", a, b)
		}
		ch := arm(cp, func() { cp.armClockWakeLocked(10, asked); cp.armClockWakeLocked(11, time.Now()) })
		if took, ok := woken(ch, time.Second); !ok {
			t.Fatal("conn 10's wake at once was replaced by conn 11's, half a minute away")
		} else if took > 200*time.Millisecond {
			t.Fatalf("the wake came after %s — want it at once", took.Round(time.Millisecond))
		}
	})
}

// The pause behind a FAILED mint (cooldownUntil) bars a new mint into its slot,
// and its end is what lets a waiting connection mint again — nothing announced
// it: the connections came back on their own timers, 2–7 s or a 30–60-s
// dormancy. It is announced where the pause BEGINS (both writers, one helper)
// and behind every hand-out that ends with no seat.
func TestAConnectionIsWokenAtAMintPausesEnd(t *testing.T) {
	cookieTestMode(t, "https://vk.ru/call/join/abcdef", "https://vk.ru/call/join/ghijkl")
	const noSlot, capPark = "no slot available", "cold-start cap"
	// slot 0 is full: ten seats on relayA. conns sizes the cold-start cap.
	pool := func(t *testing.T, size, conns int, pause time.Duration, fetch func(bool, int) (string, *TURNCreds, error)) *credPool {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		cp := newCredPool(ctx, size, pause, "", fetch)
		cp.setColdStartTarget(conns)
		c := &TURNCreds{Username: futureUser("full"), Password: "p", Address: relayA, Addresses: []string{relayA}}
		cp.mu.Lock()
		cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: c, ts: time.Now()})
		for i := 0; i < connsPerSlot; i++ {
			cp.seatLocked(0, relayA)
		}
		cp.mu.Unlock()
		return cp
	}
	paused := func(cp *credPool, slot int, d time.Duration) {
		cp.mu.Lock()
		cp.pool[slot].cooldownUntil = time.Now().Add(d)
		cp.mu.Unlock()
	}
	park := func(t *testing.T, cp *credPool, conn int, which string) *poolParkError {
		t.Helper()
		_, _, _, err := cp.get(conn, false)
		var p *poolParkError
		if !errors.As(err, &p) || !strings.Contains(p.msg, which) {
			t.Fatalf("conn %d: want the «%s» park, got %v", conn, which, err)
		}
		return p
	}
	woken := func(ch <-chan struct{}, within time.Duration) (time.Duration, bool) {
		start := time.Now()
		select {
		case <-ch:
			return time.Since(start), true
		case <-time.After(within):
			return within, false
		}
	}
	armed := func(cp *credPool) bool {
		cp.mu.Lock()
		defer cp.mu.Unlock()
		return !cp.healthWakeAt.IsZero()
	}
	var failed = errors.New("the mint failed")
	failing := func(bool, int) (string, *TURNCreds, error) { return "", nil, failed }
	// minting counts its calls and hands out a credential on relayB.
	minting := func(n *atomic.Int32) func(bool, int) (string, *TURNCreds, error) {
		return func(bool, int) (string, *TURNCreds, error) {
			k := n.Add(1)
			return relayB, &TURNCreds{Username: futureUser(fmt.Sprintf("minted-%d", k)), Password: "p", Address: relayB, Addresses: []string{relayB}}, nil
		}
	}

	// The connection whose own mint failed: it is told the failure, not a
	// park, and waits on the pool's current channel.
	t.Run("the connection whose own mint failed", func(t *testing.T) {
		cp := pool(t, 2, 20, 400*time.Millisecond, failing)
		_, _, _, err := cp.get(15, false)
		var p *poolParkError
		if !errors.Is(err, failed) || errors.As(err, &p) {
			t.Fatalf("the precondition: want the mint's own failure, got %v", err)
		}
		cp.mu.Lock()
		began := time.Now().Before(cp.pool[1].cooldownUntil)
		cp.mu.Unlock()
		if !began {
			t.Fatal("the precondition: the failed mint began no pause on slot 1")
		}
		took, ok := woken(cp.slotAvailableChannel(), 3*time.Second)
		if !ok {
			t.Fatal("the connection was not woken when the pause behind its failed mint ran out")
		}
		if took < 300*time.Millisecond || took > 900*time.Millisecond {
			t.Fatalf("woken after %s — want the pause's end, about 400 ms", took.Round(time.Millisecond))
		}
	})
	// A connection parked on "no slot" because the one slot it could mint into
	// is paused: woken at the pause's end, and then it mints.
	t.Run("parked on no slot, the mint target paused", func(t *testing.T) {
		var mints atomic.Int32
		cp := pool(t, 2, 20, 2*time.Minute, minting(&mints))
		paused(cp, 1, 400*time.Millisecond)
		p := park(t, cp, 15, noSlot)
		took, ok := woken(p.wake, 3*time.Second)
		if !ok {
			t.Fatal("the parked connection was not woken when the mint pause ran out")
		}
		if took < 300*time.Millisecond {
			t.Fatalf("woken after %s — before the pause ran out (400 ms)", took.Round(time.Millisecond))
		}
		if n := mints.Load(); n != 0 {
			t.Fatalf("%d mints before the pause's end — want none", n)
		}
		if _, _, slot, err := cp.get(15, false); err != nil || slot != 1 || mints.Load() != 1 {
			t.Fatalf("after the wake: slot %d, %v, %d mints — want a seat on slot 1 behind one mint", slot, err, mints.Load())
		}
	})
	// Two pauses: the wake comes at the nearest; parked again with the second
	// still running, the connection is woken at ITS end.
	t.Run("the next pause behind the first", func(t *testing.T) {
		cp := pool(t, 3, 30, 2*time.Minute, nil)
		paused(cp, 1, 300*time.Millisecond)
		paused(cp, 2, 900*time.Millisecond)
		took, ok := woken(park(t, cp, 25, noSlot).wake, 3*time.Second)
		if !ok || took > 600*time.Millisecond {
			t.Fatalf("the first wake: woken=%v after %s — want the NEAREST pause's end, about 300 ms", ok, took.Round(time.Millisecond))
		}
		cp.mu.Lock()
		cp.pool[1].fetching = true // another connection took slot 1 for its mint
		cp.mu.Unlock()
		if took, ok := woken(park(t, cp, 25, noSlot).wake, 3*time.Second); !ok {
			t.Fatal("parked again with the second pause still running, the connection was not woken at its end")
		} else if took < 300*time.Millisecond {
			t.Fatalf("the second wake came after %s — before the second pause ran out", took.Round(time.Millisecond))
		}
	})
	// The pause begins AFTER the connection parked — the grower's fill fails
	// while the connection waits on the cap for that very fetch. Only the
	// pause's own beginning can arm its end.
	t.Run("a pause begun by the grower's failed fill behind the park", func(t *testing.T) {
		release := make(chan struct{})
		cp := pool(t, 2, 20, 400*time.Millisecond, func(bool, int) (string, *TURNCreds, error) {
			<-release
			return "", nil, failed
		})
		done := make(chan bool, 1)
		go func() { done <- cp.tryFill(1, false, 0) }()
		for deadline := time.Now().Add(2 * time.Second); ; {
			cp.mu.Lock()
			fetching := cp.pool[1].fetching
			cp.mu.Unlock()
			if fetching {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the precondition: the grower's fill never began its fetch")
			}
			time.Sleep(time.Millisecond)
		}
		p := park(t, cp, 15, capPark)
		close(release)
		select {
		case filled := <-done:
			if filled {
				t.Fatal("the precondition: the grower's fill did not fail")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("the precondition: the grower's fill never returned")
		}
		took, ok := woken(p.wake, 3*time.Second)
		if !ok {
			t.Fatal("the pause the grower's failed fill began ran out and the parked connection was not woken")
		}
		if took < 300*time.Millisecond || took > 900*time.Millisecond {
			t.Fatalf("woken after %s — want the pause's end, about 400 ms behind the failure", took.Round(time.Millisecond))
		}
	})
	// The pause runs out while the hand-out is under way (during its mint into
	// another slot). It was running when the hand-out was asked — at once.
	t.Run("the pause runs out inside the hand-out", func(t *testing.T) {
		var n atomic.Int32
		cp := pool(t, 3, 30, 2*time.Minute, func(bool, int) (string, *TURNCreds, error) {
			if n.Add(1) == 1 {
				time.Sleep(150 * time.Millisecond)
				return relayC, &TURNCreds{Username: futureUser("minted-pending"), Password: "p", Address: relayC, Addresses: []string{relayC}}, nil
			}
			return relayB, &TURNCreds{Username: futureUser("minted-usable"), Password: "p", Address: relayB, Addresses: []string{relayB}}, nil
		})
		cp.mu.Lock()
		cp.relayUsedAt[relayC] = time.Now() // what the first mint brings is pending for minutes
		cp.mu.Unlock()
		paused(cp, 1, 50*time.Millisecond)
		p := park(t, cp, 25, "fresh credential is pending")
		if took, ok := woken(p.wake, 3*time.Second); !ok || took > 200*time.Millisecond {
			t.Fatalf("woken=%v after %s — the pause was out before the park; want the wake at once", ok, took.Round(time.Millisecond))
		}
		if _, _, slot, err := cp.get(25, false); err != nil || slot != 1 {
			t.Fatalf("after the wake: slot %d, %v — want a seat on slot 1 behind a mint", slot, err)
		}
	})
	// The clock's wake behind a hand-out that ended in the mint's own failure —
	// no park, no seat: the connection waits all the same.
	t.Run("a failed mint's return is woken at a pending clock's end", func(t *testing.T) {
		cp := pool(t, 3, 30, 2*time.Minute, failing)
		c := &TURNCreds{Username: futureUser("pending"), Password: "p", Address: relayB, Addresses: []string{relayB}}
		cp.mu.Lock()
		cp.placeLocked(1, credPoolEntry{addr: relayB, addrs: []string{relayB}, creds: c, ts: time.Now()})
		cp.pool[1].availableAt = time.Now().Add(400 * time.Millisecond)
		cp.mu.Unlock()
		_, _, _, err := cp.get(25, false)
		var p *poolParkError
		if !errors.Is(err, failed) || errors.As(err, &p) {
			t.Fatalf("the precondition: want the mint's own failure, got %v", err)
		}
		took, ok := woken(cp.slotAvailableChannel(), 3*time.Second)
		if !ok {
			t.Fatal("behind its failed mint the connection was not woken when another slot's clock ran out")
		}
		if took < 300*time.Millisecond || took > 900*time.Millisecond {
			t.Fatalf("woken after %s — want the pending clock's end, about 400 ms", took.Round(time.Millisecond))
		}
		if _, _, slot, err := cp.get(25, false); err != nil || slot != 1 {
			t.Fatalf("after the wake: slot %d, %v — want a seat on slot 1", slot, err)
		}
	})
	// The arms that must NOT wake.
	t.Run("a pause out before the hand-out was asked arms nothing", func(t *testing.T) {
		cp := pool(t, 2, 20, 2*time.Minute, nil)
		paused(cp, 1, -time.Second)
		cp.mu.Lock()
		cp.pool[1].fetching = true // held by a fetch in flight: the cap parks the caller
		cp.mu.Unlock()
		p := park(t, cp, 15, capPark)
		if took, ok := woken(p.wake, 700*time.Millisecond); ok {
			t.Fatalf("woken after %s with no pause running — a wake for a pause already out", took.Round(time.Millisecond))
		}
		if armed(cp) {
			t.Fatal("a wake is on record for a pause that was out before the hand-out was asked")
		}
	})
	t.Run("a seat taken arms nothing", func(t *testing.T) {
		cp := pool(t, 3, 30, 2*time.Minute, nil)
		c := &TURNCreds{Username: futureUser("usable"), Password: "p", Address: relayB, Addresses: []string{relayB}}
		cp.mu.Lock()
		cp.placeLocked(1, credPoolEntry{addr: relayB, addrs: []string{relayB}, creds: c, ts: time.Now()})
		cp.mu.Unlock()
		paused(cp, 2, time.Minute)
		if _, _, slot, err := cp.get(15, false); err != nil || slot != 1 {
			t.Fatalf("the precondition: slot %d, %v — want a seat on slot 1", slot, err)
		}
		if armed(cp) {
			t.Fatal("a hand-out that seated its connection armed a wake for another slot's mint pause")
		}
	})
}

// A mint pause begins in ONE place — the helper that also arms the wake for
// its end — and the end of every hand-out asks for the nearest pause's end
// with the hand-out's own moment.
func TestAMintPauseBeginsInOnePlace(t *testing.T) {
	writes := 0
	for _, f := range []string{"creds.go", "credpool_relay.go", "tcphold.go", "relayhist.go", "seatcool.go", "quotabreaker.go", "credpool.go"} {
		writes += strings.Count(goFile(t, f), ".cooldownUntil = ")
	}
	if writes != 1 {
		t.Fatalf("cooldownUntil is written in %d places — want one, beginMintPauseLocked", writes)
	}
	body := goFuncBody(t, "credpool_relay.go", "func (cp *credPool) beginMintPauseLocked(")
	if !strings.Contains(body, ".cooldownUntil = ") || !strings.Contains(body, "cp.armHealthWakeLocked(") {
		t.Fatal("beginMintPauseLocked does not both begin the pause and arm the wake for its end")
	}
	if !strings.Contains(goFuncBody(t, "credpool_relay.go", "func (cp *credPool) wakeUnseatedAtNextEnd("), "\tcp.armNextEndsLocked(connIdx, asked)\n") {
		t.Fatal("the end of a hand-out does not arm the next ends with its own moment")
	}
	if next := goFuncBody(t, "credpool_relay.go", "func (cp *credPool) armNextEndsLocked("); !strings.Contains(next, "\tcp.armMintPauseWakeLocked(asked)\n") || !strings.Contains(next, "\tcp.armClockWakeLocked(connIdx, asked)\n") {
		t.Fatal("armNextEndsLocked does not arm both the nearest clock's end and the nearest mint pause's")
	}
}

// A hand-out that ends in its mint's own failure returns that failure — and
// with it the slot-available channel that was CURRENT under the pool's lock,
// as a park does. The wake armed behind such a hand-out can be a millisecond
// away (another slot's pause ran out during the mint): a channel asked for
// AFTER the return is already the next one, and the connection slept its 2–7 s
// or a dormancy for a broadcast that had happened.
func TestAFailedMintCarriesTheChannelItsWakeCloses(t *testing.T) {
	failed := errors.New("the mint failed")
	pool := func(t *testing.T, fetch func(bool, int) (string, *TURNCreds, error)) *credPool {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		cp := newCredPool(ctx, 3, 2*time.Minute, "", fetch)
		cp.setColdStartTarget(30)
		c := &TURNCreds{Username: futureUser("full"), Password: "p", Address: relayA, Addresses: []string{relayA}}
		cp.mu.Lock()
		cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: c, ts: time.Now()})
		for i := 0; i < connsPerSlot; i++ {
			cp.seatLocked(0, relayA)
		}
		cp.mu.Unlock()
		return cp
	}
	t.Run("the wake a millisecond behind the return", func(t *testing.T) {
		cp := pool(t, func(bool, int) (string, *TURNCreds, error) {
			time.Sleep(150 * time.Millisecond)
			return "", nil, failed
		})
		p := &Proxy{credPool: cp}
		cp.mu.Lock()
		cp.pool[1].cooldownUntil = time.Now().Add(50 * time.Millisecond) // out while the mint into slot 2 is under way
		cp.mu.Unlock()
		atTheDecision := cp.slotAvailableChannel()
		_, _, _, err := cp.get(25, false)
		var park *poolParkError
		if !errors.Is(err, failed) || errors.As(err, &park) {
			t.Fatalf("the precondition: want the mint's own failure, got %v", err)
		}
		time.Sleep(30 * time.Millisecond) // the gap between the pool's return and the retry's wait
		if !isClosed(atTheDecision) || isClosed(cp.slotAvailableChannel()) {
			t.Fatal("the precondition: the wake armed behind the hand-out has not been given inside the gap")
		}
		if got := p.wakeChannelFor(err); !isClosed(got) {
			t.Fatal("behind a failed mint the retry waits on a channel asked for after the wake — the broadcast is lost")
		}
		if got := p.wakeChannelFor(fmt.Errorf("session: %w", err)); !isClosed(got) {
			t.Fatal("the failed mint's channel is not found through a wrapping")
		}
	})
	// What the error IS stays what it was: the retry floor's class, a captcha.
	t.Run("the failure keeps its class", func(t *testing.T) {
		cp := pool(t, func(bool, int) (string, *TURNCreds, error) { return "", nil, failed })
		_, _, _, err := cp.get(25, false)
		if !errors.Is(err, failed) || !isNetworkClassFailure(err) {
			t.Fatalf("a failed mint: errors.Is=%v network-class=%v — want both", errors.Is(err, failed), isNetworkClassFailure(err))
		}
		if err.Error() != failed.Error() {
			t.Fatalf("the failure's text changed: %q", err.Error())
		}
		var mint *mintFailedError
		if !errors.As(err, &mint) || mint.wake != cp.slotAvailableChannel() || !isPoolRefusal(err) {
			t.Fatal("the failed mint's error does not carry the pool's current channel, or is not the pool's refusal")
		}
		if isPoolRefusal(failed) || isPoolRefusal(nil) {
			t.Fatal("an error that did not come from the pool reads as the pool's refusal")
		}
		cp = pool(t, func(bool, int) (string, *TURNCreds, error) { return "", nil, &CaptchaRequiredError{SID: "s"} })
		_, _, _, err = cp.get(25, false)
		var captcha *CaptchaRequiredError
		if !errors.As(err, &captcha) || captcha.SID != "s" || isNetworkClassFailure(err) {
			t.Fatalf("a captcha behind a mint: found=%v network-class=%v — want it found and not the network's", errors.As(err, &captcha), isNetworkClassFailure(err))
		}
	})
}

// The bootstrap's wait between conn 0's attempts listens to the pool when the
// failure was the pool's own — a park, or its failed mint: the progressive
// backoff is the upper bound, not the wait. Two slots, both paused behind
// failed mints, no slot saturated: the next attempt was due 10–60 s on while a
// pause ran out — and the app gives a start 120 s.
func TestTheBootstrapsBackoffIsCutByThePoolsSignal(t *testing.T) {
	type call struct {
		at  time.Time
		err error
	}
	// run starts the bootstrap with hook as conn 0's session and returns the
	// recorded attempts (each: when it ended, with what) and a stop.
	run := func(t *testing.T, cp *credPool, ctx context.Context, session func(p *Proxy) error) (func() []call, func()) {
		var mu sync.Mutex
		var calls []call
		p := &Proxy{ctx: ctx, sessCtx: ctx, credPool: cp}
		p.sessionHook = func(hctx context.Context, connIdx int) error {
			err := session(p)
			mu.Lock()
			calls = append(calls, call{time.Now(), err})
			mu.Unlock()
			if err == nil {
				<-hctx.Done() // a seat: the session "runs" until the test stops it
				return hctx.Err()
			}
			return err
		}
		done := make(chan struct{})
		go func() { defer close(done); _ = p.startConnections() }()
		return func() []call {
				mu.Lock()
				defer mu.Unlock()
				return append([]call(nil), calls...)
			}, func() {
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					t.Error("the bootstrap did not return after its context ended")
				}
			}
	}
	waitFor := func(seen func() []call, n int, within time.Duration) []call {
		for deadline := time.Now().Add(within); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			if c := seen(); len(c) >= n {
				return c
			}
		}
		return seen()
	}
	newPool := func(ctx context.Context, fetch func(bool, int) (string, *TURNCreds, error)) *credPool {
		cp := newCredPool(ctx, 2, 2*time.Minute, "", fetch)
		cp.setColdStartTarget(20)
		return cp
	}
	minted := func(bool, int) (string, *TURNCreds, error) {
		return relayB, &TURNCreds{Username: futureUser("minted"), Password: "p", Address: relayB, Addresses: []string{relayB}}, nil
	}
	throughThePool := func(p *Proxy) error {
		_, _, _, _, err := p.resolveTURNAddr(context.Background(), 0, false)
		return err
	}

	// The review's shape: both slots paused, the first pause runs out.
	t.Run("parked on no slot, a pause runs out", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cp := newPool(ctx, minted)
		cp.mu.Lock()
		cp.pool[0].cooldownUntil = time.Now().Add(400 * time.Millisecond)
		cp.pool[1].cooldownUntil = time.Now().Add(time.Minute)
		cp.mu.Unlock()
		seen, stopped := run(t, cp, ctx, throughThePool)
		c := waitFor(seen, 2, 3*time.Second)
		cancel()
		stopped()
		var park *poolParkError
		if len(c) < 1 || !errors.As(c[0].err, &park) {
			t.Fatalf("the precondition: the first attempt must park on the paused pool, got %v", c)
		}
		if len(c) < 2 {
			t.Fatal("the pause ran out and the bootstrap made no second attempt in 3 s — it waited its backoff out (10 s)")
		}
		if took := c[1].at.Sub(c[0].at); took < 300*time.Millisecond || c[1].err != nil {
			t.Fatalf("the second attempt: %s behind the first, %v — want it at the pause's end (about 400 ms) with a seat", took.Round(time.Millisecond), c[1].err)
		}
	})
	// A failed mint with the wake at once: another slot's pause ran out during
	// the mint. The failure is the network's class — the wake is held back
	// under the retry floor (250 ms behind a first failure), as in a
	// connection's own retry; it is not thrown away and not obeyed at once.
	t.Run("a failed mint, the wake at once, held under the floor", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var n atomic.Int32
		cp := newPool(ctx, func(b bool, slot int) (string, *TURNCreds, error) {
			if n.Add(1) == 1 {
				time.Sleep(150 * time.Millisecond)
				return "", nil, errors.New("mint: dial tcp: connect: network is unreachable")
			}
			return minted(b, slot)
		})
		cp.mu.Lock()
		cp.pool[1].cooldownUntil = time.Now().Add(50 * time.Millisecond) // out during the first mint
		cp.mu.Unlock()
		seen, stopped := run(t, cp, ctx, throughThePool)
		c := waitFor(seen, 2, 3*time.Second)
		cancel()
		stopped()
		if len(c) < 1 || c[0].err == nil || !isNetworkClassFailure(c[0].err) {
			t.Fatalf("the precondition: the first attempt must end in the mint's failure, got %v", c)
		}
		if len(c) < 2 {
			t.Fatal("the other slot's pause was out and the bootstrap made no second attempt in 3 s")
		}
		if took := c[1].at.Sub(c[0].at); took < 200*time.Millisecond || c[1].err != nil {
			t.Fatalf("the second attempt: %s behind the failure, %v — want it held to the floor (250 ms) and seated", took.Round(time.Millisecond), c[1].err)
		}
	})
	// The arm that must NOT be cut: a failure that is not the pool's.
	t.Run("a failure that is not the pool's waits its backoff", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cp := newPool(ctx, minted)
		seen, stopped := run(t, cp, ctx, func(*Proxy) error { return errors.New("DTLS handshake: timeout") })
		if c := waitFor(seen, 1, 2*time.Second); len(c) < 1 {
			t.Fatal("the precondition: no first attempt")
		}
		time.Sleep(100 * time.Millisecond)
		cp.broadcastSlotAvailable()
		time.Sleep(1200 * time.Millisecond)
		c := seen()
		cancel()
		stopped()
		if len(c) != 1 {
			t.Fatalf("%d attempts — a broadcast of the pool cut the backoff behind a failure that was not the pool's", len(c))
		}
	})
}

type bootAttempt struct {
	at  time.Time
	err error
}

// bootstrapUnderTest runs startConnections with session as conn 0's session:
// it returns the attempts made so far (each: when it ended, with what) and the
// channel startConnections' own return arrives on. A session that takes a seat
// "runs" until ctx ends.
func bootstrapUnderTest(cp *credPool, ctx context.Context, session func(p *Proxy) error) (func() []bootAttempt, <-chan error) {
	var mu sync.Mutex
	var calls []bootAttempt
	p := &Proxy{ctx: ctx, sessCtx: ctx, credPool: cp}
	p.captchaWaiterActive.Store(true) // a captcha-pending start spawns no waiter here
	p.sessionHook = func(hctx context.Context, connIdx int) error {
		err := session(p)
		mu.Lock()
		calls = append(calls, bootAttempt{time.Now(), err})
		mu.Unlock()
		if err == nil {
			<-hctx.Done()
			return hctx.Err()
		}
		return err
	}
	done := make(chan error, 1)
	go func() { done <- p.startConnections() }()
	return func() []bootAttempt {
		mu.Lock()
		defer mu.Unlock()
		return append([]bootAttempt(nil), calls...)
	}, done
}

// An attempt the pool's signal brings is EXTRA: one inside each backoff
// interval, beside the bootstrap's seven — and when it fails too, the next
// scheduled attempt keeps its time. With every wake spending one of the seven
// (97dfc87), a row of mint pauses running out while the network was still
// down used the budget up in seconds, where the parent waited the network out.
func TestEarlyAttemptsDoNotUseUpTheBootstrapsBudget(t *testing.T) {
	down := errors.New("mint: dial tcp: connect: network is unreachable")
	throughThePool := func(p *Proxy) error {
		_, _, _, _, err := p.resolveTURNAddr(context.Background(), 0, false)
		return err
	}
	pausedPool := func(ctx context.Context, slots int, fetch func(bool, int) (string, *TURNCreds, error), ends ...time.Duration) *credPool {
		cp := newCredPool(ctx, slots, 2*time.Minute, "", fetch)
		cp.setColdStartTarget(10 * slots)
		cp.mu.Lock()
		for i, d := range ends {
			cp.pool[i].cooldownUntil = time.Now().Add(d)
		}
		cp.mu.Unlock()
		return cp
	}
	stop := func(t *testing.T, cancel context.CancelFunc, done <-chan error) {
		t.Helper()
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("the bootstrap did not return after its context ended")
		}
	}
	// Eight pauses running out 300 ms apart, every mint failing: ONE early
	// attempt, then nothing until the scheduled one (10 s on).
	t.Run("a row of pauses running out, the network down", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var ends []time.Duration
		for i := 1; i <= 8; i++ {
			ends = append(ends, time.Duration(i)*300*time.Millisecond)
		}
		cp := pausedPool(ctx, 8, func(bool, int) (string, *TURNCreds, error) { return "", nil, down }, ends...)
		seen, done := bootstrapUnderTest(cp, ctx, throughThePool)
		time.Sleep(2500 * time.Millisecond)
		c := seen()
		gaveUp := false
		select {
		case <-done:
			gaveUp = true
		default:
		}
		stop(t, cancel, done)
		if gaveUp {
			t.Fatal("the bootstrap gave up inside 2.5 s")
		}
		if len(c) != 2 {
			t.Fatalf("%d attempts in 2.5 s — want two: the first and ONE early attempt at the first pause's end; each further wake spends the bootstrap's budget", len(c))
		}
		var park *poolParkError
		if !errors.As(c[0].err, &park) || !errors.Is(c[1].err, down) {
			t.Fatalf("the precondition: want a park, then the early attempt's failed mint — got %v", c)
		}
		if took := c[1].at.Sub(c[0].at); took < 200*time.Millisecond || took > 900*time.Millisecond {
			t.Fatalf("the early attempt came %s behind the first — want the first pause's end, about 300 ms", took.Round(time.Millisecond))
		}
	})
	// A captcha met by the early attempt ends the attempts at once, as one met
	// by a scheduled attempt does.
	t.Run("a captcha on the early attempt", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cp := pausedPool(ctx, 2, func(bool, int) (string, *TURNCreds, error) { return "", nil, &CaptchaRequiredError{SID: "s"} },
			300*time.Millisecond, time.Minute)
		seen, done := bootstrapUnderTest(cp, ctx, throughThePool)
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("a captcha-pending start returns nil, got %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("the early attempt met a captcha and the bootstrap went on waiting for its scheduled attempt")
		}
		if c := seen(); len(c) != 2 {
			t.Fatalf("%d attempts — want two: the park and the early attempt that met the captcha", len(c))
		}
	})
	// What the wait's ends come to in startConnections: an early attempt that
	// came up, or met a captcha, leaves the attempts' loop — a scheduled
	// attempt behind it would start a second conn 0. (That the wait REPORTS
	// those ends is tested on bootstrapWait itself.)
	t.Run("the early attempt's ends leave the attempts' loop (a scan)", func(t *testing.T) {
		body := goFuncBody(t, "proxy.go", "func (p *Proxy) startConnections() error {")
		for _, want := range []string{
			"\t\tcase bootWaitEarlyUp: \n\t\t\terr = nil\n\t\t\tbreak attempts\n", // goFuncBody drops the comments
			"\t\tcase bootWaitEarlyCaptcha: \n\t\t\terr = earlyErr\n\t\t\tbreak attempts\n",
		} {
			if !strings.Contains(body, want) {
				t.Fatalf("startConnections lacks %q", want)
			}
		}
		if n := strings.Count(body, "spawnConn0()"); n != 2 {
			t.Fatalf("startConnections calls spawnConn0() from %d places, want 2 — the first attempt and the scheduled one; the early one is bootstrapWait's", n)
		}
	})
	// The scheduled attempt keeps its time: 10 s behind the first failure,
	// whatever the early attempt at 4 s came to.
	t.Run("the scheduled attempt keeps its time", func(t *testing.T) {
		if os.Getenv("VKTP_SLOW") == "" {
			t.Skip("waits the bootstrap's own 10-s backoff: set VKTP_SLOW=1 (tools/test.sh and the sabotage runner do)")
		}
		ctx, cancel := context.WithCancel(context.Background())
		cp := pausedPool(ctx, 2, func(bool, int) (string, *TURNCreds, error) { return "", nil, down }, 4*time.Second, time.Minute)
		seen, done := bootstrapUnderTest(cp, ctx, throughThePool)
		time.Sleep(11500 * time.Millisecond)
		c := seen()
		stop(t, cancel, done)
		if len(c) != 3 {
			t.Fatalf("%d attempts in 11.5 s — want three: the first, the early one (4 s) and the scheduled one (10 s)", len(c))
		}
		early, scheduled := c[1].at.Sub(c[0].at), c[2].at.Sub(c[0].at)
		if early < 3500*time.Millisecond || early > 5*time.Second || !errors.Is(c[1].err, down) {
			t.Fatalf("the early attempt: %s behind the first, %v — want the pause's end (4 s) and the mint's failure", early.Round(time.Millisecond), c[1].err)
		}
		if scheduled < 9500*time.Millisecond || scheduled > 11*time.Second {
			t.Fatalf("the scheduled attempt came %s behind the first — want its own time, 10 s", scheduled.Round(time.Millisecond))
		}
	})
}

// The bootstrap's OTHER wait — a pool with a saturated slot and nothing
// available — listens to the pool for what it was built for: a wake that
// leaves a slot AVAILABLE (a bench ran out, a fill landed) is the scheduled
// attempt, as ever. A wake that leaves nothing available (a mint pause's end,
// a relay clock's) is EARLY: one extra attempt an interval, beside the seven,
// held under the retry floor behind a network-class failure — and the wait
// goes on listening. With every wake an attempt, a row of mint pauses running
// out used the seven up in 1.8 s where the code before the pause's wake was
// still waiting the bench out.
func TestTheBootstrapsWaitOnASaturatedPoolSpendsNoAttemptOnAnEarlyWake(t *testing.T) {
	down := errors.New("mint: dial tcp: connect: network is unreachable")
	throughThePool := func(p *Proxy) error {
		_, _, _, _, err := p.resolveTURNAddr(context.Background(), 0, false)
		return err
	}
	// slot 0 holds a credential benched for ten minutes, nobody seated on it;
	// the slots behind it are paused, each to its end.
	saturated := func(ctx context.Context, slots int, fetch func(bool, int) (string, *TURNCreds, error), ends ...time.Duration) *credPool {
		cp := newCredPool(ctx, slots, 2*time.Minute, "", fetch)
		cp.setColdStartTarget(10 * slots)
		cp.mu.Lock()
		cp.pool[0] = credPoolEntry{addr: relayA, ts: time.Now(), creds: &TURNCreds{Username: futureUser("benched"), Password: "p", Address: relayA, Addresses: []string{relayA}}}
		cp.pool[0].saturatedUntil = time.Now().Add(10 * time.Minute)
		for i, d := range ends {
			cp.pool[i+1].cooldownUntil = time.Now().Add(d)
		}
		cp.mu.Unlock()
		return cp
	}
	benchEnds := func(cp *credPool) {
		cp.mu.Lock()
		cp.pool[0].saturatedUntil = time.Time{}
		cp.mu.Unlock()
		cp.broadcastSlotAvailable()
	}
	waitFor := func(seen func() []bootAttempt, n int, within time.Duration) []bootAttempt {
		for deadline := time.Now().Add(within); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			if c := seen(); len(c) >= n {
				return c
			}
		}
		return seen()
	}
	stop := func(t *testing.T, cancel context.CancelFunc, done <-chan error) {
		t.Helper()
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("the bootstrap did not return after its context ended")
		}
	}
	failing := func(bool, int) (string, *TURNCreds, error) { return "", nil, down }
	rowOfPauses := func(n int) []time.Duration {
		var ends []time.Duration
		for i := 1; i <= n; i++ {
			ends = append(ends, time.Duration(i)*300*time.Millisecond)
		}
		return ends
	}

	// What this wait listens to does not depend on the failure before it: a
	// saturated pool has no seat to have failed behind, and a bench's end is
	// what the wait is for. Behind a failure that told the pool nothing (the
	// ordinary backoff is deaf behind one) the bench's end is still heard.
	t.Run("behind a failure that told the pool nothing the bench's end is still heard", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cp := saturated(ctx, 2, failing, 10*time.Minute)
		if sat, total, longest := cp.saturationSnapshot(); sat != 1 || total != 2 || longest < 9*time.Minute {
			t.Fatalf("the precondition: %d saturated of %d, the longest bench %s", sat, total, longest)
		}
		var calls atomic.Int32
		seen, done := bootstrapUnderTest(cp, ctx, func(p *Proxy) error {
			if calls.Add(1) == 1 {
				return errors.New("SRTP setup: handshake timeout") // the network's class; the pool was not asked and not told
			}
			return throughThePool(p)
		})
		time.Sleep(300 * time.Millisecond)
		benchEnds(cp)
		c := waitFor(seen, 2, 3*time.Second)
		stop(t, cancel, done)
		if len(c) != 2 || c[1].err != nil {
			t.Fatalf("%d attempts in 3 s — the bench ended at 0.3 s and the wait, begun behind a failure that told the pool nothing, did not hear it", len(c))
		}
		if took := c[1].at.Sub(c[0].at); took < 250*time.Millisecond || took > time.Second {
			t.Fatalf("the second attempt %s behind the first — want it at the bench's end (0.3 s)", took.Round(time.Millisecond))
		}
	})
	t.Run("a row of pauses running out, the network down", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cp := saturated(ctx, 8, failing, rowOfPauses(7)...)
		if sat, total, longest := cp.saturationSnapshot(); sat != 1 || total != 8 || longest < 9*time.Minute {
			t.Fatalf("the precondition: %d of %d slots saturated, the longest %s — want one of eight, about ten minutes", sat, total, longest)
		}
		seen, done := bootstrapUnderTest(cp, ctx, throughThePool)
		time.Sleep(2500 * time.Millisecond)
		c := seen()
		gaveUp := false
		select {
		case <-done:
			gaveUp = true
		default:
		}
		if gaveUp {
			cancel()
			t.Fatal("the bootstrap gave up inside 2.5 s — the wakes of the pauses' ends spent its seven attempts")
		}
		stop(t, cancel, done)
		if len(c) != 2 || !errors.Is(c[0].err, down) || !errors.Is(c[1].err, down) {
			t.Fatalf("%d attempts in 2.5 s (%v) — want two failed mints: the first and ONE early attempt at the first pause's end", len(c), c)
		}
		if took := c[1].at.Sub(c[0].at); took < 200*time.Millisecond || took > 900*time.Millisecond {
			t.Fatalf("the early attempt came %s behind the first — want the first pause's end, about 300 ms", took.Round(time.Millisecond))
		}
	})
	// Behind a failed early attempt the wait still LISTENS: the bench runs out,
	// a slot is available — the scheduled attempt, at once.
	t.Run("behind the early attempt a wake with a slot available is obeyed", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cp := saturated(ctx, 8, failing, rowOfPauses(7)...)
		seen, done := bootstrapUnderTest(cp, ctx, throughThePool)
		if c := waitFor(seen, 2, 2*time.Second); len(c) != 2 {
			t.Fatalf("the precondition: %d attempts, want the first and the early one", len(c))
		}
		time.Sleep(700 * time.Millisecond) // two more pauses run out meanwhile: wakes with nothing available
		before := time.Now()
		benchEnds(cp)
		c := waitFor(seen, 3, 2*time.Second)
		stop(t, cancel, done)
		if len(c) != 3 {
			t.Fatalf("%d attempts — the bench ran out behind a failed early attempt and the wait did not hear it", len(c))
		}
		if took := c[2].at.Sub(before); c[2].err != nil || took > 500*time.Millisecond {
			t.Fatalf("the attempt behind the bench's end: %s on, %v — want it at once, with a seat", took.Round(time.Millisecond), c[2].err)
		}
	})
	// A wake that brings an available slot is no early attempt: it is not held
	// under the floor, though the failure before it was the network's.
	t.Run("a wake with a slot available is not held under the floor", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cp := saturated(ctx, 2, failing, time.Minute)
		seen, done := bootstrapUnderTest(cp, ctx, throughThePool)
		c := waitFor(seen, 1, 2*time.Second)
		if len(c) != 1 || !isNetworkClassFailure(c[0].err) {
			t.Fatalf("the precondition: want one attempt ended in the mint's failure, got %v", c)
		}
		benchEnds(cp)
		c = waitFor(seen, 2, 2*time.Second)
		stop(t, cancel, done)
		if len(c) != 2 || c[1].err != nil {
			t.Fatalf("the bench ran out: %v — want a second attempt with a seat", c)
		}
		if took := c[1].at.Sub(c[0].at); took > 200*time.Millisecond {
			t.Fatalf("the attempt behind the bench's end came %s behind the failure — held under the floor (250 ms); this wake is what the wait is for", took.Round(time.Millisecond))
		}
	})
	// The early attempt behind a network-class failure IS held under the floor.
	t.Run("the early attempt is held under the floor", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var n atomic.Int32
		cp := saturated(ctx, 2, func(bool, int) (string, *TURNCreds, error) {
			if n.Add(1) == 1 {
				time.Sleep(150 * time.Millisecond)
				return "", nil, down
			}
			return relayB, &TURNCreds{Username: futureUser("minted"), Password: "p", Address: relayB, Addresses: []string{relayB}}, nil
		}, 50*time.Millisecond) // slot 1's pause is out during the first mint: the wake at once
		seen, done := bootstrapUnderTest(cp, ctx, throughThePool)
		c := waitFor(seen, 2, 3*time.Second)
		stop(t, cancel, done)
		if len(c) != 2 || !errors.Is(c[0].err, down) || c[1].err != nil {
			t.Fatalf("want the failed mint, then the early attempt seated: %v", c)
		}
		if took := c[1].at.Sub(c[0].at); took < 200*time.Millisecond {
			t.Fatalf("the early attempt came %s behind a network-class failure — want it held to the floor (250 ms)", took.Round(time.Millisecond))
		}
	})
	// Behind a wake the pool's current channel is taken FIRST and its state
	// asked behind it — a broadcast between the two would otherwise close a
	// channel nobody holds. A matter of order no timing test can pin: a scan.
	t.Run("the channel is taken before the state is asked (a scan)", func(t *testing.T) {
		body := goFuncBody(t, "proxy.go", "func (p *Proxy) bootstrapWait(")
		if !strings.Contains(body, "\t\tslotCh = p.wakeChannelFor(nil)\n\t\tlook := p.credPool.lookOfWaiter(0)\n") {
			t.Fatal("behind a wake the bootstrap's wait does not take the pool's channel right before it asks the pool's state")
		}
	})
	t.Run("a captcha on the early attempt", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var n atomic.Int32
		cp := saturated(ctx, 2, func(bool, int) (string, *TURNCreds, error) {
			if n.Add(1) == 1 {
				return "", nil, down
			}
			return "", nil, &CaptchaRequiredError{SID: "s"}
		}, 300*time.Millisecond)
		seen, done := bootstrapUnderTest(cp, ctx, throughThePool)
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("a captcha-pending start returns nil, got %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("the early attempt met a captcha and the bootstrap went on waiting")
		}
		if c := seen(); len(c) != 2 {
			t.Fatalf("%d attempts — want two: the failed mint and the early attempt that met the captcha", len(c))
		}
	})
}

// Behind its one early attempt the bootstrap still HEARS the pool (the review
// of eba077f): a seat that appears is taken at once, in either wait; a wake it
// passes over arms the pool's next one (the pool keeps ONE timer, and only a
// hand-out armed it); and on a saturated pool a slot that opens for a mint
// brings the scheduled attempt forward to the ordinary backoff's time.
func TestBehindAnEarlyAttemptTheBootstrapStillHearsThePool(t *testing.T) {
	down := errors.New("mint: dial tcp: connect: network is unreachable")
	failing := func(bool, int) (string, *TURNCreds, error) { return "", nil, down }
	throughThePool := func(p *Proxy) error {
		_, _, _, _, err := p.resolveTURNAddr(context.Background(), 0, false)
		return err
	}
	cred := func(tag string, relays ...string) *TURNCreds {
		return &TURNCreds{Username: futureUser(tag), Password: "p", Address: relays[0], Addresses: relays}
	}
	waitFor := func(seen func() []bootAttempt, n int, within time.Duration) []bootAttempt {
		for deadline := time.Now().Add(within); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			if c := seen(); len(c) >= n {
				return c
			}
		}
		return seen()
	}
	stop := func(t *testing.T, cancel context.CancelFunc, done <-chan error) {
		t.Helper()
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("the bootstrap did not return after its context ended")
		}
	}
	// thirdAtTheSeat: the first attempt, the early one, and a third when the
	// seat appears — about 1.2 s behind the first, seated.
	thirdAtTheSeat := func(t *testing.T, c []bootAttempt, what string) {
		t.Helper()
		if len(c) != 3 {
			t.Fatalf("%d attempts in 3 s — %s and the bootstrap did not hear it", len(c), what)
		}
		if took := c[2].at.Sub(c[0].at); c[2].err != nil || took < 900*time.Millisecond || took > 2*time.Second {
			t.Fatalf("the third attempt: %s behind the first, %v — want it when the seat appears (about 1.2 s), seated", took.Round(time.Millisecond), c[2].err)
		}
	}

	// The backoff: a pause runs out (the early attempt, a failed mint), then
	// ANOTHER credential's clock runs out — a seat. It was deaf to its due.
	t.Run("the backoff: a seat appears behind the early attempt", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cp := newCredPool(ctx, 2, 2*time.Minute, "", failing)
		cp.setColdStartTarget(20)
		cp.mu.Lock()
		cp.pool[0].cooldownUntil = time.Now().Add(300 * time.Millisecond)
		cp.placeLocked(1, credPoolEntry{addr: relayB, addrs: []string{relayB}, creds: cred("pending", relayB), ts: time.Now()})
		cp.histPtrLocked(1, relayB).availableAt = time.Now().Add(1200 * time.Millisecond)
		cp.mu.Unlock()
		if sat, _, _ := cp.saturationSnapshot(); sat != 0 {
			t.Fatalf("the precondition: %d slots saturated, want none — the backoff's wait", sat)
		}
		seen, done := bootstrapUnderTest(cp, ctx, throughThePool)
		c := waitFor(seen, 3, 3*time.Second)
		stop(t, cancel, done)
		thirdAtTheSeat(t, c, "another credential's clock ran out behind the early attempt")
	})
	// The backoff: a mint fails with the network's kind of error, and a moment
	// LATER another credential's clock runs out — a wake that brings a seat
	// (out during the mint, the hand-out itself would have taken it). In the
	// backoff that attempt is held under the floor like any other a wake
	// brings behind such a failure.
	t.Run("the backoff: a seat right behind a network-class failure is held under the floor", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cp := newCredPool(ctx, 2, 2*time.Minute, "", func(bool, int) (string, *TURNCreds, error) {
			time.Sleep(100 * time.Millisecond)
			return "", nil, down
		})
		cp.setColdStartTarget(20)
		cp.mu.Lock()
		cp.placeLocked(1, credPoolEntry{addr: relayB, addrs: []string{relayB}, creds: cred("pending", relayB), ts: time.Now()})
		cp.histPtrLocked(1, relayB).availableAt = time.Now().Add(250 * time.Millisecond)
		cp.mu.Unlock()
		seen, done := bootstrapUnderTest(cp, ctx, throughThePool)
		c := waitFor(seen, 2, 3*time.Second)
		stop(t, cancel, done)
		if len(c) != 2 || !errors.Is(c[0].err, down) || c[1].err != nil {
			t.Fatalf("want the failed mint, then a seat on the credential whose clock ran out: %v", c)
		}
		if took := c[1].at.Sub(c[0].at); took < 200*time.Millisecond {
			t.Fatalf("the attempt came %s behind a network-class failure (the seat appeared about 150 ms behind it) — want it held to the floor, 250 ms", took.Round(time.Millisecond))
		}
	})
	// The pool's count says "nothing available" (the slot's first relay is
	// benched) while conn 0 HAS a seat on the relay its cursor names, and the
	// attempt failed behind that seat (not the pool's refusal): the wait is
	// the backoff's — deaf to the pool — not the one for a bench's end.
	t.Run("with a seat for conn 0 the wait is the backoff's", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cp := newCredPool(ctx, 1, 2*time.Minute, "", failing)
		cp.setColdStartTarget(10)
		cp.mu.Lock()
		cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA, relayB}, creds: cred("two-relays", relayA, relayB), ts: time.Now()})
		cp.histPtrLocked(0, relayA).saturatedUntil = time.Now().Add(11 * time.Minute)
		cp.cursor[0] = 1
		cp.mu.Unlock()
		if sat, _, _ := cp.saturationSnapshot(); sat != 1 {
			t.Fatalf("the precondition: %d slots saturated, want one", sat)
		}
		if available, _, _ := cp.snapshotSize(); available != 0 {
			t.Fatalf("the precondition: the pool counts %d available, want none", available)
		}
		seen, done := bootstrapUnderTest(cp, ctx, func(*Proxy) error { return errors.New("SRTP setup: handshake timeout") })
		if c := waitFor(seen, 1, 2*time.Second); len(c) != 1 {
			t.Fatalf("the precondition: %d attempts, want the first", len(c))
		}
		time.Sleep(100 * time.Millisecond)
		cp.broadcastSlotAvailable()
		time.Sleep(900 * time.Millisecond)
		c := seen()
		stop(t, cancel, done)
		if len(c) != 1 {
			t.Fatalf("%d attempts — a broadcast cut the wait: it was taken for the wait on a saturated pool, though conn 0 had a seat", len(c))
		}
	})
	// A saturated pool: the wake of a second pause's end is passed over — and
	// the clock that runs out behind it must still be announced.
	t.Run("a saturated pool: a wake passed over arms the next", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cp := newCredPool(ctx, 4, 2*time.Minute, "", failing)
		cp.setColdStartTarget(40)
		cp.mu.Lock()
		cp.pool[0] = credPoolEntry{addr: relayA, ts: time.Now(), creds: cred("benched", relayA)}
		cp.pool[0].saturatedUntil = time.Now().Add(10 * time.Minute)
		cp.pool[1].cooldownUntil = time.Now().Add(300 * time.Millisecond)
		cp.placeLocked(2, credPoolEntry{addr: relayB, addrs: []string{relayB}, creds: cred("pending", relayB), ts: time.Now()})
		cp.histPtrLocked(2, relayB).availableAt = time.Now().Add(1200 * time.Millisecond)
		cp.pool[3].cooldownUntil = time.Now().Add(600 * time.Millisecond)
		cp.mu.Unlock()
		if sat, _, _ := cp.saturationSnapshot(); sat != 1 {
			t.Fatalf("the precondition: %d slots saturated, want one — the wait on a saturated pool", sat)
		}
		seen, done := bootstrapUnderTest(cp, ctx, throughThePool)
		c := waitFor(seen, 3, 3*time.Second)
		stop(t, cancel, done)
		thirdAtTheSeat(t, c, "a clock ran out behind a wake that was passed over")
	})
	// A saturated pool, anonymous mode: one credential on relays A and B, A
	// benched, conn 0's cursor on B — and B's clock runs out. Asked by the
	// slot's first relay the pool has nothing; conn 0 has a seat.
	t.Run("a saturated pool: the seat is on the relay THIS connection dials", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cp := newCredPool(ctx, 2, 2*time.Minute, "", failing)
		cp.setColdStartTarget(20)
		cp.mu.Lock()
		cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA, relayB}, creds: cred("two-relays", relayA, relayB), ts: time.Now()})
		cp.histPtrLocked(0, relayA).saturatedUntil = time.Now().Add(11 * time.Minute)
		cp.histPtrLocked(0, relayB).availableAt = time.Now().Add(1200 * time.Millisecond)
		cp.cursor[0] = 1
		dials := cp.peekAddrLocked(0, 0)
		cp.pool[1].cooldownUntil = time.Now().Add(300 * time.Millisecond)
		cp.mu.Unlock()
		if dials != relayB {
			t.Fatalf("the precondition: conn 0 would dial %q, want the second relay", dials)
		}
		if sat, _, _ := cp.saturationSnapshot(); sat != 1 {
			t.Fatalf("the precondition: %d slots saturated, want one (the first relay's bench)", sat)
		}
		seen, done := bootstrapUnderTest(cp, ctx, throughThePool)
		c := waitFor(seen, 3, 3*time.Second)
		stop(t, cancel, done)
		thirdAtTheSeat(t, c, "the relay conn 0 dials became usable")
	})
	// A saturated pool: behind the early attempt a slot opens for a MINT again
	// (its pause ran out) — the scheduled attempt comes at the ordinary
	// backoff's time, not at the bench's end eleven minutes on.
	t.Run("a saturated pool: a slot open for a mint brings the scheduled attempt forward", func(t *testing.T) {
		if os.Getenv("VKTP_SLOW") == "" {
			t.Skip("waits past the bootstrap's own 10-s backoff: set VKTP_SLOW=1 (tools/test.sh and the sabotage runner do)")
		}
		ctx, cancel := context.WithCancel(context.Background())
		start := time.Now()
		cp := newCredPool(ctx, 2, 5500*time.Millisecond, "", func(bool, int) (string, *TURNCreds, error) {
			if time.Since(start) < 8*time.Second {
				return "", nil, down // the network is back at 8 s
			}
			return relayB, cred("minted", relayB), nil
		})
		cp.setColdStartTarget(20)
		cp.mu.Lock()
		cp.pool[0] = credPoolEntry{addr: relayA, ts: time.Now(), creds: cred("benched", relayA)}
		cp.pool[0].saturatedUntil = time.Now().Add(11 * time.Minute)
		cp.mu.Unlock()
		seen, done := bootstrapUnderTest(cp, ctx, throughThePool)
		c := waitFor(seen, 3, 12500*time.Millisecond)
		stop(t, cancel, done)
		if len(c) != 3 {
			t.Fatalf("%d attempts in 12.5 s — the pause ran out again at 11 s with the network back and the bootstrap slept on", len(c))
		}
		if took := c[2].at.Sub(c[0].at); c[2].err != nil || took < 10*time.Second {
			t.Fatalf("the third attempt: %s behind the first, %v — want it at the second pause's end (11 s), no sooner than the backoff (10 s), seated", took.Round(time.Millisecond), c[2].err)
		}
	})
}

// bootstrapWait by itself, with a spawn in the test's hands: what each end is.
func TestTheBootstrapsWaitSaysHowItEnded(t *testing.T) {
	down := errors.New("mint: dial tcp: connect: network is unreachable")
	newWait := func(t *testing.T) (*Proxy, *credPool) {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		cp := newCredPool(ctx, 2, 2*time.Minute, "", func(bool, int) (string, *TURNCreds, error) { return "", nil, down })
		cp.setColdStartTarget(20)
		return &Proxy{ctx: ctx, sessCtx: ctx, credPool: cp}, cp
	}
	closed := func() <-chan struct{} { c := make(chan struct{}); close(c); return c }
	in := func(d time.Duration) time.Time { return time.Now().Add(d) }
	// never: a spawn for the waits that must make no attempt. Counted, not a
	// panic — the wait runs on a goroutine of its own (below).
	var unexpected atomic.Int32
	never := func() error { unexpected.Add(1); return errors.New("an attempt the wait had no reason for") }
	// wait runs bootstrapWait under a cap of the test's own: a wait that never
	// ends (a mutation that makes it spin, or never reach its soft end) FAILS
	// here in eight seconds — it does not hang the run to its timeout.
	wait := func(t *testing.T, p *Proxy, w bootWait, spawn func() error) (bootWaitEnd, error, error) {
		t.Helper()
		type result struct {
			end        bootWaitEnd
			early, err error
		}
		ch := make(chan result, 1)
		go func() {
			end, early, err := p.bootstrapWait(w, spawn)
			ch <- result{end, early, err}
		}()
		select {
		case r := <-ch:
			if n := unexpected.Swap(0); n != 0 {
				t.Fatalf("the wait made %d attempt(s) it had no reason for", n)
			}
			return r.end, r.early, r.err
		case <-time.After(8 * time.Second):
			t.Fatal("bootstrapWait did not end in 8 s")
			return 0, nil, nil
		}
	}

	t.Run("nothing heard: the deadline", func(t *testing.T) {
		p, cp := newWait(t)
		start := time.Now()
		end, _, err := wait(t, p, bootWait{slotCh: cp.slotAvailableChannel(), hardEnd: in(200 * time.Millisecond), softEnd: in(200 * time.Millisecond)}, never)
		if end != bootWaitDeadline || err != nil || time.Since(start) < 150*time.Millisecond {
			t.Fatalf("end %d, %v after %s — want the deadline at 200 ms", end, err, time.Since(start).Round(time.Millisecond))
		}
	})
	t.Run("the early attempt comes up", func(t *testing.T) {
		p, _ := newWait(t)
		calls := 0
		end, earlyErr, err := wait(t, p, bootWait{slotCh: closed(), hardEnd: in(time.Minute), softEnd: in(time.Minute)}, func() error { calls++; return nil })
		if end != bootWaitEarlyUp || earlyErr != nil || err != nil || calls != 1 {
			t.Fatalf("end %d, early %v, %v, %d attempts — want the early attempt's success, one attempt", end, earlyErr, err, calls)
		}
	})
	t.Run("the early attempt meets a captcha", func(t *testing.T) {
		p, _ := newWait(t)
		captcha := &CaptchaRequiredError{SID: "s"}
		end, earlyErr, err := wait(t, p, bootWait{slotCh: closed(), hardEnd: in(time.Minute), softEnd: in(time.Minute)}, func() error { return fmt.Errorf("session: %w", captcha) })
		if end != bootWaitEarlyCaptcha || !errors.Is(earlyErr, captcha) || err != nil {
			t.Fatalf("end %d, early %v, %v — want the captcha's end with its error", end, earlyErr, err)
		}
	})
	// refused: the pool's own refusal, as a failed mint returns it — with the
	// channel current at its moment.
	refused := func(cp *credPool) error { return &mintFailedError{err: down, wake: cp.slotAvailableChannel()} }
	bothPaused := func(cp *credPool) {
		cp.mu.Lock()
		cp.pool[0].cooldownUntil, cp.pool[1].cooldownUntil = in(time.Minute), in(time.Minute)
		cp.mu.Unlock()
	}
	// A slot is open for a mint as the wait BEGINS: the end is the soft one
	// from the start — no wake will ever say what is already the case.
	t.Run("a mint open from the start: the soft end, with no wake at all", func(t *testing.T) {
		p, cp := newWait(t)
		start := time.Now()
		end, _, err := wait(t, p, bootWait{slotCh: cp.slotAvailableChannel(), hardEnd: in(time.Minute), softEnd: in(150 * time.Millisecond), mintOpen: true}, never)
		if end != bootWaitMintOpen || err != nil {
			t.Fatalf("end %d, %v — want the end brought forward for a mint", end, err)
		}
		if took := time.Since(start); took < 100*time.Millisecond || took > time.Second {
			t.Fatalf("ended after %s — want the soft end, 150 ms", took.Round(time.Millisecond))
		}
	})
	// The early attempt is refused by the pool, and RIGHT behind it a slot is
	// open for a mint (it was being fetched by another until then — an end no
	// wake announces): the wait looks once more, and takes the soft end.
	t.Run("behind a refused early attempt a slot open for a mint is looked for", func(t *testing.T) {
		p, cp := newWait(t)
		cp.mu.Lock()
		cp.pool[0].cooldownUntil, cp.pool[1].fetching = in(time.Minute), true
		cp.mu.Unlock()
		calls := 0
		start := time.Now()
		end, earlyErr, err := wait(t, p, bootWait{slotCh: closed(), hardEnd: in(time.Minute), softEnd: in(150 * time.Millisecond)}, func() error {
			calls++
			cp.mu.Lock()
			cp.pool[1].fetching = false // the other fetch failed meanwhile: nothing announces that
			cp.mu.Unlock()
			return refused(cp)
		})
		if end != bootWaitMintOpen || !errors.Is(earlyErr, down) || err != nil || calls != 1 {
			t.Fatalf("end %d, early %v, %v, %d attempts — want the end brought forward, the early attempt's error kept, one attempt", end, earlyErr, err, calls)
		}
		if took := time.Since(start); took < 100*time.Millisecond || took > time.Second {
			t.Fatalf("ended after %s — want the soft end, 150 ms", took.Round(time.Millisecond))
		}
	})
	// The early attempt is refused, nothing is open; a LATER wake finds a slot
	// open for a mint: the end moves to the soft end — here already past.
	t.Run("a later wake that finds a slot open for a mint moves the end", func(t *testing.T) {
		p, cp := newWait(t)
		bothPaused(cp)
		calls := 0
		start := time.Now()
		go func() {
			time.Sleep(150 * time.Millisecond)
			cp.mu.Lock()
			cp.pool[1].cooldownUntil = time.Time{}
			cp.mu.Unlock()
			cp.broadcastSlotAvailable()
		}()
		end, earlyErr, err := wait(t, p, bootWait{slotCh: closed(), hardEnd: in(time.Minute), softEnd: in(50 * time.Millisecond)}, func() error { calls++; return refused(cp) })
		if end != bootWaitMintOpen || !errors.Is(earlyErr, down) || err != nil || calls != 1 {
			t.Fatalf("end %d, early %v, %v, %d attempts — want the end brought forward, one attempt", end, earlyErr, err, calls)
		}
		if took := time.Since(start); took < 100*time.Millisecond || took > time.Second {
			t.Fatalf("ended after %s — want it at the wake behind the early attempt (150 ms): the soft end was already past", took.Round(time.Millisecond))
		}
	})
	// …and with NO slot open for a mint the same wake changes nothing: the
	// hard end stands.
	t.Run("a wake that opens nothing leaves the end where it was", func(t *testing.T) {
		p, cp := newWait(t)
		bothPaused(cp)
		go func() { time.Sleep(100 * time.Millisecond); cp.broadcastSlotAvailable() }()
		start := time.Now()
		end, _, err := wait(t, p, bootWait{slotCh: closed(), hardEnd: in(400 * time.Millisecond), softEnd: in(50 * time.Millisecond)}, func() error { return refused(cp) })
		if end != bootWaitDeadline || err != nil || time.Since(start) < 350*time.Millisecond {
			t.Fatalf("end %d, %v after %s — want the hard end, 400 ms", end, err, time.Since(start).Round(time.Millisecond))
		}
	})
	// The early attempt had its seat and failed BEHIND it — and the pool
	// broadcast on its account (the mint that landed, the seat's return). The
	// wait takes no news from that: no scheduled attempt at once though a seat
	// IS in the pool, and no later broadcast cuts it either — the plain
	// backoff, to the soft end.
	t.Run("an early attempt that failed behind its seat: deaf, to the soft end", func(t *testing.T) {
		p, cp := newWait(t)
		calls := 0
		go func() { time.Sleep(100 * time.Millisecond); cp.broadcastSlotAvailable() }()
		start := time.Now()
		end, earlyErr, err := wait(t, p, bootWait{slotCh: closed(), hardEnd: in(time.Minute), softEnd: in(300 * time.Millisecond)}, func() error {
			calls++
			cp.mu.Lock()
			cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: &TURNCreds{Username: futureUser("minted"), Password: "p", Address: relayA, Addresses: []string{relayA}}, ts: time.Now()})
			cp.mu.Unlock()
			cp.broadcastSlotAvailable() // what the hand-out does when its mint lands
			return errors.New("SRTP setup: handshake timeout")
		})
		if seat, _ := cp.lookForWaiter(0); !seat {
			t.Fatal("the precondition: the credential the early attempt minted is not a seat for conn 0")
		}
		if end != bootWaitBehindSeat || earlyErr == nil || err != nil || calls != 1 {
			t.Fatalf("end %d, early %v, %v, %d attempts — want the plain backoff's end behind a failure that was not the pool's, one attempt", end, earlyErr, err, calls)
		}
		if took := time.Since(start); took < 250*time.Millisecond || took > time.Second {
			t.Fatalf("ended after %s — want the soft end, 300 ms: neither its own broadcast nor the one at 100 ms cuts it", took.Round(time.Millisecond))
		}
	})
	// Behind its seat the early attempt got an ANSWER — the relay refused the
	// allocation (486), or the credential (401), or the server refused us
	// through it: the pool acts on each, so the wait listens on. Its own
	// broadcast is no news (no seat: the wait goes on) — a seat that appears
	// LATER is taken.
	answers := map[string]error{
		"a 486":                errors.New("TURN allocate: Allocate error response (error 486: Allocation Quota Reached)"),
		"a 401":                errors.New("TURN allocate: Allocate error response (error 401: Unauthorized)"),
		"the server's refusal": errors.New("SRTP setup: " + permissionErrorResponse + " (error 403: Forbidden)"),
	}
	for name, answer := range answers {
		t.Run("an early attempt answered with "+name+": a later seat is heard", func(t *testing.T) {
			if isNetworkClassFailure(answer) || isPoolRefusal(answer) {
				t.Fatalf("the precondition: %v must be an answer — not the network's class, not the pool's refusal", answer)
			}
			p, cp := newWait(t)
			bothPaused(cp)
			calls := 0
			go func() {
				time.Sleep(200 * time.Millisecond)
				cp.mu.Lock()
				cp.placeLocked(1, credPoolEntry{addr: relayB, addrs: []string{relayB}, creds: &TURNCreds{Username: futureUser("other"), Password: "p", Address: relayB, Addresses: []string{relayB}}, ts: time.Now()})
				cp.mu.Unlock()
				cp.broadcastSlotAvailable()
			}()
			start := time.Now()
			end, earlyErr, err := wait(t, p, bootWait{slotCh: closed(), hardEnd: in(time.Minute), softEnd: in(time.Minute)}, func() error {
				calls++
				cp.broadcastSlotAvailable() // the attempt's own: its mint landed, its seat came back
				return answer
			})
			if end != bootWaitSeat || earlyErr == nil || err != nil || calls != 1 {
				t.Fatalf("end %d, early %v, %v, %d attempts — want the seat that appeared behind the answer, one attempt", end, earlyErr, err, calls)
			}
			if took := time.Since(start); took < 150*time.Millisecond || took > time.Second {
				t.Fatalf("ended after %s — want it when the other slot became usable (200 ms), not at the attempt's own broadcast", took.Round(time.Millisecond))
			}
		})
	}
	// …and a seat that is there right behind the answer (another slot's: the
	// refused one is benched) is found by the look the wait makes at once —
	// and dialled as an EXTRA attempt: it is no news of the pool's, and the
	// scheduled attempt keeps its time.
	t.Run("an early attempt answered with a 486: a seat already there is dialled at once, as an extra attempt", func(t *testing.T) {
		p, cp := newWait(t)
		bothPaused(cp)
		calls := 0
		start := time.Now()
		end, _, err := wait(t, p, bootWait{slotCh: closed(), hardEnd: in(time.Minute), softEnd: in(time.Minute)}, func() error {
			if calls++; calls > 1 {
				return nil // the other slot's relay accepts
			}
			cp.mu.Lock()
			cp.placeLocked(1, credPoolEntry{addr: relayB, addrs: []string{relayB}, creds: &TURNCreds{Username: futureUser("other"), Password: "p", Address: relayB, Addresses: []string{relayB}}, ts: time.Now()})
			cp.mu.Unlock()
			return answers["a 486"]
		})
		if end != bootWaitEarlyUp || err != nil || calls != 2 || time.Since(start) > 300*time.Millisecond {
			t.Fatalf("end %d, %v, %d attempts after %s — want the extra attempt on the seat at once, and up", end, err, calls, time.Since(start).Round(time.Millisecond))
		}
	})
	// The cap: a relay that answers a refusal and leaves the pool as it was —
	// the seat is offered again and again. Six extra attempts in one wait, no
	// more; then the wait runs to its end.
	t.Run("the extra attempts of one wait are capped", func(t *testing.T) {
		p, cp := newWait(t)
		cp.mu.Lock()
		cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: &TURNCreds{Username: futureUser("there"), Password: "p", Address: relayA, Addresses: []string{relayA}}, ts: time.Now()})
		cp.mu.Unlock()
		calls := 0
		start := time.Now()
		end, _, err := wait(t, p, bootWait{err: answers["a 486"], slotCh: cp.slotAvailableChannel(), hardEnd: in(500 * time.Millisecond), softEnd: in(500 * time.Millisecond)}, func() error { calls++; return answers["a 486"] })
		if end != bootWaitDeadline || err != nil || calls != maxBootExtraAttempts {
			t.Fatalf("end %d, %v, %d attempts — want %d extra attempts and the wait's own end", end, err, calls, maxBootExtraAttempts)
		}
		if took := time.Since(start); took < 400*time.Millisecond {
			t.Fatalf("ended after %s — want the wait's end (500 ms)", took.Round(time.Millisecond))
		}
	})
	// What the wait LISTENS to behind the scheduled attempt it begins behind.
	// A failure behind a made allocation (nobody answered, no relay named
	// silent): deaf — a wake with a seat in the pool cuts nothing. The same
	// wait on a saturated pool listens whatever the failure was.
	t.Run("behind a scheduled attempt that failed behind its allocation: deaf — but not on a saturated pool", func(t *testing.T) {
		behindTheAllocation := errors.New("SRTP setup: handshake timeout")
		for _, always := range []bool{false, true} {
			p, cp := newWait(t)
			cp.mu.Lock()
			cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: &TURNCreds{Username: futureUser("there"), Password: "p", Address: relayA, Addresses: []string{relayA}}, ts: time.Now()})
			cp.mu.Unlock()
			go func() { time.Sleep(100 * time.Millisecond); cp.broadcastSlotAvailable() }()
			start := time.Now()
			end, _, err := wait(t, p, bootWait{err: behindTheAllocation, slotCh: cp.slotAvailableChannel(), listenAlways: always, hardEnd: in(500 * time.Millisecond), softEnd: in(500 * time.Millisecond)}, never)
			took := time.Since(start)
			if !always && (end != bootWaitDeadline || err != nil || took < 400*time.Millisecond) {
				t.Fatalf("the backoff's wait: end %d, %v after %s — want it deaf to the wake, to its end (500 ms)", end, err, took.Round(time.Millisecond))
			}
			if always && (end != bootWaitSeat || err != nil || took > 400*time.Millisecond) {
				t.Fatalf("a saturated pool's wait: end %d, %v after %s — want the wake's seat taken (100 ms)", end, err, took.Round(time.Millisecond))
			}
		}
	})
	// The wait's first end, for the wait and for the line that announces it.
	t.Run("the first end", func(t *testing.T) {
		hard, soft := in(11*time.Minute), in(10*time.Second)
		for _, c := range []struct {
			name string
			w    bootWait
			want time.Time
			why  bootWaitEnd
		}{
			{"no mint open: the hard end", bootWait{hardEnd: hard, softEnd: soft}, hard, bootWaitDeadline},
			{"a mint open: the soft end", bootWait{hardEnd: hard, softEnd: soft, mintOpen: true}, soft, bootWaitMintOpen},
			{"a mint open, the two ends one (the backoff's own wait)", bootWait{hardEnd: soft, softEnd: soft, mintOpen: true}, soft, bootWaitDeadline},
		} {
			if got, why := c.w.firstEnd(); !got.Equal(c.want) || why != c.why {
				t.Errorf("%s: the end in %s, kind %d — want in %s, kind %d", c.name, time.Until(got).Round(time.Second), why, time.Until(c.want).Round(time.Second), c.why)
			}
		}
	})
	// The interval runs out while the early attempt is held under the floor:
	// no early attempt, the scheduled one.
	t.Run("the interval runs out under the floor", func(t *testing.T) {
		p, _ := newWait(t)
		var floor retryFloor
		for i := 0; i < 6; i++ {
			floor.noteNetworkFailure(time.Now()) // six in a row: the floor at its cap, 8 s
		}
		start := time.Now()
		end, _, err := wait(t, p, bootWait{slotCh: closed(), hardEnd: in(300 * time.Millisecond), softEnd: in(300 * time.Millisecond), floored: true, floor: &floor}, never)
		if end != bootWaitDeadline || err != nil || time.Since(start) < 250*time.Millisecond {
			t.Fatalf("end %d, %v after %s — want the deadline at 300 ms and no early attempt", end, err, time.Since(start).Round(time.Millisecond))
		}
	})
	t.Run("the proxy stops", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cp := newCredPool(ctx, 2, 2*time.Minute, "", nil)
		p := &Proxy{ctx: ctx, sessCtx: ctx, credPool: cp}
		go func() { time.Sleep(50 * time.Millisecond); cancel() }()
		if _, _, err := wait(t, p, bootWait{slotCh: cp.slotAvailableChannel(), hardEnd: in(time.Minute), softEnd: in(time.Minute)}, never); !errors.Is(err, context.Canceled) {
			t.Fatalf("the wait's error is %v, want the context's", err)
		}
	})
}

// lookForWaiter: what a waiter is told, and that the look arms the pool's
// next wake — by the hand-out's own pick and gates.
func TestWhatAWaiterIsToldOfThePool(t *testing.T) {
	newPool := func(t *testing.T, slots int) *credPool {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		cp := newCredPool(ctx, slots, 2*time.Minute, "", nil)
		cp.setColdStartTarget(10 * slots)
		return cp
	}
	cred := func(tag string, relays ...string) *TURNCreds {
		return &TURNCreds{Username: futureUser(tag), Password: "p", Address: relays[0], Addresses: relays}
	}
	in := func(d time.Duration) time.Time { return time.Now().Add(d) }
	// One credential on two relays, the first benched: a seat for the
	// connection whose cursor names the second, none for the one on the first
	// — where the pool's own count (the slot's first relay) says nothing.
	t.Run("the seat is asked on the relay the connection dials", func(t *testing.T) {
		cp := newPool(t, 1)
		cp.mu.Lock()
		cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA, relayB}, creds: cred("two", relayA, relayB), ts: time.Now()})
		cp.histPtrLocked(0, relayA).saturatedUntil = in(11 * time.Minute)
		cp.cursor[0], cp.cursor[1] = 1, 0
		cp.mu.Unlock()
		if available, _, _ := cp.snapshotSize(); available != 0 {
			t.Fatalf("the precondition: the pool counts %d available — want none, by the slot's first relay", available)
		}
		if seat, _ := cp.lookForWaiter(0); !seat {
			t.Fatal("conn 0 dials the second relay, which is free — and is told it has no seat")
		}
		if seat, _ := cp.lookForWaiter(1); seat {
			t.Fatal("conn 1 dials the benched relay — and is told it has a seat")
		}
		if addr, _, _, err := cp.get(0, false); err != nil || addr != relayB {
			t.Fatalf("the hand-out agrees? %q, %v — want the second relay", addr, err)
		}
	})
	t.Run("no seat while the path-change pause runs, nor a full slot", func(t *testing.T) {
		cp := newPool(t, 1)
		cp.mu.Lock()
		cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: cred("one", relayA), ts: time.Now()})
		cp.pauseAcquireUntil = in(time.Minute)
		cp.mu.Unlock()
		if seat, mint := cp.lookForWaiter(0); seat || mint {
			t.Fatalf("inside the pause: seat=%v mint=%v — want neither", seat, mint)
		}
		cp.mu.Lock()
		cp.pauseAcquireUntil = time.Time{}
		for i := 0; i < connsPerSlot; i++ {
			cp.seatLocked(0, relayA)
		}
		cp.mu.Unlock()
		if seat, _ := cp.lookForWaiter(0); seat {
			t.Fatal("ten seats out on the only credential — and the waiter is told it has a seat")
		}
	})
	t.Run("a slot open for a mint, and the gates before it", func(t *testing.T) {
		cp := newPool(t, 2)
		if seat, mint := cp.lookForWaiter(0); seat || !mint {
			t.Fatalf("an empty pool: seat=%v mint=%v — want a mint open", seat, mint)
		}
		cp.mu.Lock()
		cp.pool[0].cooldownUntil, cp.pool[1].fetching = in(time.Minute), true
		cp.mu.Unlock()
		if _, mint := cp.lookForWaiter(0); mint {
			t.Fatal("one slot paused, the other being fetched — and a mint is said to be open")
		}
		cp.mu.Lock()
		cp.pool[1].fetching = false
		cp.quota.pausedUntil = in(time.Minute)
		cp.mu.Unlock()
		if _, mint := cp.lookForWaiter(0); mint {
			t.Fatal("the breaker's pause runs — and a mint is said to be open")
		}
		// the relay-health park: the one fresh credential blocked by its relay's
		// mark, and the dead-mint pause running — no mint, though a slot is empty
		cp = newPool(t, 2)
		cp.mu.Lock()
		cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: cred("marked", relayA), ts: time.Now()})
		cp.health.answered("", time.Time{})
		cp.health.unanswered(relayA, time.Now())
		cp.deadMintUntil = in(time.Minute)
		parked := cp.healthParkLocked() != nil
		cp.mu.Unlock()
		if !parked {
			t.Fatal("the precondition: the relay-health park does not hold on this pool")
		}
		if seat, mint := cp.lookForWaiter(0); seat || mint {
			t.Fatalf("inside the relay-health park: seat=%v mint=%v — want neither", seat, mint)
		}
		// a benched credential nobody sits on is a mint target too (the second pass)
		cp = newPool(t, 1)
		cp.mu.Lock()
		cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: cred("benched", relayA), ts: time.Now()})
		cp.histPtrLocked(0, relayA).saturatedUntil = in(11 * time.Minute)
		cp.mu.Unlock()
		if seat, mint := cp.lookForWaiter(0); seat || !mint {
			t.Fatalf("a benched credential with nobody on it: seat=%v mint=%v — want a mint open into its slot", seat, mint)
		}
	})
	// The look arms the nearest pending end, as a hand-out that seats nobody.
	t.Run("the look arms the pool's next wake", func(t *testing.T) {
		cp := newPool(t, 2)
		cp.mu.Lock()
		cp.pool[0].cooldownUntil, cp.pool[1].cooldownUntil = in(300*time.Millisecond), in(time.Minute)
		cp.mu.Unlock()
		ch := cp.slotAvailableChannel()
		if seat, mint := cp.lookForWaiter(0); seat || mint {
			t.Fatalf("both slots paused: seat=%v mint=%v — want neither", seat, mint)
		}
		start := time.Now()
		select {
		case <-ch:
			if took := time.Since(start); took < 200*time.Millisecond {
				t.Fatalf("woken after %s — before the nearest pause ran out (300 ms)", took.Round(time.Millisecond))
			}
		case <-time.After(2 * time.Second):
			t.Fatal("a look that found nothing armed no wake for the nearest pause's end")
		}
	})
}

// Two more ways the bootstrap's wait misread the pool (the review of 5349d01).
//
// The early attempt's OWN broadcast: an attempt that gets its credential makes
// the pool announce it (a mint landed, a seat came back) — and when that
// attempt then fails behind its seat, the wait found its channel closed and a
// seat in the pool, and ran the scheduled attempt at once: two attempts where
// the failure was not the pool's at all.
//
// A mint that is ALREADY possible: nothing announces what is the case from the
// start — the wait on a saturated pool sat out the bench with empty slots it
// could have minted into.
func TestTheBootstrapsWaitTakesNoNewsFromItsOwnAttempt(t *testing.T) {
	down := errors.New("mint: dial tcp: connect: network is unreachable")
	behindTheSeat := errors.New("SRTP setup: handshake timeout")
	cred := func(tag string, relays ...string) *TURNCreds {
		return &TURNCreds{Username: futureUser(tag), Password: "p", Address: relays[0], Addresses: relays}
	}
	minted := func(bool, int) (string, *TURNCreds, error) { return relayB, cred("minted", relayB), nil }
	// seatedThenFails: a session that takes its seat, gives it back and fails
	// behind it — the transport's failure, not the pool's.
	seatedThenFails := func(p *Proxy) error {
		addr, creds, slot, _, err := p.resolveTURNAddr(context.Background(), 0, false)
		if err != nil {
			return err
		}
		p.credPool.release(slot, creds, addr)
		return behindTheSeat
	}
	stop := func(t *testing.T, cancel context.CancelFunc, done <-chan error) {
		t.Helper()
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("the bootstrap did not return after its context ended")
		}
	}
	twoAttempts := func(t *testing.T, c []bootAttempt, first error) {
		t.Helper()
		if len(c) != 2 {
			t.Fatalf("%d attempts in 1.5 s — want two: the early attempt failed BEHIND its seat, and its own broadcast (the mint, the seat's return) brought a scheduled attempt at once", len(c))
		}
		if !errors.Is(c[1].err, behindTheSeat) {
			t.Fatalf("the precondition: the early attempt must fail behind its seat, got %v", c[1].err)
		}
		if first != nil && !errors.Is(c[0].err, first) {
			t.Fatalf("the precondition: the first attempt ended in %v, want %v", c[0].err, first)
		}
	}
	t.Run("the backoff", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cp := newCredPool(ctx, 2, 2*time.Minute, "", minted)
		cp.setColdStartTarget(20)
		cp.mu.Lock()
		cp.pool[0].cooldownUntil = time.Now().Add(300 * time.Millisecond)
		cp.pool[1].cooldownUntil = time.Now().Add(time.Minute)
		cp.mu.Unlock()
		seen, done := bootstrapUnderTest(cp, ctx, seatedThenFails)
		time.Sleep(1500 * time.Millisecond)
		c := seen()
		stop(t, cancel, done)
		twoAttempts(t, c, nil)
	})
	t.Run("a saturated pool", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var n atomic.Int32
		cp := newCredPool(ctx, 2, 2*time.Minute, "", func(b bool, slot int) (string, *TURNCreds, error) {
			if n.Add(1) == 1 {
				return "", nil, down
			}
			return minted(b, slot)
		})
		cp.setColdStartTarget(20)
		cp.mu.Lock()
		cp.pool[0] = credPoolEntry{addr: relayA, ts: time.Now(), creds: cred("benched", relayA)}
		cp.pool[0].saturatedUntil = time.Now().Add(10 * time.Minute)
		cp.pool[1].cooldownUntil = time.Now().Add(300 * time.Millisecond)
		cp.mu.Unlock()
		seen, done := bootstrapUnderTest(cp, ctx, seatedThenFails)
		time.Sleep(1500 * time.Millisecond)
		c := seen()
		stop(t, cancel, done)
		twoAttempts(t, c, down)
	})
	// Four slots, the seed in the first: its first allocation is refused (a
	// 486), the slot benched eleven minutes — and three slots stand empty. The
	// next attempt comes at the ordinary backoff's moment, into one of them.
	t.Run("a mint is possible from the start: the wait is the backoff's", func(t *testing.T) {
		if os.Getenv("VKTP_SLOW") == "" {
			t.Skip("waits the bootstrap's own 10-s backoff: set VKTP_SLOW=1 (tools/test.sh and the sabotage runner do)")
		}
		say := captureLog(t)
		ctx, cancel := context.WithCancel(context.Background())
		cp := newCredPool(ctx, 4, 2*time.Minute, "", minted)
		cp.setColdStartTarget(40)
		cp.mu.Lock()
		cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: cred("seed", relayA), ts: time.Now()})
		cp.mu.Unlock()
		var calls atomic.Int32
		seen, done := bootstrapUnderTest(cp, ctx, func(p *Proxy) error {
			addr, creds, slot, _, err := p.resolveTURNAddr(context.Background(), 0, false)
			if err != nil {
				return err
			}
			if calls.Add(1) == 1 { // the seed's first allocation: refused by the relay
				p.credPool.markSaturated(slot, creds, addr)
				p.credPool.release(slot, creds, addr)
				return errors.New("TURN allocate: 486 (Allocation Quota Reached)")
			}
			return nil
		})
		time.Sleep(11500 * time.Millisecond)
		c := seen()
		stop(t, cancel, done)
		if sat, _, longest := cp.saturationSnapshot(); sat != 1 || longest < 2*time.Minute {
			t.Fatalf("the precondition: %d slots benched, the longest %s — want the seed's slot for minutes", sat, longest.Round(time.Second))
		}
		if len(c) != 2 || c[1].err != nil {
			t.Fatalf("%d attempts in 11.5 s (%v) — three slots stood empty and the bootstrap waited for the bench instead of minting at its backoff's moment (10 s)", len(c), c)
		}
		if took := c[1].at.Sub(c[0].at); took < 9500*time.Millisecond || took > 11*time.Second {
			t.Fatalf("the second attempt came %s behind the refusal — want the ordinary backoff's 10 s", took.Round(time.Millisecond))
		}
		// …and the wait says how long it will REALLY wait: the bench's eleven
		// minutes were printed while the wait was bounded to ten seconds.
		out := say()
		if regexp.MustCompile(`waiting up to 1[01]m`).MatchString(out) {
			t.Error("the wait announced the bench's eleven minutes though a slot open for a mint bounded it to the backoff")
		}
		if !regexp.MustCompile(`waiting up to (9|10)s for slot-available signal`).MatchString(out) {
			t.Error("the wait did not announce its effective length (10 s)")
		}
	})
	// The early attempt gets its credential and the RELAY refuses the
	// allocation (a 486): the pool benches that slot — and now another slot's
	// readiness is exactly what matters. Behind such an answer the wait must
	// go on hearing the pool; it went deaf as behind a handshake's timeout.
	t.Run("an early attempt refused by the relay: the wait still hears the pool", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cp := newCredPool(ctx, 2, 2*time.Minute, "", func(bool, int) (string, *TURNCreds, error) { return relayA, cred("minted", relayA), nil })
		cp.setColdStartTarget(20)
		cp.mu.Lock()
		cp.pool[0].cooldownUntil = time.Now().Add(300 * time.Millisecond)
		cp.placeLocked(1, credPoolEntry{addr: relayB, addrs: []string{relayB}, creds: cred("pending", relayB), ts: time.Now()})
		cp.histPtrLocked(1, relayB).availableAt = time.Now().Add(1200 * time.Millisecond)
		cp.mu.Unlock()
		var calls atomic.Int32
		seen, done := bootstrapUnderTest(cp, ctx, func(p *Proxy) error {
			addr, creds, slot, _, err := p.resolveTURNAddr(context.Background(), 0, false)
			if err != nil {
				return err
			}
			if calls.Add(1) == 1 { // the early attempt's allocation: refused by the relay
				p.credPool.markSaturated(slot, creds, addr)
				p.credPool.release(slot, creds, addr)
				return errors.New("TURN allocate: Allocate error response (error 486: Allocation Quota Reached)")
			}
			return nil
		})
		var c []bootAttempt
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline) && len(c) < 3; time.Sleep(5 * time.Millisecond) {
			c = seen()
		}
		stop(t, cancel, done)
		var park *poolParkError
		if len(c) < 2 || !errors.As(c[0].err, &park) || !isQuotaError(c[1].err) {
			t.Fatalf("the precondition: want a park, then the early attempt refused with a 486 — got %v", c)
		}
		if len(c) != 3 {
			t.Fatal("behind an early attempt the RELAY refused, the other slot became usable and the bootstrap did not hear it")
		}
		if took := c[2].at.Sub(c[0].at); c[2].err != nil || took < 900*time.Millisecond || took > 2*time.Second {
			t.Fatalf("the third attempt: %s behind the first, %v — want it when the other slot becomes usable (about 1.2 s), seated", took.Round(time.Millisecond), c[2].err)
		}
	})
}

// A relay that does not ANSWER is one relay (the review of 0ca7fff). The early
// attempt gets its credential, dials relay A — and A is silent: a timeout, the
// network's class of failure, behind a seat. The wait went deaf on it, as on a
// handshake's timeout behind a made allocation. But the pool has moved this
// connection on (noteRelayFailure: its cursor, the relay's record), and
// ANOTHER relay may answer: the wait listens on, and takes a seat on another
// address — never the one that has just been silent.
func TestASilentRelayDoesNotDeafenTheBootstrapsWait(t *testing.T) {
	cred := func(tag string, relays ...string) *TURNCreds {
		return &TURNCreds{Username: futureUser(tag), Password: "p", Address: relays[0], Addresses: relays}
	}
	silent := errors.New("SRTP setup: TURN dial: dial tcp: i/o timeout")
	stop := func(t *testing.T, cancel context.CancelFunc, done <-chan error) {
		t.Helper()
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("the bootstrap did not return after its context ended")
		}
	}
	// dials: a session that takes its seat and dials — relay A never answers
	// (the relay leg tells the pool so and gives the seat back), any other
	// relay does.
	type dial struct {
		addr string
		err  error
	}
	dialing := func(record func(dial)) func(p *Proxy) error {
		return func(p *Proxy) error {
			addr, creds, slot, gen, err := p.resolveTURNAddr(context.Background(), 0, false)
			if err != nil {
				return err
			}
			if addr == relayA {
				p.credPool.noteRelayFailure(0, slot, creds, addr, time.Now(), true, gen)
				p.credPool.release(slot, creds, addr)
				record(dial{addr, silent})
				return silent
			}
			record(dial{addr, nil})
			return nil
		}
	}
	// The review's timeline, scaled: a park; the early attempt mints a
	// credential for relay A, and A is silent; 0.9 s later a credential for
	// relay B becomes usable.
	t.Run("another relay's credential becomes usable behind the silent one", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cp := newCredPool(ctx, 2, 2*time.Minute, "", func(bool, int) (string, *TURNCreds, error) { return relayA, cred("minted", relayA), nil })
		cp.setColdStartTarget(20)
		cp.mu.Lock()
		cp.pool[0].cooldownUntil = time.Now().Add(300 * time.Millisecond)
		cp.placeLocked(1, credPoolEntry{addr: relayB, addrs: []string{relayB}, creds: cred("pending", relayB), ts: time.Now()})
		cp.histPtrLocked(1, relayB).availableAt = time.Now().Add(1200 * time.Millisecond)
		cp.mu.Unlock()
		var mu sync.Mutex
		var dials []dial
		seen, done := bootstrapUnderTest(cp, ctx, dialing(func(d dial) { mu.Lock(); dials = append(dials, d); mu.Unlock() }))
		var c []bootAttempt
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline) && len(c) < 3; time.Sleep(5 * time.Millisecond) {
			c = seen()
		}
		stop(t, cancel, done)
		mu.Lock()
		defer mu.Unlock()
		var park *poolParkError
		if len(c) < 2 || !errors.As(c[0].err, &park) || !errors.Is(c[1].err, silent) || len(dials) < 1 || dials[0].addr != relayA {
			t.Fatalf("the precondition: want a park, then the early attempt's dial of relay A unanswered — got %v, dials %v", c, dials)
		}
		if !isNetworkClassFailure(c[1].err) || isPoolRefusal(c[1].err) {
			t.Fatal("the precondition: the silent relay's error must be the network's class and not the pool's refusal")
		}
		if len(c) != 3 || len(dials) != 2 {
			t.Fatalf("%d attempts, %d dials — relay A was silent, a credential for relay B became usable, and the bootstrap did not hear it", len(c), len(dials))
		}
		if took := c[2].at.Sub(c[0].at); c[2].err != nil || dials[1].addr != relayB || took < 900*time.Millisecond || took > 2*time.Second {
			t.Fatalf("the third attempt: %s behind the first, on %q, %v — want relay B when its credential becomes usable (about 1.2 s)", took.Round(time.Millisecond), dials[1].addr, c[2].err)
		}
	})
	// One credential that names TWO relays (the anonymous shape, or the user's
	// own relay with VK's behind it): the first is silent — the pool moves the
	// connection's cursor to the second, and the attempt on it comes at once.
	// It is the network's class of failure all the same: the attempt is held
	// under the floor (250 ms behind a first failure).
	t.Run("the same credential's other relay is dialled at once, under the floor", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cp := newCredPool(ctx, 2, 2*time.Minute, "", func(bool, int) (string, *TURNCreds, error) { return relayA, cred("minted", relayA, relayB), nil })
		cp.setColdStartTarget(20)
		cp.mu.Lock()
		cp.pool[0].cooldownUntil = time.Now().Add(300 * time.Millisecond)
		cp.pool[1].cooldownUntil = time.Now().Add(time.Minute)
		cp.mu.Unlock()
		var mu sync.Mutex
		var dials []dial
		seen, done := bootstrapUnderTest(cp, ctx, dialing(func(d dial) { mu.Lock(); dials = append(dials, d); mu.Unlock() }))
		var c []bootAttempt
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline) && len(c) < 3; time.Sleep(5 * time.Millisecond) {
			c = seen()
		}
		stop(t, cancel, done)
		mu.Lock()
		defer mu.Unlock()
		if len(c) != 3 || len(dials) != 2 || dials[0].addr != relayA || dials[1].addr != relayB || c[2].err != nil {
			t.Fatalf("attempts %v, dials %v — want relay A unanswered, then relay B of the same credential", c, dials)
		}
		if took := c[2].at.Sub(c[1].at); took < 200*time.Millisecond || took > time.Second {
			t.Fatalf("relay B was dialled %s behind relay A's silence — want it at once, held to the floor (250 ms)", took.Round(time.Millisecond))
		}
	})
	// The user's own relay, a list of ONE entry: behind its silence the pool
	// has nothing else to offer this connection and offers the same address
	// again (the list is cycled, not minted around). That is no seat: the wait
	// does not dial the relay that has just been silent a second time — not at
	// once, not at a later wake; it runs to its end.
	t.Run("under a list of one relay the silent address is not dialled again", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cp := newCredPool(ctx, 2, 2*time.Minute, "", func(bool, int) (string, *TURNCreds, error) { return relayC, cred("minted", relayC), nil })
		cp.setColdStartTarget(20)
		cp.setOverride(turnOverride{servers: []string{relayA}})
		cp.mu.Lock()
		cp.pool[1].cooldownUntil = time.Now().Add(time.Minute)
		cp.mu.Unlock()
		p := &Proxy{ctx: ctx, sessCtx: ctx, credPool: cp}
		spawn := dialing(func(dial) {})
		calls := 0
		go func() { time.Sleep(300 * time.Millisecond); cp.broadcastSlotAvailable() }()
		closed := make(chan struct{})
		close(closed)
		start := time.Now()
		var floor retryFloor
		end, earlyErr, err := p.bootstrapWait(bootWait{slotCh: closed, hardEnd: start.Add(700 * time.Millisecond), softEnd: start.Add(700 * time.Millisecond), floor: &floor}, func() error { calls++; return spawn(p) })
		if on, _ := cp.lookForWaiterOn(0); on != relayA {
			t.Fatalf("the precondition: behind the silence the pool offers conn 0 %q — want the same relay A again", on)
		}
		if end != bootWaitDeadline || !errors.Is(earlyErr, silent) || err != nil || calls != 1 {
			t.Fatalf("end %d, early %v, %v, %d attempts — want the wait's own end behind one attempt: a seat on the silent relay is no seat", end, earlyErr, err, calls)
		}
		if took := time.Since(start); took < 600*time.Millisecond {
			t.Fatalf("ended after %s — want the wait's end (700 ms)", took.Round(time.Millisecond))
		}
	})
	// The wait by itself, no list: behind the silence the pool offers this
	// connection nothing on that relay. A credential on another relay, later:
	// taken.
	t.Run("another relay's credential that appears later is taken", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		// the pool is empty: the early attempt mints the one credential, for relay A
		cp := newCredPool(ctx, 2, 2*time.Minute, "", func(bool, int) (string, *TURNCreds, error) { return relayA, cred("only", relayA), nil })
		cp.setColdStartTarget(20)
		cp.mu.Lock()
		cp.pool[1].cooldownUntil = time.Now().Add(time.Minute)
		cp.mu.Unlock()
		p := &Proxy{ctx: ctx, sessCtx: ctx, credPool: cp}
		spawn := dialing(func(dial) {})
		calls := 0
		go func() {
			time.Sleep(300 * time.Millisecond)
			cp.broadcastSlotAvailable() // a wake that brings nothing new: the seat is still relay A's
			time.Sleep(300 * time.Millisecond)
			cp.mu.Lock()
			cp.pool[1].cooldownUntil = time.Time{}
			cp.placeLocked(1, credPoolEntry{addr: relayB, addrs: []string{relayB}, creds: cred("other", relayB), ts: time.Now()})
			cp.mu.Unlock()
			cp.broadcastSlotAvailable()
		}()
		closed := make(chan struct{})
		close(closed)
		start := time.Now()
		var floor retryFloor
		end, earlyErr, err := p.bootstrapWait(bootWait{slotCh: closed, hardEnd: start.Add(5 * time.Second), softEnd: start.Add(5 * time.Second), floor: &floor}, func() error { calls++; return spawn(p) })
		if on, _ := cp.lookForWaiterOn(0); on == "" {
			t.Fatal("the precondition: the pool offers conn 0 no seat at all")
		}
		if end != bootWaitSeat || !errors.Is(earlyErr, silent) || err != nil || calls != 1 {
			t.Fatalf("end %d, early %v, %v, %d attempts — want the other relay's seat behind one attempt", end, earlyErr, err, calls)
		}
		if took := time.Since(start); took < 500*time.Millisecond || took > 2*time.Second {
			t.Fatalf("ended after %s — want it when relay B's credential appeared (600 ms): a seat on silent relay A (at once, and at the wake of 300 ms) is no seat", took.Round(time.Millisecond))
		}
	})
	// What the pool keeps of it: the relay that left a connection's LATEST
	// hand-out unanswered — and nothing of an older hand-out's.
	t.Run("the pool says which relay left the latest hand-out unanswered", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cp := newCredPool(ctx, 1, 2*time.Minute, "", nil)
		cp.mu.Lock()
		cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA, relayB}, creds: cred("two", relayA, relayB), ts: time.Now()})
		cp.mu.Unlock()
		if _, ok := cp.relayLeftUnanswered(0); ok {
			t.Fatal("a connection that was handed nothing has an unanswered relay on record")
		}
		addr, creds, slot, err := cp.get(0, false)
		if err != nil || addr != relayA {
			t.Fatalf("the precondition: %q, %v — want relay A", addr, err)
		}
		if _, ok := cp.relayLeftUnanswered(0); ok {
			t.Fatal("a hand-out nobody reported is on record as unanswered")
		}
		cp.noteRelayFailure(0, slot, creds, addr, time.Now(), true, cp.handStampOf(0))
		cp.release(slot, creds, addr)
		if got, ok := cp.relayLeftUnanswered(0); !ok || got != relayA {
			t.Fatalf("the unanswered relay: %q, %v — want relay A", got, ok)
		}
		if _, ok := cp.relayLeftUnanswered(1); ok {
			t.Fatal("another connection has this one's unanswered relay on record")
		}
		if addr, _, _, err := cp.get(0, false); err != nil || addr != relayB {
			t.Fatalf("the next hand-out: %q, %v — want relay B, the cursor moved on", addr, err)
		}
		if _, ok := cp.relayLeftUnanswered(0); ok {
			t.Fatal("behind a NEWER hand-out the older one's silence still reads as the latest's")
		}
	})
}

// Behind a SCHEDULED attempt the bootstrap's ordinary wait was deaf to the
// pool unless the failure was the pool's own refusal: a first attempt that
// timed out on one relay was followed by the next relay only at the backoff's
// end, ten seconds on — with that relay one hand-out away. The wait behind a
// scheduled attempt asks what the failure WAS exactly as the wait behind an
// early one does: the relay did not answer → another address is dialled at
// once (an extra attempt, beside the seven); the relay answered (a 486) → the
// seat another slot has is taken at once; a failure behind a made allocation
// → the plain backoff, deaf, as ever.
func TestBehindAScheduledAttemptTheBootstrapHearsThePool(t *testing.T) {
	cred := func(tag string, relays ...string) *TURNCreds {
		return &TURNCreds{Username: futureUser(tag), Password: "p", Address: relays[0], Addresses: relays}
	}
	silent := errors.New("SRTP setup: TURN dial: dial tcp: i/o timeout")
	// The pool may come to mint (a credential whose every relay was silent is
	// replaced): with the network down a mint fails too.
	noMint := func(bool, int) (string, *TURNCreds, error) { return "", nil, errors.New("mint: the network is down") }
	type dial struct {
		addr string
		at   time.Time
	}
	stop := func(t *testing.T, cancel context.CancelFunc, done <-chan error) {
		t.Helper()
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("the bootstrap did not return after its context ended")
		}
	}
	// session: takes its seat and dials; answer says what the relay at that
	// address does — nil: it answers and the session is up.
	session := func(dials *[]dial, mu *sync.Mutex, answer func(p *Proxy, slot int, creds *TURNCreds, addr string) error) func(p *Proxy) error {
		return func(p *Proxy) error {
			addr, creds, slot, _, err := p.resolveTURNAddr(context.Background(), 0, false)
			if err != nil {
				return err
			}
			mu.Lock()
			*dials = append(*dials, dial{addr, time.Now()})
			mu.Unlock()
			if err := answer(p, slot, creds, addr); err != nil {
				p.credPool.release(slot, creds, addr)
				return err
			}
			return nil
		}
	}
	silentOn := func(dead ...string) func(p *Proxy, slot int, creds *TURNCreds, addr string) error {
		return func(p *Proxy, slot int, creds *TURNCreds, addr string) error {
			for _, d := range dead {
				if addr == d {
					p.credPool.noteRelayFailure(0, slot, creds, addr, time.Now(), true, p.credPool.handStampOf(0))
					return silent
				}
			}
			return nil
		}
	}
	collect := func(mu *sync.Mutex, dials *[]dial, n int, within time.Duration) []dial {
		for deadline := time.Now().Add(within); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			mu.Lock()
			if len(*dials) >= n {
				mu.Unlock()
				break
			}
			mu.Unlock()
		}
		mu.Lock()
		defer mu.Unlock()
		return append([]dial(nil), (*dials)...)
	}

	// One credential, two relays — the user's own relay with VK's behind it:
	// the first is silent. The second is dialled at once, not ten seconds on.
	t.Run("a silent relay: the credential's other relay is dialled at once", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cp := newCredPool(ctx, 2, 2*time.Minute, "", noMint)
		cp.setColdStartTarget(20)
		cp.mu.Lock()
		cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA, relayB}, creds: cred("two", relayA, relayB), ts: time.Now()})
		cp.mu.Unlock()
		var mu sync.Mutex
		var dials []dial
		_, done := bootstrapUnderTest(cp, ctx, session(&dials, &mu, silentOn(relayA)))
		d := collect(&mu, &dials, 2, 3*time.Second)
		stop(t, cancel, done)
		if len(d) < 1 || d[0].addr != relayA {
			t.Fatalf("the precondition: the first attempt must dial relay A, got %v", d)
		}
		if len(d) != 2 || d[1].addr != relayB {
			t.Fatalf("%d dials in 3 s — relay A was silent and relay B, one hand-out away, was not dialled before the backoff's end (10 s)", len(d))
		}
		if took := d[1].at.Sub(d[0].at); took < 200*time.Millisecond || took > 1500*time.Millisecond {
			t.Fatalf("relay B was dialled %s behind relay A — want it at once, held to the floor (250 ms)", took.Round(time.Millisecond))
		}
	})
	// The relay ANSWERS the scheduled attempt with a 486: its slot is benched —
	// and another slot has a seat. Taken at once.
	t.Run("a 486: the seat another slot has is taken at once", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cp := newCredPool(ctx, 2, 2*time.Minute, "", noMint)
		cp.setColdStartTarget(20)
		cp.mu.Lock()
		cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: cred("first", relayA), ts: time.Now()})
		cp.placeLocked(1, credPoolEntry{addr: relayB, addrs: []string{relayB}, creds: cred("second", relayB), ts: time.Now()})
		cp.mu.Unlock()
		var mu sync.Mutex
		var dials []dial
		var n atomic.Int32
		_, done := bootstrapUnderTest(cp, ctx, session(&dials, &mu, func(p *Proxy, slot int, creds *TURNCreds, addr string) error {
			if n.Add(1) == 1 {
				p.credPool.markSaturated(slot, creds, addr)
				return errors.New("TURN allocate: Allocate error response (error 486: Allocation Quota Reached)")
			}
			return nil
		}))
		d := collect(&mu, &dials, 2, 3*time.Second)
		stop(t, cancel, done)
		if len(d) != 2 || d[0].addr == d[1].addr {
			t.Fatalf("dials %d — the relay refused the first slot's allocation and the other slot's seat was not taken before the backoff's end (10 s)", len(d))
		}
		if took := d[1].at.Sub(d[0].at); took > time.Second {
			t.Fatalf("the other slot was dialled %s behind the refusal — want it at once", took.Round(time.Millisecond))
		}
	})
	// The network is DOWN: every relay is silent. Each address is dialled once
	// — then the backoff is waited out. No walking A, B, A, B through the
	// bootstrap's attempts.
	t.Run("every relay silent: each address once, then the backoff", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cp := newCredPool(ctx, 2, 2*time.Minute, "", noMint)
		cp.setColdStartTarget(20)
		cp.mu.Lock()
		cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA, relayB}, creds: cred("two", relayA, relayB), ts: time.Now()})
		cp.pool[1].cooldownUntil = time.Now().Add(time.Minute)
		cp.mu.Unlock()
		var mu sync.Mutex
		var dials []dial
		_, done := bootstrapUnderTest(cp, ctx, session(&dials, &mu, silentOn(relayA, relayB)))
		time.Sleep(4 * time.Second)
		d := collect(&mu, &dials, 0, 0)
		select {
		case <-done:
			t.Fatal("the bootstrap gave up inside 4 s — it walked the silent relays through its attempts")
		default:
		}
		stop(t, cancel, done)
		if len(d) != 2 || d[0].addr != relayA || d[1].addr != relayB {
			t.Fatalf("%d dials in 4 s (%v) — want two: relay A, then relay B, and the backoff", len(d), d)
		}
	})
	// …and the rounds in time: the relay switch is an EXTRA attempt — the next
	// scheduled attempt comes at the plain backoff's moment (10 s), not a
	// backoff further on; and behind a served backoff the round begins anew:
	// the other relay is dialled again behind it.
	t.Run("every relay silent: the scheduled attempt keeps its time, and a new round follows it", func(t *testing.T) {
		if os.Getenv("VKTP_SLOW") == "" {
			t.Skip("waits the bootstrap's own 10-s backoff: set VKTP_SLOW=1 (tools/test.sh and the sabotage runner do)")
		}
		ctx, cancel := context.WithCancel(context.Background())
		// The user's own list of two relays: it is cycled, not minted around —
		// behind a served backoff the same two are there to dial again.
		cp := newCredPool(ctx, 2, 2*time.Minute, "", noMint)
		cp.setColdStartTarget(20)
		cp.setOverride(turnOverride{servers: []string{relayA, relayB}})
		vk := cred("listed", relayC)
		cp.mu.Lock()
		cp.placeLocked(0, credPoolEntry{addr: relayC, addrs: cp.candidatesForSlot(0, vk), creds: vk, ts: time.Now()})
		cp.pool[1].cooldownUntil = time.Now().Add(time.Minute)
		cp.mu.Unlock()
		var mu sync.Mutex
		var dials []dial
		_, done := bootstrapUnderTest(cp, ctx, session(&dials, &mu, silentOn(relayA, relayB)))
		d := collect(&mu, &dials, 4, 13*time.Second)
		stop(t, cancel, done)
		if len(d) != 4 {
			t.Fatalf("%d dials in 13 s — want four: two in the first round, the scheduled attempt at 10 s, and the other relay behind it", len(d))
		}
		if second, third := d[1].at.Sub(d[0].at), d[2].at.Sub(d[0].at); second > 1500*time.Millisecond || third < 9500*time.Millisecond || third > 11*time.Second {
			t.Fatalf("the second dial %s and the third %s behind the first — want the switch at once and the scheduled attempt at its own 10 s", second.Round(time.Millisecond), third.Round(time.Millisecond))
		}
		if d[3].addr == d[2].addr {
			t.Fatalf("the fourth dial went to the relay the third had just found silent")
		}
	})
}

// A relay that was silent in a wait is not dialled again in it — and when it
// is all the pool has for conn 0, the wait is the plain backoff's.
//
//   - A saturated pool, the user's own relay as the list's one entry: the
//     early attempt mints, its dial times out, and the pool offers the same
//     address again. No seat (it was silent) and no slot open for a mint (the
//     credential is there) — the wait sat the bench's eleven minutes out,
//     where the code before the silent-relay rule made its scheduled attempt
//     at the backoff's moment.
//   - A wake that brings the silent address again (a second credential for the
//     same relay) was taken for "no seat" and spent the interval's early
//     attempt on a second dial of it.
func TestARelaySilentInThisWaitIsNotOfferedAgain(t *testing.T) {
	silent := errors.New("SRTP setup: TURN dial: dial tcp: i/o timeout")
	noMint := func(bool, int) (string, *TURNCreds, error) { return "", nil, errors.New("mint: the network is down") }
	listed := func(cp *credPool, slot int, tag string) {
		c := &TURNCreds{Username: futureUser(tag), Password: "p", Address: relayC, Addresses: []string{relayC}}
		cp.mu.Lock()
		cp.pool[slot].cooldownUntil = time.Time{}
		cp.placeLocked(slot, credPoolEntry{addr: relayC, addrs: cp.candidatesForSlot(slot, c), creds: c, ts: time.Now()})
		cp.mu.Unlock()
	}
	// dialSilent: one attempt of conn 0 — its seat, a dial nobody answers, the
	// pool told as the relay leg tells it, the seat given back.
	dialSilent := func(p *Proxy, dials *atomic.Int32) error {
		addr, creds, slot, gen, err := p.resolveTURNAddr(context.Background(), 0, false)
		if err != nil {
			return err
		}
		dials.Add(1)
		noteSilentRelay(p.credPool, 0, slot, creds, addr, gen)
		p.credPool.release(slot, creds, addr)
		return silent
	}

	t.Run("the pool offers only the silent relay: the end moves to the backoff's moment", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cp := newCredPool(ctx, 2, 2*time.Minute, "", noMint)
		cp.setColdStartTarget(20)
		cp.setOverride(turnOverride{servers: []string{relayA}})
		cp.mu.Lock()
		cp.pool[0].cooldownUntil, cp.pool[1].cooldownUntil = time.Now().Add(time.Minute), time.Now().Add(time.Minute)
		cp.mu.Unlock()
		p := &Proxy{ctx: ctx, sessCtx: ctx, credPool: cp}
		var dials atomic.Int32
		woke := make(chan struct{})
		close(woke)
		type result struct {
			end bootWaitEnd
			err error
		}
		ch := make(chan result, 1)
		start := time.Now()
		go func() {
			end, _, err := p.bootstrapWait(bootWait{slotCh: woke, hardEnd: start.Add(time.Minute), softEnd: start.Add(400 * time.Millisecond), floor: &retryFloor{}}, func() error {
				listed(cp, 0, "minted") // the early attempt's mint lands…
				return dialSilent(p, &dials)
			})
			ch <- result{end, err}
		}()
		select {
		case r := <-ch:
			if r.end != bootWaitBehindSeat || r.err != nil || dials.Load() != 1 {
				t.Fatalf("end %d, %v, %d dials — want the backoff's moment behind ONE dial", r.end, r.err, dials.Load())
			}
			if took := time.Since(start); took < 350*time.Millisecond || took > 2*time.Second {
				t.Fatalf("ended after %s — want the soft end (0.4 s)", took.Round(time.Millisecond))
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("the wait did not end in 5 s (%d dials) — the pool offers conn 0 the relay that was silent, no slot is open for a mint, and the wait keeps the bench's end (a minute here, eleven in the field)", dials.Load())
		}
	})

	t.Run("a wake that brings the silent relay again spends no early attempt on it", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cp := newCredPool(ctx, 2, 2*time.Minute, "", noMint)
		cp.setColdStartTarget(20)
		cp.setOverride(turnOverride{servers: []string{relayA}})
		listed(cp, 0, "first")
		cp.mu.Lock()
		cp.pool[1].cooldownUntil = time.Now().Add(10 * time.Minute)
		cp.mu.Unlock()
		var dials atomic.Int32
		_, done := bootstrapUnderTest(cp, ctx, func(p *Proxy) error { return dialSilent(p, &dials) })
		time.Sleep(400 * time.Millisecond)
		listed(cp, 1, "second") // a second credential for the same relay becomes usable
		cp.broadcastSlotAvailable()
		time.Sleep(2600 * time.Millisecond)
		n := dials.Load()
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("the bootstrap did not return after its context ended")
		}
		if n != 1 {
			t.Fatalf("%d dials in 3 s — the relay was silent at 0 s, and the wake that brought a second credential for the SAME relay made the wait dial it again before the backoff's end (10 s)", n)
		}
	})

	// Through the whole loop, in its own time: the seed is refused with a 486
	// (its slot benched for minutes), the other slot's pause runs out, the
	// early attempt mints and its dial is not answered. The next scheduled
	// attempt comes at the backoff's moment, 10 s — not at the bench's end.
	t.Run("a saturated pool and one silent relay: the scheduled attempt at the backoff's moment", func(t *testing.T) {
		if os.Getenv("VKTP_SLOW") == "" {
			t.Skip("waits the bootstrap's own 10-s backoff: set VKTP_SLOW=1 (tools/test.sh and the sabotage runner do)")
		}
		ctx, cancel := context.WithCancel(context.Background())
		var mints atomic.Int32
		cp := newCredPool(ctx, 2, 2*time.Minute, "", func(bool, int) (string, *TURNCreds, error) {
			n := mints.Add(1)
			return relayC, &TURNCreds{Username: futureUser(fmt.Sprintf("minted%d", n)), Password: "p", Address: relayC, Addresses: []string{relayC}}, nil
		})
		cp.setColdStartTarget(20)
		cp.setOverride(turnOverride{servers: []string{relayA}})
		listed(cp, 0, "seed")
		cp.mu.Lock()
		cp.pool[1].cooldownUntil = time.Now().Add(400 * time.Millisecond)
		cp.mu.Unlock()
		var calls atomic.Int32
		var dials atomic.Int32
		seen, done := bootstrapUnderTest(cp, ctx, func(p *Proxy) error {
			switch calls.Add(1) {
			case 1: // the seed: the relay refuses its allocation
				addr, creds, slot, _, err := p.resolveTURNAddr(context.Background(), 0, false)
				if err != nil {
					return err
				}
				p.credPool.markSaturated(slot, creds, addr)
				return errors.New("TURN allocate: Allocate error response (error 486: Allocation Quota Reached)")
			case 2: // the early attempt: it mints, and nobody answers its dial
				return dialSilent(p, &dials)
			default: // the relay answers again
				_, _, _, _, err := p.resolveTURNAddr(context.Background(), 0, false)
				return err
			}
		})
		var c []bootAttempt
		for deadline := time.Now().Add(13 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			if c = seen(); len(c) >= 3 {
				break
			}
		}
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("the bootstrap did not return after its context ended")
		}
		if sat, _, longest := cp.saturationSnapshot(); sat != 1 || longest < time.Minute {
			t.Fatalf("the precondition: %d saturated slots, the longest bench %s — want the seed's slot benched for minutes", sat, longest)
		}
		if len(c) != 3 || dials.Load() != 1 || c[2].err != nil {
			t.Fatalf("%d attempts in 13 s (%d silent dials) — the early attempt's dial went unanswered at ≈0.4 s and the scheduled attempt did not come at the backoff's moment (10 s): the wait kept the bench's end", len(c), dials.Load())
		}
		if early, third := c[1].at.Sub(c[0].at), c[2].at.Sub(c[0].at); early > 2*time.Second || third < 9500*time.Millisecond || third > 11500*time.Millisecond {
			t.Fatalf("the early attempt %s and the third %s behind the first — want ≈0.4 s and the backoff's 10 s", early.Round(time.Millisecond), third.Round(time.Millisecond))
		}
	})
}

// noteSilentRelay tells the pool what the relay leg tells it of a dial nobody
// answered: the connection, its seat, and the hand-out the dial was made on.
func noteSilentRelay(cp *credPool, connIdx, slot int, creds *TURNCreds, addr string, generation uint64) {
	cp.noteRelayFailure(connIdx, slot, creds, addr, time.Now(), true, generation)
}

// A relay's silence is recorded for the hand-out it was dialled ON — the
// generation the session carries — never for whatever hand-out is the
// connection's latest when the timeout comes back. A dial outlives its
// session's context: after a Resume the old conn 0's timeout on relay A
// arrived while the new conn 0 held its allocation, and the new session's
// own failure BEHIND that allocation was then read as relay A's silence — an
// immediate extra attempt where the plain backoff was due.
func TestARelaysSilenceBelongsToTheHandOutItWasDialledOn(t *testing.T) {
	cred := &TURNCreds{Username: futureUser("two"), Password: "p", Address: relayA, Addresses: []string{relayA, relayB}}
	pool := func(ctx context.Context) *credPool {
		cp := newCredPool(ctx, 2, 2*time.Minute, "", func(bool, int) (string, *TURNCreds, error) { return "", nil, errors.New("mint: the network is down") })
		cp.setColdStartTarget(20)
		cp.mu.Lock()
		cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA, relayB}, creds: cred, ts: time.Now()})
		cp.pool[1].cooldownUntil = time.Now().Add(10 * time.Minute)
		cp.mu.Unlock()
		return cp
	}
	t.Run("the pool: an older hand-out's silence says nothing of the latest", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cp := pool(ctx)
		p := &Proxy{ctx: ctx, sessCtx: ctx, credPool: cp}
		oldAddr, oldCreds, oldSlot, oldGen, err := p.resolveTURNAddr(ctx, 0, false)
		if err != nil {
			t.Fatal(err)
		}
		cp.release(oldSlot, oldCreds, oldAddr) // the old session is over; its dial is still out
		addr, creds, slot, gen, err := p.resolveTURNAddr(ctx, 0, false)
		if err != nil || gen == oldGen {
			t.Fatalf("the precondition: a second hand-out with a stamp of its own (%d, %d): %v", oldGen, gen, err)
		}
		noteSilentRelay(cp, 0, oldSlot, oldCreds, oldAddr, oldGen) // the old dial's timeout comes back
		if at, unanswered := cp.relayLeftUnanswered(0); unanswered {
			t.Fatalf("conn 0's latest hand-out (stamp %d) reads as left unanswered by %q — that was the dial of hand-out %d", gen, label(at), oldGen)
		}
		// …and its own — told the way the relay leg tells it, the session's
		// generation in hand:
		timeout := &net.OpError{Op: "dial", Net: "tcp", Err: &os.SyscallError{Syscall: "connect", Err: syscall.ETIMEDOUT}}
		if got := p.relayUnanswered(0, slot, gen, creds, addr, time.Now(), false, timeout); got != error(timeout) {
			t.Fatal("the error did not come back as it was")
		}
		if at, unanswered := cp.relayLeftUnanswered(0); !unanswered || at != addr {
			t.Fatalf("the latest hand-out's own silence is not recorded (%v, %q)", unanswered, label(at))
		}
		// The old dial's timeout once more, BEHIND it: it does not write over
		// what the latest hand-out left.
		noteSilentRelay(cp, 0, oldSlot, oldCreds, relayC, oldGen)
		if at, unanswered := cp.relayLeftUnanswered(0); !unanswered || at != addr {
			t.Fatalf("an older hand-out's silence wrote over the latest one's (%v, %q)", unanswered, label(at))
		}
		// A caller that names no hand-out, for a connection that was handed
		// nothing: no record.
		cp.noteRelayUnanswered(7, slot, creds, addr, time.Now())
		if at, unanswered := cp.relayLeftUnanswered(7); unanswered {
			t.Fatalf("a connection that was handed nothing reads as left unanswered by %q", label(at))
		}
	})
	t.Run("the bootstrap: the new session's failure behind its allocation is not the old dial's silence", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cp := pool(ctx)
		old := &Proxy{ctx: ctx, sessCtx: ctx, credPool: cp}
		oldAddr, oldCreds, oldSlot, oldGen, err := old.resolveTURNAddr(ctx, 0, false)
		if err != nil {
			t.Fatal(err)
		}
		cp.release(oldSlot, oldCreds, oldAddr)
		var calls atomic.Int32
		_, done := bootstrapUnderTest(cp, ctx, func(p *Proxy) error {
			calls.Add(1)
			addr, creds, slot, _, err := p.resolveTURNAddr(context.Background(), 0, false)
			if err != nil {
				return err
			}
			noteSilentRelay(p.credPool, 0, oldSlot, oldCreds, oldAddr, oldGen) // the OLD session's dial times out now
			p.credPool.release(slot, creds, addr)
			return errors.New("SRTP setup: handshake timeout") // the new session's own failure, behind its allocation
		})
		time.Sleep(3 * time.Second)
		n := calls.Load()
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("the bootstrap did not return after its context ended")
		}
		if n != 1 {
			t.Fatalf("%d attempts in 3 s — the new session failed behind its allocation (the plain backoff, 10 s) and the wait took the old dial's timeout for its relay's silence", n)
		}
	})
}

// The connection's cursor — "the next attempt takes the next relay" — is
// moved by the hand-out whose dial went unanswered, once. A dial outlives its
// session: behind a ForceReconnect the old conn 0 and the new one both dial
// relay A, both time out, and two moves of one cursor over two relays came
// back to A — which the wait will not dial again (it was silent), so relay B
// stood undialled to the backoff's end. A caller that names no hand-out (the
// csqtt bridge) moves the cursor as before.
func TestAnOlderSessionsTimeoutDoesNotMoveTheConnectionsCursor(t *testing.T) {
	cred := &TURNCreds{Username: futureUser("two"), Password: "p", Address: relayA, Addresses: []string{relayA, relayB}}
	pool := func(ctx context.Context) *credPool {
		cp := newCredPool(ctx, 2, 2*time.Minute, "", func(bool, int) (string, *TURNCreds, error) { return "", nil, errors.New("mint: the network is down") })
		cp.setColdStartTarget(20)
		cp.mu.Lock()
		cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA, relayB}, creds: cred, ts: time.Now()})
		cp.pool[1].cooldownUntil = time.Now().Add(10 * time.Minute)
		cp.mu.Unlock()
		return cp
	}
	cursorOf := func(cp *credPool) int {
		cp.mu.Lock()
		defer cp.mu.Unlock()
		return cp.cursor[0]
	}
	t.Run("the pool: two sessions' timeouts on one relay move the cursor once", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cp := pool(ctx)
		p := &Proxy{ctx: ctx, sessCtx: ctx, credPool: cp}
		oldAddr, oldCreds, oldSlot, oldGen, err := p.resolveTURNAddr(ctx, 0, false)
		if err != nil || oldAddr != relayA {
			t.Fatalf("the precondition: the old session dials relay A (%q, %v)", label(oldAddr), err)
		}
		cp.release(oldSlot, oldCreds, oldAddr) // a ForceReconnect: the old session is over, its dial still out
		addr, creds, slot, gen, err := p.resolveTURNAddr(ctx, 0, false)
		if err != nil || addr != relayA || gen == oldGen {
			t.Fatalf("the precondition: the new session dials relay A too, on a hand-out of its own (%q, %d / %d, %v)", label(addr), oldGen, gen, err)
		}
		noteSilentRelay(cp, 0, oldSlot, oldCreds, oldAddr, oldGen) // the old dial's timeout
		if c := cursorOf(cp); c != 0 {
			t.Errorf("the cursor is at %d behind the OLD session's timeout — it is the new session's to move", c)
		}
		noteSilentRelay(cp, 0, slot, creds, addr, gen) // the new dial's own
		cp.release(slot, creds, addr)
		if c := cursorOf(cp); c != 1 {
			t.Errorf("the cursor is at %d behind the new session's own timeout, want 1", c)
		}
		next, nextCreds, nextSlot, _, err := p.resolveTURNAddr(ctx, 0, false)
		if err != nil || next != relayB {
			t.Fatalf("the next hand-out names relay %q (%v) — relay A was silent to both sessions, relay B is the one not yet dialled", label(next), err)
		}
		// A caller that names no hand-out moves the cursor, as it always did.
		cp.noteRelayUnanswered(0, nextSlot, nextCreds, next, time.Now())
		if c := cursorOf(cp); c != 2 {
			t.Errorf("the cursor is at %d behind a caller that names no hand-out, want 2", c)
		}
	})
	t.Run("the bootstrap: the other relay is dialled at once", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cp := pool(ctx)
		old := &Proxy{ctx: ctx, sessCtx: ctx, credPool: cp}
		oldAddr, oldCreds, oldSlot, oldGen, err := old.resolveTURNAddr(ctx, 0, false)
		if err != nil {
			t.Fatal(err)
		}
		cp.release(oldSlot, oldCreds, oldAddr)
		var mu sync.Mutex
		var dialled []string
		_, done := bootstrapUnderTest(cp, ctx, func(p *Proxy) error {
			addr, creds, slot, gen, err := p.resolveTURNAddr(context.Background(), 0, false)
			if err != nil {
				return err
			}
			mu.Lock()
			dialled = append(dialled, label(addr))
			first := len(dialled) == 1
			mu.Unlock()
			if !first {
				return nil // relay B answers
			}
			noteSilentRelay(p.credPool, 0, oldSlot, oldCreds, oldAddr, oldGen) // the old session's dial times out…
			noteSilentRelay(p.credPool, 0, slot, creds, addr, gen)             // …and the new one's
			p.credPool.release(slot, creds, addr)
			return errors.New("SRTP setup: TURN dial: dial tcp: i/o timeout")
		})
		var got []string
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			mu.Lock()
			got = append([]string(nil), dialled...)
			mu.Unlock()
			if len(got) >= 2 {
				break
			}
		}
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("the bootstrap did not return after its context ended")
		}
		if len(got) != 2 || got[0] != "A" || got[1] != "B" {
			t.Fatalf("dialled %v in 3 s — relay A was silent to both sessions and relay B, one hand-out away, was not dialled before the backoff's end (10 s)", got)
		}
	})
}

func label(addr string) string {
	switch addr {
	case relayA:
		return "A"
	case relayB:
		return "B"
	case relayC:
		return "C"
	case "":
		return "-"
	}
	return "other"
}
