package proxy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A pool whose fetcher mints a fresh credential on demand and counts the
// mints; the pauses shrunk to milliseconds and restored afterwards.
func breakerPool(t *testing.T, mints *atomic.Int32) *credPool {
	t.Helper()
	prevBase, prevMax := quotaPauseBase, quotaPauseMax
	quotaPauseBase, quotaPauseMax = 60*time.Millisecond, 200*time.Millisecond
	t.Cleanup(func() { quotaPauseBase, quotaPauseMax = prevBase, prevMax })
	const relay = "203.0.113.11:19302"
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	cp := newCredPool(ctx, 12, 2*time.Minute, "", func(_ bool, slot int) (string, *TURNCreds, error) {
		n := mints.Add(1)
		return relay, &TURNCreds{Username: fmt.Sprintf("%d:mint-%d-slot-%d", time.Now().Add(8*time.Hour).Unix(), n, slot),
			Password: "p", Address: relay, Addresses: []string{relay}}, nil
	})
	cp.mu.Lock()
	for len(cp.pool) < cp.size {
		cp.pool = append(cp.pool, credPoolEntry{})
	}
	cp.mu.Unlock()
	return cp
}

// heldBy is the credential slot holds now — what a holder that leased it names
// when it tells the pool of a 486 or a 401 on it (the pool acts only on a
// credential the slot still holds).
func heldBy(cp *credPool, slot int) *TURNCreds {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if slot < 0 || slot >= len(cp.pool) {
		return nil
	}
	return cp.pool[slot].creds
}

// mintFor is get() for connIdx when it is expected to MINT: the slot it
// landed on, or a fatal.
func mintFor(t *testing.T, cp *credPool, connIdx int) int {
	t.Helper()
	_, _, slot, err := cp.get(connIdx, false)
	if err != nil {
		t.Fatalf("get(%d) = %v, want a mint", connIdx, err)
	}
	return slot
}

// THE STORM, cut short at the second fresh refusal. Two credentials minted
// and refused with 486 within a minute of their mint pause minting: get()
// parks with the breaker's line instead of minting a third identity, the
// grower's tryFill mints nothing, the stats say so, and the pause ends with
// a broadcast that lets the next get() mint again. Sabotages seen red: the
// hook dropped from markSaturated (a third mint); get()'s gate dropped
// (same); tryFill's gate dropped (the grower mints during the pause).
func TestTwoFreshRefusalsPauseMinting(t *testing.T) {
	var mints atomic.Int32
	cp := breakerPool(t, &mints)

	a := mintFor(t, cp, 0)
	cp.markSaturated(a, heldBy(cp, a), "") // 486 on a credential minted a moment ago: fresh refusal 1
	b := mintFor(t, cp, 1)
	if b == a {
		t.Fatalf("the second get seated on the saturated slot %d instead of minting", a)
	}
	cp.markSaturated(b, heldBy(cp, b), "") // fresh refusal 2 → the breaker trips
	if got := mints.Load(); got != 2 {
		t.Fatalf("mints before the trip = %d, want 2", got)
	}

	_, _, _, err := cp.get(2, false)
	if err == nil || !strings.Contains(err.Error(), "minting paused") {
		t.Fatalf("get after two fresh refusals = %v, want the breaker's park (\"minting paused\")", err)
	}
	var park *poolParkError
	if !errors.As(err, &park) || park.wake == nil {
		t.Fatalf("the breaker's park carries no wake channel: %T", err)
	}
	if cp.tryFill(5, false, 0) {
		t.Fatal("tryFill minted during the pause — the grower must respect the breaker")
	}
	if got := mints.Load(); got != 2 {
		t.Fatalf("mints during the pause = %d, want 2 — a third identity was minted for a relay that refuses them", got)
	}
	refusals, paused := cp.quotaSnapshot()
	if refusals != 2 || paused <= 0 {
		t.Fatalf("quotaSnapshot = (%d refusals, paused %s), want (2, > 0)", refusals, paused)
	}

	// The pause ends with a broadcast on the channel the park carried, and
	// minting resumes.
	select {
	case <-park.wake:
	case <-time.After(2 * time.Second):
		t.Fatal("the pause's end did not broadcast on the park's channel")
	}
	if _, paused := cp.quotaSnapshot(); paused > 0 {
		t.Fatalf("still paused %s after the broadcast", paused)
	}
	c := mintFor(t, cp, 2)
	if c == a || c == b || mints.Load() != 3 {
		t.Fatalf("after the pause: slot %d, mints %d — want a fresh mint into a third slot", c, mints.Load())
	}
}

// THE CONTROL: a 486 on an OLD credential is a real quota — VK still holds
// that identity's allocations (the ghost case after a switch) — and a fresh
// identity is exactly its cure, so it must not count. Two of them trip
// nothing and get() mints. Sabotage seen red: the freshness test dropped
// from noteQuotaRefusalLocked (every 486 counts).
func TestARefusalOnAnOldCredentialIsNotFresh(t *testing.T) {
	var mints atomic.Int32
	cp := breakerPool(t, &mints)
	const relay = "203.0.113.11:19302"
	cp.mu.Lock()
	for i := 0; i < 2; i++ {
		cp.pool[i] = credPoolEntry{addr: relay, ts: time.Now().Add(-2 * quotaFreshCredWindow), active: 1,
			creds: &TURNCreds{Username: fmt.Sprintf("%d:old-%d", time.Now().Add(8*time.Hour).Unix(), i), Password: "p", Address: relay, Addresses: []string{relay}}}
	}
	cp.mu.Unlock()
	cp.markSaturated(0, heldBy(cp, 0), "")
	cp.markSaturated(1, heldBy(cp, 1), "")
	refusals, paused := cp.quotaSnapshot()
	if refusals != 2 || paused != 0 {
		t.Fatalf("quotaSnapshot after two old-credential 486s = (%d, paused %s), want (2, 0) — old refusals must not trip the breaker", refusals, paused)
	}
	mintFor(t, cp, 5)
	if mints.Load() != 1 {
		t.Fatalf("mints = %d, want 1 — a fresh identity is the cure for a real quota", mints.Load())
	}
}

// THE OTHER CONTROL, from the first device run of the breaker (csqtt,
// 2026-09-15 21:34): ten workers on a slot minted 5 s earlier, nine
// allocations up, the tenth refused with 486 — the identity's real quota on
// a FRESH credential, and the relay accepted the next identity at once. The
// pool knows of the nine through noteAllocated; a refusal on a credential
// with a success counts nothing, two of them trip nothing, get() mints.
// Sabotage seen red: the `allocated > 0` test dropped from
// noteQuotaRefusalLocked.
func TestARefusalOnACredentialWithASuccessIsItsQuotaNotARefusal(t *testing.T) {
	var mints atomic.Int32
	cp := breakerPool(t, &mints)
	const relay = "203.0.113.11:19302"
	full := make([]*TURNCreds, 2)
	cp.mu.Lock()
	for i := 0; i < 2; i++ {
		full[i] = &TURNCreds{Username: fmt.Sprintf("%d:full-%d", time.Now().Add(8*time.Hour).Unix(), i), Password: "p", Address: relay, Addresses: []string{relay}}
		cp.pool[i] = credPoolEntry{addr: relay, ts: time.Now(), active: 10, creds: full[i]}
	}
	cp.mu.Unlock()
	for i := 0; i < 2; i++ {
		for k := 0; k < 9; k++ {
			cp.noteAllocated(i, full[i]) // nine allocations accepted on each identity
		}
	}
	cp.markSaturated(0, heldBy(cp, 0), "") // the tenth refused
	cp.markSaturated(1, heldBy(cp, 1), "")
	refusals, paused := cp.quotaSnapshot()
	if refusals != 2 || paused != 0 {
		t.Fatalf("quotaSnapshot after two tenth-allocation 486s = (%d, paused %s), want (2, 0) — a refusal on a credential the relay has accepted is its quota, not the relay's refusal", refusals, paused)
	}
	mintFor(t, cp, 5)
	if mints.Load() != 1 {
		t.Fatalf("mints = %d, want 1 — the pool must still mint for the refused worker", mints.Load())
	}
}

// THE HERD, overlapping (the user's reproduction on build 390): ten holders
// on a fresh credential the relay refuses, their failures IN FLIGHT AT THE
// SAME TIME — every mark sees active > 1, none sees the holder alone —
// and no success on the identity. Build 390 keyed the count on `active ==
// 1` and counted NOTHING here: twenty 486s, no pause, the next mint went
// through. With success as the key every one of them counts and the second
// trips. Sabotage seen red: the `allocated > 0` test replaced by
// `active != 1`.
func TestOverlappingHerdFailuresWithoutASuccessTripTheBreaker(t *testing.T) {
	var mints atomic.Int32
	cp := breakerPool(t, &mints)
	const relay = "203.0.113.11:19302"
	cp.mu.Lock()
	cp.pool[0] = credPoolEntry{addr: relay, ts: time.Now(), active: 10, // ten leases, all still held
		creds: &TURNCreds{Username: fmt.Sprintf("%d:herd", time.Now().Add(8*time.Hour).Unix()), Password: "p", Address: relay, Addresses: []string{relay}}}
	cp.mu.Unlock()
	cp.markSaturated(0, heldBy(cp, 0), "") // the first failure, nine others still in flight (active 10)
	cp.markSaturated(0, heldBy(cp, 0), "") // the second, overlapping (active still 10 — nobody released yet)
	refusals, paused := cp.quotaSnapshot()
	if refusals != 2 || paused <= 0 {
		t.Fatalf("quotaSnapshot after two overlapping herd failures = (%d, paused %s), want (2, > 0) — the breaker missed a herd whose failures overlap", refusals, paused)
	}
	if _, _, _, err := cp.get(11, false); err == nil || !strings.Contains(err.Error(), "minting paused") {
		t.Fatalf("get during the herd's pause = %v, want the breaker's park", err)
	}
	if mints.Load() != 0 {
		t.Fatalf("mints = %d, want 0", mints.Load())
	}
}

// The ladder: a trip within quotaLadderWindow of the PREVIOUS trip doubles
// the previous pause, up to quotaPauseMax — and stays at the cap for as long
// as the relay keeps refusing (a first cut kept a window of trips and lost
// rungs once the refusal outlasted it: 30 → 60 → 120 → 240 → 300 → 120, the
// user's model-time check). Only a quiet quotaLadderWindow starts it over at
// the base; the next trip needs two NEW fresh refusals (the count is cleared
// at the trip); refusals during a pause add no trip. Driven with the pool's
// own clock so the arithmetic is exact. Sabotage seen red: the doubling
// dropped (every pause is the base); the ladder keyed on the FIRST trip of
// a window instead of the previous one (the cap decays).
func TestTheMintPauseDoublesPerTripAndHoldsTheCap(t *testing.T) {
	var mints atomic.Int32
	cp := breakerPool(t, &mints)
	quotaPauseBase, quotaPauseMax = 100*time.Millisecond, 350*time.Millisecond
	now := time.Now()
	cp.mu.Lock()
	defer cp.mu.Unlock()
	cp.pool[0] = credPoolEntry{ts: now, active: 1, creds: &TURNCreds{Username: "x"}}
	trip := func(at time.Time) time.Duration {
		cp.pool[0].ts = at // a fresh credential each time, never accepted
		cp.noteQuotaRefusalLocked(0, at)
		if _, paused := cp.mintPausedLocked(at); paused {
			t.Fatalf("one fresh refusal at %s tripped the breaker — the trip needs %d", at.Sub(now), quotaRefusalTrip)
		}
		cp.noteQuotaRefusalLocked(0, at)
		remaining, paused := cp.mintPausedLocked(at)
		if !paused {
			t.Fatalf("two fresh refusals at %s did not trip the breaker", at.Sub(now))
		}
		return remaining
	}
	// Trips spaced 6 min apart: each after the previous pause ended and
	// inside the ladder window of the PREVIOUS trip, while the first trip
	// leaves the window by the third — the shape of a relay that keeps
	// refusing through 5-min pauses, exactly where a window of trips loses
	// rungs (only two of them fit in ten minutes).
	step := 6 * time.Minute
	want := []time.Duration{100 * time.Millisecond, 200 * time.Millisecond, 350 * time.Millisecond, 350 * time.Millisecond, 350 * time.Millisecond, 350 * time.Millisecond}
	var last time.Time // when the latest trip happened
	for i, w := range want {
		last = now.Add(time.Duration(i) * step)
		if p := trip(last); p != w {
			t.Fatalf("trip %d pause = %s, want %s (the ladder: base, 2×, cap, then the cap HELD while the refusal lasts)", i+1, p, w)
		}
	}
	// Refusals DURING a pause (the herd's other failures landing while the
	// pause runs) do not stack another trip on top of it.
	cp.pool[0].ts = last
	cp.noteQuotaRefusalLocked(0, last.Add(10*time.Millisecond))
	cp.noteQuotaRefusalLocked(0, last.Add(20*time.Millisecond))
	if _, paused := cp.mintPausedLocked(last.Add(20 * time.Millisecond)); !paused {
		t.Fatal("the test's clock left the pause — the in-pause refusals were not in the pause")
	}
	if cp.quota.trips != len(want) {
		t.Fatalf("refusals inside the pause added a trip: %d trips, want %d", cp.quota.trips, len(want))
	}
	// After a quiet quotaLadderWindow the ladder starts over at the base.
	later := last.Add(quotaLadderWindow + time.Second)
	if p := trip(later); p != 100*time.Millisecond {
		t.Fatalf("pause after a quiet ladder window = %s, want the base 100ms", p)
	}
}

// The success marks sit at the two native ALLOCATION sites — pinned by
// spelling. Build 391 put them at the four "session established" lines, and
// the user's control stand showed what that measures: session readiness, not
// the relay's acceptance — a real TURN accepting nine allocations per
// credential and refusing the tenth, the SRTP handshake delayed: allocated
// 0,0 and a 30-second pause for a plain quota (and direct's line comes
// BEFORE its allocation: a mark with nothing behind it). proxy.go allocates
// in exactly two places, runTURN (DTLS, direct, WRAP-A) and setupSRTPSession
// (SRTP); each Allocate() is followed by the mark before its "TURN relay
// allocated" line and before CreatePermission; no "session established" line
// carries one. Since 2026-10-19 the mark is relayAllocatedAt(slot, creds,
// turnAddr) — noteAllocated plus the relay health's evidence (relayhealth.go)
// and the relay IP for the app's next connect. csqtt: Credential.Allocated
// right after the relay dial; the adapter wires it (the bridge test).
// Sabotage seen red: either mark dropped; the marks moved back to "session
// established"; a mark placed after CreatePermission.
func TestTheSuccessMarksSitAtTheTURNAllocationSites(t *testing.T) {
	src, err := os.ReadFile("proxy.go")
	if err != nil {
		t.Fatal(err)
	}
	code := string(src)
	var allocs []int
	for i := 0; ; {
		j := strings.Index(code[i:], ".Allocate()")
		if j < 0 {
			break
		}
		allocs = append(allocs, i+j)
		i += j + 1
	}
	if len(allocs) != 2 {
		t.Fatalf("proxy.go has %d .Allocate() sites, want 2 (runTURN, setupSRTPSession) — a new one needs the mark too", len(allocs))
	}
	for _, a := range allocs {
		after := code[a:]
		logAt := strings.Index(after, "TURN relay allocated")
		if logAt < 0 {
			t.Fatalf("no \"TURN relay allocated\" line after the Allocate at byte %d", a)
		}
		span := after[:logAt]
		if n := strings.Count(span, "p.relayAllocatedAt("); n != 1 {
			t.Errorf("Allocate at byte %d: %d relayAllocatedAt calls between it and its \"TURN relay allocated\" line, want exactly 1 — the mark is the allocation", a, n)
		}
		if perm := strings.Index(span, "CreatePermission("); perm >= 0 && strings.Index(span, "p.relayAllocatedAt(") > perm {
			t.Errorf("Allocate at byte %d: the mark sits after CreatePermission — a permission failure is not the relay refusing the identity", a)
		}
	}
	if n := strings.Count(code, "p.relayAllocatedAt("); n != 2 {
		t.Errorf("proxy.go: %d relayAllocatedAt calls, want 2 — one per allocation site, none at a session line", n)
	}
	if !strings.Contains(code, "p.credPool.noteAllocatedAt(slot, creds, turnAddr, attempt, generation)") || strings.Count(code, "noteAllocated(") != 0 {
		t.Error("proxy.go: the mark reaches the pool through relayAllocatedAt → noteAllocatedAt (the credential AND the relay that answered), nowhere else")
	}
	// The mark carries the LEASED credential, not the slot number alone: the
	// slot may have been refilled while the relay's answer was in flight
	// (the user's stand on 392; allocmark_identity_test.go).
	for _, call := range []string{"relayAllocatedAt(slotIdx, creds, turnAddr, attempt, generation)", "relayAllocatedAt(credSlot, creds, turnAddr, attempt, generation)"} {
		if !strings.Contains(code, call) {
			t.Errorf("proxy.go lacks %q — the mark must name the credential the session leased", call)
		}
	}
	bridge, err := os.ReadFile("../../WireGuardBridge/csqtt_bridge.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(bridge), "NoteAllocatedAt(slot, creds, addr, began, stamp)") {
		t.Error("csqtt_bridge.go: the adapter's Allocated callback does not hand the leased credential and its relay to NoteAllocatedAt")
	}
	for _, lit := range []string{"DTLS+TURN session established", "direct TURN session established", "WRAP-A+TURN session established", "SRTP+TURN session established"} {
		i := strings.Index(code, lit)
		if i < 0 {
			t.Fatalf("proxy.go no longer logs %q", lit)
		}
		if strings.Contains(code[max(0, i-300):i], "noteAllocated(") {
			t.Errorf("%q is preceded by a noteAllocated call — that is session readiness, not the allocation (391's mistake)", lit)
		}
	}
	csq, err := os.ReadFile("../csqtt/client.go")
	if err != nil {
		t.Fatal(err)
	}
	c := string(csq)
	if !strings.Contains(c, "Allocated func(began time.Time)") {
		t.Error("pkg/csqtt: Credential has no Allocated callback")
	}
	// csqtt's mark is the allocation too: DialRelay itself reports it, between the
	// Allocate and the permission — reported from a successful RETURN, a permission
	// that failed behind an accepted Allocate told the pool nothing, and the seat
	// it had used went straight to the next taker (the user's review of build 430).
	// The worker hands the lease's callback to the dial and calls it nowhere else.
	dialSrc, err := os.ReadFile("../csqtt/turn.go")
	if err != nil {
		t.Fatal(err)
	}
	d := stripComments(string(dialSrc))
	alloc, perm := strings.Index(d, "tc.Allocate()"), strings.Index(d, "tc.CreatePermission(")
	if alloc < 0 || perm < alloc {
		t.Fatalf("pkg/csqtt: DialRelay's Allocate (%d) and CreatePermission (%d) not found in that order", alloc, perm)
	}
	if n := strings.Count(d, "allocated()"); n != 1 {
		t.Errorf("pkg/csqtt: DialRelay reports the allocation %d time(s), want 1", n)
	} else if at := strings.Index(d, "allocated()"); at < alloc || at > perm {
		t.Error("pkg/csqtt: DialRelay does not report the allocation between the Allocate and the permission — a permission failure is not the relay refusing the identity, and the seat WAS used")
	}
	w := stripComments(c)
	dial, gate := strings.Index(w, "dialRelay(cred.TURNCredentials"), -1
	if dial >= 0 {
		gate = strings.Index(w[dial:], "startDone()")
	}
	if dial < 0 || gate < 0 {
		t.Fatal("pkg/csqtt: the worker's relay dial not found")
	}
	if n := strings.Count(w, "cred.Allocated("); n != 1 || !strings.Contains(w[dial:dial+gate], "cred.Allocated(") {
		t.Errorf("pkg/csqtt: the worker calls cred.Allocated %d time(s), want once — inside the callback it hands to the relay dial, not behind the dial's return", n)
	}
}

// The hooks sit where the traffic is — pinned by spelling, because the
// three call sites are in creds.go, a file gofmt never touches and a unit
// test cannot see the ORDER of: markSaturated must note the refusal (every
// 486 of both transports goes through it), get() must consult the pause
// BEFORE the cold-start cap (so the park says why), tryFill BEFORE its
// claim (so the grower mints nothing). Sabotage seen red: any of the three
// removed.
func TestTheBreakerHooksSitOnEveryMintPath(t *testing.T) {
	src, err := os.ReadFile("creds.go")
	if err != nil {
		t.Fatal(err)
	}
	c := string(src)
	inOrder := func(fn string, steps ...string) {
		t.Helper()
		start := strings.Index(c, fn)
		if start < 0 {
			t.Fatalf("%s not found in creds.go", fn)
		}
		body := c[start:]
		if end := strings.Index(body[1:], "\nfunc "); end > 0 {
			body = body[:end+1]
		}
		from := 0
		for _, step := range steps {
			i := strings.Index(body[from:], step)
			if i < 0 {
				t.Fatalf("%s: %q not found after the previous step — the breaker hook is missing or out of order", fn, step)
			}
			from += i + len(step)
		}
	}
	inOrder("func (cp *credPool) markSaturatedAt(", "entry := cp.pool[slot]", "cp.noteQuotaRefusalLocked(slot, time.Now())", "cp.benchSeatsLocked(slot, creds, addr, cooldown, reason)")
	inOrder("func (cp *credPool) handOut(", "cp.mintPausedLocked(time.Now()); paused {", "wake := cp.slotAvailableCh", "cp.mu.Unlock()", "minting paused", "Phase 2 cold-start cap")
	inOrder("func (cp *credPool) tryFill(", "cp.mintPausedLocked(time.Now()); paused {", "cp.mu.Unlock()", "return false", "gen := cp.claimForFetchLocked(slot)")
	if strings.Count(c, "cp.noteQuotaRefusalLocked(") != 1 {
		t.Errorf("creds.go calls noteQuotaRefusalLocked %d times, want exactly 1 — inside markSaturated, the one place every 486 reaches the pool", strings.Count(c, "cp.noteQuotaRefusalLocked("))
	}
	if strings.Count(c, "cp.mintPausedLocked(time.Now()); paused {") != 2 {
		t.Errorf("creds.go consults the mint pause %d times, want 2 — get()'s Phase 2 and tryFill", strings.Count(c, "cp.mintPausedLocked(time.Now()); paused {"))
	}
}
