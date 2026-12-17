package proxy

// The hold behind a lost path follows the relay leg's transport (tcphold.go).
// The two pool helpers below are shaped after the tests of pull request #120.

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// holdPool is a pool whose relay leg is TCP or UDP.
func holdPool(t *testing.T, size int, cachePath string, tcp bool) *credPool {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	cp := newCredPool(ctx, size, 2*time.Minute, cachePath, nil, withControlTCP(tcp))
	if cachePath != "" {
		t.Cleanup(func() { cancel(); <-cp.saverDone })
	}
	return cp
}

// seatTen puts a credential into slot and seats ten connections on relay —
// what a path change finds: an identity's whole quota in use there.
func seatTen(t *testing.T, cp *credPool, slot int, relay, tag string) *TURNCreds {
	t.Helper()
	creds := &TURNCreds{Username: futureUser(tag), Password: "p", Address: relay, Addresses: []string{relay}}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	cp.placeLocked(slot, credPoolEntry{addr: relay, addrs: []string{relay}, creds: creds, ts: time.Now()})
	for i := 0; i < connsPerSlot; i++ {
		cp.seatLocked(slot, relay)
	}
	return creds
}

// markLeft: how much of slot's bench on relay is left.
func markLeft(cp *credPool, slot int, relay string) time.Duration {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	until := cp.markLocked(slot, relay)
	if until.IsZero() {
		return 0
	}
	return time.Until(until)
}

// lapseMark ends slot's bench on relay as time would, leaving the window.
func lapseMark(cp *credPool, slot int, relay string) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	h := cp.histPtrLocked(slot, relay)
	if h.saturationTimer != nil {
		h.saturationTimer.Stop()
	}
	h.saturatedUntil = time.Now().Add(-time.Second)
}

func TestAPathChangeBenchesByTheRelayLegsTransport(t *testing.T) {
	for _, tc := range []struct {
		name     string
		tcp      bool
		min, max time.Duration
		window   bool
	}{
		{"tcp", true, tcpLostPathHold - 5*time.Second, tcpLostPathHold, true},
		{"udp", false, 10 * time.Minute, 10*time.Minute + 30*time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cp := holdPool(t, 12, "", tc.tcp)
			seatTen(t, cp, 0, relayA, "hold-"+tc.name)
			cp.MarkInUseSlotsForPathChange()
			if left := markLeft(cp, 0, relayA); left < tc.min || left > tc.max {
				t.Fatalf("the path change benched the slot for %s — want %s … %s", left.Round(time.Second), tc.min, tc.max)
			}
			cp.mu.Lock()
			assumed := cp.histLocked(0, relayA).assumedUntil
			cp.mu.Unlock()
			if tc.window {
				if left := time.Until(assumed); left < tcpLostPathWindow-5*time.Second || left > tcpLostPathWindow {
					t.Fatalf("the window stands %s open — want about %s", left.Round(time.Second), tcpLostPathWindow)
				}
			} else if !assumed.IsZero() {
				t.Fatalf("a window was opened over UDP (%s left) — the allocation's lifetime is the rule there", time.Until(assumed).Round(time.Second))
			}
		})
	}
}

// A 486 on the seats a path change ended, inside its window: the relay has
// not let them go yet. Two of them on a FRESH credential that was never
// accepted are what trips the refusal breaker — and must not here.
func TestA486InsideAPathChangesWindowIsNotSaturation(t *testing.T) {
	cp := holdPool(t, 12, "", true)
	creds := seatTen(t, cp, 0, relayA, "window")
	cp.MarkInUseSlotsForPathChange()
	lapseMark(cp, 0, relayA)

	said := captureLog(t)
	if cd := cp.markSaturated(0, creds, relayA); cd != tcpNotLetGoStep {
		t.Fatalf("the 486 benched the slot for %s — want the short step %s", cd, tcpNotLetGoStep)
	}
	if left := markLeft(cp, 0, relayA); left <= 0 || left > tcpNotLetGoStep {
		t.Fatalf("the bench left is %s — want up to %s", left, tcpNotLetGoStep)
	}
	if cd := cp.markSaturated(0, creds, relayA); cd > tcpNotLetGoStep || cd < tcpNotLetGoStep-2*time.Second {
		t.Fatalf("a second 486 under the step's own bench answered %s — want what is left of the step", cd)
	}
	cp.mu.Lock()
	refusals, path, fresh, paused := cp.quota.refusals, cp.seat.pathRefusals, len(cp.quota.fresh), cp.quota.pausedUntil
	cp.mu.Unlock()
	if refusals != 2 || path != 2 {
		t.Fatalf("486s counted: %d in all, %d as a path change's — want 2 and 2", refusals, path)
	}
	if fresh != 0 || !paused.IsZero() {
		t.Fatalf("the breaker saw them (%d fresh refusals, minting paused: %v) — they say nothing of the relay's will", fresh, !paused.IsZero())
	}
	if log := said(); !regexp.MustCompile(`has not let the old seats go yet`).MatchString(log) {
		t.Fatalf("the log does not say what the 486 was read as:\n%s", log)
	}
}

// The arms that must come back as saturation: the same 486 behind the window,
// and over UDP — where no window is ever opened.
func TestA486OutsideTheWindowIsSaturationAsBefore(t *testing.T) {
	t.Run("behind the window", func(t *testing.T) {
		cp := holdPool(t, 12, "", true)
		creds := seatTen(t, cp, 0, relayA, "closed")
		cp.MarkInUseSlotsForPathChange()
		lapseMark(cp, 0, relayA)
		cp.mu.Lock()
		cp.histPtrLocked(0, relayA).assumedUntil = time.Now().Add(-time.Second)
		cp.mu.Unlock()
		if cd := cp.markSaturated(0, creds, relayA); cd != vkActiveAllocationsCooldown {
			t.Fatalf("a 486 behind the window benched the slot for %s — want %s", cd, vkActiveAllocationsCooldown)
		}
		cp.mu.Lock()
		fresh, path := len(cp.quota.fresh), cp.seat.pathRefusals
		cp.mu.Unlock()
		if fresh != 1 || path != 0 {
			t.Fatalf("the breaker's count is %d and the path count %d — want 1 and 0", fresh, path)
		}
	})
	t.Run("udp", func(t *testing.T) {
		cp := holdPool(t, 12, "", false)
		creds := seatTen(t, cp, 0, relayA, "udp")
		cp.MarkInUseSlotsForPathChange()
		lapseMark(cp, 0, relayA)
		if cd := cp.markSaturated(0, creds, relayA); cd != vkActiveAllocationsCooldown {
			t.Fatalf("a 486 behind a path change over UDP benched the slot for %s — want %s", cd, vkActiveAllocationsCooldown)
		}
	})
}

// A session that was mid-setup at the path change is refused while the mark
// stands: the mark is not cut down to the step.
func TestA486InsideTheWindowNeverShortensAStandingMark(t *testing.T) {
	cp := holdPool(t, 12, "", true)
	creds := seatTen(t, cp, 0, relayA, "standing")
	cp.MarkInUseSlotsForPathChange()
	if cd := cp.markSaturated(0, creds, relayA); cd < tcpLostPathHold-5*time.Second {
		t.Fatalf("the 486 answered a bench of %s — the path change's own mark stands longer", cd.Round(time.Second))
	}
	if left := markLeft(cp, 0, relayA); left < tcpLostPathHold-5*time.Second {
		t.Fatalf("the path change's mark was cut to %s", left.Round(time.Second))
	}
}

// Cookie mode: the relay's clock behind a lease THIS process saw end runs as
// long as the relay can hold the seat — by the transport. A stamp from before
// the pool's birth came from the cache file and keeps the old window.
func TestTheCookieRelayClockRunsByTheTransport(t *testing.T) {
	cookieTestMode(t)
	ago := func(d time.Duration) time.Time { return time.Now().Add(-d) }
	clock := func(cp *credPool, used time.Time) time.Duration {
		cp.mu.Lock()
		defer cp.mu.Unlock()
		cp.relayUsedAt[relayA] = used
		until := cp.relayQuarantineUntilLocked(relayA)
		if until.IsZero() {
			return 0
		}
		return time.Until(until)
	}
	old := func(tcp bool) *credPool { // a pool born ten minutes ago
		cp := holdPool(t, 6, "", tcp)
		cp.mu.Lock()
		cp.born = ago(10 * time.Minute)
		cp.mu.Unlock()
		return cp
	}
	if left := clock(old(true), ago(time.Minute)); left < tcpLostPathHold-65*time.Second || left > tcpLostPathHold-55*time.Second {
		t.Fatalf("TCP, a lease ended a minute ago: the relay is held %s more — want about %s", left.Round(time.Second), tcpLostPathHold-time.Minute)
	}
	if left := clock(old(true), ago(3*time.Minute)); left != 0 {
		t.Fatalf("TCP, a lease ended three minutes ago: the relay is still held (%s) — its TCP gave the connection up long since", left.Round(time.Second))
	}
	if left := clock(old(false), ago(3*time.Minute)); left < 6*time.Minute {
		t.Fatalf("UDP, a lease ended three minutes ago: the relay is held %s more — the allocation's lifetime stands there", left.Round(time.Second))
	}
	// The refused arm of "this process saw it end": the same stamp on a pool
	// born AFTER it.
	if left := clock(holdPool(t, 6, "", true), ago(3*time.Minute)); left < 6*time.Minute {
		t.Fatalf("TCP, a stamp older than the pool (the cache file's): the relay is held %s more — the file's stamps keep the old window", left.Round(time.Second))
	}
}

// And through the file itself: a cookie cache whose slot was in use a minute
// before the save loads as before, over TCP too.
func TestACacheFilesStampKeepsTheOldWindowOverTCP(t *testing.T) {
	cookieTestMode(t)
	used := time.Now().Add(-time.Minute).Unix()
	path := writeCookieCache(t, t.TempDir(), credCacheEntry{Slot: 0, Address: relayA, Addresses: []string{relayA},
		Username: futureUser("from-the-file"), Password: "p", LastUsedAt: used})
	cp := holdPool(t, 4, path, true)
	cp.mu.Lock()
	until := cp.relayQuarantineUntilLocked(relayA)
	cp.mu.Unlock()
	if left := time.Until(until); left < 8*time.Minute {
		t.Fatalf("the file's stamp holds the relay %s more — want the old ten minutes less the minute gone", left.Round(time.Second))
	}
}

// Cookie mode: one identity stands behind every credential, and the slot is
// refilled with a new one while the old seats are still held — the window is
// the RELAY's there. In anonymous mode a refilled slot is a new identity with
// nothing held: its 486 is saturation.
func TestInCookieModeTheWindowOutlivesTheCredential(t *testing.T) {
	refill := func(cp *credPool) *TURNCreds {
		fresh := &TURNCreds{Username: futureUser("refilled"), Password: "p", Address: relayA, Addresses: []string{relayA}}
		cp.mu.Lock()
		cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: fresh, ts: time.Now()})
		cp.pool[0].availableAt = time.Time{} // the clock is not this test's subject
		cp.mu.Unlock()
		return fresh
	}
	t.Run("cookie", func(t *testing.T) {
		cookieTestMode(t)
		cp := holdPool(t, 6, "", true)
		seatTen(t, cp, 0, relayA, "cookie-old")
		cp.MarkInUseSlotsForPathChange()
		if cd := cp.markSaturated(0, refill(cp), relayA); cd != tcpNotLetGoStep {
			t.Fatalf("a 486 on the refilled slot benched it for %s — the identity's old seats are still the relay's; want %s", cd, tcpNotLetGoStep)
		}
	})
	// One path change ends the seats on SEVERAL relays: each keeps its window.
	t.Run("cookie, two relays", func(t *testing.T) {
		cookieTestMode(t, "https://vk.ru/call/join/abcdef", "https://vk.ru/call/join/ghijkl")
		cp := holdPool(t, 6, "", true)
		seatTen(t, cp, 0, relayA, "cookie-a")
		seatTen(t, cp, 1, relayB, "cookie-b")
		cp.MarkInUseSlotsForPathChange()
		cp.mu.Lock()
		a, b := cp.notLetGoYetLocked(2, relayA, time.Now()), cp.notLetGoYetLocked(2, relayB, time.Now())
		cp.mu.Unlock()
		if !a || !b {
			t.Fatalf("the relays' windows after one path change: A open=%v, B open=%v — want both", a, b)
		}
	})
	// A history that names no relay (a seed's own seats) stands for the relay
	// the slot dials: the window is opened, and asked for, under that relay.
	t.Run("cookie, no relay named", func(t *testing.T) {
		cookieTestMode(t)
		cp := holdPool(t, 6, "", true)
		creds := &TURNCreds{Username: futureUser("seeded"), Password: "p", Address: relayA, Addresses: []string{relayA}}
		cp.mu.Lock()
		cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: creds, ts: time.Now()})
		cp.pool[0].active = connsPerSlot // seats the record knows no relay of
		cp.mu.Unlock()
		cp.MarkInUseSlotsForPathChange()
		cp.mu.Lock()
		byRelay := cp.notLetGoYetLocked(3, relayA, time.Now())
		cp.mu.Unlock()
		if !byRelay {
			t.Fatal("seats with no relay named: the path change opened no window on the relay the slot dials")
		}
		if cd := cp.markSaturated(0, refill(cp), ""); cd != tcpNotLetGoStep {
			t.Fatalf("a 486 that names no relay benched the refilled slot for %s — want %s", cd, tcpNotLetGoStep)
		}
		cp.mu.Lock()
		bench := cp.relayQuarantineUntilLocked(relayA)
		cp.mu.Unlock()
		if left := time.Until(bench); left <= 0 || left > tcpNotLetGoStep {
			t.Fatalf("a 486 that names no relay benched the relay the slot dials for %s — want up to %s", left, tcpNotLetGoStep)
		}
	})
	t.Run("anonymous", func(t *testing.T) {
		cp := holdPool(t, 6, "", true)
		seatTen(t, cp, 0, relayA, "anon-old")
		cp.MarkInUseSlotsForPathChange()
		if cd := cp.markSaturated(0, refill(cp), relayA); cd != vkSaturationCooldown {
			t.Fatalf("a 486 on a NEW identity benched the slot for %s — want %s: it holds nothing a path change ended", cd, vkSaturationCooldown)
		}
	})
}

// The transport reaches the pool from both of its makers and from the bridge.
func TestTheRelayLegsTransportReachesThePool(t *testing.T) {
	for _, udp := range []bool{false, true} {
		p := NewProxy(Config{VKLink: "https://vk.ru/call/join/abc123", PeerAddr: "127.0.0.1:1", UseUDP: udp})
		if got := p.credPool.controlTCP; got == udp {
			t.Fatalf("NewProxy with UseUDP=%v made a pool with controlTCP=%v", udp, got)
		}
		p.cancel()
	}
	for _, tcp := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		cp := NewCredPool(ctx, CredPoolConfig{NumConns: 10, ControlTCP: tcp, Fetch: func(bool, int) (string, *TURNCreds, error) { return "", nil, context.Canceled }})
		if got := cp.cp.controlTCP; got != tcp {
			t.Fatalf("NewCredPool with ControlTCP=%v made a pool with controlTCP=%v", tcp, got)
		}
		cancel()
	}
	src, err := os.ReadFile(filepath.Join("..", "..", "WireGuardBridge", "csqtt_bridge.go"))
	if err != nil {
		t.Fatal(err)
	}
	lit := regexp.MustCompile(`(?s)proxy\.CredPoolConfig\{.*?\n\t\}\)`).Find(src)
	if lit == nil {
		t.Fatal("the bridge's CredPoolConfig literal was not found")
	}
	if !regexp.MustCompile(`ControlTCP:\s*!cfg\.UseUDP,`).Match(lit) {
		t.Fatal("the csqtt bridge does not hand its relay leg's transport to the pool (ControlTCP: !cfg.UseUDP)")
	}
}

// Cookie mode: the step's bench is the RELAY's too — the benched slot is
// refilled with a new credential of the same identity, and the entry's own
// mark goes with the old one.
func TestInCookieModeTheStepBenchesTheRelay(t *testing.T) {
	cookieTestMode(t)
	cp := holdPool(t, 6, "", true)
	seatTen(t, cp, 0, relayA, "bench-old")
	cp.MarkInUseSlotsForPathChange()
	relayClock := func() time.Duration {
		cp.mu.Lock()
		defer cp.mu.Unlock()
		until := cp.relayQuarantineUntilLocked(relayA)
		if until.IsZero() {
			return 0
		}
		return time.Until(until)
	}
	// The hold has run out: the leases the path change ended are 131 s old.
	cp.mu.Lock()
	cp.born = time.Now().Add(-time.Hour)
	cp.relayUsedAt[relayA] = time.Now().Add(-tcpLostPathHold - time.Second)
	cp.mu.Unlock()
	if left := relayClock(); left != 0 {
		t.Fatalf("the precondition: the relay's clock still runs (%s) before any 486", left.Round(time.Second))
	}
	place := func(tag string) *TURNCreds {
		c := &TURNCreds{Username: futureUser(tag), Password: "p", Address: relayA, Addresses: []string{relayA}}
		cp.mu.Lock()
		cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: c, ts: time.Now()})
		cp.mu.Unlock()
		return c
	}
	if cd := cp.markSaturated(0, place("bench-refill-1"), relayA); cd != tcpNotLetGoStep {
		t.Fatalf("the 486 benched the slot for %s — want %s", cd, tcpNotLetGoStep)
	}
	if left := relayClock(); left <= 10*time.Second || left > tcpNotLetGoStep {
		t.Fatalf("the relay is benched %s behind the 486 — want the step, %s", left.Round(time.Second), tcpNotLetGoStep)
	}
	place("bench-refill-2")
	cp.mu.Lock()
	wait := time.Until(cp.pool[0].availableAt)
	cp.mu.Unlock()
	if wait <= 10*time.Second || wait > tcpNotLetGoStep {
		t.Fatalf("a credential placed on the benched relay waits %s — want the step, %s", wait.Round(time.Second), tcpNotLetGoStep)
	}
}

// Cookie mode over TCP: the relay's clock moves at the last lease's end only
// if a seat was HELD there since it last moved. Ten leases the relay refused
// held nothing — their end must not read as "the relay was used now" (seen on
// a stand: the fifteen-second step became a whole new hold).
func TestLeasesThatHeldNoSeatDoNotMoveTheCookieRelayClock(t *testing.T) {
	cookieTestMode(t)
	endAll := func(cp *credPool, creds *TURNCreds) time.Duration {
		for i := 0; i < connsPerSlot; i++ {
			cp.release(0, creds, relayA)
		}
		cp.mu.Lock()
		defer cp.mu.Unlock()
		until := cp.relayQuarantineUntilLocked(relayA)
		if until.IsZero() {
			return 0
		}
		return time.Until(until)
	}
	t.Run("tcp, refused", func(t *testing.T) {
		cp := holdPool(t, 6, "", true)
		creds := seatTen(t, cp, 0, relayA, "never-seated")
		if left := endAll(cp, creds); left != 0 {
			t.Fatalf("ten leases that held no seat ended and the relay's clock runs %s", left.Round(time.Second))
		}
	})
	t.Run("tcp, accepted", func(t *testing.T) {
		cp := holdPool(t, 6, "", true)
		creds := seatTen(t, cp, 0, relayA, "seated")
		cp.noteAllocated(0, creds)
		if left := endAll(cp, creds); left < tcpLostPathHold-5*time.Second || left > tcpLostPathHold {
			t.Fatalf("leases with an accepted allocation ended and the relay's clock runs %s — want about %s", left.Round(time.Second), tcpLostPathHold)
		}
	})
	t.Run("tcp, accepted once, then refused", func(t *testing.T) {
		cp := holdPool(t, 6, "", true)
		creds := seatTen(t, cp, 0, relayA, "seated-then-not")
		cp.noteAllocated(0, creds)
		endAll(cp, creds)
		cp.mu.Lock()
		cp.born = time.Now().Add(-time.Hour)
		cp.relayUsedAt[relayA] = time.Now().Add(-100 * time.Second) // that end was 100 s ago, in this pool's life
		for i := 0; i < connsPerSlot; i++ {
			cp.seatLocked(0, relayA)
		}
		cp.mu.Unlock()
		if left := endAll(cp, creds); left > 35*time.Second || left < 25*time.Second {
			t.Fatalf("a second round of leases, all refused, ended: the relay's clock runs %s — want the 30 s left of the first end's", left.Round(time.Second))
		}
	})
	t.Run("udp, refused", func(t *testing.T) {
		cp := holdPool(t, 6, "", false)
		creds := seatTen(t, cp, 0, relayA, "udp-never-seated")
		if left := endAll(cp, creds); left < 9*time.Minute {
			t.Fatalf("over UDP every lease's end moves the clock (an Allocate whose answer was lost leaves an allocation): it runs %s — want about ten minutes", left.Round(time.Second))
		}
	})
}

// refillWait places a new credential of the same identity into slot (what the
// pool does with a benched slot that has no lease out) and says how long it
// must wait on the relay's clock.
func refillWait(cp *credPool, slot int, relay, tag string) time.Duration {
	c := &TURNCreds{Username: futureUser(tag), Password: "p", Address: relay, Addresses: []string{relay}}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	cp.placeLocked(slot, credPoolEntry{addr: relay, addrs: []string{relay}, creds: c, ts: time.Now()})
	if cp.pool[slot].availableAt.IsZero() {
		return 0
	}
	return time.Until(cp.pool[slot].availableAt)
}

// A save of the cache must not read leases still waiting for the relay's
// answer as seats held: a save taken while relay B's Allocates were in flight
// moved B's clock to "now", and B's 486 inside the window then cost a whole
// hold where relay A's cost the step. The FILE still says "in use now" — the
// conservative word for the process that reads it.
func TestASaveDoesNotMoveTheClockOfLeasesInFlight(t *testing.T) {
	cookieTestMode(t, "https://vk.ru/call/join/abcdef", "https://vk.ru/call/join/ghijkl")
	stampInFile := func(t *testing.T, path, relay string) time.Duration {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var f credCacheFile
		if err := json.Unmarshal(data, &f); err != nil {
			t.Fatal(err)
		}
		unix, ok := f.RelayUsedAt[relay]
		if !ok {
			return -1
		}
		return time.Since(time.Unix(unix, 0))
	}
	// A pool whose path change was 131 s ago: the hold has run out, the window
	// is open, the seats are handed out again and their Allocates are in flight.
	inFlight := func(t *testing.T, tcp bool) (*credPool, *TURNCreds, string) {
		path := filepath.Join(t.TempDir(), "creds-pool.json")
		cp := holdPool(t, 6, path, tcp)
		seatTen(t, cp, 1, relayB, "in-flight-old")
		cp.MarkInUseSlotsForPathChange()
		cp.mu.Lock()
		cp.born = time.Now().Add(-time.Hour)
		cp.relayUsedAt[relayB] = time.Now().Add(-tcpLostPathHold - time.Second)
		cp.mu.Unlock()
		creds := seatTen(t, cp, 1, relayB, "in-flight-new") // ten leases out, none answered yet
		return cp, creds, path
	}
	refusedAll := func(cp *credPool, creds *TURNCreds) {
		cp.markSaturated(1, creds, relayB)
		for i := 0; i < connsPerSlot; i++ {
			cp.release(1, creds, relayB)
		}
	}
	t.Run("tcp", func(t *testing.T) {
		cp, creds, path := inFlight(t, true)
		cp.saveToDisk()
		if age := stampInFile(t, path, relayB); age < 0 || age > 5*time.Second {
			t.Fatalf("the file's stamp for a relay with leases out is %s old (−1 ns: none) — want «in use now»", age)
		}
		refusedAll(cp, creds)
		if wait := refillWait(cp, 1, relayB, "in-flight-refill"); wait <= 0 || wait > tcpNotLetGoStep {
			t.Fatalf("behind a save taken with the Allocates in flight, the refused relay waits %s — want the step, up to %s", wait.Round(time.Second), tcpNotLetGoStep)
		}
	})
	// The arm that must still move the clock: the seats were HELD when the
	// save was taken.
	t.Run("tcp, seats held", func(t *testing.T) {
		cp, creds, _ := inFlight(t, true)
		cp.noteAllocated(1, creds)
		cp.saveToDisk()
		cp.mu.Lock()
		left := time.Until(cp.relayQuarantineUntilLocked(relayB))
		cp.mu.Unlock()
		if left < tcpLostPathHold-5*time.Second {
			t.Fatalf("a save taken with seats HELD on the relay left its clock at %s — want about %s from now", left.Round(time.Second), tcpLostPathHold)
		}
	})
	// Over UDP nothing changed: a save moves the clock of every slot with a
	// lease out.
	t.Run("udp", func(t *testing.T) {
		cp, _, _ := inFlight(t, false)
		cp.saveToDisk()
		cp.mu.Lock()
		left := time.Until(cp.relayQuarantineUntilLocked(relayB))
		cp.mu.Unlock()
		if left < 9*time.Minute {
			t.Fatalf("over UDP a save with leases out left the relay's clock at %s — want about ten minutes from now, as before", left.Round(time.Second))
		}
	})
}

// A 486 OUTSIDE any path change's window is saturation, and in cookie mode it
// is the account's quota on that relay: its cooldown must outlive the slot's
// refill. Before the fix the refused leases' end no longer moved the relay's
// clock over TCP, the refill dropped the credential's own mark, and the pool
// handed the same relay out again at once.
func TestInCookieModeA486sCooldownOutlivesTheRefill(t *testing.T) {
	refuse := func(cp *credPool, creds *TURNCreds, leases int) time.Duration {
		cd := cp.markSaturated(0, creds, relayA)
		for i := 0; i < leases; i++ {
			cp.release(0, creds, relayA)
		}
		return cd
	}
	t.Run("tcp, a full quota", func(t *testing.T) {
		cookieTestMode(t)
		cp := holdPool(t, 6, "", true)
		creds := seatTen(t, cp, 0, relayA, "quota-full")
		if cd := refuse(cp, creds, connsPerSlot); cd != vkActiveAllocationsCooldown {
			t.Fatalf("the 486 answered a cooldown of %s — want %s", cd, vkActiveAllocationsCooldown)
		}
		if wait := refillWait(cp, 0, relayA, "quota-full-refill"); wait < vkActiveAllocationsCooldown-5*time.Second || wait > vkActiveAllocationsCooldown {
			t.Fatalf("the refilled slot waits %s on the relay — want the 486's own cooldown, about %s", wait.Round(time.Second), vkActiveAllocationsCooldown)
		}
	})
	t.Run("tcp, the short cooldown", func(t *testing.T) {
		cookieTestMode(t)
		cp := holdPool(t, 6, "", true)
		creds := &TURNCreds{Username: futureUser("ghost"), Password: "p", Address: relayA, Addresses: []string{relayA}}
		cp.mu.Lock()
		cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: creds, ts: time.Now()})
		cp.mu.Unlock()
		if cd := cp.markSaturated(0, creds, ""); cd != vkSaturationCooldown { // and it names no relay
			t.Fatalf("the 486 answered a cooldown of %s — want %s", cd, vkSaturationCooldown)
		}
		if wait := refillWait(cp, 0, relayA, "ghost-refill"); wait < vkSaturationCooldown-5*time.Second || wait > vkSaturationCooldown {
			t.Fatalf("the refilled slot waits %s on the relay — want about %s", wait.Round(time.Second), vkSaturationCooldown)
		}
	})
	// And across a restart: the file tells the next process of the refusal, as
	// the relay's clock used to. Another relay is in use meanwhile, so the file
	// carries its map of relay clocks — and that map ALONE is read at a load.
	t.Run("tcp, through the file", func(t *testing.T) {
		for _, named := range []bool{true, false} {
			cookieTestMode(t, "https://vk.ru/call/join/abcdef", "https://vk.ru/call/join/ghijkl")
			path := filepath.Join(t.TempDir(), "creds-pool.json")
			cp := holdPool(t, 6, path, true)
			seatTen(t, cp, 1, relayB, "other-relay-in-use")
			if named {
				refuse(cp, seatTen(t, cp, 0, relayA, "quota-full-file"), connsPerSlot)
			} else { // a refusal that names no relay, on a credential with no lease out
				creds := &TURNCreds{Username: futureUser("nameless-file"), Password: "p", Address: relayA, Addresses: []string{relayA}}
				cp.mu.Lock()
				cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: creds, ts: time.Now()})
				cp.mu.Unlock()
				cp.markSaturated(0, creds, "")
			}
			cp.saveToDisk()
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var f credCacheFile
			if err := json.Unmarshal(data, &f); err != nil {
				t.Fatal(err)
			}
			if _, ok := f.RelayUsedAt[relayB]; !ok {
				t.Fatalf("named=%v: the precondition: the file carries no map of relay clocks", named)
			}
			next := holdPool(t, 6, path, true)
			next.mu.Lock()
			left := time.Until(next.relayQuarantineUntilLocked(relayA))
			next.mu.Unlock()
			if left < credSaturationCooldown-10*time.Second {
				t.Fatalf("named=%v: the next process holds the refused relay %s — want the file's ten minutes", named, left.Round(time.Second))
			}
		}
	})
	// Over UDP the relay's clock was moved by the refused leases' end, as ever:
	// ten minutes, and no bench of the relay's on top.
	t.Run("udp", func(t *testing.T) {
		cookieTestMode(t)
		cp := holdPool(t, 6, "", false)
		creds := seatTen(t, cp, 0, relayA, "udp-quota-full")
		refuse(cp, creds, connsPerSlot)
		if wait := refillWait(cp, 0, relayA, "udp-refill"); wait < credSaturationCooldown-5*time.Second || wait > credSaturationCooldown {
			t.Fatalf("over UDP the refilled slot waits %s — want the clock's %s, as before", wait.Round(time.Second), credSaturationCooldown)
		}
	})
	// Anonymous mode: the refill is a NEW identity — it owes the old one's
	// refusal nothing.
	t.Run("anonymous", func(t *testing.T) {
		cp := holdPool(t, 6, "", true)
		creds := seatTen(t, cp, 0, relayA, "anon-quota-full")
		refuse(cp, creds, connsPerSlot)
		if wait := refillWait(cp, 0, relayA, "anon-refill"); wait != 0 {
			t.Fatalf("a new identity waits %s behind another identity's 486", wait.Round(time.Second))
		}
	})
	// The relay's bench is never cut down by a later 486 inside a window.
	t.Run("tcp, a window's 486 under a standing bench", func(t *testing.T) {
		cookieTestMode(t)
		cp := holdPool(t, 6, "", true)
		creds := seatTen(t, cp, 0, relayA, "bench-stands")
		refuse(cp, creds, connsPerSlot)
		cp.mu.Lock()
		cp.relayAssumedUntil = map[string]time.Time{relayA: time.Now().Add(tcpLostPathWindow)}
		fresh := &TURNCreds{Username: futureUser("bench-stands-refill"), Password: "p", Address: relayA, Addresses: []string{relayA}}
		cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: fresh, ts: time.Now()})
		cp.mu.Unlock()
		if cd := cp.markSaturated(0, fresh, relayA); cd < vkActiveAllocationsCooldown-5*time.Second {
			t.Fatalf("a 486 inside a window answered %s under a relay benched for eleven minutes", cd.Round(time.Second))
		}
		cp.mu.Lock()
		left := time.Until(cp.relayQuarantineUntilLocked(relayA))
		cp.mu.Unlock()
		if left < vkActiveAllocationsCooldown-5*time.Second {
			t.Fatalf("the relay's bench was cut to %s by a 486 inside a window", left.Round(time.Second))
		}
		// …nor by a shorter cooldown of a later saturation.
		cp.mu.Lock()
		cp.relayAssumedUntil = nil
		ghost := &TURNCreds{Username: futureUser("bench-stands-ghost"), Password: "p", Address: relayA, Addresses: []string{relayA}}
		cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: ghost, ts: time.Now()})
		cp.mu.Unlock()
		if cd := cp.markSaturated(0, ghost, relayA); cd != vkSaturationCooldown {
			t.Fatalf("the precondition: a 486 on a credential with no lease out answered %s — want %s", cd, vkSaturationCooldown)
		}
		cp.mu.Lock()
		left = time.Until(cp.relayQuarantineUntilLocked(relayA))
		cp.mu.Unlock()
		if left < vkActiveAllocationsCooldown-5*time.Second {
			t.Fatalf("the relay's eleven-minute bench was cut to %s by a three-minute one", left.Round(time.Second))
		}
	})
}

// The minter is told which relays to prefer others over (quarantinedRelays).
// A relay that refused its FIRST allocation has a bench and no lease that ever
// ended there: it must be on that list too, or the next credential is minted
// for it again and waits eleven minutes beside a free relay.
func TestARelayBenchedOnItsFirstAllocationIsQuarantinedForTheMinter(t *testing.T) {
	cookieTestMode(t, "https://vk.ru/call/join/abcdef", "https://vk.ru/call/join/ghijkl")
	list := func(cp *credPool) string { return strings.Join(cp.quarantinedRelays(), ",") }
	refusedFirst := func(t *testing.T) *credPool {
		cp := holdPool(t, 6, "", true)
		creds := seatTen(t, cp, 0, relayA, "first-refused")
		cp.markSaturated(0, creds, relayA)
		for i := 0; i < connsPerSlot; i++ {
			cp.release(0, creds, relayA)
		}
		cp.mu.Lock()
		_, used := cp.relayUsedAt[relayA]
		cp.mu.Unlock()
		if used {
			t.Fatal("the precondition: the refused leases' end moved the relay's clock")
		}
		return cp
	}
	t.Run("a bench alone", func(t *testing.T) {
		if got := list(refusedFirst(t)); got != relayA {
			t.Fatalf("the relays the minter is told to avoid: %q — want the refused one alone", got)
		}
	})
	t.Run("the step inside a window, no quota's cooldown", func(t *testing.T) {
		cp := holdPool(t, 6, "", true)
		creds := seatTen(t, cp, 0, relayA, "step-alone")
		cp.mu.Lock()
		cp.relayAssumedUntil = map[string]time.Time{relayA: time.Now().Add(tcpLostPathWindow)}
		cp.mu.Unlock()
		if left := cp.markSaturated(0, creds, relayA); left != tcpNotLetGoStep {
			t.Fatalf("the precondition: the refusal answered %s, want the step", left)
		}
		if got := list(cp); got != relayA {
			t.Fatalf("the relays the minter is told to avoid: %q — want the one benched for the step", got)
		}
	})
	t.Run("a bench that has run out", func(t *testing.T) {
		cp := refusedFirst(t)
		cp.mu.Lock()
		cp.relayBenchUntil[relayA] = time.Now().Add(-time.Second)
		cp.quotaUntil[relayA] = time.Now().Add(-time.Second)
		cp.mu.Unlock()
		if got := list(cp); got != "" {
			t.Fatalf("the relays the minter is told to avoid: %q — want none, the bench is over", got)
		}
	})
	t.Run("a bench and a clock", func(t *testing.T) {
		cp := refusedFirst(t)
		cp.mu.Lock()
		cp.born = time.Now().Add(-time.Hour)
		cp.relayUsedAt[relayA] = time.Now().Add(-time.Minute) // the refused relay has a clock too
		cp.relayUsedAt[relayB] = time.Now().Add(-time.Minute) // another one, by its clock alone
		cp.mu.Unlock()
		if got := list(cp); got != relayA+","+relayB {
			t.Fatalf("the relays the minter is told to avoid: %q — want each once, in order", got)
		}
	})
}

// Anonymous mode: every credential is its own identity. One identity's 486
// must not bench the RELAY for another — the other's 486 inside its own window
// saw the foreign eleven minutes, answered them, and left its own slot
// unbenched: handed out again at once.
func TestInAnonymousModeOneIdentitysRefusalIsNotAnothers(t *testing.T) {
	cp := holdPool(t, 6, "", true)
	first := seatTen(t, cp, 0, relayA, "anon-first")
	if cd := cp.markSaturated(0, first, relayA); cd != vkActiveAllocationsCooldown {
		t.Fatalf("the precondition: the first identity's 486 answered %s — want %s", cd, vkActiveAllocationsCooldown)
	}
	second := seatTen(t, cp, 1, relayA, "anon-second")
	cp.MarkInUseSlotsForPathChange()
	lapseMark(cp, 1, relayA) // 131 s later: the second identity's seats are asked for again
	if cd := cp.markSaturated(1, second, relayA); cd != tcpNotLetGoStep {
		t.Fatalf("the second identity's 486 inside its own window answered %s — want the step, %s", cd.Round(time.Second), tcpNotLetGoStep)
	}
	if left := markLeft(cp, 1, relayA); left <= 0 || left > tcpNotLetGoStep {
		t.Fatalf("the second identity's own slot is benched %s — want up to %s (unbenched, it is handed out again at once)", left, tcpNotLetGoStep)
	}
}
