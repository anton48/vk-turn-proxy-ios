package proxy

// The control transport decides how long a seat may outlive its lease
// (seatCooldown, creds.go). Over TCP a closed control connection deletes the
// allocation at the relay (RFC 8656 §3.1), so a path change owes the relay's
// second — not VK's 600 s lifetime. Over UDP the allocation lives on after
// the client is gone, and the full window stands.
//
// Build 502's field log is what these tests pin: a Wi-Fi→LTE flip marked
// every in-use slot for 10m30s ("path-change active-now (active=10/10,
// smart-pause)"), the restarted connections found every slot parked, and the
// only way back was Settings › Reset TURN Cache. The maintainer's answer in
// the issue: "if your connection is TCP, yes, they should be accepted right
// away — over UDP, no."

import (
	"context"
	"testing"
	"time"
)

// tcpTestPool is a pool whose control connection is TCP, as the app's default
// transport is.
func tcpTestPool(t *testing.T, size int, cachePath string) (*credPool, context.Context) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	cp := newCredPool(ctx, size, 2*time.Minute, cachePath, nil, withControlTCP(true))
	if cachePath != "" {
		t.Cleanup(func() { cancel(); <-cp.saverDone })
	}
	return cp, ctx
}

// inUsePool seats `seats` connections on relayA in slot 0 — what a path
// change finds in the field: ten live allocations on one relay.
func inUsePool(t *testing.T, cp *credPool, seats int) *TURNCreds {
	t.Helper()
	creds := &TURNCreds{Username: futureUser("tcp-path-change"), Password: "p",
		Address: relayA, Addresses: []string{relayA}}
	cp.mu.Lock()
	cp.pool[0] = credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: creds, ts: time.Now()}
	for i := 0; i < seats; i++ {
		cp.seatLocked(0, relayA)
	}
	cp.mu.Unlock()
	return creds
}

// (1) A path change over TCP benches the slot for the relay's second, not for
// VK's 600 s: thirty connections come back within seconds instead of waiting
// out 10½ minutes with Reset TURN Cache as the only way out.
func TestPathChangeOverTCPBenchesOnlyTheRelaysSecond(t *testing.T) {
	cp, _ := tcpTestPool(t, 12, "")
	inUsePool(t, cp, 10)

	cp.MarkInUseSlotsForPathChange()

	cp.mu.Lock()
	until := cp.markLocked(0, relayA)
	cp.mu.Unlock()
	if until.IsZero() {
		t.Fatal("the in-use slot was not marked at all — an allocate racing the deallocate would draw 486 and take the 11-minute bench")
	}
	if left := time.Until(until); left > 5*time.Second {
		t.Fatalf("slot marked for %s — over TCP the relay deleted the allocation with the connection; want the relay's second, not VK's lifetime", left.Round(time.Millisecond))
	}
}

// (2) Over UDP the old window stands: the allocation outlives the client, and
// a slot reused sooner 486s on every bootstrap allocate.
func TestPathChangeOverUDPKeepsTheAllocationLifetime(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cp := newCredPool(ctx, 12, 2*time.Minute, "", nil)
	inUsePool(t, cp, 10)

	cp.MarkInUseSlotsForPathChange()

	cp.mu.Lock()
	until := cp.markLocked(0, relayA)
	cp.mu.Unlock()
	if left := time.Until(until); left < 9*time.Minute {
		t.Fatalf("slot marked for %s — over UDP the allocation holds its seat for ~600 s; want a mark near 10½ minutes", left.Round(time.Second))
	}
}

// (3) A really-486'd slot is still benched long over TCP: the shrunk clock is
// for seats we KNOW were given back, not for a relay that refused.
func TestReal486OverTCPStillBenchesLong(t *testing.T) {
	cp, _ := tcpTestPool(t, 12, "")
	creds := inUsePool(t, cp, 10)

	if cd := cp.markSaturated(0, creds, relayA); cd < vkSaturationCooldown {
		t.Fatalf("a real 486 benched the slot for %s — want at least %s", cd, vkSaturationCooldown)
	}
}

// (4) A cache loaded over TCP does not park its slots on the previous
// session's clocks: the slot was used a minute before the restart, the
// connection was closed with it, and the credential is ready at once. This is
// the "load: slot 0 pending — usable in 9m33s" line of the issue.
func TestLoadOverTCPDoesNotParkSlotsOnTheOldClock(t *testing.T) {
	now := time.Now()
	used := now.Add(-time.Minute).Unix()
	entry := credCacheEntry{Slot: 0, Address: relayA, Addresses: []string{relayA},
		Username: futureUser("used-a-minute-ago"), Password: "p",
		LastUsedAt: used, UsedOn: map[string]int64{relayA: used}}
	tcpPath := writeCache(t, t.TempDir(), entry)
	udpPath := writeCache(t, t.TempDir(), entry)

	tcp, _ := tcpTestPool(t, 4, tcpPath)
	tcp.mu.Lock()
	untilTCP := tcp.clockLocked(0, relayA)
	tcp.mu.Unlock()
	if !untilTCP.IsZero() {
		t.Fatalf("TCP cache: slot 0 pending until %s — the control connection that closed freed its seats; want ready now", time.Until(untilTCP).Round(time.Second))
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	udp := newCredPool(ctx, 4, 2*time.Minute, udpPath, nil)
	t.Cleanup(func() { cancel(); <-udp.saverDone })
	udp.mu.Lock()
	untilUDP := udp.clockLocked(0, relayA)
	udp.mu.Unlock()
	if untilUDP.IsZero() || time.Until(untilUDP) < 8*time.Minute {
		t.Fatalf("UDP cache: slot 0 ready (%s left) — the allocation outlives the client and the old 10-minute clock must still apply", time.Until(untilUDP).Round(time.Second))
	}
}

// (5) In cookie mode the relay's quota clock is the relay's, and over TCP it
// too is the relay's second: a lease that ended a minute ago does not
// quarantine the relay for ten minutes.
func TestCookieRelayClockShrinksOverTCP(t *testing.T) {
	cookieTestMode(t)
	for _, tc := range []struct {
		name     string
		tcp      bool
		wantPark bool
	}{
		{"tcp", true, false},
		{"udp", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cp := newCredPool(ctx, 6, 2*time.Minute, "", nil, withControlTCP(tc.tcp))
			cp.mu.Lock()
			cp.relayUsedAt[relayA] = time.Now().Add(-time.Minute)
			until := cp.relayQuarantineUntilLocked(relayA)
			cp.mu.Unlock()
			if got := !until.IsZero(); got != tc.wantPark {
				t.Fatalf("relay quarantine %v (until %s left) — want parked=%v", got, time.Until(until).Round(time.Second), tc.wantPark)
			}
		})
	}
}
