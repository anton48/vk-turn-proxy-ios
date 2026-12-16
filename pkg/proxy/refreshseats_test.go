package proxy

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// Cookie mode: one account stands behind every credential, and the relay counts
// ITS seats. The grower renews a credential about half an hour before it
// expires, with the sessions running on the old one — the relay goes on
// refreshing an allocation past its credential's expiry. The slot then holds a
// new credential with no lease of its own, and the old one's seats are still the
// account's on that relay.

// refreshedPool: a pool of size slots whose slot 0 held a credential on relayA
// with n sessions the relay accepted, and was renewed under them by the grower's
// own fill — VK naming relayA again, or another relay.
func refreshedPool(t *testing.T, mode string, tcp bool, size, n int, again string) (cp *credPool, old []askLease, path string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "creds-pool.json")
	mints := 0
	fetch := func(_ bool, slot int) (string, *TURNCreds, error) {
		mints++
		relay, life := relayA, 31*time.Minute // the first: a minute from its last half hour
		if mints > 1 {
			relay, life = again, 8*time.Hour
		}
		return relay, &TURNCreds{Username: fmt.Sprintf("%d:account", time.Now().Add(life).Unix()), Password: "p", Address: relay, Addresses: []string{relay}}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	cp = newCredPool(ctx, size, 2*time.Minute, path, fetch, withControlTCP(tcp))
	t.Cleanup(func() { cancel(); <-cp.saverDone })
	if !cp.tryFill(0, false, 0) {
		t.Fatal("the first fill failed")
	}
	for i := 0; i < n; i++ {
		_, l, h := asked(cp, i)
		if l.creds == nil {
			t.Fatalf("no seat for connection %d", i)
		}
		cp.noteAllocatedAt(l.slot, l.creds, l.addr, time.Now(), h)
		old = append(old, l)
	}
	time.Sleep(90 * time.Second)
	if !cp.tryFill(0, false, 0) || mints != 2 {
		t.Fatalf("the grower did not renew the credential (%d mints)", mints)
	}
	// The periodic save moved the relay's clock while the old credential stood in
	// the slot; past it the new one is an ordinary credential.
	time.Sleep(11 * time.Minute)
	return cp, old, path
}

// What the next start is told of those seats: in use while a session runs on
// them, and last in use when the LAST of them ended — whichever credential it
// was made on, however it was given back.
func TestTheSeatsOfARenewedCredentialAreStillTheAccounts(t *testing.T) {
	for _, tcp := range []bool{true, false} {
		hold := map[bool]time.Duration{true: 190 * time.Second, false: 600 * time.Second}[tcp]
		for _, c := range []struct {
			name string
			run  func(cp *credPool, old askLease, end func(askLease))
			want time.Duration
		}{
			{"the old session still running", func(*credPool, askLease, func(askLease)) {}, hold - 5*time.Second},
			{"only the old one, and it ended", func(_ *credPool, old askLease, end func(askLease)) { end(old) }, hold - 5*time.Second},
			{"a minute behind its end", func(_ *credPool, old askLease, end func(askLease)) { end(old); time.Sleep(time.Minute) }, hold - 65*time.Second},
			{"the old one first, the new one later", func(cp *credPool, old askLease, end func(askLease)) {
				_, l, h := asked(cp, 1)
				cp.noteAllocatedAt(l.slot, l.creds, l.addr, time.Now(), h)
				end(old)
				time.Sleep(20 * time.Second)
				end(l)
			}, hold - 5*time.Second},
			{"the new one first, the old one later", func(cp *credPool, old askLease, end func(askLease)) {
				_, l, h := asked(cp, 1)
				cp.noteAllocatedAt(l.slot, l.creds, l.addr, time.Now(), h)
				end(l)
				time.Sleep(20 * time.Second)
				end(old)
			}, hold - 5*time.Second},
		} {
			for _, givenBack := range []bool{false, true} {
				inFakeTime(t, fmt.Sprintf("tcp=%v, %s, given back=%v", tcp, c.name, givenBack), func(t *testing.T) {
					cookieTestMode(t)
					cp, old, path := refreshedPool(t, credCacheModeCookie, tcp, 1, 1, relayA)
					c.run(cp, old[0], func(l askLease) {
						if givenBack {
							cp.releaseGivenBack(l.slot, l.creds, l.addr, time.Now())
							time.Sleep(seatCoolFor + time.Millisecond) // the lease ends behind the relay's second
						} else {
							cp.release(l.slot, l.creds, l.addr)
						}
					})
					cp.saveToDisk()
					time.Sleep(5 * time.Second)
					ctx, cancel := context.WithCancel(context.Background())
					next := newCredPool(ctx, 1, 2*time.Minute, path, nil, withControlTCP(tcp))
					defer func() { cancel(); <-next.saverDone }()
					if left := stampLeft(next); !near(left, c.want) {
						t.Errorf("the next pool waits %v, want %v", left, c.want)
					}
				})
			}
		}
	}
}

// And this pool itself: the relay's ten are the account's, whatever credential
// they were taken on. With eight sessions left on the old one there is room for
// two — and one more as each of them ends, which the parked are told of.
func TestARenewedCredentialHasTheRoomTheRelayHas(t *testing.T) {
	inFakeTime(t, "cookie", func(t *testing.T) {
		cookieTestMode(t)
		cp, old, _ := refreshedPool(t, credCacheModeCookie, true, 1, 8, relayA)
		got := 0
		for conn := 20; conn < 40; conn++ {
			a, l, h := asked(cp, conn)
			if a == "" {
				break
			}
			cp.noteAllocatedAt(l.slot, l.creds, l.addr, time.Now(), h)
			got++
		}
		if got != 2 {
			t.Fatalf("%d more seats handed out on a relay that holds eight of the account's, want two", got)
		}
		for i, l := range old[:3] {
			woke := cp.slotAvailableChannel()
			cp.release(l.slot, l.creds, l.addr)
			if !isClosed(woke) {
				t.Fatalf("an old session ended on the full relay (%d) and the parked were not woken", i+1)
			}
			a, n, h := asked(cp, 50+i)
			if a == "" {
				t.Fatal("…nor is there a seat")
			}
			cp.noteAllocatedAt(n.slot, n.creds, n.addr, time.Now(), h)
			if a, _, _ := asked(cp, 60+i); a != "" {
				t.Fatal("…and a second one")
			}
		}
	})
}

// A path change loses the old credential's sessions with the rest: the relay
// holds their seats, the account's, and the new credential on it is held and
// asked for like any other.
func TestAPathChangeHoldsTheSeatsOfARenewedCredential(t *testing.T) {
	for _, before := range []bool{false, true} {
		inFakeTime(t, fmt.Sprintf("the sessions end before the event=%v", before), func(t *testing.T) {
			pathChangeOverARenewal(t, before)
		})
	}
}

func pathChangeOverARenewal(t *testing.T, before bool) {
	cookieTestMode(t)
	cp, old, _ := refreshedPool(t, credCacheModeCookie, true, 1, 10, relayA)
	ends := func() {
		for _, l := range old {
			cp.release(l.slot, l.creds, l.addr)
		}
	}
	if before { // their sockets die with the network, the event comes behind them
		ends()
		time.Sleep(1600 * time.Millisecond)
	}
	cp.MarkInUseSlotsForPathChange()
	if !before {
		woke := cp.slotAvailableChannel()
		ends()
		if isClosed(woke) {
			t.Fatal("the old sessions ended on a relay held for the path change, and the parked were woken for nothing")
		}
	}
	time.Sleep(2500 * time.Millisecond)
	a, l, h := asked(cp, 0)
	if a == "" {
		t.Fatal("nothing is asked behind the path change")
	}
	if b, _, _ := asked(cp, 1); b != "" {
		t.Fatal("a second seat handed out at once: the seats are not held")
	}
	if left := cp.markSaturatedAt(l.slot, l.creds, l.addr, time.Now(), h); left > 130*time.Second {
		t.Fatalf("a 486 there benches for %v: read as saturation, not as the old sessions' seats", left)
	}
}

// Renewed onto ANOTHER relay, the old sessions say nothing of the new one — and
// the file still tells of theirs. Anonymous mode: a renewed credential is another
// identity, the old one's seats are not its own.
func TestARenewalOnAnotherRelayOrIdentityIsFree(t *testing.T) {
	for _, mode := range []string{credCacheModeCookie, credCacheModeAnon} {
		inFakeTime(t, mode, func(t *testing.T) {
			again := relayA
			if mode == credCacheModeCookie {
				cookieTestMode(t)
				again = relayB
			}
			cp, _, path := refreshedPool(t, mode, true, 1, 10, again)
			if mode == credCacheModeAnon {
				cp.mu.Lock()
				cp.pool[0].creds.Username += "-another" // (the fixture's minter gives one account)
				cp.mu.Unlock()
			}
			for conn := 20; conn < 30; conn++ {
				a, l, h := asked(cp, conn)
				if a != again {
					t.Fatalf("seat %d: handed %q, want %s", conn-19, label(a), label(again))
				}
				cp.noteAllocatedAt(l.slot, l.creds, l.addr, time.Now(), h)
			}
			cp.saveToDisk()
			used, _ := readCacheJSON(t, path)["relay_used_at"].(map[string]any)
			if mode == credCacheModeCookie && (used[relayA] == nil || used[relayB] == nil) {
				t.Fatalf("the file tells of %d relays in use, want both", len(used))
			}
		})
	}
}

// The relay's answer can come behind the renewal: an Allocate made on the old
// credential, accepted when the slot holds the new one, is the account's seat
// there — for as long as its lease is out. Heard behind the lease's end it holds
// nothing, and a refused lease's end says nothing of it either.
func TestAnAcceptanceBehindTheRenewalHoldsTheSeat(t *testing.T) {
	for _, out := range []bool{true, false} {
		inFakeTime(t, fmt.Sprintf("its lease still out=%v", out), func(t *testing.T) {
			cookieTestMode(t)
			path := askFile{mode: credCacheModeCookie, leg: "tcp", age: 400 * time.Second, relays: []string{relayA}}.write(t)
			cp := startPool(t, 1, path, true)
			_, l, h := asked(cp, 0)
			if l.creds == nil {
				t.Fatal("no seat")
			}
			fresh := &TURNCreds{Username: futureUser("renewed"), Password: "p", Address: relayA, Addresses: []string{relayA}}
			cp.mu.Lock()
			cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: fresh, ts: time.Now()})
			cp.mu.Unlock()
			want := 185 * time.Second
			if !out {
				cp.release(l.slot, l.creds, l.addr)
				want = 0
			}
			cp.noteAllocatedAt(l.slot, l.creds, l.addr, time.Now(), h)
			if out {
				cp.release(l.slot, l.creds, l.addr)
			} else if _, l, _ := asked(cp, 1); l.creds == nil {
				t.Fatal("no seat on the renewed credential")
			} else {
				cp.release(l.slot, l.creds, l.addr) // refused, as far as the pool knows
			}
			if left := saveAndRestart(t, cp, path); !near(left, want) {
				t.Fatalf("the next pool waits %v, want %v", left, want)
			}
		})
	}
}
