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

// renew: the grower's fill puts a new credential of the account into slot 0, on
// relay again.
func renew(cp *credPool, again string) {
	fresh := &TURNCreds{Username: futureUser("renewed"), Password: "p", Address: again, Addresses: []string{again}}
	cp.mu.Lock()
	cp.placeLocked(0, credPoolEntry{addr: again, addrs: []string{again}, creds: fresh, ts: time.Now(), minted: true})
	cp.mu.Unlock()
}

// Ten seats taken by asks, the bar on them standing: a parked connection waits
// for ROOM, and the end of any of the ten sessions is room — for an ask, the one
// way a seat is handed out there. Whatever credential the session ran on, however
// its seat was given back, whichever bar it is, and in anonymous mode too.
func TestASeatGivenBackUnderABarWakesTheParked(t *testing.T) {
	for _, c := range []struct {
		mode             string
		renewed, changed bool
	}{{credCacheModeCookie, false, false}, {credCacheModeCookie, true, false}, {credCacheModeCookie, false, true}, {credCacheModeCookie, true, true}, {credCacheModeAnon, false, false}, {credCacheModeAnon, false, true}} {
		for _, givenBack := range []bool{false, true} {
			inFakeTime(t, fmt.Sprintf("%s, renewed=%v, behind a path change=%v, given back=%v", c.mode, c.renewed, c.changed, givenBack), func(t *testing.T) {
				if c.mode == credCacheModeCookie {
					cookieTestMode(t)
				}
				cp := startPool(t, 1, askFile{mode: c.mode, leg: "tcp", age: 40 * time.Second, relays: []string{relayA}}.write(t), true)
				ten := askAllBack(t, cp, connsPerSlot)
				if c.changed {
					cp.MarkInUseSlotsForPathChange()
					for _, l := range ten {
						cp.release(l.slot, l.creds, l.addr)
					}
					time.Sleep(3 * time.Second)
					ten = askAllBack(t, cp, connsPerSlot)
				}
				if c.renewed {
					renew(cp, relayA)
				}
				if a, _, _ := asked(cp, 30); a != "" {
					t.Fatalf("an eleventh seat on %s", label(a))
				}
				woke := cp.slotAvailableChannel()
				l := ten[4]
				if givenBack {
					cp.releaseGivenBack(l.slot, l.creds, l.addr, time.Now())
					time.Sleep(seatCoolFor + 10*time.Millisecond)
				} else {
					cp.release(l.slot, l.creds, l.addr)
				}
				if !isClosed(woke) {
					t.Error("a session ended on the full relay, and the parked connection was not woken")
				}
				if a, _, _ := asked(cp, 30); a == "" {
					t.Error("…nor is there a seat for it")
				}
			})
		}
	}
}

// …but not inside the pause behind a path event: nothing is handed out there, and
// the pause's end wakes everybody itself.
func TestASeatGivenBackInAPathEventsPauseWakesNobody(t *testing.T) {
	inFakeTime(t, "cookie", func(t *testing.T) {
		cookieTestMode(t)
		cp := startPool(t, 1, askFile{mode: credCacheModeCookie, leg: "tcp", age: 40 * time.Second, relays: []string{relayA}}.write(t), true)
		first := askAllBack(t, cp, 1)[0]
		cp.MarkInUseSlotsForPathChange() // with a session up: the next one within a minute and a half is a cascade
		cp.release(first.slot, first.creds, first.addr)
		time.Sleep(3 * time.Second)
		ten := askAllBack(t, cp, connsPerSlot)
		time.Sleep(time.Second)
		cp.MarkInUseSlotsForPathChange()
		cp.mu.Lock()
		if left := time.Until(cp.pauseAcquireUntil); left < 20*time.Second {
			t.Errorf("the pause is %v — the fixture is not the case", left)
		}
		cp.mu.Unlock()
		time.Sleep(5 * time.Second) // …and an ask due inside it
		woke := cp.slotAvailableChannel()
		cp.release(ten[0].slot, ten[0].creds, ten[0].addr)
		if isClosed(woke) {
			t.Fatal("the parked were woken into the pause")
		}
	})
}

// What another process left in the cache is not this one's last use: a path change
// benches nothing for it once its clock is out.
func TestAPathChangeIsNotAboutAnotherProcessesSeats(t *testing.T) {
	inFakeTime(t, "cookie, UDP", func(t *testing.T) {
		cookieTestMode(t)
		cp := startPool(t, 1, askFile{mode: credCacheModeCookie, leg: "udp", age: 610 * time.Second, relays: []string{relayA}}.write(t), false)
		time.Sleep(time.Second)
		_, l, _ := asked(cp, 0) // a lease out: the change looks at the relay
		cp.release(l.slot, l.creds, l.addr)
		cp.mu.Lock()
		cp.relayUsedAt[relayA] = cp.born.Add(-610 * time.Second) // …that came to nothing
		cp.histPtrLocked(0, relayA).lastUsedAt = time.Time{}
		cp.mu.Unlock()
		cp.MarkInUseSlotsForPathChange()
		cp.mu.Lock()
		defer cp.mu.Unlock()
		if left := time.Until(cp.markLocked(0, relayA)); left > 0 {
			t.Fatalf("benched %v for seats another process held eleven minutes ago", left)
		}
	})
}

// The relay keeps a deallocated seat for one second more, and a 486 met inside it
// is that second and not saturation — the account's seat, whichever credential
// gave it back and whichever asks.
func TestTheRelaysSecondIsTheAccounts(t *testing.T) {
	for _, tcp := range []bool{true, false} {
		for _, renewed := range []bool{false, true} {
			inFakeTime(t, fmt.Sprintf("tcp=%v, renewed=%v", tcp, renewed), func(t *testing.T) {
				cookieTestMode(t)
				cp := holdPool(t, 1, "", tcp)
				old := seatTen(t, cp, 0, relayA, "old")
				cp.noteAllocatedAt(0, old, relayA, time.Now(), 0)
				if renewed {
					renew(cp, relayA)
				}
				cp.releaseGivenBack(0, old, relayA, time.Now())
				time.Sleep(1250 * time.Millisecond)
				a, l, h := asked(cp, 30)
				if a != relayA {
					t.Fatal("the seat given back is not handed out")
				}
				begun := time.Now()
				time.Sleep(40 * time.Millisecond)
				if left := cp.markSaturatedAt(l.slot, l.creds, l.addr, begun, h); left != 0 {
					t.Fatalf("a 486 %v behind the give-back benches for %v", 1290*time.Millisecond, left)
				}
			})
		}
	}
}

// A path change behind sessions that ended a moment before it: over UDP, where
// nothing notes an acceptance, as over TCP.
func TestAPathChangeSeesALastUseOnARenewedCredential(t *testing.T) {
	for _, tcp := range []bool{true, false} {
		for _, renewed := range []bool{false, true} {
			inFakeTime(t, fmt.Sprintf("tcp=%v, renewed=%v", tcp, renewed), func(t *testing.T) {
				cookieTestMode(t)
				cp := holdPool(t, 1, "", tcp)
				time.Sleep(time.Second) // (the sessions are this process's)
				old := seatTen(t, cp, 0, relayA, "old")
				cp.noteAllocatedAt(0, old, relayA, time.Now(), 0)
				if renewed {
					renew(cp, relayA)
				}
				for i := 0; i < connsPerSlot; i++ {
					cp.release(0, old, relayA)
				}
				time.Sleep(4 * time.Second)
				cp.MarkInUseSlotsForPathChange()
				cp.mu.Lock()
				left := time.Until(cp.markLocked(0, relayA))
				cp.mu.Unlock()
				want := map[bool]time.Duration{true: 126 * time.Second, false: 626 * time.Second}[tcp]
				if !near(left, want) {
					t.Fatalf("the seats of sessions that ended 4 s before the change are held %v, want %v", left, want)
				}
			})
		}
	}
}

// Whose seat a late acceptance is: the lease's it was made on — of that
// credential, on that relay. Another lease out there is not it.
func TestALateAcceptanceIsItsOwnLeases(t *testing.T) {
	for _, c := range []struct {
		name                   string
		renewed, oldOut, name0 bool // name0: the acceptance names no relay
		newOut                 bool
		want                   time.Duration
	}{
		{"its lease out", true, true, false, false, 185 * time.Second},
		{"its lease over, none out", true, false, false, false, 0},
		{"its lease over, a new one out and not answered", true, false, false, true, 0},
		{"its lease out, no relay named", true, true, true, false, 185 * time.Second},
		{"its lease over, no relay named, a new one out", true, false, true, true, 0},
		{"no renewal, its lease over", false, false, false, false, 0},
	} {
		inFakeTime(t, c.name, func(t *testing.T) {
			cookieTestMode(t)
			path := askFile{mode: credCacheModeCookie, leg: "tcp", age: 400 * time.Second, relays: []string{relayA}}.write(t)
			cp := startPool(t, 1, path, true)
			_, l, h := asked(cp, 0)
			if l.creds == nil {
				t.Fatal("no seat")
			}
			if c.renewed {
				renew(cp, relayA)
			}
			if !c.oldOut {
				cp.release(l.slot, l.creds, l.addr)
			}
			var n askLease
			if c.newOut {
				_, n, _ = asked(cp, 1)
			}
			if c.name0 {
				cp.noteAllocated(l.slot, l.creds)
			} else {
				cp.noteAllocatedAt(l.slot, l.creds, l.addr, time.Now(), h)
			}
			if c.oldOut {
				cp.release(l.slot, l.creds, l.addr)
			}
			if c.newOut {
				cp.release(n.slot, n.creds, n.addr)
			}
			if !c.oldOut && !c.newOut { // and the next refused lease's end is no use either
				_, n, _ = asked(cp, 1)
				cp.release(n.slot, n.creds, n.addr)
			}
			if left := saveAndRestart(t, cp, path); !near(left, c.want) {
				t.Fatalf("the next pool waits %v, want %v", left, c.want)
			}
		})
	}
}

// A 486 for an Allocate made on the old credential, heard behind the renewal: the
// relay's word about the account's seats there. It ends the ask it answers, and
// its point is spent; and past every window it is the account's quota.
func TestARefusalBehindTheRenewalIsTheAccounts(t *testing.T) {
	inFakeTime(t, "an ask", func(t *testing.T) {
		cookieTestMode(t)
		cp := startPool(t, 1, askFile{mode: credCacheModeCookie, leg: "tcp", age: 40 * time.Second, relays: []string{relayA}}.write(t), true)
		_, l, h := asked(cp, 0)
		renew(cp, relayA)
		if left := cp.markSaturatedAt(l.slot, l.creds, l.addr, time.Now(), h); left > 151*time.Second {
			t.Fatalf("a refused ask benches for %v", left)
		}
		cp.release(l.slot, l.creds, l.addr)
		if a, _, _ := asked(cp, 1); a != "" {
			t.Fatal("asked again at once: the point is not spent")
		}
		time.Sleep(10100 * time.Millisecond)
		if a, _, _ := asked(cp, 1); a == "" {
			t.Fatal("not asked at the next point: the refused ask's claim stands")
		}
	})
	inFakeTime(t, "a quota", func(t *testing.T) {
		cookieTestMode(t)
		cp := holdPool(t, 1, "", true)
		old := seatTen(t, cp, 0, relayA, "old")
		renew(cp, relayA)
		if left := cp.markSaturatedAt(0, old, relayA, time.Now(), 0); left < time.Minute {
			t.Fatalf("the account's quota on the relay benches the renewed credential there for %v", left)
		}
	})
	inFakeTime(t, "renewed onto another relay", func(t *testing.T) {
		cookieTestMode(t)
		cp := holdPool(t, 1, "", true)
		old := seatTen(t, cp, 0, relayA, "old")
		renew(cp, relayB)
		cp.markSaturatedAt(0, old, relayA, time.Now(), 0)
		if a, _, _ := asked(cp, 30); a != relayB {
			t.Fatal("a refusal on the old relay benched the new one")
		}
		cp.mu.Lock()
		left := time.Until(cp.relayQuarantineUntilLocked(relayA))
		cp.mu.Unlock()
		if left < time.Minute {
			t.Fatalf("a credential placed on the old relay would wait %v: the refusal there is forgotten", left)
		}
		// …and it is no evidence that the relay refuses fresh credentials.
		for i := 0; i < quotaRefusalTrip; i++ {
			cp.markSaturatedAt(0, old, relayA, time.Now(), 0)
		}
		cp.mu.Lock()
		_, paused := cp.mintPausedLocked(time.Now())
		cp.mu.Unlock()
		if paused {
			t.Fatal("the breaker was told of the old credential's refusals")
		}
	})
}

// The refusal breaker stops the minting when the relay refuses identities it has
// never accepted. A renewed credential is no such identity: the account's sessions
// run on that relay.
func TestTheBreakerKnowsTheAccountBehindARenewedCredential(t *testing.T) {
	for _, tcp := range []bool{true, false} {
		inFakeTime(t, fmt.Sprintf("tcp=%v", tcp), func(t *testing.T) {
			cookieTestMode(t)
			cp := holdPool(t, 1, "", tcp)
			old := seatTen(t, cp, 0, relayA, "old")
			for i := 0; i < 8; i++ {
				cp.noteAllocatedAt(0, old, relayA, time.Now(), 0)
			}
			for i := 0; i < quotaRefusalTrip; i++ {
				cp.release(0, old, relayA)
			}
			renew(cp, relayA)
			var refused []func()
			for i := 0; i < quotaRefusalTrip; i++ {
				a, l, h := asked(cp, 30+i)
				if a != relayA {
					t.Fatal("no seat on the renewed credential")
				}
				refused = append(refused, func() { cp.markSaturatedAt(l.slot, l.creds, l.addr, time.Now(), h) }) // …another device of the account has them
			}
			for _, f := range refused {
				f()
			}
			cp.mu.Lock()
			_, paused := cp.mintPausedLocked(time.Now())
			cp.mu.Unlock()
			if paused {
				t.Fatal("the breaker took the account's quota for a relay that refuses fresh credentials")
			}
		})
	}
}
