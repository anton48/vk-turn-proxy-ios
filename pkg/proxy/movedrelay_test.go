package proxy

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// A seat's return that cannot be handed on at once, an answer of the relay heard
// when its slot serves another relay, and what counts as the relay having
// accepted the account (a review of 197ab64).

// Two seats given back one behind the other under a bar: the relay's second
// behind the LATER close holds the next ask back at the moment the first lease
// ends, and nothing happens when that second is over but what the pool arms.
func TestTwoSeatsGivenBackInARowWakeTheParked(t *testing.T) {
	askModes(t, func(t *testing.T, mode string) {
		for _, renewed := range []bool{false, true} {
			if renewed && mode != credCacheModeCookie {
				continue
			}
			for gap := 100 * time.Millisecond; gap <= 1300*time.Millisecond; gap += 100 * time.Millisecond {
				for _, n := range []int{2, 3, 6} {
					cp := startPool(t, 1, askFile{mode: mode, leg: "tcp", age: 40 * time.Second, relays: []string{relayA}}.write(t), true)
					ten := askAllBack(t, cp, connsPerSlot)
					if renewed {
						renew(cp, relayA)
					}
					if a, _, _ := asked(cp, 30); a != "" {
						t.Fatalf("an eleventh seat on %s", label(a))
					}
					parked := cp.slotAvailableChannel()
					for _, l := range ten[:n] {
						cp.releaseGivenBack(l.slot, l.creds, l.addr, time.Now())
						time.Sleep(gap)
					}
					// Whoever is woken asks, and parks again where there is nothing yet.
					got := false
					for end := time.Now().Add(seatCoolFor + time.Second); !got && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
						if isClosed(parked) {
							parked = cp.slotAvailableChannel()
							a, _, _ := asked(cp, 30)
							got = a != ""
						}
					}
					if !got {
						t.Errorf("%s, renewed=%v: %d seats given back %v apart — the parked connection sleeps beside them", mode, renewed, n, gap)
					}
				}
			}
		}
	})
}

// minterDownPool: a pool with no cache file whose every mint fails.
func minterDownPool(t *testing.T, size int, tcp bool) *credPool {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return newCredPool(ctx, size, 2*time.Minute, "", func(bool, int) (string, *TURNCreds, error) {
		return "", nil, errors.New("the minter is down")
	}, withControlTCP(tcp))
}

// movedPool: the relay old's Allocates went to is served by another slot by now, or
// by none — VK named it to another slot's renewal, and another relay (or nothing
// yet) to this one's.
func movedPool(t *testing.T, tcp bool, where string) (cp *credPool, old *TURNCreds) {
	t.Helper()
	cookieTestMode(t)
	cp = minterDownPool(t, 2, tcp)
	time.Sleep(time.Second)
	old = &TURNCreds{Username: futureUser("old"), Password: "p", Address: relayA, Addresses: []string{relayA}}
	cp.mu.Lock()
	cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: old, ts: time.Now()})
	for i := 0; i < 3; i++ {
		cp.seatLocked(0, relayA)
	}
	cp.mu.Unlock()
	place := func(slot int, relay string) {
		c := &TURNCreds{Username: futureUser(fmt.Sprint("new-", slot)), Password: "p", Address: relay, Addresses: []string{relay}}
		cp.mu.Lock()
		cp.placeLocked(slot, credPoolEntry{addr: relay, addrs: []string{relay}, creds: c, ts: time.Now()})
		cp.mu.Unlock()
	}
	switch where {
	case "in its slot still":
		place(0, relayA)
	case "in another slot":
		place(0, relayB)
		place(1, relayA)
	case "in another slot, its own empty":
		cp.mu.Lock()
		cp.pool[0] = credPoolEntry{}
		cp.mu.Unlock()
		place(1, relayA)
	case "nowhere":
		cp.mu.Lock()
		cp.pool[0] = credPoolEntry{}
		cp.mu.Unlock()
	}
	return cp, old
}

// A quota refusal is the relay's word about the ACCOUNT: while its cooldown
// stands nobody is handed a seat there, whichever slot serves that relay by the
// time it is heard — or is filled with it later; and its end is announced.
func TestAQuotaRefusalHeardLateBarsItsRelayWhereverItIsServed(t *testing.T) {
	for _, tcp := range []bool{true, false} {
		for _, where := range []string{"in its slot still", "in another slot", "in another slot, its own empty", "nowhere"} {
			inFakeTime(t, fmt.Sprintf("tcp=%v, served %s", tcp, where), func(t *testing.T) {
				cp, old := movedPool(t, tcp, where)
				left := cp.markSaturatedAt(0, old, relayA, time.Now(), 0)
				if left < 10*time.Minute {
					t.Errorf("the refusal's cooldown is %v", left)
				}
				if where != "in its slot still" {
					cp.mu.Lock()
					if cp.pool[0].on[relayA] != nil {
						t.Error("the slot it was made in keeps a record of a relay it does not serve")
					}
					cp.mu.Unlock()
				}
				heard := time.Now()
				cp.release(0, old, relayA) // the refused lease; two sessions of the account go on there
				if where == "nowhere" {
					time.Sleep(time.Minute)
					c := &TURNCreds{Username: futureUser("filled later"), Password: "p", Address: relayA, Addresses: []string{relayA}}
					cp.mu.Lock()
					cp.placeLocked(1, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: c, ts: time.Now()})
					cp.mu.Unlock()
				}
				onA := func() bool {
					for conn := 30; conn < 33; conn++ {
						addr, creds, slot, _, err := cp.handOut(conn, false)
						if err != nil {
							return false
						}
						defer cp.release(slot, creds, addr)
						if addr == relayA {
							return true
						}
						for i := 1; i < connsPerSlot; i++ { // B full: A is all there is
							if a, _, _ := asked(cp, conn); a == relayA {
								return true
							}
						}
					}
					return false
				}
				for _, at := range []time.Duration{time.Second, 2 * time.Minute, 10 * time.Minute, 10*time.Minute + 55*time.Second} {
					time.Sleep(time.Until(heard.Add(at)))
					if onA() {
						t.Fatalf("a seat on the refused relay %v behind the refusal (the cooldown is %v)", at, left)
					}
				}
				time.Sleep(time.Until(heard.Add(vkActiveAllocationsCooldown + 10*time.Millisecond)))
				if !onA() {
					t.Error("…and none when its cooldown is over")
				}
			})
		}
	}
}

// The end of that cooldown is news to whoever is parked by then.
func TestTheEndOfALateRefusalsCooldownIsAnnounced(t *testing.T) {
	for _, tcp := range []bool{true, false} {
		for _, before := range []bool{true, false} { // parked before the refusal was heard, or behind it
			inFakeTime(t, fmt.Sprintf("tcp=%v, parked before it=%v", tcp, before), func(t *testing.T) {
				cp, old := movedPool(t, tcp, "in another slot")
				for i := 0; i < connsPerSlot; i++ {
					if a, _, _ := asked(cp, i); a == "" {
						t.Fatal("B has ten seats")
					}
				}
				for i := 0; i < connsPerSlot-3; i++ {
					if a, _, _ := asked(cp, 10+i); a != relayA {
						t.Fatal("…and A seven beside the account's three")
					}
				}
				park := func() <-chan struct{} {
					if a, _, _ := asked(cp, 30); a != "" {
						t.Fatalf("a seat on %s", label(a))
					}
					return cp.slotAvailableChannel()
				}
				var woke <-chan struct{}
				if before {
					woke = park()
				}
				left := cp.markSaturatedAt(0, old, relayA, time.Now(), 0)
				over := time.Now().Add(left)
				cp.release(0, old, relayA)
				if !before {
					woke = park()
				}
				for time.Now().Before(over.Add(50 * time.Millisecond)) {
					time.Sleep(time.Until(over.Add(50 * time.Millisecond)))
				}
				if !isClosed(woke) {
					t.Error("the cooldown is over, A has room, and the parked connection sleeps")
				}
				if a, _, _ := asked(cp, 30); a != relayA {
					t.Error("…nor is there a seat")
				}
			})
		}
	}
}

// The breaker pauses the minting when the relay refuses everybody. The account's
// other leases there say otherwise only if the relay ACCEPTED one: a lease whose
// Allocate is still under way is no word of the relay's.
func TestTheBreakerAsksForAnAcceptanceNotForALease(t *testing.T) {
	for _, tcp := range []bool{true, false} {
		for _, old := range []string{"accepted", "under way", "accepted and over"} {
			accepted := old == "accepted"
			inFakeTime(t, fmt.Sprintf("tcp=%v, the old allocation %s", tcp, old), func(t *testing.T) {
				over := old == "accepted and over"
				cookieTestMode(t)
				cp := minterDownPool(t, 1, tcp)
				old := &TURNCreds{Username: futureUser("old"), Password: "p", Address: relayA, Addresses: []string{relayA}}
				cp.mu.Lock()
				cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: old, ts: time.Now()})
				cp.seatLocked(0, relayA)
				cp.mu.Unlock()
				if accepted || over {
					cp.noteAllocatedAt(0, old, relayA, time.Now(), 0)
				}
				renew(cp, relayA)
				if over {
					cp.release(0, old, relayA)
					time.Sleep(11 * time.Minute) // past the relay's clock
					renew(cp, relayA)
				}
				var two []askLease
				for i := 0; i < quotaRefusalTrip; i++ {
					_, l, _ := asked(cp, 30+i)
					two = append(two, l)
				}
				for _, l := range two {
					cp.markSaturatedAt(l.slot, l.creds, l.addr, time.Now(), 0)
				}
				cp.mu.Lock()
				_, paused := cp.mintPausedLocked(time.Now())
				cp.mu.Unlock()
				if paused == accepted {
					t.Errorf("minting paused: %v", paused)
				}
			})
		}
	}
}

// The same answers of the relay, heard with the relay served by whichever slot —
// the one the asks were made in, another, another with that one empty — come to
// the same: a connection parked on the pool is handed its seats on that relay at
// the same moments. Every script of three answers (accepted and kept, refused,
// refused inside the relay's second behind a give-back, silent), over stamps
// young, old and nearly out, the relay moved under the first ask or the second,
// and a path change behind it or none.
func TestWhatTheRelayAnswersDoesNotDependOnTheSlotThatServesIt(t *testing.T) {
	cases := 0
	inFakeTime(t, "cookie", func(t *testing.T) {
		cookieTestMode(t)
		for _, age := range []time.Duration{5 * time.Second, 60 * time.Second, 186 * time.Second} {
			for _, change := range []time.Duration{0, 5 * time.Second} {
				for _, under := range []int{0, 1} {
					for _, a := range "ARGS" {
						for _, b := range "ARGS" {
							for _, c := range "ARS" {
								script := string(a) + string(b) + string(c)
								want := handedOver(t, "in its slot still", age, change, under, script)
								for _, where := range []string{"in another slot", "in another slot, its own empty"} {
									if got := handedOver(t, where, age, change, under, script); got != want {
										t.Fatalf("a stamp %v old, answers %s, the relay served %s from ask %d on, a path change at %v: seats handed at\n%s\nwant, as with the relay in its slot still,\n%s",
											age, script, where, under+1, change, got, want)
									}
									cases++
								}
							}
						}
					}
				}
			}
		}
	})
	t.Logf("%d pairs", cases)
}

// handedOver runs one schedule of the test above for 100 s and tells when the one
// connection was handed a seat on relay A, and the cooldown each refusal left.
func handedOver(t *testing.T, where string, age, change time.Duration, under int, script string) string {
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second))) // the file's stamps are whole seconds: every schedule begins on one
	path := askFile{mode: credCacheModeCookie, leg: "tcp", age: age, relays: []string{relayA, relayB}, refused: map[string]time.Duration{relayB: time.Second}}.write(t)
	ctx, cancel := context.WithCancel(context.Background())
	cp := newCredPool(ctx, 2, 2*time.Minute, path, func(bool, int) (string, *TURNCreds, error) {
		return "", nil, errors.New("the minter is down")
	}, withControlTCP(true))
	defer func() { cancel(); <-cp.saverDone }()
	start, story := time.Now(), ""
	place := func(slot int, relay string) {
		c := &TURNCreds{Username: futureUser(fmt.Sprint("new-", slot)), Password: "p", Address: relay, Addresses: []string{relay}}
		cp.placeLocked(slot, credPoolEntry{addr: relay, addrs: []string{relay}, creds: c, ts: time.Now()})
	}
	var parked <-chan struct{}
	n := 0
	for at := time.Duration(0); at < 100*time.Second; at = time.Since(start) {
		if change > 0 && at >= change {
			change = 0
			cp.MarkInUseSlotsForPathChange()
		}
		if parked != nil {
			next := start.Add(100 * time.Second)
			if change > 0 {
				next = start.Add(change)
			}
			select {
			case <-parked:
			case <-time.After(time.Until(next)):
				continue
			}
		}
		parked = cp.slotAvailableChannel()
		addr, l, hand := asked(cp, 0)
		if addr == "" {
			continue
		}
		parked = nil
		if addr != relayA {
			t.Fatal("B is barred for ten minutes")
		}
		story += fmt.Sprintf(" %v", time.Since(start))
		begun, answer := time.Now(), byte('A')
		if n < len(script) {
			answer = script[n]
		}
		time.Sleep(300 * time.Millisecond)
		if n == under {
			cp.mu.Lock()
			switch where {
			case "in its slot still":
				place(0, relayA)
			case "in another slot":
				place(0, relayB)
				place(1, relayA)
			default:
				cp.pool[0] = credPoolEntry{}
				place(1, relayA)
			}
			cp.mu.Unlock()
		}
		if n++; n > 6 {
			break
		}
		time.Sleep(100 * time.Millisecond)
		switch answer {
		case 'A':
			cp.noteAllocatedAt(l.slot, l.creds, l.addr, begun, hand)
			continue // kept
		case 'G': // a seat of the account's was given back a moment ago
			cp.mu.Lock()
			cp.noteGiveBackLocked(l.slot, l.creds, l.addr, time.Now().Add(-100*time.Millisecond))
			cp.mu.Unlock()
			fallthrough
		case 'R':
			story += fmt.Sprintf("(%v)", cp.markSaturatedAt(l.slot, l.creds, l.addr, begun, hand).Round(time.Second))
		}
		cp.release(l.slot, l.creds, l.addr)
	}
	return story
}

// Nor for whoever is PARKED while an ask is out: an acceptance heard late wakes
// them for the next ask, a refusal leaves them the next point.
func TestAnAnswerHeardLateReachesTheParkedWhereverTheRelayIsServed(t *testing.T) {
	for _, where := range []string{"in its slot still", "in another slot", "in another slot, its own empty"} {
		for _, accepted := range []bool{true, false} {
			inFakeTime(t, fmt.Sprintf("served %s, accepted=%v", where, accepted), func(t *testing.T) {
				cookieTestMode(t)
				cp := startPool(t, 2, askFile{mode: credCacheModeCookie, leg: "tcp", age: 5 * time.Second, relays: []string{relayA, relayB}, refused: map[string]time.Duration{relayB: time.Second}}.write(t), true)
				begun := time.Now()
				_, l, hand := asked(cp, 0)
				if l.addr != relayA {
					t.Fatal("no ask on A")
				}
				cp.mu.Lock()
				place := func(slot int, relay string) {
					c := &TURNCreds{Username: futureUser(fmt.Sprint("new-", slot)), Password: "p", Address: relay, Addresses: []string{relay}}
					cp.placeLocked(slot, credPoolEntry{addr: relay, addrs: []string{relay}, creds: c, ts: time.Now()})
				}
				switch where {
				case "in another slot":
					place(0, relayB)
					place(1, relayA)
				case "in another slot, its own empty":
					cp.pool[0] = credPoolEntry{}
					place(1, relayA)
				default:
					place(0, relayA)
				}
				cp.mu.Unlock()
				if a, _, _ := asked(cp, 1); a != "" {
					t.Fatal("a second ask beside the one that is out")
				}
				woke := cp.slotAvailableChannel()
				time.Sleep(300 * time.Millisecond)
				if accepted {
					cp.noteAllocatedAt(l.slot, l.creds, l.addr, begun, hand)
				} else {
					cp.markSaturatedAt(l.slot, l.creds, l.addr, begun, hand)
					cp.release(l.slot, l.creds, l.addr)
					time.Sleep(time.Until(begun.Add(fileAskPoints[1] + 10*time.Millisecond)))
				}
				if !isClosed(woke) {
					t.Error("the parked connection was not woken")
				}
				if a, _, _ := asked(cp, 1); a != relayA {
					t.Error("…nor is it handed the next ask")
				}
			})
		}
	}
}

// A credential just minted onto a relay the account was refused on waits like any
// other: with no slot there when the refusal was heard, the bar is the relay's.
// And the minter is told to look for another.
func TestAFreshCredentialOnARefusedRelayWaits(t *testing.T) {
	for _, tcp := range []bool{true, false} {
		inFakeTime(t, fmt.Sprintf("tcp=%v", tcp), func(t *testing.T) {
			cookieTestMode(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cp := newCredPool(ctx, 1, 2*time.Minute, "", func(bool, int) (string, *TURNCreds, error) {
				return relayA, &TURNCreds{Username: futureUser("minted"), Password: "p", Address: relayA, Addresses: []string{relayA}}, nil
			}, withControlTCP(tcp))
			old := &TURNCreds{Username: futureUser("old"), Password: "p", Address: relayA, Addresses: []string{relayA}}
			cp.mu.Lock()
			cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: old, ts: time.Now()})
			cp.seatLocked(0, relayA)
			cp.seatLocked(0, relayA)
			cp.pool[0] = credPoolEntry{}
			cp.mu.Unlock()
			left := cp.markSaturatedAt(0, old, relayA, time.Now(), 0)
			over := time.Now().Add(left)
			cp.release(0, old, relayA)
			if q := cp.quarantinedRelays(); len(q) != 1 || q[0] != relayA {
				t.Errorf("the minter is told of %d relays to avoid, want the refused one", len(q))
			}
			if a, _, _ := asked(cp, 0); a != "" {
				t.Fatal("the minted credential is handed out on the refused relay at once")
			}
			woke := cp.slotAvailableChannel()
			time.Sleep(time.Until(over.Add(10 * time.Millisecond)))
			if !isClosed(woke) {
				t.Error("its wait is over, and the parked were not woken")
			}
			if a, _, _ := asked(cp, 0); a != relayA {
				t.Error("…nor is there a seat")
			}
			if q := cp.quarantinedRelays(); len(q) != 0 {
				t.Error("…and the minter is told to avoid it still")
			}
		})
	}
}

// How long a refusal bars: eleven minutes if the account's seats there were in use
// within an allocation's lifetime, whichever credential they were taken on.
func TestARefusalsCooldownGoesByTheAccountsLastUse(t *testing.T) {
	for _, c := range []struct {
		ago  time.Duration
		want time.Duration
	}{{5 * time.Minute, vkActiveAllocationsCooldown}, {12 * time.Minute, vkSaturationCooldown}} {
		inFakeTime(t, fmt.Sprintf("last used %v ago", c.ago), func(t *testing.T) {
			cookieTestMode(t)
			cp := minterDownPool(t, 1, false)
			time.Sleep(time.Second)
			old := seatTen(t, cp, 0, relayA, "old")
			renew(cp, relayA)
			for i := 0; i < connsPerSlot; i++ {
				cp.release(0, old, relayA)
			}
			time.Sleep(c.ago)
			cp.mu.Lock()
			creds := cp.pool[0].creds
			cp.mu.Unlock()
			if left := cp.markSaturated(0, creds, relayA); left != c.want {
				t.Fatalf("a refusal bars the relay for %v, want %v", left, c.want)
			}
		})
	}
}

// Under a TURN override a slot whose relay the list dropped takes a free entry of
// the list with its last lease's end. A bar on that entry's relay — a file's stamp
// — leaves an ask to hand out there: whoever is parked is told.
func TestARelayTakenAtTheLastLeasesEndIsAskedFor(t *testing.T) {
	for _, age := range []time.Duration{time.Minute, time.Second} { // an ask is due there at once, or two seconds on
		inFakeTime(t, fmt.Sprintf("a stamp %v old", age), func(t *testing.T) {
			cookieTestMode(t)
			cp := startPool(t, 1, askFile{mode: credCacheModeCookie, leg: "tcp", age: age, relays: []string{relayB}}.write(t), true)
			creds := &TURNCreds{Username: futureUser("bound"), Password: "p", Address: relayA, Addresses: []string{relayA}}
			cp.mu.Lock()
			cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: creds, ts: time.Now()})
			cp.seatLocked(0, relayA)
			cp.override.servers = []string{relayB}
			cp.mu.Unlock()
			if a, _, _ := asked(cp, 0); a != "" {
				t.Fatalf("a seat on %s", label(a))
			}
			woke := cp.slotAvailableChannel()
			cp.release(0, creds, relayA)
			time.Sleep(3 * time.Second)
			if !isClosed(woke) {
				t.Error("the slot took the list's relay, an ask is due there, and the parked were not woken")
			}
			if a, _, _ := asked(cp, 0); a != relayB {
				t.Error("…nor is there an ask")
			}
		})
	}
}

// The user's own relay has no quota (host:port:0): a refusal of its does not bar
// it, for a credential just minted onto it either.
func TestARelayWithoutAQuotaIsNotBarredByARefusal(t *testing.T) {
	inFakeTime(t, "cookie", func(t *testing.T) {
		cookieTestMode(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cp := newCredPool(ctx, 1, 2*time.Minute, "", func(bool, int) (string, *TURNCreds, error) {
			return relayA, &TURNCreds{Username: futureUser("minted"), Password: "p", Address: relayA, Addresses: []string{relayA}}, nil
		}, withControlTCP(true))
		cp.override.servers, cp.override.quotas = []string{relayO}, map[string]int{relayO: 0}
		old := &TURNCreds{Username: futureUser("old"), Password: "p", Address: relayO, Addresses: []string{relayO}}
		cp.mu.Lock()
		cp.pool = []credPoolEntry{{}}
		cp.mu.Unlock()
		cp.markSaturatedAt(0, old, relayO, time.Now(), 0)
		// Asked of the bar itself: a hand-out that finds its minted relay barred looks at the pool once more
		// (seatElsewhereLocked) and is seated on that very relay by the pick, whose own look knows a relay
		// without a quota — the address below says nothing of the bar any more.
		cp.mu.Lock()
		bar, until := cp.relayBarLocked(relayO), cp.barredUntilLocked(0, relayO)
		cp.mu.Unlock()
		if !bar.IsZero() || !until.IsZero() {
			t.Errorf("the relay without a quota barred by its refusal: a bar %v, barred %v — want neither", !bar.IsZero(), !until.IsZero())
		}
		if a, _, _ := asked(cp, 0); a != relayO {
			t.Fatalf("a connection is handed %q, want the relay without a quota", label(a))
		}
	})
}
