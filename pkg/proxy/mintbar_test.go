package proxy

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// Which slot a mint goes into when the account's relays are barred (a review of
// 4a7a02f). A credential is replaced for a refusal it met, once: one placed under
// a bar that stood already is no better replaced again — cookie mode's slot of a
// fixed override entry gets the same relay every time.

// bootOverRefusals runs the bootstrap's own loop on a pool of three slots under a
// TURN override — relay A, then VK's — where the relays of `refused` answer 486.
// named: the relays VK names slot 1 and slot 2, mint after mint (the last stays).
// filled: the slots minted into; met: the slots whose credential was refused.
func bootOverRefusals(t *testing.T, tcp bool, named map[int][]string, refused map[string]bool) (filled, met []int, at time.Duration, up bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	n := map[int]int{}
	place := func(slot int) (string, *TURNCreds) {
		list := named[slot]
		i := min(n[slot], len(list)-1)
		n[slot]++
		return list[i], &TURNCreds{Username: futureUser(fmt.Sprintf("slot-%d-%d", slot, n[slot])), Password: "p", Address: list[i], Addresses: []string{list[i]}}
	}
	cp := newCredPool(ctx, 3, 2*time.Minute, "", func(_ bool, slot int) (string, *TURNCreds, error) {
		filled = append(filled, slot)
		addr, creds := place(slot)
		return addr, creds, nil
	}, withControlTCP(tcp), func(cp *credPool) { cp.override.servers = []string{relayA, TURNServersVK} })
	cp.mu.Lock()
	for slot := 0; slot < 3; slot++ {
		addr, creds := place(slot)
		cp.placeLocked(slot, credPoolEntry{addr: addr, addrs: cp.candidatesForSlot(slot, creds), creds: creds, ts: time.Now()})
	}
	cp.mu.Unlock()
	met, at, up = bootTo(cp, ctx, cancel, refused)
	return filled, met, at, up
}

// bootTo runs the bootstrap's loop on cp to its first session — a relay of
// `refused` answers 486 — or to its giving up; at most a quarter of an hour.
// met: the slots whose credential was refused. The pool's context has ended then.
func bootTo(cp *credPool, ctx context.Context, cancel func(), refused map[string]bool) (met []int, at time.Duration, up bool) {
	start := time.Now()
	seated := make(chan struct{})
	_, done := bootstrapUnderTest(cp, ctx, func(p *Proxy) error {
		addr, creds, slot, hand, err := cp.handOut(0, false)
		if err != nil {
			return err
		}
		begun := time.Now()
		time.Sleep(40 * time.Millisecond)
		if refused[addr] {
			met = append(met, slot)
			cp.markSaturatedAt(slot, creds, addr, begun, hand)
			cp.release(slot, creds, addr)
			return errors.New("TURN allocate: Allocate error response (error 486: Allocation Quota Reached)")
		}
		cp.noteAllocatedAt(slot, creds, addr, begun, hand)
		close(seated)
		return nil
	})
	ended := false
	select {
	case <-seated:
		up = true
	case <-done:
		ended = true
	case <-time.After(15 * time.Minute):
	}
	at = time.Since(start)
	cancel()
	if !ended {
		<-done
	}
	return met, at, up
}

func TestTheBootstrapReplacesEveryRefusedCredentialOnce(t *testing.T) {
	for _, tcp := range []bool{true, false} {
		inFakeTime(t, fmt.Sprintf("tcp=%v", tcp), func(t *testing.T) {
			cookieTestMode(t)
			filled, _, at, up := bootOverRefusals(t, tcp, map[int][]string{0: {relayA}, 1: {relayB, relayD}, 2: {relayC, relayE}}, map[string]bool{relayA: true, relayB: true, relayC: true})
			if !up || at > 35*time.Second {
				t.Fatalf("up=%v %v behind the start, the slots minted into: %v", up, at.Round(10*time.Millisecond), filled)
			}
		})
	}
}

// Every start of that kind: what VK names slot 1 and slot 2, mint after mint, and
// which relays refuse. The start comes up at the breaker's end if the FIRST
// replacement of either slot brings a relay that does not refuse; and nobody mints
// into a slot again for a bar its credential was placed under.
func TestTheSlotsAreMintedIntoForTheirOwnRefusals(t *testing.T) {
	relays := []string{relayD, relayE}
	for _, tcp := range []bool{true, false} {
		inFakeTime(t, fmt.Sprintf("tcp=%v", tcp), func(t *testing.T) {
			cookieTestMode(t)
			cases := 0
			for _, one := range [][]string{{relayB}, {relayB, relayD}, {relayB, relayB, relayD}} {
				for _, two := range [][]string{{relayC}, {relayC, relayE}, {relayC, relayC, relayE}} {
					for bits := 0; bits < 4; bits++ {
						refused := map[string]bool{relayA: true, relayB: true, relayC: true}
						for i, r := range relays {
							refused[r] = bits&(1<<i) != 0
						}
						filled, met, at, up := bootOverRefusals(t, tcp, map[int][]string{0: {relayA}, 1: one, 2: two}, refused)
						what := fmt.Sprintf("VK names %d and %d relays, D refuses=%v, E refuses=%v: up=%v %v behind the start, minted into %v, refused on %v",
							len(one), len(two), refused[relayD], refused[relayE], up, at.Round(10*time.Millisecond), filled, met)
						if (len(one) == 2 && !refused[relayD] || len(two) == 2 && !refused[relayE]) && (!up || at > 100*time.Second) {
							t.Error("no start: ", what)
						}
						if !up && at > 5*time.Minute { // its seven attempts, and no waiting for a bar no credential of the pool met
							t.Error("given up late: ", what)
						}
						owed := map[int]int{}
						for _, s := range met {
							owed[s]++
						}
						for _, s := range filled {
							if owed[s]--; owed[s] < 0 {
								t.Error("a slot minted into beyond its own refusals: ", what)
								break
							}
						}
						cases++
					}
				}
			}
			t.Logf("%d starts", cases)
		})
	}
}

// A refusal heard for a credential its slot no longer holds bars the one that sits
// there (relayBarLocked), which has met nothing itself — and is replaced for it all
// the same: VK may name another relay. Once: the next one is placed under the bar.
func TestACredentialBarredByALateRefusalIsReplacedOnce(t *testing.T) {
	for _, tcp := range []bool{true, false} {
		for _, other := range []bool{true, false} { // VK names another relay to the mint, or the same
			inFakeTime(t, fmt.Sprintf("tcp=%v, another relay named=%v", tcp, other), func(t *testing.T) {
				cookieTestMode(t)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				mints, relay := 0, relayA
				if other {
					relay = relayD
				}
				cp := newCredPool(ctx, 1, 2*time.Minute, "", func(bool, int) (string, *TURNCreds, error) {
					mints++
					return relay, &TURNCreds{Username: futureUser(fmt.Sprint("minted-", mints)), Password: "p", Address: relay, Addresses: []string{relay}}, nil
				}, withControlTCP(tcp))
				old := &TURNCreds{Username: futureUser("old"), Password: "p", Address: relayA, Addresses: []string{relayA}}
				cp.mu.Lock()
				cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: old, ts: time.Now()})
				cp.seatLocked(0, relayA)
				cp.mu.Unlock()
				time.Sleep(time.Second)
				renew(cp, relayA)
				time.Sleep(time.Second)
				left := cp.markSaturatedAt(0, old, relayA, time.Now(), 0)
				cp.release(0, old, relayA)
				if n, _, longest := cp.saturationSnapshot(); n != 1 || longest != left {
					t.Errorf("%d slots read as saturated for %v, want the one for %v", n, longest, left)
				}
				for conn := 0; conn < 4; conn++ {
					if a, _, _ := asked(cp, conn); other != (a == relayD) {
						t.Fatalf("connection %d is handed %q", conn, label(a))
					}
				}
				if mints != 1 {
					t.Errorf("%d mints, want one", mints)
				}
				if n, _, _ := cp.saturationSnapshot(); n != 0 {
					t.Error("the credential placed behind it reads as saturated")
				}
				renewed := &TURNCreds{Username: futureUser("placed before the bar"), Password: "p", Address: relayA, Addresses: []string{relayA}}
				cp.mu.Lock()
				cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: renewed, ts: time.Now().Add(-time.Minute)})
				cp.mu.Unlock()
				time.Sleep(left + time.Second)
				if n, _, _ := cp.saturationSnapshot(); n != 0 {
					t.Error("the bar is over and the slot reads as saturated")
				}
			})
		}
	}
}

// restartOverRefusals: every relay of the pool refuses; the pool saves its cache
// and ends, and the next process starts on the file 40 s later — with the seed the
// last one had, or none. VK names the new process's mints `named` (by slot, mint
// after mint; nil: the minter is down); `refused` goes on refusing.
func restartOverRefusals(t *testing.T, tcp, seeded bool, relays []string, named map[int][]string, refused map[string]bool) (filled, met []int, at time.Duration, up bool) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "creds-pool.json")
	ctx, cancel := context.WithCancel(context.Background())
	cp := newCredPool(ctx, len(relays), 2*time.Minute, path, nil, withControlTCP(tcp))
	creds := func(i int, tag, relay string) *TURNCreds {
		return &TURNCreds{Username: futureUser(fmt.Sprint(tag, "-", i)), Password: "p", Address: relay, Addresses: []string{relay}}
	}
	var all []*TURNCreds
	for i, relay := range relays {
		c := creds(i, "before", relay)
		all = append(all, c)
		cp.mu.Lock()
		cp.placeLocked(i, credPoolEntry{addr: relay, addrs: []string{relay}, creds: c, ts: time.Now()})
		cp.seatLocked(i, relay)
		cp.mu.Unlock()
		cp.markSaturatedAt(i, c, relay, time.Now(), 0)
		cp.release(i, c, relay)
	}
	cancel()
	<-cp.saverDone
	time.Sleep(40 * time.Second)

	ctx, cancel = context.WithCancel(context.Background())
	n := map[int]int{}
	next := newCredPool(ctx, len(relays), 2*time.Minute, path, func(_ bool, slot int) (string, *TURNCreds, error) {
		filled = append(filled, slot)
		list := named[slot]
		if len(list) == 0 {
			return "", nil, errors.New("the minter is down")
		}
		relay := list[min(n[slot], len(list)-1)]
		n[slot]++
		return relay, creds(slot, fmt.Sprint("mint-", n[slot]), relay), nil
	}, withControlTCP(tcp))
	if seeded {
		next.seedSlot(0, relays[0], all[0])
	}
	met, at, up = bootTo(next, ctx, cancel, refused)
	<-next.saverDone
	return filled, met, at, up
}

// A refusal outlives the process in the cache file, and the credentials read from
// it have had no replacement for it yet: each is owed ONE. VK may name other relays
// by now — and a start that did not ask was given up at 210 s with two of them free.
func TestAStartOnRefusedRelaysAsksVKOnceASlot(t *testing.T) {
	old := []string{relayA, relayB, relayC, relayF}
	for _, tcp := range []bool{true, false} {
		for _, seeded := range []bool{true, false} {
			inFakeTime(t, fmt.Sprintf("tcp=%v, seeded=%v", tcp, seeded), func(t *testing.T) {
				cookieTestMode(t)
				cases, worst := 0, time.Duration(0)
				for size := 2; size <= 4; size += 2 { // one call link, or two
					for bits := 0; bits < 1<<size; bits++ { // which slots VK names a relay that does not refuse
						named := map[int][]string{}
						for i := 0; i < size; i++ {
							named[i] = []string{old[i]}
							if bits&(1<<i) != 0 {
								named[i] = []string{fmt.Sprintf("203.0.113.%d:19302", 100+i)}
							}
						}
						refused := map[string]bool{}
						for _, r := range old[:size] {
							refused[r] = true
						}
						filled, met, at, up := restartOverRefusals(t, tcp, seeded, old[:size], named, refused)
						what := fmt.Sprintf("%d slots, VK names a free relay to the slots of %0*b: up=%v %v behind the start, minted into %v, refused on %v", size, size, bits, up, at.Round(10*time.Millisecond), filled, met)
						if up != (bits != 0) || up && at > 65*time.Second || // (a mint that brought a barred relay costs the bootstrap a backoff: the fourth slot's turn comes at the 60th second)
							!up && at > 5*time.Minute {
							t.Error(what)
						}
						seen := map[int]bool{}
						for _, s := range filled {
							if seen[s] {
								t.Error("a slot minted into twice: ", what)
								break
							}
							seen[s] = true
						}
						if len(met) > 0 {
							t.Error("a refused relay was dialled under its bar: ", what)
						}
						worst = max(worst, at*time.Duration(min(bits, 1)))
						cases++
					}
				}
				filled, _, at, up := restartOverRefusals(t, tcp, seeded, old[:2], nil, nil)
				if up || at > 5*time.Minute {
					t.Errorf("the minter down: up=%v %v behind the start, tried %v", up, at, filled)
				}
				t.Logf("%d starts, the latest up at %v; the minter down: given up at %v, tried %v", cases, worst.Round(time.Second), at.Round(time.Second), filled)
			})
		}
	}
}

// Whoever made the mint — the grower's fill as well as a connection's own: what it
// brought under the bar is the answer to it.
func TestAGrowersMintAnswersTheBarToo(t *testing.T) {
	for _, tcp := range []bool{true, false} {
		inFakeTime(t, fmt.Sprintf("tcp=%v", tcp), func(t *testing.T) {
			cookieTestMode(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			mints := 0
			cp := newCredPool(ctx, 1, 2*time.Minute, "", func(bool, int) (string, *TURNCreds, error) {
				mints++
				return relayA, &TURNCreds{Username: futureUser(fmt.Sprint("minted-", mints)), Password: "p", Address: relayA, Addresses: []string{relayA}}, nil
			}, withControlTCP(tcp))
			old := &TURNCreds{Username: futureUser("old"), Password: "p", Address: relayA, Addresses: []string{relayA}}
			cp.mu.Lock()
			cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: old, ts: time.Now()})
			cp.seatLocked(0, relayA)
			cp.mu.Unlock()
			cp.markSaturatedAt(0, old, relayA, time.Now(), 0)
			cp.release(0, old, relayA)
			time.Sleep(time.Second)
			cp.mu.Lock()
			cp.pool[0] = credPoolEntry{} // (the relay answered 401 since: the grower fills what is empty or near its expiry)
			cp.mu.Unlock()
			if !cp.tryFill(0, false, 0) || mints != 1 {
				t.Fatalf("the grower's fill: %d mints", mints)
			}
			for conn := 0; conn < 3; conn++ {
				if a, _, _ := asked(cp, conn); a != "" {
					t.Fatal("a seat on the refused relay")
				}
			}
			if mints != 1 {
				t.Errorf("%d mints for one refusal, want the grower's alone", mints)
			}
		})
	}
}
