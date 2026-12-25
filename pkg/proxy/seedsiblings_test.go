package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// Cookie mode, a cold cache. The app's probe mints the first call link, VK
// names two relays with the credential, and the pool's seed was one slot on
// the first of them: a slot IS a relay there, so the second relay had no slot
// until somebody asked VK again. With the first relay dead — silent, or
// answering TURN and not forwarding — the bootstrap's lone connection had
// nowhere to go without a request to VK.
//
// The seed's credential is a slot on EVERY relay VK named with it, as the
// minter's own credential is; the probe's answer carries the list.

var seedRelayNames = map[string]string{relayA: "A", relayB: "B", relayC: "C", relayE: "E", relayF: "F", relayO: "O"}

// cookieSeedPool: a cookie-mode pool of `size` slots; a mint would land on C.
func cookieSeedPool(t *testing.T, cachePath string, size int) (*credPool, *atomic.Int32, *time.Time) {
	t.Helper()
	cookieTestMode(t)
	return relayPoolN(t, cachePath, size, relayC)
}

// seedSlotsOf: every filled slot as "slot:relay:tag" — the relay it DIALS and
// the tag of the credential it holds. Two slots on one relay fail the test:
// in cookie mode that is one quota.
func seedSlotsOf(t *testing.T, cp *credPool) []string {
	t.Helper()
	cp.mu.Lock()
	defer cp.mu.Unlock()
	var out []string
	dialled := map[string]int{}
	for i := range cp.pool {
		if cp.pool[i].creds == nil {
			continue
		}
		var names []string
		for _, relay := range cp.candidatesLocked(i) {
			name, ok := seedRelayNames[relay]
			if !ok {
				name = "?"
			}
			names = append(names, name)
			if prev, twice := dialled[relay]; twice && cp.mode == credCacheModeCookie {
				t.Fatalf("slots %d and %d both dial relay %s — two slots on one relay are one quota", prev, i, name)
			}
			dialled[relay] = i
		}
		user := cp.pool[i].creds.Username
		out = append(out, fmt.Sprintf("%d:%s:%s", i, strings.Join(names, "+"), user[strings.LastIndex(user, ":")+1:]))
	}
	return out
}

func wantSeedSlots(t *testing.T, cp *credPool, want ...string) {
	t.Helper()
	if got := seedSlotsOf(t, cp); !reflect.DeepEqual(got, want) {
		t.Fatalf("the pool's slots (slot:relay:credential) = %v, want %v", got, want)
	}
}

func TestACookieSeedIsASlotOnEveryRelayVKNamedWithIt(t *testing.T) {
	for _, c := range []struct {
		name      string
		cookie    bool
		addresses []string
		want      []string
	}{
		{"VK named two relays: a slot on each", true, []string{relayA, relayB}, []string{"0:A:seed", "1:B:seed"}},
		{"three relays: three slots", true, []string{relayA, relayB, relayE}, []string{"0:A:seed", "1:B:seed", "2:E:seed"}},
		{"one relay: the seed alone, as it always was", true, nil, []string{"0:A:seed"}},
		{"anonymous mode: the list is the ONE slot's candidates", false, []string{relayA, relayB}, []string{"0:A+B:seed"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var cp *credPool
			var mints *atomic.Int32
			if c.cookie {
				cp, mints, _ = cookieSeedPool(t, "", 4)
			} else {
				cp, mints, _ = relayPoolN(t, "", 4, relayC)
			}
			seed := SeedCreds(relayA, futureUser("seed"), "pw", c.addresses)
			cp.seedSlot(0, relayA, seed)
			wantSeedSlots(t, cp, c.want...)
			if n := mints.Load(); n != 0 {
				t.Fatalf("%d credential(s) minted while seeding — the seed's slots are made of the seed", n)
			}
			if !c.cookie || len(c.want) < 2 {
				return
			}
			// The sibling is a credential of its own for ITS relay — the seed's
			// name and password, never the seed's struct nor its list.
			cp.mu.Lock()
			defer cp.mu.Unlock()
			sib := cp.pool[1].creds
			if sib == seed || sib == cp.pool[0].creds {
				t.Fatal("the second slot shares the seed's TURNCreds — a relay written into one would move the other")
			}
			if sib.Username != seed.Username || sib.Password != "pw" || sib.Address != relayB || !reflect.DeepEqual(sib.Addresses, []string{relayB}) {
				t.Fatalf("the second slot's credential: address %q, list %v, the seed's name %v, password %q", seedRelayNames[sib.Address], len(sib.Addresses), sib.Username == seed.Username, sib.Password)
			}
			if cp.pool[1].gen == 0 || cp.pool[1].gen == cp.pool[0].gen {
				t.Fatalf("the second slot carries no claim stamp of its own (%d)", cp.pool[1].gen)
			}
		})
	}
}

// What follows a placement: the line a device run is read by, the slot's
// auth-error tally begun anew, and nothing of either for a seed with one relay.
func TestASiblingsPlacementIsSaidAndItsTallyBegunAnew(t *testing.T) {
	const line = "takes the seed's credential on relay " + relayB
	for _, c := range []struct {
		name      string
		addresses []string
		said      int
		tally     int64
	}{
		{"two relays", []string{relayA, relayB}, 1, 0},
		{"one relay", nil, 0, 5},
	} {
		t.Run(c.name, func(t *testing.T) {
			cp, _, _ := cookieSeedPool(t, "", 4)
			cp.authErrors[1].Store(5)
			logged := captureLog(t)
			cp.seedSlot(0, relayA, SeedCreds(relayA, futureUser("seed"), "pw", c.addresses))
			if n := strings.Count(logged(), "credpool: slot 1 "+line); n != c.said {
				t.Fatalf("the placement's line was written %d time(s), want %d", n, c.said)
			}
			if got := cp.authErrors[1].Load(); got != c.tally {
				t.Fatalf("slot 1's auth-error tally is %d, want %d", got, c.tally)
			}
		})
	}
}

// Never a slot beyond the pool's size — nothing counts such a slot or refills
// it; a relay without a slot inside the size waits for the minter.
func TestASiblingNeverTakesASlotBeyondThePoolsSize(t *testing.T) {
	cp, _, _ := cookieSeedPool(t, "", 2)
	cp.mu.Lock()
	cp.pool = append(cp.pool, credPoolEntry{}, credPoolEntry{}) // slots 2 and 3: beyond the size
	cp.mu.Unlock()
	cp.seedSlot(0, relayA, SeedCreds(relayA, futureUser("seed"), "pw", []string{relayA, relayB, relayE}))
	wantSeedSlots(t, cp, "0:A:seed", "1:B:seed")
}

// The same credential placed into its slot again keeps the leases still out
// on it — every publish takes its count from the record (credPool.holders).
func TestASiblingPlacedAgainKeepsItsLeases(t *testing.T) {
	path := writeCookieCache(t, t.TempDir(),
		credCacheEntry{Slot: 0, Address: relayA, Addresses: []string{relayA}, Username: futureUser("disk-A"), Password: "p"})
	cp, _, _ := cookieSeedPool(t, path, 2)
	user := futureUser("seed") // ONE name for both seedings: it carries the clock's second, and a second may pass between them
	seed := func() *TURNCreds { return SeedCreds(relayA, user, "pw", []string{relayA, relayB}) }
	cp.seedSlot(0, relayA, seed())
	wantSeedSlots(t, cp, "0:A:disk-A", "1:B:seed")
	cp.mu.Lock()
	sib := cp.pool[1].creds
	for i := 0; i < 3; i++ {
		cp.seatLocked(1, relayB)
	}
	cp.pool[1] = credPoolEntry{} // the entry goes (an invalidation); its three leases are still out
	cp.mu.Unlock()
	cp.seedSlot(0, relayA, seed())
	wantSeedSlots(t, cp, "0:A:disk-A", "1:B:seed")
	cp.mu.Lock()
	active := cp.pool[1].active
	cp.mu.Unlock()
	if active != 3 {
		t.Fatalf("the slot placed again counts %d lease(s), want the three still out", active)
	}
	for i := 0; i < 3; i++ {
		cp.release(1, sib, relayB)
	}
}

// Anonymous mode is as it was. A seed that is ignored places nothing — its
// credential is not a spare slot; and one username is ONE credential set
// there: a seed with the name of the slot's credential replaces it in place.
func TestAnonymousSeedsAreAsTheyWere(t *testing.T) {
	t.Run("an ignored seed places nothing", func(t *testing.T) {
		path := writeCache(t, t.TempDir(), credCacheEntry{Slot: 0, Address: relayE, Addresses: []string{relayE}, Username: futureUser("disk-E"), Password: "p"})
		cp, _, _ := relayPoolN(t, path, 4, relayC)
		wake := cp.slotAvailableChannel()
		cp.seedSlot(0, relayA, SeedCreds(relayA, futureUser("seed"), "pw", []string{relayA, relayB}))
		wantSeedSlots(t, cp, "0:E:disk-E")
		select {
		case <-wake:
			t.Fatal("an ignored seed that placed nothing woke the parked connections")
		default:
		}
	})
	t.Run("a seed with the slot's own name replaces it in place", func(t *testing.T) {
		cp, _, _ := relayPoolN(t, "", 4, relayC)
		user := futureUser("seed")
		old := &TURNCreds{Username: user, Password: "pw", Address: relayA, Addresses: []string{relayA}}
		cp.mu.Lock()
		cp.pool[0] = credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: old, ts: time.Now(), relayHist: relayHist{availableAt: time.Now().Add(5 * time.Minute)}}
		pending := cp.pendingLocked(0)
		cp.mu.Unlock()
		if !pending {
			t.Fatal("fixture: slot 0 is not pending")
		}
		cp.seedSlot(0, relayB, SeedCreds(relayB, user, "pw", nil))
		if got := seedSlotsOf(t, cp); len(got) != 1 || !strings.HasPrefix(got[0], "0:") {
			t.Fatalf("the pool's slots = %v — one username is one credential set in anonymous mode, want slot 0 alone", got)
		}
	})
}

// The cold start itself, through the pool, for both kinds of a dead first
// relay — and nothing is asked of VK on the way.
func TestACookiePoolsColdStartMovesToTheSecondRelayWithoutAskingVK(t *testing.T) {
	t.Run("the first relay answers TURN and does not forward: the alternate is planned", func(t *testing.T) {
		for _, c := range []struct {
			name      string
			addresses []string
			planned   bool
		}{
			{"the seed names VK's two relays", []string{relayA, relayB}, true},
			{"the seed names one relay: nothing to plan (a call for which VK names one)", nil, false},
		} {
			t.Run(c.name, func(t *testing.T) {
				cp, mints, clock := cookieSeedPool(t, "", 4)
				cp.seedSlot(0, relayA, SeedCreds(relayA, futureUser("seed"), "pw", c.addresses))
				addr, creds, slot := mustGet(t, cp, 0)
				if addr != relayA {
					t.Fatalf("fixture: conn 0 was handed %s first, want the seed's own relay", seedRelayNames[addr])
				}
				cp.notePeerHandshakeResult(context.Background(), 0, cp.handStampOf(0), relayA,
					handshakeObservation{started: *clock, lastRetry: clock.Add(7 * time.Second), ended: clock.Add(10 * time.Second), timedOut: true},
					context.DeadlineExceeded, nil)
				cp.release(slot, creds, relayA)
				if planned := cp.peerProbe.pending && cp.peerProbe.alternate == relayB; planned != c.planned {
					t.Fatalf("an alternate planned: %v, want %v", planned, c.planned)
				}
				if !c.planned {
					return
				}
				next, creds2, slot2 := mustGet(t, cp, 0)
				if next != relayB {
					t.Fatalf("conn 0's next attempt was handed %s, want the second relay", seedRelayNames[next])
				}
				cp.release(slot2, creds2, next)
				if n := mints.Load(); n != 0 {
					t.Fatalf("the cold pool minted %d credential(s) to reach the second relay", n)
				}
			})
		}
	})
	t.Run("the first relay is silent: the next attempt takes the second slot", func(t *testing.T) {
		cp, mints, clock := cookieSeedPool(t, "", 4)
		cp.seedSlot(0, relayA, SeedCreds(relayA, futureUser("seed"), "pw", []string{relayA, relayB}))
		addr, creds, slot := mustGet(t, cp, 0)
		if addr != relayA {
			t.Fatalf("fixture: conn 0 was handed %s first, want the seed's own relay", seedRelayNames[addr])
		}
		cp.noteRelayFailure(0, slot, creds, relayA, *clock, true, 0)
		cp.release(slot, creds, relayA)
		next, creds2, slot2 := mustGet(t, cp, 0)
		if next != relayB {
			t.Fatalf("behind a silent first relay conn 0 was handed %s, want the second relay", seedRelayNames[next])
		}
		cp.release(slot2, creds2, next)
		if n := mints.Load(); n != 0 {
			t.Fatalf("the cold pool minted %d credential(s) to reach the second relay", n)
		}
	})
}

// Two slots of one credential are two quotas: ten seats on each relay, and
// the leases of one are not the other's.
func TestTheSeedsTwoSlotsSeatTenConnectionsEach(t *testing.T) {
	cp, mints, _ := cookieSeedPool(t, "", 2)
	cp.seedSlot(0, relayA, SeedCreds(relayA, futureUser("seed"), "pw", []string{relayA, relayB}))
	on := map[string]int{}
	type lease struct {
		slot  int
		creds *TURNCreds
		addr  string
	}
	var leases []lease
	for conn := 0; conn < 2*connsPerSlot; conn++ {
		addr, creds, slot := mustGet(t, cp, conn)
		on[addr]++
		leases = append(leases, lease{slot, creds, addr})
	}
	if on[relayA] != connsPerSlot || on[relayB] != connsPerSlot || mints.Load() != 0 {
		t.Fatalf("twenty connections: %d on the first relay, %d on the second, %d minted — want ten, ten, none", on[relayA], on[relayB], mints.Load())
	}
	cp.mu.Lock()
	a, b := cp.pool[0].active, cp.pool[1].active
	cp.mu.Unlock()
	if a != connsPerSlot || b != connsPerSlot {
		t.Fatalf("the slots count %d and %d leases, want ten each (one username, two records)", a, b)
	}
	for _, l := range leases {
		if l.slot == 1 {
			cp.release(l.slot, l.creds, l.addr)
		}
	}
	cp.mu.Lock()
	a, b = cp.pool[0].active, cp.pool[1].active
	cp.mu.Unlock()
	if a != connsPerSlot || b != 0 {
		t.Fatalf("behind the second slot's ten releases the slots count %d and %d, want ten and none", a, b)
	}
}

// A relay somebody dials gets no second slot — whoever dials it: a slot
// loaded from disk, a credential the seed displaced, the seed itself.
func TestTheSeedsSiblingYieldsToWhateverDialsTheRelay(t *testing.T) {
	t.Run("a slot loaded from disk holds the second relay", func(t *testing.T) {
		path := writeCookieCache(t, t.TempDir(),
			credCacheEntry{Slot: 3, Address: relayB, Addresses: []string{relayB}, Username: futureUser("disk-B"), Password: "p"})
		cp, _, _ := cookieSeedPool(t, path, 4)
		cp.seedSlot(0, relayA, SeedCreds(relayA, futureUser("seed"), "pw", []string{relayA, relayB}))
		wantSeedSlots(t, cp, "0:A:seed", "3:B:disk-B")
	})
	t.Run("the credential the seed displaced is relocated first", func(t *testing.T) {
		cp, _, _ := cookieSeedPool(t, "", 4)
		pre := &TURNCreds{Username: futureUser("pre-seed"), Password: "p", Address: relayB, Addresses: []string{relayB}}
		cp.mu.Lock()
		cp.pool[0] = credPoolEntry{addr: relayB, addrs: []string{relayB}, creds: pre, ts: time.Now(), relayHist: relayHist{availableAt: time.Now().Add(5 * time.Minute)}}
		cp.mu.Unlock()
		cp.seedSlot(0, relayA, SeedCreds(relayA, futureUser("seed"), "pw", []string{relayA, relayB}))
		wantSeedSlots(t, cp, "0:A:seed", "1:B:pre-seed")
	})
	t.Run("a fetch in flight owns its slot", func(t *testing.T) {
		cp, _, _ := cookieSeedPool(t, "", 4)
		cp.mu.Lock()
		gen := cp.claimForFetchLocked(1)
		cp.mu.Unlock()
		cp.seedSlot(0, relayA, SeedCreds(relayA, futureUser("seed"), "pw", []string{relayA, relayB}))
		wantSeedSlots(t, cp, "0:A:seed", "2:B:seed")
		cp.mu.Lock()
		defer cp.mu.Unlock()
		if !cp.ownsLocked(1, gen) || !cp.pool[1].fetching {
			t.Fatal("the fetch in flight for slot 1 lost its claim to the seed's sibling")
		}
	})
}

// cookieCacheOnClocks: a cookie-mode cache — a credential per relay of `slots`
// (slot i on slots[i], named cached-<relay>), and each relay of `used` last
// used that long ago: its seats are on the clock.
func cookieCacheOnClocks(t *testing.T, slots []string, used map[string]time.Duration, expiring ...map[string]time.Duration) string {
	t.Helper()
	f := credCacheFile{Version: credCacheVersion, SavedAt: time.Now().Unix(), Mode: credCacheModeCookie, RelayUsedAt: map[string]int64{}}
	for slot, relay := range slots {
		user := futureUser("cached-" + seedRelayNames[relay])
		for _, left := range expiring { // a relay named here: its credential has that long left, not eight hours
			if in, ok := left[relay]; ok {
				user = userExpiring(in, "cached-"+seedRelayNames[relay])
			}
		}
		f.Creds = append(f.Creds, credCacheEntry{Slot: slot, Address: relay, Addresses: []string{relay}, Username: user, Password: "p"})
	}
	for relay, ago := range used {
		f.RelayUsedAt[relay] = time.Now().Add(-ago).Unix()
	}
	b, _ := json.Marshal(f)
	path := filepath.Join(t.TempDir(), "creds-pool.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// A restart on a cache a minute old (the phone, build 517: 94 s and 27 s
// behind a stop). Both cached slots wait on their relays' clocks; the app's
// probe has just minted a credential, and VK named two relays with it —
// neither used before. Slot 0 took the first. The second was dialled by
// NOBODY: a sibling took only an EMPTY slot, and slot 1 held the cached
// credential, a minute and a half from usable — ten connections waited beside
// a free relay. A credential that waits gives its slot to the seed's on a
// relay that is free now.
func TestTheSeedsFurtherRelayTakesASlotThatWaitsOnItsClock(t *testing.T) {
	path := cookieCacheOnClocks(t, []string{relayA, relayB}, map[string]time.Duration{relayA: 30 * time.Second, relayB: 30 * time.Second})
	cp, mints, _ := cookieSeedPool(t, path, 2)
	wantSeedSlots(t, cp, "0:A:cached-A", "1:B:cached-B")
	cp.mu.Lock()
	waits := cp.pendingLocked(0) && cp.pendingLocked(1)
	cp.mu.Unlock()
	if !waits {
		t.Fatal("the fixture: both cached slots wait on their relays' clocks")
	}
	logged := captureLog(t)
	cp.seedSlot(0, relayC, SeedCreds(relayC, futureUser("seed"), "pw", []string{relayC, relayE}))
	wantSeedSlots(t, cp, "0:C:seed", "1:E:seed")
	on := map[string]int{}
	for conn := 0; conn < 2*connsPerSlot; conn++ {
		addr, _, _, err := cp.get(conn, false)
		if err != nil {
			t.Fatalf("conn %d was not seated (%d on the first relay, %d on the second so far): %v", conn, on[relayC], on[relayE], err)
		}
		on[addr]++
	}
	if on[relayC] != connsPerSlot || on[relayE] != connsPerSlot || mints.Load() != 0 {
		t.Fatalf("twenty connections: %d on the seed's first relay, %d on its second, %d minted — want ten, ten, none", on[relayC], on[relayE], mints.Load())
	}
	if n := strings.Count(logged(), "credpool: slot 1: the credential waiting "); n != 1 {
		t.Fatalf("the slot's change of hands was said %d time(s), want once", n)
	}
	// The relay that was waited for keeps its clock: the next file names it,
	// and whoever dials it before the clock is out waits.
	var f map[string]any
	b, _ := os.ReadFile(path)
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	if at, _ := f["relay_used_at"].(map[string]any)[relayB].(float64); at == 0 {
		t.Fatalf("the saved file has lost the clock of the relay the slot was waiting on")
	}
}

// The same restart through the pools production builds — the proxy's own and
// the csqtt bridge's, over TCP, twenty connections on one call link: all
// twenty are seated at the start, ten on each relay the seed came with.
func TestARestartAMinuteBehindAStopSeatsAllTwentyOnTheSeedsRelays(t *testing.T) {
	cookieTestMode(t)
	poolsOfConnections(t, 2*connsPerSlot, func(t *testing.T, build func(*testing.T, string, *TURNCreds) *credPool) {
		path := cookieCacheOnClocks(t, []string{relayA, relayB}, map[string]time.Duration{relayA: 30 * time.Second, relayB: 30 * time.Second})
		cp := build(t, path, SeedCreds(relayC, futureUser("seed"), "pw", []string{relayC, relayE}))
		wantSeedSlots(t, cp, "0:C:seed", "1:E:seed")
		on := map[string]int{}
		for conn := 0; conn < 2*connsPerSlot; conn++ {
			addr, _, _, err := cp.get(conn, false)
			if err != nil {
				t.Fatalf("conn %d was not seated (%d and %d seated so far): %v", conn, on[relayC], on[relayE], err)
			}
			on[addr]++
		}
		if on[relayC] != connsPerSlot || on[relayE] != connsPerSlot {
			t.Fatalf("twenty connections: %d on the seed's first relay, %d on its second — want ten and ten", on[relayC], on[relayE])
		}
	})
}

// …and ONLY such a slot, for a relay that is free NOW.
func TestTheSeedsFurtherRelayTakesNoOtherSlot(t *testing.T) {
	half := 30 * time.Second
	for _, c := range []struct {
		name  string
		size  int
		used  map[string]time.Duration
		named []string
		want  []string
	}{
		{"nobody waits: the seed is ignored and both slots stay", 2, nil, []string{relayC, relayE},
			[]string{"0:A:cached-A", "1:B:cached-B"}},
		{"the further relay waits too: nothing is gained, the slot stays", 2, map[string]time.Duration{relayA: half, relayB: half, relayE: half}, []string{relayC, relayE},
			[]string{"0:C:seed", "1:B:cached-B"}},
		{"the further relay is the one the slot waits on", 2, map[string]time.Duration{relayA: half, relayB: half}, []string{relayC, relayB},
			[]string{"0:C:seed", "1:B:cached-B"}},
		{"an empty slot is there: it is taken, the waiting one keeps its credential", 4, map[string]time.Duration{relayA: half, relayB: half}, []string{relayC, relayE},
			[]string{"0:C:seed", "1:B:cached-B", "2:A:cached-A", "3:E:seed"}},
		{"slot 0 is free, slot 1 waits: the ignored seed's first relay takes slot 1", 2, map[string]time.Duration{relayB: half}, []string{relayC, relayE},
			[]string{"0:A:cached-A", "1:C:seed"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			cp, mints, _ := cookieSeedPool(t, cookieCacheOnClocks(t, []string{relayA, relayB}, c.used), c.size)
			cp.seedSlot(0, relayC, SeedCreds(relayC, futureUser("seed"), "pw", c.named))
			wantSeedSlots(t, cp, c.want...)
			if n := mints.Load(); n != 0 {
				t.Fatalf("%d credential(s) minted", n)
			}
		})
	}
	// A slot with a lease out is somebody's seat, whatever its relay's clock
	// says (the clock moves when ONE of its leases ends): it is not taken —
	// and it is, once the lease is back.
	t.Run("a lease is out on the waiting slot", func(t *testing.T) {
		cp, _, _ := cookieSeedPool(t, "", 2)
		cp.seedSlot(0, relayA, SeedCreds(relayA, futureUser("first"), "pw", []string{relayA, relayB}))
		wantSeedSlots(t, cp, "0:A:first", "1:B:first")
		var held struct {
			creds *TURNCreds
			addr  string
		}
		for conn := 0; conn < 2*connsPerSlot; conn++ {
			if addr, creds, slot := mustGet(t, cp, conn); slot == 1 && held.creds == nil {
				held.creds, held.addr = creds, addr
			} else {
				cp.release(slot, creds, addr)
			}
		}
		cp.mu.Lock()
		cp.relayUsedAt[relayB] = time.Now() // a lease on B has just ended: its clock runs
		cp.applyRelayQuarantineLocked(1)
		waits, out := cp.pendingLocked(1), cp.pool[1].active
		cp.mu.Unlock()
		if !waits || out != 1 {
			t.Fatalf("the fixture: slot 1 waits on its clock: %v, with %d lease(s) out, want true and 1", waits, out)
		}
		second := SeedCreds(relayC, futureUser("second"), "pw", []string{relayC, relayE})
		cp.seedSlot(0, relayC, second)
		if got := seedSlotsOf(t, cp); got[len(got)-1] != "1:B:first" {
			t.Fatalf("slot 1 changed hands with a lease out on it: %v", got)
		}
		cp.release(1, held.creds, held.addr)
		cp.seedSlot(0, relayC, second)
		if got := seedSlotsOf(t, cp); !strings.HasSuffix(got[len(got)-1], ":second") {
			t.Fatalf("with the lease back the waiting slot still keeps its credential: %v", got)
		}
	})
}

// cookiePoolWithoutVK: a cookie-mode pool of `size` slots on the cache at path
// whose minter fails — what the pool has is all it will have.
func cookiePoolWithoutVK(t *testing.T, path string, size int) *credPool {
	t.Helper()
	cookieTestMode(t)
	ctx, cancel := context.WithCancel(context.Background())
	down := func(bool, int) (string, *TURNCreds, error) { return "", nil, errors.New("VK does not answer") }
	cp := newCredPool(ctx, size, 2*time.Minute, path, down)
	t.Cleanup(func() { cancel(); <-cp.saverDone }) // before the temp dir goes
	return cp
}

// seatedNow: how many of twenty connections the pool seats right now.
func seatedNow(cp *credPool) int {
	n := 0
	for conn := 0; conn < 2*connsPerSlot; conn++ {
		if _, _, _, err := cp.get(conn, false); err == nil {
			n++
		}
	}
	return n
}

// inFakeTime runs a case under a clock of its own (testing/synctest): «ten
// seconds from usable» is ten seconds exactly, whatever part of a real second
// the test starts in — a cache's stamps are whole seconds, and against the
// real clock a wait of «a second» was anything from nothing to one — and
// sleeping the wait out costs no time.
func inFakeTime(t *testing.T, name string, f func(t *testing.T)) {
	t.Run(name, func(t *testing.T) { synctest.Test(t, f) })
}

// The waits of a pool with the UDP windows (ten minutes behind a use): a
// relay used `soon` ago is ten seconds from usable, one used `late` ago a
// hundred and sixty.
const soon, late = 590 * time.Second, 440 * time.Second

// A seed the pool would never hand out takes nobody's place. The extension is
// started by the system too — with the saved VPN configuration, whose seed is
// as old as the last Connect: expired, or inside the half hour the pool keeps
// clear of an expiry. Placed all the same, it took the slot of a credential
// ten seconds from usable (and, as a sibling, of one more) — and was then no
// use: ten seats where the pool had twenty.
func TestASeedThePoolWouldNotHandOutTakesNobodysPlace(t *testing.T) {
	for _, c := range []struct {
		name string
		left time.Duration
	}{{"expired", -time.Minute}, {"twenty minutes left — inside the half hour kept clear", 20 * time.Minute}} {
		inFakeTime(t, "the seed's further relay: "+c.name, func(t *testing.T) {
			cp := cookiePoolWithoutVK(t, cookieCacheOnClocks(t, []string{relayA, relayB}, map[string]time.Duration{relayB: soon}), 2)
			cp.seedSlot(0, relayC, SeedCreds(relayC, userExpiring(c.left, "seed"), "pw", []string{relayC, relayE}))
			wantSeedSlots(t, cp, "0:A:cached-A", "1:B:cached-B")
			time.Sleep(11 * time.Second)
			if n := seatedNow(cp); n != 2*connsPerSlot {
				t.Fatalf("eleven seconds later the pool seats %d connections, want twenty — both cached credentials are good", n)
			}
		})
		inFakeTime(t, "the seed's own slot: "+c.name, func(t *testing.T) {
			cp := cookiePoolWithoutVK(t, cookieCacheOnClocks(t, []string{relayA, relayB}, map[string]time.Duration{relayA: soon, relayB: soon}), 2)
			cp.seedSlot(0, relayC, SeedCreds(relayC, userExpiring(c.left, "seed"), "pw", []string{relayC, relayE}))
			wantSeedSlots(t, cp, "0:A:cached-A", "1:B:cached-B")
			time.Sleep(11 * time.Second)
			if n := seatedNow(cp); n != 2*connsPerSlot {
				t.Fatalf("eleven seconds later the pool seats %d connections, want twenty — both cached credentials are good", n)
			}
		})
	}
	t.Run("anonymous mode: the slot's waiting credential stays", func(t *testing.T) {
		path, _ := twoEntryFile(t, 30*time.Second, 30*time.Second)
		cp := holdPool(t, 2, path, false)
		before := seedSlotsOf(t, cp)
		cp.seedSlot(0, relayC, SeedCreds(relayC, userExpiring(-time.Minute, "seed"), "pw", nil))
		if after := seedSlotsOf(t, cp); !reflect.DeepEqual(after, before) {
			t.Fatalf("an expired seed changed the pool's slots: %v, were %v", after, before)
		}
	})
}

// When a free relay comes into a FULL pool, what leaves is the credential
// with the LONGEST wait — whatever its slot's number, and whichever of the
// seed's relays VK happened to name first. A is ten seconds from usable, B a
// hundred and sixty, and the seed brings a free C beside A:
//   - named [A, C], the seed sits on A in slot 0, and taken by slot number
//     its own slot gave way to C — the pool kept C and B;
//   - named [C, A], the seed took slot 0 for C, and the credential standing
//     there — A's, ten seconds from usable — had no free slot to move to and
//     was dropped: C and B again.
//
// Ten seats for 160 s where A and C give twenty in ten — and none at all for
// that time if C, a relay nobody has dialled yet, does not answer.
func TestTheCredentialWithTheLongestWaitIsTheOneThatLeaves(t *testing.T) {
	for _, c := range []struct {
		name  string
		a, b  time.Duration
		named []string
		want  []string
	}{
		{"A soon, B late; VK names A first", soon, late, []string{relayA, relayC}, []string{"0:A:seed", "1:C:seed"}},
		{"A soon, B late; VK names C first", soon, late, []string{relayC, relayA}, []string{"0:C:seed", "1:A:cached-A"}},
		{"A late, B soon; VK names A first", late, soon, []string{relayA, relayC}, []string{"0:C:seed", "1:B:cached-B"}},
		{"A late, B soon; VK names C first", late, soon, []string{relayC, relayA}, []string{"0:C:seed", "1:B:cached-B"}},
	} {
		inFakeTime(t, c.name, func(t *testing.T) {
			cp := cookiePoolWithoutVK(t, cookieCacheOnClocks(t, []string{relayA, relayB}, map[string]time.Duration{relayA: c.a, relayB: c.b}), 2)
			logged := captureLog(t)
			cp.seedSlot(0, c.named[0], SeedCreds(c.named[0], futureUser("seed"), "pw", c.named))
			wantSeedSlots(t, cp, c.want...)
			if said, moved := strings.Count(logged(), " gives way to the one the seed displaced from slot 0"), c.want[1] == "1:A:cached-A"; (said == 1) != moved {
				t.Fatalf("the displaced credential's move was said %d time(s); it moved: %v", said, moved)
			}
			if n := seatedNow(cp); n != connsPerSlot {
				t.Fatalf("at the start the pool seats %d connections, want the ten of the free relay", n)
			}
			time.Sleep(11 * time.Second)
			if n := connsPerSlot + seatedNow(cp); n != 2*connsPerSlot {
				t.Fatalf("eleven seconds later %d connections are seated in all, want twenty — the short wait is over", n)
			}
		})
	}
	// The same in anonymous mode, where every credential is an identity of
	// its own: the one the seed displaces from slot 0, ten seconds from
	// usable, is kept in place of the one a hundred and sixty away.
	inFakeTime(t, "anonymous mode: the displaced credential takes the slot of a longer wait", func(t *testing.T) {
		path, _ := twoEntryFile(t, soon, late)
		cp := holdPool(t, 2, path, false)
		cp.seedSlot(0, relayA, SeedCreds(relayA, futureUser("seed"), "pw", nil))
		wantSeedSlots(t, cp, "0:A:seed", "1:A:slot-zero")
	})
	inFakeTime(t, "anonymous mode: a longer wait displaced beside a shorter one is dropped, as it was", func(t *testing.T) {
		path, _ := twoEntryFile(t, late, soon)
		cp := holdPool(t, 2, path, false)
		cp.seedSlot(0, relayA, SeedCreds(relayA, futureUser("seed"), "pw", nil))
		wantSeedSlots(t, cp, "0:A:seed", "1:A:slot-one")
	})
}

// The same through the pools production builds (the proxy's own and the csqtt
// bridge's; the real clock — ten seconds against a hundred and sixty leaves
// room for any part of a second): VK names the free relay FIRST, and the pool
// keeps it and the credential ten seconds from usable.
func TestAFullPoolLosesItsLongestWaitWhicheverRelayVKNamesFirst(t *testing.T) {
	cookieTestMode(t)
	for _, named := range [][]string{{relayC, relayA}, {relayA, relayC}} {
		t.Run("VK names "+seedRelayNames[named[0]]+" first", func(t *testing.T) {
			poolsOfConnections(t, 2*connsPerSlot, func(t *testing.T, build func(*testing.T, string, *TURNCreds) *credPool) {
				path := cookieCacheOnClocks(t, []string{relayA, relayB}, map[string]time.Duration{relayA: soon, relayB: late})
				cp := build(t, path, SeedCreds(named[0], futureUser("seed"), "pw", named))
				relays := map[string]bool{}
				for _, slot := range seedSlotsOf(t, cp) {
					relays[strings.Split(slot, ":")[1]] = true
				}
				if len(relays) != 2 || !relays["A"] || !relays["C"] {
					t.Fatalf("the pool dials %v, want A (ten seconds from usable) and C (free) — B, a hundred and sixty away, is the one to leave", seedSlotsOf(t, cp))
				}
			})
		})
	}
}

// …and nothing else leaves for it. The credential the seed displaces takes a
// slot only from one that waits LONGER than itself, that nobody holds or is
// refilling, in which it would dial its own relay — and only if the pool
// would hand it out at all.
func TestTheDisplacedCredentialTakesNoOtherSlot(t *testing.T) {
	const justUsed = time.Second // ten minutes less a second from usable
	for _, c := range []struct {
		name  string
		slots []string
		used  map[string]time.Duration
		seed  string // its one relay
		spoil func(cp *credPool)
		want  []string
	}{
		{"an equal wait stays: the displaced one is dropped, as it was", []string{relayA, relayB}, map[string]time.Duration{relayA: soon, relayB: soon}, relayC, nil,
			[]string{"0:C:seed", "1:B:cached-B"}},
		{"of two longer waits the LONGEST leaves", []string{relayA, relayB, relayE}, map[string]time.Duration{relayA: soon, relayB: 500 * time.Second, relayE: late}, relayC, nil,
			[]string{"0:C:seed", "1:B:cached-B", "2:A:cached-A"}},
		{"a seed that waits longer than everything stays out itself", []string{relayA, relayB}, map[string]time.Duration{relayA: soon, relayB: soon, relayE: justUsed}, relayE, nil,
			[]string{"0:A:cached-A", "1:B:cached-B"}},
		{"the seed waits as long as the longest: its slot is its own", []string{relayA, relayB}, map[string]time.Duration{relayA: soon, relayB: late, relayE: late}, relayE, nil,
			[]string{"0:E:seed", "1:A:cached-A"}},
		{"the displaced credential is itself too near its expiry", []string{relayA, relayB}, map[string]time.Duration{relayA: soon, relayB: late}, relayC,
			func(cp *credPool) {
				cp.pool[0].creds = &TURNCreds{Username: userExpiring(20*time.Minute, "cached-A"), Password: "p", Address: relayA, Addresses: []string{relayA}}
			},
			[]string{"0:C:seed", "1:B:cached-B"}},
		{"a refill is in flight for the slot that waits longer", []string{relayA, relayB}, map[string]time.Duration{relayA: soon, relayB: late}, relayC,
			func(cp *credPool) { cp.pool[1].fetching = true },
			[]string{"0:C:seed", "1:B:cached-B"}},
	} {
		inFakeTime(t, c.name, func(t *testing.T) {
			cp := cookiePoolWithoutVK(t, cookieCacheOnClocks(t, c.slots, c.used), len(c.slots))
			if c.spoil != nil {
				cp.mu.Lock()
				c.spoil(cp)
				cp.mu.Unlock()
			}
			cp.seedSlot(0, c.seed, SeedCreds(c.seed, futureUser("seed"), "pw", nil))
			wantSeedSlots(t, cp, c.want...)
		})
	}
	// Under a list a slot's relay is the list's word: a credential displaced
	// from a slot behind `$vkurls` does not go into a slot with a fixed entry,
	// however long that one waits — it takes the next longest that dials VK's.
	inFakeTime(t, "a slot the list gives another relay", func(t *testing.T) {
		cp := cookiePoolWithoutVK(t, cookieCacheOnClocks(t, nil, map[string]time.Duration{relayO: justUsed, relayA: soon, relayB: late}), 3)
		cp.setOverride(turnOverride{servers: []string{relayO, TURNServersVK}})
		cp.mu.Lock()
		for slot, on := range []string{relayO, relayA, relayB} { // slot 0 on the list's fixed entry, 1 and 2 on VK's own
			creds := &TURNCreds{Username: futureUser("cached-" + seedRelayNames[on]), Password: "p", Address: on, Addresses: []string{on}}
			if slot == 0 {
				creds.Address, creds.Addresses = relayF, []string{relayF} // what VK named; the list dials O
			}
			cp.placeLocked(slot, credPoolEntry{addr: creds.Address, addrs: cp.candidatesForSlot(slot, creds), creds: creds, ts: time.Now()})
		}
		cp.mu.Unlock()
		wantSeedSlots(t, cp, "0:O:cached-O", "1:A:cached-A", "2:B:cached-B")
		cp.seedSlot(1, relayC, SeedCreds(relayC, futureUser("seed"), "pw", nil))
		wantSeedSlots(t, cp, "0:O:cached-O", "1:C:seed", "2:A:cached-A")
	})
}

// seatedAt: the pool's seats at the start, eleven seconds on and a hundred and
// sixty-one seconds on — each count the connections seated in all by then.
func seatedAt(cp *credPool) [3]int {
	var n [3]int
	n[0] = seatedNow(cp)
	time.Sleep(11 * time.Second)
	n[1] = n[0] + seatedNow(cp)
	time.Sleep(150 * time.Second)
	n[2] = n[1] + seatedNow(cp)
	return n
}

// A credential that takes somebody's place must be one the pool can hand out
// WHEN ITS WAIT IS OVER — not merely now. A's credential has thirty minutes
// and five seconds left and ten seconds to wait: fit now, and inside the half
// hour the pool keeps clear of an expiry five seconds on. Displaced by the
// seed it took B's slot (a wait of 160 s, eight hours of life) and was never
// handed out: ten seats where the commit before had twenty.
// The seed names A too, with eight hours of its own: B's slot goes to the
// SEED's credential on A — the relay's clock is the relay's and stays.
func TestWhatTakesAPlaceMustBeGoodWhenItsWaitIsOver(t *testing.T) {
	aging := map[string]time.Duration{relayA: 30*time.Minute + 5*time.Second}
	clocks := map[string]time.Duration{relayA: soon, relayB: late}
	for _, c := range []struct {
		name     string
		named    []string
		seedLeft time.Duration
		aging    map[string]time.Duration
		want     []string
		seats    [3]int
	}{
		{"the displaced credential ages out; VK names C first", []string{relayC, relayA}, 8 * time.Hour, aging,
			[]string{"0:C:seed", "1:A:seed"}, [3]int{10, 20, 20}},
		{"the displaced credential ages out; VK names A first", []string{relayA, relayC}, 8 * time.Hour, aging,
			[]string{"0:A:seed", "1:C:seed"}, [3]int{10, 20, 20}},
		{"the displaced credential ages out and the seed does not name its relay: B stays", []string{relayC}, 8 * time.Hour, aging,
			[]string{"0:C:seed", "1:B:cached-B"}, [3]int{10, 10, 20}},
		{"the SEED ages out before the relay it would wait on is free: it takes no slot", []string{relayA}, 30*time.Minute + 5*time.Second, nil,
			[]string{"0:A:cached-A", "1:B:cached-B"}, [3]int{0, 10, 20}},
		{"the seed ages out before its FURTHER relay is free: that relay takes no slot", []string{relayC, relayA}, 30*time.Minute + 5*time.Second, aging,
			[]string{"0:C:seed", "1:B:cached-B"}, [3]int{10, 10, 20}},
	} {
		inFakeTime(t, c.name, func(t *testing.T) {
			cp := cookiePoolWithoutVK(t, cookieCacheOnClocks(t, []string{relayA, relayB}, clocks, c.aging), 2)
			cp.seedSlot(0, c.named[0], SeedCreds(c.named[0], userExpiring(c.seedLeft, "seed"), "pw", c.named))
			wantSeedSlots(t, cp, c.want...)
			if got := seatedAt(cp); got != c.seats {
				t.Fatalf("seated at the start, 11 s on and 161 s on: %v, want %v", got, c.seats)
			}
		})
	}
	// Anonymous mode: the credential that ages out is not kept in place of
	// one with eight hours and a longer wait.
	inFakeTime(t, "anonymous mode: the displaced credential ages out, the longer wait stays", func(t *testing.T) {
		path, _ := twoEntryFile(t, soon, late)
		var f map[string]any
		b, _ := os.ReadFile(path)
		if err := json.Unmarshal(b, &f); err != nil {
			t.Fatal(err)
		}
		f["creds"].([]any)[0].(map[string]any)["username"] = userExpiring(30*time.Minute+5*time.Second, "slot-zero")
		b, _ = json.Marshal(f)
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		cp := holdPool(t, 2, path, false)
		cp.seedSlot(0, relayA, SeedCreds(relayA, futureUser("seed"), "pw", nil))
		wantSeedSlots(t, cp, "0:A:seed", "1:A:slot-one")
	})
}

// …and what STANDS in a slot is asked the same question. B's credential has
// ten seconds to wait and will be inside the half hour kept clear of its
// expiry by then: it will never be handed out, and its «ten seconds» keep the
// slot from nobody —
//   - not from a relay of the seed's that is a hundred seconds away;
//   - not from the credential the seed displaces, a hundred and sixty away.
func TestWhatStandsInASlotIsAskedTheSameQuestion(t *testing.T) {
	aging := map[string]time.Duration{relayB: 30*time.Minute + 5*time.Second}
	away := 500 * time.Second // a hundred seconds from usable
	for _, c := range []struct {
		name   string
		clocks map[string]time.Duration
		named  []string
		aging  map[string]time.Duration
		want   []string
		seats  [3]int
	}{
		{"a relay of the seed's a hundred seconds away takes its slot", map[string]time.Duration{relayB: soon, relayC: away, relayE: away}, []string{relayC, relayE}, aging,
			[]string{"0:A:cached-A", "1:C:seed"}, [3]int{10, 10, 20}},
		{"the same slot with eight hours of life keeps its ten seconds", map[string]time.Duration{relayB: soon, relayC: away, relayE: away}, []string{relayC, relayE}, nil,
			[]string{"0:A:cached-A", "1:B:cached-B"}, [3]int{10, 20, 20}},
		{"the credential the seed displaces, a hundred and sixty away, takes its slot", map[string]time.Duration{relayA: late, relayB: soon}, []string{relayC}, aging,
			[]string{"0:C:seed", "1:A:cached-A"}, [3]int{10, 10, 20}},
		{"the same slot with eight hours of life keeps its ten seconds and the displaced one is dropped", map[string]time.Duration{relayA: late, relayB: soon}, []string{relayC}, nil,
			[]string{"0:C:seed", "1:B:cached-B"}, [3]int{10, 20, 20}},
	} {
		inFakeTime(t, c.name, func(t *testing.T) {
			cp := cookiePoolWithoutVK(t, cookieCacheOnClocks(t, []string{relayA, relayB}, c.clocks, c.aging), 2)
			cp.seedSlot(0, c.named[0], SeedCreds(c.named[0], futureUser("seed"), "pw", c.named))
			wantSeedSlots(t, cp, c.want...)
			if got := seatedAt(cp); got != c.seats {
				t.Fatalf("seated at the start, 11 s on and 161 s on: %v, want %v", got, c.seats)
			}
		})
	}
}

// One relay of the seed's that its credential cannot wait for is no reason to
// refuse the OTHERS. Both cached relays are a hundred and sixty seconds away
// and the seed's credential has ninety seconds of use left in it: no use for
// A, good for the free C at once. Refused whole on its first address, the
// seed left a start with no seat at all inside iOS's limit — with the free
// relay named second; named first, it gave ten.
func TestTheSeedIsRefusedByTheRelayNotWhole(t *testing.T) {
	for _, named := range [][]string{{relayA, relayC}, {relayC, relayA}} {
		inFakeTime(t, "VK names "+seedRelayNames[named[0]]+" first", func(t *testing.T) {
			cp := cookiePoolWithoutVK(t, cookieCacheOnClocks(t, []string{relayA, relayB}, map[string]time.Duration{relayA: late, relayB: late}), 2)
			cp.seedSlot(0, named[0], SeedCreds(named[0], userExpiring(31*time.Minute+30*time.Second, "seed"), "pw", named))
			wantSeedSlots(t, cp, "0:C:seed", "1:B:cached-B")
			if got, want := seatedAt(cp), [3]int{10, 10, 20}; got != want {
				t.Fatalf("seated at the start, 11 s on and 161 s on: %v, want %v", got, want)
			}
		})
	}
	inFakeTime(t, "an empty pool: the free relay gets a slot", func(t *testing.T) {
		cp := cookiePoolWithoutVK(t, cookieCacheOnClocks(t, nil, map[string]time.Duration{relayA: late}), 2)
		cp.seedSlot(0, relayA, SeedCreds(relayA, userExpiring(31*time.Minute+30*time.Second, "seed"), "pw", []string{relayA, relayC}))
		wantSeedSlots(t, cp, "0:C:seed")
	})
}

// The same start through the pools production builds (the real clock: ninety
// seconds of use against a wait of a hundred and sixty).
func TestTheSeedIsRefusedByTheRelayThroughTheProductionPools(t *testing.T) {
	cookieTestMode(t)
	poolsOfConnections(t, 2*connsPerSlot, func(t *testing.T, build func(*testing.T, string, *TURNCreds) *credPool) {
		path := cookieCacheOnClocks(t, []string{relayA, relayB}, map[string]time.Duration{relayA: late, relayB: late})
		cp := build(t, path, SeedCreds(relayA, userExpiring(31*time.Minute+30*time.Second, "seed"), "pw", []string{relayA, relayC}))
		if addr, _, _, err := cp.get(0, false); err != nil || addr != relayC {
			t.Fatalf("conn 0 is not seated on the free relay the seed names second (%v)", err)
		}
	})
}

// The line of a slot that changes hands says how far the relay it took is
// from free — «free now» only of one that is.
func TestTheLineOfAChangeOfHandsSaysWhenTheRelayIsUsable(t *testing.T) {
	for _, c := range []struct {
		name string
		ago  time.Duration
		said string
	}{{"a relay a hundred seconds away", 500 * time.Second, "usable in 1m40s"}, {"a free one", time.Hour, "free now"}} {
		inFakeTime(t, c.name, func(t *testing.T) {
			cp := cookiePoolWithoutVK(t, cookieCacheOnClocks(t, []string{relayA, relayB}, map[string]time.Duration{relayB: late, relayC: c.ago}), 2)
			logged := captureLog(t)
			cp.seedSlot(0, relayC, SeedCreds(relayC, futureUser("seed"), "pw", nil)) // slot 0 is good: the seed goes beside it
			wantSeedSlots(t, cp, "0:A:cached-A", "1:C:seed")
			var line string
			for _, l := range strings.Split(logged(), "\n") {
				if strings.Contains(l, "credpool: slot 1: the credential waiting 2m40s more ") {
					line = l
				}
			}
			if free := strings.Contains(line, "free now"); !strings.Contains(line, c.said) || free != (c.said == "free now") {
				t.Fatalf("the change of hands is not said with «%s» (said at all: %v; «free now»: %v)", c.said, line != "", free)
			}
		})
	}
}

// THE RULE, whole: behind a seed the pool holds the best credentials there
// are — of every relay anybody named, the ones that can be handed out
// soonest — whatever the slots' numbers, the order of VK's answer, and which
// of the seed's relays came first. Every case of a small pool and a seed is
// built and compared with that choice made by brute force. (Six reviews in a
// row each found one more case by hand.)
func TestThePoolBehindASeedIsTheBestThereIs(t *testing.T) {
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	const never = neverUsable
	lives := []time.Duration{8 * time.Hour, 30*time.Minute + 50*time.Second} // for ever, as these waits go — or fifty seconds of use
	waits := []time.Duration{0, 10 * time.Second, 100 * time.Second, 300 * time.Second}
	ready := func(wait, life time.Duration) time.Duration { // time to the first hand-out
		if life-wait <= credExpiryBuffer {
			return never
		}
		return wait
	}
	best := func(size int, all []time.Duration) []time.Duration {
		all = append([]time.Duration(nil), all...)
		for len(all) < size {
			all = append(all, never)
		}
		slices.Sort(all)
		return all[:size]
	}
	holds := func(cp *credPool) []time.Duration {
		cp.mu.Lock()
		defer cp.mu.Unlock()
		var all []time.Duration
		for i := range cp.pool {
			if cp.pool[i].creds != nil {
				_, w := cp.slotWaitLocked(i, time.Now())
				all = append(all, max(0, w))
			}
		}
		return best(cp.size, all)
	}
	cases, bad := 0, 0
	summary := func(t *testing.T) {
		if t.Logf("%d cases, %d not the best", cases, bad); bad > 5 {
			t.Errorf("…%d of %d cases in all", bad, cases)
		}
		cases, bad = 0, 0
	}
	check := func(t *testing.T, cp *credPool, want []time.Duration, what string, args ...any) {
		cases++
		if got := holds(cp); !slices.Equal(got, want) {
			if bad++; bad <= 5 {
				t.Errorf("%s: the pool's slots can be handed out in %v, the best there is: %v", fmt.Sprintf(what, args...), got, want)
			}
		}
	}

	t.Run("cookie mode", func(t *testing.T) {
		defer summary(t)
		cookieTestMode(t)
		relays := []string{relayA, relayB, relayC, relayE}
		var answers [][]string // every order of one, two and three of the four relays
		for _, x := range relays {
			answers = append(answers, []string{x})
			for _, y := range relays {
				if y == x {
					continue
				}
				answers = append(answers, []string{x, y})
				for _, z := range relays {
					if z != x && z != y {
						answers = append(answers, []string{x, y, z})
					}
				}
			}
		}
		names := func(of []string) (n []string) {
			for _, r := range of {
				n = append(n, seedRelayNames[r])
			}
			return n
		}
		for _, pool := range []struct{ size, cached int }{{2, 2}, {2, 1}, {2, 0}, {3, 3}, {3, 2}} { // full ones, and with slots still empty
			synctest.Test(t, func(t *testing.T) {
				for n := range len(waits) * len(waits) * len(waits) * len(waits) {
					wait := map[string]time.Duration{}
					for i, m := 0, n; i < len(relays); i, m = i+1, m/len(waits) {
						wait[relays[i]] = waits[m%len(waits)]
					}
					for k := range 1 << (pool.cached + 1) {
						life := func(bit int) time.Duration { return lives[k>>bit&1] }
						lifeSeed := life(pool.cached)
						for _, named := range answers {
							cp := newCredPool(context.Background(), pool.size, time.Minute, "", nil)
							soonest := map[string]time.Duration{} // a relay is worth its best credential: one slot a relay
							cp.mu.Lock()
							for r, w := range wait {
								if w > 0 {
									cp.relayUsedAt[r] = time.Now().Add(w - credSaturationCooldown)
								}
							}
							for slot, r := range relays[:pool.cached] {
								c := &TURNCreds{Username: userExpiring(life(slot), "cached"), Password: "p", Address: r, Addresses: []string{r}}
								cp.placeLocked(slot, credPoolEntry{addr: r, addrs: cp.candidatesForSlot(slot, c), creds: c, ts: time.Now()})
								soonest[r] = ready(wait[r], life(slot))
							}
							cp.mu.Unlock()
							cp.seedSlot(0, named[0], SeedCreds(named[0], userExpiring(lifeSeed, "seed"), "p", named))
							for _, r := range named {
								w := ready(wait[r], lifeSeed)
								if old, ok := soonest[r]; !ok || w < old {
									soonest[r] = w
								}
							}
							check(t, cp, best(pool.size, slices.Collect(maps.Values(soonest))), "%d slots, %d cached; waits A %v B %v C %v E %v; lives by bit %b; VK names %v",
								pool.size, pool.cached, wait[relayA], wait[relayB], wait[relayC], wait[relayE], k, names(named))
						}
					}
				}
			})
		}
	})
	t.Run("anonymous mode", func(t *testing.T) {
		defer summary(t)
		synctest.Test(t, func(t *testing.T) {
			for _, w0 := range waits {
				for _, w1 := range waits {
					for _, ws := range waits { // the seed's own wait: its twin's, from beyond the pool
						for k := range 24 {
							cached := k / 8 // none, slot 0 alone, both
							cp := newCredPool(context.Background(), 2, time.Minute, "", nil)
							entry := func(w, life time.Duration, tag string) credPoolEntry {
								c := &TURNCreds{Username: userExpiring(life, tag), Password: "p", Address: relayA, Addresses: []string{relayA}}
								e := credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: c, ts: time.Now()}
								if w > 0 {
									e.relayHist = relayHist{lastUsedAt: time.Now().Add(w - credSaturationCooldown), availableAt: time.Now().Add(w)}
								}
								return e
							}
							l0, l1, ls := lives[k&1], lives[k>>1&1], lives[k>>2&1]
							twin := entry(ws, ls, "seed")
							cp.mu.Lock()
							all := []time.Duration{ready(w0, l0), ready(w1, l1)}[:cached]
							for slot, e := range []credPoolEntry{entry(w0, l0, "zero"), entry(w1, l1, "one")}[:cached] {
								cp.placeLocked(slot, e)
							}
							cp.beyond = []credPoolEntry{twin}
							cp.mu.Unlock()
							cp.seedSlot(0, relayA, SeedCreds(relayA, twin.creds.Username, "p", nil))
							if cached == 0 || w0 > 0 { // slot 0 can be handed out now: the seed is ignored, as it always was in this mode
								all = append(all, ready(ws, ls))
							}
							check(t, cp, best(2, all), "%d cached; slot 0 waits %v (life %v), slot 1 %v (%v), the seed %v (%v)", cached, w0, l0, w1, l1, ws, ls)
						}
					}
				}
			}
		})
	})
}

// The same at the seed's own door in anonymous mode, where the seed's wait is
// its twin's — here a twin the smaller pool gave no slot (Connections lowered):
// ten seconds to wait, thirty minutes and five seconds of life. Placed, it
// took slot 0 from a credential with eight hours and was never handed out.
func TestAnAnonymousSeedThatAgesOutBeforeItsWaitIsOverTakesNoSlot(t *testing.T) {
	inFakeTime(t, "the seed's twin lies beyond the pool", func(t *testing.T) {
		now := time.Now()
		seed := userExpiring(30*time.Minute+5*time.Second, "beyond")
		entry := func(slot int, user string, ago time.Duration) map[string]any {
			used := now.Add(-ago).Unix()
			return map[string]any{"slot": slot, "address": relayA, "addresses": []string{relayA}, "username": user, "password": "p",
				"last_used_at": used, "used_on": map[string]int64{relayA: used}}
		}
		f := map[string]any{"version": credCacheVersion, "saved_at": now.Unix(), "mode": credCacheModeAnon,
			"creds": []any{entry(0, futureUser("slot-zero"), late), entry(1, futureUser("slot-one"), late), entry(2, seed, soon)}}
		b, _ := json.Marshal(f)
		path := filepath.Join(t.TempDir(), "creds-pool.json")
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		cp := holdPool(t, 2, path, false)
		wantSeedSlots(t, cp, "0:A:slot-zero", "1:A:slot-one")
		cp.seedSlot(0, relayA, SeedCreds(relayA, seed, "p", nil))
		wantSeedSlots(t, cp, "0:A:slot-zero", "1:A:slot-one")
	})
}

// Of the relays the seed came with, a slot takes the one usable SOONEST — not
// the one VK happened to name first: E a hundred seconds from usable, F free,
// and one slot to give (its credential a hundred and sixty away).
func TestASlotTakesTheSeedsRelayThatIsUsableSoonest(t *testing.T) {
	clocks := map[string]time.Duration{relayA: late, relayB: 300 * time.Second, relayE: 500 * time.Second}
	for _, named := range [][]string{{relayC, relayE, relayF}, {relayC, relayF, relayE}} {
		inFakeTime(t, "VK names "+seedRelayNames[named[1]]+" before "+seedRelayNames[named[2]], func(t *testing.T) {
			cp := cookiePoolWithoutVK(t, cookieCacheOnClocks(t, []string{relayA, relayB}, clocks), 2)
			cp.seedSlot(0, relayC, SeedCreds(relayC, futureUser("seed"), "pw", named))
			wantSeedSlots(t, cp, "0:C:seed", "1:F:seed")
		})
	}
	// …and a relay that waits is taken too, when it waits LESS than the slot.
	inFakeTime(t, "a relay a hundred seconds away takes a slot a hundred and sixty away", func(t *testing.T) {
		cp := cookiePoolWithoutVK(t, cookieCacheOnClocks(t, []string{relayA, relayB}, clocks), 2)
		cp.seedSlot(0, relayC, SeedCreds(relayC, futureUser("seed"), "pw", []string{relayC, relayE}))
		wantSeedSlots(t, cp, "0:C:seed", "1:E:seed")
	})
}

// A warm cache: slot 0 holds a fresh credential and the seed is ignored — the
// relays it names that nobody dials still get a slot each, and it is saved.
func TestAnIgnoredCookieSeedStillFillsTheRelaysNobodyDials(t *testing.T) {
	disk := func(slot int, relay, tag string) credCacheEntry {
		return credCacheEntry{Slot: slot, Address: relay, Addresses: []string{relay}, Username: futureUser(tag), Password: "p"}
	}
	for _, c := range []struct {
		name   string
		disk   []credCacheEntry
		want   []string
		placed bool
	}{
		{"the cache holds the first relay alone", []credCacheEntry{disk(0, relayA, "disk-A")}, []string{"0:A:disk-A", "1:B:seed"}, true},
		{"the cache holds both: nothing of the seed is placed", []credCacheEntry{disk(0, relayA, "disk-A"), disk(1, relayB, "disk-B")}, []string{"0:A:disk-A", "1:B:disk-B"}, false},
		{"the cache's slot 0 is on a third relay: both of the seed's get a slot", []credCacheEntry{disk(0, relayE, "disk-E")}, []string{"0:E:disk-E", "1:A:seed", "2:B:seed"}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := writeCookieCache(t, t.TempDir(), c.disk...)
			cp, mints, _ := cookieSeedPool(t, path, 4)
			wake := cp.slotAvailableChannel()
			logged := captureLog(t)
			cp.seedSlot(0, relayA, SeedCreds(relayA, futureUser("seed"), "pw", []string{relayA, relayB}))
			wantSeedSlots(t, cp, c.want...)
			if n := mints.Load(); n != 0 {
				t.Fatalf("%d credential(s) minted", n)
			}
			seeds := 0
			for _, w := range c.want {
				if strings.HasSuffix(w, ":seed") {
					seeds++
				}
			}
			if n := strings.Count(logged(), " takes the seed's credential on relay "); n != seeds {
				t.Fatalf("%d placement line(s) for %d slot(s) of the seed", n, seeds)
			}
			// A slot that became ready wakes the parked connections; nothing
			// placed, nobody woken.
			woken := false
			select {
			case <-wake:
				woken = true
			default:
			}
			if woken != c.placed {
				t.Fatalf("the parked connections woken: %v, want %v", woken, c.placed)
			}
			again, _, _ := relayPoolN(t, path, 4, relayC)
			wantSeedSlots(t, again, c.want...)
		})
	}
}

// The next start. The seed's slots are saved and come back as they were; a
// new probe's seed finds both relays dialled and adds nothing; and a CACHED
// seed that is one of them — the same credential, another relay — takes slot 0
// and wipes neither sibling: one username in several slots is as many quotas
// in cookie mode, never a duplicate.
func TestTheSeedsSlotsSurviveTheNextStart(t *testing.T) {
	path := t.TempDir() + "/creds-pool.json"
	first, _, _ := cookieSeedPool(t, path, 4)
	user := futureUser("seed")
	first.seedSlot(0, relayA, SeedCreds(relayA, user, "pw", []string{relayA, relayB, relayE}))
	wantSeedSlots(t, first, "0:A:seed", "1:B:seed", "2:E:seed")

	t.Run("a new probe's seed adds nothing", func(t *testing.T) {
		cp, mints, _ := relayPoolN(t, path, 4, relayC)
		wantSeedSlots(t, cp, "0:A:seed", "1:B:seed", "2:E:seed")
		cp.seedSlot(0, relayA, SeedCreds(relayA, futureUser("probe-2"), "pw", []string{relayA, relayB, relayE}))
		wantSeedSlots(t, cp, "0:A:seed", "1:B:seed", "2:E:seed")
		if n := mints.Load(); n != 0 {
			t.Fatalf("%d credential(s) minted", n)
		}
	})
	t.Run("a cached seed that is slot 0's own credential replaces it in place", func(t *testing.T) {
		cp, _, _ := relayPoolN(t, path, 4, relayC)
		cp.mu.Lock()
		cp.relayUsedAt[relayA] = time.Now().Add(-time.Minute)
		cp.applyRelayQuarantineLocked(0)
		cp.mu.Unlock()
		logged := captureLog(t)
		cp.seedSlot(0, relayA, SeedCreds(relayA, user, "pw", nil))
		wantSeedSlots(t, cp, "0:A:seed", "1:B:seed", "2:E:seed")
		if strings.Contains(logged(), "under another identity") {
			t.Fatal("the slot's own credential, seeded again, was counted as a twin on its relay")
		}
	})
	t.Run("a cached seed that is the sibling on the other relay keeps both relays", func(t *testing.T) {
		cp, mints, _ := relayPoolN(t, path, 4, relayC)
		// The first relay's clock runs (the previous session's seats): slot 0
		// is pending, so the seed is not ignored.
		cp.mu.Lock()
		cp.relayUsedAt[relayA] = time.Now().Add(-time.Minute)
		cp.applyRelayQuarantineLocked(0)
		pending := cp.pendingLocked(0)
		cp.mu.Unlock()
		if !pending {
			t.Fatal("fixture: slot 0 is not pending")
		}
		cp.seedSlot(0, relayB, SeedCreds(relayB, user, "pw", nil))
		wantSeedSlots(t, cp, "0:B:seed", "1:A:seed", "2:E:seed")
		if n := mints.Load(); n != 0 {
			t.Fatalf("%d credential(s) minted", n)
		}
	})
}

// Under a TURN override list the relay each slot dials is the list's word, as
// for every credential: its free entry for a fixed slot, VK's own relay for a
// slot behind `$vkurls`, nothing beyond the list.
func TestTheSeedsSlotsFollowTheOverrideList(t *testing.T) {
	two := []string{relayA, relayB}
	for _, c := range []struct {
		name  string
		list  []string
		named []string
		want  []string
	}{
		{"two fixed entries: a slot on each", []string{relayO, relayE}, two, []string{"0:O:seed", "1:E:seed"}},
		{"two fixed entries and a seed with ONE relay: the list's entries still", []string{relayO, relayE}, nil, []string{"0:O:seed", "1:E:seed"}},
		{"one fixed entry: nothing beyond the list", []string{relayO}, two, []string{"0:O:seed"}},
		{"a fixed entry, then VK's own: VK's relays behind it", []string{relayO, TURNServersVK}, two, []string{"0:O:seed", "1:A:seed", "2:B:seed"}},
		{"a fixed entry that is one of VK's: that relay once", []string{relayA, TURNServersVK}, two, []string{"0:A:seed", "1:B:seed"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			cp, mints, _ := cookieSeedPool(t, "", 4)
			cp.setOverride(turnOverride{servers: c.list})
			logged := captureLog(t)
			cp.seedSlot(0, relayA, SeedCreds(relayA, futureUser("seed"), "pw", c.named))
			wantSeedSlots(t, cp, c.want...)
			said := logged()
			if n := mints.Load(); n != 0 {
				t.Fatalf("%d credential(s) minted", n)
			}
			// The minter's reservations follow the placement (syncMinterLocked):
			// a relay the seed's slot dials is not minted for another slot.
			assigned := cookieAssigned()
			for _, w := range c.want {
				var slot int
				var relay, tag string
				if _, err := fmt.Sscanf(strings.ReplaceAll(w, ":", " "), "%d %s %s", &slot, &relay, &tag); err != nil {
					t.Fatal(err)
				}
				if got := seedRelayNames[assigned[slot]]; got != relay {
					t.Fatalf("the minter's reservation for slot %d is %q, want %s", slot, got, relay)
				}
				// The line names the relay the slot DIALS — the list's, not VK's.
				if line := fmt.Sprintf("credpool: slot %d takes the seed's credential on relay %s ", slot, assigned[slot]); slot > 0 && strings.Count(said, line) != 1 {
					t.Fatalf("slot %d's placement on relay %s is written %d time(s), want once", slot, relay, strings.Count(said, line))
				}
			}
		})
	}
}

// The probe. In cookie mode it is cookieCredForSlot's slot 0 — a mint cut to
// one relay — so its answer named one relay and the app's seed carried one.
// It names every relay of the call the credential came from, the credential's
// own first, and no other call's.
func TestTheCookieProbeNamesEveryRelayOfItsCall(t *testing.T) {
	links := []string{"https://vk.ru/call/join/abcdef", "https://vk.ru/call/join/ghijkl"}
	cookieTestMode(t, links...)
	cookieMu.Lock()
	cookieCache[cookieLinkID(links[0])] = &cookieCachedCred{creds: &TURNCreds{Username: futureUser("link1"), Password: "p1", Address: relayA, Addresses: []string{relayA, relayB}}}
	cookieCache[cookieLinkID(links[1])] = &cookieCachedCred{creds: &TURNCreds{Username: futureUser("link2"), Password: "p2", Address: relayE, Addresses: []string{relayE, relayF}}}
	cookieMu.Unlock()

	slot0, err := cookieCredForSlot(context.Background(), 0, nil, nil, nil, nil)
	if err != nil || !reflect.DeepEqual(slot0.Addresses, []string{relayA}) {
		t.Fatalf("fixture: the slot's own credential names %d relay(s) (%v), want its one", len(slot0.Addresses), err)
	}
	for name, probe := range map[string]func() (*TURNCreds, error){
		"cookieSeedCred": func() (*TURNCreds, error) { return cookieSeedCred(context.Background()) },
		"GetVKCreds":     func() (*TURNCreds, error) { return GetVKCreds("abcdef", nil, "", "", 0, 0, "", "") },
	} {
		for i := 0; i < 20; i++ { // a map is walked in any order: the other call's list must never win
			creds, err := probe()
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if creds.Address != relayA || !strings.HasSuffix(creds.Username, ":link1") || creds.Password != "p1" {
				t.Fatalf("%s: the credential is not slot 0's (address %s)", name, seedRelayNames[creds.Address])
			}
			var got []string
			for _, a := range creds.Addresses {
				got = append(got, seedRelayNames[a])
			}
			if !reflect.DeepEqual(got, []string{"A", "B"}) {
				t.Fatalf("%s: the probe names relays %v, want [A B] — the call's own, its relay first", name, got)
			}
		}
	}
	// The credential's own relay first, whatever the mint's order.
	cookieTestMode(t, links[0])
	cookieMu.Lock()
	cookieCache[cookieLinkID(links[0])] = &cookieCachedCred{creds: &TURNCreds{Username: futureUser("link1"), Password: "p1", Address: relayA, Addresses: []string{relayA, relayB}}}
	cookieMu.Unlock()
	cookieNoteSlotRelay(0, relayB) // slot 0 was given the call's SECOND relay
	creds, err := cookieSeedCred(context.Background())
	if err != nil || creds.Address != relayB || !reflect.DeepEqual(creds.Addresses, []string{relayB, relayA}) {
		t.Fatalf("with slot 0 on the call's second relay the probe answers address %s and %d relay(s) (%v) — want that relay first, then the other", seedRelayNames[creds.Address], len(creds.Addresses), err)
	}
}

// The wiring: seedSlot asks for the siblings on BOTH of its ways out — the
// seed placed, and the seed left beside its slot (besideTheSlot: the slot can
// be handed out now; the seed is unfit for it; the seed would wait longest) —
// under the pool's lock, and the placed branch asks behind its dedup passes
// and the relocation.
func TestSeedSlotAsksForTheSiblingsOnBothWaysOut(t *testing.T) {
	body := goFuncBody(t, "creds.go", "func (cp *credPool) seedSlot(")
	if n := strings.Count(body, "cp.seedSiblingsLocked(creds)"); n != 2 {
		t.Fatalf("seedSlot asks for the seed's siblings %d time(s), want 2 (ignored, placed)", n)
	}
	if n := strings.Count(body, "besideTheSlot(func() {"); n != 3 {
		t.Fatalf("seedSlot leaves the seed beside its slot in %d place(s), want 3", n)
	}
	at := 0
	for _, want := range []string{
		"besideTheSlot := func(",
		"siblings := cp.seedSiblingsLocked(creds)",
		"cp.mu.Unlock()",
		"cp.isFreshLocked(slot) {",
		"besideTheSlot(func() {",
		"twin := cp.cookieRelayTwinLocked(slot, creds)",
		"cp.placeLocked(i, *displaced)",
		"siblings := cp.seedSiblingsLocked(creds)",
		"cp.mu.Unlock()",
		"cp.seedSiblingsPlaced(siblings)",
		"cp.saveToDisk()",
	} {
		i := strings.Index(body[at:], want)
		if i < 0 {
			t.Fatalf("seedSlot: %q is missing, or out of its order", want)
		}
		at += i + len(want)
	}
}
