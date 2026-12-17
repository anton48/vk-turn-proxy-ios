package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// The ask of the relay behind a cache file's stamp (fileask.go). The tests run
// on a fake clock (testing/synctest): stamps are whole seconds, and a pool over
// a TCP relay leg waits minutes on them.

// askFile is a cache file written as JSON text: slot s holds a credential of
// its own on relays[s], last used `age` ago. leg "" leaves the field out;
// refused names relays whose refusal (cookie mode) is that old.
type askFile struct {
	mode    string
	leg     string
	age     time.Duration
	relays  []string
	refused map[string]time.Duration
	star    bool          // anonymous mode: the history stands under "*" (the relay is not known)
	legacy  bool          // anonymous mode: no used_on at all, last_used_at alone
	life    time.Duration // the credentials' life from now (0: eight hours)
}

func (f askFile) user(slot int) string {
	life := f.life
	if life == 0 {
		life = 8 * time.Hour
	}
	return fmt.Sprintf("%d:file-%d", time.Now().Add(life).Unix(), slot)
}

func (f askFile) write(t *testing.T) string {
	t.Helper()
	return f.writeTo(t, filepath.Join(t.TempDir(), "creds-pool.json"))
}

func (f askFile) writeTo(t *testing.T, path string) string {
	t.Helper()
	used := time.Now().Add(-f.age).Unix()
	usedAt := map[string]int64{}
	creds := []any{}
	for s, r := range f.relays {
		e := map[string]any{"slot": s, "address": r, "addresses": []string{r}, "username": f.user(s), "password": "p", "last_used_at": used}
		switch {
		case f.mode == credCacheModeCookie:
			usedAt[r] = used
		case f.star:
			e["used_on"] = map[string]int64{"*": used}
		case !f.legacy:
			e["used_on"] = map[string]int64{r: used}
		}
		creds = append(creds, e)
	}
	doc := map[string]any{"version": credCacheVersion, "saved_at": used, "mode": f.mode, "creds": creds}
	if f.mode == credCacheModeCookie {
		doc["relay_used_at"] = usedAt
	}
	if f.leg != "" {
		doc["relay_leg"] = f.leg
	}
	if len(f.refused) > 0 {
		m := map[string]int64{}
		for r, age := range f.refused {
			m[r] = time.Now().Add(-age).Unix()
		}
		doc["relay_refused_at"] = m
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// startPool: the pool a start makes on a cache file, its minter down.
func startPool(t *testing.T, size int, path string, tcp bool) *credPool {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	down := func(bool, int) (string, *TURNCreds, error) { return "", nil, errors.New("the minter is down") }
	cp := newCredPool(ctx, size, 2*time.Minute, path, down, withControlTCP(tcp))
	t.Cleanup(func() { cancel(); <-cp.saverDone })
	return cp
}

// askModes runs f in both modes of the pool, each on a fake clock.
func askModes(t *testing.T, f func(t *testing.T, mode string)) {
	for _, mode := range []string{credCacheModeCookie, credCacheModeAnon} {
		inFakeTime(t, mode, func(t *testing.T) {
			if mode == credCacheModeCookie {
				cookieTestMode(t)
			}
			f(t, mode)
		})
	}
}

// asked reports the relay connIdx is handed ("" for a park) and its lease.
func asked(cp *credPool, connIdx int) (string, askLease, uint64) {
	addr, creds, slot, hand, err := cp.handOut(connIdx, false)
	if err != nil {
		return "", askLease{}, 0
	}
	return addr, askLease{slot, creds, addr}, hand
}

// A start on a cache whose every slot waits on the file's stamp: the first
// connection is handed one seat as an ask of the relay, not parked for the rest
// of the 190 s — and behind each acceptance the next. One out at a time for the
// seats of one identity on one relay; the file's clock stands throughout.
func TestAStartOnAWaitingCacheAsksTheRelay(t *testing.T) {
	askModes(t, func(t *testing.T, mode string) {
		cp := startPool(t, 2, askFile{mode: mode, leg: "tcp", age: 40 * time.Second, relays: []string{relayA, relayB}}.write(t), true)
		onto := map[string]int{}
		for seat := 0; seat < connsPerSlot; seat++ {
			a, la, ha := asked(cp, 2*seat)
			b, lb, hb := asked(cp, 2*seat+1)
			if a == "" || b == "" || a == b {
				t.Fatalf("seat %d: two connections were handed %q and %q, want one ask on each relay", seat+1, label(a), label(b))
			}
			if c, _, _ := asked(cp, 99); c != "" {
				t.Fatalf("seat %d: a third connection was handed %s beside an ask that is out on each relay", seat+1, label(c))
			}
			for _, x := range []struct {
				l askLease
				h uint64
			}{{la, ha}, {lb, hb}} {
				woke := cp.slotAvailableChannel()
				cp.noteAllocatedAt(x.l.slot, x.l.creds, x.l.addr, time.Now(), x.h)
				if !isClosed(woke) {
					t.Fatalf("seat %d on %s accepted, and the parked were not woken", seat+1, label(x.l.addr))
				}
				onto[x.l.addr]++
			}
		}
		if onto[relayA] != connsPerSlot || onto[relayB] != connsPerSlot {
			t.Fatalf("seated %d on A and %d on B, want ten on each", onto[relayA], onto[relayB])
		}
		if c, _, _ := asked(cp, 99); c != "" {
			t.Fatalf("an eleventh seat was handed on %s", label(c))
		}
		if left := stampLeft(cp); !near(left, 150*time.Second) {
			t.Fatalf("the file's clock has %v left, want it to stand (150 s)", left)
		}
	})
}

// The ask the bootstrap makes: conn 0 runs alone and asks what a hand-out would
// come to before it dials (lookForWaiterOn).
func TestTheWaitersLookSeesTheAskBehindAFilesStamp(t *testing.T) {
	askModes(t, func(t *testing.T, mode string) {
		cp := startPool(t, 2, askFile{mode: mode, leg: "tcp", age: 40 * time.Second, relays: []string{relayA, relayB}}.write(t), true)
		if on, _ := cp.lookForWaiterOn(0); on == "" {
			t.Fatal("the waiter is told of no seat, with an ask due")
		}
		if on, _, _ := asked(cp, 0); on == "" {
			t.Fatal("…and the look took the ask's claim")
		}
	})
}

// A refused ask is no saturation: nothing is benched for minutes, no cooldown
// is recorded, the breaker does not hear of it, and the same seats are asked
// for again at the next point — points measured from the START, not from a
// stamp that may be minutes old.
func TestARefusedAskBehindAFilesStampWaitsForTheNextPoint(t *testing.T) {
	for _, age := range []time.Duration{10 * time.Second, 70 * time.Second} {
		askModes(t, func(t *testing.T, mode string) {
			t.Logf("the stamp is %v old", age)
			cp := startPool(t, 1, askFile{mode: mode, leg: "tcp", age: age, relays: []string{relayA}}.write(t), true)
			start := time.Now()
			for _, at := range []time.Duration{0, 10 * time.Second, 20 * time.Second, 30 * time.Second, 45 * time.Second, 60 * time.Second, 80 * time.Second, 100 * time.Second, 120 * time.Second, 140 * time.Second, 160 * time.Second} {
				if at >= 190*time.Second-age {
					break // the file's clock is out: ordinary hand-outs
				}
				if at > 0 {
					time.Sleep(time.Until(start.Add(at - time.Second)))
					if a, _, _ := asked(cp, 0); a != "" {
						t.Fatalf("%v behind the start: asked %s before the point", time.Since(start), label(a))
					}
					time.Sleep(time.Until(start.Add(at + 10*time.Millisecond)))
				}
				a, l, h := asked(cp, 0)
				if a != relayA {
					t.Fatalf("%v behind the start: handed %q, want an ask of A", time.Since(start), label(a))
				}
				left := cp.markSaturatedAt(l.slot, l.creds, l.addr, time.Now(), h)
				cp.release(l.slot, l.creds, l.addr)
				if want := 190*time.Second - age - time.Since(start); left > want+2*time.Second {
					t.Fatalf("%v behind the start: a refused ask benches for %v, want no more than the %v the file's clock has left", time.Since(start), left, want)
				}
			}
			cp.mu.Lock()
			defer cp.mu.Unlock()
			if len(cp.quotaUntil) != 0 || len(cp.relayRefusedAt) != 0 {
				t.Fatalf("a refused ask was recorded as saturation: %d cooldowns, %d refusals", len(cp.quotaUntil), len(cp.relayRefusedAt))
			}
		})
	}
}

// Behind the file's clock the seats are ordinary hand-outs — and a 486 on them
// is still "not let go yet" for the same margin a path change's window has
// behind its hold; past that it is saturation again.
func TestA486BehindAFilesClockIsNotSaturationInsideTheWindow(t *testing.T) {
	for _, c := range []struct {
		age   time.Duration
		saved bool // the refusal is saturation
	}{{195 * time.Second, false}, {235 * time.Second, false}, {245 * time.Second, true}} {
		askModes(t, func(t *testing.T, mode string) {
			cp := startPool(t, 1, askFile{mode: mode, leg: "tcp", age: c.age, relays: []string{relayA}}.write(t), true)
			a, l, h := asked(cp, 0)
			if a != relayA {
				t.Fatalf("a stamp %v old bars the seats still", c.age)
			}
			left := cp.markSaturatedAt(l.slot, l.creds, l.addr, time.Now(), h)
			if got := left > time.Minute; got != c.saved {
				t.Fatalf("a 486 on a stamp %v old benches for %v: saturation=%v, want %v", c.age, left, got, c.saved)
			}
		})
	}
}

// Where a file's stamp leaves nothing to ask: a file of another leg or of none
// (its ten minutes are UDP's truth), a pool over UDP, a refusal the file tells
// of (the account's quota, not the relay's TCP), a credential too near its end,
// a hand-out for no session.
func TestWhereNoAskIsMadeBehindAFilesStamp(t *testing.T) {
	two := []string{relayA}
	for _, c := range []struct {
		name    string
		f       askFile
		tcp     bool
		conn    int
		only    string // the one mode it exists in
		nothing bool   // …and the file leaves no state at all
	}{
		{name: "written over UDP", f: askFile{leg: "udp", age: 40 * time.Second, relays: two}, tcp: true, nothing: true},
		{name: "a file that names no leg", f: askFile{age: 40 * time.Second, relays: two}, tcp: true, nothing: true},
		{name: "read over UDP", f: askFile{leg: "tcp", age: 40 * time.Second, relays: two}, nothing: true},
		{name: "a refusal in the file", f: askFile{leg: "tcp", age: 40 * time.Second, relays: two, refused: map[string]time.Duration{relayA: 45 * time.Second}}, tcp: true, only: credCacheModeCookie},
		{name: "a credential inside its last half hour", f: askFile{leg: "tcp", age: 40 * time.Second, relays: two, life: 30*time.Minute + 5*time.Second}, tcp: true},
		{name: "a hand-out for no session", f: askFile{leg: "tcp", age: 40 * time.Second, relays: two}, tcp: true, conn: -1},
	} {
		t.Run(c.name, func(t *testing.T) {
			askModes(t, func(t *testing.T, mode string) {
				if c.only != "" && mode != c.only {
					return
				}
				f := c.f
				f.mode = mode
				cp := startPool(t, 1, f.write(t), c.tcp)
				if c.nothing {
					cp.mu.Lock()
					left, window := len(cp.pathAsks), len(cp.relayAssumedUntil)
					if cp.histLocked(0, relayA).assumedUntil.After(time.Now()) {
						window++
					}
					cp.mu.Unlock()
					if left != 0 || window != 0 {
						t.Fatalf("such a file leaves %d asks and %d windows, want none: the parked would be woken for them", left, window)
					}
				}
				if c.f.life != 0 {
					time.Sleep(10 * time.Second) // loaded with a few seconds to spare, past them now
				}
				for i := 0; i < 12; i++ {
					if a, _, err := func() (string, *TURNCreds, error) { a, cr, _, e := cp.get(c.conn, false); return a, cr, e }(); err == nil {
						t.Fatalf("%v behind the start %s was asked", time.Duration(i)*10*time.Second, label(a))
					}
					time.Sleep(10 * time.Second)
				}
			})
		})
	}
}

// A stop and a start within the same seconds: the relay keeps a deallocated
// seat for one second, and the file's stamp is a whole second that may lie
// almost one before the moment it names. The first ask waits that out — and
// the parked connection is WOKEN for it.
func TestTheFirstAskBehindAYoungStampWaitsOutTheRelaysSecond(t *testing.T) {
	askModes(t, func(t *testing.T, mode string) {
		time.Sleep(900 * time.Millisecond) // the stamp is cut to its second: 0.9 s before the stop
		stop := time.Now()
		cp := startPool(t, 1, askFile{mode: mode, leg: "tcp", age: 0, relays: []string{relayA}}.write(t), true)
		for {
			_, _, _, err := cp.get(0, false)
			if err == nil {
				break
			}
			var park *poolParkError
			if !errors.As(err, &park) {
				t.Fatal(err)
			}
			<-park.wake
			if time.Since(stop) > 20*time.Second {
				t.Fatal("no ask in the first twenty seconds")
			}
		}
		if got := time.Since(stop); got < 2100*time.Millisecond || got > 3500*time.Millisecond {
			t.Fatalf("the first ask came %v behind the stop, want about the relay's second and the stamp's behind it (2.1 – 3.5 s)", got)
		}
	})
}

// Anonymous mode: the stamps are each credential's own. One identity's refusal
// says nothing of another's on the same relay; a history whose relay is not
// known ("*", or a file from before used_on) is asked about on the relay the
// credential dials.
func TestInAnonymousModeTheAskBehindAStampIsTheCredentials(t *testing.T) {
	for _, shape := range []string{"used_on", "*", "legacy"} {
		inFakeTime(t, shape, func(t *testing.T) {
			f := askFile{mode: credCacheModeAnon, leg: "tcp", age: 40 * time.Second, relays: []string{relayA, relayA}, star: shape == "*", legacy: shape == "legacy"}
			cp := startPool(t, 2, f.write(t), true)
			_, first, h := asked(cp, 0)
			_, second, _ := asked(cp, 1)
			if first.creds == nil || second.creds == nil || first.creds.Username == second.creds.Username {
				t.Fatal("two identities on one relay: each is to be asked for")
			}
			if left := cp.markSaturatedAt(first.slot, first.creds, relayA, time.Now(), h); left > 151*time.Second {
				t.Fatalf("a refused ask benches for %v: read as saturation", left)
			}
			cp.release(first.slot, first.creds, relayA)
			cp.noteAllocatedAt(second.slot, second.creds, relayA, time.Now(), 0)
			if _, l, _ := asked(cp, 2); l.creds == nil || l.creds.Username != second.creds.Username {
				t.Fatal("behind the second identity's acceptance the next seat is its own")
			}
			if a, _, _ := asked(cp, 3); a != "" {
				t.Fatal("the first identity was refused and is asked for again at once")
			}
		})
	}
}

// The seed. Cookie mode: VK names the old pair again — the fresh credential's
// relays are the ones the file's stamps bar, and the start had nothing to dial
// for the rest of the 190 s. Anonymous mode: the app's seed is the file's own
// credential, in the pool or beyond a smaller one, and takes its twin's history.
// Both through the production constructors.
func TestASeedOnAWaitingRelayIsAskedFor(t *testing.T) {
	inFakeTime(t, "cookie mode: the old pair named again", func(t *testing.T) {
		cookieTestMode(t)
		for _, pair := range [][]string{{relayA, relayB}, {relayB, relayA}} {
			poolsOfConnectionsHere(t, 20, func(t *testing.T, build func(path string, seed *TURNCreds) *credPool) {
				path := askFile{mode: credCacheModeCookie, leg: "tcp", age: 40 * time.Second, relays: []string{relayA, relayB}}.write(t)
				cp := build(path, &TURNCreds{Username: futureUser("fresh"), Password: "p", Address: pair[0], Addresses: pair})
				if got := len(askAllBack(t, cp, 20)); got != 20 {
					t.Fatalf("%d of 20 seated", got)
				}
			})
		}
	})
	for slot, conns := range map[int]int{1: 10, 5: 10} { // ten connections: a pool of four — slot 5 lies beyond it
		inFakeTime(t, fmt.Sprintf("anonymous mode: the file's own credential from slot %d", slot), func(t *testing.T) {
			poolsOfConnectionsHere(t, conns, func(t *testing.T, build func(path string, seed *TURNCreds) *credPool) {
				f := askFile{mode: credCacheModeAnon, leg: "tcp", age: 40 * time.Second, relays: []string{relayA, relayA, relayA, relayA, relayA, relayA}}
				cp := build(f.write(t), &TURNCreds{Username: f.user(slot), Password: "p", Address: relayA, Addresses: []string{relayA}})
				cp.mu.Lock()
				in0 := cp.pool[0].creds != nil && cp.pool[0].creds.Username == f.user(slot)
				st := cp.askStateLocked(0, relayA)
				window := cp.histLocked(0, relayA).assumedUntil
				cp.mu.Unlock()
				if !in0 {
					t.Fatal("the seed is not in slot 0 — the fixture is not the case")
				}
				if st == nil || !window.After(time.Now()) {
					t.Fatalf("the seed took its twin's clock and not what may be asked about it: ask=%v window=%v", st != nil, window.After(time.Now()))
				}
			})
		})
	}
}

// poolsOfConnectionsHere is poolsOfConnections without subtests — for use
// inside a synctest bubble, where t.Run is not to be had.
func poolsOfConnectionsHere(t *testing.T, conns int, each func(t *testing.T, build func(path string, seed *TURNCreds) *credPool)) {
	t.Helper()
	each(t, func(path string, seed *TURNCreds) *credPool {
		p := NewProxy(Config{NumConns: conns, PeerAddr: "203.0.113.200:56000", CredCachePath: path, SeededTURN: seed})
		t.Cleanup(func() { p.cancel(); <-p.credPool.saverDone })
		return p.credPool
	})
	each(t, func(path string, seed *TURNCreds) *credPool {
		down := func(bool, int) (string, *TURNCreds, error) { return "", nil, errors.New("the minter is down") }
		p := NewCredPool(context.Background(), CredPoolConfig{NumConns: conns, CachePath: path, SeededTURN: seed, ControlTCP: true, Fetch: down})
		t.Cleanup(func() { p.Close(); <-p.cp.saverDone })
		return p.cp
	})
}

// A path event over a start's asks. With nothing given since, what the file
// left stands — but an ask that is OUT was made on the network before the
// event: its answer will count for nothing, so its claim is over, and the next
// connection asks behind the event's pause and not twenty seconds on.
func TestAPathEventEndsTheClaimOfAnAskBehindAFilesStamp(t *testing.T) {
	askModes(t, func(t *testing.T, mode string) {
		cp := startPool(t, 1, askFile{mode: mode, leg: "tcp", age: 40 * time.Second, relays: []string{relayA}}.write(t), true)
		begun := time.Now()
		_, l, h := asked(cp, 0)
		if l.creds == nil {
			t.Fatal("no ask at the start")
		}
		time.Sleep(50 * time.Millisecond)
		cp.MarkInUseSlotsForPathChange()
		time.Sleep(time.Second) // the pause behind an event
		a, l2, h2 := asked(cp, 1)
		if a != relayA {
			t.Fatal("the ask made before the path event keeps the others out still")
		}
		// The old one's answers, late: neither touches the ask that is out now.
		cp.markSaturatedAt(l.slot, l.creds, l.addr, begun, h)
		cp.noteAllocatedAt(l.slot, l.creds, l.addr, begun, h)
		if a, _, _ := asked(cp, 2); a != "" {
			t.Fatal("a late answer from before the event ended the new ask's claim")
		}
		cp.noteAllocatedAt(l2.slot, l2.creds, l2.addr, time.Now(), h2)
		if a, _, _ := asked(cp, 2); a != relayA {
			t.Fatal("the new ask was accepted and the next is not due")
		}
	})
}

// A path change behind seats the relay GAVE to a start's asks: they are the
// lost network's now, held and asked about as any such seats — though the
// file's clock on them outlives the path change's own window by the seconds
// between the stop and the start.
func TestAPathChangeBehindAStartsAsksIsAskedAboutToo(t *testing.T) {
	askModes(t, func(t *testing.T, mode string) {
		cp := startPool(t, 1, askFile{mode: mode, leg: "tcp", age: 2 * time.Second, relays: []string{relayA}}.write(t), true)
		time.Sleep(1500 * time.Millisecond)
		leases := askAllBack(t, cp, connsPerSlot)
		time.Sleep(time.Second)
		cp.MarkInUseSlotsForPathChange()
		for _, l := range leases {
			cp.release(l.slot, l.creds, l.addr)
		}
		time.Sleep(2300 * time.Millisecond)
		if got := len(askAllBack(t, cp, connsPerSlot)); got != connsPerSlot {
			t.Fatalf("%d of ten back behind the path change", got)
		}
	})
}

// The relay in small: the old process's ten seats on each relay are let go at
// `free` behind the start (the stop's close reached it: before the start; a
// killed process: any time to two minutes), all at once or one a second. Twenty
// connections run as the app's do — park, wait on the pool's wake or a few
// seconds, ask again. Every seat the relay frees is taken by the next ask point
// and the serial hand-out behind it; a refusal costs a point a relay and
// nothing is benched for minutes.
func TestAStartsConnectionsTakeTheSeatsAsTheRelayLetsThemGo(t *testing.T) {
	points := []time.Duration{0, 10 * time.Second, 20 * time.Second, 30 * time.Second, 45 * time.Second, 60 * time.Second, 80 * time.Second, 100 * time.Second, 120 * time.Second, 140 * time.Second, 150 * time.Second}
	for _, oneByOne := range []bool{false, true} {
		for _, free := range []time.Duration{-30 * time.Second, 3 * time.Second, 12 * time.Second, 44 * time.Second, 61 * time.Second, 95 * time.Second, 140 * time.Second} {
			t.Run(fmt.Sprintf("free %v, one by one %v", free, oneByOne), func(t *testing.T) {
				askModes(t, func(t *testing.T, mode string) {
					cp := startPool(t, 2, askFile{mode: mode, leg: "tcp", age: 40 * time.Second, relays: []string{relayA, relayB}}.write(t), true)
					start := time.Now()
					var mu sync.Mutex
					taken, refused := map[string]int{}, map[string]int{}
					// free seats on a relay now: ten less the old ones still held, less ours
					accept := func(relay string) bool {
						mu.Lock()
						defer mu.Unlock()
						since := time.Since(start) - free
						old := 10
						if since >= 0 {
							old = 0
							if oneByOne {
								old = max(0, 9-int(since/time.Second))
							}
						}
						if old+taken[relay] >= 10 {
							refused[relay]++
							return false
						}
						taken[relay]++
						return true
					}
					var wg sync.WaitGroup
					last := make([]time.Duration, 20)
					for conn := range last {
						wg.Go(func() {
							for {
								addr, creds, slot, hand, err := cp.handOut(conn, false)
								if err != nil {
									wake := cp.slotAvailableChannel()
									var park *poolParkError
									if errors.As(err, &park) && park.wake != nil {
										wake = park.wake
									}
									select {
									case <-wake:
									case <-time.After(time.Duration(2+conn%5) * time.Second):
									}
									continue
								}
								begun := time.Now()
								time.Sleep(40 * time.Millisecond)
								if accept(addr) {
									cp.noteAllocatedAt(slot, creds, addr, begun, hand)
									last[conn] = time.Since(start)
									return
								}
								if left := cp.markSaturatedAt(slot, creds, addr, begun, hand); left > 190*time.Second {
									t.Errorf("a refusal %v behind the start benched for %v", time.Since(start), left)
								}
								cp.release(slot, creds, addr)
								time.Sleep(200 * time.Millisecond)
							}
						})
					}
					wg.Wait()
					all := time.Duration(0)
					for _, d := range last {
						all = max(all, d)
					}
					end := max(free, 0)
					if oneByOne && free+9*time.Second > end {
						end = free + 9*time.Second
					}
					due := time.Duration(0)
					for _, p := range points {
						if p >= end {
							due = p
							break
						}
					}
					slack := 2 * time.Second
					if due == 150*time.Second {
						slack = 15 * time.Second // the clock's own end: an ask refused just before it puts the seats off by the step (tcpNotLetGoStep)
					}
					if all > due+slack {
						t.Errorf("all twenty seated %v behind the start; the last seat was free at %v and the next point was %v", all, end, due)
					}
					for _, r := range []string{relayA, relayB} {
						if refused[r] > len(points)+10 { // (a seat a second: an acceptance is followed by one refusal)
							t.Errorf("%s refused %d times", label(r), refused[r])
						}
					}
					t.Logf("all twenty at %v (free at %v); refused A %d, B %d", all, end, refused[relayA], refused[relayB])
				})
			})
		}
	}
}

// What the log says of such an ask names the file's stamp, not a path change
// nobody saw.
func TestTheLogNamesTheFilesStampAndNotAPathChange(t *testing.T) {
	askModes(t, func(t *testing.T, mode string) {
		logged := captureLog(t)
		cp := startPool(t, 1, askFile{mode: mode, leg: "tcp", age: 40 * time.Second, relays: []string{relayA}}.write(t), true)
		_, l, h := asked(cp, 0)
		cp.noteAllocatedAt(l.slot, l.creds, l.addr, time.Now(), h)
		_, l, h = asked(cp, 1)
		cp.markSaturatedAt(l.slot, l.creds, l.addr, time.Now(), h)
		out := logged()
		if n := strings.Count(out, "the cache file's stamp"); n < 4 {
			t.Errorf("%d lines name the file's stamp, want the two asks, the acceptance and the refusal", n)
		}
		// …and behind the clock, the window alone left: an ordinary seat, refused.
		late := startPool(t, 1, askFile{mode: mode, leg: "tcp", age: 195 * time.Second, relays: []string{relayA}}.write(t), true)
		before := strings.Count(logged(), "the cache file's stamp")
		_, l, h = asked(late, 0)
		late.markSaturatedAt(l.slot, l.creds, l.addr, time.Now(), h)
		if out = logged(); strings.Count(out, "the cache file's stamp") <= before {
			t.Error("a refusal inside the window, the clock out: no line names the file's stamp")
		}
		if strings.Contains(out, "path change") {
			t.Error("a line names a path change")
		}
	})
}

// The bootstrap's own loop over such a start: conn 0 runs alone, asks, waits on
// the pool, asks again. It must not run out of attempts on the relay's refusals
// before the relay lets go — nor be later than the file's clock by asking.
func TestTheBootstrapTakesTheSeatWhenTheRelayLetsItGo(t *testing.T) {
	next := func(free time.Duration) time.Duration { // the ask point that finds the seat free
		for _, p := range []time.Duration{0, 10 * time.Second, 20 * time.Second, 30 * time.Second, 45 * time.Second, 60 * time.Second, 80 * time.Second, 100 * time.Second, 120 * time.Second, 140 * time.Second, 160 * time.Second} {
			if p >= free {
				return p
			}
		}
		return time.Hour
	}
	for _, age := range []time.Duration{5 * time.Second, 40 * time.Second, 130 * time.Second} {
		clock := 190*time.Second - age
		for _, relays := range [][]string{{relayA, relayB}, {relayA, relayB, relayC, relayD}} {
			for _, free := range []time.Duration{0, 3 * time.Second, 25 * time.Second, 50 * time.Second, 90 * time.Second, 120 * time.Second, 180 * time.Second} {
				if free > clock {
					continue // past the file's clock nothing is held: what the clock is for
				}
				t.Run(fmt.Sprintf("a stamp %v old, %d relays, let go %v behind the start", age, len(relays), free), func(t *testing.T) {
					askModes(t, func(t *testing.T, mode string) {
						at, attempts, refused, up := bootOnAStamp(t, askFile{mode: mode, leg: "tcp", age: age, relays: relays}, func(string) time.Duration { return free })
						by := next(free)
						if clock < by {
							by = clock
						}
						if by += 2 * time.Second; !up || at > by {
							t.Errorf("conn 0: up=%v %v behind the start, %d attempts, %d refused; want it up by %v", up, at, attempts, refused, by)
						}
						if most := 11 * len(relays); refused > most {
							t.Errorf("the relays refused %d asks, want no more than one a point a relay (%d)", refused, most)
						}
					})
				})
			}
		}
	}
}

// bootOnAStamp runs the bootstrap's own loop for conn 0 on the cache file f,
// with relays that refuse every Allocate until free(relay) behind the start.
func bootOnAStamp(t *testing.T, f askFile, free func(relay string) time.Duration) (at time.Duration, attempts, refused int, up bool) {
	t.Helper()
	cp := startPool(t, len(f.relays), f.write(t), true)
	start := time.Now()
	ctx, cancel := context.WithCancel(context.Background())
	seated := make(chan struct{})
	seen, done := bootstrapUnderTest(cp, ctx, func(p *Proxy) error {
		addr, creds, slot, hand, err := cp.handOut(0, false)
		if err != nil {
			return err
		}
		begun := time.Now()
		time.Sleep(40 * time.Millisecond)
		if time.Since(start) < free(addr) {
			refused++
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
		ended = true // the bootstrap gave up
	case <-time.After(5 * time.Minute):
	}
	at = time.Since(start)
	cancel()
	if !ended {
		<-done
	}
	return at, len(seen()), refused, up
}

// Asks go on to the end of what the file bars — the stamp's clock, not a path
// change's hold or window behind the start, both of which end sooner behind a
// stamp seconds old: an acceptance at the 140th second is still news to the
// parked, and the next seat at the 182nd is still an ask.
func TestTheAsksBehindAStampLastAsLongAsItsClock(t *testing.T) {
	askModes(t, func(t *testing.T, mode string) {
		cp := startPool(t, 1, askFile{mode: mode, leg: "tcp", age: 5 * time.Second, relays: []string{relayA}}.write(t), true)
		_, l, h := asked(cp, 0)
		cp.noteAllocatedAt(l.slot, l.creds, l.addr, time.Now(), h)
		for i, at := range []time.Duration{140 * time.Second, 182 * time.Second} {
			time.Sleep(at - []time.Duration{0, 140 * time.Second}[i])
			a, l, h := asked(cp, i+1)
			if a != relayA {
				t.Fatalf("%v behind the start, %v of the file's clock left: no ask, the relay having given a seat", at, stampLeft(cp))
			}
			woke := cp.slotAvailableChannel()
			cp.noteAllocatedAt(l.slot, l.creds, l.addr, time.Now(), h)
			if !isClosed(woke) {
				t.Fatalf("%v behind the start: accepted, and the parked were not woken", at)
			}
		}
	})
}

// Anonymous mode: the window a file's stamp opens is ITS credential's. Another
// identity's 486 on the same relay is that identity's saturation.
func TestAFilesWindowIsNotAnotherIdentitys(t *testing.T) {
	inFakeTime(t, "anon", func(t *testing.T) {
		cp := startPool(t, 2, askFile{mode: credCacheModeAnon, leg: "tcp", age: 40 * time.Second, relays: []string{relayA}}.write(t), true)
		fresh := &TURNCreds{Username: futureUser("fresh"), Password: "p", Address: relayA, Addresses: []string{relayA}}
		cp.mu.Lock()
		cp.placeLocked(1, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: fresh, ts: time.Now()})
		if cp.askStateLocked(0, relayA) == nil {
			t.Error("nothing to ask about the file's own seats — the fixture is not the case")
		}
		cp.mu.Unlock()
		addr, creds, slot, hand, err := cp.handOut(0, false)
		if err != nil || creds.Username != fresh.Username {
			t.Fatalf("the fresh credential is not handed out (%v)", err)
		}
		if left := cp.markSaturatedAt(slot, creds, addr, time.Now(), hand); left < time.Minute {
			t.Fatalf("a fresh identity's 486 benched %v: read as the file's old seats", left)
		}
	})
}

// Two stamps on the same seats — a file from before the relays' map, two
// entries of one relay in it (cookie mode); a credential's "*" beside its
// relay's own — leave ONE thing to ask about, by the later.
func TestOfTwoStampsOnTheSameSeatsTheLaterIsAskedAbout(t *testing.T) {
	for _, order := range [][2]time.Duration{{3 * time.Second, 60 * time.Second}, {60 * time.Second, 3 * time.Second}} {
		inFakeTime(t, fmt.Sprintf("cookie, %v", order), func(t *testing.T) {
			cookieTestMode(t)
			now := time.Now()
			entry := func(slot int, age time.Duration) map[string]any {
				return map[string]any{"slot": slot, "address": relayA, "addresses": []string{relayA}, "username": futureUser(fmt.Sprint(slot)), "password": "p", "last_used_at": now.Add(-age).Unix()}
			}
			b, _ := json.Marshal(map[string]any{"version": credCacheVersion, "saved_at": now.Unix(), "mode": credCacheModeCookie, "relay_leg": "tcp", "creds": []any{entry(0, order[0]), entry(1, order[1])}})
			path := filepath.Join(t.TempDir(), "creds-pool.json")
			if err := os.WriteFile(path, b, 0o600); err != nil {
				t.Fatal(err)
			}
			cp := startPool(t, 2, path, true)
			cp.mu.Lock()
			defer cp.mu.Unlock()
			st := cp.pathAsks[relayA]
			if st == nil || len(cp.pathAsks) != 1 || now.Sub(st.stamp) > 4*time.Second {
				t.Fatalf("asks of %d seats, the stamp on A not the later one", len(cp.pathAsks))
			}
			if left := cp.relayAssumedUntil[relayA].Sub(now); left < 236*time.Second {
				t.Fatalf("the window on A ends in %v, want 240 s behind the later stamp", left)
			}
		})
	}
}

// The extra attempts the bootstrap makes as asks are capped: a relay that gives
// the seat every time, and an attempt refused behind it every time (the
// permission for our server), must not turn one wait into a loop.
func TestTheBootstrapsAsksInOneWaitAreCapped(t *testing.T) {
	inFakeTime(t, "cookie", func(t *testing.T) {
		cookieTestMode(t)
		cp := startPool(t, 1, askFile{mode: credCacheModeCookie, leg: "tcp", age: 40 * time.Second, relays: []string{relayA}}.write(t), true)
		ctx, cancel := context.WithCancel(context.Background())
		seen, done := bootstrapUnderTest(cp, ctx, func(p *Proxy) error {
			addr, creds, slot, hand, err := cp.handOut(0, false)
			if err != nil {
				return err
			}
			time.Sleep(40 * time.Millisecond)
			cp.noteAllocatedAt(slot, creds, addr, time.Now(), hand)
			cp.release(slot, creds, addr)
			return errors.New("CreatePermission error response (error 403: Forbidden)")
		})
		time.Sleep(9 * time.Second) // inside the first wait (ten seconds)
		if n := len(seen()); n < 10 || n > 28 {
			t.Errorf("%d attempts inside the first wait, want the asks' cap to hold them (about 25)", n)
		}
		cancel()
		<-done
	})
}

// Three calls, six relays, and one of them alone lets go: it is asked at its
// point like the rest, however many refusals the other five have cost the same
// wait of the bootstrap.
func TestTheBootstrapAsksEveryRelayAtItsPoint(t *testing.T) {
	for _, frees := range []string{relayA, relayB, relayC, relayD, relayE, relayF} {
		t.Run(label(frees)+" alone", func(t *testing.T) {
			askModes(t, func(t *testing.T, mode string) {
				f := askFile{mode: mode, leg: "tcp", age: 40 * time.Second, relays: []string{relayA, relayB, relayC, relayD, relayE, relayF}}
				at, attempts, refused, up := bootOnAStamp(t, f, func(relay string) time.Duration {
					if relay == frees {
						return 15 * time.Second
					}
					return time.Hour
				})
				if !up || at > 22*time.Second {
					t.Errorf("conn 0: up=%v %v behind the start (%d attempts, %d refused), want it on that relay at the 20-second point", up, at, attempts, refused)
				}
			})
		})
	}
}

// A path change behind a start's asks leaves BOTH bars on the seats — its own
// hold and the file's clock — and what is asked about them lasts as long as the
// later: an acceptance behind the hold's end is news to the parked while the
// clock stands, and the next ask is due behind the window's end too.
func TestAPathChangesAsksLastAsLongAsTheFilesClock(t *testing.T) {
	for _, at := range []time.Duration{135 * time.Second, 181 * time.Second} {
		t.Run(fmt.Sprintf("%v behind the change", at), func(t *testing.T) {
			askModes(t, func(t *testing.T, mode string) {
				cp := startPool(t, 1, askFile{mode: mode, leg: "tcp", age: time.Second, relays: []string{relayA}}.write(t), true)
				time.Sleep(2300 * time.Millisecond)
				_, l, h := asked(cp, 0)
				if l.creds == nil {
					t.Fatal("no ask at the start — the fixture is not the case")
				}
				cp.noteAllocatedAt(l.slot, l.creds, l.addr, time.Now(), h)
				time.Sleep(time.Second)
				cp.MarkInUseSlotsForPathChange()
				change := time.Now()
				time.Sleep(2300 * time.Millisecond)
				_, l, h = asked(cp, 1)
				if l.creds == nil {
					t.Fatal("no ask behind the path change")
				}
				cp.noteAllocatedAt(l.slot, l.creds, l.addr, time.Now(), h)
				time.Sleep(time.Until(change.Add(at)))
				if left := stampLeft(cp); left < 2*time.Second {
					t.Fatalf("the file's clock has %v left — the fixture is not the case", left)
				}
				_, l, h = asked(cp, 2)
				if l.creds == nil {
					t.Fatalf("no ask %v behind the change, the relay having given a seat and the file's clock standing %v more", at, stampLeft(cp))
				}
				woke := cp.slotAvailableChannel()
				cp.noteAllocatedAt(l.slot, l.creds, l.addr, time.Now(), h)
				if a, _, _ := asked(cp, 3); a == "" {
					t.Fatal("accepted, and the next ask is not due")
				}
				if !isClosed(woke) {
					t.Fatal("accepted, the next ask is due, and the parked were not woken")
				}
			})
		})
	}
}

// …and the other way round: the file's clock is nearly out when the path changes,
// and the path's own hold, the later of the two, is what the asks go by.
func TestAPathChangesAsksOutlastAFilesClockThatIsNearlyOut(t *testing.T) {
	askModes(t, func(t *testing.T, mode string) {
		cp := startPool(t, 1, askFile{mode: mode, leg: "tcp", age: 180 * time.Second, relays: []string{relayA}}.write(t), true)
		_, l, h := asked(cp, 0)
		if l.creds == nil {
			t.Fatal("no ask at the start — the fixture is not the case")
		}
		cp.noteAllocatedAt(l.slot, l.creds, l.addr, time.Now(), h)
		time.Sleep(time.Second)
		cp.MarkInUseSlotsForPathChange()
		change := time.Now()
		for i, at := range []time.Duration{2300 * time.Millisecond, 70 * time.Second, 125 * time.Second} {
			time.Sleep(time.Until(change.Add(at)))
			_, l, h := asked(cp, i+1)
			if l.creds == nil {
				t.Fatalf("no ask %v behind the change: the path's hold stands to the 130th second", at)
			}
			cp.noteAllocatedAt(l.slot, l.creds, l.addr, time.Now(), h)
		}
	})
}

// What a lease that held NO seat leaves behind: nothing. A refused ask is an
// Allocate the relay did not accept — its release is no use of the seats, and
// the file keeps the stamp it had. An ask still unanswered when the cache is
// saved says as little. An accepted one is a use, whatever was refused beside
// it, in either order.
func TestOnlyAnAcceptedAllocateIsAUseOfTheSeats(t *testing.T) {
	for _, c := range []struct {
		name string
		run  func(cp *credPool)
		want time.Duration // what a pool made on the saved file five seconds later still waits
	}{
		{"one ask, refused", func(cp *credPool) {
			_, l, h := asked(cp, 0)
			cp.markSaturatedAt(l.slot, l.creds, l.addr, time.Now(), h)
			cp.release(l.slot, l.creds, l.addr)
		}, 15 * time.Second},
		{"one ask, its dial failed", func(cp *credPool) {
			_, l, _ := asked(cp, 0)
			cp.release(l.slot, l.creds, l.addr)
		}, 15 * time.Second},
		{"one ask, not answered yet", func(cp *credPool) { asked(cp, 0) }, 15 * time.Second},
		{"one ask, accepted, its session over", func(cp *credPool) {
			_, l, h := asked(cp, 0)
			cp.noteAllocatedAt(l.slot, l.creds, l.addr, time.Now(), h)
			cp.release(l.slot, l.creds, l.addr)
		}, 185 * time.Second},
		{"one ask, accepted, its session running", func(cp *credPool) {
			_, l, h := asked(cp, 0)
			cp.noteAllocatedAt(l.slot, l.creds, l.addr, time.Now(), h)
		}, 185 * time.Second},
		{"one accepted, the next refused and released first", func(cp *credPool) {
			_, l, h := asked(cp, 0)
			cp.noteAllocatedAt(l.slot, l.creds, l.addr, time.Now(), h)
			_, l2, h2 := asked(cp, 1)
			cp.markSaturatedAt(l2.slot, l2.creds, l2.addr, time.Now(), h2)
			cp.release(l2.slot, l2.creds, l2.addr)
			cp.release(l.slot, l.creds, l.addr)
		}, 185 * time.Second},
		{"one accepted and released first, the next refused", func(cp *credPool) {
			_, l, h := asked(cp, 0)
			cp.noteAllocatedAt(l.slot, l.creds, l.addr, time.Now(), h)
			_, l2, h2 := asked(cp, 1)
			cp.release(l.slot, l.creds, l.addr)
			cp.markSaturatedAt(l2.slot, l2.creds, l2.addr, time.Now(), h2)
			cp.release(l2.slot, l2.creds, l2.addr)
		}, 185 * time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			askModes(t, func(t *testing.T, mode string) {
				path := askFile{mode: mode, leg: "tcp", age: 170 * time.Second, relays: []string{relayA}}.write(t)
				cp := startPool(t, 1, path, true)
				c.run(cp)
				cp.saveToDisk()
				b, err := os.ReadFile(path) // the pool that is still here goes on saving: the next one reads a copy
				if err != nil {
					t.Fatal(err)
				}
				next := filepath.Join(t.TempDir(), "next.json")
				if err := os.WriteFile(next, b, 0o600); err != nil {
					t.Fatal(err)
				}
				time.Sleep(5 * time.Second)
				if left := stampLeft(startPool(t, 1, next, true)); !near(left, c.want) {
					t.Fatalf("the next pool waits %v, want %v", left, c.want)
				}
			})
		})
	}
}

// Anonymous mode under the user's own relay (a TURN override with a quota): the
// seats a file tells of are asked for on the relay the credential DIALS, by its
// whole history there — the relay's own record joined with the one whose relay
// is not known, the later of the two.
func TestUnderAnOverrideTheAskGoesByTheHistoryOfTheRelayDialled(t *testing.T) {
	for _, c := range []struct {
		name    string
		usedOn  map[string]time.Duration // relay -> age
		legacy  time.Duration            // last_used_at alone
		notTill time.Duration            // no ask before this
	}{
		{"its own record", map[string]time.Duration{relayE: 40 * time.Second}, 0, 0},
		{"a history whose relay is not known", map[string]time.Duration{"*": 40 * time.Second}, 0, 0},
		{"a file from before the records by relay", nil, 40 * time.Second, 0},
		{"an old record, a fresh use not known where", map[string]time.Duration{relayE: 100 * time.Second, "*": time.Second}, 0, 2200 * time.Millisecond},
		{"a fresh record, an old use not known where", map[string]time.Duration{relayE: time.Second, "*": 100 * time.Second}, 0, 2200 * time.Millisecond},
	} {
		inFakeTime(t, c.name, func(t *testing.T) {
			now := time.Now()
			e := map[string]any{"slot": 0, "address": relayA, "addresses": []string{relayA, relayB}, "username": futureUser("own"), "password": "p"}
			last := now.Add(-c.legacy)
			if c.usedOn != nil {
				m := map[string]int64{}
				last = time.Time{}
				for r, age := range c.usedOn {
					m[r] = now.Add(-age).Unix()
					if at := now.Add(-age); at.After(last) {
						last = at
					}
				}
				e["used_on"] = m
			}
			e["last_used_at"] = last.Unix()
			b, _ := json.Marshal(map[string]any{"version": credCacheVersion, "saved_at": now.Unix(), "mode": credCacheModeAnon, "relay_leg": "tcp", "creds": []any{e}})
			path := filepath.Join(t.TempDir(), "creds-pool.json")
			if err := os.WriteFile(path, b, 0o600); err != nil {
				t.Fatal(err)
			}
			cp := startPool(t, 1, path, true)
			cp.setOverride(turnOverride{servers: []string{relayE + ":10"}})
			for {
				addr, _, _, err := cp.get(0, false)
				if err == nil {
					if addr != relayE {
						t.Fatalf("handed %s, want the user's relay", label(addr))
					}
					break
				}
				var park *poolParkError
				if !errors.As(err, &park) {
					t.Fatal(err)
				}
				<-park.wake
				if time.Since(now) > 20*time.Second {
					t.Fatal("no ask of the user's relay in the first twenty seconds")
				}
			}
			if got := time.Since(now); got < c.notTill || got > c.notTill+time.Second {
				t.Fatalf("asked %v behind the start, want %v", got, c.notTill)
			}
		})
	}
}

// The bars on a start's seats come from two places, end at different moments
// and are asked about by two sets of points; a path change may come at any
// point of it, twice. Whatever the order, two things hold at every moment, and
// here they are checked every second of it:
//
//   - a connection parked on the pool is WOKEN when there is something to hand
//     it — an ask or a seat. The choice and the wake are two pieces of code, and
//     one has known a bar the other did not twice by now;
//   - behind an ACCEPTANCE the next ask is due for as long as anything bars the
//     seats (the relay's second, the pause behind a path event and an ask that
//     is out aside).
func TestNobodySleepsThroughASeatOfAStart(t *testing.T) {
	const tick = time.Second
	answers := []string{"A", "R", "S"} // accepted; refused; silent — the ask's dial fails and the pool hears nothing
	var scripts []string
	for _, a := range answers {
		for _, b := range answers {
			for _, c := range answers {
				scripts = append(scripts, a+b+c)
			}
		}
	}
	cases := 0
	askModes(t, func(t *testing.T, mode string) {
		for _, age := range []time.Duration{time.Second, 5 * time.Second, 60 * time.Second, 150 * time.Second, 185 * time.Second} {
			for _, script := range scripts {
				for _, changes := range [][]time.Duration{nil, {time.Second}, {8 * time.Second}, {70 * time.Second}, {125 * time.Second}, {8 * time.Second, 9 * time.Second}, {30 * time.Second, 120 * time.Second}} {
					for _, full := range []time.Duration{0, 7 * time.Second} {
						if full > 0 && !strings.HasSuffix(script, "A") {
							continue // the relay is filled by acceptances
						}
						renewed := time.Duration(0)
						if full > 0 && mode == credCacheModeCookie {
							renewed = 40 * time.Second
						}
						f := askFile{mode: mode, leg: "tcp", age: age, relays: []string{relayA}}
						if bad := sleptThrough(t, f, script, changes, tick, full, renewed); bad != "" {
							t.Fatalf("a stamp %v old, the relay's answers %s…, path changes at %v, the relay filled and a session ending every %v, the credential renewed at %v: %s", age, script, changes, full, renewed, bad)
						}
						cases++
					}
				}
			}
		}
	})
	t.Logf("%d schedules", cases)
}

// sleptThrough runs one schedule of TestNobodySleepsThroughASeatOfAStart to past
// the end of every bar and says what went wrong, "" for nothing.
// full > 0: every seat the relay gives is kept, so that a parked connection
// waits for room, and a session ends that often; renewed > 0: the credential is
// renewed under them then.
func sleptThrough(t *testing.T, f askFile, script string, changes []time.Duration, tick, full, renewed time.Duration) string {
	ctx, cancel := context.WithCancel(context.Background())
	down := func(bool, int) (string, *TURNCreds, error) { return "", nil, errors.New("the minter is down") }
	cp := newCredPool(ctx, 1, 2*time.Minute, f.write(t), down, withControlTCP(true))
	defer func() { cancel(); <-cp.saverDone }()
	start := time.Now()
	type out struct {
		askLease
		hand  uint64
		begun time.Time
	}
	var pending *out // the ask that is out
	var held []askLease
	var parked <-chan struct{} // what the one parked connection waits on
	open, n := false, 0        // the relay's latest answer, as this test knows it
	missed := 0                // ticks in a row with something to hand out and the parked asleep
	for at := time.Duration(0); at < 330*time.Second; at += tick {
		time.Sleep(time.Until(start.Add(at)))
		if renewed > 0 && at >= renewed {
			renewed = -1
			renew(cp, relayA)
		}
		if full > 0 && len(held) > 0 && at%full == 0 { // (full is a whole number of ticks)
			l := held[0]
			held = held[1:]
			if at%(2*full) == 0 {
				cp.releaseGivenBack(l.slot, l.creds, l.addr, time.Now())
				if len(held) > 0 { // …and another one behind it, inside the relay's second
					l := held[0]
					held = held[1:]
					time.AfterFunc(500*time.Millisecond, func() { cp.releaseGivenBack(l.slot, l.creds, l.addr, time.Now()) })
				}
			} else {
				cp.release(l.slot, l.creds, l.addr)
			}
		}
		if len(changes) > 0 && at >= changes[0] {
			changes = changes[1:]
			cp.MarkInUseSlotsForPathChange()
			for _, l := range held {
				cp.release(l.slot, l.creds, l.addr)
			}
			if pending != nil { // its answer is the old network's
				cp.release(pending.slot, pending.creds, pending.addr)
				pending = nil
			}
			held, open = nil, false
		}
		if pending != nil && time.Since(pending.begun) >= tick {
			a := script[len(script)-1]
			if n < len(script) {
				a = script[n]
			}
			n++
			switch a {
			case 'A':
				cp.noteAllocatedAt(pending.slot, pending.creds, pending.addr, pending.begun, pending.hand)
				if len(held) < connsPerSlot-1 || full > 0 {
					held = append(held, pending.askLease)
				} else { // keep room: what is asked here is the wake, not the quota
					cp.release(pending.slot, pending.creds, pending.addr)
				}
				open = true
			case 'R':
				cp.markSaturatedAt(pending.slot, pending.creds, pending.addr, pending.begun, pending.hand)
				cp.release(pending.slot, pending.creds, pending.addr)
				open = false
			default:
				cp.release(pending.slot, pending.creds, pending.addr)
				open = false // (nothing is promised behind it but the claim's end)
			}
			pending = nil
		}
		cp.mu.Lock()
		_, _, _, ask := cp.askPeekLocked(0, time.Now())
		slot, _, _ := cp.pickAcquireSlotLocked(0, 0, false)
		pause := time.Now().Before(cp.pauseAcquireUntil)
		barred := !cp.availableLocked(0)
		cp.mu.Unlock()
		there := ask || (slot >= 0 && !pause)
		if open && pending == nil && barred && !pause && !ask && full == 0 { // (with the relay full there is none to be had)
			return fmt.Sprintf("%v behind the start the relay's latest answer is an acceptance, the seats are barred and no ask is due", at)
		}
		if parked != nil && !isClosed(parked) {
			if there {
				if missed++; missed > 1 {
					return fmt.Sprintf("%v behind the start there is something to hand out (ask=%v) and the parked connection sleeps", at, ask)
				}
			} else {
				missed = 0
			}
			continue
		}
		missed = 0
		// The parked connection was woken (or has not asked yet): it asks, and parks again.
		for i := 0; i < 3; i++ {
			addr, creds, s, hand, err := cp.handOut(0, false)
			if err != nil {
				var park *poolParkError
				var mint *mintFailedError
				switch {
				case errors.As(err, &park):
					parked = park.wake
				case errors.As(err, &mint):
					parked = mint.wake // (a benched slot with no lease out is a target for a mint, and the minter is down)
				default:
					return err.Error()
				}
				break
			}
			if pending != nil || !barred { // an ordinary seat, or room beside the ask: the bars are out, nothing left to check
				cp.release(s, creds, addr)
				if !barred {
					return ""
				}
				return fmt.Sprintf("%v behind the start a second ask was handed beside one that is out", at)
			}
			pending = &out{askLease{s, creds, addr}, hand, time.Now()}
		}
	}
	return "the bars are still there 330 s behind the start"
}

// saveAndRestart: the cache of cp as it stands now, read by the pool of a start
// five seconds later — how long that one's clock bars the seats.
func saveAndRestart(t *testing.T, cp *credPool, path string) time.Duration {
	t.Helper()
	cp.saveToDisk()
	b, err := os.ReadFile(path) // the pool that is still here goes on saving: the next one reads a copy
	if err != nil {
		t.Fatal(err)
	}
	next := filepath.Join(t.TempDir(), "next.json")
	if err := os.WriteFile(next, b, 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Second)
	return stampLeft(startPool(t, 1, next, true))
}

// An ask is no use of the seats for as long as its LEASE is out, not for as long
// as it keeps others from asking: the claim ends before the lease does — at the
// refusal, at its twenty seconds, at a path event — and outlives it when the ask
// ended with no answer, over an ordinary lease handed out behind the clock.
func TestAnAsksLeaseIsNoUseHoweverItsClaimEnded(t *testing.T) {
	for _, c := range []struct {
		name string
		age  time.Duration
		run  func(cp *credPool)
		want time.Duration
	}{
		{"waiting for its answer", 150 * time.Second, func(cp *credPool) { asked(cp, 0) }, 35 * time.Second},
		{"refused, not released yet", 150 * time.Second, func(cp *credPool) {
			_, l, h := asked(cp, 0)
			cp.markSaturatedAt(l.slot, l.creds, l.addr, time.Now(), h)
		}, 35 * time.Second},
		{"its claim run out", 150 * time.Second, func(cp *credPool) { asked(cp, 0); time.Sleep(21 * time.Second) }, 14 * time.Second},
		{"a path change over it", 150 * time.Second, func(cp *credPool) {
			asked(cp, 0)
			time.Sleep(10 * time.Millisecond)
			cp.MarkInUseSlotsForPathChange()
		}, 35 * time.Second},
		{"two out, the older behind a path change", 150 * time.Second, func(cp *credPool) {
			asked(cp, 0)
			time.Sleep(10 * time.Millisecond)
			cp.MarkInUseSlotsForPathChange()
			time.Sleep(time.Second)
			asked(cp, 1)
		}, 34 * time.Second},
		{"an ordinary lease inside the claim of an ask that is over", 185 * time.Second, func(cp *credPool) {
			_, l, _ := asked(cp, 0)
			cp.release(l.slot, l.creds, l.addr) // no answer: the claim stands
			time.Sleep(6 * time.Second)         // the clock is out
			if a, _, _ := asked(cp, 1); a == "" {
				panic("no ordinary seat behind the clock")
			}
		}, 185 * time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			askModes(t, func(t *testing.T, mode string) {
				path := askFile{mode: mode, leg: "tcp", age: c.age, relays: []string{relayA}}.write(t)
				cp := startPool(t, 1, path, true)
				c.run(cp)
				if left := saveAndRestart(t, cp, path); !near(left, c.want) {
					t.Fatalf("the next pool waits %v, want %v", left, c.want)
				}
			})
		})
	}
}

// Over UDP every lease's end is a use of the seats, refused or not, as ever: an
// Allocate whose answer was lost leaves an allocation behind there.
func TestOverUDPEveryLeasesEndIsAUse(t *testing.T) {
	askModes(t, func(t *testing.T, mode string) {
		path := askFile{mode: mode, leg: "udp", age: 700 * time.Second, relays: []string{relayA}}.write(t)
		cp := startPool(t, 1, path, false)
		_, l, _ := asked(cp, 0)
		if l.creds == nil {
			t.Fatal("no seat")
		}
		cp.release(l.slot, l.creds, l.addr)
		cp.saveToDisk()
		if left := stampLeft(startPool(t, 1, path, false)); !near(left, 600*time.Second) {
			t.Fatalf("the next pool waits %v, want the ten minutes", left)
		}
	})
}

// The older form of the acceptance, which names no relay (CredPool.NoteAllocated):
// a use of the seats the lease is out on, as it always was.
func TestAnAcceptanceThatNamesNoRelayIsAUseToo(t *testing.T) {
	askModes(t, func(t *testing.T, mode string) {
		path := askFile{mode: mode, leg: "tcp", age: 400 * time.Second, relays: []string{relayA}}.write(t)
		cp := startPool(t, 1, path, true)
		_, l, _ := asked(cp, 0)
		if l.creds == nil {
			t.Fatal("no seat")
		}
		(&CredPool{cp: cp}).NoteAllocated(l.slot, l.creds)
		time.Sleep(time.Minute)
		cp.release(l.slot, l.creds, l.addr)
		if left := saveAndRestart(t, cp, path); !near(left, 185*time.Second) {
			t.Fatalf("the next pool waits %v behind a session that ended five seconds ago, want 185 s", left)
		}
	})
}

// What the pool notes of seats that are HELD does not outlive them: credentials
// come and go for as long as the process lives.
func TestTheRecordsOfHeldSeatsDoNotPileUp(t *testing.T) {
	for _, tcp := range []bool{true, false} {
		for _, refilled := range []bool{false, true} { // the slot refilled with the old lease still out
			inFakeTime(t, fmt.Sprintf("tcp=%v, refilled under the lease=%v", tcp, refilled), func(t *testing.T) {
				cp := startPool(t, 1, filepath.Join(t.TempDir(), "creds-pool.json"), tcp)
				place := func(i int) *TURNCreds {
					c := &TURNCreds{Username: futureUser(fmt.Sprint("cred-", i)), Password: "p", Address: relayA, Addresses: []string{relayA}}
					cp.mu.Lock()
					cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: c, ts: time.Now()})
					cp.mu.Unlock()
					return c
				}
				for i := 0; i < 50; i++ {
					c := place(i)
					addr, _, slot, hand, err := cp.handOut(0, false)
					if err != nil {
						t.Fatal(err)
					}
					cp.noteAllocatedAt(slot, c, addr, time.Now(), hand)
					if refilled {
						place(1000 + i)
					}
					cp.release(slot, c, addr)
				}
				cp.mu.Lock()
				defer cp.mu.Unlock()
				if n := len(cp.relaySeated); n > 1 {
					t.Fatalf("%d records of held seats with no lease out", n)
				}
			})
		}
	}
}

// What a saved cache says of a start's seats, whatever happened to its leases:
// every sequence of up to five of these steps — a hand-out, the answer to any of
// the leases out (accepted, refused), the end of any, twenty-one seconds (past
// an ask's claim; twice: past the clock), a path event, in cookie mode the
// credential renewed under its leases (relayseats.go) — against what is known
// of each lease HERE: was it an ask, was it accepted, is it out.
//
// The stamp is never EARLIER than the last use: the end of a lease that held a
// seat, or now while one does or an ordinary one waits for its answer. And it is
// that moment exactly, but for one thing the pool does not know — WHICH lease a
// release ended: with others out beside an ask or behind an acceptance it may
// say as late as the last moment a lease was out.
func TestTheFilesStampIsTheLastUseWhateverBecameOfTheLeases(t *testing.T) {
	cases, inexact := 0, 0
	askModes(t, func(t *testing.T, mode string) {
		path := filepath.Join(t.TempDir(), "creds-pool.json")
		for _, age := range []time.Duration{155 * time.Second, 186 * time.Second} {
			var walk func(steps string)
			walk = func(steps string) {
				next, exact, bad := stampAfter(t, path, mode, age, steps)
				if bad != "" {
					t.Fatalf("a stamp %v old, steps %q: %s", age, steps, bad)
				}
				cases++
				if !exact {
					inexact++
				}
				if len(steps) == 5 {
					return
				}
				for _, s := range next {
					walk(steps + string(s))
				}
			}
			walk("")
		}
	})
	t.Logf("%d sequences, %d of them with the last use not known exactly", cases, inexact)
}

// stampAfter runs steps on a fresh pool and compares the file it saves with the
// leases' own story. next: the steps that can follow. H a hand-out; a b c the
// first, second, third lease accepted; x y z refused; 1 2 3 released; W 21 s;
// P a path event; R the credential renewed (cookie mode).
func stampAfter(t *testing.T, path, mode string, age time.Duration, steps string) (next string, exact bool, bad string) {
	askFile{mode: mode, leg: "tcp", age: age, relays: []string{relayA}}.writeTo(t, path)
	ctx, cancel := context.WithCancel(context.Background())
	down := func(bool, int) (string, *TURNCreds, error) { return "", nil, errors.New("the minter is down") }
	cp := newCredPool(ctx, 1, 2*time.Minute, path, down, withControlTCP(true))
	defer func() { cancel(); <-cp.saverDone }()
	type lease struct {
		askLease
		hand                    uint64
		begun                   time.Time
		ask, accepted, answered bool
		out                     bool
	}
	var all []*lease
	used := time.Now().Add(-age) // the last use, as the leases' story has it
	latest := used               // …and the latest moment the pool may take for it
	later := func(at *time.Time, t time.Time) {
		if t.After(*at) {
			*at = t
		}
	}
	// mixed: since a lease was last out alone — one was accepted, or asks and
	// others were out together: from then to the last release the pool cannot
	// tell whose end is whose.
	mixed := false
	out := func() (n, asks int) {
		for _, l := range all {
			if l.out {
				n++
				if l.ask && !l.accepted {
					asks++
				}
			}
		}
		return
	}
	paths, renewed := 0, false
	for _, s := range steps {
		time.Sleep(time.Second)
		switch {
		case s == 'H':
			cp.mu.Lock()
			barred := cp.seatsBarredLocked(0, relayA, time.Now())
			cp.mu.Unlock()
			addr, creds, slot, hand, err := cp.handOut(0, false)
			if err != nil || addr == "" {
				return "", true, "" // nothing to hand out: the same as without this step
			}
			all = append(all, &lease{askLease: askLease{slot, creds, addr}, hand: hand, begun: time.Now(), ask: barred, out: true})
			if n, asks := out(); asks > 0 && asks < n {
				mixed = true
			}
		case s >= 'a' && s <= 'c':
			l := all[s-'a']
			cp.noteAllocatedAt(l.slot, l.creds, l.addr, l.begun, l.hand)
			l.accepted, l.answered, mixed = true, true, true
		case s >= 'x' && s <= 'z':
			l := all[s-'x']
			if cp.markSaturatedAt(l.slot, l.creds, l.addr, l.begun, l.hand) > 3*time.Minute {
				later(&latest, time.Now()) // past every window: saturation, and its moment is in the file beside the uses (cookie mode)
			}
			l.answered = true
		case s >= '1' && s <= '3':
			l := all[s-'1']
			cp.release(l.slot, l.creds, l.addr)
			l.out = false
			if l.accepted {
				later(&used, time.Now())
			}
			if mixed {
				later(&latest, time.Now())
			}
			if n, _ := out(); n == 0 {
				mixed = false
			}
		case s == 'W':
			time.Sleep(21 * time.Second)
		case s == 'R':
			renewed = true
			fresh := &TURNCreds{Username: futureUser("renewed"), Password: "p", Address: relayA, Addresses: []string{relayA}}
			cp.mu.Lock()
			cp.placeLocked(0, credPoolEntry{addr: relayA, addrs: []string{relayA}, creds: fresh, ts: time.Now()})
			cp.mu.Unlock()
		case s == 'P':
			paths++
			cp.MarkInUseSlotsForPathChange()
		}
	}
	for _, l := range all {
		if l.out && (l.accepted || !l.ask) {
			later(&used, time.Now())
		}
	}
	if n, _ := out(); n > 0 && mixed {
		later(&latest, time.Now())
	}
	later(&latest, used)
	cp.saveToDisk()
	b, err := os.ReadFile(path)
	if err != nil {
		return "", true, err.Error()
	}
	var f credCacheFile
	if err := json.Unmarshal(b, &f); err != nil {
		return "", true, err.Error()
	}
	said := time.Unix(f.RelayUsedAt[relayA], 0)
	if mode == credCacheModeAnon {
		said = time.Unix(f.Creds[0].UsedOn[relayA], 0)
	}
	if said.Before(used.Add(-time.Second)) || said.After(latest.Add(time.Second)) {
		return "", true, fmt.Sprintf("the file says the seats were last in use %v ago; they were %v ago, and no later than %v ago",
			time.Since(said).Round(time.Second), time.Since(used).Round(time.Second), time.Since(latest).Round(time.Second))
	}
	// The entry's own last use — what the app's seed rule and an older build read.
	if last := time.Unix(f.Creds[0].LastUsedAt, 0); last.After(latest.Add(time.Second)) {
		return "", true, fmt.Sprintf("the entry says it was last in use %v ago; no seat of it was later than %v ago", time.Since(last).Round(time.Second), time.Since(latest).Round(time.Second))
	}
	if n, _ := out(); n < 3 && len(all) < 3 {
		next = "H"
	}
	for i, l := range all {
		if !l.out {
			continue
		}
		if !l.answered {
			next += string(rune('a'+i)) + string(rune('x'+i))
		}
		next += string(rune('1' + i))
	}
	if strings.Count(steps, "W") < 3 {
		next += "W"
	}
	if paths < 1 {
		next += "P"
	}
	if n, _ := out(); n > 0 && !renewed && mode == credCacheModeCookie {
		next += "R"
	}
	return next, latest.Sub(used) < 2*time.Second, ""
}
