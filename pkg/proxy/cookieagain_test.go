package proxy

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"sync"
	"testing"
	"time"
)

// Cookie mode: when every relay the minter knows for a slot is one the pool tells
// it to avoid, VK is asked again — it names another pair. Served from the mint of
// minutes ago, a second change of network put both re-mints back on the relays just
// lost and waited for them 46 and 60 s (a phone, build 519); the first, with the
// minter's cache still empty, was back in three.

// fieldRelays models VK and its relays for one account: each mint of a call names
// a pair nobody has seen (or the same one for ever), and a relay seats ten; seats
// lost with their network are held `keeps` longer.
type fieldRelays struct {
	mu       sync.Mutex
	same     bool
	down     bool // VK refuses
	hangs    bool // …or never answers
	keeps    time.Duration
	rnd      *rand.Rand // nil: the sessions end ten milliseconds apart; else in any order, within 1.2 s
	asked    []string   // the links VK was asked for
	askedAt  []time.Time
	inUse    map[string]int
	heldTill map[string][]time.Time
	refused  int
}

func (f *fieldRelays) mint(ctx context.Context, linkID, _ string) (*TURNCreds, error) {
	f.mu.Lock()
	f.asked, f.askedAt = append(f.asked, linkID), append(f.askedAt, time.Now())
	n, down, hangs := len(f.asked), f.down, f.hangs
	if f.same {
		n = len(linkID) // one pair a link
	}
	f.mu.Unlock()
	if hangs {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	time.Sleep(900 * time.Millisecond)
	if down {
		return nil, errors.New("web_token: the network is down")
	}
	pair := []string{fmt.Sprintf("198.51.100.%d:19302", 2*n), fmt.Sprintf("198.51.100.%d:19302", 2*n+1)}
	return &TURNCreds{Username: futureUser(fmt.Sprint("mint-", len(f.asked))), Password: "p", Address: pair[0], Addresses: pair}, nil
}

func (f *fieldRelays) allocate(relay string) bool {
	time.Sleep(60 * time.Millisecond)
	f.mu.Lock()
	defer f.mu.Unlock()
	held := 0
	for _, t := range f.heldTill[relay] {
		if time.Now().Before(t) {
			held++
		}
	}
	if f.inUse[relay]+held >= connsPerSlot {
		f.refused++
		return false
	}
	f.inUse[relay]++
	return true
}

func (f *fieldRelays) lose(relay string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inUse[relay]--
	f.heldTill[relay] = append(f.heldTill[relay], time.Now().Add(f.keeps))
}

// overChanges runs the pool over the cookie minter with ten connections a relay,
// started as the app starts it — the seed and its sibling from the app's own mint —
// through path changes at the given moments, and says how long behind each the last
// connection was back (-1: not before the next one, or 150 s).
// after: called behind the start, once everything is up.
func overChanges(t *testing.T, f *fieldRelays, links int, changes []time.Duration, after func()) (back []time.Duration) {
	t.Helper()
	var urls []string
	for i := 0; i < links; i++ {
		urls = append(urls, "https://vk.ru/call/join/link"+strings.Repeat("x", i+1))
	}
	cookieTestMode(t, urls...)
	standInForVK(f.mint)
	f.inUse, f.heldTill = map[string]int{}, map[string][]time.Time{}
	conns := 20 * links
	ctx, cancel := context.WithCancel(context.Background())
	turn := make(chan struct{}, 1) // one mint at a time, as cookieMu has it: a bubble's clock stands still for whoever waits on a mutex
	var cp *credPool
	cp = newCredPool(ctx, 2*links, 2*time.Minute, "", func(_ bool, slot int) (string, *TURNCreds, error) {
		turn <- struct{}{}
		defer func() { <-turn }()
		mctx, done := context.WithTimeout(context.Background(), 30*time.Second)
		defer done()
		c, err := cookieCredForSlot(mctx, slot, cp.overrideServers(), cp.heldRelaysExcept(slot), cp.quarantinedRelays())
		if err != nil {
			return "", nil, err
		}
		return c.Address, c, nil
	}, withControlTCP(true))
	cp.setColdStartTarget(conns)
	cp.seedSlot(0, relayA, &TURNCreds{Username: futureUser("the-apps-own"), Password: "p", Address: relayA, Addresses: []string{relayA, relayB}})

	var mu sync.Mutex
	up, lastUp := 0, time.Time{}
	lost := make(chan struct{}) // closed at a path change
	var wg sync.WaitGroup
	for conn := 0; conn < conns; conn++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			time.Sleep(time.Duration(conn) * 20 * time.Millisecond)
			for ctx.Err() == nil {
				mu.Lock()
				kicked := lost
				mu.Unlock()
				addr, creds, slot, hand, err := cp.handOut(conn, false)
				if err != nil {
					wake := cp.slotAvailableChannel()
					var park *poolParkError
					var mint *mintFailedError
					if errors.As(err, &park) {
						wake = park.wake
					} else if errors.As(err, &mint) {
						wake = mint.wake
					}
					select {
					case <-wake:
					case <-time.After(30 * time.Second):
					case <-ctx.Done():
					}
					continue
				}
				begun := time.Now()
				if !f.allocate(addr) {
					cp.markSaturatedAt(slot, creds, addr, begun, hand)
					cp.release(slot, creds, addr)
					continue
				}
				cp.noteAllocatedAt(slot, creds, addr, begun, hand)
				mu.Lock()
				up, lastUp = up+1, time.Now()
				mu.Unlock()
				select {
				case <-kicked:
				case <-ctx.Done():
				}
				f.lose(addr)
				mu.Lock()
				up--
				mu.Unlock()
				after := time.Duration(conn) * 10 * time.Millisecond
				if f.rnd != nil {
					f.mu.Lock()
					after = time.Duration(f.rnd.Intn(1200)) * time.Millisecond
					f.mu.Unlock()
				}
				time.Sleep(after)
				cp.release(slot, creds, addr)
			}
		}()
	}
	start := time.Now()
	for i, at := range append([]time.Duration{0}, changes...) {
		time.Sleep(time.Until(start.Add(at)))
		if i > 0 {
			cp.MarkInUseSlotsForPathChange()
			mu.Lock()
			close(lost)
			lost = make(chan struct{})
			mu.Unlock()
		}
		end := start.Add(at + 150*time.Second)
		if i < len(changes) {
			end = start.Add(changes[i])
		}
		time.Sleep(time.Until(end) - time.Second)
		mu.Lock()
		if up == conns {
			back = append(back, lastUp.Sub(start.Add(at)).Round(100*time.Millisecond))
		} else {
			back = append(back, -1)
		}
		mu.Unlock()
		if i == 0 && after != nil {
			after()
		}
	}
	cancel()
	wg.Wait()
	return back
}

// Every change of network, not the first alone.
func TestEveryPathChangeAsksVKForRelaysThatAreFree(t *testing.T) {
	for links := 1; links <= 2; links++ {
		inFakeTime(t, fmt.Sprintf("%d link(s)", links), func(t *testing.T) {
			f := &fieldRelays{keeps: 45 * time.Second}
			back := overChanges(t, f, links, []time.Duration{100 * time.Second, 220 * time.Second, 330 * time.Second, 600 * time.Second}, nil)
			t.Logf("up %v behind the start, then behind each change; VK asked %d times, %d refusals", back, len(f.asked), f.refused)
			for i, b := range back {
				if b < 0 || b > 6*time.Second {
					t.Errorf("after event %d the last connection was back in %v", i, b)
				}
			}
		})
	}
}

// Whatever the order the sessions end in — and so the order the slots are minted in —
// and whatever the moments of the changes: one call link to three.
func TestEveryPathChangeIsOverInSecondsInAnyOrder(t *testing.T) {
	worst, asked := time.Duration(0), 0
	inFakeTime(t, "seeds", func(t *testing.T) {
		for seed := int64(0); seed < 120; seed++ {
			rnd := rand.New(rand.NewSource(seed))
			f := &fieldRelays{keeps: time.Duration(20+rnd.Intn(100)) * time.Second, rnd: rnd}
			var changes []time.Duration
			at := time.Duration(0)
			for i := 0; i < 5; i++ { // apart by more than the pool's cascade window
				at += time.Duration(91+rnd.Intn(200)) * time.Second
				changes = append(changes, at)
			}
			links := 1 + rnd.Intn(3)
			back := overChanges(t, f, links, changes, nil)
			asked += len(f.asked)
			for i, b := range back {
				worst = max(worst, b)
				if b < 0 || b > 9*time.Second {
					t.Errorf("seed %d, %d link(s), changes at %v: after event %d back in %v", seed, links, changes, i, b)
				}
			}
		}
	})
	t.Logf("the slowest %v; VK asked %d times over 120 runs of five changes", worst, asked)
}

// Where asking does not help the tunnel is back when the relays let the seats go, as
// before there was any asking: VK refuses, hangs, or names the same pair again.
func TestAskingVKAgainInVainCostsNothing(t *testing.T) {
	for _, c := range []struct {
		name string
		same bool
		set  func(*fieldRelays)
	}{
		{"VK refuses", false, func(f *fieldRelays) { f.down = true }},
		{"VK never answers", false, func(f *fieldRelays) { f.hangs = true }},
		{"the same pair every time", true, func(*fieldRelays) {}},
	} {
		inFakeTime(t, c.name, func(t *testing.T) {
			changes := []time.Duration{100 * time.Second, 220 * time.Second, 340 * time.Second} // the first fills the minter's cache
			f := &fieldRelays{keeps: 45 * time.Second, same: c.same}
			back := overChangesWith(t, f, changes, c.set)
			t.Logf("up %v; VK asked %d times, %d refusals", back, len(f.asked), f.refused)
			for i, b := range back[2:] {
				if b < 0 || b > 46*time.Second {
					t.Errorf("behind change %d the last connection was back in %v", i+2, b)
				}
			}
		})
	}
}

// overChangesWith: overChanges on one link, VK turning into what set makes of it
// behind the first change.
func overChangesWith(t *testing.T, f *fieldRelays, changes []time.Duration, set func(*fieldRelays)) []time.Duration {
	go func() {
		time.Sleep(changes[0] + 20*time.Second)
		f.mu.Lock()
		set(f)
		f.mu.Unlock()
	}()
	return overChanges(t, f, 1, changes, nil)
}

// A network that comes and goes does not make a request of every change.
func TestVKIsNotAskedAtEveryChangeOfAFlappingNetwork(t *testing.T) {
	inFakeTime(t, "changes 4 to 40 s apart", func(t *testing.T) {
		f := &fieldRelays{keeps: 45 * time.Second}
		var changes []time.Duration
		at := 100 * time.Second
		for i := 0; i < 24; i++ {
			at += time.Duration(4+(i*13)%37) * time.Second
			changes = append(changes, at)
		}
		back := overChanges(t, f, 2, changes, nil)
		last := map[string]time.Time{}
		for i, link := range f.asked {
			if gap := f.askedAt[i].Sub(last[link]); !last[link].IsZero() && gap < cookieAskAgainFloor {
				t.Errorf("one call asked for twice in %v", gap)
			}
			last[link] = f.askedAt[i]
		}
		t.Logf("%d changes, VK asked %d times; behind the last change up in %v", len(changes), len(f.asked), back[len(back)-1])
		if back[len(back)-1] < 0 {
			t.Error("the network stood still and the tunnel did not come back")
		}
	})
}

// What the minter answers for one slot, case by case. Two calls; the first was asked
// for a minute ago and named C and D, which the pool avoids.
func TestWhenTheMinterAsksVKAgain(t *testing.T) {
	links := []string{"https://vk.ru/call/join/one", "https://vk.ru/call/join/two"}
	mint := func(tag string, addrs ...string) *TURNCreds {
		return &TURNCreds{Username: futureUser(tag), Password: "p", Address: addrs[0], Addresses: addrs}
	}
	for _, c := range []struct {
		name        string
		links, slot int
		override    []string
		held, avoid []string
		ago         time.Duration
		stale       bool              // the cached mint is near its expiry
		names       map[string]string // what VK names now, by call
		fails       error
		want        string
		asked       string
	}{
		{"another relay is free", 1, 0, nil, nil, []string{relayC}, time.Minute, false, nil, nil, relayD, ""},
		{"every one is to be avoided", 1, 0, nil, nil, []string{relayC, relayD}, time.Minute, false, map[string]string{"one": relayE}, nil, relayE, "one"},
		{"one to be avoided, the other held by a slot", 1, 0, nil, []string{relayD}, []string{relayC}, time.Minute, false, map[string]string{"one": relayE}, nil, relayE, "one"},
		{"asked a moment ago", 1, 0, nil, nil, []string{relayC, relayD}, 29 * time.Second, false, map[string]string{"one": relayE}, nil, relayC, ""},
		{"the second call's slot asks its own call", 2, 2, nil, nil, []string{relayC, relayD}, time.Minute, false, map[string]string{"one": relayE, "two": relayF}, nil, relayF, "two"},
		{"…behind an override's fixed entry: the first call's second slot", 2, 2, []string{relayO, TURNServersVK}, nil, []string{relayC, relayD}, time.Minute, false, map[string]string{"one": relayE, "two": relayF}, nil, relayE, "one"},
		{"its own call names one to avoid: the next call", 2, 0, nil, nil, []string{relayC, relayD}, time.Minute, false, map[string]string{"one": relayC, "two": relayF}, nil, relayF, "one two"},
		{"asked for the first time just now, and named one to avoid", 1, 0, nil, nil, []string{relayC}, -1, false, map[string]string{"one": relayC}, nil, relayC, "one"},
		{"every one held by other slots", 2, 1, nil, []string{relayC, relayD}, nil, time.Minute, false, map[string]string{"one": relayE}, nil, relayE, "one"},
		{"…and VK refuses", 1, 1, nil, []string{relayC, relayD}, nil, time.Minute, false, nil, errors.New("down"), "", "one"},
		{"…or was asked a moment ago", 1, 1, nil, []string{relayC, relayD}, nil, time.Second, false, map[string]string{"one": relayE}, nil, "", ""},
		{"VK refuses", 1, 0, nil, nil, []string{relayC, relayD}, time.Minute, false, nil, errors.New("down"), relayC, "one"},
		{"the cookie is rejected", 1, 0, nil, nil, []string{relayC, relayD}, time.Minute, false, nil, ErrCookieRejected, relayC, "one"},
		{"a renewal under sessions: one request, and off their relay", 1, 0, nil, []string{relayD}, []string{relayC, relayD}, 7 * time.Hour, true, map[string]string{"one": relayE}, nil, relayE, "one"},
	} {
		inFakeTime(t, c.name, func(t *testing.T) {
			cookieTestMode(t, links[:c.links]...)
			asked := ""
			standInForVK(func(_ context.Context, link, _ string) (*TURNCreds, error) {
				asked = strings.TrimSpace(asked + " " + link)
				if c.fails != nil {
					return nil, c.fails
				}
				return mint("new-"+link, c.names[link]), nil
			})
			old := mint("old", relayC, relayD)
			if c.stale {
				old.Username = userExpiring(10*time.Minute, "old")
			}
			cookieMu.Lock()
			for i, l := range links[:c.links] { // (ago -1: nothing known yet) both calls known already; the second's relays are the first's
				if c.ago < 0 {
					continue
				}
				if i == 0 {
					cookieNoteRelaysLocked(old, cookieLinkID(l))
				}
				cookieCache[cookieLinkID(l)] = &cookieCachedCred{creds: old, at: time.Now().Add(-c.ago)}
			}
			if c.ago >= 0 {
				cookieDiscoverIdx = c.links
			}
			cookieMu.Unlock()
			got, err := cookieCredForSlot(context.Background(), c.slot, c.override, c.held, c.avoid)
			if c.want == "" {
				if err == nil || !strings.Contains(err.Error(), "unfilled") || asked != c.asked {
					t.Fatalf("%v, VK asked for %q; want the slot unfilled, %q", err, asked, c.asked)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.Address != c.want || asked != c.asked {
				t.Fatalf("on %s, VK asked for %q; want %s, %q", label(got.Address), asked, label(c.want), c.asked)
			}
			if fresh := strings.Contains(got.Username, "new-"); fresh != (c.want == relayE || c.want == relayF || c.ago < 0) {
				t.Errorf("its credential is the new mint's: %v", fresh)
			}
		})
	}
}
