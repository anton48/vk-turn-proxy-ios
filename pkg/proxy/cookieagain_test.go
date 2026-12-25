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
	down     bool          // VK refuses
	hangs    bool          // …or never answers
	fails    int           // its first answers are refusals
	downTill time.Time     // …or every one until then
	takes    time.Duration // how long an answer takes (0: 900 ms)
	bare     bool          // a start with no seed
	keeps    time.Duration
	rnd      *rand.Rand // nil: the sessions end ten milliseconds apart; else in any order, within 1.2 s
	asked    []string   // the links VK was asked for
	askedAt  []time.Time
	named    int // pairs named so far: asked may be begun anew, a pair never is
	inUse    map[string]int
	heldTill map[string][]time.Time
	refused  int
}

func (f *fieldRelays) mint(ctx context.Context, linkID, _ string) (*TURNCreds, error) {
	f.mu.Lock()
	f.asked, f.askedAt = append(f.asked, linkID), append(f.askedAt, time.Now())
	f.named++
	n, down, hangs := f.named, f.down || len(f.asked) <= f.fails || time.Now().Before(f.downTill), f.hangs
	if f.same {
		n = len(linkID) // one pair a link
	}
	f.mu.Unlock()
	if hangs {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	takes := f.takes
	if takes == 0 {
		takes = 900 * time.Millisecond
	}
	select {
	case <-time.After(takes):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if down {
		return nil, errors.New("web_token: the network is down")
	}
	pair := []string{fmt.Sprintf("198.51.100.%d:19302", 2*n), fmt.Sprintf("198.51.100.%d:19302", 2*n+1)}
	return &TURNCreds{Username: futureUser(fmt.Sprint("mint-", n)), Password: "p", Address: pair[0], Addresses: pair}, nil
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
		mctx, done := context.WithTimeout(context.Background(), 30*time.Second) // it runs while the mint waits for its turn, as the app's does
		defer done()
		turn <- struct{}{}
		defer func() { <-turn }()
		c, err := cookieCredForSlot(mctx, slot, cp.overrideServers(), cp.heldRelaysExcept(slot), cp.quarantinedRelays(), cp.unansweredRelays())
		if err != nil {
			return "", nil, err
		}
		return c.Address, c, nil
	}, withControlTCP(true))
	cp.setColdStartTarget(conns)
	if !f.bare {
		cp.seedSlot(0, relayA, &TURNCreds{Username: futureUser("the-apps-own"), Password: "p", Address: relayA, Addresses: []string{relayA, relayB}})
	}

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
// before there was any asking — VK refuses, hangs, or names the same pair again —
// and a change costs each call ONE request, however many slots are to be filled.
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
		for links := 1; links <= 3; links++ {
			inFakeTime(t, fmt.Sprintf("%s, %d link(s)", c.name, links), func(t *testing.T) {
				changes := []time.Duration{100 * time.Second, 220 * time.Second, 340 * time.Second} // the first fills the minter's cache
				f := &fieldRelays{keeps: 45 * time.Second, same: c.same}
				go func() {
					time.Sleep(changes[0] + 20*time.Second)
					f.mu.Lock()
					c.set(f)
					f.asked, f.askedAt = nil, nil
					f.mu.Unlock()
				}()
				back := overChanges(t, f, links, changes, nil)
				t.Logf("up %v; VK asked %d times over two changes, %d refusals", back, len(f.asked), f.refused)
				for i, b := range back[2:] {
					if b < 0 || b > 47*time.Second {
						t.Errorf("behind change %d the last connection was back in %v", i+2, b)
					}
				}
				f.asksApart(t)
				if len(f.asked) > 2*links {
					t.Errorf("VK asked %d times over two changes of %d call(s)", len(f.asked), links)
				}
			})
		}
	}
}

// asksApart: no call was asked for twice within the floor.
func (f *fieldRelays) asksApart(t *testing.T) { t.Helper(); f.spaced(t, cookieAskAgainFloor) }

func (f *fieldRelays) spaced(t *testing.T, floor time.Duration) {
	t.Helper()
	last := map[string]time.Time{}
	for i, link := range f.asked {
		if gap := f.askedAt[i].Sub(last[link]); !last[link].IsZero() && gap < floor {
			t.Errorf("one call asked for twice in %v", gap)
			return
		}
		last[link] = f.askedAt[i]
	}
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
		f.asksApart(t)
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
			got, err := cookieCredForSlot(context.Background(), c.slot, c.override, c.held, c.avoid, nil)
			if c.want == "" {
				if err == nil || !strings.Contains(err.Error(), "unfilled") || asked != c.asked {
					t.Fatalf("%v, VK asked for %q; want the slot unfilled, %q", err, asked, c.asked)
				}
				if off := new(mintHeldOffError); errors.As(err, &off) != (c.asked == "") {
					t.Fatalf("%v: held off %v, and VK was asked for %q", err, c.asked != "", asked)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.Address != c.want || asked != c.asked {
				t.Fatalf("on %s, VK asked for %q; want %s, %q", label(got.Address), asked, label(c.want), c.asked)
			}
			// …and says whether VK answered FOR THIS mint: a credential out of the cache — VK
			// not asked, or asked in vain — is marked so, and the pool takes no evidence from it.
			if answered := asked != "" && c.fails == nil; got.unasked == answered {
				t.Errorf("VK asked for %q, failed %v — the credential says unasked=%v", asked, c.fails != nil, got.unasked)
			}
			if fresh := strings.Contains(got.Username, "new-"); fresh != (c.want == relayE || c.want == relayF || c.ago < 0) {
				t.Errorf("its credential is the new mint's: %v", fresh)
			}
		})
	}
}

// The relays VK names at an ordinary renewal are known from then on: a change of
// network seconds behind it, too soon for another request, finds them.
func TestTheRelaysOfARenewalAreKnownAtOnce(t *testing.T) {
	inFakeTime(t, "a renewal, then a change 8 s on", func(t *testing.T) {
		cookieTestMode(t)
		names, n := [][]string{{relayA, relayB}, {relayC, relayD}}, 0
		standInForVK(func(context.Context, string, string) (*TURNCreds, error) {
			pair := names[min(n, len(names)-1)]
			n++
			return &TURNCreds{Username: futureUser(fmt.Sprint("mint-", n)), Password: "p", Address: pair[0], Addresses: pair}, nil
		})
		slot := func(s int, held, avoid []string) string {
			c, err := cookieCredForSlot(context.Background(), s, nil, held, avoid, nil)
			if err != nil {
				t.Fatal(err)
			}
			return c.Address
		}
		if a, b := slot(0, nil, nil), slot(1, []string{relayA}, nil); a != relayA || b != relayB {
			t.Fatalf("at first on %s and %s", label(a), label(b))
		}
		time.Sleep(7*time.Hour + 31*time.Minute) // both slots free: renewed in place
		if a, b := slot(0, []string{relayB}, nil), slot(1, []string{relayA}, nil); a != relayA || b != relayB || n != 2 {
			t.Fatalf("renewed onto %s and %s, VK asked %d times", label(a), label(b), n)
		}
		time.Sleep(8 * time.Second)
		lost := []string{relayA, relayB}
		if a, b := slot(0, []string{relayB}, lost), slot(1, []string{relayC}, lost); a != relayC || b != relayD || n != 2 {
			t.Fatalf("behind the change on %s and %s, VK asked %d times; want C and D, named a moment ago", label(a), label(b), n)
		}
	})
}

// A request that failed is not made again at once, whoever asks next: a mint that is
// due is told of that failure, and when VK may be asked: seconds later, for the pool
// hands out none of these credentials any more.
func TestAFailureOfVKIsToldToTheNextMintToo(t *testing.T) {
	down := errors.New("the network is down")
	for _, c := range []struct {
		name  string
		left  time.Duration // what the credential of before has left; 0: there is none
		avoid []string
		floor time.Duration
	}{
		{"a renewal, its relay free", 10 * time.Minute, nil, cookieAskAnewFloor},
		{"a renewal, every relay to be avoided", 10 * time.Minute, []string{relayA, relayB}, cookieAskAnewFloor},
		{"an expired credential", -time.Minute, nil, cookieAskAnewFloor},
		{"…and every relay to be avoided", -time.Minute, []string{relayA, relayB}, cookieAskAnewFloor},
		{"no credential yet", 0, nil, cookieAskAnewFloor},
	} {
		inFakeTime(t, c.name, func(t *testing.T) {
			cookieTestMode(t)
			asked := 0
			var answer error = down
			standInForVK(func(context.Context, string, string) (*TURNCreds, error) {
				asked++
				if answer != nil {
					return nil, answer
				}
				return &TURNCreds{Username: futureUser("new"), Password: "p", Address: relayC, Addresses: []string{relayC, relayD}}, nil
			})
			if c.left != 0 {
				old := &TURNCreds{Username: userExpiring(c.left, "old"), Password: "p", Address: relayA, Addresses: []string{relayA, relayB}}
				cookieMu.Lock()
				link := cookieLinks()[0]
				cookieNoteRelaysLocked(old, link)
				cookieCache[link] = &cookieCachedCred{creds: old, at: time.Now().Add(-7 * time.Hour)}
				cookieDiscoverIdx = 1
				cookieMu.Unlock()
			}
			mint := func(slot int) error {
				_, err := cookieCredForSlot(context.Background(), slot, nil, nil, c.avoid, nil)
				return err
			}
			var off *mintHeldOffError
			if err := mint(0); !errors.Is(err, down) || asked != 1 || errors.As(err, &off) {
				t.Fatalf("the first slot: %v, VK asked %d times; want its failure, a mint that failed", err, asked)
			}
			answer = nil
			from := time.Now().Add(c.floor)
			time.Sleep(c.floor - time.Second)
			if err := mint(1); err == nil || asked != 1 {
				t.Fatalf("the second slot, %v behind: %v, VK asked %d times; want no request and no credential", c.floor-time.Second, err, asked)
			} else if !errors.As(err, &off) || !off.until.Equal(from) {
				t.Errorf("the second slot is told %v; want a mint held off until %v behind the first", err, c.floor)
			} else if c.left != 0 && !errors.Is(err, down) {
				t.Errorf("the second slot is told %v, not what VK's failure was", err)
			}
			time.Sleep(2 * time.Second)
			if err := mint(1); err != nil || asked != 2 {
				t.Fatalf("%v behind: %v, VK asked %d times; want the second request, answered", c.floor+time.Second, err, asked)
			}
		})
	}
}

// A request for other relays that gets no answer is given up long before the mint's
// own time is: its connection waits meanwhile, and everybody else's mint.
func TestARequestThatHangsIsGivenUpSoon(t *testing.T) {
	inFakeTime(t, "VK never answers", func(t *testing.T) {
		cookieTestMode(t)
		standInForVK(func(ctx context.Context, _, _ string) (*TURNCreds, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		})
		old := &TURNCreds{Username: futureUser("old"), Password: "p", Address: relayA, Addresses: []string{relayA, relayB}}
		cookieMu.Lock()
		link := cookieLinks()[0]
		cookieNoteRelaysLocked(old, link)
		cookieCache[link] = &cookieCachedCred{creds: old, at: time.Now().Add(-time.Hour)}
		cookieDiscoverIdx = 1
		cookieMu.Unlock()
		ctx, done := context.WithTimeout(context.Background(), 30*time.Second)
		defer done()
		start := time.Now()
		got, err := cookieCredForSlot(ctx, 0, nil, nil, []string{relayA, relayB}, nil)
		if err != nil || got.Address != relayA || time.Since(start) > 11*time.Second {
			t.Fatalf("%v behind: %v, %v; want the credential of before in ten seconds", time.Since(start), got, err)
		}
	})
}

// A start with no credential at hand whose first requests fail: the bootstrap's next
// attempt asks again — one call has two slots, a slot told of a failure is out for two
// minutes, and half a minute's floor spent both on ONE failed request.
func TestAStartOutlivesAFailedRequest(t *testing.T) {
	for _, c := range []struct {
		links, fails int
		within       time.Duration
	}{
		{1, 0, 2 * time.Second}, {1, 1, 15 * time.Second}, {1, 2, 125 * time.Second},
		{2, 1, 15 * time.Second}, {2, 2, 35 * time.Second}, {2, 3, 35 * time.Second}, {2, 5, 70 * time.Second},
		{3, 1, 15 * time.Second}, {3, 2, 35 * time.Second}, {3, 5, 70 * time.Second},
	} {
		inFakeTime(t, fmt.Sprintf("%d link(s), %d failure(s)", c.links, c.fails), func(t *testing.T) {
			var urls []string
			for i := 0; i < c.links; i++ {
				urls = append(urls, "https://vk.ru/call/join/link"+strings.Repeat("x", i+1))
			}
			cookieTestMode(t, urls...)
			f := &fieldRelays{fails: c.fails}
			standInForVK(f.mint)
			ctx, cancel := context.WithCancel(context.Background())
			var cp *credPool
			cp = newCredPool(ctx, 2*c.links, 2*time.Minute, "", func(_ bool, slot int) (string, *TURNCreds, error) {
				got, err := cookieCredForSlot(ctx, slot, cp.overrideServers(), cp.heldRelaysExcept(slot), cp.quarantinedRelays(), cp.unansweredRelays())
				if err != nil {
					return "", nil, err
				}
				return got.Address, got, nil
			}, withControlTCP(true))
			if _, at, up := bootTo(cp, ctx, cancel, nil); !up || at > c.within || len(f.asked) != c.fails+1 {
				t.Errorf("up=%v %v behind the start, VK asked %d times; want %v at the latest, a request a failure and one more", up, at.Round(100*time.Millisecond), len(f.asked), c.within)
			}
		})
	}
}

// bootOverVK runs the bootstrap's own loop on a pool over the cookie minter, `event`
// called at each of `events` till it is over. old: what the credential the minter has of before has left
// (0: it has none).
func bootOverVK(t *testing.T, f *fieldRelays, links int, old time.Duration, events []time.Duration, event func(*credPool)) (at time.Duration, up bool) {
	t.Helper()
	var urls []string
	for i := 0; i < links; i++ {
		urls = append(urls, "https://vk.ru/call/join/link"+strings.Repeat("x", i+1))
	}
	cookieTestMode(t, urls...)
	standInForVK(f.mint)
	if old != 0 {
		creds := &TURNCreds{Username: userExpiring(old, "old"), Password: "p", Address: relayA, Addresses: []string{relayA, relayB}}
		cookieMu.Lock()
		for _, link := range cookieLinks() {
			cookieNoteRelaysLocked(creds, link)
			cookieCache[link] = &cookieCachedCred{creds: creds, at: time.Now().Add(-7 * time.Hour)}
		}
		cookieDiscoverIdx = links
		cookieMu.Unlock()
	}
	ctx, cancel := context.WithCancel(context.Background())
	var cp *credPool
	cp = newCredPool(ctx, 2*links, 2*time.Minute, "", func(_ bool, slot int) (string, *TURNCreds, error) {
		got, err := cookieCredForSlot(ctx, slot, cp.overrideServers(), cp.heldRelaysExcept(slot), cp.quarantinedRelays(), cp.unansweredRelays())
		if err != nil {
			return "", nil, fmt.Errorf("cookie auth: %w", err)
		}
		return got.Address, got, nil
	}, withControlTCP(true))
	var wg sync.WaitGroup
	for _, e := range events {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case <-time.After(e):
				event(cp)
			case <-ctx.Done():
			}
		}()
	}
	_, at, up = bootTo(cp, ctx, cancel, nil)
	wg.Wait()
	return at, up
}

// A slot is out for a mint's pause for a request of its OWN that failed, not for one it
// was not let make: whatever wakes the bootstrap inside the floor, and whenever, the
// start is not later for it.
func TestAMintHeldOffCostsItsSlotNoPause(t *testing.T) {
	for _, old := range []time.Duration{0, 10 * time.Minute, -time.Minute} {
		for links := 1; links <= 2; links++ {
			inFakeTime(t, fmt.Sprintf("%d link(s), %v left of before", links, old), func(t *testing.T) {
				for _, what := range []struct {
					name string
					do   func(*credPool)
				}{
					{"a path event", func(cp *credPool) { cp.MarkInUseSlotsForPathChange() }},
					{"a wake of the pool", func(cp *credPool) { cp.broadcastSlotAvailable() }},
				} {
					for e := 1000 * time.Millisecond; e <= 11*time.Second; e += 250 * time.Millisecond {
						f := &fieldRelays{fails: 1}
						at, up := bootOverVK(t, f, links, old, []time.Duration{e}, what.do)
						if !up || at > 15*time.Second {
							t.Errorf("%s at %v: up=%v %v behind the start, VK asked %d times", what.name, e, up, at.Round(100*time.Millisecond), len(f.asked))
						}
						f.spaced(t, cookieAskAnewFloor)
					}
				}
			})
		}
	}
}

// A mint that had nothing to ask VK with — its caller's time gone before its turn —
// records no failure, takes no call for discovered, and leaves the next caller free.
func TestAMintWhoseTimeIsOverAsksNothing(t *testing.T) {
	urls := []string{"https://vk.ru/call/join/one", "https://vk.ru/call/join/two", "https://vk.ru/call/join/three", "https://vk.ru/call/join/four"}
	t.Run("three calls hang, the fourth would answer", func(t *testing.T) {
		inFakeTime(t, "", func(t *testing.T) {
			cookieTestMode(t, urls...)
			old := &TURNCreds{Username: futureUser("old"), Password: "p", Address: relayA, Addresses: []string{relayA, relayB}}
			cookieMu.Lock()
			for _, link := range cookieLinks() {
				cookieNoteRelaysLocked(old, link)
				cookieCache[link] = &cookieCachedCred{creds: old, at: time.Now().Add(-time.Hour)}
			}
			cookieDiscoverIdx = len(urls)
			cookieMu.Unlock()
			asked := ""
			standInForVK(func(ctx context.Context, link, _ string) (*TURNCreds, error) {
				asked = strings.TrimSpace(asked + " " + link)
				if ctx.Err() != nil {
					t.Errorf("%s asked with no time to answer", link)
				}
				if link == "four" {
					return &TURNCreds{Username: futureUser("new"), Password: "p", Address: relayC, Addresses: []string{relayC, relayD}}, nil
				}
				<-ctx.Done()
				return nil, ctx.Err()
			})
			mint := func(slot int) string {
				ctx, done := context.WithTimeout(context.Background(), 30*time.Second)
				defer done()
				got, err := cookieCredForSlot(ctx, slot, nil, nil, []string{relayA, relayB}, nil)
				if err != nil {
					t.Fatal(err)
				}
				return got.Address
			}
			if on := mint(0); on != relayA {
				t.Fatalf("the first worker is on %s", label(on))
			}
			time.Sleep(100 * time.Millisecond)
			if on := mint(1); on != relayC || asked != "one two three four" {
				t.Fatalf("the second worker is on %s, VK asked for %q; want C, named by the fourth call", label(on), asked)
			}
		})
	})
	for _, c := range []struct {
		name     string
		left     time.Duration
		asks     int
		renewal  bool     // a credential of before is due for another
		override []string // the slot is a fixed entry's
	}{
		{"no time", 0, 0, false, nil},
		{"less than a request takes", 1999 * time.Millisecond, 0, false, nil},
		{"just enough", 2 * time.Second, 1, false, nil},
		{"a renewal", time.Second, 0, true, nil},
		{"a fixed entry of an override", time.Second, 0, false, []string{relayC}},
	} {
		t.Run(c.name, func(t *testing.T) {
			inFakeTime(t, "", func(t *testing.T) {
				cookieTestMode(t, urls[:2]...)
				asked := 0
				standInForVK(func(_ context.Context, link, _ string) (*TURNCreds, error) {
					if asked++; link != "one" {
						t.Errorf("%s asked for first: the first call was taken for discovered", link)
					}
					return &TURNCreds{Username: futureUser("new"), Password: "p", Address: relayC, Addresses: []string{relayC, relayD}}, nil
				})
				if c.renewal {
					cookieMu.Lock()
					link := cookieLinks()[0]
					cookieCache[link] = &cookieCachedCred{at: time.Now().Add(-7 * time.Hour), creds: &TURNCreds{Username: userExpiring(10*time.Minute, "old"), Password: "p", Address: relayC, Addresses: []string{relayC}}}
					cookieNoteRelaysLocked(cookieCache[link].creds, link)
					cookieMu.Unlock()
				}
				ctx, done := context.WithTimeout(context.Background(), c.left)
				defer done()
				_, err := cookieCredForSlot(ctx, 0, c.override, nil, nil, nil)
				var off *mintHeldOffError
				if asked != c.asks || (err == nil) != (c.asks == 1) || err != nil && (!errors.As(err, &off) || off.until.After(time.Now())) {
					t.Fatalf("VK asked %d times, %v; want %d, and a mint held off for nobody", asked, err, c.asks)
				}
				if got, err := cookieCredForSlot(context.Background(), 0, c.override, nil, nil, nil); err != nil || got.Address != relayC || asked != 1 {
					t.Fatalf("the next mint: %v, VK asked %d times", err, asked)
				}
			})
		})
	}
}

// A slot left with no relay because VK was asked a moment ago is held off until the
// FIRST of the calls may be asked for again.
func TestASlotLeftUnfilledByTheFloorSaysUntilWhen(t *testing.T) {
	for _, ago := range [][]time.Duration{{3 * time.Second, 20 * time.Second}, {20 * time.Second, 3 * time.Second}} {
		inFakeTime(t, fmt.Sprintf("asked %v ago", ago), func(t *testing.T) {
			cookieTestMode(t, "https://vk.ru/call/join/one", "https://vk.ru/call/join/two")
			old := &TURNCreds{Username: futureUser("old"), Password: "p", Address: relayA, Addresses: []string{relayA, relayB}}
			cookieMu.Lock()
			for i, link := range cookieLinks() {
				cookieNoteRelaysLocked(old, link)
				cookieCache[link] = &cookieCachedCred{creds: old, at: time.Now().Add(-ago[i])}
			}
			cookieDiscoverIdx = 2
			cookieMu.Unlock()
			for _, left := range []time.Duration{30 * time.Second, time.Second} { // …with no time left as with all of it: no call is one there was no time for
				ctx, done := context.WithTimeout(context.Background(), left)
				_, err := cookieCredForSlot(ctx, 2, nil, []string{relayA, relayB}, nil, nil)
				done()
				if off := new(mintHeldOffError); !errors.As(err, &off) || off.late || !off.until.Equal(time.Now().Add(10*time.Second)) {
					t.Fatalf("%v left: %v; want a mint held off for ten seconds, and not late", left, err)
				}
			}
		})
	}
}

// What the pool makes of a mint that was held off: a pause to the moment VK may be
// asked, the parked woken then — by a connection's own mint and by the grower's.
func TestTheMintPauseOfAMintHeldOffEndsWhenVKMayBeAsked(t *testing.T) {
	failed := errors.New("down")
	for _, c := range []struct {
		name string
		err  func() error
		want time.Duration
	}{
		{"a mint that failed", func() error { return failed }, 2 * time.Minute},
		{"held off for 4 s", func() error {
			return fmt.Errorf("x: %w", &mintHeldOffError{until: time.Now().Add(4 * time.Second), err: failed})
		}, 4 * time.Second},
		{"held off until a moment past", func() error { return &mintHeldOffError{until: time.Now().Add(-time.Second), err: failed} }, time.Millisecond},
		{"held off for longer than a pause", func() error { return &mintHeldOffError{until: time.Now().Add(time.Hour), err: failed} }, 2 * time.Minute},
	} {
		for _, grower := range []bool{false, true} {
			inFakeTime(t, fmt.Sprintf("%s, grower=%v", c.name, grower), func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				cp := newCredPool(ctx, 1, 2*time.Minute, "", func(bool, int) (string, *TURNCreds, error) { return "", nil, c.err() })
				wake := cp.slotAvailableChannel()
				start := time.Now()
				if grower {
					cp.tryFill(0, false, 0)
				} else if _, _, _, _, err := cp.handOut(0, false); !errors.Is(err, failed) || isNetworkClassFailure(err) != (c.want == 2*time.Minute && !strings.Contains(c.name, "held")) {
					t.Fatalf("%v, the network's class: %v", err, isNetworkClassFailure(err))
				}
				<-wake
				if got := time.Since(start); got != c.want {
					t.Errorf("the parked woken %v behind; want %v", got, c.want)
				}
			})
		}
	}
}

// The search for a slot's OWN relay gives up nothing it has met on the way: with slots 0,
// 1 and 3 waiting on their relays' clocks and slot 2 empty, the first of two calls names
// free relays — however late, and whatever becomes of the second — and the start is up.
func TestAFreeRelayInHandOutlivesTheSearchForAnother(t *testing.T) {
	for _, second := range []string{"answers", "fails", "hangs"} {
		for _, first := range []time.Duration{900 * time.Millisecond, 10 * time.Second, 27 * time.Second, 28 * time.Second, 28500 * time.Millisecond, 29500 * time.Millisecond} {
			inFakeTime(t, fmt.Sprintf("the first call in %v, the second %s", first, second), func(t *testing.T) {
				cookieTestMode(t, "https://vk.ru/call/join/one", "https://vk.ru/call/join/two")
				standInForVK(func(ctx context.Context, link, _ string) (*TURNCreds, error) {
					takes, pair := first, []string{relayD, relayE}
					if link == "two" {
						takes, pair = 300*time.Millisecond, []string{relayF, relayO}
						if second == "hangs" {
							takes = time.Hour
						}
					}
					select {
					case <-time.After(takes):
					case <-ctx.Done():
						return nil, ctx.Err()
					}
					if link == "two" && second == "fails" {
						return nil, errors.New("down")
					}
					return &TURNCreds{Username: futureUser("new-" + link), Password: "p", Address: pair[0], Addresses: pair}, nil
				})
				ctx, cancel := context.WithCancel(context.Background())
				var cp *credPool
				cp = newCredPool(ctx, 4, 2*time.Minute, "", func(_ bool, slot int) (string, *TURNCreds, error) {
					mctx, done := context.WithTimeout(context.Background(), 30*time.Second)
					defer done()
					got, err := cookieCredForSlot(mctx, slot, nil, cp.heldRelaysExcept(slot), cp.quarantinedRelays(), cp.unansweredRelays())
					if err != nil {
						return "", nil, err
					}
					return got.Address, got, nil
				}, withControlTCP(true))
				cp.mu.Lock()
				for slot, relay := range map[int]string{0: relayA, 1: relayB, 3: relayC} {
					cp.pool[slot] = credPoolEntry{addr: relay, addrs: []string{relay}, creds: &TURNCreds{Username: futureUser("cached"), Password: "p", Address: relay, Addresses: []string{relay}}, ts: time.Now()}
					cp.pool[slot].availableAt = time.Now().Add(10 * time.Minute)
				}
				cp.mu.Unlock()
				if _, at, up := bootTo(cp, ctx, cancel, nil); !up || at > 31*time.Second || at > first+11*time.Second {
					t.Errorf("up=%v %v behind the start", up, at.Round(10*time.Millisecond))
				}
			})
		}
	}
}

// …but a relay the pool avoids is none in hand: the slot is not left on it while
// another call may name a better one, nor put on it in place of a renewal that failed.
// (Where a call that was to be discovered fails, it is what the slot has: taken.)
func TestARelayToAvoidIsNoRelayInHand(t *testing.T) {
	avoid := []string{relayA, relayB}
	for _, c := range []struct {
		name    string
		takes   time.Duration // the first call, naming the two to avoid
		renewal bool          // …or it is known, its relays free, its credential due for another; the second call's are to be avoided
		late    bool
	}{
		{"the time runs out behind the first call", 28500 * time.Millisecond, false, true},
		{"a renewal fails", 0, true, false},
	} {
		inFakeTime(t, c.name, func(t *testing.T) {
			cookieTestMode(t, "https://vk.ru/call/join/one", "https://vk.ru/call/join/two")
			answers := false
			standInForVK(func(_ context.Context, link, _ string) (*TURNCreds, error) {
				if link == "two" && answers {
					return &TURNCreds{Username: futureUser("two"), Password: "p", Address: relayC, Addresses: []string{relayC, relayD}}, nil
				}
				time.Sleep(c.takes)
				if link == "two" || c.renewal {
					return nil, errors.New("down")
				}
				return &TURNCreds{Username: futureUser("one"), Password: "p", Address: relayA, Addresses: avoid}, nil
			})
			slot := 2
			if c.renewal {
				slot = 0
				cookieMu.Lock()
				for i, link := range cookieLinks() {
					creds := &TURNCreds{Username: userExpiring(10*time.Minute, "due"), Password: "p", Addresses: []string{relayC}}
					if i == 1 {
						creds = &TURNCreds{Username: futureUser("good"), Password: "p", Addresses: avoid}
					}
					cookieNoteRelaysLocked(creds, link)
					cookieCache[link] = &cookieCachedCred{creds: creds, at: time.Now().Add(-time.Hour)}
				}
				cookieDiscoverIdx = 2
				cookieMu.Unlock()
			}
			ctx, done := context.WithTimeout(context.Background(), 30*time.Second)
			defer done()
			got, err := cookieCredForSlot(ctx, slot, nil, nil, avoid, nil)
			if off := new(mintHeldOffError); err == nil || errors.As(err, &off) != c.late {
				t.Fatalf("%v, %v; want no credential, the mint held off: %v", got, err, c.late)
			}
			if answers = true; c.late {
				if got, err := cookieCredForSlot(context.Background(), slot, nil, nil, avoid, nil); err != nil || got.Address != relayC {
					t.Fatalf("the next worker: %v, %v; want the relay the second call names", got, err)
				}
			}
		})
	}
}

// A slot whose mint failed keeps the relay it was to have: the next slots look further,
// and VK is asked for another call — not for the one that fails, over and over.
func TestASlotWhoseMintFailedKeepsItsRelay(t *testing.T) {
	inFakeTime(t, "", func(t *testing.T) {
		cookieTestMode(t, "https://vk.ru/call/join/one", "https://vk.ru/call/join/two")
		asked := ""
		standInForVK(func(_ context.Context, link, _ string) (*TURNCreds, error) {
			asked = strings.TrimSpace(asked + " " + link)
			if link == "one" {
				return nil, errors.New("down")
			}
			return &TURNCreds{Username: futureUser("two"), Password: "p", Address: relayC, Addresses: []string{relayC, relayD}}, nil
		})
		cookieMu.Lock()
		for _, link := range cookieLinks() { // both known, both due for another, the second's relays the first's
			creds := &TURNCreds{Username: userExpiring(10*time.Minute, "due"), Password: "p", Addresses: []string{relayA, relayB}}
			cookieNoteRelaysLocked(creds, link)
			cookieCache[link] = &cookieCachedCred{creds: creds, at: time.Now().Add(-time.Hour)}
		}
		cookieDiscoverIdx = 2
		cookieMu.Unlock()
		for slot := 0; slot < 2; slot++ {
			if got, err := cookieCredForSlot(context.Background(), slot, nil, nil, nil, nil); err == nil {
				t.Fatalf("slot %d: %v", slot, got)
			}
			time.Sleep(cookieAskAnewFloor)
		}
		if got, err := cookieCredForSlot(context.Background(), 2, nil, nil, nil, nil); err != nil || got.Address != relayC || asked != "one one two" {
			t.Fatalf("slot 2: %v, %v, VK asked for %q; want the second call's relay", got, err, asked)
		}
	})
}

// A free relay is in hand only with a credential the pool will hand out. One whose
// credential is over is a request still to be made: it does not cut the search for
// another short, and where that request fails the slot is not left with nothing.
func TestAFreeRelayWithNoGoodCredentialIsNotInHand(t *testing.T) {
	for _, c := range []struct {
		name   string
		left   time.Duration // of the first call's credential; the call answers no more
		second time.Duration // the second call names C and D, so long after it is asked
		want   string
		in     time.Duration
	}{
		{"a good credential: B, the search cut at ten seconds", 7 * time.Hour, 11 * time.Second, relayB, 10 * time.Second},
		{"ten minutes left: the second call's, though it takes eleven seconds", 10 * time.Minute, 11 * time.Second, relayC, 11 * time.Second},
		{"…or nine", 10 * time.Minute, 9 * time.Second, relayC, 9 * time.Second},
		{"expired", -time.Minute, 11 * time.Second, relayC, 11 * time.Second},
	} {
		inFakeTime(t, c.name, func(t *testing.T) {
			cookieTestMode(t, "https://vk.ru/call/join/one", "https://vk.ru/call/join/two")
			standInForVK(func(ctx context.Context, link, _ string) (*TURNCreds, error) {
				if link == "one" {
					return nil, errors.New("down")
				}
				select {
				case <-time.After(c.second):
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				return &TURNCreds{Username: futureUser("two"), Password: "p", Address: relayC, Addresses: []string{relayC, relayD}}, nil
			})
			old := &TURNCreds{Username: userExpiring(c.left, "one"), Password: "p", Address: relayA, Addresses: []string{relayA, relayB}}
			cookieMu.Lock()
			cookieNoteRelaysLocked(old, "one")
			cookieCache["one"] = &cookieCachedCred{creds: old, at: time.Now().Add(-7 * time.Hour)}
			cookieDiscoverIdx = 1
			cookieMu.Unlock()
			ctx, done := context.WithTimeout(context.Background(), 30*time.Second)
			defer done()
			start := time.Now()
			got, err := cookieCredForSlot(ctx, 2, nil, []string{relayA}, nil, nil) // A's ten seats are another slot's
			if err != nil || got.Address != c.want || time.Since(start) != c.in {
				t.Fatalf("%v, %v, %v behind; want %s in %v", got, err, time.Since(start), label(c.want), c.in)
			}
		})
	}
}

// …and a call that fails further on does not take it either: its own call is asked for
// the credential, and may well answer.
func TestAFreeRelayWhoseCredentialIsDueIsStillAskedFor(t *testing.T) {
	inFakeTime(t, "", func(t *testing.T) {
		cookieTestMode(t, "https://vk.ru/call/join/one", "https://vk.ru/call/join/two")
		asked := ""
		standInForVK(func(_ context.Context, link, _ string) (*TURNCreds, error) {
			asked = strings.TrimSpace(asked + " " + link)
			if link == "two" {
				return nil, errors.New("down")
			}
			return &TURNCreds{Username: futureUser("renewed"), Password: "p", Address: relayA, Addresses: []string{relayA, relayB}}, nil
		})
		old := &TURNCreds{Username: userExpiring(10*time.Minute, "one"), Password: "p", Address: relayA, Addresses: []string{relayA, relayB}}
		cookieMu.Lock()
		cookieNoteRelaysLocked(old, "one")
		cookieCache["one"] = &cookieCachedCred{creds: old, at: time.Now().Add(-7 * time.Hour)}
		cookieDiscoverIdx = 1
		cookieMu.Unlock()
		got, err := cookieCredForSlot(context.Background(), 2, nil, []string{relayA}, nil, nil)
		if err != nil || got.Address != relayB || !strings.HasSuffix(got.Username, "renewed") || asked != "two one" {
			t.Fatalf("%v, %v, VK asked for %q; want B with its call's credential renewed", got, err, asked)
		}
	})
}

// The list keeps one call an address, the first that named it. When that call's
// credential is over and another call has named the same address with a good one, the
// address is served with that — its place in the list, and the order of choosing, as before.
func TestAnAddressTwoCallsNameIsServedByTheGoodCredential(t *testing.T) {
	for _, left := range []time.Duration{-time.Minute, 10 * time.Minute} {
		inFakeTime(t, fmt.Sprintf("the first call's credential has %v left", left), func(t *testing.T) {
			cookieTestMode(t, "https://vk.ru/call/join/one", "https://vk.ru/call/join/two")
			asked := ""
			standInForVK(func(_ context.Context, link, _ string) (*TURNCreds, error) {
				asked = strings.TrimSpace(asked + " " + link)
				if link == "one" {
					return nil, errors.New("down")
				}
				return &TURNCreds{Username: futureUser("two"), Password: "p", Address: relayA, Addresses: []string{relayA, relayB}}, nil
			})
			old := &TURNCreds{Username: userExpiring(left, "one"), Password: "p", Address: relayA, Addresses: []string{relayA, relayB}}
			cookieMu.Lock()
			cookieNoteRelaysLocked(old, "one")
			cookieCache["one"] = &cookieCachedCred{creds: old, at: time.Now().Add(-7 * time.Hour)}
			cookieDiscoverIdx = 1
			cookieMu.Unlock()
			for slot, want := range []string{relayA, relayB} {
				got, err := cookieCredForSlot(context.Background(), slot+2, nil, nil, nil, nil)
				if err != nil || got.Address != want || !strings.HasSuffix(got.Username, "two") {
					t.Fatalf("slot %d: %v, %v; want %s with the second call's credential", slot+2, got, err, label(want))
				}
			}
			if asked != "two" {
				t.Errorf("VK asked for %q; want the second call once, and the first not at all — its addresses have a credential", asked)
			}
			cookieMu.Lock()
			first := cookieRelayList[0]
			cookieMu.Unlock()
			if first.address != relayA || first.linkID != "one" || len(cookieRelayList) != 2 {
				t.Errorf("the list: %v", cookieRelayList)
			}
		})
	}
}

// A fixed entry of an override is no call's relay: when the call its slot takes its
// credential from does not answer, another call's good one serves it.
func TestAFixedEntryIsServedByAnyGoodCredential(t *testing.T) {
	inFakeTime(t, "", func(t *testing.T) {
		cookieTestMode(t, "https://vk.ru/call/join/one", "https://vk.ru/call/join/two")
		standInForVK(func(_ context.Context, link, _ string) (*TURNCreds, error) {
			if link == "one" {
				return nil, errors.New("down")
			}
			return &TURNCreds{Username: futureUser("two"), Password: "p", Address: relayA, Addresses: []string{relayA, relayB}}, nil
		})
		override := []string{relayO, relayF}
		if got, err := cookieCredForSlot(context.Background(), 0, override, nil, nil, nil); err == nil {
			t.Fatalf("the precondition: slot 0 of the first call, which is down, got %v", got)
		}
		if got, err := cookieCredForSlot(context.Background(), 1, override, nil, nil, nil); err != nil || got.Address != relayF {
			t.Fatalf("slot 1: %v, %v", got, err)
		}
		time.Sleep(cookieAskAnewFloor)
		if got, err := cookieCredForSlot(context.Background(), 0, override, nil, nil, nil); err != nil || got.Address != relayO || !strings.HasSuffix(got.Username, "two") {
			t.Fatalf("slot 0: %v, %v; want its own relay with the second call's credential", got, err)
		}
	})
}

// With nothing to fall back on, the call asked first has the mint's whole time. When it
// uses that up and fails, the mint is late, not failed: the next worker asks the next
// call at once — the one that has just failed is kept from it by its floor.
func TestAMintThatRanOutOfTimeBehindASlowCallIsLate(t *testing.T) {
	for _, wait := range []time.Duration{11 * time.Second, 28 * time.Second, 28500 * time.Millisecond, 31 * time.Second} {
		inFakeTime(t, fmt.Sprintf("the first call fails after %v", wait), func(t *testing.T) {
			cookieTestMode(t, "https://vk.ru/call/join/one", "https://vk.ru/call/join/two")
			asked := ""
			standInForVK(func(ctx context.Context, link, _ string) (*TURNCreds, error) {
				asked = strings.TrimSpace(asked + " " + link)
				if link == "two" { // slot 3's own call: asked first
					select {
					case <-time.After(wait):
						return nil, errors.New("down")
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				time.Sleep(300 * time.Millisecond)
				return &TURNCreds{Username: futureUser("new"), Password: "p", Address: relayE, Addresses: []string{relayE, relayF}}, nil
			})
			cookieMu.Lock()
			for i, link := range cookieLinks() {
				p := [][]string{{relayA, relayB}, {relayC, relayD}}[i]
				c := &TURNCreds{Username: futureUser(link), Password: "p", Address: p[0], Addresses: p}
				cookieNoteRelaysLocked(c, link)
				cookieCache[link] = &cookieCachedCred{creds: c, at: time.Now().Add(-time.Hour)}
			}
			cookieDiscoverIdx = 2
			cookieMu.Unlock()
			held := []string{relayA, relayB, relayC, relayD} // every known relay is another slot's
			start := time.Now()
			for worker := 1; ; worker++ {
				ctx, done := context.WithTimeout(context.Background(), 30*time.Second)
				got, err := cookieCredForSlot(ctx, 3, nil, held, nil, nil)
				done()
				if off := new(mintHeldOffError); errors.As(err, &off) && off.late && worker == 1 && !off.until.After(time.Now()) {
					continue // the next worker, at once
				}
				want := min(int(wait/time.Millisecond), 30000) + 300
				if err != nil || got.Address != relayE || asked != "two one" || time.Since(start) != time.Duration(want)*time.Millisecond {
					t.Fatalf("worker %d, %v behind: %v, %v, VK asked for %q; want the next call's relay 300 ms behind the first call's failure", worker, time.Since(start), got, err, asked)
				}
				return
			}
		})
	}
}

// …and so it is with a relay picked that has no credential which is good: every
// credential in its last ten minutes, D free and to be avoided, the rest held. The
// request for other relays goes to D's call first and hangs; there is no time for the
// other call. Asking D's call once more for a credential meets the floor of that very
// request — and read as "asked, and met the floor", the mint had failed.
func TestAMintLateWithARelayAndNoCredentialIsLate(t *testing.T) {
	for _, wait := range []time.Duration{28 * time.Second, 28500 * time.Millisecond, 31 * time.Second} {
		inFakeTime(t, fmt.Sprintf("the second call fails after %v", wait), func(t *testing.T) {
			cookieTestMode(t, "https://vk.ru/call/join/one", "https://vk.ru/call/join/two")
			asked := ""
			standInForVK(func(ctx context.Context, link, _ string) (*TURNCreds, error) {
				asked = strings.TrimSpace(asked + " " + link)
				if link == "two" {
					select {
					case <-time.After(wait):
						return nil, errors.New("down")
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				time.Sleep(300 * time.Millisecond)
				return &TURNCreds{Username: futureUser("new"), Password: "p", Address: relayE, Addresses: []string{relayE, relayF}}, nil
			})
			cookieMu.Lock()
			for i, link := range cookieLinks() {
				p := [][]string{{relayA, relayB}, {relayC, relayD}}[i]
				c := &TURNCreds{Username: userExpiring(10*time.Minute, link), Password: "p", Address: p[0], Addresses: p}
				cookieNoteRelaysLocked(c, link)
				cookieCache[link] = &cookieCachedCred{creds: c, at: time.Now().Add(-7 * time.Hour)}
			}
			cookieDiscoverIdx = 2
			cookieMu.Unlock()
			start := time.Now()
			for worker := 1; ; worker++ {
				ctx, done := context.WithTimeout(context.Background(), 30*time.Second)
				got, err := cookieCredForSlot(ctx, 3, nil, []string{relayA, relayB, relayC}, []string{relayD}, nil)
				done()
				if off := new(mintHeldOffError); errors.As(err, &off) && off.late && worker == 1 && !off.until.After(time.Now()) {
					continue // the next worker, at once
				}
				want := min(int(wait/time.Millisecond), 30000) + 300
				if err != nil || got.Address != relayE || asked != "two one" || time.Since(start) != time.Duration(want)*time.Millisecond {
					t.Fatalf("worker %d, %v behind: %v, %v, VK asked for %q; want the first call's relay 300 ms behind the second call's failure", worker, time.Since(start), got, err, asked)
				}
				return
			}
		})
	}
}

// A request for other relays is cut at ten seconds only when the relay THIS mint will
// hand out has a credential that is good. A is preferred and to be avoided, its call's
// credential over; C is free, to be avoided too, with a good one — no ground to hurry:
// behind the cut it is A's call that is asked, not C that is taken.
func TestARequestIsCutShortOnlyForTheRelayThatWillBeHandedOut(t *testing.T) {
	for _, takes := range []time.Duration{9 * time.Second, 11 * time.Second} {
		inFakeTime(t, fmt.Sprintf("the first call answers in %v", takes), func(t *testing.T) {
			cookieTestMode(t, "https://vk.ru/call/join/one", "https://vk.ru/call/join/two")
			standInForVK(func(ctx context.Context, link, _ string) (*TURNCreds, error) {
				if link != "one" {
					return nil, errors.New("down")
				}
				select {
				case <-time.After(takes):
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				return &TURNCreds{Username: futureUser("new"), Password: "p", Address: relayE, Addresses: []string{relayE, relayF}}, nil
			})
			cookieMu.Lock()
			for i, link := range cookieLinks() {
				p := [][]string{{relayA, relayB}, {relayC, relayD}}[i]
				c := &TURNCreds{Username: userExpiring([]time.Duration{10 * time.Minute, 7 * time.Hour}[i], link), Password: "p", Address: p[0], Addresses: p}
				cookieNoteRelaysLocked(c, link)
				cookieCache[link] = &cookieCachedCred{creds: c, at: time.Now().Add(-7 * time.Hour)}
			}
			cookieDiscoverIdx = 2
			cookieMu.Unlock()
			ctx, done := context.WithTimeout(context.Background(), 30*time.Second)
			defer done()
			start := time.Now()
			got, err := cookieCredForSlot(ctx, 0, nil, []string{relayB, relayD}, []string{relayA, relayC}, nil)
			if err != nil || got.Address != relayE || time.Since(start) != takes {
				t.Fatalf("%v, %v, %v behind; want E in %v", got, err, time.Since(start), takes)
			}
		})
	}
}

// A relay in hand is ANY relay that is ready, not the preferred one alone: B is free and
// preferred, its call's credential over; D is free with a good one. The third call hangs.
func TestTheRelayInHandIsAnyThatIsReady(t *testing.T) {
	for _, c := range []struct {
		left, in time.Duration
	}{{30 * time.Second, 10 * time.Second}, {time.Second, 0}} {
		inFakeTime(t, fmt.Sprintf("%v left", c.left), func(t *testing.T) {
			cookieTestMode(t, "https://vk.ru/call/join/one", "https://vk.ru/call/join/two", "https://vk.ru/call/join/three")
			standInForVK(func(ctx context.Context, link, _ string) (*TURNCreds, error) {
				if link != "three" {
					return nil, errors.New("down")
				}
				<-ctx.Done()
				return nil, ctx.Err()
			})
			cookieMu.Lock()
			for i, link := range cookieLinks()[:2] {
				p := [][]string{{relayA, relayB}, {relayC, relayD}}[i]
				creds := &TURNCreds{Username: userExpiring([]time.Duration{10 * time.Minute, 7 * time.Hour}[i], link), Password: "p", Address: p[0], Addresses: p}
				cookieNoteRelaysLocked(creds, link)
				cookieCache[link] = &cookieCachedCred{creds: creds, at: time.Now().Add(-time.Hour)}
			}
			cookieDiscoverIdx = 2
			cookieMu.Unlock()
			ctx, done := context.WithTimeout(context.Background(), c.left)
			defer done()
			start := time.Now()
			got, err := cookieCredForSlot(ctx, 4, nil, []string{relayA, relayC}, nil, nil)
			if err != nil || got.Address != relayD || time.Since(start) != c.in {
				t.Fatalf("%v, %v, %v behind; want D in %v", got, err, time.Since(start), c.in)
			}
		})
	}
}

// The choice on record, pinned: a request that fails AHEAD of the others — a call to be
// discovered, with nothing in hand but a relay to avoid whose credential is over —
// ends the mint with time left. The other call is the next attempt's.
func TestARequestThatFailsAheadEndsTheMint(t *testing.T) {
	inFakeTime(t, "", func(t *testing.T) {
		cookieTestMode(t, "https://vk.ru/call/join/one", "https://vk.ru/call/join/two", "https://vk.ru/call/join/three")
		asked := ""
		standInForVK(func(_ context.Context, link, _ string) (*TURNCreds, error) {
			asked = strings.TrimSpace(asked + " " + link)
			if link == "two" {
				return nil, errors.New("down")
			}
			return &TURNCreds{Username: futureUser("new"), Password: "p", Address: relayE, Addresses: []string{relayE, relayF}}, nil
		})
		old := &TURNCreds{Username: userExpiring(10*time.Minute, "one"), Password: "p", Address: relayA, Addresses: []string{relayA, relayB}}
		cookieMu.Lock()
		cookieNoteRelaysLocked(old, "one")
		cookieCache["one"] = &cookieCachedCred{creds: old, at: time.Now().Add(-7 * time.Hour)}
		cookieDiscoverIdx = 1
		cookieMu.Unlock()
		_, err := cookieCredForSlot(context.Background(), 2, nil, []string{relayA}, []string{relayB}, nil)
		if off := new(mintHeldOffError); err == nil || errors.As(err, &off) || asked != "two" {
			t.Fatalf("%v, VK asked for %q; want a mint that failed, the second call asked and no other", err, asked)
		}
	})
}

// What a mint leaves its slot with, over every small world: calls that answer at once or
// late, fail, hang, or name relays already known; relays held by other slots or to be
// avoided; a call known already; any time left. 🚫 A slot is never turned away with a
// free relay known that comes with a credential of the pool's; and it is turned away as
// FAILED only for a request of its own that failed, or with every call asked for.
func TestWhatAMintLeavesItsSlotWith(t *testing.T) {
	// again: the next worker, at once, with all its time — is it seated?
	again := func(slot int, held, avoid []string) bool {
		ctx, done := context.WithTimeout(context.Background(), 30*time.Second)
		defer done()
		_, err := cookieCredForSlot(ctx, slot, nil, held, avoid, nil)
		return err == nil
	}
	type answer struct {
		takes time.Duration
		fails bool
		names []string
	}
	pair := [][]string{{relayA, relayB}, {relayC, relayD}}
	var answers [2][]answer
	for i := range answers {
		answers[i] = []answer{
			{300 * time.Millisecond, false, pair[i]},
			{300 * time.Millisecond, true, nil},
			{28500 * time.Millisecond, false, pair[i]},
			{28500 * time.Millisecond, true, nil},
			{11 * time.Second, false, pair[i]},
			{time.Hour, true, nil},
			{300 * time.Millisecond, false, pair[0]},
		}
	}
	answers[0] = append(answers[0], answer{11 * time.Second, false, pair[1]}) // asked again, it names another pair — late
	for i := range answers {
		answers[i] = append(answers[i], answer{300 * time.Millisecond, false, []string{relayE, relayF}}) // …or a pair nobody has
		answers[i] = append(answers[i], answer{11 * time.Second, false, []string{relayE, relayF}})       // …a second behind a request cut short
	}
	inFakeTime(t, "", func(t *testing.T) {
		worlds, seated, off, failed, ahead := 0, 0, 0, 0, 0
		for slot := 0; slot < 4; slot++ {
			for _, one := range answers[0] {
				for _, two := range answers[1] {
					for bits := 0; bits < 1<<8; bits++ { // each relay: held, to be avoided
						for _, known := range []time.Duration{0, time.Second, time.Minute, 7*time.Hour + 50*time.Minute, -time.Minute, -time.Hour, -2 * time.Hour} { // the first call answered so long ago (0: never; < 0: the second known as well — both a minute ago, the first nearly eight hours ago, or both)
							both, twoDue := known < 0, known == -2*time.Hour
							if known == -time.Minute {
								known = time.Minute
							} else if both {
								known = 7*time.Hour + 50*time.Minute
							}
							for _, left := range []time.Duration{time.Second, 11 * time.Second, 30 * time.Second} {
								if bits&(bits>>4)&15 != 0 || (one.takes > time.Second && left == time.Second) {
									continue
								}
								worlds++
								SetVKCookieAuth(true, "remixsid=x", []string{"https://vk.ru/call/join/one", "https://vk.ru/call/join/two"})
								var held, avoid []string
								for i, r := range []string{relayA, relayB, relayC, relayD} {
									if bits&(1<<i) != 0 {
										held = append(held, r)
									}
									if bits&(16<<i) != 0 {
										avoid = append(avoid, r)
									}
								}
								asked := map[string]bool{}
								ownFailed, requests := false, 0
								standInForVK(func(ctx context.Context, link, _ string) (*TURNCreds, error) {
									a := one
									if link == "two" {
										a = two
									}
									asked[link] = true
									requests++
									select {
									case <-time.After(a.takes):
									case <-ctx.Done():
										ownFailed = true
										return nil, ctx.Err()
									}
									if a.fails {
										ownFailed = true
										return nil, errors.New("down")
									}
									return &TURNCreds{Username: futureUser(link), Password: "p", Address: a.names[0], Addresses: a.names}, nil
								})
								if known != 0 {
									cookieMu.Lock()
									creds := &TURNCreds{Username: userExpiring(8*time.Hour-known, "known"), Password: "p", Address: relayA, Addresses: pair[0]}
									cookieCache["one"] = &cookieCachedCred{creds: creds, at: time.Now().Add(-known)}
									cookieNoteRelaysLocked(creds, "one")
									cookieDiscoverIdx = 1
									if both {
										creds := &TURNCreds{Username: futureUser("known too"), Password: "p", Address: relayC, Addresses: pair[1]}
										at := time.Now().Add(-time.Minute)
										if twoDue {
											creds.Username, at = userExpiring(10*time.Minute, "known too"), time.Now().Add(-known)
										}
										cookieCache["two"] = &cookieCachedCred{creds: creds, at: at}
										cookieNoteRelaysLocked(creds, "two")
										cookieDiscoverIdx = 2
									}
									cookieMu.Unlock()
								}
								barred := strings.Join(append(append([]string{}, held...), avoid...), " ")
								inHand := false // a relay free, none to avoid, with a credential that is good — before anybody is asked
								for i, p := range pair {
									for _, addr := range p {
										if (i == 0 && (known == time.Second || known == time.Minute) || i == 1 && both && !twoDue) && !strings.Contains(barred, addr) {
											inHand = true
										}
									}
								}
								ctx, done := context.WithTimeout(context.Background(), left)
								start := time.Now()
								got, err := cookieCredForSlot(ctx, slot, nil, held, avoid, nil)
								took := time.Since(start)
								done()
								what := fmt.Sprintf("slot %d, the calls %+v and %+v, the first known for %v, both %v (the second due: %v), %v left, held %d avoided %d, asked %v: %v behind, %v", slot, one, two, known, both, twoDue, left, len(held), len(avoid), asked, took, err)
								// With a relay in hand nothing is waited for longer than a request for
								// a better one, whichever relay is preferred, and nothing fails.
								if inHand && (err != nil || took > cookieAskAgainTimeout) {
									t.Fatal("a relay in hand, and the slot kept waiting or turned away: ", what)
								}
								if err == nil {
									seated++
									if strings.Contains(strings.Join(held, " "), got.Address) {
										t.Fatal("a relay another slot holds: ", what)
									}
									continue
								}
								free := ""
								cookieMu.Lock()
								for _, cc := range cookieCache { // whichever call it came with
									for _, addr := range cc.credential().addresses() {
										if !strings.Contains(barred, addr) && credsValid(cc.creds) {
											free = addr
										}
									}
								}
								cookieMu.Unlock()
								if free != "" {
									t.Fatal("turned away with a free relay known: ", what)
								}
								// …nor while a call would have named one in the time there was — the
								// other call answering at once, or not to be asked, or failing BEHIND it.
								// (🚫 Not: a call that fails AHEAD of this one — the first to be
								// discovered, or the slot's own, due for a renewal. That ends the mint,
								// and the next call is the next attempt's: a choice on record.)
								for i, a := range []answer{one, two} {
									other := []answer{two, one}[i]
									quick := other.takes <= time.Second && !(other.fails && (i == 0 || known == 0 || known > time.Hour && (slot < 2 || both))) || i == 1 && known == time.Second
									if !a.fails && quick && a.takes+3*time.Second <= left && (i == 1 || known == 0 || known > time.Second) {
										for _, addr := range a.names {
											if !strings.Contains(barred, addr) {
												t.Fatalf("turned away %v before call %d would have named a free relay: %s", a.takes, i+1, what)
											}
										}
									}
								}
								if h := new(mintHeldOffError); errors.As(err, &h) {
									off++
									if ownFailed && !h.late || h.until.After(time.Now().Add(cookieAskAgainFloor)) {
										t.Fatal("held off behind a request of its own that failed, or for too long: ", what)
									}
									// Late is for the next worker to go on: it asks VK for something, or is
									// seated. A mint with nothing left to ask is not late.
									if before := requests; h.late && !again(slot, held, avoid) && requests == before {
										t.Fatal("late, and the next worker has nothing to ask: ", what)
									}
								} else if failed++; took <= left-cookieLeastTime && again(slot, held, avoid) {
									// …with time left it may be: a request that failed AHEAD of the others
									// ended the mint, and the next call is the next attempt's. A choice on
									// record, counted here.
									ahead++
								} else if took > left-cookieLeastTime && again(slot, held, avoid) {
									// A mint that failed is one the next worker cannot do better than: tried
									// again AT ONCE with all its time — the call that has just failed is
									// kept from it by its floor — it must not be seated. 🚫 Where the time
									// ran out it never is: such a mint is late.
									t.Fatal("failed for want of time, and the next worker is seated at once: ", what)
								} else if !ownFailed && (known == 0 && !asked["one"] || !asked["two"]) {
									t.Fatal("failed, with no failure of its own and a call not asked for: ", what)
								} else if both && known == time.Minute && !(asked["one"] && asked["two"]) {
									// Both known, no credential due: nothing ends the mint but having asked
									// every call. One that ran out of time behind a slow call is LATE.
									t.Fatal("failed with a call it had no time left to ask: ", what)
								}
							}
						}
					}
				}
			}
		}
		t.Logf("%d worlds: %d seated, %d held off, %d failed — %d of them with time left and the next worker seated at once", worlds, seated, off, failed, ahead)
		cookieTestMode(t)
	})
}
