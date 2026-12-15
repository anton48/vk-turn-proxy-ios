package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The cache file's stamps over a TCP relay leg (stage 3 of the TCP hold, issue
// #118). The files here are written as JSON text, key by key — as a file on
// disk is: what a reader does with it must not lean on the writer's struct.

// cacheStampFile writes a cache file: one credential in slot 0 on relayA, last
// used `age` ago. leg is the file's relay_leg ("": the field is absent — a
// file from before it); refusedAge > 0 adds a refusal that long ago (cookie
// mode's relay_refused_at).
func cacheStampFile(t *testing.T, mode, leg string, age, refusedAge time.Duration) string {
	t.Helper()
	used := time.Now().Add(-age).Unix()
	entry := map[string]any{"slot": 0, "address": relayA, "addresses": []string{relayA},
		"username": futureUser("from-the-file"), "password": "p", "last_used_at": used}
	f := map[string]any{"version": credCacheVersion, "saved_at": time.Now().Unix(), "mode": mode}
	if mode == credCacheModeCookie {
		f["relay_used_at"] = map[string]int64{relayA: used}
		if refusedAge > 0 {
			f["relay_refused_at"] = map[string]int64{relayA: time.Now().Add(-refusedAge).Unix()}
		}
	} else {
		entry["used_on"] = map[string]int64{relayA: used}
	}
	f["creds"] = []any{entry}
	if leg != "" {
		f["relay_leg"] = leg
	}
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "creds-pool.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// stampLeft: how long slot 0 still waits on relayA's clock.
func stampLeft(cp *credPool) time.Duration {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	until := cp.clockLocked(0, relayA)
	if until.IsZero() {
		return 0
	}
	return time.Until(until)
}

func near(got, want time.Duration) bool { return got > want-3*time.Second && got < want+3*time.Second }

// A stamp of USE written by a pool over TCP and read by a pool over TCP holds
// 190 s — the relay's two minutes for a client that vanished, eight seconds
// for one that vanished with data in flight, and the minute a kill can come
// behind the last save. Every other file keeps the ten minutes: one written
// over UDP (an allocation there runs out its lifetime), one read by a pool
// over UDP, one that does not say (from before the field). In the field
// (builds 513 and 514) a reconnect 71 s and 272 s behind a clean stop made no
// dial at all: both slots waited on the file's ten minutes and iOS ended the
// start at 121 s.
func TestACacheStampWrittenAndReadOverTCPHolds190s(t *testing.T) {
	for _, mode := range []string{credCacheModeCookie, credCacheModeAnon} {
		for _, c := range []struct {
			leg  string
			tcp  bool
			age  time.Duration
			want time.Duration
		}{
			{"tcp", true, 71 * time.Second, 119 * time.Second},
			{"tcp", true, 185 * time.Second, 5 * time.Second},
			{"tcp", true, 195 * time.Second, 0},
			{"tcp", true, 272 * time.Second, 0},
			{"tcp", false, 272 * time.Second, 328 * time.Second}, // read over UDP
			{"udp", true, 272 * time.Second, 328 * time.Second},  // written over UDP
			{"", true, 272 * time.Second, 328 * time.Second},     // a file that does not say
			{"udp", false, 272 * time.Second, 328 * time.Second},
		} {
			t.Run(fmt.Sprintf("%s, written %q, read tcp=%v, %v old", mode, c.leg, c.tcp, c.age), func(t *testing.T) {
				if mode == credCacheModeCookie {
					cookieTestMode(t)
				}
				cp := holdPool(t, 4, cacheStampFile(t, mode, c.leg, c.age, 0), c.tcp)
				if left := stampLeft(cp); !near(left, c.want) {
					t.Fatalf("the slot waits %v more on its relay's clock, want %v", left.Round(time.Second), c.want)
				}
			})
		}
	}
}

// A stamp of a REFUSAL is not a stamp of use: in cookie mode a 486 that was
// saturation is the account's quota on that relay — other devices may hold
// it — and no relay's two minutes end it. It keeps its ten minutes from the
// file whatever the transport, and no ask of the relay overcomes it.
func TestACacheStampOfARefusalKeepsItsTenMinutesOverTCP(t *testing.T) {
	for _, c := range []struct {
		used, refused, want time.Duration
	}{
		{300 * time.Second, 300 * time.Second, 300 * time.Second}, // the refusal alone holds: 600 s behind it
		{100 * time.Second, 500 * time.Second, 100 * time.Second}, // the later end of the two: 600 − 500 against 190 − 100
		{50 * time.Second, 580 * time.Second, 140 * time.Second},  // …and here the use's
	} {
		t.Run(fmt.Sprintf("used %v ago, refused %v ago", c.used, c.refused), func(t *testing.T) {
			cookieTestMode(t)
			cp := holdPool(t, 4, cacheStampFile(t, credCacheModeCookie, "tcp", c.used, c.refused), true)
			if left := stampLeft(cp); !near(left, c.want) {
				t.Fatalf("the slot waits %v more, want %v", left.Round(time.Second), c.want)
			}
			cp.mu.Lock()
			quota := time.Until(cp.quotaUntil[relayA])
			cp.mu.Unlock()
			if want := 600*time.Second - c.refused; !near(quota, want) {
				t.Fatalf("the refusal's own record ends in %v, want %v: an ask of the relay must not overcome it", quota.Round(time.Second), want)
			}
		})
	}
}

func readCacheJSON(t *testing.T, path string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f map[string]any
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

// The file says which relay leg its stamps were made over, and — in cookie
// mode — which of them are refusals.
func TestTheCacheFileNamesItsRelayLegAndItsRefusals(t *testing.T) {
	for _, tcp := range []bool{true, false} {
		t.Run(fmt.Sprintf("tcp=%v", tcp), func(t *testing.T) {
			cookieTestMode(t)
			path := filepath.Join(t.TempDir(), "creds-pool.json")
			cp := holdPool(t, 4, path, tcp)
			creds := seatTen(t, cp, 0, relayA, "saved")
			if cd := cp.markSaturated(0, creds, relayA); cd < time.Minute {
				t.Fatalf("the fixture's 486 benched the slot for %v, want a real cooldown", cd)
			}
			cp.saveToDisk()
			f := readCacheJSON(t, path)
			if want := map[bool]string{true: "tcp", false: "udp"}[tcp]; f["relay_leg"] != want {
				t.Fatalf("the file's relay_leg is %v, want %q", f["relay_leg"], want)
			}
			refused, _ := f["relay_refused_at"].(map[string]any)
			if at, _ := refused[relayA].(float64); time.Since(time.Unix(int64(at), 0)) > 5*time.Second {
				t.Fatalf("the file's relay_refused_at does not hold the refusal of a moment ago: %v", f["relay_refused_at"])
			}
		})
	}
}

// What a pool saves, the next pool reads: a pool over TCP with ten seats out
// saves; a pool started on that file at once waits 190 s, and one started 200 s
// later does not wait.
func TestACacheWrittenOverTCPIsReadBackOverTCP(t *testing.T) {
	cookieTestMode(t)
	path := filepath.Join(t.TempDir(), "creds-pool.json")
	first := holdPool(t, 4, path, true)
	seatTen(t, first, 0, relayA, "first-process")
	first.saveToDisk()
	second := holdPool(t, 4, path, true)
	if left := stampLeft(second); !near(left, 190*time.Second) {
		t.Fatalf("a pool started on the file at once waits %v, want 190 s", left.Round(time.Second))
	}
	// …and the file IT writes is TCP's still: the stamps it loaded were TCP's.
	second.saveToDisk()
	if leg := readCacheJSON(t, path)["relay_leg"]; leg != "tcp" {
		t.Fatalf("a pool over TCP that loaded a TCP file wrote relay_leg %v, want \"tcp\"", leg)
	}
	// 200 s later: the same file, its stamps that much older.
	f := readCacheJSON(t, path)
	for relay, at := range f["relay_used_at"].(map[string]any) {
		f["relay_used_at"].(map[string]any)[relay] = at.(float64) - 200
	}
	for _, e := range f["creds"].([]any) {
		if at, ok := e.(map[string]any)["last_used_at"].(float64); ok {
			e.(map[string]any)["last_used_at"] = at - 200
		}
	}
	b, _ := json.Marshal(f)
	later := filepath.Join(t.TempDir(), "creds-pool.json")
	if err := os.WriteFile(later, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if left := stampLeft(holdPool(t, 4, later, true)); left != 0 {
		t.Fatalf("a pool started 200 s behind the save waits %v more, want none", left.Round(time.Second))
	}
}

// A stamp is not laundered through a save. A pool over TCP that loaded a file
// written over UDP holds its stamps ten minutes — and saves them: the file it
// writes must not call them TCP's, or the next pool would cut them to 190 s
// with the allocations of the UDP process still running out their lifetime.
// Once those stamps are too old to matter the file is TCP's again.
func TestAStampFromAnotherLegIsNotMadeTCPsByASave(t *testing.T) {
	cookieTestMode(t)
	path := cacheStampFile(t, credCacheModeCookie, "udp", 100*time.Second, 0)
	second := holdPool(t, 4, path, true)
	if left := stampLeft(second); !near(left, 500*time.Second) {
		t.Fatalf("the fixture: a pool over TCP on a UDP file waits %v, want 500 s", left.Round(time.Second))
	}
	second.saveToDisk()
	if leg := readCacheJSON(t, path)["relay_leg"]; leg == "tcp" {
		t.Fatal("the save called a UDP process's stamps TCP's")
	}
	if left := stampLeft(holdPool(t, 4, path, true)); !near(left, 500*time.Second) {
		t.Fatalf("the third pool waits %v on the stamp of the UDP process, want 500 s", left.Round(time.Second))
	}
	// Ten minutes behind that stamp it bars nothing any more — and is not
	// written any more: the file is TCP's.
	second.mu.Lock()
	second.otherLegStampsUntil = time.Now().Add(-time.Second)
	second.mu.Unlock()
	second.saveToDisk()
	if leg := readCacheJSON(t, path)["relay_leg"]; leg != "tcp" {
		t.Fatalf("with the other leg's stamps run out the file's relay_leg is %v, want \"tcp\"", leg)
	}
}

// …and the same in anonymous mode, where the stamps are the entries' own: by
// relay (used_on), and the one last use of a file from before that.
func TestAnEntrysStampFromAnotherLegIsNotMadeTCPsByASave(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprintf("legacy=%v", legacy), func(t *testing.T) {
			path := cacheStampFile(t, credCacheModeAnon, "udp", 100*time.Second, 0)
			if legacy { // a file from before used_on: the one last_used_at
				f := readCacheJSON(t, path)
				delete(f["creds"].([]any)[0].(map[string]any), "used_on")
				b, _ := json.Marshal(f)
				if err := os.WriteFile(path, b, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			second := holdPool(t, 4, path, true)
			if left := stampLeft(second); !near(left, 500*time.Second) {
				t.Fatalf("the fixture: a pool over TCP on a UDP file waits %v, want 500 s", left.Round(time.Second))
			}
			second.saveToDisk()
			if leg := readCacheJSON(t, path)["relay_leg"]; leg == "tcp" {
				t.Fatal("the save called a UDP process's stamps TCP's")
			}
		})
	}
}

// A file from before used_on, written over TCP: its one last use is every
// relay's, and holds 190 s like any stamp of use.
func TestALegacyEntrysLastUseHolds190sOverTCP(t *testing.T) {
	path := cacheStampFile(t, credCacheModeAnon, "tcp", 71*time.Second, 0)
	f := readCacheJSON(t, path)
	delete(f["creds"].([]any)[0].(map[string]any), "used_on")
	b, _ := json.Marshal(f)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if left := stampLeft(holdPool(t, 4, path, true)); !near(left, 119*time.Second) {
		t.Fatalf("the slot waits %v more, want 119 s", left.Round(time.Second))
	}
}

// A refusal the file tells of goes on being told: the pool that loaded it
// writes it into its own file while it still bars the relay — and one older
// than its ten minutes bars nothing and is dropped.
func TestARefusalFromTheFileIsSavedAgainWhileItBars(t *testing.T) {
	cookieTestMode(t)
	path := cacheStampFile(t, credCacheModeCookie, "tcp", 300*time.Second, 300*time.Second)
	cp := holdPool(t, 4, path, true)
	cp.saveToDisk()
	refused, _ := readCacheJSON(t, path)["relay_refused_at"].(map[string]any)
	if at, _ := refused[relayA].(float64); !near(time.Since(time.Unix(int64(at), 0)), 300*time.Second) {
		t.Fatalf("the refusal of 300 s ago is not in the file the pool wrote: %v", refused)
	}
	// A refusal the POOL holds that is older than the ten minutes is not written.
	cp.mu.Lock()
	cp.relayRefusedAt[relayB] = time.Now().Add(-700 * time.Second)
	cp.mu.Unlock()
	cp.saveToDisk()
	if refused, _ := readCacheJSON(t, path)["relay_refused_at"].(map[string]any); refused[relayB] != nil || refused[relayA] == nil {
		t.Fatalf("the file's refusals: %v — want the one of 300 s ago alone", refused)
	}
	old := cacheStampFile(t, credCacheModeCookie, "tcp", 700*time.Second, 700*time.Second)
	cp2 := holdPool(t, 4, old, true)
	cp2.mu.Lock()
	bench, quota := cp2.relayBenchUntil[relayA], cp2.quotaUntil[relayA]
	cp2.mu.Unlock()
	if !bench.IsZero() || !quota.IsZero() || stampLeft(cp2) != 0 {
		t.Fatalf("a refusal 700 s old still bars: bench %v, cooldown record %v, the slot waits %v", !bench.IsZero(), !quota.IsZero(), stampLeft(cp2))
	}
}

// In cookie mode the stamps are the RELAYS' and outlive the slots: a relay
// whose slot was dropped is in the file's map alone, with no entry to speak
// for it. Its stamp of another leg keeps the next file from calling itself
// TCP's all the same.
func TestARelaysStampWithNoEntryIsNotMadeTCPsByASave(t *testing.T) {
	cookieTestMode(t)
	path := cacheStampFile(t, credCacheModeCookie, "udp", 100*time.Second, 0)
	f := readCacheJSON(t, path)
	delete(f["creds"].([]any)[0].(map[string]any), "last_used_at")                           // the one entry was never used…
	f["relay_used_at"] = map[string]int64{relayB: time.Now().Add(-100 * time.Second).Unix()} // …and relay B, with no slot left, was
	b, _ := json.Marshal(f)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	cp := holdPool(t, 4, path, true)
	cp.mu.Lock()
	left := time.Until(cp.relayQuarantineUntilLocked(relayB))
	cp.mu.Unlock()
	if !near(left, 500*time.Second) {
		t.Fatalf("the fixture: relay B's clock runs %v more, want 500 s", left.Round(time.Second))
	}
	cp.saveToDisk()
	if leg := readCacheJSON(t, path)["relay_leg"]; leg == "tcp" {
		t.Fatal("the save called a UDP process's relay stamp TCP's")
	}
}

// A reader from before relay_refused_at — an older build put back on the
// phone — knows the one map: the refusal's moment stands in relay_used_at
// too, and is held there the ten minutes such a reader gives every stamp.
func TestARefusalIsStillToldToAReaderOfTheOldMap(t *testing.T) {
	cookieTestMode(t)
	path := filepath.Join(t.TempDir(), "creds-pool.json")
	cp := holdPool(t, 4, path, true)
	cp.mu.Lock()
	cp.relayRefusedAt = map[string]time.Time{relayB: time.Now().Add(-100 * time.Second)}
	cp.mu.Unlock()
	cp.saveToDisk()
	used, _ := readCacheJSON(t, path)["relay_used_at"].(map[string]any)
	if at, _ := used[relayB].(float64); !near(time.Since(time.Unix(int64(at), 0)), 100*time.Second) {
		t.Fatalf("the file's relay_used_at does not hold the refusal of 100 s ago: %v", used)
	}
}

// twoEntryFile: an anonymous cache written over TCP with two credentials —
// slot 0's last used `age0` ago, slot 1's `age1` ago, both on relayA. Returns
// the path and slot 1's credential, as the app's seed would name it.
func twoEntryFile(t *testing.T, age0, age1 time.Duration) (string, *TURNCreds) {
	t.Helper()
	now := time.Now()
	user0, user1 := futureUser("slot-zero"), futureUser("slot-one")
	entry := func(slot int, user string, age time.Duration) map[string]any {
		used := now.Add(-age).Unix()
		return map[string]any{"slot": slot, "address": relayA, "addresses": []string{relayA}, "username": user, "password": "p",
			"last_used_at": used, "used_on": map[string]int64{relayA: used}}
	}
	f := map[string]any{"version": credCacheVersion, "saved_at": now.Unix(), "mode": credCacheModeAnon, "relay_leg": "tcp",
		"creds": []any{entry(0, user0, age0), entry(1, user1, age1)}}
	b, _ := json.Marshal(f)
	path := filepath.Join(t.TempDir(), "creds-pool.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, &TURNCreds{Username: user1, Password: "p", Address: relayA, Addresses: []string{relayA}}
}

// A seed is the SAME credential as its twin loaded from the cache, and what
// the file knew of the twin — when its seats were last held, on which relay —
// is the credential's, not the entry's. The seed took its twin's relays and
// dropped its history: a credential the pool had just put on a 190-s clock was
// handed out at once behind the seed (a csqtt start: the app reads the native
// file, where that credential's use is minutes older, and seeds the csqtt pool
// with it).
func TestASeedKeepsItsTwinsHistory(t *testing.T) {
	for _, legacy := range []bool{false, true} { // the twin's history by relay (used_on), or the one last use of an older file
		t.Run(fmt.Sprintf("legacy=%v", legacy), func(t *testing.T) {
			path := cacheStampFile(t, credCacheModeAnon, "tcp", time.Second, 0)
			f := readCacheJSON(t, path)
			entry := f["creds"].([]any)[0].(map[string]any)
			user := entry["username"].(string)
			if legacy {
				delete(entry, "used_on")
				b, _ := json.Marshal(f)
				if err := os.WriteFile(path, b, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			down := func(bool, int) (string, *TURNCreds, error) { return "", nil, errors.New("the minter is down") } // nothing else to hand out
			cp := newCredPool(ctx, 4, 2*time.Minute, path, down, withControlTCP(true))
			t.Cleanup(func() { cancel(); <-cp.saverDone })
			if left := stampLeft(cp); !near(left, 189*time.Second) {
				t.Fatalf("the fixture: before the seed the slot waits %v, want 189 s", left.Round(time.Second))
			}
			cp.seedSlot(0, relayA, &TURNCreds{Username: user, Password: "p", Address: relayA, Addresses: []string{relayA}})
			if left := stampLeft(cp); !near(left, 189*time.Second) {
				t.Fatalf("behind the seed the slot waits %v on its relay's clock, want 189 s: the seed is the same credential", left.Round(time.Second))
			}
			if addr, _, slot, err := cp.get(0, false); err == nil && slot == 0 {
				t.Fatalf("conn 0 was handed slot 0 (%s) — the credential the pool had just put on its clock", label(addr))
			}
		})
	}
}

// …and the history goes with the seed when it MOVES: the app picks the
// credential of slot 1 (used 272 s ago — free over TCP), the seed takes slot
// 0, the twin in slot 1 is dropped as a duplicate, and the file is saved. Read
// by a pool over UDP that last use still holds its ten minutes; dropped with
// the twin, the credential read as never used.
func TestASeedThatMovesCarriesItsLastUseIntoTheFile(t *testing.T) {
	path, seed := twoEntryFile(t, 10*time.Second, 272*time.Second)
	first := holdPool(t, 4, path, true)
	first.seedSlot(0, relayA, seed)
	first.saveToDisk()
	f := readCacheJSON(t, path)
	var saved map[string]any
	for _, e := range f["creds"].([]any) {
		if e.(map[string]any)["username"] == seed.Username {
			saved = e.(map[string]any)
		}
	}
	if at, _ := saved["last_used_at"].(float64); !near(time.Since(time.Unix(int64(at), 0)), 272*time.Second) {
		t.Fatalf("the seeded credential's entry in the saved file has last_used_at %v, used_on %v — want its last use of 272 s ago", saved["last_used_at"], saved["used_on"])
	}
	udp := holdPool(t, 4, path, false)
	udp.mu.Lock()
	var left time.Duration
	for i := range udp.pool {
		if c := udp.pool[i].creds; c != nil && c.Username == seed.Username {
			if until := udp.clockLocked(i, relayA); !until.IsZero() {
				left = time.Until(until)
			}
		}
	}
	udp.mu.Unlock()
	if !near(left, 328*time.Second) {
		t.Fatalf("a pool over UDP holds the seeded credential %v more, want 328 s (ten minutes behind its last use)", left.Round(time.Second))
	}
}

// A file with no credential left is still a file: after a 486 and the
// invalidation of the last credential it carries the relays' clocks and
// refusals. Its list of credentials is an empty LIST, never null — the app's
// decoder takes null for a broken file, and the backup then left the whole
// cache out.
func TestAFileWithNoCredentialWritesAnEmptyList(t *testing.T) {
	cookieTestMode(t)
	path := filepath.Join(t.TempDir(), "creds-pool.json")
	cp := holdPool(t, 4, path, true)
	cp.mu.Lock()
	cp.relayRefusedAt = map[string]time.Time{relayA: time.Now()}
	cp.mu.Unlock()
	cp.saveToDisk()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f map[string]json.RawMessage
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if got := string(f["creds"]); got != "[]" {
		t.Fatalf("the file's creds is %s, want [] — and its refusals are %s", got, f["relay_refused_at"])
	}
}

// shrunkPoolFile: an anonymous cache written over TCP by a pool of twelve
// slots (thirty connections) of which five are filled — slots 0–3 last used
// ten seconds ago on relayA, slot 4 last used 272 s ago on relayA and named by
// VK with relayB as well. Returns the path and slot 4's credential as the
// app's cache read hands it over: the address, the name and the password.
func shrunkPoolFile(t *testing.T) (string, *TURNCreds) {
	t.Helper()
	now := time.Now()
	var users [5]string // made ONCE: a name carries the second it was made in, and the seed must name slot 4's own
	for slot := range users {
		users[slot] = futureUser(fmt.Sprintf("slot-%d", slot))
	}
	entry := func(slot int, age time.Duration, relays ...string) map[string]any {
		used := now.Add(-age).Unix()
		return map[string]any{"slot": slot, "address": relays[0], "addresses": relays, "username": users[slot], "password": "p",
			"last_used_at": used, "used_on": map[string]int64{relays[0]: used}}
	}
	creds := []any{}
	for slot := 0; slot < 4; slot++ {
		creds = append(creds, entry(slot, 10*time.Second, relayA))
	}
	creds = append(creds, entry(4, 272*time.Second, relayA, relayB))
	f := map[string]any{"version": credCacheVersion, "saved_at": now.Unix(), "mode": credCacheModeAnon, "relay_leg": "tcp", "creds": creds}
	b, _ := json.Marshal(f)
	path := filepath.Join(t.TempDir(), "creds-pool.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, SeedCreds(relayA, users[4], "p", nil)
}

// poolsOfTenConnections: the two ways a pool is built in production — the
// proxy's own and the csqtt bridge's — each over TCP on the cache at path,
// with seed. Ten connections: four slots. build is given the test that OWNS
// the cache's directory: the pool is stopped, and its saver waited for, in
// that test's cleanup — before the directory goes. A save that fails all the
// same fails the test (a pool stopped by an outer test wrote into a directory
// already removed — six «no such file» lines in a green run).
func poolsOfTenConnections(t *testing.T, each func(t *testing.T, build func(t *testing.T, path string, seed *TURNCreds) *credPool)) {
	poolsOfConnections(t, 10, each)
}

// poolsOfConnections: the same for conns connections (thirty: twelve slots).
func poolsOfConnections(t *testing.T, conns int, each func(t *testing.T, build func(t *testing.T, path string, seed *TURNCreds) *credPool)) {
	stopped := func(t *testing.T, stop func()) {
		logged := captureLog(t)
		t.Cleanup(func() {
			stop()
			if n := strings.Count(logged(), "credpool: save: "); n > 0 {
				t.Errorf("the pool's saver failed %d time(s) — the cache's directory was gone before the pool was stopped", n)
			}
		})
	}
	t.Run("the proxy's pool", func(t *testing.T) {
		each(t, func(t *testing.T, path string, seed *TURNCreds) *credPool {
			p := NewProxy(Config{NumConns: conns, PeerAddr: silentPeer(t).String(), CredCachePath: path, SeededTURN: seed})
			stopped(t, func() { p.cancel(); <-p.credPool.saverDone })
			return p.credPool
		})
	})
	t.Run("a pool of its own", func(t *testing.T) {
		each(t, func(t *testing.T, path string, seed *TURNCreds) *credPool {
			down := func(bool, int) (string, *TURNCreds, error) { return "", nil, errors.New("the minter is down") }
			p := NewCredPool(context.Background(), CredPoolConfig{NumConns: conns, CachePath: path, SeededTURN: seed, ControlTCP: true, Fetch: down})
			stopped(t, func() { p.Close(); <-p.cp.saverDone })
			return p.cp
		})
	})
}

// seedAsPlaced: what slot 0 holds behind the constructor — its credential's
// name, the relays it can dial, and how long ago its seats on relayA were
// last held as far as the pool knows (negative: never).
func seedAsPlaced(cp *credPool) (size int, user string, relays []string, usedAgo time.Duration) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	usedAgo = -1
	if c := cp.pool[0].creds; c != nil {
		user = c.Username
		relays = append(relays, cp.candidatesLocked(0)...)
		if at := cp.histLocked(0, relayA).lastUsedAt; !at.IsZero() {
			usedAgo = time.Since(at)
		}
	}
	return len(cp.pool), user, relays, usedAgo
}

// The app picks its seed from the WHOLE cache file; the pool loads only the
// entries whose slot it still has. With Connections lowered between two starts
// (thirty → ten: twelve slots → four) the app's pick can lie beyond the new
// pool — slot 4, free over TCP, where slots 0–3 are still on their clocks. The
// pool left that entry out and then placed the seed bare: one relay of the two
// VK named with it (nothing to fail over to), and no last use (the next file
// said «never used», and a pool over UDP owed it 328 s more).
func TestASeedFromBeyondAShrunkPoolKeepsItsRelaysAndItsHistory(t *testing.T) {
	poolsOfTenConnections(t, func(t *testing.T, build func(*testing.T, string, *TURNCreds) *credPool) {
		for _, legacy := range []bool{false, true} { // the entry's history by relay (used_on), or the one last use of an older file
			t.Run(fmt.Sprintf("legacy=%v", legacy), func(t *testing.T) { seedFromBeyond(t, build, legacy) })
		}
	})
}

func seedFromBeyond(t *testing.T, build func(*testing.T, string, *TURNCreds) *credPool, legacy bool) {
	{
		path, seed := shrunkPoolFile(t)
		if legacy {
			f := readCacheJSON(t, path)
			delete(f["creds"].([]any)[4].(map[string]any), "used_on")
			b, _ := json.Marshal(f)
			if err := os.WriteFile(path, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cp := build(t, path, seed)
		size, user, relays, usedAgo := seedAsPlaced(cp)
		if size != 4 {
			t.Fatalf("the fixture: the pool has %d slots, want 4 — the file's slot 4 must lie beyond it", size)
		}
		if user != seed.Username {
			t.Fatalf("the fixture: slot 0 does not hold the seed")
		}
		second := false
		for _, r := range relays {
			second = second || r == relayB
		}
		if !second {
			t.Errorf("the seed can dial %d relay(s) and the second one VK named with it is not among them — nothing to fail over to", len(relays))
		}
		if usedAgo < 0 {
			t.Errorf("the pool knows of no use of the seed at all, want its last use of 272 s ago")
		} else if !near(usedAgo, 272*time.Second) {
			t.Errorf("the pool knows the seed's last use as %v ago, want 272 s", usedAgo.Round(time.Second))
		}
		// …and where it is met: the file the pool saves, read by a pool over UDP.
		cp.saveToDisk()
		udp := holdPool(t, 4, path, false)
		udp.mu.Lock()
		var left time.Duration
		for i := range udp.pool {
			if c := udp.pool[i].creds; c != nil && c.Username == seed.Username {
				if until := udp.clockLocked(i, relayA); !until.IsZero() {
					left = time.Until(until)
				}
			}
		}
		udp.mu.Unlock()
		if !near(left, 328*time.Second) {
			t.Errorf("a pool over UDP holds the seeded credential %v more, want 328 s (ten minutes behind its last use)", left.Round(time.Second))
		}
	}
}

// …and only the SEED's: an entry beyond the pool is given no slot, and what
// the file knew of it reaches no other credential — a seed fresh from a probe
// stays as the probe made it.
func TestAnEntryBeyondAShrunkPoolIsNobodysButItsOwnSeeds(t *testing.T) {
	poolsOfTenConnections(t, func(t *testing.T, build func(*testing.T, string, *TURNCreds) *credPool) {
		path, beyond := shrunkPoolFile(t)
		probe := SeedCreds(relayA, futureUser("a-fresh-probe"), "p", nil)
		cp := build(t, path, probe)
		size, user, relays, usedAgo := seedAsPlaced(cp)
		if user != probe.Username {
			t.Fatalf("the fixture: slot 0 does not hold the probe's credential")
		}
		if size != 4 {
			t.Errorf("the pool has %d slots, want the four of ten connections: an entry from beyond its size was given one", size)
		}
		if len(relays) != 1 || usedAgo >= 0 {
			t.Errorf("a fresh probe's seed can dial %d relay(s), used before: %v — want one relay and never: another credential's entry reached it", len(relays), usedAgo >= 0)
		}
		cp.mu.Lock()
		held := false
		for i := range cp.pool {
			held = held || (cp.pool[i].creds != nil && cp.pool[i].creds.Username == beyond.Username)
		}
		cp.mu.Unlock()
		if held {
			t.Errorf("the entry from beyond the pool's size was given a slot")
		}
		// A second seed, should one ever come, finds nothing kept from the file.
		cp.seedSlot(1, relayA, SeedCreds(relayA, beyond.Username, "p", nil))
		cp.mu.Lock()
		late := len(cp.candidatesLocked(1))
		cp.mu.Unlock()
		if late != 1 {
			t.Errorf("a later seed of the same name can dial %d relays — what the file knew is the first seed's to take, once", late)
		}
	})
}

// What the seed takes from beyond the pool is the FILE's, of the leg the file
// was written over: a file that names no leg (or UDP) gave stamps that hold
// ten minutes, and the file this pool saves must not call them TCP's — here
// slots 0–3 are about to expire (neither the app nor the pool takes them), so
// the seed's stamp is the only one the pool carries.
func TestASeedsStampFromBeyondThePoolIsNotMadeTCPsByASave(t *testing.T) {
	for _, legacy := range []bool{false, true} { // the stamp by relay (used_on), or an older file's one last use
		t.Run(fmt.Sprintf("legacy=%v", legacy), func(t *testing.T) { seedsStampFromAnotherLeg(t, legacy) })
	}
}

func seedsStampFromAnotherLeg(t *testing.T, legacy bool) {
	poolsOfTenConnections(t, func(t *testing.T, build func(*testing.T, string, *TURNCreds) *credPool) {
		path, seed := shrunkPoolFile(t)
		f := readCacheJSON(t, path)
		delete(f, "relay_leg")
		if legacy {
			delete(f["creds"].([]any)[4].(map[string]any), "used_on")
		}
		for i, e := range f["creds"].([]any)[:4] {
			e.(map[string]any)["username"] = fmt.Sprintf("%d:about-to-expire-%d", time.Now().Add(10*time.Minute).Unix(), i)
		}
		b, _ := json.Marshal(f)
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		cp := build(t, path, seed)
		if _, _, _, usedAgo := seedAsPlaced(cp); !near(usedAgo, 272*time.Second) {
			t.Fatalf("the fixture: the seed's last use is not the file's (known: %v)", usedAgo >= 0)
		}
		cp.saveToDisk()
		if leg, _ := readCacheJSON(t, path)["relay_leg"].(string); leg == credCacheLegTCP {
			t.Fatalf("the saved file calls its stamps TCP's — the seed's came from a file of another leg and holds ten minutes")
		}
	})
}

// oneEntryBeyondFile: a cache with ONE credential, in slot 4 of a larger pool,
// last used on relayA `age` ago — written over leg ("": a file that does not
// say), its history by relay or (legacy) as an older file's one last use.
func oneEntryBeyondFile(t *testing.T, leg string, age time.Duration, legacy bool) string {
	t.Helper()
	used := time.Now().Add(-age).Unix()
	entry := map[string]any{"slot": 4, "address": relayA, "addresses": []string{relayA}, "username": futureUser("left-beyond"), "password": "p", "last_used_at": used}
	if !legacy {
		entry["used_on"] = map[string]int64{relayA: used}
	}
	f := map[string]any{"version": credCacheVersion, "saved_at": time.Now().Unix(), "mode": credCacheModeAnon, "creds": []any{entry}}
	if leg != "" {
		f["relay_leg"] = leg
	}
	b, _ := json.Marshal(f)
	path := filepath.Join(t.TempDir(), "creds-pool.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// An entry beyond the pool that NOBODY takes leaves nothing in the pool — and
// nothing in what the pool says of its own stamps. The loader counted its
// stamp as one «read from a file of another leg», so for ten minutes the file
// this pool wrote named no leg although every stamp in it was the pool's own,
// made over TCP: an old cache written over UDP (or one that does not say), a
// start over TCP with fewer connections and a fresh credential from VK, and
// the next start 272 s later waited 328 s more — the ten minutes that the 190
// s were made to end.
func TestAnEntryBeyondThePoolThatNobodyTakesLeavesTheNewFileItsLeg(t *testing.T) {
	for _, c := range []struct {
		leg    string
		legacy bool
	}{{"udp", false}, {"udp", true}, {"", false}, {"", true}, {"tcp", false}} {
		t.Run(fmt.Sprintf("the old file's leg=%q legacy=%v", c.leg, c.legacy), func(t *testing.T) {
			poolsOfTenConnections(t, func(t *testing.T, build func(*testing.T, string, *TURNCreds) *credPool) {
				path := oneEntryBeyondFile(t, c.leg, 30*time.Second, c.legacy)
				probe := SeedCreds(relayA, futureUser("a-fresh-probe"), "p", nil)
				cp := build(t, path, probe)
				if _, _, slot, err := cp.get(0, false); err != nil || slot != 0 {
					t.Fatalf("the fixture: conn 0 was not seated on the fresh credential (slot %d, %v)", slot, err)
				}
				cp.saveToDisk() // the pool at work: its one credential in use, over TCP
				f := readCacheJSON(t, path)
				creds := f["creds"].([]any)
				if len(creds) != 1 || creds[0].(map[string]any)["username"] != probe.Username {
					t.Fatalf("the fixture: the saved file holds %d credentials, want the fresh one alone", len(creds))
				}
				saved := creds[0].(map[string]any)
				if at, _ := saved["last_used_at"].(float64); at == 0 {
					t.Fatalf("the fixture: the fresh credential's use is not in the saved file")
				}
				if leg, _ := f["relay_leg"].(string); leg != credCacheLegTCP {
					t.Errorf("the file names its leg as %q, want tcp: every stamp in it is this pool's own", leg)
				}
				// …272 s later: the same file with its stamps that much older.
				then := time.Now().Add(-272 * time.Second).Unix()
				saved["last_used_at"] = then
				if on, ok := saved["used_on"].(map[string]any); ok {
					for relay := range on {
						on[relay] = then
					}
				}
				f["saved_at"] = then
				b, _ := json.Marshal(f)
				later := filepath.Join(filepath.Dir(path), "272-seconds-later.json")
				if err := os.WriteFile(later, b, 0o600); err != nil {
					t.Fatal(err)
				}
				next := holdPool(t, 4, later, true)
				if left := stampLeft(next); left != 0 {
					t.Errorf("272 s later a pool over TCP holds the credential %v more, want none — 190 s behind a use over TCP", left.Round(time.Second))
				}
			})
		})
	}
}

// …and only what came from BEYOND the pool is counted at the seed: a twin the
// seed finds IN the pool carries the pool's own stamps as well as the file's
// (the file's were counted at the load) — a use this pool made over TCP is not
// «read from a file of another leg», whoever's seed folds it.
func TestASeedsTwinInThePoolIsNotCountedAsTheFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "creds-pool.json") // no file: nothing read, the pool's stamps are all its own
	cp := holdPool(t, 4, path, true)
	user := futureUser("used-by-this-pool")
	cp.seedSlot(1, relayA, SeedCreds(relayA, user, "p", nil))
	cp.mu.Lock()
	if c := cp.pool[1].creds; c == nil || c.Username != user {
		cp.mu.Unlock()
		t.Fatalf("the fixture: slot 1 does not hold the credential")
	}
	cp.histPtrLocked(1, relayA).lastUsedAt = time.Now() // this pool's own use, over TCP
	cp.mu.Unlock()
	cp.seedSlot(0, relayA, SeedCreds(relayA, user, "p", nil)) // the same credential as a seed: its twin is in the pool
	if _, got, _, usedAgo := seedAsPlaced(cp); got != user || usedAgo < 0 {
		t.Fatalf("the fixture: the seed did not take its twin's use (in slot 0: %v, a use known: %v)", got == user, usedAgo >= 0)
	}
	cp.saveToDisk()
	if leg, _ := readCacheJSON(t, path)["relay_leg"].(string); leg != credCacheLegTCP {
		t.Fatalf("the file names its leg as %q, want tcp: the pool read no stamp from any file", leg)
	}
}

// displacedSeedFile: an anonymous cache of a pool of twelve slots, written
// over leg ("": a file that does not say), five of them filled — slot 0 last
// used 30 s ago, slots 1–3 used 599 s ago (their ten minutes run out within
// the second), slot 4 never used. Returns the path, slot 4's credential as the
// app's cache read hands it over — over TCP it is the app's pick: the first
// entry not on a ten-minute clock — and slot 0's name.
func displacedSeedFile(t *testing.T, leg string) (path string, seed *TURNCreds, slot0 string) {
	t.Helper()
	now := time.Now()
	var users [5]string
	for slot := range users {
		users[slot] = futureUser(fmt.Sprintf("slot-%d", slot))
	}
	creds := []any{}
	for slot, age := range []time.Duration{30 * time.Second, 599 * time.Second, 599 * time.Second, 599 * time.Second, 0} {
		entry := map[string]any{"slot": slot, "address": relayA, "addresses": []string{relayA}, "username": users[slot], "password": "p"}
		if age > 0 {
			used := now.Add(-age).Unix()
			entry["last_used_at"], entry["used_on"] = used, map[string]int64{relayA: used}
		}
		creds = append(creds, entry)
	}
	f := map[string]any{"version": credCacheVersion, "saved_at": now.Unix(), "mode": credCacheModeAnon, "creds": creds}
	if leg != "" {
		f["relay_leg"] = leg
	}
	b, _ := json.Marshal(f)
	path = filepath.Join(t.TempDir(), "creds-pool.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, SeedCreds(relayA, users[4], "p", nil), users[0]
}

// A stamp of another leg bars the file's leg for as long as the pool CARRIES
// it — and an entry the pool has dropped it no longer carries. The seed (the
// app's pick: slot 4, never used) takes slot 0; the credential that stood
// there, used 30 s ago over UDP, has nowhere to go in a pool of four and is
// dropped; slots 1–3 run out their ten minutes; the pool, at work over TCP,
// saves a file in which no stamp of the old leg bars anything. Kept apart from
// the entries, the dropped credential's moment went on barring the leg for 570
// s more: the next start 272 s later waited 328 s.
// With thirty connections the same credential moves to a free slot and stays —
// the file must go on naming no leg, and does.
func TestAStampOfAnotherLegBarsTheFilesLegOnlyWhileThePoolCarriesIt(t *testing.T) {
	for _, c := range []struct {
		leg     string
		conns   int
		carried bool
	}{{"udp", 10, false}, {"", 10, false}, {"udp", 30, true}} {
		t.Run(fmt.Sprintf("the old file's leg=%q connections=%d", c.leg, c.conns), func(t *testing.T) {
			poolsOfConnections(t, c.conns, func(t *testing.T, build func(*testing.T, string, *TURNCreds) *credPool) {
				path, seed, displaced := displacedSeedFile(t, c.leg)
				cp := build(t, path, seed)
				if _, got, _, _ := seedAsPlaced(cp); got != seed.Username {
					t.Fatalf("the fixture: slot 0 does not hold the seed")
				}
				cp.mu.Lock()
				kept := false
				for i := range cp.pool {
					kept = kept || (cp.pool[i].creds != nil && cp.pool[i].creds.Username == displaced)
				}
				cp.mu.Unlock()
				if kept != c.carried {
					t.Fatalf("the fixture: the credential the seed displaced is still in the pool: %v, want %v", kept, c.carried)
				}
				if _, _, slot, err := cp.get(0, false); err != nil || slot != 0 {
					t.Fatalf("the fixture: conn 0 was not seated on the seed (slot %d, %v)", slot, err)
				}
				time.Sleep(1100 * time.Millisecond) // slots 1–3: their ten minutes are out
				cp.saveToDisk()
				f := readCacheJSON(t, path)
				barring := 0 // the old leg's stamps the saved file still holds inside their ten minutes
				for _, e := range f["creds"].([]any) {
					e := e.(map[string]any)
					if at, _ := e["last_used_at"].(float64); e["username"] != seed.Username && at > 0 && time.Since(time.Unix(int64(at), 0)) < credSaturationCooldown {
						barring++
					}
				}
				if want := map[bool]int{false: 0, true: 1}[c.carried]; barring != want {
					t.Fatalf("the fixture: the saved file holds %d stamp(s) of the old leg inside their ten minutes, want %d", barring, want)
				}
				leg, _ := f["relay_leg"].(string)
				if c.carried {
					if leg == credCacheLegTCP {
						t.Errorf("the file names its leg as tcp with a stamp of the old leg still barring in it — that stamp would be cut to 190 s")
					}
					return
				}
				if leg != credCacheLegTCP {
					t.Errorf("the file names its leg as %q, want tcp: no stamp of the old leg in it bars anything", leg)
				}
				// …272 s later: the same file, every stamp that much older.
				older := func(v any) any {
					if at, ok := v.(float64); ok && at > 0 {
						return int64(at) - 272
					}
					return v
				}
				for _, e := range f["creds"].([]any) {
					e := e.(map[string]any)
					e["last_used_at"] = older(e["last_used_at"])
					if on, ok := e["used_on"].(map[string]any); ok {
						for relay := range on {
							on[relay] = older(on[relay])
						}
					}
				}
				f["saved_at"] = older(f["saved_at"])
				b, _ := json.Marshal(f)
				later := filepath.Join(filepath.Dir(path), "272-seconds-later.json")
				if err := os.WriteFile(later, b, 0o600); err != nil {
					t.Fatal(err)
				}
				next := holdPool(t, len(cp.pool), later, true)
				if left := stampLeft(next); left != 0 {
					t.Errorf("272 s later a pool over TCP holds the seed %v more, want none — 190 s behind a use over TCP", left.Round(time.Second))
				}
			})
		})
	}
}

// The line a seed says of its wait names when the seats were last held — from
// the record the wait itself comes from: the credential's own history in
// anonymous mode, the relay's clock in cookie mode. The line read the relay
// clock in both, and that map is empty in anonymous mode: «2562047h… ago».
func TestASeedsWaitIsSaidWithItsRealLastUse(t *testing.T) {
	said := func(t *testing.T, path string) string {
		user := readCacheJSON(t, path)["creds"].([]any)[0].(map[string]any)["username"].(string)
		cp := holdPool(t, 4, path, true)
		logged := captureLog(t)
		cp.seedSlot(0, relayA, SeedCreds(relayA, user, "p", nil))
		for _, l := range strings.Split(logged(), "\n") {
			if strings.Contains(l, "seeded slot 0 is pending") {
				return l
			}
		}
		t.Fatalf("the fixture: the seed's wait was not said at all")
		return ""
	}
	age := regexp.MustCompile(`([0-9hms.]+) ago`)
	for _, mode := range []string{credCacheModeAnon, credCacheModeCookie} {
		t.Run(mode, func(t *testing.T) {
			if mode == credCacheModeCookie {
				cookieTestMode(t)
			}
			line := said(t, cacheStampFile(t, mode, "tcp", time.Second, 0))
			if m := age.FindStringSubmatch(line); m == nil {
				t.Fatalf("the seed's wait is said with no age")
			} else if d, err := time.ParseDuration(m[1]); err != nil || d > 5*time.Second {
				t.Fatalf("the seed's wait is said with a last use %s ago, want about a second", m[1])
			}
			if words := "its relay was used"; strings.Contains(line, words) != (mode == credCacheModeCookie) {
				t.Fatalf("«%s» said in %s mode: %v — the relay's clock is cookie mode's record alone", words, mode, strings.Contains(line, words))
			}
		})
	}
	// A wait the pool knows no use behind (cookie mode: a relay the file says
	// refused, in no map of use) is said without an age, not with the zero time's.
	t.Run("no use known", func(t *testing.T) {
		cookieTestMode(t)
		path := cacheStampFile(t, credCacheModeCookie, "tcp", time.Second, 30*time.Second)
		f := readCacheJSON(t, path)
		delete(f, "relay_used_at")
		delete(f["creds"].([]any)[0].(map[string]any), "last_used_at")
		b, _ := json.Marshal(f)
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if line := said(t, path); age.MatchString(line) {
			t.Fatalf("the seed's wait names an age with no use known: %q", age.FindString(line))
		}
	})
}
