package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
