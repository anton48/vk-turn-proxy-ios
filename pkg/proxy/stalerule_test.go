package proxy

import (
	"os"
	"strings"
	"testing"
	"time"
)

// The stand below runs the SRTP session. The same note belongs to every session
// kind whose "established" stands behind a handshake the SERVER answered — and
// to no other: the direct transport's line is the relay's answer alone.
func TestEveryAnsweredHandshakeIsNotedAsReceived(t *testing.T) {
	src, err := os.ReadFile("proxy.go")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(src), "\n")
	const call = "p.noteServerAnswered()"
	calls := 0
	for _, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), call) {
			calls++
		}
	}
	answered := []string{"DTLS+TURN session established", "WRAP-A+TURN session established (getconf ok)", "SRTP+TURN session established"}
	for _, say := range answered {
		at := -1
		for i, l := range lines {
			if strings.Contains(l, "log.Printf(") && strings.Contains(l, say) {
				at = i
			}
		}
		if at < 0 {
			t.Errorf("no line says %q — the scan would be vacuous", say)
			continue
		}
		found := false
		for i := at - 1; i >= 0 && i >= at-8; i-- {
			if strings.HasPrefix(strings.TrimSpace(lines[i]), call) {
				found = true
			}
		}
		if !found {
			t.Errorf("%q is said with no %s in the eight lines before it — that session's handshake is not counted as a packet received", say, call)
		}
	}
	if calls != len(answered) {
		t.Errorf("%s is called %d time(s), want %d — once per session kind whose handshake the server answers, and nowhere else (not at the direct transport's allocation)", call, calls, len(answered))
	}
}

// THE DEFECT, as the field showed it (a night of 2026-12-09): every leg of the
// tunnel had gone dark while the phone slept; the wake probe replaced the
// sessions; a minute later — behind the next sleep — every reader's thirty
// seconds had run out, the tunnel's one "last packet received" stamp was more
// than three minutes old, and ALL the sessions were ended as stale: the ones
// made a minute before among them, whose handshake the server had just
// answered. A session was judged by a silence older than itself.
//
// Here: ten production sessions on a peer that never sends; the stamp is put
// 200 s into the past and ONE session is made anew. The server's answer to its
// handshake is traffic received — no reader may end its session when its
// thirty seconds run out.
//
// And the refused arm, on the same stand: with NO session made since, the same
// silence does end a session — the rule is still there.
//
// Slow by the reader's own thirty seconds: it runs only when asked to
// (VKTP_SLOW=1, as tools/test.sh and the sabotage runner do).
func TestASessionIsNotEndedForASilenceOlderThanItself(t *testing.T) {
	if os.Getenv("VKTP_SLOW") == "" {
		t.Skip("a session's read timeout is thirty seconds: set VKTP_SLOW=1 (tools/test.sh and the sabotage runner do)")
	}
	say := captureLog(t)
	s := newTenOnOneIdentity(t, 300*time.Millisecond, true)
	stale := func() int { return strings.Count(say(), "SRTP read timeout, tunnel stale") }
	up := func() int { return strings.Count(say(), "SRTP+TURN session established") }
	// The stand returns at ten ACTIVE sessions, and a session is counted active
	// before it says "established": the ten lines are waited for, not assumed.
	waitUntil(t, "the ten sessions of the stand to say \"established\"", 10*time.Second, func() bool { return up() >= connsPerSlot })
	if n := up(); n != connsPerSlot {
		t.Fatalf("fixture: %d session(s) established as the stand came up, want %d", n, connsPerSlot)
	}
	silence := func() time.Duration { return time.Since(time.Unix(s.p.lastRecvTime.Load(), 0)) }

	s.p.lastRecvTime.Store(time.Now().Add(-200 * time.Second).Unix())
	s.kill(0)
	waitUntil(t, "conn 0's new session", 15*time.Second, func() bool {
		return up() == connsPerSlot+1 && s.p.activeConns.Load() == int32(connsPerSlot)
	})
	remade := time.Now()
	if got := silence(); got > 30*time.Second {
		t.Errorf("the server answered a new session's handshake, and the tunnel still counts %s without a packet received", got.Round(time.Second))
	}
	// Every reader's thirty seconds run out in this wait — the nine that set
	// theirs as the stand came up, and conn 0's, set when its new session began.
	for time.Since(remade) < 33*time.Second && stale() == 0 {
		time.Sleep(200 * time.Millisecond)
	}
	if n := stale(); n != 0 {
		t.Fatalf("%d session(s) ended as stale %s after one of them was made anew — a session is judged by a silence older than itself:\n%s",
			n, time.Since(remade).Round(time.Second), grepLines(say(), "tunnel stale"))
	}
	if n := up(); n != connsPerSlot+1 {
		t.Fatalf("%d session(s) established in all, want %d — something else replaced a session in the wait:\n%s", n, connsPerSlot+1, grepLines(say(), "session ended|killing|zombie"))
	}

	// The refused arm: nothing is made anew, the silence is over three minutes.
	s.p.lastRecvTime.Store(time.Now().Add(-200 * time.Second).Unix())
	waitUntil(t, "a reader to end its session as stale, no session having been made since", 40*time.Second, func() bool { return stale() >= 1 })
	// This wait ran out once in a full run (2026-12-14) and said only that it had:
	// when it does, it says what the stand held — the relay's own count of the
	// Allocates it refused (one 486 is three lines of the log), and counts of
	// fixed labels.
	for deadline := time.Now().Add(20 * time.Second); s.p.activeConns.Load() != int32(connsPerSlot); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			held := say()
			t.Fatalf("timed out waiting for ten sessions again: %d active; the relay refused %d Allocates; the log holds %d stale verdicts, %d sessions ended, %d allocations, %d sleeps behind short failures",
				s.p.activeConns.Load(), s.relay.refused.Load(), stale(), strings.Count(held, "session ended"), strings.Count(held, "TURN relay allocated"), strings.Count(held, "consecutive short failures"))
		}
	}
}
