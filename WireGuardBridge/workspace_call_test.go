//go:build ios

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/cacggghp/vk-turn-proxy/pkg/proxy"
)

// What the app reads from wgCreateWorkspaceCall: a link under "ok", a captcha
// and the network's own failure each told as one (by its type, never by its
// words), everything else an error in the error's own words.
func TestWorkspaceCallAnswer(t *testing.T) {
	// A captcha as the WorkSpace front says one: something that IS the
	// front's sentinel, whatever its words.
	captcha := fmt.Errorf("workspace create (vchat.startConversation): %w", proxy.ErrWorkspaceCaptcha)
	// What the app writes to the LOG about a failure is "log" — the front's own
	// words for it — and never the message: these errors were made outside the
	// front, so it knows neither their step nor their kind, and says so.
	const otherFailure = "an unnamed step: another failure — its text is kept out of the log"
	// The network's own failure as the creation says one, wrapped once more on
	// its way as any error may be.
	noHost := fmt.Errorf("on its way: %w", &proxy.WorkspaceNetworkError{Kind: "no such host",
		Err: errors.New(`workspace step1 (auth/guest): Post "https://api.example.invalid/x": dial tcp: lookup api.example.invalid: no such host`)})
	cases := []struct {
		name string
		link string
		err  error
		want map[string]interface{}
	}{
		{"the network's own failure", "", noHost,
			map[string]interface{}{"status": "network", "kind": "no such host", "message": noHost.Error(), "log": otherFailure}},
		{"words that only speak of the network", "", errors.New("workspace step1 (auth/guest): status 50000 no such host upstream"),
			map[string]interface{}{"status": "error", "message": "workspace step1 (auth/guest): status 50000 no such host upstream", "log": otherFailure}},
		{"a link", "https://calls.myteam.mail.ru/join/AbCdEf-0123_xyzXYZ", nil,
			map[string]interface{}{"status": "ok", "link": "https://calls.myteam.mail.ru/join/AbCdEf-0123_xyzXYZ"}},
		{"a captcha", "", captcha,
			map[string]interface{}{"status": "captcha", "message": captcha.Error(), "log": "an unnamed step: a captcha asked"}},
		{"words that only speak of a captcha", "", errors.New("workspace create: a captcha is asked — not solved on this path"),
			map[string]interface{}{"status": "error", "message": "workspace create: a captcha is asked — not solved on this path", "log": otherFailure}},
		{"a refusal", "", errors.New("workspace step1 (auth/guest): status 40000 nope"),
			map[string]interface{}{"status": "error", "message": "workspace step1 (auth/guest): status 40000 nope", "log": otherFailure}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var got map[string]interface{}
			if err := json.Unmarshal([]byte(workspaceCallAnswer(func() (string, error) { return c.link, c.err })), &got); err != nil {
				t.Fatalf("the answer is not JSON: %v", err)
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("answer %v, want %v", got, c.want)
			}
			if c.err != nil {
				if said, _ := got["log"].(string); said == "" || said != proxy.WorkspaceFailureForLog(c.err) || strings.Contains(said, c.err.Error()) {
					t.Errorf("the log's words for the failure are %q — want the front's own, never the error's text", said)
				}
			}
		})
	}
}

// The probe's answer for a failed mint: "message" for the screen, "log" for
// the log file — for an error of another front the two are its text; a dead
// cookie is flagged.
func TestProbeFailure(t *testing.T) {
	plain := errors.New("vkcalls: something refused")
	got := map[string]interface{}{}
	probeFailure(got, plain)
	if want := (map[string]interface{}{"status": "error", "message": plain.Error(), "log": plain.Error()}); !reflect.DeepEqual(got, want) {
		t.Errorf("answer %v, want %v", got, want)
	}
	cookie := fmt.Errorf("the session was refused: %w", proxy.ErrCookieRejected)
	got = map[string]interface{}{}
	probeFailure(got, cookie)
	if got["cookie_rejected"] != true || got["log"] != cookie.Error() || got["message"] != proxy.WorkspaceFailureDetail(cookie) {
		t.Errorf("a dead cookie is answered %v", got)
	}
}
