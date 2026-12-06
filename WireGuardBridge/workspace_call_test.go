//go:build ios

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/cacggghp/vk-turn-proxy/pkg/proxy"
)

// What the app reads from wgCreateWorkspaceCall: a link under "ok", a captcha
// told as one (by its type, never by its words), everything else an error in
// the error's own words.
func TestWorkspaceCallAnswer(t *testing.T) {
	// A captcha as the WorkSpace front says one: something that IS the
	// front's sentinel, whatever its words.
	captcha := fmt.Errorf("workspace create (vchat.startConversation): %w", proxy.ErrWorkspaceCaptcha)
	cases := []struct {
		name string
		link string
		err  error
		want map[string]interface{}
	}{
		{"a link", "https://calls.myteam.mail.ru/join/AbCdEf-0123_xyzXYZ", nil,
			map[string]interface{}{"status": "ok", "link": "https://calls.myteam.mail.ru/join/AbCdEf-0123_xyzXYZ"}},
		{"a captcha", "", captcha,
			map[string]interface{}{"status": "captcha", "message": captcha.Error()}},
		{"words that only speak of a captcha", "", errors.New("workspace create: a captcha is asked — not solved on this path"),
			map[string]interface{}{"status": "error", "message": "workspace create: a captcha is asked — not solved on this path"}},
		{"a refusal", "", errors.New("workspace step1 (auth/guest): status 40000 nope"),
			map[string]interface{}{"status": "error", "message": "workspace step1 (auth/guest): status 40000 nope"}},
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
		})
	}
}
