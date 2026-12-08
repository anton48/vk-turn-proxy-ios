package proxy

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// The fixture's values: every secret of the chain carries the word FIXTURE,
// so one search of a log or an error finds any of them.
const (
	wsCode       = "AbCdEf-0123_xyzXYZ"
	wsLink       = "https://calls.myteam.mail.ru/join/" + wsCode
	wsGuestToken = "GUEST-TOKEN-FIXTURE-aaaa"
	wsSN         = "guest-sn-FIXTURE@example"
	wsAimsid     = "AIMSID-FIXTURE-bbbb"
	wsCallToken  = "CALL-TOKEN-FIXTURE-cccc"
	wsSessionKey = "SESSION-KEY-FIXTURE-dddd"
	wsTurnUser   = "2000000000:100200300400"
	wsTurnPass   = "TURN-PASS-FIXTURE-eeee"

	wsKeyGuest   = "u.myteam.vmailru.net/api/v150/rapi/auth/guest"
	wsKeySession = "u.myteam.vmailru.net/api/v150/wim/aim/startSession"
	wsKeyToken   = "u.myteam.vmailru.net/api/v150/rapi/okcalls/getAuthToken"
	wsKeyLogin   = "calls.okcdn.ru/fb.do#auth.anonymLogin"
	wsKeyJoin    = "calls.okcdn.ru/fb.do#vchat.joinConversationByLink"
	wsKeyHangup  = "calls.okcdn.ru/fb.do#vchat.hangupConversation"
	wsConvID     = "CONV-ID-FIXTURE-gggg"
)

// wsRequest is one request the fake received.
type wsRequest struct {
	key                        string // host + path, and "#method" at okcdn
	ctype, origin, referer, ua string
	form                       neturl.Values
	json                       map[string]interface{}
	accept                     string // Accept-Encoding
}

// fakeWorkspace stands in for BOTH hosts of the chain — the WorkSpace API and
// okcdn — behind the session client's test seam (every dial leads to it,
// whatever host the request names; the request's own Host says which it was
// meant for). It records every request and answers each from a table.
type fakeWorkspace struct {
	mu      sync.Mutex
	reqs    []wsRequest
	answers map[string]string
	hold    map[string]chan struct{} // a request of this key is answered only when its channel is closed
	status  map[string]int           // a request of this key is answered with this HTTP status (200 when unset)
	cut     map[string]int           // the next N requests of this key are RECEIVED and their answers die on the way
	coding  map[string]string        // a request of this key is answered with this Content-Encoding over the body AS IT IS — a body that is not what its header says
	onward  map[string]string        // a request of this key is answered 307 with this Location: the service sends the request on
	packed  map[string]string        // a request of this key is answered with its body REALLY packed in this coding (gzip, deflate, br, zstd), the header set
	trim    map[string]int           // … and with this many of the packed body's LAST bytes left out — the declared length is that of what is sent: every byte arrives, the stream inside is short
}

func newFakeWorkspace(t *testing.T) *fakeWorkspace {
	t.Helper()
	f := &fakeWorkspace{status: map[string]int{}, cut: map[string]int{}, coding: map[string]string{}, onward: map[string]string{}, packed: map[string]string{}, trim: map[string]int{}, answers: map[string]string{
		wsKeyGuest:   `{"status":{"code":20000},"results":{"token":"` + wsGuestToken + `","sn":"` + wsSN + `","ts":1700000123}}`,
		wsKeySession: `{"response":{"statusCode":200,"data":{"aimsid":"` + wsAimsid + `"}}}`,
		wsKeyToken:   `{"status":{"code":20000},"results":{"token":"` + wsCallToken + `","apiServer":"https://calls.okcdn.ru"}}`,
		wsKeyLogin:   `{"session_key":"` + wsSessionKey + `","uid":"1"}`,
		wsKeyHangup:  `{}`, // the service's answer to a hang-up that was taken: an empty object
		wsKeyJoin: `{"id":"` + wsConvID + `","token":"JOIN-TOKEN-FIXTURE-ffff","turn_server":{"username":"` + wsTurnUser + `","credential":"` + wsTurnPass +
			`","urls":["turn:203.0.113.7:19302?transport=udp","turn:203.0.113.9:19302?transport=udp"]},"stun_server":{"urls":["stun:203.0.113.1:19302"]}}`,
	}}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		req := wsRequest{
			key:     r.Host + r.URL.Path,
			ctype:   r.Header.Get("Content-Type"),
			origin:  r.Header.Get("Origin"),
			referer: r.Header.Get("Referer"),
			ua:      r.Header.Get("User-Agent"),
			accept:  r.Header.Get("Accept-Encoding"),
		}
		if strings.HasPrefix(req.ctype, "application/json") {
			_ = json.Unmarshal(raw, &req.json)
		} else {
			req.form, _ = neturl.ParseQuery(string(raw))
			if m := req.form.Get("method"); m != "" {
				req.key += "#" + m
			}
		}
		f.mu.Lock()
		f.reqs = append(f.reqs, req)
		answer, ok := f.answers[req.key]
		held := f.hold[req.key]
		status, cut, coding, onward := f.status[req.key], f.cut[req.key] > 0, f.coding[req.key], f.onward[req.key]
		packed, trim := f.packed[req.key], f.trim[req.key]
		if cut {
			f.cut[req.key]--
		}
		f.mu.Unlock()
		if held != nil {
			<-held
		}
		if onward != "" {
			w.Header().Set("Location", onward)
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		if cut && packed != "" {
			// A really packed answer that dies half-way: the declared length
			// is the whole body's.
			body := packBody(packed, []byte(answer))
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", packed)
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			_, _ = w.Write(body[:len(body)/2])
			return
		}
		if cut {
			// The request was taken; the answer promises more than is sent.
			w.Header().Set("Content-Type", "application/json")
			if coding != "" {
				w.Header().Set("Content-Encoding", coding)
			}
			w.Header().Set("Content-Length", "4096")
			_, _ = w.Write([]byte(`{"id":"`))
			return
		}
		if !ok {
			http.Error(w, "the fake has no answer for "+req.key, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if coding != "" {
			w.Header().Set("Content-Encoding", coding)
		}
		if packed != "" {
			body := packBody(packed, []byte(answer))
			body = body[:len(body)-trim]
			w.Header().Set("Content-Encoding", packed)
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			if status != 0 {
				w.WriteHeader(status)
			}
			_, _ = w.Write(body)
			return
		}
		if status != 0 {
			w.WriteHeader(status)
		}
		_, _ = w.Write([]byte(answer))
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	// The session client's seam is fakeVK's: lend it this server.
	seam := &fakeVK{release: make(chan struct{}), srv: srv}
	t.Cleanup(func() { close(seam.release); srv.Close() })
	useFakeVK(t, seam)
	// The hang-up runs in line here, so that a test sees its request when the
	// mint returns; the test of the background run puts production's back.
	workspaceLeave = func(hangup func()) { hangup() }
	t.Cleanup(func() { workspaceLeave = leaveInBackground })
	if cookieAuthEnabled.Load() {
		t.Fatal("cookie mode is on at the start of a WorkSpace test — another test left it")
	}
	return f
}

func (f *fakeWorkspace) requests() []wsRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]wsRequest(nil), f.reqs...)
}

func (f *fakeWorkspace) keys() []string {
	var out []string
	for _, r := range f.requests() {
		out = append(out, r.key)
	}
	return out
}

// The whole chain on a WorkSpace link: six requests, in order, each in the
// web client's shape — and NOT ONE to a VK host. The credential that comes
// back is the join answer's, its two relays cleaned as on every other path;
// the sixth request takes the mint's guest out of the call it joined.
func TestWorkspaceMintAsksTheSixRequestsAndNothingElse(t *testing.T) {
	f := newFakeWorkspace(t)
	logged := captureLog(t)

	creds, err := GetVKCreds(wsLink, nil, "", "", 0, 0, "", "")
	if err != nil {
		t.Fatalf("the mint failed: %v", err)
	}
	if creds.Username != wsTurnUser || creds.Password != wsTurnPass {
		t.Error("the credential is not the join answer's")
	}
	wantAddrs := []string{"203.0.113.7:19302", "203.0.113.9:19302"}
	if !reflect.DeepEqual(creds.Addresses, wantAddrs) || creds.Address != wantAddrs[0] {
		t.Errorf("addresses %v (first %q), want %v", creds.Addresses, creds.Address, wantAddrs)
	}

	reqs := f.requests()
	wantKeys := []string{wsKeyGuest, wsKeySession, wsKeyToken, wsKeyLogin, wsKeyJoin, wsKeyHangup}
	if !reflect.DeepEqual(f.keys(), wantKeys) {
		t.Fatalf("requests:\n got %v\nwant %v", f.keys(), wantKeys)
	}
	for i, r := range reqs {
		if r.origin != "https://myteam.mail.ru" || r.referer != "https://myteam.mail.ru/" {
			t.Errorf("request %d: Origin %q, Referer %q — not the web client's", i+1, r.origin, r.referer)
		}
		if r.ua == "" || r.ua != GetSessionUserAgent() {
			t.Errorf("request %d: the User-Agent is not the session's", i+1)
		}
	}

	// 1: a named guest of THIS call.
	if reqs[0].ctype != "application/json" {
		t.Errorf("step 1 content type %q", reqs[0].ctype)
	}
	params, _ := reqs[0].json["params"].(map[string]interface{})
	if name, _ := params["name"].(string); strings.TrimSpace(name) == "" {
		t.Error("step 1: the guest has no name")
	}
	if !reflect.DeepEqual(params["scopes"], []interface{}{"calls/" + wsCode}) {
		t.Errorf("step 1 scopes %v, want the call's own", params["scopes"])
	}
	if id, _ := reqs[0].json["reqId"].(string); id == "" {
		t.Error("step 1: no reqId")
	}

	// 2: the guest's session — the answer of step 1 in the client's fields.
	s2 := reqs[1].form
	deviceID := s2.Get("deviceId")
	if len(deviceID) != 32 || strings.Contains(deviceID, "-") {
		t.Errorf("step 2: deviceId is not a dashless UUID (%d characters)", len(deviceID))
	}
	for field, want := range map[string]string{
		"a": wsGuestToken, "ts": "1700000123", "userSn": wsSN, "k": workspaceWimDevKey, "clientName": "webVKTeams",
		"view": "online", "assertCaps": workspaceAssertCaps, "events": workspaceEvents,
	} {
		if s2.Get(field) != want {
			t.Errorf("step 2: field %s is not what the client sends", field)
		}
	}
	if !strings.HasPrefix(reqs[1].ctype, "application/x-www-form-urlencoded") {
		t.Errorf("step 2 content type %q", reqs[1].ctype)
	}

	// 3: the session, nothing else.
	if reqs[2].json["aimsid"] != wsAimsid {
		t.Error("step 3: the aimsid is not step 2's")
	}

	// 4: okcdn's session for the CALL token, with the SAME device.
	s4 := reqs[3].form
	if s4.Get("application_key") != workspaceOKAppKey || s4.Get("format") != "JSON" {
		t.Error("step 4: not the WorkSpace client's application_key / format")
	}
	if got, want := s4.Get("session_data"), `{"auth_token":"`+wsCallToken+`","device_id":"`+deviceID+`","version":3,"client_version":1.1,"client_type":"SDK_JS"}`; got != want {
		t.Errorf("step 4 session_data is not the client's shape:\n got %s\nwant %s", strings.ReplaceAll(got, wsCallToken, "<token>"), strings.ReplaceAll(want, wsCallToken, "<token>"))
	}

	// 5: the join.
	s5 := reqs[4].form
	for field, want := range map[string]string{
		"joinLink": wsCode, "session_key": wsSessionKey, "anonymToken": wsCallToken, "isVideo": "false",
		"protocolVersion": "6", "capabilities": "253F", "application_key": workspaceOKAppKey, "format": "JSON",
	} {
		if s5.Get(field) != want {
			t.Errorf("step 5: field %s is not what the client sends", field)
		}
	}

	// 6: out of the call the join named, under the session that joined it.
	s6 := reqs[5].form
	for field, want := range map[string]string{
		"conversationId": wsConvID, "session_key": wsSessionKey, "reason": "HUNGUP",
		"application_key": workspaceOKAppKey, "format": "JSON",
	} {
		if s6.Get(field) != want {
			t.Errorf("step 6: field %s is not what the client sends", field)
		}
	}
	if len(s6) != 6 {
		t.Errorf("step 6 carries %d fields, want the six of a hang-up", len(s6))
	}
	if !strings.Contains(logged(), "workspace: step6 OK — the hang-up was answered without an error") {
		t.Error("leaving the call is not said")
	}

	// No token in the log — the TURN username is logged, as on the VK paths.
	if text := strings.ReplaceAll(logged(), wsTurnUser, ""); strings.Contains(text, "FIXTURE") {
		t.Errorf("the log carries a token of the chain:\n%s", text)
	}
	if !strings.Contains(logged(), "workspace: SUCCESS") {
		t.Error("the mint's success is not said")
	}
}

// The tunnel hands GetVKCreds the id parseVKLinkID made of the link (a tagged
// join code), the app's probe may hand over the link itself: both are this
// front's, and neither asks a VK host.
func TestWorkspaceMintByTheTaggedIDTheTunnelCarries(t *testing.T) {
	for _, in := range []string{parseVKLinkID(wsLink), "  " + wsLink + "/  ", "calls.myteam.mail.ru/join/" + wsCode + "?x=1"} {
		f := newFakeWorkspace(t)
		if _, err := GetVKCreds(in, nil, "", "", 0, 0, "", ""); err != nil {
			t.Fatalf("%q: the mint failed: %v", strings.ReplaceAll(in, wsCode, "<code>"), err)
		}
		if got := f.keys(); len(got) != 6 || got[0] != wsKeyGuest || got[5] != wsKeyHangup {
			t.Fatalf("%q: requests %v", strings.ReplaceAll(in, wsCode, "<code>"), got)
		}
		if f.requests()[4].form.Get("joinLink") != wsCode {
			t.Error("the join code that reached okcdn is not the link's")
		}
	}
}

// Every refusal: the chain STOPS at the answer that is wrong (the request
// count says where), says which step and why, and carries no token — in the
// error or in the log.
func TestWorkspaceRefusals(t *testing.T) {
	cases := []struct {
		name, key, answer string
		link              string
		wantErr           string
		wantRequests      int
	}{
		{"guest refused", wsKeyGuest, `{"status":{"code":40300,"reason":"forbidden"}}`, wsLink, "step1 (auth/guest): status 40300 forbidden", 1},
		{"guest answer without a status", wsKeyGuest, `{"results":{"token":"` + wsGuestToken + `"}}`, wsLink, "step1 (auth/guest): no status code", 1},
		{"guest answer without a token", wsKeyGuest, `{"status":{"code":20000},"results":{"sn":"` + wsSN + `","ts":1}}`, wsLink, "lacks a token, an sn or a ts", 1},
		{"no session", wsKeySession, `{"response":{"statusCode":401,"data":{}}}`, wsLink, "step2 (startSession): no aimsid in the answer (status 401", 2},
		{"call token refused", wsKeyToken, `{"status":{"code":40000,"reason":"bad request"}}`, wsLink, "step3 (getAuthToken): status 40000", 3},
		{"another call API server", wsKeyToken, `{"status":{"code":20000},"results":{"token":"` + wsCallToken + `","apiServer":"https://calls.example.net/api?t=` + wsCallToken + `"}}`, wsLink,
			`the call API server is not https://calls.okcdn.ru (the answer names host "calls.example.net")`, 3},
		{"no call API server", wsKeyToken, `{"status":{"code":20000},"results":{"token":"` + wsCallToken + `"}}`, wsLink, "the call API server is not https://calls.okcdn.ru", 3},
		{"captcha at the login", wsKeyLogin, `{"error_code":14,"error_msg":"Captcha needed","captcha_sid":"FIXTURE-sid","redirect_uri":"https://example.net/c?FIXTURE"}`, wsLink,
			"step4 (auth.anonymLogin): a captcha is asked", 4},
		{"okcdn error at the login", wsKeyLogin, `{"error_code":102,"error_msg":"PARAM_SESSION_EXPIRED"}`, wsLink, "step4 (auth.anonymLogin): okcdn error 102: PARAM_SESSION_EXPIRED", 4},
		{"no session key", wsKeyLogin, `{"uid":"1"}`, wsLink, "no session_key in the answer", 4},
		{"captcha at the join", wsKeyJoin, `{"error_code":14,"error_msg":"Captcha needed"}`, wsLink, "step5 (vchat.joinConversationByLink): a captcha is asked", 5},
		{"okcdn error at the join", wsKeyJoin, `{"error_code":9005,"error_msg":"Call requires auth"}`, wsLink, "okcdn error 9005: Call requires auth", 5},
		{"no relay in the join answer", wsKeyJoin, `{"turn_server":{"username":"` + wsTurnUser + `","credential":"` + wsTurnPass + `","urls":[]}}`, wsLink, "turn_server.urls empty", 5},
		{"no credential in the join answer", wsKeyJoin, `{"turn_server":{"username":"` + wsTurnUser + `","urls":["turn:203.0.113.7:19302"]}}`, wsLink, "no TURN username or credential", 5},
		{"an answer that is not JSON", wsKeyJoin, `<html>` + wsCallToken + `</html>`, wsLink, "the answer is not JSON (HTTP 200,", 5},
		// The join made a guest and named no relay: the mint fails, and the guest is STILL taken out of the call.
		{"a guest made, no relay named", wsKeyJoin, `{"id":"` + wsConvID + `","turn_server":{"username":"` + wsTurnUser + `","credential":"` + wsTurnPass + `","urls":[]}}`, wsLink, "turn_server.urls empty", 6},
		{"a guest made, no credential", wsKeyJoin, `{"id":"` + wsConvID + `","turn_server":{"urls":["turn:203.0.113.7:19302"]}}`, wsLink, "no TURN username or credential", 6},
		{"a link without a code", "", "", "https://calls.myteam.mail.ru/join/", "the link has no join code", 0},
		{"a link whose code is not one", "", "", "https://calls.myteam.mail.ru/join/ab%20cd", "the link has no join code", 0},
		{"the host with another path", "", "", "https://calls.myteam.mail.ru/call/" + wsCode, "the link has no join code", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeWorkspace(t)
			logged := captureLog(t)
			if c.key != "" {
				f.answers[c.key] = c.answer
			}
			creds, err := GetVKCreds(c.link, nil, "", "", 0, 0, "", "")
			if err == nil || creds != nil {
				t.Fatalf("accepted: %+v", creds != nil)
			}
			// What the user's own screen may show — ours with the service's
			// words behind them — says why.
			if detail := WorkspaceFailureDetail(err); !strings.Contains(detail, c.wantErr) {
				t.Errorf("the refusal %q does not say %q", detail, c.wantErr)
			}
			if got := len(f.requests()); got != c.wantRequests {
				t.Errorf("%d requests were made, want %d — the chain did not stop at the wrong answer: %v", got, c.wantRequests, f.keys())
			}
			for _, r := range f.requests() {
				if !strings.HasPrefix(r.key, "u.myteam.vmailru.net/") && !strings.HasPrefix(r.key, "calls.okcdn.ru/") {
					t.Errorf("a request went to %q", r.key)
				}
			}
			if strings.Contains(WorkspaceFailureDetail(err), "FIXTURE") || strings.Contains(logged(), "FIXTURE") {
				t.Errorf("a token of the chain is in the refusal — as the screen may show it — or in the log:\n%v\n%s", WorkspaceFailureDetail(err), logged())
			}
			var legacy *CaptchaRequiredError
			if errors.As(err, &legacy) {
				t.Error("a WorkSpace refusal is handed on as the legacy path's captcha error — it would start a solve this front has no entry for")
			}
		})
	}
}

// A captcha on this front is its own kind of error, and what it looked like
// is in the log by field NAME.
func TestWorkspaceCaptchaIsSaidAsOneWithItsFieldNames(t *testing.T) {
	f := newFakeWorkspace(t)
	logged := captureLog(t)
	f.answers[wsKeyLogin] = `{"error_code":14,"error_msg":"Captcha needed","captcha_sid":"FIXTURE-sid","redirect_uri":"https://example.net/c"}`
	_, err := GetVKCreds(wsLink, nil, "", "", 0, 0, "", "")
	var capErr *workspaceCaptchaError
	if !errors.As(err, &capErr) {
		t.Fatalf("not a workspaceCaptchaError: %v", err)
	}
	if want := "a captcha answer; its fields: [captcha_sid error_code error_msg redirect_uri]"; !strings.Contains(logged(), want) {
		t.Errorf("the log does not name the answer's fields:\n%s", logged())
	}
}

// The WorkSpace front posts under the session client's own rule — a request
// that dies on a dead pooled connection is retried ONCE on a fresh one. The
// rule itself is vkCallsPost's and is tested there; this pins that the
// front's POST goes THROUGH it, on the fake that test uses.
func TestWorkspacePostRetriesOnceOnAFreshConnection(t *testing.T) {
	f := newFakeVK(t)
	useFakeVK(t, f)
	post := func() (map[string]interface{}, error) {
		return workspacePost(workspaceAPIBase+"rapi/auth/guest", "application/json", []byte(`{}`), "ua")
	}
	if _, err := post(); err != nil {
		t.Fatalf("warm-up request: %v", err)
	}
	f.mustBeHTTP2(t)
	if f.dials.Load() != 1 {
		t.Fatalf("warm-up dialed %d times, want 1", f.dials.Load())
	}
	f.hangConn.Store(f.firstConn.Load()) // the pooled connection is dead from here on
	resp, err := post()
	if err != nil {
		t.Fatalf("a request on a dead pooled connection failed: %v — want one retry on a fresh connection", err)
	}
	if resp["response"] == nil || f.dials.Load() != 2 {
		t.Fatalf("answer %v after %d dials, want the fake's answer after 2 (the warm-up and the retry)", resp, f.dials.Load())
	}
}

// A hang-up that fails is SAID and fails nothing: the mint's result is the
// credential, which the relay accepts whether or not the guest left.
func TestWorkspaceHangupFailureIsSaidAndTheMintStands(t *testing.T) {
	cases := []struct{ name, answer, wantLog string }{
		{"refused by okcdn", `{"error_code":102,"error_msg":"PARAM_SESSION_EXPIRED"}`, "the hang-up failed — the guest's departure was not confirmed: step6 (vchat.hangupConversation): okcdn error 102\n"},
		{"a captcha asked", `{"error_code":14,"error_msg":"Captcha needed"}`, "the hang-up failed — the guest's departure was not confirmed: step6 (vchat.hangupConversation): a captcha asked\n"},
		{"not JSON", `<html>` + wsSessionKey + `</html>`, "the hang-up failed — the guest's departure was not confirmed: step6 (vchat.hangupConversation): an answer that is not JSON (HTTP 200)\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeWorkspace(t)
			logged := captureLog(t)
			f.answers[wsKeyHangup] = c.answer
			creds, err := GetVKCreds(wsLink, nil, "", "", 0, 0, "", "")
			if err != nil || creds == nil || creds.Username != wsTurnUser {
				t.Fatalf("the mint did not stand: %v", err)
			}
			if got := f.keys(); len(got) != 6 || got[5] != wsKeyHangup {
				t.Errorf("requests %v — the hang-up was not asked once", got)
			}
			if !strings.Contains(logged(), c.wantLog) {
				t.Errorf("the failure is not said as %q:\n%s", c.wantLog, logged())
			}
			if strings.Contains(logged(), "step6 OK") {
				t.Error("a failed hang-up is said as done")
			}
			if text := strings.ReplaceAll(logged(), wsTurnUser, ""); strings.Contains(text, "FIXTURE") {
				t.Errorf("a token or the conversation id is in the log:\n%s", text)
			}
		})
	}
}

// A join answer that names no conversation leaves nothing to hang up: the
// mint stands, no sixth request is made, and the log says the guest stays.
func TestWorkspaceJoinWithoutAConversationIDHangsNothingUp(t *testing.T) {
	f := newFakeWorkspace(t)
	logged := captureLog(t)
	f.answers[wsKeyJoin] = `{"turn_server":{"username":"` + wsTurnUser + `","credential":"` + wsTurnPass + `","urls":["turn:203.0.113.7:19302"]}}`
	if _, err := GetVKCreds(wsLink, nil, "", "", 0, 0, "", ""); err != nil {
		t.Fatalf("the mint failed: %v", err)
	}
	if got := f.keys(); len(got) != 5 {
		t.Errorf("requests %v, want the five of the join and no hang-up", got)
	}
	if !strings.Contains(logged(), "the join answer names no conversation — the guest stays in the call") {
		t.Errorf("the missing conversation is not said:\n%s", logged())
	}
}

// In production the mint does NOT wait for its hang-up: the credential is
// ready once the join has answered. The fake holds the hang-up's answer; the
// mint must return all the same, and the hang-up must have been asked.
func TestWorkspaceHangupDoesNotHoldTheMint(t *testing.T) {
	f := newFakeWorkspace(t)
	logged := captureLog(t)
	workspaceLeave = leaveInBackground // production's (the fixture's cleanup restores it too)
	held := make(chan struct{})
	f.mu.Lock()
	f.hold = map[string]chan struct{}{wsKeyHangup: held}
	f.mu.Unlock()
	released := false
	release := func() {
		if !released {
			released = true
			close(held)
		}
	}
	defer release()

	done := make(chan error, 1)
	go func() {
		_, err := GetVKCreds(wsLink, nil, "", "", 0, 0, "", "")
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the mint failed: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the mint waited for its hang-up")
	}
	// The hang-up's answer is still held: a mint that comes back only behind
	// its hang-up (after the client's timeouts) has it ENDED by now.
	if strings.Contains(logged(), "step6 OK") || strings.Contains(logged(), "the hang-up failed") {
		t.Fatal("the mint came back only behind its hang-up")
	}
	asked := func() bool {
		for _, k := range f.keys() {
			if k == wsKeyHangup {
				return true
			}
		}
		return false
	}
	for end := time.Now().Add(2 * time.Second); !asked() && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	if !asked() {
		t.Fatal("the hang-up was never asked")
	}
	// Let it end before the fixture is taken down: answered, or timed out.
	release()
	ended := func() bool {
		return strings.Contains(logged(), "step6 OK") || strings.Contains(logged(), "the hang-up failed")
	}
	for end := time.Now().Add(5 * time.Second); !ended() && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
	if !ended() {
		t.Error("the background hang-up never ended")
	}
}

func TestParseCallLink(t *testing.T) {
	ws, vk := callLinkWorkspace, callLinkVK
	cases := []struct {
		in   string
		kind callLinkKind
		id   string
	}{
		// WorkSpace: the HOST makes the kind.
		{wsLink, ws, wsCode},
		{wsLink + "/", ws, wsCode},
		{wsLink + "?utm=1#frag", ws, wsCode},
		{"  " + wsLink + "\n", ws, wsCode},
		{"http://calls.myteam.mail.ru/join/" + wsCode, ws, wsCode},
		{"calls.myteam.mail.ru/join/" + wsCode, ws, wsCode},
		{"https://CALLS.MyTeam.Mail.RU/join/" + wsCode, ws, wsCode},
		{"https://calls.myteam.mail.ru:443/join/" + wsCode, ws, wsCode},
		{workspaceLinkTag + wsCode, ws, wsCode}, // its own result
		// WorkSpace's host with no usable code: this kind, an EMPTY id — refused at the mint, never handed to VK.
		{"https://calls.myteam.mail.ru/join/", ws, ""},
		{"https://calls.myteam.mail.ru/", ws, ""},
		{"https://calls.myteam.mail.ru/call/join/" + wsCode, ws, ""},
		{"https://calls.myteam.mail.ru/join/a%2Fb", ws, ""},
		{"https://calls.myteam.mail.ru/join/a.b", ws, ""},
		{workspaceLinkTag, ws, ""},
		{workspaceLinkTag + "a/b", ws, ""},
		// Not WorkSpace's host: VK's reading, as it always was.
		{"https://vk.ru/call/join/hO-B7Xq?x=1", vk, "hO-B7Xq"},
		{"https://vk.com/call/join/abc/", vk, "abc"},
		{"https://vk.me/join/abc#f", vk, "abc"},
		{"vk.com/call/join/abc", vk, "abc"},
		{"hO-B7Xq", vk, "hO-B7Xq"},
		{"", vk, ""},
		{"https://example.net/join/" + wsCode, vk, wsCode},
		{"https://notcalls.myteam.mail.ru/join/" + wsCode, vk, wsCode},
		{"https://calls.myteam.mail.ru.example.net/join/" + wsCode, vk, wsCode},
		// A user part: the host a reader sees is not the host it leads to.
		{"https://calls.myteam.mail.ru@example.net/join/" + wsCode, vk, wsCode},
		{"https://user@calls.myteam.mail.ru/join/" + wsCode, vk, wsCode},
	}
	for _, c := range cases {
		kind, id := parseCallLink(c.in)
		if kind != c.kind || id != c.id {
			t.Errorf("parseCallLink(%q) = (%d, %q), want (%d, %q)", c.in, kind, id, c.kind, c.id)
		}
	}
}

// The id a link is cut to carries its KIND, and cutting it again changes
// nothing — it is read back by the same reader wherever it arrives.
func TestParseVKLinkIDCarriesTheKindAndIsItsOwnFixedPoint(t *testing.T) {
	if got, want := parseVKLinkID(wsLink), "workspace:"+wsCode; got != want {
		t.Errorf("parseVKLinkID(a WorkSpace link) = %q, want %q", got, want)
	}
	for _, link := range []string{wsLink, "https://calls.myteam.mail.ru/join/", "https://vk.ru/call/join/hO-B7Xq?x=1", "hO-B7Xq", ""} {
		once := parseVKLinkID(link)
		if twice := parseVKLinkID(once); twice != once {
			t.Errorf("parseVKLinkID is not its own fixed point for %q: %q then %q", link, once, twice)
		}
	}
	if strings.ContainsAny(wsCode, ":") || !strings.Contains(workspaceLinkTag, ":") {
		t.Fatal("the tag must hold a character no link id can")
	}
}

// Cookie mode joins VK calls with the signed-in account: a WorkSpace line of
// the call list is not one of them, and its code never becomes a VK call id.
func TestCookieModeTakesNoWorkspaceLink(t *testing.T) {
	logged := captureLog(t)
	t.Cleanup(func() { SetVKCookieAuth(false, "", nil) })
	SetVKCookieAuth(true, "remixsid=x; p=y", []string{"https://vk.ru/call/join/first", wsLink, "https://vk.com/call/join/second", "calls.myteam.mail.ru/join/other"})
	if got, want := cookieLinks(), []string{"first", "second"}; !reflect.DeepEqual(got, want) {
		t.Errorf("cookie links %v, want %v", got, want)
	}
	if want := "2 of the 4 call links are VK WorkSpace links — not used in cookie mode"; !strings.Contains(logged(), want) {
		t.Errorf("the skipped lines are not said:\n%s", logged())
	}
	if strings.Contains(logged(), wsCode) {
		t.Error("the log carries a join code")
	}
}

// With cookie mode ON the WorkSpace front is not entered at all, whatever the
// first line is: cookie mode is the only path then, as for a VK link.
func TestCookieModeDoesNotMintThroughWorkspace(t *testing.T) {
	f := newFakeWorkspace(t)
	t.Cleanup(func() { SetVKCookieAuth(false, "", nil) })
	SetVKCookieAuth(true, "remixsid=x; p=y", []string{wsLink})
	if _, err := GetVKCreds(parseVKLinkID(wsLink), nil, "", "", 0, 0, "", ""); err == nil {
		t.Fatal("a mint succeeded in cookie mode with no VK call link")
	}
	for _, r := range f.requests() {
		if strings.HasPrefix(r.key, "u.myteam.vmailru.net/") || strings.Contains(r.key, "vchat.joinConversationByLink") {
			t.Errorf("cookie mode asked the WorkSpace front: %s", r.key)
		}
	}
}

// The captcha URL is the VK legacy path's: for a WorkSpace link there is
// none, and nothing is asked of anybody for it.
func TestRefreshCaptchaURLRefusesAWorkspaceLink(t *testing.T) {
	f := newFakeWorkspace(t)
	p := &Proxy{linkID: parseVKLinkID(wsLink)}
	if got := p.RefreshCaptchaURL(); got != "" {
		t.Errorf("a captcha URL for a WorkSpace link: %q", got)
	}
	if n := len(f.requests()); n != 0 {
		t.Errorf("%d requests were made for it: %v", n, f.keys())
	}
}

// The values the WorkSpace client sends are the client's: present, and not
// the VK Calls application_key our VK paths name.
func TestWorkspaceConstantsAreTheClientsOwn(t *testing.T) {
	for name, v := range map[string]string{"dev key": workspaceWimDevKey, "application_key": workspaceOKAppKey, "caps": workspaceAssertCaps, "events": workspaceEvents} {
		if strings.TrimSpace(v) == "" || strings.ContainsAny(v, " \n\"") {
			t.Errorf("the %s is empty or malformed", name)
		}
	}
	src, err := os.ReadFile("creds_vkcalls.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), `application_key=`+workspaceOKAppKey) {
		t.Error("the WorkSpace application_key is the one the VK Calls path sends — the two fronts must name their own")
	}
}

// packBody packs b as a server would for the coding.
func packBody(coding string, b []byte) []byte {
	var out bytes.Buffer
	var w io.WriteCloser
	switch coding {
	case "gzip":
		w = gzip.NewWriter(&out)
	case "deflate":
		w = zlib.NewWriter(&out)
	case "br":
		w = brotli.NewWriter(&out)
	case "zstd":
		w, _ = zstd.NewWriter(&out)
	default:
		panic("packBody: " + coding)
	}
	_, _ = w.Write(b)
	_ = w.Close()
	return out.Bytes()
}
