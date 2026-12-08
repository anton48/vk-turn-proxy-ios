package proxy

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

const (
	wsKeyCreate  = "calls.okcdn.ru/fb.do#vchat.startConversation"
	wsNewCode    = "NeWcOdE-0123_abcXYZ-FIXTURE"
	wsNewConvID  = "NEW-CONV-ID-FIXTURE-hhhh"
	wsCreateTURN = `"turn_server":{"username":"1796576286:5550001","credential":"CREATE-PASS-FIXTURE-iiii","urls":["turn:203.0.113.7:19302?transport=udp"]}`
)

// createAnswer is the creation's answer with the given join link.
func createAnswer(joinLink string) string {
	return `{"id":"` + wsNewConvID + `","join_link":"` + joinLink + `","token":"CREATE-TOKEN-FIXTURE-jjjj",` + wsCreateTURN + `}`
}

func newFakeWorkspaceForCreate(t *testing.T) *fakeWorkspace {
	t.Helper()
	f := newFakeWorkspace(t)
	f.answers[wsKeyCreate] = createAnswer(wsNewCode)
	return f
}

// The creation: the four requests of a guest's session, the call, the
// creator's leave — six, in order, and not one more. The guest's scope names
// no call; the call's id is the client's own; the link that comes back is one
// our reader takes, and a mint through it joins the very code that was given.
func TestWorkspaceCreateAsksItsSixRequestsAndReturnsALinkTheMintJoins(t *testing.T) {
	f := newFakeWorkspaceForCreate(t)
	logged := captureLog(t)

	link, err := CreateWorkspaceCall()
	if err != nil {
		t.Fatalf("the creation failed: %v", err)
	}
	if want := "https://calls.myteam.mail.ru/join/" + wsNewCode; link != want {
		t.Errorf("the link is not the calls host's with the answer's code (%d characters, want %d)", len(link), len(want))
	}
	if kind, code := parseCallLink(link); kind != callLinkWorkspace || code != wsNewCode {
		t.Error("our own reader does not take the link as a WorkSpace link with the answer's code")
	}

	reqs := f.requests()
	wantKeys := []string{wsKeyGuest, wsKeySession, wsKeyToken, wsKeyLogin, wsKeyCreate, wsKeyHangup}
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

	// 1: a guest whose scope names NO call — twelve characters after "calls/".
	params, _ := reqs[0].json["params"].(map[string]interface{})
	scopes, _ := params["scopes"].([]interface{})
	scope := ""
	if len(scopes) == 1 {
		scope, _ = scopes[0].(string)
	}
	word, ok := strings.CutPrefix(scope, "calls/")
	if !ok || len(word) != 12 || strings.Contains(word, "-") {
		t.Errorf("step 1 scope is not calls/<twelve characters> (%d scopes, %d characters)", len(scopes), len(scope))
	}
	if name, _ := params["name"].(string); strings.TrimSpace(name) == "" {
		t.Error("step 1: the guest has no name")
	}

	// 5: the call — under the guest's session, with an id of the client's own.
	s5 := reqs[4].form
	for field, want := range map[string]string{
		"session_key": wsSessionKey, "anonymToken": wsCallToken, "isVideo": "false", "protocolVersion": "6",
		"createJoinLink": "true", "application_key": workspaceOKAppKey, "format": "JSON",
	} {
		if s5.Get(field) != want {
			t.Errorf("step 5: field %s is not what the creation sends", field)
		}
	}
	convID := s5.Get("conversationId")
	if len(convID) != 36 || strings.Count(convID, "-") != 4 {
		t.Errorf("step 5: the conversation id is not a UUID (%d characters)", len(convID))
	}
	if len(s5) != 9 {
		t.Errorf("step 5 carries %d fields, want the nine of a creation (no join link, no capabilities)", len(s5))
	}

	// 6: the creating guest leaves the call the ANSWER named.
	s6 := reqs[5].form
	for field, want := range map[string]string{
		"conversationId": wsNewConvID, "session_key": wsSessionKey, "reason": "HUNGUP",
		"application_key": workspaceOKAppKey, "format": "JSON",
	} {
		if s6.Get(field) != want {
			t.Errorf("step 6: field %s is not what a hang-up sends", field)
		}
	}

	// Nothing of a token in the log, and nothing of the code but its length.
	if strings.Contains(logged(), "FIXTURE") {
		t.Errorf("the log carries a token of the chain or the join code:\n%s", logged())
	}
	if !strings.Contains(logged(), fmt.Sprintf("workspace: call created — a join code of %d characters", len(wsNewCode))) {
		t.Error("the creation is not said")
	}

	// And the link is one a MINT joins: the join front asks for that very code.
	f.answers["calls.okcdn.ru/fb.do#vchat.joinConversationByLink"] = f.answers[wsKeyJoin]
	if _, err := GetVKCreds(link, nil, "", "", 0, 0, "", ""); err != nil {
		t.Fatalf("a mint through the created link failed: %v", err)
	}
	all := f.requests()
	join := all[len(all)-2] // the mint's fifth request; its hang-up is the last
	if join.key != wsKeyJoin || join.form.Get("joinLink") != wsNewCode {
		t.Error("the mint through the created link did not join the created call's code")
	}
}

// Two creations name two different scope words and two different calls.
func TestWorkspaceCreateMakesAFreshScopeAndCallEachTime(t *testing.T) {
	f := newFakeWorkspaceForCreate(t)
	for i := 0; i < 2; i++ {
		if _, err := CreateWorkspaceCall(); err != nil {
			t.Fatalf("creation %d failed: %v", i+1, err)
		}
	}
	reqs := f.requests()
	scopeOf := func(r wsRequest) interface{} {
		params, _ := r.json["params"].(map[string]interface{})
		return fmt.Sprint(params["scopes"])
	}
	if scopeOf(reqs[0]) == scopeOf(reqs[6]) {
		t.Error("two creations asked for the same scope")
	}
	if reqs[4].form.Get("conversationId") == reqs[10].form.Get("conversationId") {
		t.Error("two creations named the same conversation id")
	}
}

// What the creation refuses, each in words — and whether the guest is taken
// out of the call: whenever the call was made, never when it was not.
func TestWorkspaceCreateRefusals(t *testing.T) {
	cases := []struct {
		name       string
		key        string // the request whose answer is replaced
		answer     string
		wantErr    string
		wantHangup bool
	}{
		{"the guest refused", wsKeyGuest, `{"status":{"code":40000,"reason":"nope"}}`, "workspace step1 (auth/guest): status 40000", false},
		{"okcdn refuses the creation", wsKeyCreate, `{"error_code":102,"error_msg":"PARAM_SESSION_EXPIRED"}`, "workspace create (vchat.startConversation): okcdn error 102", false},
		{"no join link in the answer", wsKeyCreate, `{"id":"` + wsNewConvID + `",` + wsCreateTURN + `}`, "workspace create (vchat.startConversation): no join link in the answer (its fields: [id turn_server])", true},
		{"a link of another host", wsKeyCreate, createAnswer("https://example.org/join/" + wsNewCode), `not one this client reads as a WorkSpace call link (52 characters, host "example.org")`, true},
		{"a calls-host link with no code", wsKeyCreate, createAnswer("https://calls.myteam.mail.ru/join/"), "not one this client reads as a WorkSpace call link", true},
		{"a bare code our reader would cut", wsKeyCreate, createAnswer("abc/def-FIXTURE"), "not one this client reads as a WorkSpace call link (15 characters", true},
		{"a bare code with a character no code has", wsKeyCreate, createAnswer("abc def-FIXTURE"), "not one this client reads as a WorkSpace call link", true},
		{"a bare code with a query", wsKeyCreate, createAnswer("abcdef-FIXTURE?x=1"), "not one this client reads as a WorkSpace call link", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeWorkspaceForCreate(t)
			f.answers[c.key] = c.answer
			link, err := CreateWorkspaceCall()
			if err == nil || link != "" {
				t.Fatalf("no refusal: a link of %d characters, err %v", len(link), err)
			}
			detail := WorkspaceFailureDetail(err)
			if !strings.Contains(detail, c.wantErr) {
				t.Errorf("the refusal does not say why:\n got %v\nwant … %s …", detail, c.wantErr)
			}
			if strings.Contains(detail, "FIXTURE") {
				t.Errorf("the refusal quotes a value of the answer: %v", detail)
			}
			keys := f.keys()
			if hung := keys[len(keys)-1] == wsKeyHangup; hung != c.wantHangup {
				t.Errorf("the hang-up asked: %v, want %v (requests %v)", hung, c.wantHangup, keys)
			}
		})
	}
}

// A captcha at the creation is said as one, and a caller outside the package
// tells it by what the error IS — never by its words.
func TestWorkspaceCreateCaptchaIsTold(t *testing.T) {
	f := newFakeWorkspaceForCreate(t)
	f.answers[wsKeyCreate] = `{"error_code":14,"error_msg":"Captcha needed","captcha_sid":"1"}`
	_, err := CreateWorkspaceCall()
	if !errors.Is(err, ErrWorkspaceCaptcha) {
		t.Fatalf("a captcha answer is not told as one: %v", err)
	}
	if errors.Is(err, ErrCookieRejected) {
		t.Error("a WorkSpace captcha is told as another package error too")
	}
	if errors.Is(fmt.Errorf("workspace create: a captcha is asked — not solved on this path"), ErrWorkspaceCaptcha) {
		t.Error("words that only speak of a captcha are told as one")
	}
	// The mint's captcha is the same kind of thing.
	f.answers[wsKeyJoin] = `{"error_code":14,"error_msg":"Captcha needed"}`
	if _, err := GetVKCreds(wsLink, nil, "", "", 0, 0, "", ""); !errors.Is(err, ErrWorkspaceCaptcha) {
		t.Errorf("a captcha at the join is not ErrWorkspaceCaptcha: %v", err)
	}
}

// A whole link of the calls host is taken, and what comes back is the plain
// link of its code — nothing else of the answer's.
func TestWorkspaceCreateTakesAWholeLinkOfTheCallsHost(t *testing.T) {
	f := newFakeWorkspaceForCreate(t)
	f.answers[wsKeyCreate] = createAnswer("https://calls.myteam.mail.ru/join/" + wsNewCode + "?utm=1#x")
	link, err := CreateWorkspaceCall()
	if err != nil {
		t.Fatalf("a whole link of the calls host was refused: %v", err)
	}
	if link != "https://calls.myteam.mail.ru/join/"+wsNewCode {
		t.Error("the link is not the plain one of the answer's code")
	}
}

// The creating guest's hang-up failing fails nothing: the link stands and the
// failure is said.
func TestWorkspaceCreateHangupFailureIsSaidAndTheLinkStands(t *testing.T) {
	f := newFakeWorkspaceForCreate(t)
	logged := captureLog(t)
	f.answers[wsKeyHangup] = `{"error_code":102,"error_msg":"PARAM_SESSION_EXPIRED"}`
	link, err := CreateWorkspaceCall()
	if err != nil || link == "" {
		t.Fatalf("the creation failed on its hang-up: %v", err)
	}
	if !strings.Contains(logged(), "the hang-up failed — the guest's departure was not confirmed") {
		t.Error("the failed hang-up is not said")
	}
}

// An answer that names no conversation: the guest leaves the call by the id
// the client SENT — the one it chose for the call.
func TestWorkspaceCreateWithoutAnIDHangsUpTheConversationItNamed(t *testing.T) {
	f := newFakeWorkspaceForCreate(t)
	f.answers[wsKeyCreate] = `{"join_link":"` + wsNewCode + `",` + wsCreateTURN + `}`
	if _, err := CreateWorkspaceCall(); err != nil {
		t.Fatalf("the creation failed: %v", err)
	}
	reqs := f.requests()
	if len(reqs) != 6 || reqs[5].key != wsKeyHangup {
		t.Fatalf("no hang-up asked (requests %v)", f.keys())
	}
	if sent := reqs[4].form.Get("conversationId"); sent == "" || reqs[5].form.Get("conversationId") != sent {
		t.Error("the hang-up does not name the conversation the creation sent")
	}
}

// The creation's hang-up is made IN LINE: it is done when the creation
// returns, whatever the mint's seam for a background leave does.
func TestWorkspaceCreateHangsUpInLine(t *testing.T) {
	f := newFakeWorkspaceForCreate(t)
	workspaceLeave = func(func()) {} // a leave handed to the seam would never run
	if _, err := CreateWorkspaceCall(); err != nil {
		t.Fatalf("the creation failed: %v", err)
	}
	if keys := f.keys(); keys[len(keys)-1] != wsKeyHangup {
		t.Errorf("the hang-up was not made by the time the creation returned (requests %v)", keys)
	}
}

// The mint and the creation make their first four requests through ONE
// function: a fix to the guest's session reaches both.
func TestWorkspaceMintAndCreateShareTheGuestSession(t *testing.T) {
	src := ""
	for _, name := range []string{"creds_workspace.go", "creds_workspace_create.go"} {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		src += string(b)
	}
	if n := strings.Count(src, "workspaceGuestSession("); n != 3 {
		t.Errorf("workspaceGuestSession is named %d times, want its declaration and two callers", n)
	}
	for _, request := range []string{`+"rapi/auth/guest"`, `+"wim/aim/startSession"`, `+"rapi/okcalls/getAuthToken"`, `{"auth.anonymLogin"}`} {
		if n := strings.Count(src, request); n != 1 {
			t.Errorf("%s is requested in %d places, want one", request, n)
		}
	}
}

// The creation's answer is LOST on its way: the request was taken — the call
// may exist, with the creating guest in it — and nothing came back to say so.
// The id of the call is the client's own, so the guest is taken out by it; the
// creation still fails, in words.
func TestWorkspaceCreateHangsUpWhenTheAnswerIsLost(t *testing.T) {
	f := newFakeWorkspaceForCreate(t)
	logged := captureLog(t)
	f.cut[wsKeyCreate] = 2 // the first sending AND its repeat on a fresh connection

	link, err := CreateWorkspaceCall()
	if err == nil || link != "" {
		t.Fatalf("a creation whose answer was lost gave a link of %d characters, err %v", len(link), err)
	}
	if !strings.Contains(err.Error(), "workspace create (vchat.startConversation)") {
		t.Errorf("the failure does not name the creation: %v", err)
	}
	var sent []string
	var hungUp []string
	for _, r := range f.requests() {
		switch r.key {
		case wsKeyCreate:
			sent = append(sent, r.form.Get("conversationId"))
		case wsKeyHangup:
			hungUp = append(hungUp, r.form.Get("conversationId"))
		}
	}
	if len(sent) != 2 || sent[0] == "" {
		t.Fatalf("the creation was not sent twice — its first sending and the repeat (%d sendings; requests %v)", len(sent), f.keys())
	}
	for _, id := range sent {
		if id != sent[0] {
			t.Error("a repeated creation named another conversation")
		}
	}
	if len(hungUp) != 1 || hungUp[0] != sent[0] {
		t.Errorf("the guest was not taken out of the call the creation named: %d hang-ups (requests %v)", len(hungUp), f.keys())
	}
	if keys := f.keys(); keys[len(keys)-1] != wsKeyHangup {
		t.Errorf("the hang-up is not the last request (requests %v)", keys)
	}
	if !strings.Contains(logged(), "workspace: the creation's answer did not arrive — the call may exist") {
		t.Error("the lost answer is not said")
	}
}

// An answer that is no JSON (a gateway's error page) leaves the outcome as
// unknown as a lost one: the guest is taken out by the client's own id.
func TestWorkspaceCreateHangsUpWhenTheAnswerIsNotJSON(t *testing.T) {
	f := newFakeWorkspaceForCreate(t)
	f.status[wsKeyCreate] = 502
	f.answers[wsKeyCreate] = "<html>Bad Gateway</html>"
	_, err := CreateWorkspaceCall()
	if err == nil || !strings.Contains(err.Error(), "the answer is not JSON (HTTP 502") {
		t.Fatalf("a gateway's page at the creation: err %v", err)
	}
	reqs := f.requests()
	last, create := reqs[len(reqs)-1], reqs[len(reqs)-2]
	if last.key != wsKeyHangup || create.key != wsKeyCreate || last.form.Get("conversationId") != create.form.Get("conversationId") {
		t.Errorf("the guest was not taken out by the id the creation sent (requests %v)", f.keys())
	}
}

// A hang-up answered with an HTTP error is a FAILED hang-up, whatever JSON the
// answer carries: on the creation the link stands, on a mint the credential
// does, and the log does not call it answered without an error.
func TestWorkspaceHangupAnsweredWithAnHTTPErrorIsAFailure(t *testing.T) {
	for _, c := range []struct {
		name string
		run  func() error
	}{
		{"the creation", func() error { _, err := CreateWorkspaceCall(); return err }},
		{"a mint", func() error { _, err := GetVKCreds(wsLink, nil, "", "", 0, 0, "", ""); return err }},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeWorkspaceForCreate(t)
			logged := captureLog(t)
			f.status[wsKeyHangup] = 503
			f.answers[wsKeyHangup] = `{"message":"temporarily unavailable"}`
			if err := c.run(); err != nil {
				t.Fatalf("a failed hang-up failed the whole: %v", err)
			}
			if strings.Contains(logged(), "step6 OK") {
				t.Error("a hang-up answered HTTP 503 is logged as answered without an error")
			}
			if !strings.Contains(logged(), "the hang-up failed — the guest's departure was not confirmed") || !strings.Contains(logged(), "HTTP 503") {
				t.Errorf("the failed hang-up and its HTTP status are not said:\n%s", logged())
			}
		})
	}
}

// The first sending of the creation is TAKEN and its answer lost; the repeat
// on a fresh connection — the same conversation id — is REFUSED by the service
// (a call of that id exists already, say). The refusal answers the second
// sending; the first may have made the call, so the guest is taken out by the
// id both carried, and the creation fails with the service's refusal.
func TestWorkspaceCreateHangsUpWhenTheRepeatIsRefused(t *testing.T) {
	f := newFakeWorkspaceForCreate(t)
	logged := captureLog(t)
	f.cut[wsKeyCreate] = 1
	f.answers[wsKeyCreate] = `{"error_code":1105,"error_msg":"conversation already exists"}`

	link, err := CreateWorkspaceCall()
	if err == nil || link != "" {
		t.Fatalf("a refused repeat gave a link of %d characters, err %v", len(link), err)
	}
	if !strings.Contains(err.Error(), "workspace create (vchat.startConversation): okcdn error 1105") {
		t.Errorf("the failure is not the service's refusal: %v", err)
	}
	var sent, hungUp []string
	for _, r := range f.requests() {
		switch r.key {
		case wsKeyCreate:
			sent = append(sent, r.form.Get("conversationId"))
		case wsKeyHangup:
			hungUp = append(hungUp, r.form.Get("conversationId"))
		}
	}
	if len(sent) != 2 || sent[0] == "" || sent[0] != sent[1] {
		t.Fatalf("the creation was not sent twice under one id (%d sendings; requests %v)", len(sent), f.keys())
	}
	if len(hungUp) != 1 || hungUp[0] != sent[0] {
		t.Errorf("the guest was not taken out of the call the first sending may have made: %d hang-ups (requests %v)", len(hungUp), f.keys())
	}
	if !strings.Contains(logged(), "workspace: the creation was refused on its repeat — its first sending may have made the call") {
		t.Error("the refused repeat behind a lost answer is not said")
	}
}

// A creation that never reaches its call — the network gave no answer to the
// guest's very first request — is the NETWORK's failure, told by its type with
// a kind a person can read, and it is SAID in the log: the app's press with no
// network used to end the log at the client's rotation and nothing more.
func TestWorkspaceCreateWithNoNetworkIsToldAsTheNetworksAndSaid(t *testing.T) {
	f := newFakeWorkspaceForCreate(t)
	logged := captureLog(t)
	f.cut[wsKeyGuest] = 2 // the first sending and its repeat: no answer is ever read

	link, err := CreateWorkspaceCall()
	if err == nil || link != "" {
		t.Fatalf("a creation with no network gave a link of %d characters, err %v", len(link), err)
	}
	var network *WorkspaceNetworkError
	if !errors.As(err, &network) {
		t.Fatalf("the failure is not told as the network's own: %T %v", err, err)
	}
	var te *transportError
	if !errors.As(err, &te) {
		t.Fatalf("the transport's own error is not inside the failure: %v", err)
	}
	if network.Kind == "" || network.Kind != workspaceNetworkKind(te) {
		t.Errorf("the kind is %q, the kind of the transport's own error is %q", network.Kind, workspaceNetworkKind(te))
	}
	if !strings.Contains(err.Error(), "workspace step1 (auth/guest)") || err.Error() != network.Err.Error() {
		t.Errorf("the failure's own text was changed: %q, inside %q", err.Error(), network.Err.Error())
	}
	if !isNetworkClassError(err) {
		t.Error("the mark hides the transport's own error from the rule that reads it")
	}
	for _, k := range f.keys() {
		if k != wsKeyGuest {
			t.Errorf("a request went out behind a first step that got no answer: %v", f.keys())
			break
		}
	}
	said := logged()
	want := "workspace: no call link was obtained — step1 (auth/guest): network error (" + network.Kind + ")\n"
	if strings.Count(said, "workspace: no call link was obtained — ") != 1 || !strings.Contains(said, want) {
		t.Errorf("the failure is not said once, by its step and kind; the log:\n%s", said)
	}
}

// A refusal of the service is not the network's failure, whatever its words —
// here an answer of step 1 that QUOTES a network error — and it is said in the
// log all the same. A captcha keeps its own type.
func TestWorkspaceCreateRefusalThatQuotesTheNetworkIsNotTheNetworks(t *testing.T) {
	f := newFakeWorkspaceForCreate(t)
	logged := captureLog(t)
	f.answers[wsKeyGuest] = `{"status":{"code":50000,"reason":"dial tcp: lookup upstream: no such host; connection reset by peer"}}`

	_, err := CreateWorkspaceCall()
	if err == nil {
		t.Fatal("a refused first step gave a link")
	}
	var network *WorkspaceNetworkError
	if errors.As(err, &network) {
		t.Errorf("a refusal that quotes the network is told as the network's own: %v", err)
	}
	if got := strings.Count(logged(), "workspace: no call link was obtained — step1 (auth/guest): status 50000\n"); got != 1 {
		t.Errorf("the refusal is said %d times in the log by its step and code, want once", got)
	}
}

// A created call says nothing of a failure.
func TestWorkspaceCreateThatSucceedsSaysNoFailure(t *testing.T) {
	newFakeWorkspaceForCreate(t)
	logged := captureLog(t)
	if _, err := CreateWorkspaceCall(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logged(), "no call link was obtained") {
		t.Error("a created call is said as a failure")
	}
}
