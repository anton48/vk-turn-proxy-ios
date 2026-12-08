package proxy

// VK WorkSpace (VK Teams) guest join — a third way to TURN credentials
// (2026-12-06).
//
// A WorkSpace call link (https://calls.myteam.mail.ru/join/<code>) is joined
// as a GUEST with no login: three requests to the WorkSpace API give a call
// token, and the two okcdn calls every one of our mint paths ends with turn
// it into TURN credentials — the same kind, on the same relays, with VK's own
// quota of about ten allocations per (identity, relay). Each mint is a fresh
// identity, as the anonymous VK paths gave before VK switched anonymous joins
// of VK calls off (2026-12-02), so the pool runs its ANONYMOUS model on this
// front unchanged.
//
//	1. rapi/auth/guest          {name, scopes: ["calls/<code>"]}  → guest token, sn, ts
//	2. wim/aim/startSession     the guest token as `a`            → aimsid
//	3. rapi/okcalls/getAuthToken {aimsid}                         → call token, apiServer
//	4. okcdn auth.anonymLogin   session_data{auth_token, …}       → session_key
//	5. okcdn vchat.joinConversationByLink                         → turn_server
//	6. okcdn vchat.hangupConversation  (the join's conversation)  → out of the call
//
// The join makes a NAMED GUEST of every mint in the call, and nothing takes
// it out by itself — one stood there for hours. Step 6 does; the relay accepts
// the credential after it as before.
//
// What differs from the VK paths' okcdn tail is parameters alone: the
// WorkSpace client's application_key, session_data version 3 WITH the call
// token, protocolVersion 6 and a capabilities word.
//
// 🚫 No VK-side request is made for such a link, and there is no fallback
// from this front to a VK path or back: the link is one kind or the other,
// and the kind is read from its HOST by parseCallLink — the one reader.
//
// 🚫 A captcha answer is NOT solved here (none was met while this was
// written): the mint fails in words and the answer's field NAMES are logged,
// so that the first one met says what it is.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	neturl "net/url"
	"sort"
	"strconv"
	"strings"

	fhttp "github.com/bogdanfinn/fhttp"
	tls_client "github.com/bogdanfinn/tls-client"
	"github.com/google/uuid"
)

const (
	// workspaceCallsHost is the host of a WorkSpace call link — what makes a
	// link this kind.
	workspaceCallsHost = "calls.myteam.mail.ru"
	// workspaceAPIBase is the WorkSpace API the web client talks to.
	workspaceAPIBase = "https://u.myteam.vmailru.net/api/v150/"
	// workspaceOKAPIServer is the only call API server this front goes on
	// to: the third answer names one, and a token of ours is never sent to a
	// host an answer chose.
	workspaceOKAPIServer = "https://calls.okcdn.ru"
	workspaceOKEndpoint  = workspaceOKAPIServer + "/fb.do"
	// What the web client sends with every request.
	workspaceOrigin  = "https://myteam.mail.ru"
	workspaceReferer = "https://myteam.mail.ru/"
	// workspaceLinkTag marks the id of a WorkSpace link wherever a link id
	// travels as a string (Proxy.linkID, CredPool.linkID, the app's probe).
	// ':' cannot occur in a VK link id, so a tagged id is never read as one.
	workspaceLinkTag = "workspace:"
	// workspaceStatusOK is the WorkSpace API's "done" status code.
	workspaceStatusOK = 20000
	// okcdnCaptchaNeeded is okcdn's (VK's) "captcha needed" error code.
	okcdnCaptchaNeeded = 14
)

// callLinkKind is which service a call link belongs to — which mint front
// serves it.
type callLinkKind int

const (
	callLinkVK callLinkKind = iota
	callLinkWorkspace
)

// parseCallLink is the ONE reader of a call link: it says which service the
// link is of and returns its id. Every other reader goes through it.
//
// A link is WorkSpace's when its HOST is workspaceCallsHost (or it is an id
// this function tagged before — the form is its own fixed point); the id is
// then the join code, EMPTY when the link has no usable one — the mint
// refuses that in words, it is never guessed at and never handed to a VK
// path. Anything else is read as VK's, exactly as before: the id after
// "join/", cut at the first "/", "?" or "#".
func parseCallLink(link string) (callLinkKind, string) {
	s := strings.TrimSpace(link)
	if code, ok := strings.CutPrefix(s, workspaceLinkTag); ok {
		return callLinkWorkspace, cleanWorkspaceCode(code)
	}
	if code, ok := workspaceCodeFromURL(s); ok {
		return callLinkWorkspace, code
	}
	id := link
	if strings.Contains(id, "join/") {
		parts := strings.Split(id, "join/")
		id = parts[len(parts)-1]
	}
	if i := strings.IndexAny(id, "/?#"); i != -1 {
		id = id[:i]
	}
	return callLinkVK, id
}

// workspaceCodeFromURL reports whether s is a link to the WorkSpace calls
// host and, if so, its join code ("" when the path is not /join/<code>). A
// link with a user part is nobody's: the host a reader sees in it is not the
// host it leads to.
func workspaceCodeFromURL(s string) (string, bool) {
	raw := s
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := neturl.Parse(raw)
	if err != nil || u.User != nil || !strings.EqualFold(u.Hostname(), workspaceCallsHost) {
		return "", false
	}
	rest, ok := strings.CutPrefix(u.EscapedPath(), "/join/")
	if !ok {
		return "", true
	}
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		rest = rest[:i]
	}
	return cleanWorkspaceCode(rest), true
}

// cleanWorkspaceCode returns code if it is a join code — letters, digits,
// '-' and '_' — and "" otherwise.
func cleanWorkspaceCode(code string) string {
	if code == "" || len(code) > 256 {
		return ""
	}
	for _, c := range code {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return ""
		}
	}
	return code
}

// getVKCredsViaWorkspace mints TURN credentials by a guest join of the
// WorkSpace call with the given join code. Nothing of a token reaches the log
// or an error.
func getVKCredsViaWorkspace(code string) (*TURNCreds, error) {
	if code == "" {
		return nil, errors.New("workspace: the link has no join code (expected https://" + workspaceCallsHost + "/join/<code>)")
	}
	name := generateName()
	log.Printf("workspace: guest join — name: %s", name)
	g, err := workspaceGuestSession(name, "calls/"+code)
	if err != nil {
		return nil, err
	}

	// Step 5: the join — TURN credentials.
	form5 := neturl.Values{
		"method":          {"vchat.joinConversationByLink"},
		"format":          {"JSON"},
		"application_key": {workspaceOKAppKey},
		"joinLink":        {code},
		"session_key":     {g.sessionKey},
		"anonymToken":     {g.callToken},
		"isVideo":         {"false"},
		"protocolVersion": {"6"},
		"capabilities":    {"253F"},
	}
	resp5, err := workspacePost(workspaceOKEndpoint, "application/x-www-form-urlencoded", []byte(form5.Encode()), g.ua)
	if err != nil {
		return nil, workspaceStep("step5 (vchat.joinConversationByLink)", err)
	}
	if err := okcdnAnswerError(resp5, "step5 (vchat.joinConversationByLink)"); err != nil {
		return nil, err
	}

	// Step 6: leave the call — whenever the join answered with a conversation,
	// whatever becomes of the credential below: the guest is in the call
	// either way.
	if callID, _ := extractStrFromResp(resp5, "id"); callID != "" {
		workspaceLeave(func() { workspaceHangup(callID, g.sessionKey, g.ua) })
	} else {
		log.Printf("workspace: the join answer names no conversation — the guest stays in the call")
	}

	user, _ := extractStrFromResp(resp5, "turn_server", "username")
	pass, _ := extractStrFromResp(resp5, "turn_server", "credential")
	if user == "" || pass == "" {
		return nil, workspaceStep("step5 (vchat.joinConversationByLink)", fmt.Errorf("no TURN username or credential in the answer (its fields: %v)", workspaceFields(resp5)))
	}
	addresses := parseTURNAddressesFromResp(resp5)
	if len(addresses) == 0 {
		return nil, workspaceStep("step5 (vchat.joinConversationByLink)", errors.New("turn_server.urls empty"))
	}

	log.Printf("workspace: SUCCESS — username=%s, addresses=%v", user, addresses)
	return &TURNCreds{
		Username:  user,
		Password:  pass,
		Address:   addresses[0],
		Addresses: addresses,
	}, nil
}

// workspaceGuest is a guest's session at both services — what steps 1–4 give
// and every later request of that guest is made with.
type workspaceGuest struct {
	callToken  string // the WorkSpace API's token for the call service
	sessionKey string // okcdn's session for that token
	ua         string
}

// workspaceGuestSession makes steps 1–4: a guest named name with the given
// scope, its WorkSpace session, the call token, okcdn's session. The ONE place
// those four requests are made — the mint and the call's creation both start
// here. Nothing of a token reaches the log or an error.
func workspaceGuestSession(name, scope string) (*workspaceGuest, error) {
	ua := GetSessionUserAgent()
	deviceID := strings.ReplaceAll(uuid.New().String(), "-", "")

	// Step 1: a guest, with the scope its caller names.
	body1, err := json.Marshal(map[string]interface{}{
		"reqId":  uuid.New().String(),
		"params": map[string]interface{}{"name": name, "scopes": []string{scope}},
	})
	if err != nil {
		return nil, workspaceStep("step1 (auth/guest)", err)
	}
	resp1, err := workspacePost(workspaceAPIBase+"rapi/auth/guest", "application/json", body1, ua)
	if err != nil {
		return nil, workspaceStep("step1 (auth/guest)", err)
	}
	if err := workspaceStatus(resp1, "step1 (auth/guest)"); err != nil {
		return nil, err
	}
	guestToken, _ := extractStrFromResp(resp1, "results", "token")
	sn, _ := extractStrFromResp(resp1, "results", "sn")
	ts := workspaceScalar(resp1, "results", "ts")
	if guestToken == "" || sn == "" || ts == "" {
		return nil, workspaceStep("step1 (auth/guest)", fmt.Errorf("the answer lacks a token, an sn or a ts (its fields: %v)", workspaceFields(resp1, "results")))
	}
	log.Printf("workspace: step1 OK, guest token (%d chars)", len(guestToken))

	// Step 2: a session of that guest.
	form2 := neturl.Values{
		"k":              {workspaceWimDevKey},
		"view":           {"online"},
		"clientName":     {"webVKTeams"},
		"language":       {"en-US"},
		"sessionTimeout": {"2592000"},
		"assertCaps":     {workspaceAssertCaps},
		"events":         {workspaceEvents},
		"a":              {guestToken},
		"ts":             {ts},
		"userSn":         {sn},
		"deviceId":       {deviceID},
	}
	resp2, err := workspacePost(workspaceAPIBase+"wim/aim/startSession", "application/x-www-form-urlencoded", []byte(form2.Encode()), ua)
	if err != nil {
		return nil, workspaceStep("step2 (startSession)", err)
	}
	aimsid, _ := extractStrFromResp(resp2, "response", "data", "aimsid")
	if aimsid == "" {
		return nil, workspaceStep("step2 (startSession)", fmt.Errorf("no aimsid in the answer (status %s; its fields: %v)", workspaceScalar(resp2, "response", "statusCode"), workspaceFields(resp2, "response")))
	}
	log.Printf("workspace: step2 OK, aimsid (%d chars)", len(aimsid))

	// Step 3: the call token and the call API server.
	body3, err := json.Marshal(map[string]interface{}{"reqId": uuid.New().String(), "aimsid": aimsid})
	if err != nil {
		return nil, workspaceStep("step3 (getAuthToken)", err)
	}
	resp3, err := workspacePost(workspaceAPIBase+"rapi/okcalls/getAuthToken", "application/json", body3, ua)
	if err != nil {
		return nil, workspaceStep("step3 (getAuthToken)", err)
	}
	if err := workspaceStatus(resp3, "step3 (getAuthToken)"); err != nil {
		return nil, err
	}
	callToken, _ := extractStrFromResp(resp3, "results", "token")
	if callToken == "" {
		return nil, workspaceStep("step3 (getAuthToken)", fmt.Errorf("no call token in the answer (its fields: %v)", workspaceFields(resp3, "results")))
	}
	apiServer, _ := extractStrFromResp(resp3, "results", "apiServer")
	if strings.TrimRight(apiServer, "/") != workspaceOKAPIServer {
		// Its host alone: an answer chose it, and a URL may carry anything.
		return nil, workspaceStep("step3 (getAuthToken)", fmt.Errorf("the call API server is not %s (the answer names host %q) — not going on", workspaceOKAPIServer, hostOf(apiServer)))
	}
	log.Printf("workspace: step3 OK, call token (%d chars)", len(callToken))

	// Step 4: okcdn's session for that token.
	sessionData, err := json.Marshal(workspaceSessionData{AuthToken: callToken, DeviceID: deviceID, Version: 3, ClientVersion: 1.1, ClientType: "SDK_JS"})
	if err != nil {
		return nil, workspaceStep("step4 (auth.anonymLogin)", err)
	}
	form4 := neturl.Values{
		"method":          {"auth.anonymLogin"},
		"format":          {"JSON"},
		"application_key": {workspaceOKAppKey},
		"session_data":    {string(sessionData)},
	}
	resp4, err := workspacePost(workspaceOKEndpoint, "application/x-www-form-urlencoded", []byte(form4.Encode()), ua)
	if err != nil {
		return nil, workspaceStep("step4 (auth.anonymLogin)", err)
	}
	if err := okcdnAnswerError(resp4, "step4 (auth.anonymLogin)"); err != nil {
		return nil, err
	}
	sessionKey, _ := extractStrFromResp(resp4, "session_key")
	if sessionKey == "" {
		return nil, workspaceStep("step4 (auth.anonymLogin)", fmt.Errorf("no session_key in the answer (its fields: %v)", workspaceFields(resp4)))
	}
	log.Printf("workspace: step4 OK, session_key (%d chars)", len(sessionKey))
	return &workspaceGuest{callToken: callToken, sessionKey: sessionKey, ua: ua}, nil
}

// workspaceLeave runs a mint's hang-up. The mint does not wait for it: the
// credential is ready once the join has answered, and a hang-up on a dying
// connection may take the client's two timeouts. (A variable, so that a test
// can run the hang-up in line.)
var workspaceLeave = leaveInBackground

// leaveInBackground: everything the hang-up needs was handed to it by the
// mint — it reads nothing of the mint's afterwards.
func leaveInBackground(hangup func()) { go hangup() }

// workspaceHangup takes this mint's guest out of the call:
// vchat.hangupConversation for the conversation the join named. A failure is
// SAID and is nobody's error — the mint's result is the credential.
//
// A clean answer is NOT proof that the guest left: the service answers a
// hang-up for a conversation it does not know with the same empty object and
// no error. So the line below says what was answered, not what became of the
// guest.
func workspaceHangup(callID, sessionKey, ua string) {
	form := neturl.Values{
		"method":          {"vchat.hangupConversation"},
		"format":          {"JSON"},
		"application_key": {workspaceOKAppKey},
		"conversationId":  {callID},
		"session_key":     {sessionKey},
		"reason":          {"HUNGUP"},
	}
	const step = "step6 (vchat.hangupConversation)"
	resp, status, err := workspacePostStatus(workspaceOKEndpoint, "application/x-www-form-urlencoded", []byte(form.Encode()), ua)
	if err == nil {
		err = okcdnAnswerError(resp, step)
	}
	if err == nil && status >= 300 {
		// A hang-up has no field to succeed by — its success is the absence of
		// an error, and an HTTP error is one whatever JSON rides in its body.
		err = &workspaceRefusal{step: step, service: "HTTP", code: status,
			text: fmt.Sprintf("workspace %s: HTTP %d (the answer's fields: %v)", step, status, workspaceFields(resp))}
	}
	// 🚫 Said by its step and kind, never by its text: this request carries
	// the session key, and a refusal's message has quoted it back.
	if err != nil {
		log.Printf("workspace: the hang-up failed — the guest stays in the call: %s", workspaceFailureForLog(workspaceStep(step, err)))
		return
	}
	log.Printf("workspace: step6 OK — the hang-up was answered without an error")
}

// workspaceSessionData is auth.anonymLogin's session_data as the WorkSpace
// web client sends it — the field order is the client's.
type workspaceSessionData struct {
	AuthToken     string  `json:"auth_token"`
	DeviceID      string  `json:"device_id"`
	Version       int     `json:"version"`
	ClientVersion float64 `json:"client_version"`
	ClientType    string  `json:"client_type"`
}

// workspaceCaptchaError is a captcha asked on the WorkSpace front. It is NOT
// a CaptchaRequiredError: that one starts the legacy path's solve-and-retry,
// which has no entry on this front.
type workspaceCaptchaError struct{ step string }

func (e *workspaceCaptchaError) Error() string {
	return "workspace " + e.step + ": a captcha is asked — not solved on this path"
}

// ErrWorkspaceCaptcha is what every captcha asked on the WorkSpace front IS
// (errors.Is) — how a caller outside the package tells one, never by the
// error's words.
var ErrWorkspaceCaptcha = errors.New("workspace: a captcha is asked")

func (e *workspaceCaptchaError) Is(target error) bool { return target == ErrWorkspaceCaptcha }

// workspaceStepError is a failure with the STEP it happened at carried beside
// its text — "workspace <step>: <the failure>", as these errors always read.
// The step is a word of ours; the rest may be the service's (a refusal's
// message, the names of an answer's fields), and what is written to the log
// about a failure is made of the former alone (workspaceFailureForLog).
type workspaceStepError struct {
	step string
	err  error
}

func workspaceStep(step string, err error) error { return &workspaceStepError{step: step, err: err} }

func (e *workspaceStepError) Error() string { return "workspace " + e.step + ": " + e.err.Error() }
func (e *workspaceStepError) Unwrap() error { return e.err }

// workspaceRefusal is an answer in which a service REFUSED the request: the
// step, whose refusal it is ("status" — the WorkSpace API's, "okcdn error" —
// the call API's, "HTTP" — an HTTP error status where the absence of an error
// is the success) and its numeric code. Its text carries the service's own
// short message as it always did — for the caller, and for the screen of the
// user whose request it was. 🚫 Not for the log: the call API has answered
// with the session key quoted in that message.
type workspaceRefusal struct {
	step    string
	service string
	code    int
	text    string
}

func (e *workspaceRefusal) Error() string { return e.text }

// workspaceNotJSON is an answer that could not be read as JSON — a gateway's
// page, as a rule: its HTTP status and its length, nothing of its body.
type workspaceNotJSON struct{ status, bytes int }

func (e *workspaceNotJSON) Error() string {
	return fmt.Sprintf("the answer is not JSON (HTTP %d, %d bytes)", e.status, e.bytes)
}

// workspaceFailureForLog says a failed request of this front for the LOG —
// the file a user exports and sends: the step, the kind of failure, and a
// refusal's numeric code. Every word of it is ours. 🚫 Never the error's text.
func workspaceFailureForLog(err error) string {
	step := "an unnamed step"
	var (
		at      *workspaceStepError
		captcha *workspaceCaptchaError
		refusal *workspaceRefusal
		notJSON *workspaceNotJSON
		te      *transportError
	)
	if errors.As(err, &at) {
		step = at.step
	}
	switch {
	case errors.Is(err, ErrWorkspaceCaptcha):
		if errors.As(err, &captcha) {
			step = captcha.step
		}
		return step + ": a captcha asked"
	case errors.As(err, &refusal):
		return fmt.Sprintf("%s: %s %d", refusal.step, refusal.service, refusal.code)
	case errors.As(err, &notJSON):
		return fmt.Sprintf("%s: an answer that is not JSON (HTTP %d)", step, notJSON.status)
	case errors.As(err, &te):
		if kind := workspaceNetworkKind(te); kind != "" {
			return step + ": network error (" + kind + ")"
		}
		return step + ": network error"
	}
	return step + ": another failure — its text is kept out of the log"
}

// WorkspaceFailureForLog is workspaceFailureForLog for the app's side of the
// bridge, which writes its own line of a failed creation.
func WorkspaceFailureForLog(err error) string { return workspaceFailureForLog(err) }

// workspaceStatus refuses a WorkSpace API answer whose status is not "done".
func workspaceStatus(resp map[string]interface{}, step string) error {
	st, _ := resp["status"].(map[string]interface{})
	code, ok := st["code"].(float64)
	if ok && int(code) == workspaceStatusOK {
		return nil
	}
	reason, _ := st["reason"].(string)
	if !ok {
		return workspaceStep(step, fmt.Errorf("no status code in the answer (its fields: %v)", workspaceFields(resp)))
	}
	return &workspaceRefusal{step: step, service: "status", code: int(code),
		text: fmt.Sprintf("workspace %s: status %d %s", step, int(code), truncate(reason, 120))}
}

// okcdnAnswerError turns an okcdn error object into an error: the code and
// the service's own short message. A captcha is said as one, with the
// answer's field NAMES in the log — what the first one met looks like.
func okcdnAnswerError(resp map[string]interface{}, step string) error {
	codeV, has := resp["error_code"]
	if !has {
		return nil
	}
	code, _ := codeV.(float64)
	if int(code) == okcdnCaptchaNeeded {
		log.Printf("workspace: %s — a captcha answer; its fields: %v", step, workspaceFields(resp))
		return &workspaceCaptchaError{step: step}
	}
	msg, _ := resp["error_msg"].(string)
	return &workspaceRefusal{step: step, service: "okcdn error", code: int(code),
		text: fmt.Sprintf("workspace %s: okcdn error %d: %s", step, int(code), truncate(msg, 120))}
}

// workspaceScalar reads a string or a number at the path as the text a form
// field carries; "" when it is neither.
func workspaceScalar(resp map[string]interface{}, keys ...string) string {
	var cur interface{} = resp
	for _, k := range keys {
		m, ok := cur.(map[string]interface{})
		if !ok {
			return ""
		}
		cur = m[k]
	}
	switch v := cur.(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return ""
}

// workspaceFields lists the field NAMES of the object at the path — what an
// error may say about an answer without quoting a value of it.
func workspaceFields(resp map[string]interface{}, keys ...string) []string {
	var cur interface{} = resp
	for _, k := range keys {
		m, ok := cur.(map[string]interface{})
		if !ok {
			return nil
		}
		cur = m[k]
	}
	m, _ := cur.(map[string]interface{})
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// hostOf is the host of a URL an answer named, "" when it does not parse.
func hostOf(rawURL string) string {
	u, err := neturl.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// workspacePost is one POST of the WorkSpace front through the session
// client, under the same once-on-a-fresh-connection rule as vkCallsPost.
func workspacePost(url, contentType string, body []byte, ua string) (map[string]interface{}, error) {
	resp, _, err := workspacePostStatus(url, contentType, body, ua)
	return resp, err
}

// workspacePostStatus is workspacePost with the HTTP status of the answer
// that was read — for a caller whose success is the ABSENCE of an error and
// has no field of the answer to tell it by.
func workspacePostStatus(url, contentType string, body []byte, ua string) (map[string]interface{}, int, error) {
	status := 0
	resp, err := sessionPost("workspace", func(c tls_client.HttpClient) (map[string]interface{}, error) {
		r, st, err := workspaceAttemptStatus(c, url, contentType, body, ua)
		status = st
		return r, err
	})
	return resp, status, err
}

// workspaceAttempt is one request on one client, with the web client's
// Origin and Referer.
func workspaceAttempt(client tls_client.HttpClient, url, contentType string, body []byte, ua string) (map[string]interface{}, error) {
	resp, _, err := workspaceAttemptStatus(client, url, contentType, body, ua)
	return resp, err
}

// workspaceAttemptStatus is workspaceAttempt with the answer's HTTP status
// (0 when no answer was read).
func workspaceAttemptStatus(client tls_client.HttpClient, url, contentType string, body []byte, ua string) (map[string]interface{}, int, error) {
	req, err := fhttp.NewRequest("POST", url, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	req.Header.Set("Accept-Language", "en-GB,en;q=0.9")
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Origin", workspaceOrigin)
	req.Header.Set("Referer", workspaceReferer)

	httpResp, err := client.Do(req)
	if err != nil {
		return nil, 0, &transportError{err} // the transport's own word, marked as such
	}
	defer func() { _ = httpResp.Body.Close() }()

	raw, err := io.ReadAll(httpResp.Body)
	if err != nil {
		return nil, 0, &transportError{err} // the answer died on its way: the transport's too
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(raw, &resp); err != nil {
		// The length alone: a body that is not the expected JSON may still
		// carry a token.
		return nil, httpResp.StatusCode, &workspaceNotJSON{status: httpResp.StatusCode, bytes: len(raw)}
	}
	return resp, httpResp.StatusCode, nil
}
