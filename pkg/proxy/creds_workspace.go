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
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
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
	"github.com/klauspost/compress/zstd"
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
		return nil, workspaceStep("step5 (vchat.joinConversationByLink)", &workspaceShort{ours: "no TURN username or credential in the answer", theirs: fmt.Sprintf(" (its fields: %v)", workspaceFields(resp5))})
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
		return nil, workspaceStep("step1 (auth/guest)", &workspaceShort{ours: "the answer lacks a token, an sn or a ts", theirs: fmt.Sprintf(" (its fields: %v)", workspaceFields(resp1, "results"))})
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
		return nil, workspaceStep("step2 (startSession)", &workspaceShort{ours: "no aimsid in the answer", theirs: fmt.Sprintf(" (status %s; its fields: %v)", workspaceScalar(resp2, "response", "statusCode"), workspaceFields(resp2, "response"))})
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
		return nil, workspaceStep("step3 (getAuthToken)", &workspaceShort{ours: "no call token in the answer", theirs: fmt.Sprintf(" (its fields: %v)", workspaceFields(resp3, "results"))})
	}
	apiServer, _ := extractStrFromResp(resp3, "results", "apiServer")
	if strings.TrimRight(apiServer, "/") != workspaceOKAPIServer {
		// Its host alone: an answer chose it, and a URL may carry anything.
		return nil, workspaceStep("step3 (getAuthToken)", &workspaceShort{ours: "the call API server is not " + workspaceOKAPIServer, theirs: fmt.Sprintf(" (the answer names host %q) — not going on", hostOf(apiServer))})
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
		return nil, workspaceStep("step4 (auth.anonymLogin)", &workspaceShort{ours: "no session_key in the answer", theirs: fmt.Sprintf(" (its fields: %v)", workspaceFields(resp4))})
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
		err = &workspaceRefusal{step: step, service: "HTTP", code: status, theirs: fmt.Sprintf(" (the answer's fields: %v)", workspaceFields(resp))}
	}
	// 🚫 Said by its step and kind, never by its text: this request carries
	// the session key, and a refusal's message has quoted it back.
	// 🚫 And not as "the guest stays in the call": a hang-up whose ANSWER was
	// lost may have been taken — what is known is that nothing confirmed it.
	if err != nil {
		log.Printf("workspace: the hang-up failed — the guest's departure was not confirmed: %s", workspaceFailureForLog(workspaceStep(step, err)))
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
	theirs  string // the service's words as they follow ours on a screen: ": <message>", " <reason>", " (the answer's fields: …)"
}

func (e *workspaceRefusal) Error() string {
	return fmt.Sprintf("workspace %s: %s %d", e.step, e.service, e.code)
}
func (e *workspaceRefusal) serviceWords() string { return e.theirs }

// workspaceShort is an answer WITHOUT what was asked of it, said in our words
// ("no session_key in the answer"); what of the answer itself explains it —
// the names of its fields, a status, a host it names — is the service's and
// is kept apart.
type workspaceShort struct{ ours, theirs string }

func (e *workspaceShort) Error() string        { return e.ours }
func (e *workspaceShort) serviceWords() string { return e.theirs }

// WorkspaceFailureDetail is a failure of this front WITH the service's own
// words behind ours — for a SCREEN of the user whose request it was, and for
// nothing that is kept or sent.
//
// 🚨 The split is the front's guarantee: the TEXT of its errors (Error, %v) is
// made of OUR words — a step, a service's numeric code, what an answer lacked,
// the kind of a network failure — and NEVER of what a service said or of the
// HTTP client's own sentence (which can name a URL the service redirected to):
// a refusal's message has quoted the session key back, and an error's text is
// written to the log by every caller that meets one (the pool, the grower, the
// app's probe), most of which this file has never heard of. A writer need not
// know; it cannot write what the text does not hold.
func WorkspaceFailureDetail(err error) string {
	if err == nil {
		return ""
	}
	var w interface{ serviceWords() string }
	if errors.As(err, &w) {
		return err.Error() + w.serviceWords()
	}
	return err.Error()
}

// workspaceTransportFailure is a transportError of this front with its TEXT
// kept apart, as a service's words are. The HTTP client's text is not ours
// either: behind a redirect its url.Error names the URL the SERVICE sent the
// request on to, query and all — and an error's text is what the pool and the
// app's probe write to the log. So Error is the kind in our words ("network
// error (no such host)"), and the client's whole sentence follows it only in
// WorkspaceFailureDetail.
//
// The mark itself is inside, unchanged: errors.As still finds the
// transportError, and the rule that decides a second sending reads ITS text.
type workspaceTransportFailure struct{ te *transportError }

func workspaceTransport(err error) error {
	return &workspaceTransportFailure{te: &transportError{err}}
}

func (e *workspaceTransportFailure) Error() string {
	if kind := workspaceNetworkKind(e.te); kind != "" {
		return "network error (" + kind + ")"
	}
	return "network error"
}
func (e *workspaceTransportFailure) Unwrap() error        { return e.te }
func (e *workspaceTransportFailure) serviceWords() string { return ": " + e.te.Error() }

// workspaceUndecodable is an answer whose body could not be decoded: a
// decoder's refusal of its format or checksum — of bytes that ARRIVED, the
// service's (or a gateway's) doing, nothing in the connection to check — or,
// with short set, a body that ended too soon where a decoder stands or may
// stand over it, of which no more is known (workspaceBody). err is the decoder
// library's own word.
type workspaceUndecodable struct {
	status int
	err    error
	short  bool // the body ended too soon under a decoder (or what may be one) — by the service's doing or the connection's, which is not known
}

func (e *workspaceUndecodable) Error() string {
	if e.short {
		return fmt.Sprintf("the answer's body ended too soon (HTTP %d): %v", e.status, e.err)
	}
	return fmt.Sprintf("the answer could not be decoded (HTTP %d): %v", e.status, e.err)
}
func (e *workspaceUndecodable) Unwrap() error { return e.err }

// workspaceBody reads an answer's body and tells a failure of the TRANSPORT —
// the answer died on its way — from a body that cannot be decoded.
//
// 🚨 One failure cannot be told, and is NOT taken for the network's. Under a
// decoder, "unexpected EOF" is what a packed stream that ends short gives —
// whether the CONNECTION ended it, or the service sent every byte it declared
// of a stream that was short to begin with. It is one value, and where it
// arose is not to be had: the client library puts its decoder over the body
// and offers no way under it. Taken for a cut connection, the second case sent
// a creation twice under one id and told the user to check the network. So it
// is said as what was SEEN — the body ended too soon — and is no reason for a
// second sending. The price is known: a connection really cut in the middle of
// such a body is not sent again either; the caller's next attempt, or the
// user's next press, is.
//
// Every other failure of the read under a decoder is told as before: a
// decoder's refusal by its own values (isBodyDecodeError), the rest — a reset,
// a timeout — the transport's. A body KNOWN to have no decoder over it fails
// as the transport's whatever the failure, an early end too.
func workspaceBody(resp *fhttp.Response) ([]byte, error) {
	raw, err := io.ReadAll(resp.Body)
	packed := workspaceBodyIsPacked(resp)
	switch {
	case err == nil:
		return raw, nil
	case packed && errors.Is(err, io.ErrUnexpectedEOF):
		return nil, &workspaceUndecodable{status: resp.StatusCode, err: err, short: true}
	case packed && isBodyDecodeError(err):
		return nil, &workspaceUndecodable{status: resp.StatusCode, err: err}
	}
	return nil, workspaceTransport(err)
}

// workspaceBodyIsPacked reports whether a decoder of the client library's
// stands over the answer's body — or MAY, where that cannot be known.
//
// Over HTTP/2 (the WorkSpace API) it is known: the library decides by the
// answer's Content-Encoding and leaves the header in place — the four codings
// DecompressBodyByType knows, spelled as it spells them. 🚫 NOT by
// Response.Uncompressed there: the library sets it on EVERY HTTP/2 answer,
// packed or not.
//
// Over HTTP/1 (the call API, as it answers this client — seen live) it is NOT:
// the library hands every answer of a request that offered gzip to its
// decoding, DELETES the Content-Encoding header and sets the flag, packed or
// not. So the flag there says only that a decoder may stand over the body, and
// "may" is taken as it stands: an early end of such a body is not known to be
// the connection's.
func workspaceBodyIsPacked(resp *fhttp.Response) bool {
	switch resp.Header.Get("Content-Encoding") {
	case "gzip", "br", "deflate", "zstd":
		return true
	}
	return resp.ProtoMajor == 1 && resp.Uncompressed
}

// isBodyDecodeError tells a decoder's refusal of a body from a failure to READ
// it. The five decoders the client library puts over a body: gzip, zlib and
// flate say so by their own values; zstd by its exported ones; brotli keeps its
// type to itself and is told by the prefix of ITS text — the library's words,
// which quote nothing of the input. A body cut short is none of these: that is
// io.ErrUnexpectedEOF, the transport's.
func isBodyDecodeError(err error) bool {
	var (
		corrupt  flate.CorruptInputError
		internal flate.InternalError
	)
	switch {
	case err == nil:
		return false
	case errors.Is(err, gzip.ErrHeader), errors.Is(err, gzip.ErrChecksum),
		errors.Is(err, zlib.ErrHeader), errors.Is(err, zlib.ErrChecksum), errors.Is(err, zlib.ErrDictionary):
		return true
	case errors.As(err, &corrupt), errors.As(err, &internal):
		return true
	}
	for _, z := range []error{
		zstd.ErrMagicMismatch, zstd.ErrCRCMismatch, zstd.ErrBlockTooSmall, zstd.ErrCompressedSizeTooBig,
		zstd.ErrDecoderSizeExceeded, zstd.ErrFrameSizeExceeded, zstd.ErrFrameSizeMismatch, zstd.ErrReservedBlockType,
		zstd.ErrUnexpectedBlockSize, zstd.ErrUnknownDictionary, zstd.ErrWindowSizeExceeded, zstd.ErrWindowSizeTooSmall,
	} {
		if errors.Is(err, z) {
			return true
		}
	}
	inner := err
	for next := errors.Unwrap(inner); next != nil; next = errors.Unwrap(inner) {
		inner = next
	}
	return strings.HasPrefix(inner.Error(), "brotli: ")
}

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
		garbled *workspaceUndecodable
		short   *workspaceShort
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
	case errors.As(err, &garbled) && garbled.short:
		return fmt.Sprintf("%s: an answer whose body ended too soon (HTTP %d)", step, garbled.status)
	case errors.As(err, &garbled):
		return fmt.Sprintf("%s: an answer that could not be decoded (HTTP %d)", step, garbled.status)
	case errors.As(err, &short):
		return step + ": " + short.ours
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
		return workspaceStep(step, &workspaceShort{ours: "no status code in the answer", theirs: fmt.Sprintf(" (its fields: %v)", workspaceFields(resp))})
	}
	return &workspaceRefusal{step: step, service: "status", code: int(code), theirs: " " + truncate(reason, 120)}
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
	return &workspaceRefusal{step: step, service: "okcdn error", code: int(code), theirs: ": " + truncate(msg, 120)}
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

// workspaceAcceptEncoding is what this front's requests offer to be answered
// in. 🚫 NOT "deflate", which the web client offers too: the client library
// cannot read a deflate answer over HTTP/2 at all. Its transport looks at the
// first two bytes of such a body to tell zlib from raw deflate — inside the
// connection's read loop, the one goroutine that would deliver those bytes —
// and the request hangs until the client's timeout, on a correct body as on
// any other (fhttp v0.6.8, http2 handleResponse → DecompressBody →
// identifyDeflate; measured). The other codings are wrapped lazily and read.
// TestTheLibraryStillCannotReadDeflateOverHTTP2 says when that is mended.
const workspaceAcceptEncoding = "gzip, br, zstd"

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
	req.Header.Set("Accept-Encoding", workspaceAcceptEncoding)
	req.Header.Set("Accept-Language", "en-GB,en;q=0.9")
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Origin", workspaceOrigin)
	req.Header.Set("Referer", workspaceReferer)

	httpResp, err := client.Do(req)
	if err != nil {
		return nil, 0, workspaceTransport(err) // the transport's own word, marked as such
	}
	defer func() { _ = httpResp.Body.Close() }()

	raw, err := workspaceBody(httpResp)
	if err != nil {
		var garbled *workspaceUndecodable
		if errors.As(err, &garbled) {
			return nil, httpResp.StatusCode, err // the answer arrived; its body is not what its header says
		}
		return nil, 0, err // the answer died on its way: the transport's too
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(raw, &resp); err != nil {
		// The length alone: a body that is not the expected JSON may still
		// carry a token.
		return nil, httpResp.StatusCode, &workspaceNotJSON{status: httpResp.StatusCode, bytes: len(raw)}
	}
	return resp, httpResp.StatusCode, nil
}
