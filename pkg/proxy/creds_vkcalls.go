package proxy

// VK Calls captcha-free anon-join flow (discovered 2026-05-17).
//
// VK Calls iOS app uses an entirely different API path than VK iOS App /
// VK Messenger / our legacy bootstrap:
//
//   - host:       api.vk.me                      (not api.vk.ru / api.vk.com)
//   - client_id:  8093730  (VK Connect)          (not any of vkCredentialsList — those are VK iOS App / Video / ID-Auth variants)
//   - auth ep:    /method/auth.getAnonymToken    (not login.vk.ru/?act=get_anonym_token)
//   - param name: anonymous_token=               (not access_token=)
//   - api ver:    v=5.276                        (not v=5.275)
//   - call ep:    /method/messages.getAnonymCallToken  (not /method/calls.getAnonymousToken)
//
// VK gates anon flows per-(FQDN, API method, client_id). The captcha gate
// on calls.getAnonymousToken has existed for a long time (months+); we had
// a working PoW + WebView captcha solver (captcha_pow.go) and VK has been
// periodically updating detection rules — each update would temporarily
// reduce our solve rate (e.g. ~2026-05-08/09 update dropped success 88%
// → 6%, fixed by build 85 on 2026-05-11 back to 55%). The 2026-05-15 update
// was the first one we couldn't recover from in the HTTP layer (proven
// empirically dead-end across 11 phases + 3-platform test: iOS extension,
// Mac standalone, FreeBSD VPS — all return BOT 100%).
//
// The messages.getAnonymCallToken path with VK Connect's public client_id
// (8093730 — no client_secret required) is captcha-free entirely as of
// 2026-05-17. Not because it's a new endpoint VK forgot to gate, but because
// VK treats VK Connect's anonymous tokens as already-trusted identity.
//
// 🚨 EXPECT VK TO ADD A CAPTCHA GATE HERE EVENTUALLY (weeks-to-months) —
// the same arms-race pattern. When that happens, the legacy captcha solver
// (captcha_pow.go) and WebView fallback in creds.go still cover the case
// via GetVKCreds's auto-fallback chain. Do NOT delete legacy code — and
// when the time comes, our discovery methodology (anyipa.me + PlayCover +
// frida trace, see memory file) is reusable to find the next captcha-free
// path VK Calls migrates to.
//
// Discovery methodology: anyipa.me decrypt of VK Calls IPA + PlayCover
// runtime + frida-trace NSURLSession hook captured one messages.getCallPreview
// request whose URL revealed `client_id=8093730` + `anonymous_token=` + `v=5.276`.
// Full details in memory file vk_calls_anon_flow_2026_05_17.md.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	neturl "net/url"
	"os"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	fhttp "github.com/bogdanfinn/fhttp"
	tls_client "github.com/bogdanfinn/tls-client"
	"github.com/google/uuid"
)

const (
	// vkConnectClientID is VK Connect's public app_id (vk8093730:// URL scheme
	// in VK Calls Info.plist). Requires no client_secret. Returns anon tokens
	// with `app_id:8093730` claim that pass messages.getAnonymCallToken's gate
	// without captcha on api.vk.me (as of 2026-05-17).
	vkConnectClientID = "8093730"

	// vkCallsAPIHost is the FQDN VK Calls uses for VK API. Same backend IPs as
	// api.vk.com / api.vk.ru but VK gates per-FQDN — captcha rules differ.
	vkCallsAPIHost = "api.vk.me"

	// vkCallsAPIVersion matches what VK Calls iOS sends. Legacy flow uses 5.275.
	vkCallsAPIVersion = "5.276"
)

// forceLegacyCaptcha, when true, makes getVKCredsViaVKCallsPath skip the
// captcha-free VK Calls path so GetVKCreds falls through to the legacy
// captchaNotRobot.* solver. Used for ON-DEVICE testing of the captcha solver:
// the free path is captcha-free, so the solver (header-order fix + slider)
// never runs in normal use. On iOS it's driven by an undocumented
// `forceLegacyCaptcha` field in the backup JSON, plumbed through ProxyConfig ->
// wgStartVKBootstrap -> SetForceLegacyCaptcha. Default false.
var forceLegacyCaptcha atomic.Bool

// SetForceLegacyCaptcha sets the force-legacy-captcha on-device test flag.
func SetForceLegacyCaptcha(b bool) { forceLegacyCaptcha.Store(b) }

// getVKCredsViaVKCallsPath fetches TURN credentials using VK Calls iOS app's
// captcha-free flow. Returns CaptchaRequiredError if a captcha gate
// unexpectedly appears (caller should fall back to legacy path then).
// Returns generic error on any other failure (caller can also try legacy).
func getVKCredsViaVKCallsPath(linkID string) (*TURNCreds, error) {
	// Diagnostic escape hatch: skip the captcha-free path entirely so
	// GetVKCreds falls through to the legacy captchaNotRobot.* solver — lets us
	// exercise a real captcha + observe what VK serves (slider vs checkbox).
	// Two triggers: VK_SKIP_VKCALLS=1 env (standalone tools/captcha_test on
	// Mac), or SetForceLegacyCaptcha(true) (iOS, from the undocumented backup
	// `forceLegacyCaptcha` field). Both default off → no effect in production.
	if forceLegacyCaptcha.Load() || os.Getenv("VK_SKIP_VKCALLS") == "1" {
		return nil, fmt.Errorf("vkcalls skipped (force legacy captcha for on-device test)")
	}
	deviceID := uuid.New().String()
	name := generateName()
	ua := GetSessionUserAgent()
	linkURL := neturl.QueryEscape(vkCallJoinBase + linkID)
	nameEnc := neturl.QueryEscape(name)

	log.Printf("vkcalls: identity — name: %s, device_id: %s, UA: %s", name, deviceID, ua)

	// doRequest issues a POST to the given URL with no body (all params in URL
	// per VK API convention) through the session client — vkCallsPost, with
	// its one retry on a fresh connection.
	doRequest := func(url string) (map[string]interface{}, error) {
		return vkCallsPost(url, ua)
	}

	// Step 1: get anonymous_token from VK Connect.
	// auth.getAnonymToken with client_id=8093730 returns:
	//   {response: {token: "anonym.<JWT>", expired_at: <epoch>}}
	step1URL := fmt.Sprintf(
		"https://%s/method/auth.getAnonymToken?v=%s&client_id=%s&link=%s&device_id=%s&anonymName=%s&lang=en",
		vkCallsAPIHost, vkCallsAPIVersion, vkConnectClientID,
		linkURL, deviceID, nameEnc,
	)
	resp1, err := doRequest(step1URL)
	if err != nil {
		return nil, fmt.Errorf("vkcalls step1 (auth.getAnonymToken): %w", err)
	}
	anonymToken, err := extractStrFromResp(resp1, "response", "token")
	if err != nil {
		return nil, fmt.Errorf("vkcalls step1 parse: %w (resp: %v)", err, truncResp(resp1))
	}
	anonymTokenEnc := neturl.QueryEscape(anonymToken)
	log.Printf("vkcalls: step1 OK, anonymous_token (%d chars)", len(anonymToken))

	// Step 2: get call preview → user_id + secret JWT.
	step2URL := fmt.Sprintf(
		"https://%s/method/messages.getCallPreview?v=%s&anonymous_token=%s&device_id=%s&extended=1&fields=first_name,last_name,photo_200&lang=en&link=%s",
		vkCallsAPIHost, vkCallsAPIVersion, anonymTokenEnc, deviceID, linkURL,
	)
	resp2, err := doRequest(step2URL)
	if err != nil {
		return nil, fmt.Errorf("vkcalls step2 (messages.getCallPreview): %w", err)
	}
	if captchaSID, captchaImg, captchaTs, captchaAttempt := extractCaptcha(resp2); captchaSID != "" {
		log.Printf("vkcalls: step2 captcha gate APPEARED (sid=%s) — VK closed messages.getCallPreview", captchaSID)
		return nil, &CaptchaRequiredError{
			ImageURL: captchaImg, SID: captchaSID,
			CaptchaTs: captchaTs, CaptchaAttempt: captchaAttempt,
		}
	}
	if fatal := fatalCallError(resp2); fatal != nil {
		log.Printf("vkcalls: step2 call unavailable (VK error %d: %s) — not falling back to legacy", fatal.Code, fatal.Message)
		return nil, fatal
	}
	userIDFloat, err := extractFloatFromResp(resp2, "response", "user_id")
	if err != nil {
		return nil, fmt.Errorf("vkcalls step2 parse user_id: %w (resp: %v)", err, truncResp(resp2))
	}
	userIDStr := fmt.Sprintf("%.0f", userIDFloat)
	secret, err := extractStrFromResp(resp2, "response", "secret")
	if err != nil {
		return nil, fmt.Errorf("vkcalls step2 parse secret: %w", err)
	}
	log.Printf("vkcalls: step2 OK, user_id=%s, secret (%d chars)", userIDStr, len(secret))

	// Step 3: getAnonymCallToken → OK anonymToken (32-char hex).
	// THIS IS THE GATE THAT FORCED-CAPTCHA'd our legacy client_ids.
	// VK Connect (8093730) passes here without captcha.
	step3URL := fmt.Sprintf(
		"https://%s/method/messages.getAnonymCallToken?v=%s&anonymous_token=%s&device_id=%s&link=%s&name=%s&user_id=%s&secret=%s&lang=en",
		vkCallsAPIHost, vkCallsAPIVersion, anonymTokenEnc, deviceID, linkURL,
		nameEnc, userIDStr, neturl.QueryEscape(secret),
	)
	resp3, err := doRequest(step3URL)
	if err != nil {
		return nil, fmt.Errorf("vkcalls step3 (messages.getAnonymCallToken): %w", err)
	}
	if captchaSID, captchaImg, captchaTs, captchaAttempt := extractCaptcha(resp3); captchaSID != "" {
		log.Printf("vkcalls: step3 captcha gate APPEARED (sid=%s) — VK closed messages.getAnonymCallToken path", captchaSID)
		return nil, &CaptchaRequiredError{
			ImageURL: captchaImg, SID: captchaSID,
			CaptchaTs: captchaTs, CaptchaAttempt: captchaAttempt,
		}
	}
	if fatal := fatalCallError(resp3); fatal != nil {
		log.Printf("vkcalls: step3 call unavailable (VK error %d: %s) — not falling back to legacy", fatal.Code, fatal.Message)
		return nil, fatal
	}
	okAnonymToken, err := extractStrFromResp(resp3, "response", "token")
	if err != nil {
		return nil, fmt.Errorf("vkcalls step3 parse: %w (resp: %v)", err, truncResp(resp3))
	}
	log.Printf("vkcalls: step3 OK, OK anonymToken (%d chars)", len(okAnonymToken))

	// Step 4: OK auth.anonymLogin → session_key.
	// Endpoint and application_key match legacy step 3 (creds.go:543).
	//
	// 2026-05-19: removed `client_type:"SDK_JS"` from session_data after
	// frida-tracing real VK Calls iOS app (build 4282) on PlayCover —
	// captured anonymLogin request shows VK Calls iOS sends
	// {"version":2,"device_id":"...","client_version":"1.0.1"} with NO
	// client_type field at all. "SDK_JS" was inherited from web-SDK pattern
	// and was a small fingerprint mismatch with the native iOS client we
	// are nominally identifying as (via User-Agent and application_key).
	// Empirically verified: anonymLogin succeeds without client_type — VK
	// returns a valid session_key, and downstream vchat.joinConversationByLink
	// returns identical turn_server.urls / stun_server / wt_endpoint as with
	// the SDK_JS variant. No behavioral change on the cred-fetch side; the
	// motivation is reducing one bot-signal data point in case VK ever
	// fingerprints session_data shape against announced UA.
	// client_version bumped 1.1 → "1.0.1" (string, matching VK Calls iOS).
	okDeviceID := uuid.New().String()
	step4URL := "https://calls.okcdn.ru/fb.do?session_data=" +
		neturl.QueryEscape(fmt.Sprintf(
			`{"version":2,"device_id":"%s","client_version":"1.0.1"}`, okDeviceID,
		)) +
		"&method=auth.anonymLogin&format=JSON&application_key=CGMMEJLGDIHBABABA"
	resp4, err := doRequest(step4URL)
	if err != nil {
		return nil, fmt.Errorf("vkcalls step4 (auth.anonymLogin): %w", err)
	}
	sessionKey, err := extractStrFromResp(resp4, "session_key")
	if err != nil {
		return nil, fmt.Errorf("vkcalls step4 parse: %w", err)
	}
	log.Printf("vkcalls: step4 OK, OK session_key (%d chars)", len(sessionKey))

	// Step 5: vchat.joinConversationByLink → TURN credentials.
	// IDENTICAL to legacy step 4 (creds.go:553) — same OK endpoint, same
	// param shape. Only difference: anonymToken comes from new step 3 path.
	step5URL := fmt.Sprintf(
		"https://calls.okcdn.ru/fb.do?joinLink=%s&isVideo=false&protocolVersion=5&anonymToken=%s&method=vchat.joinConversationByLink&format=JSON&application_key=CGMMEJLGDIHBABABA&session_key=%s",
		linkID, okAnonymToken, sessionKey,
	)
	resp5, err := doRequest(step5URL)
	if err != nil {
		return nil, fmt.Errorf("vkcalls step5 (vchat.joinConversationByLink): %w", err)
	}

	// Parse TURN creds — same shape as legacy flow.
	user, err := extractStrFromResp(resp5, "turn_server", "username")
	if err != nil {
		return nil, fmt.Errorf("vkcalls step5 parse username: %w (resp: %v)", err, truncResp(resp5))
	}
	pass, err := extractStrFromResp(resp5, "turn_server", "credential")
	if err != nil {
		return nil, fmt.Errorf("vkcalls step5 parse credential: %w", err)
	}
	addresses := parseTURNAddressesFromResp(resp5)
	if len(addresses) == 0 {
		return nil, fmt.Errorf("vkcalls step5: turn_server.urls empty")
	}

	log.Printf("vkcalls: SUCCESS — username=%s, addresses=%v", user, addresses)
	return &TURNCreds{
		Username:  user,
		Password:  pass,
		Address:   addresses[0],
		Addresses: addresses,
	}, nil
}

// --- Helpers (duplicated from getVKCredsWithClientID closures for isolation) ---

// vkCallsPost issues one bodiless POST of the VK Calls flow through the
// current session client and parses the JSON answer. 🚨 A NETWORK-CLASS
// failure — a timeout, a dead socket, a reset — is retried ONCE on a fresh
// client: the client pools HTTP/2 connections across mints, and a connection
// dialled on an interface the phone has since lost fails every request on it
// (20 s each; 2026-09-07: four mints in a row, 65 s to recover) although the
// host is one fresh dial away. A rotation, not a close of idle connections:
// the neighbouring mint's stream keeps the dead connection "in use" for a
// close, while a fresh client has no pool to be poisoned. The retry is also
// what tells a stale connection from an unreachable host — a second failure is
// real, and the caller's fallback to the legacy path is then the right answer,
// which is why a network error does NOT skip that fallback.
func vkCallsPost(url, ua string) (map[string]interface{}, error) {
	return sessionPost("vkcalls", func(c tls_client.HttpClient) (map[string]interface{}, error) {
		return vkCallsAttempt(c, url, ua)
	})
}

// sessionPost is that rule for every front that posts through the session
// client (the VK Calls flow, the WorkSpace front): attempt is ONE request on
// the client it is handed, tag names the front in the log.
func sessionPost(tag string, attempt func(tls_client.HttpClient) (map[string]interface{}, error)) (map[string]interface{}, error) {
	if GetSessionClient() == nil {
		return nil, fmt.Errorf("%s: no session client", tag)
	}
	h := sessionClient.Load()
	resp, err := attempt(h.c)
	if err == nil {
		h.used.Store(true)
		return resp, nil
	}
	if !isNetworkClassError(err) {
		return resp, err // VK's own answer reaches the caller after one request
	}
	if !h.used.Load() && sessionClient.Load() == h {
		// A client that never completed a request AND is still the current
		// one cannot hold a dead pooled connection: it dialled fresh and got
		// the network's verdict, and a second dial would only double the wait
		// before the caller's fallback. A never-used client that a path event
		// has already REPLACED is another matter — the network changed under
		// its first request (the user's case, 2026-09-07), the replacement is
		// on the new path, and that is where the retry belongs.
		return resp, err
	}
	if sessionClient.Load() != h {
		log.Printf("%s: request failed at the network level (%s) — a path event already replaced the client, retrying once on the replacement", tag, networkErrorKind(err))
	} else {
		log.Printf("%s: request failed at the network level (%s) — rotating the session client, retrying once on a fresh connection", tag, networkErrorKind(err))
	}
	fresh := rotateVKSessionClient(h, "network error on a pooled connection")
	if fresh == nil {
		return resp, err // no client at all (a test's reset; never after construction in production)
	}
	// The holder the failed attempt used: whatever is idle on it by the time
	// the retry is done — the dead connection, once the neighbouring mint's
	// stream is gone too — goes now, not at the pool's 90 s idle timer.
	defer func() { go h.c.CloseIdleConnections() }()
	resp, err = attempt(fresh.c)
	if err == nil {
		fresh.used.Store(true)
	}
	return resp, err
}

// vkCallsAttempt is one request on one client.
func vkCallsAttempt(client tls_client.HttpClient, url, ua string) (map[string]interface{}, error) {
	req, err := fhttp.NewRequest("POST", url, bytes.NewReader(nil))
	if err != nil {
		return nil, err
	}
	// Headers — minimal set matching what frida-trace captured from real
	// VK Calls. Notably absent: Origin, Referer (legacy flow sends these
	// because it imitates WebView; VK Calls is a native app).
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	req.Header.Set("Accept-Language", "en-GB,en;q=0.9")

	httpResp, err := client.Do(req)
	if err != nil {
		return nil, &transportError{err} // the transport's own word, marked as such
	}
	defer func() { _ = httpResp.Body.Close() }()

	body, err := io.ReadAll(httpResp.Body)
	if err != nil {
		return nil, &transportError{err} // the answer died on its way: the transport's too
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("unmarshal: %w, body: %s", err, truncate(string(body), 200))
	}
	return resp, nil
}

// networkErrorKinds are the substrings of the errors a dead or dying socket
// yields, beyond isTransientNetworkError's DNS/refused/unreachable family.
var networkErrorKinds = []string{
	"can't assign requested address", // EADDRNOTAVAIL: the socket's source address is gone
	"use of closed network connection",
	"context deadline exceeded",
	"Client.Timeout exceeded",
	"connection reset by peer",
	"broken pipe",
	"unexpected EOF",
	"http2: client connection",  // fhttp: "force closed via ClientConn.Close" / "lost" — a neighbour stream's write hit the dead socket
	"http2: server sent GOAWAY", // VK closed a pooled connection under a request in flight
	// "…transport connection broken: malformed HTTP response": the client
	// library read an HTTP/2 frame as an HTTP/1 answer — its own race when
	// several requests go out at once (three mints starting together; met
	// twice on 2026-12-06, at different steps of a mint). The connection's,
	// not the service's: the same request passes on another connection.
	"malformed HTTP response",
}

// transportError marks an error the TRANSPORT returned — from client.Do, or
// from reading the answer's body: its own word about a request (a dial, a dead
// socket, a response it could not frame, an answer cut short) as against
// anything said ABOUT an answer that did arrive. It carries the original
// inside and reads exactly as it did.
type transportError struct{ err error }

func (e *transportError) Error() string { return e.err.Error() }
func (e *transportError) Unwrap() error { return e.err }

// isNetworkClassError reports whether err is the socket's or the timer's, not
// VK's — what a fresh connection may fix. VK's own answers (a captcha, an
// error object, a body that does not parse) are not.
//
// 🚫 The kinds are read ONLY in an error the transport returned
// (transportError), never in an error's text at large. A decode error quotes
// the first 200 characters of the answer's body, and an error page may say
// any of these words: a well-formed 502 reading "connection reset by peer
// while reading upstream" is the service's answer — asked once, the shared
// client left alone.
func isNetworkClassError(err error) bool {
	var te *transportError
	if err == nil || !errors.As(err, &te) {
		return false
	}
	if isTransientNetworkError(te) {
		return true
	}
	s := te.Error()
	for _, k := range networkErrorKinds {
		if strings.Contains(s, k) {
			return true
		}
	}
	return false
}

// networkErrorKind names a network-class error for the log without its text
// (the error carries the request URL and the call link).
func networkErrorKind(err error) string {
	s := err.Error()
	// The transport's own text where the error carries it: a front may word
	// its errors differently on the outside (the WorkSpace front does).
	var te *transportError
	if errors.As(err, &te) {
		s = te.Error()
	}
	for _, k := range networkErrorKinds {
		if strings.Contains(s, k) {
			return k
		}
	}
	for _, k := range []string{"no such host", "connection refused", "network is unreachable", "no route to host", "i/o timeout"} {
		if strings.Contains(s, k) {
			return k
		}
	}
	return "network error"
}

// extractStrFromResp walks resp[keys[0]][keys[1]]... and returns the leaf
// value as a string. Same logic as the closure-form extractStr in creds.go;
// duplicated here to keep creds_vkcalls.go fully self-contained.
func extractStrFromResp(resp map[string]interface{}, keys ...string) (string, error) {
	var cur interface{} = resp
	for _, k := range keys {
		m, ok := cur.(map[string]interface{})
		if !ok {
			return "", fmt.Errorf("expected map at key %q, got %T", k, cur)
		}
		cur = m[k]
	}
	s, ok := cur.(string)
	if !ok {
		return "", fmt.Errorf("expected string at end of path, got %T", cur)
	}
	return s, nil
}

// extractFloatFromResp same as extractStrFromResp but for numeric leaves.
// VK API returns user_id as a JSON number (large negative int for anon users)
// which JSON unmarshal yields as float64.
func extractFloatFromResp(resp map[string]interface{}, keys ...string) (float64, error) {
	var cur interface{} = resp
	for _, k := range keys {
		m, ok := cur.(map[string]interface{})
		if !ok {
			return 0, fmt.Errorf("expected map at key %q, got %T", k, cur)
		}
		cur = m[k]
	}
	f, ok := cur.(float64)
	if !ok {
		return 0, fmt.Errorf("expected float64 at end of path, got %T", cur)
	}
	return f, nil
}

// parseTURNAddressesFromResp extracts host:port strings from
// response.turn_server.urls[]. Same parsing as legacy getVKCredsWithClientID
// (creds.go:573-593) — duplicated for isolation. Strips "turn:" / "turns:"
// prefix and ?query suffix.
func parseTURNAddressesFromResp(resp map[string]interface{}) []string {
	turnServer, ok := resp["turn_server"].(map[string]interface{})
	if !ok {
		return nil
	}
	urls, ok := turnServer["urls"].([]interface{})
	if !ok {
		return nil
	}
	var addrs []string
	for i, u := range urls {
		s, ok := u.(string)
		if !ok {
			log.Printf("vkcalls: turn_server.urls[%d]=<non-string %T> — skipping", i, u)
			continue
		}
		clean := strings.Split(s, "?")[0]
		addr := strings.TrimPrefix(strings.TrimPrefix(clean, "turn:"), "turns:")
		log.Printf("vkcalls: turn_server.urls[%d]=%s", i, addr)
		addrs = append(addrs, addr)
	}
	return addrs
}

// truncate trims s to at most n characters, appending "..." if shortened.
// Used for compact error messages from large JSON bodies.
// truncate caps s at n BYTES for a log line, cutting only on a rune boundary.
//
// 🚨 The rune-boundary back-off is the whole point. `s[:n]` cuts wherever byte
// n lands, and everything routed through here is REMOTE text that is not
// ASCII: on 2026-08-20 a VK error response carrying the name "Русл|ан" was cut
// inside the "а" (0xD0 0xB0) and left a lone 0xD0 in vpn.log. One such byte is
// enough — the in-app reader decoded the whole 829 KB file strictly and showed
// "(log is empty)" for a whole sweep. That reader is lenient now, but a LOGGER
// that emits invalid UTF-8 stays a defect on its own: the same file is read by
// grep, by python scorers and by whatever reads it next, and each of them gets
// to decide separately how badly one bad byte hurts.
//
// The cap stays in BYTES (it exists to bound the log line), so this backs off
// at most 3 bytes rather than converting to runes.
func truncate(s string, n int) string {
	// 🚨 REPAIR FIRST, THEN CUT. Cutting on a rune boundary only guarantees
	// that WE do not create an invalid sequence; it does nothing about input
	// that arrives invalid already, and everything routed here is a network
	// body we do not control (a truncated response, a binary payload, an
	// encoding VK never promised). Passing those bytes through is the same
	// defect one step upstream, and ONE of them anywhere in vpn.log was enough
	// to cost a whole sweep.
	// ⚖️ ToValidUTF8 is a no-op on valid input, so the common path is unchanged.
	s = strings.ToValidUTF8(s, "\uFFFD")
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "..."
}

// truncResp renders a map response as a short string for error messages
// without dumping the full payload (which can be many KB).
func truncResp(resp map[string]interface{}) string {
	b, err := json.Marshal(resp)
	if err != nil {
		return fmt.Sprintf("(unmarshallable: %v)", err)
	}
	return truncate(string(b), 300)
}
