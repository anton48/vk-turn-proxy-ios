package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	mathrand "math/rand"
	neturl "net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	"github.com/google/uuid"
)

// vkAPIHost returns the FQDN used for all api.vk.* method calls
// (calls.getAnonymousToken, captchaNotRobot.*, etc).
//
// Default "api.vk.ru". Override via VK_API_HOST env var — used for
// the 2026-05-17 evening test that VK Calls iOS app appears to call
// `api.vk.me` (different FQDN, same backend IPs) and is not captcha-
// gated for anonymous join. Hypothesis: VK gates per-(FQDN, client_id),
// so just switching the host might let our existing VK iOS App credentials
// pass without captcha. See progress_summary_may_17_2026.md for context.
func vkAPIHost() string {
	if h := os.Getenv("VK_API_HOST"); h != "" {
		return h
	}
	return "api.vk.ru"
}

// vkCallJoinBase is the VK call-join link prefix the app rebuilds from the
// extracted call hash and hands to VK as the vk_join_link / link parameter
// (proxy.go, creds.go, creds_vkcalls.go). VK is migrating vk.com -> vk.ru;
// FLIPPED to vk.ru in build 170; vk.com still worked but VK is migrating.
// Centralised so this is a one-line change — revert to vk.com here if a live-VK
// test shows the anon path (api.vk.me link= and api.vk.ru vk_join_link=) rejects
// the vk.ru join link. NOTE: this is the link we SEND to VK — NOT the user-link
// parser (Swift BackupManager.stripVkUrl), which must accept BOTH domains.
const vkCallJoinBase = "https://vk.ru/call/join/"

// credExpiryBuffer is the safety margin before a TURN cred's expiry timestamp
// at which we consider the cred no longer fresh and start refreshing. The
// expiry comes from VK's TURN REST API (draft-uberti-behave-turn-rest):
// the credentials Username is "<expiry_unix_timestamp>:<key_id>", with the
// timestamp being the moment after which VK's TURN server rejects an
// ALLOCATE under the cred with error 401 — and that is all it gates.
// Measured 2026-09-19 against the VK relay: the same cred allocated 82 s
// before its timestamp and was refused 39 s after it (nine of nine expired
// creds refused, an unexpired control accepted beside each), while forty
// allocations made BEFORE their cred's timestamp were refreshed for 4h10m
// past it, every Refresh granted its 600 s — the re-authentication after a
// stale nonce included. A running session does not meet a 401 at its cred's
// expiry and needs no protection from one. The buffer is for the connection
// that (re)starts: it must never be handed a cred it can no longer allocate
// under, and the fresh-fetch path needs headroom to finish first (including
// a possible captcha solve, which can take many seconds on a hostile VK
// day), clock skew against VK included.
// 🚫 Do not shorten the buffer because sessions outlive their cred — their
// restarts do not; 🚫 and do not end a session because its cred expired.
//
// 30 min works out to ~7h 30m of usage on VK's typical 8h-validity creds —
// one fetch per cred-lifetime, no thrashing, plenty of margin if
// VK suddenly demands captcha during refresh.
const credExpiryBuffer = 30 * time.Minute

// parseCredExpiry extracts the expiry timestamp from a VK TURN cred Username.
// VK follows draft-uberti-behave-turn-rest: Username is
// "<unix_expiry_timestamp>:<key_id>". Returns (expiry, true) on parse success.
// On failure (malformed username) returns (zero, false) — caller should
// treat the slot as expired and refetch.
func parseCredExpiry(username string) (time.Time, bool) {
	idx := strings.IndexByte(username, ':')
	if idx <= 0 {
		return time.Time{}, false
	}
	ts, err := strconv.ParseInt(username[:idx], 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	return time.Unix(ts, 0), true
}

// vkCredentials holds a VK API client_id/client_secret pair.
type vkCredentials struct {
	ClientID     string
	ClientSecret string
}

// vkCredentialsList contains the VK app credentials for the legacy
// calls.getAnonymousToken rotation. Two client_id gives failover and spreads
// per-app rate-limiting / captcha frequency. Each minted anon session is a
// distinct cred (own ~10-allocation quota), so 2 client_id do NOT cap conns —
// the credpool mints many distinct creds by re-fetching.
//
// 2026-05-31 — full rework after the build-149 force-legacy on-device test
// minted 0 creds. Two findings, both harness-verified from our own IP (see
// 29.05.2026/proxy-turn-vk-android-1.2.2/go_client iptest_test.go MINT TEST):
//
//   1. Dropped 3 app_ids (52461373 VK_WEB_VKVIDEO, 52649896 VK_MVK_VKVIDEO,
//      51781872 VK_ID_AUTH): they return error_code 3 "Unknown method passed"
//      for calls.getAnonymousToken (method not exposed to those apps) — never
//      produced a cred, and the wasted attempts amplified VK's per-IP captcha
//      escalation (checkbox→slider→BOT).
//
//   2. Replaced our stale secrets. Our old secrets for 6287487
//      (QbYic1K3lEV5kTGiqlq2) and 7879029 (aR5NKGmm03GYrCiNKsaw) SOLVE the
//      captcha fine but then VK returns error_code 10 "Internal server error"
//      on the post-captcha getAnonymousToken MINT — the token1 they yield is
//      mint-invalid. amurcanov's secret for 6287487 (MuAxFaKDYDOICzGnEOhp) and
//      their 2nd app 8202606 BOTH mint a call token cleanly from the same
//      IP/method (verified 2026-05-31: MINT OK 2/2). So the method is NOT
//      sunset — our secrets were stale. Matched amurcanov's exact pair.
//      (7879029 dropped: no known-good secret; re-add if one is found.)
var vkCredentialsList = []vkCredentials{
	{ClientID: "6287487", ClientSecret: "MuAxFaKDYDOICzGnEOhp"}, // VK_WEB — amurcanov's current working secret
	{ClientID: "8202606", ClientSecret: "lMRsTiMCyPnp5vfoldmn"}, // amurcanov's 2nd stable app_id
}

// CaptchaSolver is called when VK requires a captcha.
// It receives the captcha image URL and must return the user's answer.
// Returning an error aborts the credential fetch.
type CaptchaSolver func(imageURL string) (string, error)

// CaptchaRequiredError is returned when VK requires captcha and no solver is available.
type CaptchaRequiredError struct {
	ImageURL       string
	SID            string
	CaptchaTs      float64
	CaptchaAttempt float64
	Token1         string // step1 access_token — must be reused when retrying with captcha
	ClientID       string // VK app client_id — must be reused with savedToken1 (token1 is bound to this client_id)
	IsRateLimit    bool   // true when VK returned ERROR_LIMIT (PoW exhausted)
}

func (e *CaptchaRequiredError) Error() string {
	return fmt.Sprintf("captcha required: %s", e.ImageURL)
}

// CallUnavailableError is a NON-retryable VK error about the call/link itself
// (ended by the organizer, deleted, or an invalid join link) — as opposed to a
// captcha / rate-limit / transient network problem. When GetVKCreds sees one it
// STOPS immediately: no other client_id, no captcha, no free→legacy fallback —
// and surfaces Message (VK's error_msg) to the user. Contrast error_code 14
// "Captcha need" (retryable). Recognised by fatalCallError: the 9xxx range on
// the legacy calls.getAnonymousToken path (9000 "Call not found", 9008 "Join
// link is not valid", …) and the VK Calls free path's 95x block (951 "Call not
// found", 954 "Invalid join link").
type CallUnavailableError struct {
	Code    int
	Message string
}

func (e *CallUnavailableError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("call unavailable: %s (VK error %d)", e.Message, e.Code)
	}
	return fmt.Sprintf("call unavailable (VK error %d)", e.Code)
}

// TURNCreds holds TURN server credentials.
//
// Address vs Addresses: VK's vchat.joinConversationByLink response includes
// a turn_server.urls array — typically 2 endpoints on different /24 subnets
// (confirmed by build
// 53 logging). Until then we took only urls[0]. We now parse all of them
// into Addresses for diagnostics and possible future failover. We do NOT
// rotate per-conn: iOS includeAllNetworks=true allows only one exempt
// host (NEVPNProtocol.serverAddress), and routing the second TURN
// endpoint through the tunnel collapses throughput to ~0.5 Mbps via
// recursive routing (observed in TunnelManager.swift:355 history).
// Address stays populated as Addresses[0] for back-compat with code that
// reads the singular field (cred caches, log strings, JSON marshaling).
type TURNCreds struct {
	Username  string
	Password  string
	Address   string   // host:port — primary address (= Addresses[0])
	Addresses []string // all VK-returned TURN endpoints, len >= 1
	// unasked: VK's API did NOT answer in the fetch that returned this
	// credential — it came out of the minter's cache (cookie mode serves one
	// call's mint to the slots of both its relays, and again until it nears
	// its expiry), whether VK was not asked at all or was asked in vain. Such
	// a hand-out is no word of VK's, and no evidence that the network works
	// (credPool.noteFetchAnsweredLocked). False wherever every mint is a
	// request of its own.
	unasked bool
	// vkAsked, vkAnswered: when the request that VK answered for this credential
	// went out and when its answer came — where the minter knows them apart
	// from the fetch's own two ends (the cookie minter: creds_vkcookie.go).
	// Zero: the fetch's are the request's.
	vkAsked, vkAnswered time.Time
}

// isTransientNetworkError reports whether err looks like a transient network
// or DNS issue that may resolve itself within seconds. Empirically, on iOS
// the Network Extension's first DNS lookups right after startTunnel can fail
// with NXDOMAIN ("no such host") for the first ~30-100ms while the system
// resolver hasn't fully repointed at the physical Wi-Fi DNS yet — the same
// hostname resolves fine a second later. This predicate distinguishes those
// from genuine VK-side errors (HTTP 4xx/5xx, parse errors, etc.) so the
// retry loop in GetVKCreds only kicks in when retrying is plausibly useful.
func isTransientNetworkError(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "no such host") ||
		strings.Contains(s, "connection refused") ||
		strings.Contains(s, "network is unreachable") ||
		strings.Contains(s, "no route to host") ||
		// EADDRNOTAVAIL on an ESTABLISHED socket: its source address is gone
		// (an interface the phone lost after a path change; the kernel reports
		// it on the next read/write, ~50 s after the switch on 2026-09-07).
		// 🚫 NOT the "dial tcp …: connect: can't assign requested address" of
		// an IPv6-only Wi-Fi without an IPv4 source — that one fails every
		// dial in 30–200 ms and retrying it for 12 waves × 4 s would only
		// delay the same answer (reference_ios_ipv4_only_eaddrnotavail).
		strings.Contains(s, "read: can't assign requested address") ||
		strings.Contains(s, "write: can't assign requested address") ||
		strings.Contains(s, "i/o timeout") ||
		strings.Contains(s, "deadline exceeded") ||
		strings.Contains(s, "connection reset")
}

// GetVKCreds fetches TURN credentials from VK using a call invite link ID.
// captchaSolver may be nil; if nil and captcha is required, an error is returned.
// solvedCaptchaSID/solvedCaptchaKey: if non-empty, are from a previous captcha solve.
// solvedCaptchaKey is the success_token from captchaNotRobot.check.
// solvedCaptchaTs/solvedCaptchaAttempt are from the original captcha error response.
// savedToken1: if non-empty, reuse this access_token from step1 instead of fetching a new one
// (the captcha is tied to the original step2 call which used this token1).
// savedClientID: if non-empty, restrict the call to the matching credentials entry
// (the saved token1 is bound to a specific client_id, so on a captcha-retry we MUST
// reuse the same client). When empty, the normal client_id rotation+shuffle applies.
func GetVKCreds(linkID string, captchaSolver CaptchaSolver, solvedCaptchaSID, solvedCaptchaKey string, solvedCaptchaTs, solvedCaptchaAttempt float64, savedToken1, savedClientID string) (*TURNCreds, error) {
	// Non-anonymous cookie (logged-in / "VKAuth") path. When the user enables
	// cookie auth in Settings, this is the ONLY path — there is NO fallback to
	// the anonymous VK Calls / legacy paths (the whole point is to keep working
	// when VK has disabled anonymous join, so falling back would defeat it). On
	// failure we return the error; a cookie REJECTION (ErrCookieRejected:
	// expired/invalid) is latched into the cookie-auth fatal state so the
	// extension can stop the tunnel with a clear "re-login" message instead of
	// spinning. Cookie auth never triggers captcha, so the savedToken1 /
	// solvedCaptcha* retry parameters never apply here. See creds_vkcookie.go.
	if cookieAuthEnabled.Load() {
		// Cookie (VKAuth) path. This entry (no slot) serves slot 0 — used by the
		// pre-bootstrap probe to seed slot 0. The pool's per-slot fetches go
		// through fetchFreshCreds -> cookieCredForSlot(slot) so each slot stably
		// holds a distinct (call, relay) bucket. Single-relay creds; NO captcha;
		// NO anonymous fallback.
		ctx, cancel := context.WithTimeout(context.Background(), cookieMintTime)
		creds, err := cookieSeedCred(ctx) // the app's probe: VK's relay and every relay VK named with it; the pool's slot 0 takes the override's first when a list is set
		cancel()
		if err != nil {
			if errors.Is(err, ErrCookieRejected) {
				setCookieAuthFatal(err.Error())
			}
			return nil, fmt.Errorf("cookie auth: %w", err)
		}
		clearCookieAuthFatal()
		log.Printf("vk: success via cookie (logged-in) path (slot 0 seed)")
		return creds, nil
	}

	// A VK WorkSpace link is minted by its own front (creds_workspace.go) and
	// by nothing else: no VK-side request is made for it, and a failure there
	// does not fall through to the VK paths below — the link is not VK's.
	// Read from what the caller handed over, a link or an id (the app's probe
	// passes its own): parseCallLink is the one reader.
	if kind, code := parseCallLink(linkID); kind == callLinkWorkspace {
		return getVKCredsViaWorkspace(code)
	}

	// VK Calls captcha-free path (added 2026-05-17 — see creds_vkcalls.go).
	//
	// Try this first on FRESH fetches only. Skip on captcha retry because:
	//   - savedToken1 is a login.vk.ru access_token bound to a vkCredentialsList
	//     client_id; VK Calls path uses a different VK Connect anonymous_token.
	//   - solvedCaptchaSID/Key are bound to a captchaNotRobot session that
	//     only exists on the legacy api.vk.ru/calls.getAnonymousToken path.
	// On any failure (including unexpected captcha gate appearing on the new
	// path), fall through to the legacy multi-client_id retry loop below.
	if savedToken1 == "" && solvedCaptchaSID == "" && savedClientID == "" {
		creds, err := getVKCredsViaVKCallsPath(linkID)
		if err == nil {
			log.Printf("vk: success via VK Calls captcha-free path")
			return creds, nil
		}
		// A fatal call/link error (ended, deleted, invalid link) hits the legacy
		// path identically — don't waste a captcha solve on it, stop now and
		// surface the VK message.
		if cu, ok := err.(*CallUnavailableError); ok {
			log.Printf("vk: VK Calls path — call unavailable (VK error %d: %s), not falling back", cu.Code, cu.Message)
			return nil, err
		}
		log.Printf("vk: VK Calls path failed, falling back to legacy: %v", err)
	}

	// Outer retry loop guards against transient network/DNS errors at the very
	// start of an extension launch — see isTransientNetworkError. We only loop
	// if EVERY client_id failed with such an error in the same wave; as soon
	// as one client_id reaches VK and gets a real response (success, captcha,
	// or HTTP/parse error), the network is up and further retries are wasted.
	//
	// Budget: 12 attempts × 4s delay between waves = up to ~44s of waiting,
	// well within the wgWaitBootstrapReady 120s budget (which itself has to
	// cover captcha-solver time after DNS comes back). Empirically the iOS
	// resolver after an airplane-mode toggle can take 30-60s before login.vk.ru
	// resolves cleanly — a 21s budget (the previous 8×3s setting) was observed
	// to give up while DNS was still recovering. The wider window absorbs that
	// without forcing the user to manually retry Connect.
	const maxNetworkRetries = 12
	const retryDelay = 4 * time.Second

	// Build the credentials list to walk. Normally we shuffle the full list
	// for per-app rate-limiting reasons, but when retrying with a saved
	// captcha solution + saved token1 we MUST stick to the original
	// client_id (token1 is bound to it; trying with a different client_id
	// would make step2 reject the captcha).
	var baseCreds []vkCredentials
	if savedClientID != "" {
		for _, vc := range vkCredentialsList {
			if vc.ClientID == savedClientID {
				baseCreds = []vkCredentials{vc}
				log.Printf("vk: pinned to client_id=%s for captcha-retry", savedClientID)
				break
			}
		}
		if len(baseCreds) == 0 {
			return nil, fmt.Errorf("savedClientID %q not in vkCredentialsList", savedClientID)
		}
	}

	var lastErr error
	for retry := 0; retry < maxNetworkRetries; retry++ {
		var creds []vkCredentials
		if baseCreds != nil {
			// Pinned mode — single client_id, no shuffle.
			creds = baseCreds
		} else {
			// Rotate through client_id/client_secret pairs to reduce per-app rate limiting.
			// Shuffle the list so each connection attempt uses a different order.
			creds = make([]vkCredentials, len(vkCredentialsList))
			copy(creds, vkCredentialsList)
			// DIAGNOSTIC (standalone tools/captcha_test only): replace the
			// whole credential list with VK_TEST_CREDS="id:secret,id:secret"
			// to probe whether a different client_id/secret (e.g. another
			// fork's) changes VK's captcha type/verdict. Unset in production.
			if tc := os.Getenv("VK_TEST_CREDS"); tc != "" {
				var override []vkCredentials
				for _, pair := range strings.Split(tc, ",") {
					kv := strings.SplitN(strings.TrimSpace(pair), ":", 2)
					if len(kv) == 2 && kv[0] != "" && kv[1] != "" {
						override = append(override, vkCredentials{ClientID: kv[0], ClientSecret: kv[1]})
					}
				}
				if len(override) > 0 {
					creds = override
					log.Printf("vk: VK_TEST_CREDS override active — %d custom client_id(s)", len(override))
				}
			}
			// DIAGNOSTIC (2026-05-17 api.vk.me test): filter to one specific
			// client_id if VK_CLIENT_ID_ONLY env var is set. Used to isolate
			// which client_id is captcha-gated on api.vk.me. Remove after
			// experiment resolves.
			if only := os.Getenv("VK_CLIENT_ID_ONLY"); only != "" {
				filtered := creds[:0]
				for _, vc := range creds {
					if vc.ClientID == only {
						filtered = append(filtered, vc)
					}
				}
				creds = filtered
				if len(creds) == 0 {
					return nil, fmt.Errorf("VK_CLIENT_ID_ONLY=%q not in vkCredentialsList", only)
				}
				log.Printf("vk: VK_CLIENT_ID_ONLY filter active — using only client_id=%s", only)
			}
			mathrand.Shuffle(len(creds), func(i, j int) { creds[i], creds[j] = creds[j], creds[i] })
		}

		allTransient := true
		for credIdx, vc := range creds {
			log.Printf("vk: trying credentials %d/%d: client_id=%s", credIdx+1, len(creds), vc.ClientID)
			result, err := getVKCredsWithClientID(linkID, vc, captchaSolver, solvedCaptchaSID, solvedCaptchaKey, solvedCaptchaTs, solvedCaptchaAttempt, savedToken1)
			if err == nil {
				log.Printf("vk: success with client_id=%s", vc.ClientID)
				return result, nil
			}
			// If it's a CaptchaRequiredError (needs WebView), return immediately — don't try other client_ids
			if _, isCaptcha := err.(*CaptchaRequiredError); isCaptcha {
				return nil, err
			}
			// A fatal call/link error (call ended/deleted, invalid link) won't be
			// fixed by another client_id — return immediately with the VK message.
			if _, isCallErr := err.(*CallUnavailableError); isCallErr {
				return nil, err
			}
			log.Printf("vk: failed with client_id=%s: %v", vc.ClientID, err)
			lastErr = err
			if !isTransientNetworkError(err) {
				allTransient = false
			}
		}

		// At least one client_id got a non-transient response from VK — the
		// network is fine, the issue is on VK's side. No point in retrying.
		if !allTransient {
			break
		}

		if retry < maxNetworkRetries-1 {
			log.Printf("vk: all %d client_ids failed with transient network error, retrying in %s (network retry %d/%d)",
				len(creds), retryDelay, retry+1, maxNetworkRetries-1)
			time.Sleep(retryDelay)
		}
	}
	return nil, fmt.Errorf("all %d client_ids failed, last error: %w", len(vkCredentialsList), lastErr)
}

func getVKCredsWithClientID(linkID string, vc vkCredentials, captchaSolver CaptchaSolver, solvedCaptchaSID, solvedCaptchaKey string, solvedCaptchaTs, solvedCaptchaAttempt float64, savedToken1 string) (*TURNCreds, error) {
	// Phase 10 (build 105) session-unified identity:
	//
	// All bootstrap requests below (login.vk.ru, api.vk.ru, calls.okcdn.ru)
	// now go through the SAME bogdanfinn HttpClient (Phase 9 Safari TLS
	// profile + shared cookie jar) that captcha_pow.go's solveCaptchaPoW
	// uses. Phase 9 + UA were the captcha-solver-only ID; bootstrap kept
	// leaking uTLS Chrome + random Chrome UA. VK's 2026-05-15 detection
	// update started catching the mismatch as BOT.
	//
	// UA: captured Safari WKWebView UA from vk_profile.json (same one
	// that computed the captured browser_fp). Falls back to generic Safari
	// iOS for cold start (pre-first-WebView). Previously: randomUserAgent()
	// returned a random Chrome desktop UA every call — guaranteed identity
	// inconsistency across requests AND with the Safari TLS profile.
	ua := GetSessionUserAgent()
	name := generateName()
	escapedName := neturl.QueryEscape(name)
	log.Printf("vk: identity — name: %s, UA: %s (Phase 10 session-unified)", name, ua)

	// Per-fetch device_id. VK keys the anonymous call participant on
	// (device_id, link) — proven by the harness MINT TEST (2026-05-31): an
	// EMPTY device_id (our old behavior) made VK return the SAME anon token for
	// every fetch of a given client_id, so ALL credpool slots shared ONE
	// 10-allocation quota → 486 "Allocation Quota Reached" on every conn past
	// the first ~10 (the "stuck at 20/20" bug). A fresh UUID per fetch mints a
	// DISTINCT anon participant → distinct TURN cred → its own 10-quota, exactly
	// like the free path (creds_vkcalls.go threads device_id the same way).
	// Threaded into every VK-side call below (get_anonym_token, getCallPreview,
	// and all calls.getAnonymousToken variants). NOT the OK.ru anonymLogin
	// device_id (step 3 below) — that's a separate identity with its own uuid.
	//
	// On an external WebView captcha retry (solvedCaptchaSID set) this generates
	// a fresh device_id that won't match the success_token's original request;
	// VK rejects the stale token and the internal PoW loop re-solves a fresh
	// captcha against THIS device_id, so the fetch self-reconciles.
	deviceID := uuid.New().String()

	// Fresh HTTP client (fresh cookie jar) per fetch — the ACTUAL cure for the
	// 20/20 cap. VK keys the legacy calls.getAnonymousToken anon token on the
	// SESSION COOKIE (remixstid), not device_id; reusing the shared
	// GetSessionClient made every fetch return the SAME token → all credpool
	// slots shared ONE 10-allocation TURN quota → 486 past ~10 conns. A fresh
	// session per fetch = a distinct VK identity = a distinct cred with its own
	// quota (harness-proven 2026-05-31: shared jar → 1 token, fresh jar →
	// distinct). Used in doRequest below AND passed to solveCaptchaPoW so the
	// captcha is solved in the SAME session that issued it.
	fetchClient := newFreshSessionClient()

	doRequest := func(data string, url string) (resp map[string]interface{}, err error) {
		client := fetchClient // fresh per-fetch session (see fetchClient above) — NOT the shared singleton
		// fhttp.NewRequest (NOT std http.NewRequest) — bogdanfinn HttpClient
		// only accepts fhttp.Request. fhttp is bogdanfinn's fork of net/http
		// that integrates with their HTTP/2 implementation.
		req, err := fhttp.NewRequest("POST", url, bytes.NewBuffer([]byte(data)))
		if err != nil {
			return nil, err
		}
		// Safari WKWebView header set — matches captcha_pow.go's vkReq
		// helper used for captchaNotRobot.*. Origin/Referer = id.vk.ru
		// because real Safari WebView captcha context loads from there;
		// VK API expects calls from that origin.
		req.Header.Set("User-Agent", ua)
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Accept-Encoding", "gzip, deflate, br, zstd")
		req.Header.Set("Accept-Language", "en-GB,en;q=0.9")
		req.Header.Set("Cache-Control", "no-cache")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://id.vk.ru")
		req.Header.Set("Pragma", "no-cache")
		req.Header.Set("Priority", "u=3, i")
		req.Header.Set("Referer", "https://id.vk.ru/")
		req.Header.Set("Sec-Fetch-Dest", "empty")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Sec-Fetch-Site", "same-site")

		httpResp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer func() { _ = httpResp.Body.Close() }()

		// bogdanfinn auto-decompresses gzip; io.ReadAll yields plain bytes.
		body, err := io.ReadAll(httpResp.Body)
		if err != nil {
			return nil, err
		}

		err = json.Unmarshal(body, &resp)
		if err != nil {
			return nil, fmt.Errorf("unmarshal error: %w, body: %s", err, string(body))
		}
		return resp, nil
	}

	extractStr := func(resp map[string]interface{}, keys ...string) (string, error) {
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

	// VK API version for the calls.* methods. Bumped 5.275 → 5.282 on 2026-06-24
	// (matching samosvalishe's working flow: const APIVersion = "5.282") as a
	// candidate fix for the post-captcha vchat.joinConversationByLink failure
	// (error.webrtc.auth.anonym_token.not_found) — the hypothesis is that a token
	// minted at the stale version isn't valid at join. Keep both calls.* in sync.
	step2URL := fmt.Sprintf("https://%s/method/calls.getAnonymousToken?v=5.282&client_id=%s", vkAPIHost(), vc.ClientID)

	// Step 1: get anonymous messages token
	// If savedToken1 is provided (captcha retry), reuse it instead of fetching a new one.
	var token1 string
	if savedToken1 != "" {
		token1 = savedToken1
		log.Printf("vk: reusing saved token1 for captcha retry")
	} else {
		data := fmt.Sprintf("client_id=%s&token_type=messages&client_secret=%s&version=1&app_id=%s&device_id=%s", vc.ClientID, vc.ClientSecret, vc.ClientID, deviceID)
		resp, err := doRequest(data, "https://login.vk.ru/?act=get_anonym_token")
		if err != nil {
			return nil, fmt.Errorf("step1: %w", err)
		}
		token1, err = extractStr(resp, "data", "access_token")
		if err != nil {
			return nil, fmt.Errorf("step1 parse: %w", err)
		}
	}

	// Step 1.5: call getCallPreview (warms up the session, as in reference impl)
	previewData := fmt.Sprintf("vk_join_link=" + vkCallJoinBase + "%s&access_token=%s&device_id=%s", linkID, token1, deviceID)
	_, _ = doRequest(previewData, fmt.Sprintf("https://%s/method/calls.getCallPreview?v=5.282&client_id=%s", vkAPIHost(), vc.ClientID))

	// Step 2: get anonymous call token (with captcha retry)
	var token2 string
	var resp map[string]interface{}
	var err error
	step2Data := fmt.Sprintf("vk_join_link=" + vkCallJoinBase + "%s&name=%s&access_token=%s&device_id=%s", linkID, escapedName, token1, deviceID)

	// buildCaptchaRetry builds the step2 body carrying a solved captcha. VK's
	// new error_code-14 format (2026-06-24) OMITS captcha_sid — it ships only
	// redirect_uri + session_token. So when sid is empty we send ONLY the
	// success_token and drop captcha_sid/captcha_key/ts/attempt (matching the
	// samosvalishe/cacggghp fix); an empty captcha_sid in the body confuses VK.
	buildCaptchaRetry := func(sid, successToken string, ts, attempt float64) string {
		if sid == "" {
			return fmt.Sprintf("vk_join_link=" + vkCallJoinBase + "%s&name=%s&access_token=%s&success_token=%s&device_id=%s",
				linkID, escapedName, token1, neturl.QueryEscape(successToken), deviceID)
		}
		return fmt.Sprintf("vk_join_link=" + vkCallJoinBase + "%s&name=%s&access_token=%s&captcha_key=&captcha_sid=%s&is_sound_captcha=0&success_token=%s&captcha_ts=%.3f&captcha_attempt=%d&device_id=%s",
			linkID, escapedName, token1, sid, neturl.QueryEscape(successToken), ts, int(attempt), deviceID)
	}

	// If we have a pre-solved captcha (success_token), include it. Gate on the
	// success_token only — the new VK format has no captcha_sid to require.
	if solvedCaptchaKey != "" {
		log.Printf("vk: retrying step2 with success_token (%d chars), captcha_sid=%q", len(solvedCaptchaKey), solvedCaptchaSID)
		step2Data = buildCaptchaRetry(solvedCaptchaSID, solvedCaptchaKey, solvedCaptchaTs, solvedCaptchaAttempt)
	}

	for attempt := 0; attempt < 3; attempt++ {
		resp, err = doRequest(step2Data, step2URL)
		if err != nil {
			return nil, fmt.Errorf("step2: %w", err)
		}

		// DIAGNOSTIC (2026-05-17 api.vk.me test): always dump step2 response
		// so we can see what api.vk.me returns differently from api.vk.ru.
		// Remove after the hypothesis is resolved.
		if respJSON, mErr := json.Marshal(resp); mErr == nil {
			log.Printf("vk: step2 response (host=%s, attempt=%d): %s", vkAPIHost(), attempt+1, string(respJSON))
		}

		// Check for captcha (VK error code 14)
		captchaSID, captchaImg, captchaTs, captchaAttempt := extractCaptcha(resp)
		// Gate on the captcha URL (redirect_uri), NOT captcha_sid: VK's new
		// error_code-14 format (2026-06-24) ships redirect_uri+session_token
		// with NO captcha_sid, so a sid-gate would skip the solver entirely.
		if captchaImg != "" {
			log.Printf("vk: captcha required (attempt %d), url: %s", attempt+1, captchaImg)

			// Try automatic PoW solver up to 3 times with fresh captcha sessions.
			const maxPoWRetries = 3
			powSolved := false
			currentImg := captchaImg
			currentSID := captchaSID
			currentTs := captchaTs
			currentAttempt := captchaAttempt
			var lastPowErr error
			// consecutiveEmptyShow tracks how many PoW attempts in a row came
			// back with show_captcha_type="" from the checkbox check — an
			// empirical signal that VK has no slider ready for this session.
			// After 2 such attempts in a row we short-circuit to WebView
			// instead of burning a third round-trip (saves ~3-5 seconds and
			// one captcha API call that just inflates VK's rate-limit bucket).
			consecutiveEmptyShow := 0

			for powTry := 1; powTry <= maxPoWRetries; powTry++ {
				log.Printf("vk: PoW attempt %d/%d", powTry, maxPoWRetries)
				powCtx, powCancel := context.WithTimeout(context.Background(), 30*time.Second)
				powToken, showType, reachedVK, powErr := solveCaptchaPoW(powCtx, fetchClient, currentImg, currentSID, ua)
				powCancel()
				lastPowErr = powErr

				if powErr == nil && powToken != "" {
					log.Printf("vk: PoW auto-solve succeeded on attempt %d (%d chars), retrying step2", powTry, len(powToken))
					step2Data = buildCaptchaRetry(currentSID, powToken, currentTs, currentAttempt)
					powSolved = true
					break
				}

				log.Printf("vk: PoW attempt %d/%d failed (show_captcha_type=%q): %v", powTry, maxPoWRetries, showType, powErr)

				// 🚨 `showType` IS ONLY VK'S ANSWER WHEN WE GOT FAR ENOUGH TO
				// BE ANSWERED. `solveCaptchaPoW` returns ("", "", err) on every
				// early failure — including a page it could not PARSE, where
				// `htmlSettings` is never even extracted — so on those paths the
				// empty string is OUR zero value, not a statement by VK.
				//
				// Reading it as one cost real time: when VK obfuscated the PoW
				// script (bundle 1.1.1395) every attempt died at the parse, and
				// this counter dutifully reported "VK has no slider ready" and
				// SKIPPED the third attempt — so the log accused VK's identity
				// verdict of a defect that was entirely ours, and the device log
				// and my own first reading both believed it.
				// *(2026-08-18; the same shape as every entry in
				// reference_instruments_that_lie: a zero value quoted as a
				// measurement.)*
				//
				// So the hint counts only when the attempt actually reached VK's
				// answer, which is exactly when there is no error to report.
				consecutiveEmptyShow = nextEmptyShowHint(reachedVK, showType, consecutiveEmptyShow)
				if consecutiveEmptyShow >= 2 {
					log.Printf("vk: %d consecutive attempts with show_captcha_type=\"\" — VK has no slider ready, skipping remaining attempts", consecutiveEmptyShow)
					break
				}

				if powTry < maxPoWRetries {
					freshData := fmt.Sprintf("vk_join_link=" + vkCallJoinBase + "%s&name=%s&access_token=%s&device_id=%s", linkID, escapedName, token1, deviceID)
					freshResp, freshErr := doRequest(freshData, step2URL)
					if freshErr != nil {
						log.Printf("vk: failed to get fresh captcha for PoW retry: %v", freshErr)
						break
					}
					fSID, fImg, fTs, fAttempt := extractCaptcha(freshResp)
					if fImg == "" {
						token2, err = extractStr(freshResp, "response", "token")
						if err == nil {
							powSolved = true
						}
						break
					}
					currentSID = fSID
					currentImg = fImg
					currentTs = fTs
					currentAttempt = fAttempt
					log.Printf("vk: got fresh captcha for PoW retry %d/%d", powTry+1, maxPoWRetries)
				}
			}

			if powSolved {
				continue
			}

			// All PoW attempts exhausted — surface CaptchaRequiredError so
			// the CALLER decides what to do. Depending on the caller the
			// error may end up (a) shown as a WebView to the user, or (b)
			// swallowed by credPool.get via fallback to another fresh
			// slot's cred. This function does not know which.
			isRateLimit := lastPowErr != nil && strings.Contains(lastPowErr.Error(), "ERROR_LIMIT")
			log.Printf("vk: all %d PoW attempts failed, returning CaptchaRequiredError to caller (rateLimit=%v)", maxPoWRetries, isRateLimit)

			// CRITICAL: PoW solver consumed the captchaNotRobot.* API calls on
			// the current session_token (`baseParams := "session_token=%s..."`
			// in captcha_pow.go uses the same token that's embedded in the
			// captcha page URL). If we hand currentImg/currentSID to a
			// WebView for user solve, VK responds ERROR_LIMIT to that WebView's
			// captchaNotRobot.check because the session is burned. Fetch ONE
			// MORE fresh captcha (untouched by PoW) for whoever consumes this
			// error — WebView or stats-derived UI.
			//
			// Without this fix, every WebView open produced ERROR_LIMIT
			// (audit of 27-28.04 logs: 22/22 captcha-view JS check responses
			// were ERROR_LIMIT, 0 success_tokens, 0 user-solved captchas).
			//
			// Note: VK captcha bundle (not_robot_captcha.js) does have
			// anti-bot tooling (sandbox iframe pure fetch check) but it's
			// for analytics instrumentation, not bot blocking. The actual
			// issue is purely session_token consumption.
			freshData := fmt.Sprintf("vk_join_link=" + vkCallJoinBase + "%s&name=%s&access_token=%s&device_id=%s", linkID, escapedName, token1, deviceID)
			if freshResp, freshErr := doRequest(freshData, step2URL); freshErr == nil {
				if fSID, fImg, fTs, fAttempt := extractCaptcha(freshResp); fImg != "" {
					log.Printf("vk: fetched untouched captcha for caller (was sid=%s, now sid=%s)", currentSID, fSID)
					currentSID = fSID
					currentImg = fImg
					currentTs = fTs
					currentAttempt = fAttempt
				}
			} else {
				log.Printf("vk: failed to fetch fresh captcha for caller (%v); returning burned one", freshErr)
			}

			if captchaSolver == nil {
				return nil, &CaptchaRequiredError{
					ImageURL:       currentImg,
					SID:            currentSID,
					CaptchaTs:      currentTs,
					CaptchaAttempt: currentAttempt,
					Token1:         token1,
					ClientID:       vc.ClientID,
					IsRateLimit:    isRateLimit,
				}
			}
			answer, err := captchaSolver(currentImg)
			if err != nil {
				return nil, fmt.Errorf("step2: captcha solver: %w", err)
			}
			log.Printf("vk: WebView captcha solver returned answer (%d chars), retrying", len(answer))
			step2Data = buildCaptchaRetry(currentSID, answer, currentTs, currentAttempt)
			continue
		}

		// Non-retryable call/link error (9xxx "Call not found" / "Join link is
		// not valid", …) — VK reached us fine, the call itself is gone. Stop and
		// surface the VK message instead of failing the token parse below.
		if fatal := fatalCallError(resp); fatal != nil {
			log.Printf("vk: step2 call unavailable (VK error %d: %s) — not retrying", fatal.Code, fatal.Message)
			return nil, fatal
		}

		token2, err = extractStr(resp, "response", "token")
		if err != nil {
			return nil, fmt.Errorf("step2 parse: %w", err)
		}
		break
	}
	if token2 == "" {
		return nil, fmt.Errorf("step2: failed after 3 captcha attempts")
	}

	// Step 3: OK.ru anonymous login
	data := fmt.Sprintf("session_data=%%7B%%22version%%22%%3A2%%2C%%22device_id%%22%%3A%%22%s%%22%%2C%%22client_version%%22%%3A1.1%%2C%%22client_type%%22%%3A%%22SDK_JS%%22%%7D&method=auth.anonymLogin&format=JSON&application_key=CGMMEJLGDIHBABABA", uuid.New())
	resp, err = doRequest(data, "https://calls.okcdn.ru/fb.do")
	if err != nil {
		return nil, fmt.Errorf("step3: %w", err)
	}
	token3, err := extractStr(resp, "session_key")
	if err != nil {
		return nil, fmt.Errorf("step3 parse: %w", err)
	}

	// Step 4: join conversation and get TURN creds
	data = fmt.Sprintf("joinLink=%s&isVideo=false&protocolVersion=5&anonymToken=%s&method=vchat.joinConversationByLink&format=JSON&application_key=CGMMEJLGDIHBABABA&session_key=%s", linkID, token2, token3)
	resp, err = doRequest(data, "https://calls.okcdn.ru/fb.do")
	if err != nil {
		return nil, fmt.Errorf("step4: %w", err)
	}

	// DIAGNOSTIC (2026-06-24): dump the raw okcdn join response so the standalone
	// tool (and on-device logs) show EXACTLY what calls.okcdn.ru returns for our
	// anonymToken — the wall is HERE (anonym_token.not_found), not the mint.
	// Mirrors the step2-response diagnostic above.
	if respJSON, mErr := json.Marshal(resp); mErr == nil {
		log.Printf("vk: step4 (okcdn vchat.joinConversationByLink) response: %s", string(respJSON))
	}

	user, err := extractStr(resp, "turn_server", "username")
	if err != nil {
		return nil, fmt.Errorf("step4 parse username: %w", err)
	}
	pass, err := extractStr(resp, "turn_server", "credential")
	if err != nil {
		return nil, fmt.Errorf("step4 parse credential: %w", err)
	}

	turnServer, ok := resp["turn_server"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("step4: turn_server not a map")
	}
	urls, ok := turnServer["urls"].([]interface{})
	if !ok || len(urls) == 0 {
		return nil, fmt.Errorf("step4: turn_server.urls empty")
	}
	// VK's vchat.joinConversationByLink returns a turn_server.urls array —
	// confirmed in vpn.wifi.7.log (build 53) to contain 2 distinct endpoints
	// on different /24 subnets. Extract them all for downstream rotation
	// (proxy.resolveTURNAddr distributes conns round-robin).
	log.Printf("vk: turn_server.urls count=%d", len(urls))
	var addresses []string
	for i, u := range urls {
		s, ok := u.(string)
		if !ok {
			log.Printf("vk: turn_server.urls[%d]=<non-string %T> — skipping", i, u)
			continue
		}
		clean := strings.Split(s, "?")[0]
		addr := strings.TrimPrefix(strings.TrimPrefix(clean, "turn:"), "turns:")
		log.Printf("vk: turn_server.urls[%d]=%s", i, addr)
		addresses = append(addresses, addr)
	}
	if len(addresses) == 0 {
		return nil, fmt.Errorf("step4: no usable turn_server.urls (all non-string?)")
	}

	return &TURNCreds{
		Username:  user,
		Password:  pass,
		Address:   addresses[0],
		Addresses: addresses,
	}, nil
}

// --- credPool: per-conn TURN credential cache ---
//
// Ported from turnbridge's poolCreds:
//
//   Commit that introduced it:
//     https://github.com/nullcstring/turnbridge/commit/72cd1d4a8f04eec0e5e210388d415a84777cd2e6
//   Current version:
//     https://github.com/nullcstring/turnbridge/blob/main/wireguard-apple/Sources/WireGuardKitGo/turn_proxy.go
//     (function poolCreds, ~lines 602-647 at time of porting)
//
// Adaptations for this codebase:
// - Per-connection affinity: each conn has its own slot in the pool. When
//   a conn's cred goes stale (per-entry TTL), only that conn refetches,
//   leaving other conns' fresh creds untouched. This is the key property
//   that keeps the tunnel alive while one conn's refetch is stuck waiting
//   for the user to solve captcha.
// - Degraded-mode fallback: if a conn's own fetch fails (captcha or 403),
//   fall back to round-robin over ANY fresh entry so the conn can still
//   come back up using another conn's cred.
// - Per-entry TTL (each slot tracks its own ts) instead of turnbridge's
//   global "wipe when any entry is 10 min old". Entries refresh independently.

// credPoolEntry is one slot in the pool — either filled (creds != nil)
// or empty. Each slot tracks its own freshness and cooldown independently.
type credPoolEntry struct {
	addr  string
	addrs []string // the relays this credential may be dialled on — VK's own, or the override's (relayhealth.go); addr is the first VK one, for the cache and the logs
	creds *TURNCreds
	ts    time.Time // when this slot was last filled; zero for empty slots

	// cooldownUntil: if set and in the future, the slot is temporarily
	// "forbidden from fetching" because a previous fetch attempt failed
	// (typically CaptchaRequiredError). get() and the background grower
	// skip fetch for this slot until cooldownUntil passes — they fall
	// back to any fresh slot instead. This prevents one conn's persistent
	// captcha failures from pounding VK on every reconnect.
	cooldownUntil time.Time

	// fetching: a goroutine is currently doing a VK fetch to populate
	// this slot. Other goroutines (get / background grower) skip the
	// fetch path for this slot and fall back instead of duplicating work.
	fetching bool

	// minted: this pool's own mint brought the credential — VK was asked for
	// this slot in this process. Not so for one read from the cache file, nor
	// for a seed and what it was placed with: a bar that stands on their relay
	// has had no mint for an answer yet (mintMayHelpLocked).
	minted bool

	// gen is the claim stamp of the fetch that owns this slot. A fetch
	// (tryFill, get()'s Phase 2) takes a fresh value from cp.nextGen when it
	// sets `fetching` (claimForFetchLocked) and presents it again before
	// publishing (ownsLocked). Every other write leaves the zero value and
	// invalidate() rebuilds the slice from zero entries, so a fetch that
	// began BEFORE a Resume reset the pool — or before invalidateEntry
	// cleared the slot, or before a later claim took it — finds its stamp
	// gone and does not overwrite what is there now. 🚨 2026-09-08, user's
	// review: without this a late grower fetch replaced a slot the new
	// connections had refilled and reset its active 10 → 0 — the sessions
	// lived on, unaccounted, and every later release, quota check and
	// path-change marking worked on a count that was wrong.
	gen uint64

	// active: number of conns currently using this slot's cred (i.e.
	// holding an active TURN allocation against it). VK enforces a strict
	// quota of 10 simultaneous allocations per cred set, so get() refuses
	// to hand out a cred whose active count is already 10 — even if the
	// slot is otherwise fresh — and the caller is steered to the next
	// available slot or to wait for one. The conn is responsible for
	// calling release() when the cred is no longer in use (typically when
	// the TURN session ends or the conn switches to a different slot).
	active int

	// allocated counts the allocations that SUCCEEDED on this credential
	// (both transports report one — quotabreaker.go); a fresh entry starts
	// at 0, a refill replaces the entry. A 486 on a credential with none is
	// the relay's refusal, with some its quota.
	allocated int

	// relayHist is the credential's history whose relay is not known — a
	// cache file from before `used_on`, a seed, a mark that named no relay:
	// availableAt (VK's clock, set by loadFromDisk — the cred is KEPT, not
	// dropped, while VK's lingering allocations time out: a fresh fetch
	// through PoW can take 10-30 min on a hostile day), lastUsedAt (the last
	// moment `active` fell to 0; saveToDisk writes "now" for a slot in use),
	// saturatedUntil (a 486 or a path change's smart-pause) and its timer.
	// The history of a relay the credential was dialled on lives in `on`
	// (relayhist.go): the quota is per (identity, relay), and so are the
	// seats, the clock and the marks.
	relayHist
	on map[string]*relayHist
}

// credCacheVersion is the on-disk JSON schema version. Loaders that find
// a different version log a warning and skip — caller falls through to
// fresh fetch as if no cache existed.
//
// Bumped to 2 on 2026-05-01: per-entry LastUsedAt added so loadFromDisk
// can decide saturation cooldown per-slot instead of per-file. The
// previous file-level cooldown was overly conservative — it skipped the
// whole cache (including the "+1 reserve" slot, which by design sits
// at active=0 and has zero VK-side allocations) whenever a recent
// session had touched ANY slot. Per-entry check loads the reserve and
// any other never-used / long-since-released slots while still
// skipping the genuinely saturated ones.
const credCacheVersion = 2

// credCacheMode names the kind of identity a pool mints and its cache file
// holds: VK's anonymous ones, or the logged-in account's (creds_vkcookie.go).
// A file of the other kind is not loaded — the identities must not mix: an
// account's credential used in anonymous mode deanonymises the account, and
// anonymous ones used under the account are the previous run's, not its own
// (the console, 2026-09-30: forty connections ran on the anonymous cache in
// cookie mode while the account's identity sat in two reserve slots). The app
// also clears the cache from Swift when the mode changes; the console has no
// state of its own to know that it did. A file without the field is an
// anonymous one — every cache written before the field existed. The mode is
// the pool's from its creation (credCacheModeNow at newCredPool), not the
// global flag's at save time: the app turns cookie auth off at stop, before
// the pool's last save.
const (
	credCacheModeAnon   = "anon"
	credCacheModeCookie = "cookie"
)

// credCacheModeNow is the mode a pool created now mints in.
func credCacheModeNow() string {
	if cookieAuthEnabled.Load() {
		return credCacheModeCookie
	}
	return credCacheModeAnon
}

// credSaturationCooldown is the minimum gap from a slot's last release
// before we trust it on load. VK allows 10 concurrent TURN allocations
// per cred set with ~600s server-side lifetime. When a session ends,
// pion's Refresh(lifetime=0) over UDP is best-effort — VK frequently
// keeps the previous session's allocations live until they expire on
// their own. Loading a cred whose lastUsedAt is within that window
// would 486 every bootstrap allocation, and the extension can't
// recover before iOS kills it on startTunnel timeout.
//
// Slots with lastUsedAt == 0 (background-grower-filled but never used
// by any conn — typically the "+1 reserve" slot) are safe regardless
// of file age: VK has no allocations on them.
//
// vpn.wifi.9.log on 2026-05-01: reconnect 6 minutes after disconnect
// entered an infinite preparing → connecting → disconnecting loop
// because the only persisted slot (slot 0) was reused from cache and
// VK still had its 10 lingering allocations from the prior session.
const credSaturationCooldown = 10 * time.Minute

// credPeriodicSaveInterval keeps the on-disk file's per-slot
// lastUsedAt within ~1 minute of reality even when no fetch / invalidate
// events fire (steady state, no pool churn). Without this, an extension
// that ran cleanly for hours then got jetsam'd would leave the disk
// reflecting only the initial-startup save, with lastUsedAt frozen at
// "fetch time" — far enough in the past that the per-entry cooldown
// would mistakenly mark all slots as safe even though their
// allocations were still live until the kill moment.
const credPeriodicSaveInterval = 60 * time.Second

// vkSaturationCooldown is the SHORT cooldown applied when a slot's last
// in-use moment was long ago (no recent active allocations). The 486
// is most likely from VK-side residual session state which clears
// quickly, so a brief wait suffices. 3m chosen 2026-05-06 (commit
// f458389) over the original 10m to fix vpn.wifi.2.log's 14-min 0-conn
// window where parked conns slept past actual recovery time, and
// paired with markSaturated's broadcastSlotAvailable on expiry to wake
// them within milliseconds of cooldown end.
const vkSaturationCooldown = 3 * time.Minute

// vkActiveAllocationsCooldown is the LONG cooldown applied when 486
// hits a slot whose allocations were active very recently (lastUsedAt
// within `activeAllocationsWindow` ago). In that case the 486 isn't
// from cleared-up ghosts, it's because the slot's previous TURN
// allocations are STILL OCCUPYING VK's quota for their full ~600s
// lifetime. We must wait for them to actually expire server-side
// before retrying — otherwise we churn through the bootstrap retry
// budget hitting 486 every time.
//
// Demonstrated 2026-05-08 in vpn.wifi-lte-wifi.1.log: WiFi → LTE → office
// WiFi transition. 30 conns successfully allocated on LTE at
// 18:01:20-26; iOS killed those sockets ~13s later when the office
// WiFi appeared; bootstrap retried at 18:07:25-45 within the 10m
// window and got 486 again because VK still held the LTE-side
// allocations until ~18:11:30. Watchdog #1 fire was wasted; only
// watchdog #2 at 18:12:45 succeeded. With this cooldown the wasted
// retry burst would have been suppressed and watchdog #1 would have
// noticed slots still saturated, sparing the bootstrap budget.
//
// 11m = VK's worst-case 600s lifetime + ~1m safety so the retry burst
// after expiry doesn't race the last allocation's actual cleanup
// (token bucket, CGNAT mapping, etc).
const vkActiveAllocationsCooldown = 11 * time.Minute

// activeAllocationsWindow is the lastUsedAt threshold under which a 486
// is interpreted as "VK still holds our active allocations" (and dually,
// also the smart-pause threshold for marking a slot as having potentially
// live VK quota on path change).
//
// VK's TURN allocation lifetime is 600s from the LAST refresh, and pion
// refreshes every ~5min during a conn's life. So the latest allocation
// expiry timestamp is:
//
//   T_last_refresh + 600s, where T_last_refresh ∈ [T_conn_die - 5m, T_conn_die]
//
// Worst case (refresh fired just before death): T_conn_die + 600s = +10m.
// Our `lastUsedAt` is set when conn count drops to 0 (≈ T_conn_die for
// last conn in slot). So VK can hold a live allocation up to 10m past
// lastUsedAt in the worst case.
//
// Originally this window was 10m — exactly matching VK's lifetime with
// ZERO safety margin. Symptom (vpn.over24h.log 2026-05-13 15:26 outage):
// slots 3/4/5 had `lastUsedAt > 10m ago` so smart-pause skipped them at
// event 1, but pion's last refresh on those slots had been just before
// their lastUsedAt → VK allocations still alive ~1-2 min after our 10m
// threshold. 26 conns retried Allocate on slots 3/4/5 after smart-pause
// blocked 0/1/2, hit 486 (quota still occupied by previous-session
// allocations VK hadn't expired yet), markSaturated fired with reason
// "active-now, conns still hold slot". Cascade: all 12 slots saturated
// → 10-minute outage until cooldowns elapsed.
//
// 12m = 10m worst-case allocation lifetime + 2m buffer for VK processing
// + slot of conservatism. Cost: smart-pause may mark 1-2 extra slots per
// path change covering the 10-12m window. With pool=12 and typically
// only 3-6 slots active at any moment, this is acceptable.
const activeAllocationsWindow = 12 * time.Minute

// pauseAcquireAfterPathEvent is how long credPool.get() returns "paused"
// after each wgPathChanged call. iOS fires PathMonitor events in pairs
// on every physical interface swap (unsatisfied old-iface + satisfied
// new-iface) typically 130-365ms apart. Without this pause, conns dying
// from kernel error after the first event acquire fresh slots in the
// gap, then the second event's smart-pause catches those newly-active
// slots — burning 1 extra slot per transition (vpn.wifi-lte.0.log
// 2026-05-12 15:44:36-37: pool 6→2 instead of expected 6→3 on a single
// WiFi→LTE; slot 6 caught at the cellular-satisfied event because
// conns 27/22/23 had already migrated to it during the 356ms gap).
//
// 500ms covers typical iOS dual-event gap with margin. Pause is
// refreshed (extended) on each smart-pause call so longer event
// sequences keep the pool quiet through the whole transition. Conn
// retry loops see "credpool: paused for path-change settle" and back
// off, returning to acquire when the pause naturally expires.
const pauseAcquireAfterPathEvent = 500 * time.Millisecond

// cascadeDetectionWindow + cascadePauseDuration implement adaptive pause-
// acquire for multi-event path cascades (vs single iOS dual-event sequence).
//
// Single handover: one PathMonitor event (or iOS dual-event 130-365ms
// apart) → pauseAcquireAfterPathEvent (500ms) is enough.
//
// Multi-event cascade: WiFi → LTE → other-WiFi → LTE within ~30-60 seconds
// (e.g., walking past a known WiFi network while moving from indoor to
// outdoor coverage, or jittery cellular causing reconnect bouncing).
// Each event marks the slots holding active conns. Between events, conns
// redistribute onto OTHER fresh slots — the next event then marks those
// too. Result: pool wiped after 3-4 events.
//
// Observed multi-event cascades and their gaps:
//   2026-05-13 20:01-20:02 — gaps 46s, 27s
//   2026-05-14 19:43-19:45 — gaps 51s, 36s
//   2026-05-14 14:30      — gaps ~3s + ~3s (with iface=other in middle,
//                            handled by Variant B's 5s extended pause)
//
// On each path event we check `gap = now - lastPathEventAt`:
//
//   gap < 500ms                → iOS dual-event, normal pause refresh (500ms)
//   500ms ≤ gap < 90s           → CASCADE detected, set pause to 30s
//   gap ≥ 90s                  → isolated event, normal pause (500ms)
//
// 🚨 ARMING (2026-09-07): lastPathEventAt is recorded only by an event that
// found LIVE sessions (a slot with active > 0) or that itself detected a
// cascade, or that is the sub-500 ms follow-up of an armed event (an iOS
// burst's stamp keeps moving with its last event, as it always did — csqtt
// releases every lease within ms of the kick, so its follow-ups find
// nothing live) — never by a FIRST event on an idle pool. The tunnel's own
// start is such an event: NWPathMonitor's initial "satisfied" report is
// forwarded to Go only if Swift's backend already exists, a race the user
// cannot see (measured on builds 355–369: the report is processed +1–4 ms
// after startTunnel on a cellular start and +15–27 ms on Wi-Fi, the
// backend exists at +8–95 ms — it reached Go in 1 of 22 starts, 1 of 4 on
// Wi-Fi, 0 of 18 on cellular), 1.5 s before conn 0 takes its seat, with
// nothing to protect. Recorded, it made the FIRST real switch 0.5–90 s
// after Connect read as a cascade: 07.09 run B paid the full 30 s (89
// parks, 39 dormancies, 30/30 only 31.5 s after the event) where run A,
// whose report lost the race, paid 500 ms. A chain of real flaps still
// re-arms through the cascade branch even when every conn is parked and no
// slot is live. Accepted trade: a chain whose FIRST event lands on a pool
// that an outage of ≥ 90 s emptied is caught one event later (one extra
// 3-slot set) — unobserved in the archive.
//
// 90s window comfortably covers observed real cascades with margin (typical
// gap 25-60s). 30s pause covers the time conns would otherwise redistribute
// onto fresh slots between events. After 30s of "no path event" we assume
// network has stabilized.
//
// Trade-off: zero impact on normal handovers (no preceding event in 90s
// window → regular 500ms). Only abnormal multi-event sequences pay the
// 30s acquire-block. Conn retry loops see "credpool: paused for path-
// change settle" and wait, then resume normally.
const cascadeDetectionWindow = 90 * time.Second
const cascadePauseDuration = 30 * time.Second

// credCacheFile is the JSON-on-disk shape persisted to App Group container.
// One file per pool. Contents are non-secret: VK TURN creds are session
// tokens with ~8h validity, sandbox-protected by App Group entitlement.
// Runtime state (saturatedUntil, cooldownUntil, active count, fetching)
// is intentionally excluded — those are per-process and shouldn't survive
// across launches.
type credCacheFile struct {
	Version int              `json:"version"`
	SavedAt int64            `json:"saved_at"`
	Mode    string           `json:"mode,omitempty"` // credCacheModeAnon / credCacheModeCookie; absent in files from before it
	// RelayLeg (since 2026-12-14): the relay leg the stamps below were made
	// over — credCacheLegTCP / credCacheLegUDP. A stamp of USE written AND read
	// over TCP holds tcpFileStampHold, not the ten minutes (tcphold.go). Absent:
	// a file from before the field, or one that still carries another leg's
	// stamps — every stamp in it keeps the ten minutes.
	RelayLeg string `json:"relay_leg,omitempty"`
	Creds   []credCacheEntry `json:"creds"`
	// RelayUsedAt (cookie mode, since 2026-10-20): relay → the last moment a
	// lease on it ended (Unix seconds) — the relay's quota clock, which is the
	// RELAY's under one okcdn user id, not any slot's. Absent in older files.
	RelayUsedAt map[string]int64 `json:"relay_used_at,omitempty"`
	// RelayRefusedAt (cookie mode, since 2026-12-14): relay → the last 486 on
	// it that was saturation (Unix seconds). The same moment stands in
	// RelayUsedAt too — a reader that does not know this field holds it the
	// ten minutes there; one that does tells a refusal, which keeps them, from
	// a use, which over TCP does not.
	RelayRefusedAt map[string]int64 `json:"relay_refused_at,omitempty"`
}

type credCacheEntry struct {
	Slot    int    `json:"slot"`
	Address string `json:"address"`
	// Addresses: every relay VK returned WITH this credential (Address is
	// the first). Since 2026-10-19; a file without it has the one address.
	Addresses []string `json:"addresses,omitempty"`
	Username  string   `json:"username"`
	Password  string   `json:"password"`
	// LastUsedAt is the most recent moment a conn was holding a TURN
	// allocation against this cred (Unix seconds, 0 = never used in
	// this session). Drives the per-entry saturation-cooldown check
	// in loadFromDisk. saveToDisk substitutes time.Now() for slots
	// that are currently active so a kill mid-session still records
	// "this slot was alive" rather than the last release time.
	LastUsedAt int64 `json:"last_used_at,omitempty"`
	// UsedOn (anonymous mode, since 2026-10-31): relay → the last moment a
	// seat of this credential on THAT relay was held (Unix seconds; "now"
	// for a relay with seats at the save) — the clock is per (identity,
	// relay), so the history is kept per relay (relayhist.go). The key "*"
	// is the history whose relay is not known (a file from before this
	// field, seats the record could not place): it applies to EVERY relay
	// and survives a save beside the relays' own (the user's review of 461:
	// a legacy clock with nine minutes left was dropped by the first save
	// that wrote a relay of its own). A file without the field has the one
	// last_used_at, read as every relay's.
	UsedOn map[string]int64 `json:"used_on,omitempty"`
}

// credPool holds up to `size` independent TURN credential slots, one per
// connection index. Design:
//
//   - Lazy-first get(): callers prefer ANY fresh entry over blocking on a
//     VK fetch. Only when the pool has no fresh entry at all will a
//     caller invoke fetch inline.
//   - Per-slot cooldown: a failed fetch (captcha) puts that slot in
//     cooldown so subsequent get()s skip fetch and go straight to
//     fallback. After the cooldown expires the slot is eligible again.
//   - Background grower: a separate goroutine (see Proxy.growCredPool)
//     periodically picks an empty/stale slot and tries to fill it
//     without blocking any caller. That's how the pool grows to `size`
//     over time instead of at startup — which is what gave us the slow
//     ~100s serialized startup before.
//
// Thread safety: `mu` protects the pool slice and its entries. The VK
// fetch itself runs WITHOUT mu held (both get and tryFill drop the lock
// across the fetch call) so a long captcha solve on one slot cannot
// block fast-path get() calls on other conns' fresh slots.
type credPool struct {
	onRelayMarked func(addr string, stamp uint64) // told, outside the lock, of every relay newly marked UNREACHABLE with the proxy's hand-out stamp at the mark — the proxy ends the sessions handed that relay before it (relaymarkend.go)
	heardAt       func(conn int) int64            // when connection conn last RECEIVED anything from its relay (unix ns, 0: never) — the proxy's; nil: not known (heardOnRelayLocked)
	handSeq       uint64                          // the hand-out counter, moved UNDER THE LOCK at every address handed out (get → stampHandOutLocked); a mark reads it there and the notice carries it (relaymarkend.go)
	handStamp     map[int]uint64                  // the stamp of each connection's latest hand-out, by connIdx (recordHandOut reads it)
	relayMiss     map[int]relayMiss               // by connIdx: the relay that left a hand-out of this connection unanswered, and which hand-out (relayLeftUnanswered)
	silentRuns    map[int]*silentRun              // by connIdx: the relays that left its CONSECUTIVE hand-outs unanswered, whatever the credential (credpool_relay.go, silentRun)
	mu       sync.Mutex
	pool     []credPoolEntry // indexed by slot index; grown lazily up to size
	nextGen  uint64          // last claim stamp handed out — see credPoolEntry.gen
	size     int             // pool capacity, derived from NumConns via poolSizeForNumConns
	cooldown time.Duration   // post-failure skip-fetch window (default 5m)
	mode     string          // credCacheModeAnon / credCacheModeCookie — fixed at creation; what the cache file is stamped with and checked against
	// controlTCP: the relay leg is TCP — fixed at creation (withControlTCP). It
	// decides how long a seat that ended with its path may still be held at the
	// relay (tcphold.go). born is the pool's birth: a relay stamp older than it
	// was read from the cache file (relayClockHold).
	controlTCP bool
	born       time.Time
	// fileLegTCP: the cache file this pool loaded was written over a TCP relay
	// leg — with controlTCP, its stamps of use hold tcpFileStampHold.
	// otherLegStampsUntil (cookie mode): until then the pool still carries
	// relay stamps read from a file of another leg (or one that did not say),
	// and the file it writes does not call itself TCP's. In anonymous mode
	// that is asked of the entries (carriesAnotherLegsStampLocked, tcphold.go).
	fileLegTCP          bool
	otherLegStampsUntil time.Time

	// beyond: what the cache file knew of the credentials whose slot lies
	// beyond this pool's size (Connections lowered between two starts) — the
	// relays VK named with each and its history; no password, and no slot.
	// The app picks its seed from the WHOLE file: a seed that is one of these
	// takes what is its own (seedSlot), and the first seed placed drops the
	// rest. Read by nobody else and written to no file.
	beyond []credPoolEntry

	// The relay health (relayhealth.go, credpool_relay.go): the standing of
	// every relay address by host:port, the user's override setting, each
	// connection's cursor among a credential's candidates, and the pause after
	// a mint that named only marked relays.
	health        *relayHealth
	override      turnOverride
	cursor        map[int]int
	deadMintUntil time.Time
	deadMintPause time.Duration
	healthTimer   *time.Timer
	healthWakeAt  time.Time

	// Written by completed peer handshakes under mu and cleared on path changes.
	// The bounded alternate reservation is consumed when its lease is handed out.
	peerHandshakes map[int]peerHandshake
	peerFailures   map[string]handshakeObservation
	peerProbe      relayHandshakeProbe
	// bootstraps counts the bootstraps under way — Proxy.startConnections'
	// first connection, alone until it succeeds (beginBootstrap). While one
	// is, a due peer recovery check stands back (peerRecoveryChoiceLocked).
	bootstraps int
	// bootSeq numbers them (beginBootstrap): what a peer probe's reservation
	// made for the bootstrap's connection names (peerProbeClaimedLocked).
	bootSeq uint64
	// bootAskToken: the bootstrap's next scheduled attempt may ask the peer probe's
	// alternate whatever the ask's points say — once (noteScheduledBootAttempt).
	bootAskToken bool

	// Cumulative valid handshake deadlines and corroborated peer-path failures.
	peerTimeouts uint64
	peerMarks    uint64

	// relayUsedAt (cookie mode): relay → the last moment a lease on it ended;
	// the quota clock of the RELAY — see relayQuarantineUntilLocked.
	relayUsedAt map[string]time.Time
	// relayAssumedUntil (cookie mode, TCP): relay → until when a 486 from it is
	// the relay not having let go the seats a path change ended (tcphold.go).
	relayAssumedUntil map[string]time.Time
	// pathAsks (TCP): what a path change left to ask the relay about the seats
	// it benched, by their owner on a relay (pathask.go) — and what the cache
	// file's stamps left at a start (fileask.go).
	pathAsks map[string]*pathAsk
	// seatsGiven (TCP): the seats — keyed as pathAsks — on which the relay has
	// accepted an Allocate since the last path change: CONFIRMED USE, taken by
	// the next change (pathask.go). No window, no ask state needed.
	seatsGiven map[string]bool
	// quotaUntil: seats → the end of a REAL 486's cooldown on them, kept apart
	// from the marks so that an ask can tell it from the path's hold — and in
	// cookie mode, over either transport, the relay's bar itself (relayBarLocked).
	quotaUntil map[string]time.Time
	// relayBenchUntil (cookie mode, TCP): relay → the bench a 486 inside that
	// window left; relaySeated: relay → an allocation was accepted there since
	// its clock last moved (tcphold.go; in cookie mode over UDP too, for the
	// refusal breaker).
	relayBenchUntil map[string]time.Time
	relaySeated     map[string]bool
	// askSeats (TCP): how many of the leases out on (slot, credential) on a relay
	// are asks of the relay (fileask.go).
	askSeats map[leaseKey]map[string]int
	// relayRefusedAt (cookie mode, TCP): relay → the last 486 that was
	// saturation — what the cache file is told in the clock's place.
	relayRefusedAt map[string]time.Time
	// the override list's re-resolution (credpool_relay.go reresolveOverride)
	overrideResolving  bool
	overrideResolvedAt time.Time
	saverDone     chan struct{} // closed when runPeriodicSave has written its last file (tests wait for it)

	// holders is the pool's record of the leases still out — get() has handed
	// them out, release() has not yet taken them back — by WHAT each was taken
	// on: the slot and the credential it held then (leaseKey). It OUTLIVES the
	// entries. A refill of an in-use slot (the grower renews a credential
	// ~30 min before it expires, whether or not sessions still run on it),
	// invalidate() and invalidateEntry all replace an entry while its holders'
	// sessions live on; this record they never touch. Two readers:
	//
	//   - the path-change gate asks "is anything live?" — the per-entry counts
	//     answered "nothing live" with forty sessions up (the field run of
	//     2026-09-18);
	//   - every publish of a credential into a slot takes the entry's `active`
	//     FROM it (outstandingLocked), so a credential issued AGAIN into its
	//     slot — cookie mode returns the same username for a slot until the
	//     call's mint nears expiry, e.g. after a Resume's invalidate() — starts
	//     with its previous holders still seated instead of at 0, and their
	//     late releases free seats that were really taken (the user's review of
	//     build 409: by username alone such a release read as the NEW
	//     issuance's, made ten holders look like nine, announced room and let
	//     an eleventh onto the credential).
	//
	// Invariant: a slot that holds a credential has active ==
	// holders[{slot, its username}]; seatLocked and release move both
	// together. A key is deleted when its count reaches zero. Under cp.mu.
	holders map[leaseKey]int

	// seats is the same record BY RELAY: for each lease out, the relay it was
	// handed out for (get's pick) — what roomOnLocked compares with that
	// relay's quota, what a path change marks, what saveToDisk writes as
	// `used_on`. holders[k] == the sum of seats[k]. Under cp.mu.
	seats map[leaseKey]map[string]int

	// authErrors counts pion-reported 401/403 errors per slot since the
	// slot was last (re)filled. Reset to 0 on seedSlot, tryFill success,
	// and get's Phase 2 fetch success — i.e. anywhere a fresh cred lands
	// in the slot. Used by the pre-kill snapshot logging to attribute
	// mass kill events: if a slot has accumulated several auth errors
	// shortly before its conns die, the chain is "VK invalidated cred →
	// pion stops refreshing → allocation expires → conns silent → zombie
	// killer fires", and the cred should have been invalidated proactively.
	authErrors []atomic.Int64

	// freshLastTick records the entryIsFresh result per slot at the last
	// runPeriodicSave tick. logFreshTransitionsLocked compares current
	// against this snapshot and emits a log line for slots that flipped
	// out of fresh — these transitions are otherwise invisible because
	// entryIsFresh is a pure function whose result silently changes when
	// time.Now() crosses the credExpiryBuffer threshold relative to the
	// VK-encoded cred expiry. Without this log line, the UI's "available"
	// count drops without any explanation in the log stream (observed in
	// vpn.wifi-lte-wifi.1.log on 2026-05-12 — Pool went 8→7→6 over a
	// minute with zero markSaturated events because slots 9 and 11 were
	// crossing their 30m expiry-buffer thresholds silently).
	//
	// Kept under cp.mu like the rest of pool state.
	freshLastTick []bool

	// pauseAcquireUntil blocks credPool.get() with a "paused" error
	// while it's in the future. Set by MarkInUseSlotsForPathChange to
	// time.Now() + pauseAcquireAfterPathEvent on every path-change
	// event. Refreshed (extended) on each subsequent path event so a
	// dual-event iOS sequence (unsatisfied + satisfied within
	// 130-365ms) keeps the pool quiet through the whole transition.
	// See pauseAcquireAfterPathEvent comment for the full rationale.
	pauseAcquireUntil time.Time

	// pauseAcquireTimer fires broadcastSlotAvailable at pauseAcquireUntil
	// expiry so conns parked in runConnection's dormancy select wake up
	// the moment the pool unblocks, instead of sleeping out their full
	// dormantDuration. Without this, vpn.wifi-lte-wifi.1.log 2026-05-15
	// 13:03 cascade burned 4m20s waiting for the 5-min watchdog after
	// pauseAcquireUntil expired at +30s — every conn was sleeping in
	// dormancy with no signal that the credpool was ready.
	// (Re)armed by armPauseAcquireBroadcastLocked whenever pauseAcquire
	// Until is extended; idempotent (Stop+nil before re-arm).
	pauseAcquireTimer *time.Timer

	// lastPathEventAt is the timestamp of the most recent
	// MarkInUseSlotsForPathChange invocation that had live sessions to
	// protect or detected a cascade — NOT of every invocation (the
	// tunnel's own start reports a path with nothing live). Used for
	// adaptive cascade detection: if a new path event fires within
	// cascadeDetectionWindow of this timestamp (and not within iOS
	// dual-event range), we extend pauseAcquireUntil by
	// cascadePauseDuration instead of the default 500ms — see the
	// cascadeDetectionWindow comment.
	lastPathEventAt time.Time

	// fetch is the underlying credential fetcher. It must do all the work
	// previously inlined in resolveTURNAddr: build solver + pending-captcha
	// params, call GetVKCreds, parse TURN host:port, publish turnServerIP.
	// Returns (address "host:port", creds, err). On CaptchaRequiredError
	// the pool may choose to fall back to an existing entry instead of
	// surfacing the error.
	fetch func(allowCaptchaBlock bool, slot int) (string, *TURNCreds, error)

	// coldStartTarget is how many credential slots a cold pool needs before
	// get()'s Phase 2 stops minting and parks the rest of the herd to share —
	// ceil(NumConns/connsPerSlot), bounded by the pool size, set by
	// setColdStartTarget where NumConns is known (NewProxy, NewCredPool); the
	// grower's cold-start/maintenance switch reads the SAME number. 🚨 Until
	// 2026-09-08 get() derived it as ceil(size/4) — the inverse of the
	// ANONYMOUS pool sizing, which the cookie pool (2 × links slots) breaks:
	// 3 links ⇒ 6 slots ⇒ target 2, while 30 conns need 3 (call, relay)
	// buckets. After a path change that parked ten connections for 1m24s
	// until the grower's maintenance fill (vpn.vkauth.srtp.wifi.lte.0.log
	// 13:01:08 → 13:02:32, the log line `(2 ready+inflight >= 2 target)`).
	coldStartTarget int

	// cachePath is the on-disk JSON file that persists the pool across
	// extension launches. Empty disables persistence. The file lives in
	// the App Group container alongside vpn.log and is sandbox-protected
	// by the group entitlement. Contents (TURN session tokens, ~8h
	// validity) are not Keychain-grade sensitive.
	cachePath string

	// saveMu serializes disk writes. saveToDisk snapshots pool state under
	// cp.mu (briefly), then releases cp.mu and writes under saveMu — this
	// avoids holding cp.mu during the (potentially slow) filesystem write
	// while still preventing concurrent writers from racing on the .tmp
	// file before the atomic rename.
	saveMu sync.Mutex

	// slotAvailableCh is closed-and-replaced whenever a slot transitions
	// toward usable: a fresh cred is seeded/fetched into a slot
	// (seedSlot, tryFill, get's Phase 2 fetch), or a conn release lowers
	// active count below the per-slot cap (release). runConnection's
	// retry-after-failure select listens on this channel alongside its
	// fallback timeout, so a conn parked in "no slot available" backoff
	// — or even in the longer dormancy after 3 short failures — wakes
	// up within a few milliseconds of any pool-state change instead of
	// sleeping out its randomised delay.
	//
	// The "close on signal, swap in a new chan" pattern gives broadcast
	// semantics: every conn currently waiting on the channel reference
	// it captured wakes simultaneously when the old chan closes. A
	// buffered single-slot channel would only wake one waiter.
	//
	// Saturation expiry is also signalled here: markSaturated arms a
	// time.AfterFunc that calls broadcastSlotAvailable when the
	// saturation window passes, so a parked conn wakes within ms of
	// the slot becoming usable again instead of sleeping through its
	// randomised 30s-3min dormancy. (Before this, vpn.wifi.2.log on
	// 2026-05-06 showed conn 0 idling 5+ min past slot 0's 11:28
	// expiry before its own backoff naturally fired.)
	//
	// Reads/writes of the chan field are guarded by cp.mu; close itself
	// runs after unlock so close-while-locked stalls are impossible.
	slotAvailableCh chan struct{}

	// quota is the relay-refusal breaker — see quotabreaker.go.
	quota quotaBreaker

	// The pool's own context: what outlives a moment (a held seat's release —
	// seatcool.go) stops with it. nil in a test's literal pool.
	ctx context.Context

	// The relay's second — seatcool.go: when a seat was last given back on
	// (slot, credential), and what that second has cost and saved. Under cp.mu.
	gaveBackAt map[leaseKey]time.Time
	seat       seatStats
}

// leaseKey names what a lease was taken on: the slot and the credential
// (username) the slot held at that moment. The SLOT is part of it — in cookie
// mode the two relays of one call are two slots with ONE username, each its
// own quota bucket at VK — and so is the USERNAME: a refill puts another
// identity under the same slot number.
type leaseKey struct {
	slot     int
	username string
}

// leaseKeyOf is the ONE place a lease's key is built. creds is not nil.
func leaseKeyOf(slot int, creds *TURNCreds) leaseKey {
	return leaseKey{slot: slot, username: creds.Username}
}

// poolSizeForNumConns derives the cred pool size from the configured
// number of tunnel connections.
//
// VK enforces a STRICT allocation quota of 10 simultaneous TURN
// allocations per cred set. This is not a refilling token bucket — once
// 10 allocations are in flight on a cred, the 11th attempt gets 486
// Allocation Quota Reached and stays 486 until one of the 10 active
// allocations is released (TTL expiry, network change invalidating the
// 5-tuple, or explicit close).
//
// Empirical confirmation in vpn.wifi.19.1.log:
//   - conns 0-9 used cred 0, established 23:42:39-41
//   - conns 11-15 came from cred 1 (a separate cred set fetched by the
//     pool's background grower 10+ minutes later); none of them succeeded
//     by retrying on cred 0, even after dozens of 486 attempts
//   - conn 10 also eventually landed on cred 1
//
// Earlier vpn.wifi.18.log showed the same pattern (conn 11+ used cred 3
// from background grower, not cred 0), but I misread the cred-suffix in
// the log line and concluded VK had a refilling per-cred bucket. That
// was wrong. The pool's previous formula (3 + (n-1)/20, committed in
// 260d8bc on this same misreading) is reverted here.
//
// Formula: ceil(n * 4 / 10) = ceil(n * 2 / 5). One cred per 10 conns
// (matches VK's hard quota) plus a 300% spare buffer for cascade
// recovery during network-path changes — survives up to 3 back-to-back
// transitions within one 10m30s smart-pause window.
//
// History — formula bumped twice in two days:
//
//   * 2026-05-10 build 70: ceil(n * 1.5 / 10) → ceil(n * 2.5 / 10).
//     The previous +50% buffer (3 working + 2 spare for typical N=30)
//     was empirically insufficient for rapid-flap saturation cascades.
//
//   * 2026-05-10 build 73: ceil(n * 2.5 / 10) → ceil(n * 4 / 10).
//     Build 72's smart-pause + pool=8 worked perfectly for SINGLE
//     transitions (vpn.wifi.3.log: WiFi→LTE recovery 7.5s, 0 quota
//     errors). But back-to-back transitions saturate disjoint slot
//     sets — vpn.wifi-lte-wifi.1.log on 2026-05-10 23:03 showed
//     LTE→WiFi (5 slots saturated) coming 6.5 min after WiFi→LTE
//     (5 slots saturated 10m30s) → ALL 8 slots locked, 4m09s outage
//     until first cohort's smart-pause expired. With pool=12 the
//     two transitions saturate 6 slots, leaving 6 fresh — survives.
//
// Why this works: VK's per-cred 486 quota is bound to allocation
// LIFETIME (server-side ~600s timer), not client actions — verified
// empirically 2026-05-10 with build 69's wgForceReconnect debug button
// (see evaluated_alternatives_pre_emptive_refresh.md). The only way
// to keep throughput during a path-cascade is to have enough fresh,
// never-used slots that VK has no allocations against.
//
// Capacity math for back-to-back transitions (N=30, ~3 active slots
// per phase): pool=12 absorbs 4 transitions before all-saturated;
// pool=8 absorbs 2 (overlapping into the 3rd-transition window).
// Three back-to-back transitions within ~10 min is rare enough that
// pool=12 covers practically all real-world scenarios.
//
// Examples (cred slots → max conns at 10/slot, of which N for live
//          conns, remainder are spare):
//   n=1..4   → 2 (clamped to 2 for refresh insurance)
//   n=5..7   → 4 (was 2 with old formula)
//   n=8..12  → 4-5
//   n=13..17 → 6-7
//   n=18..22 → 8-9
//   n=23..27 → 10-11
//   n=28..32 → 12 (typical NumConns=30: 3 for conns + 9 spare)
//   n=33..37 → 14
//   n=38..42 → 16-17
//   n=43..47 → 18-19
//   n=48..52 → 20 (typical NumConns=50: 5 for conns + 15 spare)
//
// Trade-off: each extra spare slot is one more cred VK needs to issue
// (PoW + slider, ~20-60 sec but happens in background after pre-bootstrap)
// and one more allocation-refresh pulse every ~5 min in steady state.
// Cold-start time is unaffected since pre-bootstrap fills only slot 0;
// the remaining slots fill asynchronously via background grower while
// the user is already browsing.
func poolSizeForNumConns(n int) int {
	if n <= 0 {
		n = 1
	}
	// ceil(n * 4 / 10) = ceil(n * 2 / 5) — integer math.
	size := (n*2 + 4) / 5
	if size < 2 {
		size = 2
	}
	return size
}

// newCredPool builds a pool sized to `size` conns with post-failure
// `cooldown` (the time a slot waits after a failed fetch before being
// eligible to retry). Per-entry freshness is derived from the cred's own
// VK-supplied expiry timestamp (encoded in Username), with a safety
// margin of credExpiryBuffer — see parseCredExpiry / isFreshLocked.
//
// seedSlot fills `slot` with externally-provided credentials. Used by
// NewProxy when the main app's pre-bootstrap captcha flow already obtained
// TURN creds via wgProbeVKCreds — we plant them in slot 0 so the first
// conn's get() returns them without any VK API call, avoiding the
// .connecting-window deadlock where a cold credPool would trigger another
// captcha request the main app can't service.
//
// If the slot already holds a fresh cred (e.g. loaded from disk on
// startup), the seed is ignored — the pre-existing cred is presumed
// equally valid and equally usable, so there's no point overwriting it.
// This is what makes "main app reads cache and uses cached cred as the
// pre-bootstrap seed" work cleanly: the cache-read in the app and the
// independent loadFromDisk in this pool both arrive at the same cred,
// and seedSlot recognizes that and no-ops.
func (cp *credPool) seedSlot(slot int, addr string, creds *TURNCreds) {
	cp.mu.Lock()
	beyond := cp.beyond // the file's entries from beyond this pool's size: this seed's to look through, once
	cp.beyond = nil
	// besideTheSlot: the seed does not go into the slot. The relays it names
	// that nobody dials are still worth a slot each (cookie mode —
	// seedsiblings.go, where each is asked for itself). Unlocks cp.mu.
	besideTheSlot := func(say func()) {
		siblings := cp.seedSiblingsLocked(creds)
		cp.mu.Unlock()
		say()
		if len(siblings) > 0 {
			cp.seedSiblingsPlaced(siblings)
			cp.saveToDisk()
			cp.broadcastSlotAvailable()
		}
	}
	if len(cp.pool) > slot && cp.isFreshLocked(slot) {
		besideTheSlot(func() {
			log.Printf("credpool: seed for slot %d ignored — slot already has a fresh cred (likely loaded from disk)", slot)
		})
		return
	}
	for len(cp.pool) <= slot {
		cp.pool = append(cp.pool, credPoolEntry{})
	}
	// If the target slot already holds a pending cred (loaded from
	// disk, waiting on saturation cooldown) with a DIFFERENT cred set
	// than the seed, we'll move it aside instead of dropping it — it
	// might still become useful in 10 minutes. Slots vacated by the
	// dedup pass below are good targets for the relocation.
	// Cookie mode: the same credential on ANOTHER relay is another slot's
	// content, not this seed's copy — the seed's own credential sits in a slot
	// per relay VK named with it (seedsiblings.go), and a cached seed that is
	// one of them must not overwrite its sibling on the other relay.
	var displaced *credPoolEntry
	var displacedWait time.Duration // how long it still waits on its relay's clock — asked while it stands in its slot
	if entry := cp.pool[slot]; entry.creds != nil && (entry.creds.Username != creds.Username || cp.dialsAnotherRelayLocked(slot, creds)) {
		copyEntry := entry
		displaced = &copyEntry
		displacedWait = time.Until(cp.clockLocked(slot, cp.dialNowLocked(slot)))
	}
	// The seed names ONE relay (the app's cache read hands over `address`); its
	// twin loaded from disk — the same credential, found by username below and
	// cleared as a duplicate — knows every relay VK returned with it. The seed
	// takes them: a seed with one relay has nothing to fail over to (the user's
	// phone, 2026-10-19: slot 0 alone stayed on the dead relay's one address
	// while the other slots had both).
	// 🚫 Not in cookie mode: there the same username sits in several slots
	// for several relays, each an (identity, relay) quota of its own.
	//
	// …and it takes the twin's HISTORY — when the credential's seats were last
	// held, on which relay, and until when its clock runs (twinHistoryLocked):
	// that is the credential's, and the seed is the same credential. Dropped
	// with the twin, a credential the pool had just loaded onto a 190-s clock
	// was handed out at once behind its own seed, and one moved to the seed's
	// slot went into the next file as never used.
	var seedHist relayHist
	var seedOn map[string]*relayHist
	if creds != nil && cp.mode != credCacheModeCookie {
		// The twin is found in the pool — or, when the pool is smaller than the
		// one that wrote the file, among the entries that got no slot.
		for _, e := range append(append([]credPoolEntry{}, cp.pool...), beyond...) {
			if e.creds == nil || e.creds.Username != creds.Username {
				continue
			}
			seedHist, seedOn = twinHistory(seedHist, seedOn, &e)
			if len(e.creds.Addresses) > 0 {
				creds.Addresses = dedupeAddrs(append(append([]string{}, creds.Addresses...), e.creds.Addresses...))
				if creds.Address == "" {
					creds.Address = creds.Addresses[0]
				}
			}
		}
	}
	// A seed the pool would never hand out takes nobody's place — asked of
	// the moment its wait in this slot would be over (credsValidAt), before
	// anything is moved for it. The extension is started by the SYSTEM too,
	// with the saved VPN configuration, and its seed is as old as the last
	// Connect: expired, or inside the half hour the pool keeps clear of an
	// expiry — now, or by the time the relay it would wait on is free. Placed
	// all the same it displaced a credential that was good, or seconds from
	// it (the user's reviews of c04b40e and bd1bd4c).
	//
	// 🚫 What is refused is the seed's OWN relay, not the seed: another it
	// names may be free now — refused whole on its first address, a seed with
	// ninety seconds of use left and a free relay named second left a start
	// with no seat at all (the user's review of 1ae3444). And a seed that
	// would wait longer than everything in a full pool is itself the longest
	// wait there is: it stays out, as a credential it displaced would go.
	if creds != nil {
		now := time.Now()
		wait := max(0, cp.seedClockLocked(slot, creds, seedHist, seedOn).Sub(now))
		if !credsValidAt(creds, now.Add(wait)) {
			besideTheSlot(func() {
				log.Printf("credpool: the seed does not take slot %d — its credential has expired, or is inside %v of its expiry by the time it could be used there (in %s); nothing gives way to it on that relay",
					slot, credExpiryBuffer, wait.Round(time.Second))
			})
			return
		}
		if wait > cp.longestWaitLocked(now) {
			besideTheSlot(func() {
				log.Printf("credpool: the seed does not take slot %d — it would wait %s there, longer than anything in the pool", slot, wait.Round(time.Second))
			})
			return
		}
	}
	cp.placeLocked(slot, credPoolEntry{
		addr:      addr,
		addrs:     cp.candidatesForSlot(slot, creds),
		creds:     creds,
		ts:        time.Now(),
		active:    cp.outstandingLocked(slot, creds), // the record's count — see credPool.holders
		relayHist: seedHist,
		on:        seedOn,
	})
	// Dedup: clear any OTHER slot holding the same VK cred set. This
	// happens when app-side reads creds-pool.json, picks an entry
	// (e.g. a never-used reserve slot) as the seed, and our own
	// loadFromDisk also loads that same entry into its original slot.
	// Without dedup the same cred ends up in two slots: pool count is
	// inflated, conns falling back to the duplicate slot compete for
	// the same VK 10-allocation quota, and background grower thinks
	// it has more cred sets than it really does.
	//
	// Username uniquely identifies a VK cred set per
	// draft-uberti-behave-turn-rest format (<expiry_unix>:<key_id>):
	// VK never reissues the same key_id+expiry tuple to a different
	// session, so equal usernames mean equal cred sets.
	//
	// 🚫 Not in cookie mode: there one credential sits in several slots, a
	// relay each — two quotas, not a duplicate. What IS one there is a slot
	// on the seed's RELAY, under whatever username: the pass below.
	duplicates := 0
	if creds != nil && cp.mode != credCacheModeCookie {
		for i := range cp.pool {
			if i == slot {
				continue
			}
			if cp.pool[i].creds != nil && cp.pool[i].creds.Username == creds.Username {
				cp.pool[i] = credPoolEntry{}
				duplicates++
			}
		}
	}
	// Cookie mode: a slot on the seed's RELAY under another identity is the
	// same quota (one okcdn user id) — every start the app's probe mints the
	// first link and VK answers with the same first relay the previous run's
	// seed sits on, on disk under another call id (2026-10-20, the user's
	// run 8: two slots on one relay). The seed wins; the displaced pending
	// credential, if it is on that relay, is not relocated either.
	// Their quota history is not carried onto the seed and not lost: the
	// relay's clock (relayUsedAt — fed at load and at every release) is
	// applied to the seed by placeLocked for the relay the seed DIALS, and
	// stays for whoever dials the twins' relay later (the user's review of
	// 450: A's quarantine carried onto a never-used B; a same-username
	// twin's quarantine lost with it).
	relayTwins := 0
	if creds != nil {
		for {
			twin := cp.cookieRelayTwinLocked(slot, creds)
			if twin < 0 {
				break
			}
			cp.pool[twin] = credPoolEntry{}
			relayTwins++
		}
		if displaced != nil && cp.mode == credCacheModeCookie {
			if k, d := cp.candidatesForSlot(slot, creds), cp.candidatesForSlot(slot, displaced.creds); len(k) == 1 && len(d) == 1 && k[0] == d[0] {
				displaced = nil
				relayTwins++
			}
		}
	}
	seedWait := cp.clockLocked(slot, cp.dialNowLocked(slot))
	seedUsed := cp.lastUseSaidLocked(slot) // under the lock, and from the record the wait comes from
	// Relocate the pre-seed pending cred (if any) into the first now-
	// empty slot. We'd rather keep it pending and have it become
	// usable in 10 min than discard a perfectly good cred and pay
	// the VK PoW tax to refetch.
	relocatedTo := -1
	if displaced != nil {
		for i := range cp.pool {
			if cp.pool[i].creds == nil {
				cp.placeLocked(i, *displaced)
				relocatedTo = i
				break
			}
		}
	}
	// No empty slot: a pool that is full loses the credential with the LONGEST
	// wait, not the one that happened to stand in the seed's slot. With A ten
	// seconds from usable in slot 0, B a hundred and sixty in slot 1 and a
	// seed on a free C, A was dropped and the pool kept C and B — ten seats
	// for 160 s, none if C stayed silent (the user's review of 5e6f6e1; for
	// the seed's further relays the same choice is made in seedsiblings.go).
	var outwaited seedSibling
	if displaced != nil && relocatedTo < 0 {
		if i, relay, wait := cp.longerWaitSlotLocked(slot, displaced, displacedWait); i >= 0 {
			cp.placeLocked(i, *displaced)
			relocatedTo = i
			outwaited = seedSibling{slot: i, replaced: true, gaveWay: relay, wait: wait}
		}
	}
	// Cookie mode: the seed's credential on every other relay VK named with it
	// that nobody dials — behind the dedup passes and the relocation above, so
	// that whatever they left in place is found there (seedsiblings.go).
	siblings := cp.seedSiblingsLocked(creds)
	cp.mu.Unlock()
	if creds != nil {
		if exp, ok := parseCredExpiry(creds.Username); ok {
			log.Printf("credpool: seeded slot %d with externally-provided creds (addr=%s, expires in %s)",
				slot, addr, time.Until(exp).Round(time.Second))
		} else {
			log.Printf("credpool: seeded slot %d with externally-provided creds (addr=%s, malformed username — will refetch on first use)", slot, addr)
		}
		if duplicates > 0 {
			log.Printf("credpool: cleared %d duplicate slot(s) holding the same cred set as slot %d (disk-load + app-seed convergence)",
				duplicates, slot)
		}
		if relayTwins > 0 {
			log.Printf("credpool: cleared %d slot(s) holding the seed's relay %s under another identity (cookie mode: one quota per relay)",
				relayTwins, addr)
		}
		if now := time.Now(); seedWait.After(now) {
			// What is said of the last use comes from the record the wait comes
			// from — the relay's clock in cookie mode, the credential's own
			// history otherwise (that map is empty there: «2562047h ago»).
			switch left := seedWait.Sub(now).Round(time.Second); {
			case seedUsed.IsZero():
				log.Printf("credpool: seeded slot %d is pending — usable in %s", slot, left)
			case cp.mode == credCacheModeCookie:
				log.Printf("credpool: seeded slot %d is pending — its relay was used %s ago (the relay's clock) — usable in %s",
					slot, now.Sub(seedUsed).Round(time.Second), left)
			default:
				log.Printf("credpool: seeded slot %d is pending — its credential was last used %s ago — usable in %s",
					slot, now.Sub(seedUsed).Round(time.Second), left)
			}
		}
		if relocatedTo >= 0 {
			log.Printf("credpool: relocated pre-seed pending cred from slot %d to slot %d (will become usable when its saturation cooldown expires)",
				slot, relocatedTo)
		}
		if outwaited.replaced {
			log.Printf("credpool: slot %d: the credential %s on relay %s gives way to the one the seed displaced from slot %d, %s from usable (a full pool loses the longest wait)",
				outwaited.slot, waitSaid(outwaited.wait), outwaited.gaveWay, slot, displacedWait.Round(time.Second))
		}
		if relocatedTo < 0 && displaced != nil {
			log.Printf("credpool: pre-seed pending cred at slot %d had no empty slot to relocate to, dropped",
				slot)
		}
	}
	if creds != nil && slot >= 0 && slot < len(cp.authErrors) {
		// Fresh cred lands in this slot — reset the auth-error tally so
		// subsequent kill snapshots reflect only this cred's history.
		cp.authErrors[slot].Store(0)
	}
	cp.seedSiblingsPlaced(siblings)
	cp.saveToDisk()
	// Wake any conn parked in "no slot available" backoff: a fresh seed
	// just placed a usable cred into the pool. Also covers the dedup-
	// relocate paths above — even if creds==nil (no-op seed), other
	// goroutines may benefit from a re-check.
	cp.broadcastSlotAvailable()
}

// recordAuthError increments the per-slot auth-error counter. Called from
// turnLogger.maybeFlagAuthError when pion logs a 401/403 from VK on this
// slot's allocation. Safe with slot==-1 (no-op).
func (cp *credPool) recordAuthError(slot int) {
	if slot < 0 || slot >= len(cp.authErrors) {
		return
	}
	cp.authErrors[slot].Add(1)
}

// clearAuthErrors: a fresh credential has landed in slot — the tally is that
// credential's own from here.
func (cp *credPool) clearAuthErrors(slot int) {
	if slot >= 0 && slot < len(cp.authErrors) {
		cp.authErrors[slot].Store(0)
	}
}

// authErrorCount returns the current accumulated auth-error count for the
// slot since it was last refilled. -1 for invalid slot.
func (cp *credPool) authErrorCount(slot int) int64 {
	if slot < 0 || slot >= len(cp.authErrors) {
		return -1
	}
	return cp.authErrors[slot].Load()
}

// coldStartTargetFor is the cold-start target for numConns connections on a
// pool of size slots: ceil(numConns/connsPerSlot), never below 1 and never
// above the pool (a cookie pool of one link has two slots whatever N is).
func coldStartTargetFor(numConns, size int) int {
	target := (numConns + connsPerSlot - 1) / connsPerSlot
	if target < 1 {
		target = 1
	}
	if size >= 1 && target > size {
		target = size
	}
	return target
}

// setColdStartTarget fixes the pool's cold-start target from the connection
// count. Called once, before any goroutine uses the pool.
func (cp *credPool) setColdStartTarget(numConns int) {
	cp.mu.Lock()
	cp.coldStartTarget = coldStartTargetFor(numConns, cp.size)
	cp.mu.Unlock()
}

// coldStartTargetValue is the target the grower and get() share.
func (cp *credPool) coldStartTargetValue() int {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return cp.coldStartTarget
}

func newCredPool(ctx context.Context, size int, cooldown time.Duration, cachePath string, fetch func(bool, int) (string, *TURNCreds, error), opts ...credPoolOption) *credPool {
	if size < 1 {
		size = 1
	}
	if cooldown <= 0 {
		cooldown = 2 * time.Minute
	}
	cp := &credPool{
		ctx:       ctx,
		size:      size,
		cooldown:  cooldown,
		cachePath: cachePath,
		fetch:     fetch,
		mode:      credCacheModeNow(),
		// Pre-size to `size` so later code (loadFromDisk, seedSlot,
		// the relocation loop in seedSlot, etc.) always sees the full
		// slot array with empty zero-entries in unused positions
		// rather than a truncated slice that hides real slots. Earlier
		// code grew the slice lazily with `for len(cp.pool) <= slot
		// { append... }`; that worked when callers always referenced
		// every slot eventually, but the seedSlot relocation loop had
		// no way to find an empty target slot if loadFromDisk only
		// populated slot 0 (cp.pool had len 1, so the loop saw only
		// the seed-target slot itself). Pre-sizing fixes that.
		pool:       make([]credPoolEntry, size),
		authErrors: make([]atomic.Int64, size),
		// Initial channel for the slot-available broadcast. Replaced
		// (and the old one closed) every time the pool changes in a
		// way that may unblock a parked conn — see broadcastSlotAvailable.
		slotAvailableCh: make(chan struct{}),
		// The pre-2026-09-08 inverse, right for the anonymous sizing
		// (size = ceil(N·2/5) ⇒ ceil(size/4) = ceil(N/10)) and for pools
		// built without a connection count (tests); production callers
		// overwrite it through setColdStartTarget.
		coldStartTarget: (size + 3) / 4,
		health:          newRelayHealth(),
		cursor:          map[int]int{},
		relayMiss:       map[int]relayMiss{},
		relayUsedAt:     map[string]time.Time{},
		born:            time.Now(),

		peerHandshakes: map[int]peerHandshake{},
		peerFailures:   map[string]handshakeObservation{},
	}
	cp.health.heardOn = cp.heardOnRelayLocked // the relay's voice on the sessions it carries — asked under cp.mu, as everything of the health is
	for _, o := range opts {
		o(cp) // before the file is read
	}
	if cachePath != "" {
		cp.loadFromDisk()
		// Periodic-save goroutine keeps lastUsedAt fresh on disk so a
		// kill-mid-session leaves the file reflecting current activity.
		// See credPeriodicSaveInterval comment.
		cp.saverDone = make(chan struct{})
		go cp.runPeriodicSave(ctx)
	}
	relayLeg := "udp"
	if cp.controlTCP {
		relayLeg = "tcp"
	}
	log.Printf("credpool: initialized with %d slots (expiry-buffer=%s, cooldown=%s, relay-leg=%s, cache=%q)", size, credExpiryBuffer, cp.cooldown, relayLeg, cachePath)
	return cp
}

// runPeriodicSave wakes every credPeriodicSaveInterval and re-snapshots
// the pool to disk. The snapshot stamps LastUsedAt = now for every
// currently-active slot so the on-disk view stays within ~1 minute of
// "what slots were last holding live VK allocations" even when no fetch
// or invalidate event fires (steady-state). Exits when ctx is cancelled.
func (cp *credPool) runPeriodicSave(ctx context.Context) {
	ticker := time.NewTicker(credPeriodicSaveInterval)
	defer ticker.Stop()
	defer close(cp.saverDone)
	for {
		select {
		case <-ticker.C:
			// Surface silent fresh→not-fresh transitions BEFORE saving.
			// Brief locked block; saveToDisk takes its own locks so we
			// release cp.mu first to avoid nesting.
			cp.mu.Lock()
			cp.logFreshTransitionsLocked()
			cp.mu.Unlock()
			cp.saveToDisk()
		case <-ctx.Done():
			// Final save on shutdown so any in-memory lastUsedAt
			// updates from release() since the last tick make it
			// to disk before the goroutine exits.
			cp.saveToDisk()
			return
		}
	}
}

// loadFromDisk populates the pool from cachePath (JSON written by a prior
// process). Skips entries whose username-encoded expiry has elapsed
// (with credExpiryBuffer margin), entries whose slot index exceeds the
// current pool size (handles users shrinking NumConns between launches —
// what the file knew of those is kept aside for the seed: cp.beyond),
// and the whole file on parse error or version mismatch — the pool just
// stays empty in those cases and the normal fetch path takes over.
//
// Called once from newCredPool before the proxy starts handing out conns,
// so no other goroutine is touching cp.pool yet — but we still take cp.mu
// for clarity and to satisfy isFreshLocked's lock-held precondition.
func (cp *credPool) loadFromDisk() {
	data, err := os.ReadFile(cp.cachePath)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("credpool: load: read %s: %v", cp.cachePath, err)
		}
		return
	}
	var f credCacheFile
	if err := json.Unmarshal(data, &f); err != nil {
		log.Printf("credpool: load: corrupt JSON in %s: %v — ignoring file", cp.cachePath, err)
		return
	}
	if f.Version != credCacheVersion {
		log.Printf("credpool: load: version %d != expected %d — ignoring file", f.Version, credCacheVersion)
		return
	}
	fileMode := f.Mode
	if fileMode == "" {
		fileMode = credCacheModeAnon // from before the field existed
	}
	if fileMode != cp.mode {
		log.Printf("credpool: load: the cache holds %s identities and this pool mints %s — ignoring file (it is rewritten at the next save)", fileMode, cp.mode)
		return
	}

	cp.mu.Lock()
	defer cp.mu.Unlock()

	now := time.Now()
	loaded, skipped := 0, 0
	cp.fileLegTCP = f.RelayLeg == credCacheLegTCP // before any stamp is read: what a stamp of use holds depends on it (tcphold.go)
	hold := cp.fileStampHoldLocked()
	for _, entry := range f.Creds {
		// A slot this pool does not have: the entry is given none — but it is
		// read like the others, for the seed's sake (cp.beyond, below).
		beyond := entry.Slot < 0 || entry.Slot >= cp.size
		vk := dedupeAddrs(append([]string{entry.Address}, entry.Addresses...))
		creds := &TURNCreds{
			Username:  entry.Username,
			Password:  entry.Password,
			Address:   entry.Address,
			Addresses: vk,
		}
		exp, ok := parseCredExpiry(creds.Username)
		if !ok {
			log.Printf("credpool: load: slot %d malformed username, skipping", entry.Slot)
			skipped++
			continue
		}
		if exp.Sub(now) < credExpiryBuffer {
			log.Printf("credpool: load: slot %d expired or expiring within %s, skipping (expires in %s)",
				entry.Slot, credExpiryBuffer, time.Until(exp).Round(time.Second))
			skipped++
			continue
		}
		// Per-slot saturation. lastUsedAt == 0 means the slot was
		// filled but no conn ever took it (background-grower reserve
		// case) — VK has no allocations on this cred, immediately
		// usable. Otherwise compute when VK's lingering allocations
		// will have expired (lastUsedAt + credSaturationCooldown);
		// while now < availableAt the slot is loaded but PENDING,
		// not handed out to conns yet. This avoids the 486 cascade
		// (using cred while VK still has live allocations on it) WHILE
		// preserving a usable cred we'd otherwise discard — VK's PoW
		// fetch path takes 10-30+ min on hostile days, far longer than
		// the 10-min cooldown.
		// The clock per relay (used_on) when the file has it; else the one
		// last_used_at as every relay's (the entry's own history).
		// 🚫 The entry's OWN history (lastUsed, availableAt — every relay's)
		// comes from "*" or from a file from before used_on ALONE; the latest
		// moment over every record (said) is for the log line and nothing
		// else — written onto the entry it was saved back as "*" at the next
		// save, and a relay never used was quarantined on the own relay's
		// history (the user's review of 462).
		var lastUsed, availableAt, said time.Time
		on := map[string]*relayHist{}
		star := false
		for relay, unix := range entry.UsedOn {
			if relay == "" || unix <= 0 {
				continue
			}
			h := &relayHist{lastUsedAt: time.Unix(unix, 0)}
			h.assumedUntil = cp.fileWindowLocked(h.lastUsedAt)
			if ready := h.lastUsedAt.Add(hold); now.Before(ready) {
				h.availableAt = ready
			}
			if h.lastUsedAt.After(said) {
				said = h.lastUsedAt
			}
			if relay == "*" { // the history whose relay is not known: the entry's own, every relay's
				star = true
				lastUsed, availableAt = h.lastUsedAt, h.availableAt
				continue
			}
			on[relay] = h
		}
		if len(on) == 0 && !star && entry.LastUsedAt > 0 {
			lastUsed = time.Unix(entry.LastUsedAt, 0)
			ready := lastUsed.Add(hold)
			if now.Before(ready) {
				availableAt = ready
			}
		}
		if lastUsed.After(said) {
			said = lastUsed
		}
		// Cookie mode: the quota history is the RELAY's (relayUsedAt, fed
		// below from the file), never a slot's — the entry starts with none,
		// so a slot the list re-points dials its new relay with neither a
		// clock nor a mark of the old one's (the user's reviews of 450 and
		// 459's run 6).
		lastUsedSaid := said
		if cp.mode == credCacheModeCookie {
			lastUsed, availableAt, on = time.Time{}, time.Time{}, nil
		}
		// Until when a 486 on these seats is "not let go yet"; what a start may
		// ASK about them is made where a relay is dialled (askStateLocked;
		// cookie mode: below, of the relays' stamps).
		assumed := cp.fileWindowLocked(lastUsed)
		if beyond {
			// The app's seed may be this very credential — it reads the whole
			// file, and with slots 0–3 on their clocks its first free entry
			// was slot 4 of a pool that now has four. Left out here, the seed
			// was placed bare: one relay of the two VK named (nothing to fail
			// over to) and no last use (the user's review of 0d8063b).
			// What the file this pool writes says of its leg is asked of the
			// entries IN the pool (carriesAnotherLegsStampLocked): an entry
			// kept here is none of them until a seed takes its history.
			cp.beyond = append(cp.beyond, credPoolEntry{
				creds:     &TURNCreds{Username: creds.Username, Address: creds.Address, Addresses: creds.Addresses},
				relayHist: relayHist{lastUsedAt: lastUsed, availableAt: availableAt, assumedUntil: assumed},
				on:        on,
			})
			skipped++
			continue
		}
		for len(cp.pool) <= entry.Slot {
			cp.pool = append(cp.pool, credPoolEntry{})
		}
		// Cookie mode: two slots on one relay are one quota — the fresher
		// credential stays, the other is skipped (2026-10-20, the user's
		// run 8: two slots on each of two relays; run 9: 486 on the second).
		// Cookie mode: two slots on one relay are one quota — the fresher
		// credential stays, the other is skipped (2026-10-20, the user's
		// run 8: two slots on each of two relays; run 9: 486 on the second).
		// Neither one's history is lost: the relay's clock is fed from EVERY
		// entry of the file below, kept or not.
		if twin := cp.cookieRelayTwinLocked(entry.Slot, creds); twin >= 0 {
			if texp, _ := parseCredExpiry(cp.pool[twin].creds.Username); !exp.After(texp) {
				log.Printf("credpool: load: slot %d holds the same relay %s as slot %d (cookie mode: one quota) — the older skipped",
					entry.Slot, entry.Address, twin)
				skipped++
				continue
			}
			log.Printf("credpool: load: slot %d holds the same relay %s as slot %d (cookie mode: one quota) — the older slot %d dropped",
				entry.Slot, entry.Address, twin, twin)
			cp.pool[twin] = credPoolEntry{}
			loaded--
			skipped++
		}
		cp.placeLocked(entry.Slot, credPoolEntry{
			addr:      entry.Address,
			addrs:     cp.candidatesForSlot(entry.Slot, creds),
			creds:     creds,
			ts:        now,
			active:    cp.outstandingLocked(entry.Slot, creds), // the record's count — see credPool.holders
			relayHist: relayHist{lastUsedAt: lastUsed, availableAt: availableAt, assumedUntil: assumed},
			on:        on,
		})
		loaded++
		until := cp.clockLocked(entry.Slot, cp.dialNowLocked(entry.Slot))
		switch {
		case lastUsedSaid.IsZero():
			log.Printf("credpool: load: slot %d ready (addr=%s, expires in %s, never used in last session)",
				entry.Slot, entry.Address, time.Until(exp).Round(time.Second))
		case until.IsZero():
			log.Printf("credpool: load: slot %d ready (addr=%s, expires in %s, last used %s ago — outside saturation window)",
				entry.Slot, entry.Address, time.Until(exp).Round(time.Second),
				now.Sub(lastUsedSaid).Round(time.Second))
		default:
			log.Printf("credpool: load: slot %d pending (addr=%s, expires in %s, last used %s ago — usable in %s once VK allocations expire)",
				entry.Slot, entry.Address, time.Until(exp).Round(time.Second),
				now.Sub(lastUsedSaid).Round(time.Second),
				until.Sub(now).Round(time.Second))
		}
	}
	// Cookie mode: the relays' quota clocks — from the file's own map and from
	// every entry's lastUsedAt under the relay it was stored with (files from
	// before the map; entries skipped or dropped above included: the seats
	// are the relay's, not the entry's) — then applied to every slot by the
	// relay it dials NOW (the user's review of 450).
	if cp.mode == credCacheModeCookie {
		feed := func(relay string, unix int64) {
			if relay == "" || unix <= 0 {
				return
			}
			at := time.Unix(unix, 0)
			cp.noteFileStampLocked(at)
			cp.openFileAskLocked("", relay, at)
			if at.After(cp.relayUsedAt[relay]) {
				cp.relayUsedAt[relay] = at
			}
		}
		if len(f.RelayUsedAt) > 0 {
			// The new format: the map IS the clock. An entry's stored address
			// is the credential's VK address, not necessarily the relay it
			// dialled (a seed under an override list) — reading its history
			// under that address would quarantine a relay nobody used (the
			// user's review of 451).
			for relay, unix := range f.RelayUsedAt {
				feed(relay, unix)
			}
		} else {
			// A file from before the map: the entries' own history under the
			// address they were stored with is all there is — migrated once;
			// the next save writes the map.
			for _, entry := range f.Creds {
				feed(entry.Address, entry.LastUsedAt)
			}
		}
		// A refusal the file tells of is not a use: it keeps its ten minutes
		// whatever the leg, and no ask overcomes it (tcphold.go). Before the
		// slots ask their relays' clocks below.
		for relay, unix := range f.RelayRefusedAt {
			cp.noteFileRefusalLocked(relay, unix, now)
		}
		for i := range cp.pool {
			if cp.pool[i].creds == nil {
				continue
			}
			before := cp.pool[i].availableAt
			cp.applyRelayQuarantineLocked(i)
			if after := cp.pool[i].availableAt; !after.Equal(before) {
				if after.IsZero() {
					log.Printf("credpool: load: slot %d ready after all — its relay %s was not used within the cooldown (its own history was another relay's)", i, cp.candidatesLocked(i)[0])
				} else {
					log.Printf("credpool: load: slot %d pending — its relay %s was used %s ago by another slot (the relay's clock) — usable in %s",
						i, cp.candidatesLocked(i)[0], now.Sub(cp.relayUsedAt[cp.candidatesLocked(i)[0]]).Round(time.Second), after.Sub(now).Round(time.Second))
				}
			}
		}
	}
	log.Printf("credpool: loaded %d slots from disk (%d skipped); file saved at %s",
		loaded, skipped, time.Unix(f.SavedAt, 0).Format(time.RFC3339))
}

// saveToDisk snapshots the pool's filled slots and writes them to
// cachePath via tmp+rename. Called from any code path that mutates
// pool[].creds: seedSlot (slot 0 from app), tryFill / get's fetch
// branches (background grower and inline fetch), invalidateEntry (after
// a 401/403 drops a slot — the next snapshot just won't include it).
//
// Snapshot is taken under cp.mu (brief), but the actual file write runs
// under saveMu only — we don't want to block credPool callers on disk
// I/O. Two concurrent fetches completing simultaneously will serialize
// here without trampling each other's .tmp file.
func (cp *credPool) saveToDisk() {
	if cp.cachePath == "" {
		return
	}

	now := time.Now()
	cp.mu.Lock()
	f := credCacheFile{
		Version: credCacheVersion,
		SavedAt: now.Unix(),
		Mode:    cp.mode,
		// An empty LIST, never null: a pool with no credential left still has a
		// file worth reading (the relays' clocks and refusals), and the app's
		// decoder takes "creds": null for a broken file — the backup then left
		// the whole cache out, silently.
		Creds: []credCacheEntry{},
	}
	f.RelayLeg = cp.legForFileLocked(now)
	for slot, entry := range cp.pool {
		if entry.creds == nil {
			continue
		}
		// For active slots stamp LastUsedAt as "now" — the slot is
		// holding live VK allocations at this very moment, which is the
		// most recent ground truth we have. release() will update the
		// in-memory lastUsedAt when active drops to 0; until then the
		// in-memory value may be stale (e.g. zero for a slot that was
		// filled by background grower and is currently in active use).
		var lastUsed int64
		if cp.inUseForFileLocked(slot) > 0 { // (an ask of the relay is no use: fileask.go)
			lastUsed = now.Unix()
		} else if !entry.lastUsedAt.IsZero() {
			lastUsed = entry.lastUsedAt.Unix()
		}
		// Per relay (relayhist.go): "now" for a relay with seats out, else
		// the last seat's give-back when within the cooldown; last_used_at
		// stays the latest of them all (the Swift seed reads it).
		var usedOn map[string]int64
		note := func(relay string, at time.Time) {
			if relay == "" || at.IsZero() || now.Sub(at) >= credSaturationCooldown {
				return
			}
			if usedOn == nil {
				usedOn = map[string]int64{}
			}
			if at.Unix() > usedOn[relay] {
				usedOn[relay] = at.Unix()
			}
			if at.Unix() > lastUsed {
				lastUsed = at.Unix()
			}
		}
		for relay, n := range cp.seats[leaseKeyOf(slot, entry.creds)] {
			if n > cp.asksOutLocked(slot, relay) {
				note(relay, now)
			}
		}
		for relay, h := range entry.on {
			note(relay, h.lastUsedAt)
		}
		// The entry's own history (relay not known — a file from before
		// used_on, seats the record could not place): kept under "*", every
		// relay's, so a relay of its own written beside it does not end it.
		note("*", entry.lastUsedAt)
		if cp.unattributedLocked(slot) > 0 {
			note("*", now)
		}
		f.Creds = append(f.Creds, credCacheEntry{
			Slot:       slot,
			Address:    entry.addr,
			Addresses:  entry.creds.Addresses,
			Username:   entry.creds.Username,
			Password:   entry.creds.Password,
			LastUsedAt: lastUsed,
			UsedOn:     usedOn,
		})
	}
	// Cookie mode: the relays' quota clocks — a slot in use holds seats NOW on
	// the relay it dials; clocks older than the cooldown say nothing.
	if cp.mode == credCacheModeCookie {
		cp.noteRelaysInUseLocked(now) // the pool's own clock: only where a seat is held (tcphold.go)
		// The file's stamps are made apart from the pool's clock: every slot
		// with a lease out is "in use now" there, and a refusal that benched a
		// relay is told (relayStampsForFileLocked).
		for relay, at := range cp.relayStampsForFileLocked(now) {
			if now.Sub(at) < credSaturationCooldown {
				if f.RelayUsedAt == nil {
					f.RelayUsedAt = map[string]int64{}
				}
				f.RelayUsedAt[relay] = at.Unix()
			}
		}
		// …and which of them are refusals — told apart for a reader that asks.
		for relay, at := range cp.relayRefusedAt {
			if now.Sub(at) < credSaturationCooldown {
				if f.RelayRefusedAt == nil {
					f.RelayRefusedAt = map[string]int64{}
				}
				f.RelayRefusedAt[relay] = at.Unix()
			}
		}
	}
	cp.mu.Unlock()

	cp.saveMu.Lock()
	defer cp.saveMu.Unlock()

	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		log.Printf("credpool: save: marshal: %v", err)
		return
	}

	tmpPath := cp.cachePath + ".tmp"
	// Best-effort cleanup: remove any tmp file left from a prior crash.
	// Ignore errors — WriteFile below will fail loud if anything's
	// genuinely wrong with the directory.
	_ = os.Remove(tmpPath)
	if err := os.WriteFile(tmpPath, data, 0600); err != nil {
		log.Printf("credpool: save: write %s: %v", tmpPath, err)
		return
	}
	if err := os.Rename(tmpPath, cp.cachePath); err != nil {
		log.Printf("credpool: save: rename %s -> %s: %v", tmpPath, cp.cachePath, err)
		_ = os.Remove(tmpPath)
		return
	}
	// Ensure the directory entry hits the disk too — on iOS App Group
	// containers the parent directory's metadata write isn't always
	// flushed by rename alone. Best-effort, log only.
	if dir, err := os.Open(filepath.Dir(cp.cachePath)); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	log.Printf("credpool: saved %d slots to disk", len(f.Creds))
}

// get returns (addr, creds, credSlot, err) for the given connIdx.
// credSlot identifies which pool slot's creds were ultimately used —
// may equal connIdx (own slot) or some other index (fallback).
// credSlot < 0 iff err != nil.
//
// Semantics, in priority order:
//  1. pool[connIdx] fresh → return it (no VK call).
//  2. Any other pool slot fresh → fallback to round-robin over fresh
//     slots (no VK call). This is the key change: we don't try to fetch
//     into pool[connIdx] when a working cred is already available, so
//     startup is fast and VK is not pressed for multiple captchas.
//  3. No fresh slot, and pool[connIdx] is on cooldown → surface an
//     error so the caller's reconnect loop can back off.
//  4. No fresh slot, no cooldown → inline fetch (releases mu during the
//     VK call). On success, fills pool[connIdx]. On failure, sets
//     cooldown on pool[connIdx] and re-checks for fresh fallback (some
//     other goroutine may have filled one while we were fetching).
// capText spells a slot's cap for a log line.
func capText(capacity int) string {
	if capacity >= unlimitedCap {
		return "∞"
	}
	return fmt.Sprint(capacity)
}

// connsPerSlot is VK's hard quota of simultaneous TURN allocations on
// one cred set. Confirmed empirically: vpn.wifi.19.1.log showed conn
// 0-9 saturating cred 0, with conn 10+ ONLY succeeding on a separate
// cred set fetched into a different pool slot — even after 10+ minutes
// of retries on cred 0. So this is a strict cap, not a refilling
// bucket. The pool tracks per-slot active count and refuses to hand
// out a saturated slot's cred.
const connsPerSlot = 10

// pickAcquireSlotLocked picks the best slot for connIdx to acquire, or
// returns -1 if no slot is usable. Caller must hold cp.mu.
//
// Selection priority:
//  1. ownSlot if fresh + has capacity + not VK-saturated.
//  2. Among other fresh + capacity + non-saturated slots, the one with
//     the highest active count (compact-fill: consolidate conns onto
//     already-in-use slots so each path-change event marks fewer slots).
//  3. If no candidate has active>0 (all idle), the lowest-index idle
//     candidate — same order the prior implementation used.
//
// kind classifies the choice for the caller's log line: "own",
// "compact", or "fresh" (or "" if no slot found).
//
// logSkips=true emits per-slot "skipping (VK-saturated)" log lines for
// slots passed over due to active saturation cooldowns. Pass false on
// the post-fetch retry path to avoid duplicating log lines the initial
// scan already produced.
//
// Compact-fill rationale: MarkInUseSlotsForPathChange (smart-pause)
// marks EVERY slot with active>0 on each PathMonitor event. Spreading
// 30 conns across 7 slots costs 7 marks per event; clustering on the
// optimal 3 costs 3. Compact-fill keeps the spread near the floor of
// ceil(NumConns/connsPerSlot), so the pool survives more back-to-back
// cascades before all-saturated. See open_improvement_compact_fill in
// memory for the empirical context (build 87, 2026-05-14).
// pickForHandOutLocked is the slot choice AND the address the slot is handed
// out on, agreed: pickAcquireSlotLocked judges a slot on one relay (its
// clock, its bench, its quota), and pickAddrLocked then names the address
// with looks of its own at the clock — a reserved alternate's claim
// (peerProbeChoiceLocked) can run out between the two, at its edge or with
// the process frozen in between (the lock does not stop time), and the
// address then falls back to the cursor's relay, which nobody judged: a
// stand, 2026-11-18 — ten seats on the main relay, the alternate free, the
// claim run out between the looks, an eleventh seat on the main relay.
// 🚫 An address that is not the judged one is handed out only if the slot
// can seat the connection ON IT; otherwise the choice is made once more —
// time only goes forward, so the second choice sees what the pick saw.
// ok=false: a slot, and nothing to dial on it (the caller parks).
func (cp *credPool) pickForHandOutLocked(connIdx, ownSlot int, logSkips bool) (slot int, addr, kind string, ok bool) {
	for attempt := 0; attempt < 2; attempt++ {
		var judged string
		slot, judged, kind = cp.pickAcquireSlotLocked(connIdx, ownSlot, logSkips && attempt == 0)
		if slot < 0 {
			return -1, "", "", false
		}
		addr, ok = cp.pickAddrLocked(slot, connIdx)
		if !ok || addr == judged || cp.seatableOnLocked(slot, addr) {
			return slot, addr, kind, ok
		}
	}
	return -1, "", "", false
}

// seatableOnLocked: slot's credential may seat one more connection on relay
// now — its clock there has run out, it is not benched there, and it has
// room there (what pickAcquireSlotLocked's eligible asks of the relay it
// judges a slot on). Caller holds cp.mu.
func (cp *credPool) seatableOnLocked(slot int, relay string) bool {
	return cp.freshOnLocked(slot, relay) && !time.Now().Before(cp.markLocked(slot, relay)) && cp.roomOnLocked(slot, relay)
}

func (cp *credPool) pickAcquireSlotLocked(connIdx, ownSlot int, logSkips bool) (int, string, string) {
	now := time.Now()
	if slot, addr, ok := cp.peerProbeChoiceLocked(connIdx); ok {
		return slot, addr, "peer handshake probe"
	}
	// A due recovery check goes to whoever asks first, ahead of the ordinary
	// choice — except while a bootstrap is under way: there it is the LAST
	// resort, taken only when no slot has anything else for this connection
	// (in cookie mode a slot has ONE relay, so "the slot has another relay"
	// — peerRecoveryChoiceLocked's own rule — does not cover a marked slot
	// beside a healthy one).
	boot := cp.bootstraps > 0
	if !boot {
		if slot, addr, _ := cp.peerRecoveryChoiceLocked(-1); slot >= 0 {
			return slot, addr, "peer recovery probe"
		}
	}

	// Priority 1: ownSlot, unconditionally preferred when usable.
	if cp.isFreshLocked(ownSlot) && !cp.usableLocked(ownSlot) && logSkips {
		if cp.configuredOffLocked(ownSlot) {
			log.Printf("credpool: conn %d skipping slot %d (beyond the TURN override list)", connIdx, ownSlot)
		} else {
			log.Printf("credpool: conn %d skipping slot %d (every relay it names is marked unreachable: %s)",
				connIdx, ownSlot, cp.health.deadList(cp.candidatesLocked(ownSlot)))
		}
	}
	// eligible: the slot's credential may seat THIS connection — on the relay
	// the connection would dial (peekAddrLocked: its cursor's), by that
	// relay's clock, its marks and its quota (relayhist.go). The user's
	// review of 2026-10-31: the cap and the marks were read off the FIRST
	// unmarked candidate while the connection dialled the second.
	eligible := func(i int) (string, bool) {
		if i < 0 || i >= len(cp.pool) || !cp.hasRelayLocked(i) {
			return "", false
		}
		addr := cp.peekAddrLocked(i, connIdx)
		if addr == "" || !cp.freshOnLocked(i, addr) {
			return "", false
		}
		if until := cp.markLocked(i, addr); now.Before(until) {
			if logSkips {
				log.Printf("credpool: conn %d skipping slot %d (VK-saturated for %s more)",
					connIdx, i, until.Sub(now).Round(time.Second))
			}
			return "", false
		}
		if !cp.roomOnLocked(i, addr) {
			return "", false
		}
		if cp.silentRunBarsLocked(connIdx, i, addr) {
			return "", false // every seat this credential has for the connection is on a relay it has just found silent itself: another slot, or a mint (silentRun)
		}
		return addr, true
	}
	// Priority 0: a slot whose relay has no quota (the list's host:port:0 —
	// the user's own relay) takes every connection while it answers, in both
	// modes (2026-10-30, the user's design). "While it answers" is the
	// health's untried — a silent one is not taken FIRST (cookie mode under a
	// fixed list keeps such a slot eligible in its own turn: the list is
	// cycled, not minted around — hasRelayLocked).
	for i := 0; i < cp.size && i < len(cp.pool); i++ {
		if addr, ok := eligible(i); ok && cp.override.unlimited(addr) && len(cp.health.untried([]string{addr})) > 0 {
			return i, addr, "unlimited relay"
		}
	}
	// Priorities 1–3 in TWO rounds: first among the slots whose relay for this
	// connection is UNTRIED (no attempt on it went unanswered on this path
	// since the last answer), then among the rest — a slot whose relay went
	// silent is dialled again only when no untried alternative is left (the
	// user's review of 48ccc45, 2026-11-01: in cookie mode a slot has ONE relay,
	// so conn 0's own slot was the silent own relay's whatever the cursor did,
	// and the bootstrap's first connection — alone until it succeeds — dialled
	// it for ever while the other entry's slot sat untried). In anonymous mode
	// the cursor already steers a connection past a silent candidate; the
	// rounds change nothing there.
	untried := func(addr string) bool { return len(cp.health.untried([]string{addr})) > 0 }
	kindOf := func(slot int) string {
		switch {
		case slot == ownSlot:
			return "own"
		case cp.pool[slot].active > 0:
			return "compact"
		}
		return "fresh"
	}
	// The first round: Priority 1 — ownSlot, preferred when usable; Priority
	// 2/3 — the other slots, max-active first (compact-fill), the lowest-index
	// idle one when every candidate has active=0.
	if addr, ok := eligible(ownSlot); ok && untried(addr) {
		return ownSlot, addr, "own"
	}
	bestSlot := -1
	bestActive := -1
	bestAddr := ""
	for i := 0; i < cp.size; i++ {
		if i == ownSlot {
			continue
		}
		addr, ok := eligible(i)
		if !ok || !untried(addr) {
			continue
		}
		// Strict > keeps the lowest-index slot when active counts tie
		// (iteration order is ascending).
		if cp.pool[i].active > bestActive {
			bestSlot = i
			bestActive = cp.pool[i].active
			bestAddr = addr
		}
	}
	if bestSlot >= 0 {
		return bestSlot, bestAddr, kindOf(bestSlot)
	}
	// The second round: every eligible slot's relay went silent, so none is
	// better than another — and the own slot preferred here dialled the same
	// silent relay for ever while the other had come back (the user's review
	// of ddb1fc1, 2026-11-01: O, O, O under `O:0,B` with both once silent,
	// the bootstrap's only connection). The connection's cursor, moved by
	// every unanswered attempt, walks the eligible slots instead — O, B, O,
	// B — so a relay that answers again is reached, and its answer clears
	// its record (the first round) and marks the other.
	var slots []int
	var addrs []string
	for i := 0; i < cp.size; i++ {
		if addr, ok := eligible(i); ok {
			slots = append(slots, i)
			addrs = append(addrs, addr)
		}
	}
	if len(slots) == 0 {
		if boot {
			if slot, addr, _ := cp.peerRecoveryChoiceLocked(-1); slot >= 0 {
				return slot, addr, "peer recovery probe"
			}
		}
		return -1, "", ""
	}
	i := cp.cursor[connIdx] % len(slots)
	if i < 0 {
		i = -i
	}
	return slots[i], addrs[i], kindOf(slots[i])
}

// ownSlotLocked is the slot connIdx prefers — N connections over ceil(N/10)
// credential sets, ten apiece — bounded by the pool, and addressable. Caller
// holds cp.mu.
func (cp *credPool) ownSlotLocked(connIdx int) int {
	ownSlot := connIdx / connsPerSlot
	if ownSlot < 0 {
		ownSlot = 0
	}
	if ownSlot >= cp.size {
		ownSlot = cp.size - 1
	}
	// Make pool[ownSlot] addressable.
	for len(cp.pool) <= ownSlot {
		cp.pool = append(cp.pool, credPoolEntry{})
	}
	return ownSlot
}

// vacantForMintLocked: a mint may go into slot and REPLACES nothing there that
// a hand-out could still use or wait for — mintTargetLocked's first pass, and
// what the dead-mint pause asks before it holds a hand-out (healthParkLocked).
// Not a slot whose credential is fresh (saturated-fresh: its ten connections
// are bound to it) or waits on a clock (about to be usable by itself), not one
// under a failed mint's pause, not one being minted for — and not a slot the
// configuration gives no relay (beyond a fixed list: its mint is refused as
// «unfilled», and with a connection of that number asking it was the target
// ahead of a vacant slot the list does serve — a review of 6553133).
// Caller holds cp.mu.
func (cp *credPool) vacantForMintLocked(slot int, now time.Time) bool {
	return !cp.configuredOffLocked(slot) && !cp.isFreshLocked(slot) && !cp.pendingLocked(slot) && !now.Before(cp.pool[slot].cooldownUntil) && !cp.pool[slot].fetching
}

// worthMintingLocked: slot stands vacant for a mint, and a mint has something to
// bring there — ONE answer for the choice of a mint's target (mintTargetLocked's
// first pass) and for the dead-mint pause's leave to mint at all
// (healthParkLocked). While that pause runs — VK keeps naming relays the pool
// cannot dial — a vacant slot the minter has nothing for is no target: every
// call asked, every credential good, every relay named another slot's
// (nothingToMintLocked). Its mint would ask every call again.
//
// due: for a slot that stands vacant and is no target NOW, the moment that
// changes by itself — a mark's re-try coming due on a relay the minter knows
// that is free for it (zero: no such moment; and zero with any other answer).
// 🚫 The answer and its moment come out of ONE look at the marks. Asked as two
// questions — «a target?» here, then «from when?» of nothingToMintLocked once
// more — a re-try that came due between the two looks was «not yet» to the
// first and «nothing to wait for» to the second: the hand-out parked with no
// wake armed for the moment that had just passed (a review of decd3c7; two
// readings of a clock are two moments). Caller holds cp.mu.
func (cp *credPool) worthMintingLocked(slot int, now time.Time) (worth bool, due time.Time) {
	if !cp.vacantForMintLocked(slot, now) {
		return false, time.Time{}
	}
	if !cp.health.now().Before(cp.deadMintUntil) {
		return true, time.Time{}
	}
	nothing, due, _ := cp.nothingToMintLocked(slot)
	if !nothing {
		return true, time.Time{}
	}
	return false, due
}

// mintTargetLocked is the slot a mint made for connIdx would go into NOW, -1
// when there is none: handOut's fetch target, and what a waiter that is not
// asking for a hand-out is told (lookForWaiter) — ONE choice for both. Caller
// holds cp.mu.
func (cp *credPool) mintTargetLocked(connIdx, ownSlot int) int {
	// candidatesOrdered enumerates pool slots starting with ownSlot
	// (preference), then the others in index order. Used by Phase 2
	// (fetch-target picking) below. Phase 1's acquire path uses
	// pickAcquireSlotLocked instead — it implements compact-fill,
	// which candidatesOrdered cannot express on its own.
	candidatesOrdered := func() []int {
		out := make([]int, 0, cp.size)
		out = append(out, ownSlot)
		for i := 0; i < cp.size; i++ {
			if i != ownSlot {
				out = append(out, i)
			}
		}
		return out
	}

	now := time.Now()
	// Priority 0, as the hand-out's own: the user's own relay — a fixed entry
	// without a quota — takes every connection while it answers, and so its
	// slot, standing vacant with that relay one to dial now, is the first
	// mint whoever asks (unlimitedReadyLocked). Marked, left unanswered or
	// already filled, it is no target here, and the order below decides.
	if slot := cp.unlimitedReadyLocked(now); slot >= 0 {
		return slot
	}
	target := -1
	// The first slot in the connection's order that is worth a mint — and,
	// while the dead-mint pause runs, a later one for which the minter has a
	// relay a connection can dial NOW, if there is one (readyToMintLocked).
	// 🚫 «Worth» is wider than that: a slot whose relay is due by its mark and
	// still under its quota clock is worth a mint, and the mint asks VK first
	// and lands it to wait. Standing first in the order it was the target
	// with the slot beside it ready — the pool emptied inside the pause, woken
	// at the right moment, the 36th second: a request for nothing, the
	// bootstrap's one early attempt spent, and the relay that could be dialled
	// handed at the 60th (the user's reading of the tables, a day behind
	// 338927e). With none ready the first choice stands: its mint is what may
	// bring another pair from VK.
	prefer := cp.mode == credCacheModeCookie && cp.health.now().Before(cp.deadMintUntil)
	for _, slot := range candidatesOrdered() {
		if worth, _ := cp.worthMintingLocked(slot, now); !worth { // (the moment it would become one is the park's to arm: vacantSlotLocked)
			continue
		}
		if target == -1 {
			target = slot
		}
		if !prefer {
			break
		}
		if ready, _ := cp.readyToMintLocked(slot); ready { // (the moment it would be is the park's to arm: readyVacantLocked)
			target = slot
			break
		}
	}

	if target == -1 {
		// Second pass: a VK-saturated slot that NO connection is bound to
		// any more. The "must not be replaced" above protects the ten conns
		// bound to a saturated cred; with active == 0 there are none — after a
		// path-change restart that is every marked slot, and its allocations
		// are dead at VK anyway. Replacing the cred forgets it on our side
		// only; a fresh mint is a new identity with its own quota. Without
		// this pass a full pool (every slot saturated or pending) has nowhere
		// to mint and thirty connections wait out a 10-minute cooldown. The
		// bench is read on the relay THIS connection would dial (the marks are
		// the relay's): a slot free on a silent relay ahead of the cursor's is
		// no use to it, and judged by that relay it was no target either (the
		// stands, 2026-11-01). 🚫 Not "barred now": what a mint brought under a
		// bar that stood already is the answer to that bar, and the next mint
		// brings no better (mintMayHelpLocked).
		unanswered := cp.unansweredRelaysLocked()
		for _, slot := range candidatesOrdered() {
			if cp.configuredOffLocked(slot) {
				// Switched off by the list: it may still hold a credential,
				// names no relay — «every relay it names is marked» was true of
				// it — and its mint is refused as «unfilled» (a review of
				// b7a5584: four slots filled, then a fixed list of two).
				continue
			}
			if cp.replaceableLocked(slot, func() []string { return []string{cp.peekAddrLocked(slot, connIdx)} }, unanswered, now) {
				target = slot
				break
			}
		}
	}
	return target
}

// poolParkError is get()'s "not now" answer — a path-change pause, the
// cold-start cap, or no slot at all. It carries the slot-available channel
// that was CURRENT under the pool's lock at the moment of the decision, so
// the caller parks on the broadcast it would otherwise have missed: get()
// used to return a plain error after Unlock, runConnection logged the
// session's end and only THEN asked slotAvailableChannel() for a channel —
// a broadcast landing in that gap (a mint finishing, a release, a cooldown
// ending) closed a channel nobody held, and the conn waited out its 2–7 s
// timer or the 30–60 s dormancy for the NEXT one (Sep 7 §71's lost-wakeup
// gap; exposed by the cold-start herd, where the mints land exactly while
// eighteen conns are parking). Its text is unchanged from the old errors —
// the log lines and the tests that read them are as before.
type poolParkError struct {
	msg  string
	wake <-chan struct{}
}

func (e *poolParkError) Error() string { return e.msg }

// mintFailedError is handOut's answer when the mint it made itself failed and
// the pool had no other seat: the mint's own error — reached through Unwrap,
// so what it IS (a captcha, the network's failure, a call that is gone) reads
// as before — and, like a park, the slot-available channel that was CURRENT
// under the pool's lock when the hand-out gave up.
//
// 🚫 The channel is not a courtesy: behind such a hand-out the pool's wake can
// be a millisecond away (another slot's mint pause or relay clock ran out
// during the mint — wakeUnseatedAtNextEnd). A retry that asked the pool for a
// channel AFTER the return got the NEXT one, missed that broadcast and slept
// its 2–7 s or a dormancy of half a minute and more.
type mintFailedError struct {
	err  error
	wake <-chan struct{}
}

func (e *mintFailedError) Error() string { return e.err.Error() }
func (e *mintFailedError) Unwrap() error { return e.err }

// isPoolRefusal reports whether err is the pool's own "no seat" — a park or
// its failed mint — and not something a session met behind a seat.
func isPoolRefusal(err error) bool {
	var park *poolParkError
	var mint *mintFailedError
	return errors.As(err, &park) || errors.As(err, &mint)
}

// 🚨 A hand-out that ends with NO SEAT — whatever park ends it, or the mint's
// own failure — arms the wake for the nearest end of a pending relay clock and
// of a mint pause (wakeUnseatedAtNextEnd) — in ONE place, behind every return,
// and measured from `asked`, the moment taken BEFORE the first readiness
// question: a clock or a pause that runs out while the hand-out is under way
// was running when it was asked, and is announced a millisecond later.
func (cp *credPool) handOut(connIdx int, allowCaptchaBlock bool) (seatAddr string, seatCreds *TURNCreds, seatSlot int, seatHand uint64, parked error) {
	asked := time.Now()
	var runSeen uint64 // the connection's run of silent relays as this ask found it (read under the lock, below)
	defer func() { cp.endSilentRunUnseated(connIdx, runSeen, parked) }()
	defer func() { cp.wakeUnseatedAtNextEnd(connIdx, asked, parked) }()
	// Runs FIRST of the two: a hand-out that ended in a park may be handed a
	// seat a path change benched, as an ask of the relay (pathask.go) — and
	// is then no park.
	defer func() {
		seatAddr, seatCreds, seatSlot, seatHand, parked = cp.askBehindPark(connIdx, seatAddr, seatCreds, seatSlot, seatHand, parked)
	}()
	cp.mu.Lock()
	runSeen = cp.silentRunHandLocked(connIdx)

	// Path-change pause: while pauseAcquireUntil is in the future, refuse
	// new acquires so conn-retry-loops don't grab fresh slots in the gap
	// between iOS's dual PathMonitor events. See pauseAcquireAfterPathEvent
	// constant for the rationale. Conns see this error in their retry
	// loop, back off briefly, and try again after the pause expires.
	if !cp.pauseAcquireUntil.IsZero() && time.Now().Before(cp.pauseAcquireUntil) {
		remaining := time.Until(cp.pauseAcquireUntil).Round(time.Millisecond)
		wake := cp.slotAvailableCh
		cp.mu.Unlock()
		return "", nil, -1, 0, &poolParkError{msg: fmt.Sprintf("credpool: paused for path-change settle, %s remaining", remaining), wake: wake}
	}

	// The peer probe's alternate under an assumed bar (relayhandshake.go): an
	// ask of that relay, AHEAD of the ordinary pick — which would seat this
	// connection once more on the relay whose handshake has just timed out.
	if addr, creds, slot, hand, ok := cp.handOutPeerProbeAskLocked(connIdx, time.Now()); ok {
		cp.mu.Unlock()
		return addr, creds, slot, hand, nil
	}

	// ownSlot is the slot this conn would prefer to live on, by
	// distributing N conns across ceil(N/10) cred sets — slot 0 hosts
	// conn 0-9, slot 1 hosts conn 10-19, etc. This is a preference,
	// not a strict binding: if ownSlot isn't ready (empty, on cooldown,
	// being fetched, or saturated), the conn happily uses any other
	// slot with quota room.
	ownSlot := cp.ownSlotLocked(connIdx)

	// Phase 1: any fresh slot with quota room? Prefer ownSlot; when
	// ownSlot isn't usable, fall back via compact-fill (consolidate
	// onto already-active slots) instead of first-by-index. See
	// pickAcquireSlotLocked for the selection logic + rationale (each
	// path event marks fewer slots when conns cluster).
	if slot, addr, kind, ok := cp.pickForHandOutLocked(connIdx, ownSlot, true); slot >= 0 {
		// The ADDRESS is chosen now, for this connection (credpool_relay.go):
		// the override list's or VK's, the one the pick was judged on — the
		// unmarked candidate at the connection's cursor (or a re-try's claim).
		if !ok { // no address after all (a re-try's claim ran out between the two looks): no seat, a park
			park := cp.relayParkLocked(connIdx, slot)
			cp.mu.Unlock()
			return "", nil, -1, 0, park
		}
		hand := cp.handOutLocked(connIdx, slot, addr) // the seat and the hand-out's stamp, under the lock the hand-out is made under (relaymarkend.go)
		e := cp.pool[slot]
		capacity := cp.capOnLocked(addr)
		seats := cp.seatsOnLocked(slot, addr)
		cp.mu.Unlock()
		var tag string
		switch kind {
		case "own":
			tag = "own slot"
		case "compact":
			tag = "fallback compact-fill"
		case "unlimited relay":
			tag = "the relay without a quota"
		case "peer handshake probe", "peer recovery probe":
			tag = kind
		default: // "fresh"
			tag = "fallback fresh slot"
		}
		log.Printf("credpool: conn %d acquired slot %d (%s, active=%d/%s, age %s) — relay %s",
			connIdx, slot, tag, seats, capText(capacity), time.Since(e.ts).Round(time.Second), addr)
		return addr, e.creds, slot, hand, nil
	}

	// Every fresh credential blocked by its relay marks, and a mint no way out
	// (the override list, or the dead-mint pause): wait (credpool_relay.go).
	if park := cp.healthParkLocked(); park != nil {
		cp.mu.Unlock()
		return "", nil, -1, 0, park
	}

	// The relay-refusal breaker (quotabreaker.go): while the relay refuses
	// fresh identities, a mint is waste — park; the breaker's timer
	// broadcasts at the pause's end. Before the cap, so the park says why.
	if remaining, paused := cp.mintPausedLocked(time.Now()); paused {
		wake := cp.slotAvailableCh
		cp.mu.Unlock()
		return "", nil, -1, 0, &poolParkError{msg: fmt.Sprintf("credpool: minting paused — the relay refuses fresh credentials (486), %s remaining", remaining.Round(time.Second)), wake: wake}
	}

	// Phase 2 cold-start cap: don't let a COLD pool get over-fetched. When the
	// pool starts empty (fresh install, or after a Settings "reset creds") and
	// all NumConns race into get() at once with zero creds, only the first
	// ~ceil(NumConns/connsPerSlot) conns should fetch a cred; the rest must PARK
	// and SHARE those once they land (woken via slotAvailableCh /
	// broadcastSlotAvailable), instead of each grabbing its own empty reserve
	// slot. Without this cap every racing conn fetches into a distinct empty
	// slot → the whole pool is over-provisioned → many creds get allocated at a
	// burst rate → VK 486 "Allocation Quota Reached" → a self-perpetuating
	// saturation cascade that leaves the surplus conns permanently unable to
	// connect (observed 2026-05-30/31 after a reset-creds + forced-legacy test:
	// 30 conns cold-started empty → over-fetched 12 slots → stuck 20/20).
	//
	// "provisioned" = creds we already hold (usable, any saturation state) +
	// creds in flight (fetching). coldStartTarget ≈ ceil(NumConns/connsPerSlot),
	// recovered from the pool size (size = ceil(NumConns*4/10) ⇒ ceil(size/4)).
	// When provisioned already covers the target we have/will-have enough creds
	// to host every conn at quota, so a conn that found no usable slot in
	// Phase 1 parks: a slot opens up (a fetch completes, or a saturated slot's
	// cooldown expires → broadcastSlotAvailable) and the conn shares it via the
	// normal Phase-1 acquire on retry. This aligns conn-driven fetches with the
	// grower's existing cold-start target (growCredPool) — the grower still
	// fills reserve slots beyond the target, but slowly + staggered.
	{
		// Count with the SAME predicate Phase 1 hands slots out by.
		//
		// This used to call countWithUnexpiredCredsLocked (then misleadingly
		// named countWithUnexpiredCredsLocked) and assign it to a local called
		// `usable`. That counts a cred as provisioned when it merely has not
		// EXPIRED — it ignores the per-relay cooldown that Phase 1 checks via
		// entryIsFresh. So a pool whose slots are all cooling down looked fully
		// provisioned, the target was satisfied, nothing fetched, and Phase 1
		// still refused every slot. The conn parked for a cooldown instead of
		// spending three seconds on a fresh cred, and bootstrap retried until
		// it gave up:
		//
		//   credpool: load: slot 0 pending (… usable in 9m57s once VK allocations expire)
		//   credpool: cold-start cap (3 usable+inflight >= 3 target) — parking to share
		//   credpool-grow: bootstrap did not succeed within 2m, grower exiting
		//
		// Fetching here does NOT burn the quota this cap protects: that quota is
		// per (okcdn user-id, relay), and a fresh fetch mints a NEW VK session —
		// a different user-id, unrelated to the relays currently cooling down.
		//
		// No "but the cooldown might be about to end" threshold, deliberately.
		// Across every log where the cap fired (29.07 vpn.10/13/16, 75 parked
		// slots) the SHORTEST remaining cooldown was 105s and the median ~8min;
		// there was no near-expiry case to protect. A threshold would be a
		// guess dressed as caution.
		//
		// The original burst case is untouched: there the slots are empty, so
		// availableAt is zero and both predicates agree.
		// 🚨 COUNT BY THE PREDICATE PHASE 1 HANDS OUT BY — and Phase 1 refuses
		// a VK-saturated slot (see pickAcquireSlotLocked's "skipping slot N
		// (VK-saturated …)"), so a saturated slot is NOT ready. Build 204
		// fixed the cooldown half of this rule; the saturation half bit on
		// 2026-09-06 (build 360, an LTE→Wi-Fi switch): the path-change marking
		// saturated the three in-use slots, this line counted them as "3
		// ready ≥ 3 target — parking", Phase 1 skipped them, and thirty
		// connections parked for 40 s (then 3 min 20 s on the next switch)
		// with an EMPTY slot in the pool. A fresh fetch is a new VK identity
		// with its own quota; the saturated creds' allocations are dead. And
		// since the marks are the RELAY's (2026-10-31) the question is asked
		// for THIS connection, on the relay it would dial: a slot benched on
		// the cursor's relay and free on a silent one ahead of it is not ready
		// to it (the stands, 2026-11-01: counted by the slot's first relay, two
		// such slots held six connections parked for two minutes, nothing
		// minting and the silent relay never marked for want of an answer).
		ready := cp.countAvailableForLocked(connIdx)
		inFlight := 0
		for i := range cp.pool {
			if cp.pool[i].fetching {
				inFlight++
			}
		}
		coldStartTarget := cp.coldStartTarget // ceil(NumConns/connsPerSlot), see the field
		if coldStartTarget < 1 {
			coldStartTarget = 1
		}
		if ready+inFlight >= coldStartTarget {
			wake := cp.slotAvailableCh
			cp.mu.Unlock()
			return "", nil, -1, 0, &poolParkError{msg: fmt.Sprintf("credpool: cold-start cap (%d ready+inflight >= %d target) — parking to share instead of over-fetching", ready+inFlight, coldStartTarget), wake: wake}
		}
	}

	// Phase 2: no usable fresh slot. Pick a fetch target — first
	// candidate that's not fresh AND not pending AND not on cooldown
	// AND not already being fetched. Prefer ownSlot here too. Skipping
	// fresh-saturated slots is critical: replacing the cred there
	// would orphan the 10 conns currently bound to it. Skipping
	// pending slots avoids overwriting a disk-loaded cred that's about
	// to become available on its own — a wasted VK fetch (and likely
	// captcha attempt) for no benefit.
	target := cp.mintTargetLocked(connIdx, ownSlot)
	if target == -1 {
		// Every slot is either saturated with conns still bound, pending, on
		// cooldown, or being fetched by someone else. Return a descriptive
		// error so the caller's reconnect loop knows to back off and try
		// again later.
		wake := cp.slotAvailableCh
		cp.mu.Unlock()
		return "", nil, -1, 0, &poolParkError{msg: "credpool: no slot available (all saturated, cooling down, or fetching)", wake: wake}
	}
	gen := cp.claimForFetchLocked(target)
	cp.mu.Unlock()

	// Inline fetch — runs WITHOUT mu so get() on other slots stays fast.
	fetchStart := time.Now()
	addr, creds, fetchErr := cp.fetch(allowCaptchaBlock, target)

	cp.mu.Lock()
	if fetchErr != nil {
		cp.noteFetchFailedLocked(fetchErr) // VK may have answered in it all the same
	}
	// The slot may have changed hands during the fetch (a Resume reset the
	// pool, invalidateEntry cleared it, a later claim took it): then what
	// sits there is not ours to overwrite or to put on cooldown. A credential
	// we did get goes into an empty slot with our seat on it; with none free
	// this fetch is lost (one VK solve) and the failure path below falls back
	// through the pool as on any failed fetch.
	owns := cp.ownsLocked(target, gen)
	if owns {
		cp.pool[target].fetching = false
	}
	if fetchErr == nil {
		got, why := target, ""
		dialable := true // what landed names a relay a connection can dial (noteMintLocked) — false: the dead-mint pause's business, and no seat on it
		if owns {
			// The entry's count comes from the record of leases still out on
			// this very (slot, credential) — see credPool.holders. For a NEW
			// identity that is 0 and we take the first seat. A credential issued
			// AGAIN into its slot (cookie mode after a Resume's invalidate())
			// starts with its previous holders still seated; with all ten out
			// there is no seat for us either — an eleventh lease on one
			// credential is what earns a 486 — so the credential is kept and we
			// park: those holders' releases announce the room.
			held := cp.outstandingLocked(target, creds)
			cp.placeLocked(target, credPoolEntry{addr: addr, addrs: cp.candidatesForSlot(target, creds), creds: creds, ts: time.Now(), minted: true, active: held, gen: gen})
			cp.noteFetchAnsweredLocked(creds, fetchStart)
			dialable = cp.noteMintLocked(target)
			// The seat is taken below, after the address is picked — and
			// judged against THAT relay's quota and the holders still out on
			// it (roomOnLocked).
		} else {
			cp.noteFetchAnsweredLocked(creds, fetchStart)
			lame := !cp.health.hasCandidate(cp.candidatesForSlot(-1, creds)) // (asked before the placement, as ever)
			if got, why = cp.placeIntoEmptySlotLocked(addr, creds, 0); got >= 0 && lame {
				dialable = cp.noteMintLocked(got)
			}
		}
		if got < 0 {
			// Not kept: fall through to the failure path with an error of our
			// own — it puts no cooldown on a slot that is not ours and looks
			// for a seat in the pool as after any failed fetch (in cookie mode
			// that seat is the refilled slot itself, when it has one free).
			log.Printf("credpool: conn %d: slot %d changed hands during the fetch — fetched cred dropped (%s)", connIdx, target, why)
			fetchErr = fmt.Errorf("credpool: slot %d changed hands during the fetch, fetched cred dropped (%s)", target, why)
		} else {
			// A fresh credential sits in its slot: the tally of auth errors is ITS OWN
			// from here — whatever becomes of this hand-out. 🚫 Cleared exit by exit
			// it was missed at two: the park «nothing to dial» never cleared it, and
			// the seat taken elsewhere (below) came without it (a review of 2269eb0).
			cp.clearAuthErrors(got)
			// The fresh credential sits in its slot now — and the slot has to
			// be READY like any other before a seat is taken: in cookie mode
			// its relay's seats may still be held by leases that ended a
			// minute ago (the relay's clock made it pending at placement; the
			// user's review of 451: handed out with fresh=false, active=1).
			//
			// 🚫 Judged on the address a pick WOULD name (peekAddrLocked), the pick
			// itself — which reserves a marked relay's due re-try for this
			// connection — taken behind the checks, as every other hand-out does
			// (pickAcquireSlotLocked judges on a peek). Picked first, a relay due
			// by its mark and still under its quota clock had its re-try claimed
			// by a connection that then parked: nobody dialled it, the claim ran
			// out, and the re-try was booked as FAILED — the next one two minutes
			// off, with the clock long out by then (traced in a start that was
			// given up: two relays so, the seventh attempt spent on a re-mint).
			//
			// 🚫 And every way this ends WITHOUT a seat on the minted credential is a
			// `park` — taken to ONE place below, which asks the pool once more first.
			var park *poolParkError
			say := func() {} // the park's own line, said only where the connection does park
			dial := ""
			if left := time.Until(cp.pauseAcquireUntil); left > 0 {
				// 🚫 A path change INSIDE the fetch: the pause it began is asked again
				// here, behind the fetch, before any seat — the first gate was passed
				// a second ago, on the network that has since gone. The credential
				// stays where it landed; the pause's own timer wakes the parked at
				// its end. (A seat was handed 0.4 s into a five-second pause: a
				// review of 544efc1 — iOS between two interfaces, OnPathTransition.)
				park = &poolParkError{msg: fmt.Sprintf("credpool: paused for path-change settle, begun inside the mint for slot %d (%s remaining)", got, left.Round(time.Millisecond)), wake: cp.slotAvailableCh}
			} else if !dialable {
				park = &poolParkError{msg: fmt.Sprintf("credpool: the fresh credential in slot %d names only relays marked unreachable — parking", got), wake: cp.slotAvailableCh}
			} else if dial = cp.peekAddrLocked(got, connIdx); dial == "" {
				park = cp.relayParkLocked(connIdx, got)
			} else if until := cp.barredUntilLocked(got, dial); time.Now().Before(until) {
				// (The clock's end is armed below, with every end a hand-out that seats
				// nobody arms — whether this connection parks or is seated elsewhere.)
				wait := time.Until(until).Round(time.Second)
				say = func() {
					log.Printf("credpool: conn %d: the fresh credential in slot %d dials a relay whose seats may still be held — pending, usable in %s — parking", connIdx, got, wait)
				}
				park = &poolParkError{msg: fmt.Sprintf("credpool: slot %d's fresh credential is pending (its relay's seats may still be held) — parking, usable in %s", got, wait), wake: cp.slotAvailableCh}
			} else if !cp.roomOnLocked(got, dial) {
				// A credential issued AGAIN into its slot (cookie mode after a
				// Resume's invalidate()) starts with its previous holders still
				// seated; with every seat on this relay out there is none for us
				// — an eleventh lease on one credential is what earns a 486 — so
				// the credential is kept and we park: those holders' releases
				// announce the room.
				held := cp.seatsOnLocked(got, dial)
				say = func() {
					log.Printf("credpool: conn %d: slot %d's credential was issued again with its %d previous holders still out — kept, no seat until they release", connIdx, got, held)
				}
				park = &poolParkError{msg: fmt.Sprintf("credpool: slot %d's credential was issued again with its %d previous holders still out — parking until they release", got, held), wake: cp.slotAvailableCh}
			} else if picked, ok := cp.pickAddrLocked(got, connIdx); !ok || (picked != dial && !cp.seatableOnLocked(got, picked)) {
				// (The pick names another address than the one judged, and that
				// one has no seat — the looks are a moment apart: parked, as
				// with nothing to dial.)
				park = cp.relayParkLocked(connIdx, got)
			} else {
				dial = picked
			}
			if park != nil {
				// 🚫 …but first the pool once more (seatElsewhereLocked): the mint ran
				// with the lock let go, and a seat that came meanwhile was told to
				// the connections that WAITED — this one was minting. ONE place for
				// every park behind a successful mint: asked before two of them only
				// (the relay under its clock; full), the connection whose mint landed
				// a relay marked meanwhile — or refused the peer inside the mint —
				// still slept its own timer out beside a free seat (a review of
				// 2269eb0). The dead-mint pause such a mint begins stands: it holds
				// mints, not seats.
				// 🚫 And the ends this hand-out would arm had it seated nobody are armed
				// HERE, before the look — a credential has landed, and where the look
				// seats the connection the hand-out's own end arms nothing: seated at
				// once on another slot's last seat, the connection left the one parked
				// before its mint with no wake for the end of the minted relay's clock
				// (30 s by its own timer for 5: a review of 544efc1).
				cp.armNextEndsLocked(connIdx, asked)
				if addr, cr, slot, hand, ok := cp.seatElsewhereLocked(connIdx, ownSlot); ok {
					cp.mu.Unlock()
					cp.saveToDisk()
					log.Printf("credpool: conn %d minted slot %d and is not seated on it (%s) — seated on slot %d meanwhile (%s)", connIdx, got, park.msg, slot, addr)
					return addr, cr, slot, hand, nil
				}
				cp.mu.Unlock()
				cp.saveToDisk()
				say()
				return "", nil, -1, 0, park
			}
			cp.spendSilentRunLocked(connIdx, runSeen) // the credential this very ask minted: where its run of silent relays stood, that was the run's one refusal (credpool_relay.go)
			hand := cp.handOutLocked(connIdx, got, dial)
			filled := cp.countFreshLocked()
			cp.mu.Unlock()
			if got == target {
				log.Printf("credpool: conn %d fetched fresh cred into slot %d (%d/%d slots filled)",
					connIdx, target, filled, cp.size)
			} else {
				log.Printf("credpool: conn %d: slot %d changed hands during the fetch — fresh cred placed into slot %d (%d/%d slots filled)",
					connIdx, target, got, filled, cp.size)
			}
			cp.saveToDisk()
			// Inline fetch placed a fresh cred into a previously empty/
			// stale slot. The current conn took capacity 1/connsPerSlot;
			// the remaining connsPerSlot-1 slots of capacity are open for
			// other parked conns that lost the race for ownSlot.
			cp.broadcastSlotAvailable()
			return dial, creds, got, hand, nil
		}
	}

	// Fetch failed. Set cooldown on the target so we don't hammer it
	// every reconnect. Then check once more for a fresh-and-available
	// slot — background grower may have filled one while we were
	// blocked on VK.
	paused := time.Duration(0)
	if owns {
		paused = cp.beginMintPauseLocked(target, fetchErr) // …and the wake for its end (credpool_relay.go)
	}
	// Compact-fill applies here too: if the grower or another conn
	// filled a slot during our fetch window, prefer the most-active
	// one. logSkips=false because Phase 1's initial scan already
	// emitted any per-slot "VK-saturated" lines for these slots.
	// 🚫 …but not inside the path-change pause — one that began during the fetch
	// included: no seat is handed then (handOut's first gate, asked again behind
	// the fetch). The mint's failure is returned as it is; the pause's own timer
	// wakes whoever waits.
	slot, dial, kind, ok := -1, "", "", false
	if !time.Now().Before(cp.pauseAcquireUntil) {
		slot, dial, kind, ok = cp.pickForHandOutLocked(connIdx, ownSlot, false) // the same choice as every hand-out: the override's, the health's
	}
	if slot >= 0 {
		if !ok {
			park := cp.relayParkLocked(connIdx, slot)
			cp.mu.Unlock()
			return "", nil, -1, 0, park
		}
		hand := cp.handOutLocked(connIdx, slot, dial)
		e := cp.pool[slot]
		cp.mu.Unlock()
		var tag string
		switch kind {
		case "own":
			tag = "own slot"
		case "compact":
			tag = "fallback compact-fill"
		default: // "fresh"
			tag = "fallback fresh slot"
		}
		log.Printf("credpool: conn %d fetch into slot %d failed (%v), falling back to slot %d (%s, active=%d/%d, age %s), cooldown %s — relay %s",
			connIdx, target, fetchErr, slot, tag, e.active, connsPerSlot, time.Since(e.ts).Round(time.Second), paused.Round(time.Second), dial)
		return dial, e.creds, slot, hand, nil
	}
	wake := cp.slotAvailableCh // under the lock, as a park's: the wake armed behind this return may be a millisecond away
	cp.mu.Unlock()
	log.Printf("credpool: conn %d fetch into slot %d failed and no fallback available: %v (cooldown %s)",
		connIdx, target, fetchErr, paused.Round(time.Second))
	return "", nil, -1, 0, &mintFailedError{err: fetchErr, wake: wake}
}

// get hands connIdx an address through handOut, the hand-out's stamp dropped:
// for the callers that run no session on it (the console's and the app's
// probes, the tests). A session takes its address through resolveTURNAddr,
// which keeps the stamp as the session's generation.
func (cp *credPool) get(connIdx int, allowCaptchaBlock bool) (string, *TURNCreds, int, error) {
	addr, creds, slot, _, err := cp.handOut(connIdx, allowCaptchaBlock)
	return addr, creds, slot, err
}

// release decrements the active conn count on slot, signaling that the
// caller is no longer using its cred. Must be paired with a successful
// get() on the same slot. Idempotent for invalid slot indices (e.g. -1
// from a get() that errored out).
//
// When active drops to zero we stamp lastUsedAt with the current time —
// that's the latest moment we can be sure the slot was carrying live
// VK-side allocations. saveToDisk persists this so the next launch can
// decide per-slot whether enough time has passed for those allocations
// to have expired server-side (~10 min lifetime) before reusing the
// cred. See loadFromDisk's per-entry cooldown check.
//
// 🚨 A LEASE NAMES ITS CREDENTIAL, not only its slot (the field run of
// 2026-09-18). The slot may have been refilled since the lease was taken —
// the grower renews a credential ~30 min before it expires with up to ten
// sessions still running on the old one (the relay keeps refreshing an
// existing allocation past the credential's expiry), and invalidate() /
// invalidateEntry empty a slot under its holders. What sits there then is
// ANOTHER identity with its own holders: an old lease's release must not take
// one of THEIR seats (the pool would under-count, seat an eleventh and earn a
// 486), stamp THEIR lastUsedAt or announce room on THEIR slot. So the lease
// comes off the record of what it was taken ON (credPool.holders — it has
// ended whatever the slot holds now), and the entry is touched only while it
// still holds the leased username (holdsLocked, the rule noteAllocated applies
// to the success mark).
//
// 🚨 And when the slot holds the SAME username issued again — cookie mode
// after a Resume's invalidate() — the entry IS this lease's: it was published
// with the record's count (outstandingLocked), so the old holders are still
// seated on it and this release frees a seat that was really taken. By
// username alone, with the count restarted at 0, such a release made ten new
// holders look like nine, announced room and let an eleventh onto the
// credential (the user's review of build 409).
func (cp *credPool) release(slot int, creds *TURNCreds, addr string) {
	if slot < 0 {
		return
	}
	cp.mu.Lock()
	if slot >= cp.size || slot >= len(cp.pool) {
		cp.mu.Unlock()
		return
	}
	// The lease comes off the record of what it was taken on. No such lease
	// out — a stray or doubled release, a nil credential — changes nothing.
	if creds == nil {
		cp.mu.Unlock()
		return
	}
	k := leaseKeyOf(slot, creds)
	switch out := cp.holders[k]; {
	case out == 0:
		cp.mu.Unlock()
		return
	case out == 1:
		delete(cp.holders, k)
	default:
		cp.holders[k] = out - 1
	}
	// ...and off the record BY RELAY: the relay this lease was handed out for.
	// A release that names no relay (or one the record does not know) comes
	// off the one relay the lease can have been on when there is one, else
	// counts against the entry's own history alone.
	if cp.seats[k][addr] == 0 {
		addr = cp.oneRelayWithSeatsLocked(k)
	}
	on := addr != "" && cp.seats[k][addr] > 0
	seatsBefore := cp.seats[k][addr]
	if cp.mode == credCacheModeCookie {
		seatsBefore = cp.seatsOnRelayLocked(addr) // the account's, on whatever credential (relayseats.go)
	}
	if on {
		cp.seats[k][addr]--
		cp.askLeaseEndedLocked(k, addr)
		if cp.seats[k][addr] == 0 {
			delete(cp.seats[k], addr)
		}
		if len(cp.seats[k]) == 0 {
			delete(cp.seats, k)
		}
	}
	held := on && cp.seats[k][addr] == 0 && cp.seatWasHeldLocked(slot, creds, addr) // …the last lease there: were its seats in use (fileask.go)
	now := time.Now()
	holds := cp.holdsLocked(slot, creds)
	if on && cp.mode == credCacheModeCookie {
		cp.relayLeaseEndedLocked(addr, now)
	}
	if !holds {
		roomNow := on && cp.mode == credCacheModeCookie && seatsBefore == cp.capOnLocked(addr) && cp.seatFreedLocked(slot, addr, now)
		refilled := cp.pool[slot].creds != nil
		live := cp.liveLeasesLocked()
		cp.mu.Unlock()
		if roomNow {
			cp.broadcastSlotAvailable()
		}
		if refilled {
			// An emptied slot (a Resume's invalidate) is the ordinary case and
			// stays quiet; a slot holding another identity is the one to see.
			log.Printf("credpool: a release on slot %d names a credential the slot no longer holds — the refilled slot's count is left alone (%d lease(s) still live)", slot, live)
		}
		return
	}
	// Decide whether this release will genuinely open a usable slot for
	// a parked conn. Three conditions must all hold; if any fails the
	// broadcast is a thundering-herd waste because get()'s Phase 1 would
	// skip the slot for the same reason that made the broadcast useless:
	//
	//   1. The relay this seat was on was at its cap before this release.
	//      Otherwise it already had room and conns weren't blocked on it.
	//   2. freshOnLocked — the credential isn't expired/expiring, and the
	//      clock on that relay has run out. Observed in vpn.wifi.5.log:
	//      slot 0's cred crossed the 30m expiry buffer ~4 min after
	//      startup; without this guard, every conn dying on that now-stale
	//      slot would wake 10 parked conns just to have them re-park.
	//   3. Not VK-saturated on that relay — get()'s Phase 1 explicitly
	//      skips a benched relay even when fresh and below cap.
	//
	// …or, with 2 and 3 not holding, an ask of the relay may be handed there
	// (handsOutOnLocked): under a bar that is the one way a seat is given. One
	// that is due LATER has the pool's wake armed for it (seatFreedLocked).
	var slotBecomesUsable bool
	if !on {
		slotBecomesUsable = cp.pool[slot].active == cp.capLocked(slot) &&
			cp.isFreshLocked(slot) &&
			!now.Before(cp.pool[slot].saturatedUntil)
	}
	counted := cp.pool[slot].active > 0
	if held {
		cp.histPtrLocked(slot, addr).lastUsedAt = now // the last seat on this relay given back
	}
	if cp.pool[slot].active > 0 {
		cp.pool[slot].active--
	}
	if on { // behind the count's change: an ask asks for the room
		slotBecomesUsable = seatsBefore == cp.capOnLocked(addr) && cp.seatFreedLocked(slot, addr, now)
	}
	if counted {
		if !on {
			cp.pool[slot].lastUsedAt = now // a seat whose relay is not known: the entry's own history, every relay's
		}
		if cp.pool[slot].active == 0 {
			if cp.configuredOffLocked(slot) {
				// The last seat of a slot whose relay the TURN override list
				// dropped (cookie mode): the slot may take a free entry now.
				cp.rebindOverrideSlotsLocked("the last lease on the dropped relay ended")
				slotBecomesUsable = cp.hasRelayLocked(slot) && cp.seatFreedLocked(slot, cp.dialNowLocked(slot), now)
			}
		}
	}
	// …or the slot has become a mint's TARGET: this was the last lease of a
	// credential the mint's second pass replaces once NOBODY holds it — one
	// with no relay to dial, or under a bench a mint may answer
	// (replaceableLocked) — and that moment is this release. 🚫 Unannounced, a
	// connection parked on «no slot to mint for» came back on its own timer:
	// two to seven seconds, or a dormancy of thirty to sixty. A phone,
	// 2026-12-29 (build 524): twenty sessions on two relays that could no
	// longer reach the server ended one behind another; the first release took
	// the relay off its cap and woke everyone while the slot's other leases
	// were still out, the last one woke nobody, and the pair the minter held
	// was handed two seconds later by the luck of one connection's timer.
	// 🚫 Announced only where a hand-out asked this moment would REACH that
	// pass (lastLeaseOpensMintLocked: the hand-out's own gates): a wake is not
	// free — the bootstrap makes one attempt ahead of its schedule an interval
	// for it, and inside the dead-mint pause, which holds a re-mint, that
	// attempt was refused and gone when the relay beside came due five seconds
	// later (a review of 6accf87: up at the 60th second for the 36th).
	// 🚫 A LOOK: nothing of it is kept (relayHealth.look) — the session ending
	// here still stands in the tables a relay's voice is read from.
	// 🚫 Asked of EVERY relay the credential names, not of the one this lease
	// was on: the pass asks of the relay the connection that asks would dial,
	// and where a credential names several (anonymous mode, a WorkSpace
	// guest) the last lease may end on another relay than the one refused —
	// the waiter whose cursor stood on the refused one slept its own timer
	// out, thirty seconds, with the slot a mint's target for it (a review of
	// f95965c). The price, said: with no waiter's cursor on such a relay the
	// wake brings asks that are refused.
	mintTarget := cp.health.look(func() bool {
		return cp.lastLeaseOpensMintLocked(slot, now)
	})
	cp.mu.Unlock()
	if slotBecomesUsable || mintTarget {
		cp.broadcastSlotAvailable()
	}
}

// outstandingLocked is how many leases are still out on (slot, creds) — what
// an entry's `active` starts from when that credential is published into
// that slot. Caller holds cp.mu.
func (cp *credPool) outstandingLocked(slot int, creds *TURNCreds) int {
	if creds == nil {
		return 0
	}
	return cp.holders[leaseKeyOf(slot, creds)]
}

// seatLocked takes one more seat on the credential slot holds: the entry's
// count and the record move together — the one way a seat is taken. Caller
// holds cp.mu; the slot holds a credential.
func (cp *credPool) seatLocked(slot int, relay string) {
	cp.pool[slot].active++
	if cp.holders == nil {
		cp.holders = make(map[leaseKey]int)
	}
	if cp.seats == nil {
		cp.seats = make(map[leaseKey]map[string]int)
	}
	k := leaseKeyOf(slot, cp.pool[slot].creds)
	cp.holders[k]++
	if cp.seats[k] == nil {
		cp.seats[k] = map[string]int{}
	}
	cp.seats[k][relay]++
}

// liveLeasesLocked is the number of leases still out, on whatever credential.
// Caller holds cp.mu.
func (cp *credPool) liveLeasesLocked() int {
	n := 0
	for _, c := range cp.holders {
		n += c
	}
	return n
}

// holdsLocked reports whether slot still holds the credential a lease named —
// by USERNAME, which identifies a VK cred set (seedSlot's dedup rule). The
// slot NUMBER does not: a refill, invalidate() and invalidateEntry put another
// identity, or none, under the same index. Everything a lease-holder tells the
// pool about ITS credential — a release, a 486, a 401 — goes through this
// check, as the allocation success mark does (noteAllocated). A nil or
// nameless credential names nothing. Caller holds cp.mu.
func (cp *credPool) holdsLocked(slot int, creds *TURNCreds) bool {
	if creds == nil || creds.Username == "" || slot < 0 || slot >= len(cp.pool) {
		return false
	}
	now := cp.pool[slot].creds
	return now != nil && now.Username == creds.Username
}

// markSaturated marks slot as VK-side quota-saturated until time.Now()+
// duration. Phase 1 of get() will skip the slot during this window even
// if it's otherwise fresh — the cred is fine, but VK still has lingering
// allocations from before that prevent us from acquiring new ones.
//
// Called by the proxy's reconnect path when runTURN fails with 486
// Allocation Quota Reached. The duration is typically vkSaturationCooldown
// (3m) — long enough to let most ghost allocations time out server-side,
// short enough to retry well within VK's full ~600s TURN lifetime. If
// we're still hitting 486 after the cooldown, the next failure re-marks.
//
// Schedules a timer that calls broadcastSlotAvailable on expiry so any
// conn currently parked in runConnection's dormancy select wakes up the
// instant the slot recovers, instead of sleeping through the rest of its
// randomised 30s-3min back-off (which observably wasted 5+ min in
// vpn.wifi.2.log on 2026-05-06). Re-arming a still-pending timer Stops
// the old one first; spurious fires from already-replaced entries are
// harmless (broadcastSlotAvailable tolerates them by design).
//
// saturationSnapshot returns (saturatedCount, totalSlots, longestCooldownRemaining).
// Used by bootstrap to log a single clear diagnostic when all retry attempts
// failed because the entire pool is in 486 cooldown — without this, the log
// shows N independent "[conn X] TURN allocate quota error" lines and the
// reader has to manually correlate them. Locks cp.mu briefly.
func (cp *credPool) saturationSnapshot() (saturated, total int, longest time.Duration) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	now := time.Now()
	total = cp.size
	for i := 0; i < cp.size && i < len(cp.pool); i++ {
		relay := cp.dialNowLocked(i)
		until := cp.markLocked(i, relay)
		if cp.refusedSinceFilledLocked(i, relay, now) { // (one placed under a standing bar is pending, not saturated: the bootstrap does not wait minutes for it)
			saturated++
			remaining := until.Sub(now)
			if remaining > longest {
				longest = remaining
			}
		}
	}
	return
}

// Idempotent for invalid slot indices. Returns the chosen cooldown
// duration so the caller can log it; zero return means the slot index
// was invalid and nothing was marked.
//
// Cooldown is adaptive based on slot's current activity and lastUsedAt:
//   - If slot has active>0 right now (conns still holding it), or
//     lastUsedAt is within `activeAllocationsWindow`, VK's quota is
//     genuinely full of our allocations and we wait
//     `vkActiveAllocationsCooldown` (11m, matching VK's ~600s TURN
//     allocation lifetime + safety).
//   - Otherwise the 486 is most likely residual session state from
//     other clients on the same client_id (rare, but possible), and
//     the shorter `vkSaturationCooldown` (3m) suffices.
//
// Note vpn.wifi-lte-wifi.2.log (build 60) revealed the active>0 check
// matters: during a path change, conns die and IMMEDIATELY re-acquire
// the slot before active ever drops to 0. lastUsedAt may never have
// been set since cred fetch (it's only updated on active 10→0
// transitions), so a check based purely on lastUsedAt picked
// "ghost-likely" 3m for slots that genuinely had VK-side allocations
// in flight from milliseconds-ago use.
//
// creds is the credential the refused lease named. A 486 for one the slot no
// longer holds (the slot was refilled or emptied between the lease and the
// relay's answer) says nothing about what sits there now: marking would bench
// a fresh identity for minutes, and the breaker would read the refusal against
// the NEW entry's age and success count — a false "the relay refuses fresh
// credentials". It is counted as a 486 the pool was told of, and dropped.
//
// This is the form for a caller that names no start of the refused Allocate;
// the handler itself is markSaturatedAt.
func (cp *credPool) markSaturated(slot int, creds *TURNCreds, addr string) time.Duration {
	return cp.markSaturatedAt(slot, creds, addr, time.Time{}, 0)
}

// markSaturatedAt is the 486's ONE handler, for a caller that knows when the
// refused Allocate BEGAN (the zero time: it does not) and on which hand-out it
// was made (hand, the hand-out's stamp; 0: it names none) — an ask of the
// relay is answered by its OWN refusal, not by an earlier ask's that comes
// late (pathask.go). A 486 is ordered by its
// request, as an acceptance is (noteAllocatedAt): one whose Allocate began
// before the latest path change is the old network's answer — an Allocate
// outlives its session's end — and says nothing of the seats now. It is
// counted with the 486s the pool was told of, and changes NOTHING: no bench,
// no word to the breaker, no change to an ask of the relay (pathask.go) —
// heard before a new ask's acceptance it barred the lift, heard behind it it
// put the lifted hold back.
//
// 🚫 Judged and handled under ONE hold of cp.mu. Judged in a critical section
// of its own and handled in the next, a path change that came between the two
// made the old 486 the NEW path's — written into the ask that change had just
// made. Every access was under the mutex; nothing but the order was wrong.
func (cp *credPool) markSaturatedAt(slot int, creds *TURNCreds, addr string, start time.Time, hand uint64) time.Duration {
	if slot < 0 {
		return 0
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if slot >= cp.size || slot >= len(cp.pool) {
		return 0
	}
	if !start.IsZero() && start.Before(cp.health.pathChangedAt) {
		cp.noteStaleQuotaRefusalLocked()
		log.Printf("credpool: 486 on slot %d for an Allocate that began %s before the last path change — the old network's answer: counted, nothing marked",
			slot, cp.health.pathChangedAt.Sub(start).Round(10*time.Millisecond))
		return 0
	}
	// The 486 is the RELAY's — the credential's seats there, its clock there
	// (relayhist.go): a refusal names no relay only from a caller that does
	// not know it, and is then read against the entry's own history.
	if addr == "" && creds != nil {
		addr = cp.oneRelayWithSeatsLocked(leaseKeyOf(slot, creds)) // a caller that does not know: where the seats are
	}
	// A credential renewed while the relay's answer was on its way: in cookie mode
	// the account's seats all the same (relayseats.go).
	holds := cp.holdsLocked(slot, creds)
	if !holds && !cp.accountsRefusalLocked(creds, addr) {
		cp.noteStaleQuotaRefusalLocked()
		log.Printf("credpool: a 486 on slot %d names a credential the slot no longer holds — nothing is marked and the breaker's freshness test does not see it (the slot was refilled or emptied since that lease)", slot)
		return 0
	}

	// A 486 right behind a seat this side gave back on this very credential
	// is the relay's second — it keeps a deallocated seat on the quota for one
	// second more — and not saturation: nothing is marked, the breaker's
	// freshness test does not see it, a zero cooldown tells the caller so
	// (seatcool.go).
	if over, ok := cp.relaysSecondLocked(slot, creds, addr, time.Now()); ok {
		cp.noteRelaysSecondLocked(slot, over, time.Now())
		cp.pathAskClaimEndsLocked(slot, creds, addr, over, hand) // if that was an ask of the relay (pathask.go): it is over, and its point is not spent
		cp.peerProbeTurnBackLocked(hand)                         // …and if it was the peer probe's turn on its alternate, the turn is given back (relayhandshake.go)
		return 0
	}

	entry := cp.pool[slot]
	// A 486 on seats a path change ended, inside that change's window over a
	// TCP relay leg, is the relay not having let them go yet — not saturation:
	// a short bench, and the breaker's freshness test does not see it
	// (tcphold.go).
	if now := time.Now(); cp.notLetGoYetLocked(slot, addr, now) {
		cp.peerProbeTurnBackLocked(hand) // the peer probe's turn, if this was it, is given back: the relay's reach to the peer was not tried (relayhandshake.go)
		return cp.noteNotLetGoLocked(slot, creds, addr, now, hand)
	}
	lastUsedAt := cp.lastUseOnLocked(slot, addr)
	active := entry.active
	if !holds {
		active = cp.seatsOnRelayLocked(addr) // the account's, whatever the slot holds by now
	} else if addr != "" {
		active = cp.seatsOnLocked(slot, addr)
	}
	// The relay-refusal breaker hears of every 486 here, native and csqtt
	// alike, before the slot's own cooldown is chosen — quotabreaker.go.
	if holds {
		cp.noteQuotaRefusalLocked(slot, time.Now())
	} else {
		cp.quota.refusals++ // …of the credential before: no evidence of the one that sits there now
	}
	age := time.Since(lastUsedAt)
	hasRecentLastUsed := !lastUsedAt.IsZero() && age < activeAllocationsWindow

	cooldown := vkSaturationCooldown
	reason := "ghost-likely (no active conns and lastUsedAt not in active window)"
	if active > 0 {
		cooldown = vkActiveAllocationsCooldown
		reason = fmt.Sprintf("active-now (active=%d/%d, conns still hold slot)", active, cp.capOnLocked(addr))
	} else if hasRecentLastUsed {
		cooldown = vkActiveAllocationsCooldown
		reason = fmt.Sprintf("active-recent (lastUsedAt %s ago)", age.Round(time.Second))
	}

	cp.benchSeatsLocked(slot, creds, addr, cooldown, reason)
	cp.noteRelayRefusedLocked(slot, addr, time.Now(), cooldown) // cookie mode over TCP: the cooldown is the relay's too (tcphold.go)
	cp.noteQuotaCooldownLocked(slot, creds, addr, time.Now().Add(cooldown)) // and no ask of the relay overcomes it: kept apart from the mark (pathask.go)
	return cooldown
}

// benchSeatsLocked: a 486 benches creds' seats on relay for cooldown — on the
// entry that holds creds (applySaturationLocked). In cookie mode the slot may
// hold another credential by now, or none: the relay's own bar is all there is
// then (relayBarLocked — noted by the caller beside this), and its end, which
// has no timer, is announced by the pool's wake. Caller holds cp.mu.
func (cp *credPool) benchSeatsLocked(slot int, creds *TURNCreds, relay string, cooldown time.Duration, reason string) {
	if cp.holdsLocked(slot, creds) {
		cp.applySaturationLocked(slot, relay, cooldown, reason)
		return
	}
	log.Printf("credpool: relay %s barred for %s — %s (a 486 on a credential slot %d no longer holds: the account's seats there, whichever slot serves it)",
		relay, cooldown.Round(time.Second), reason, slot)
	cp.armHealthWakeLocked(time.Now().Add(cooldown))
}

// applySaturationLocked is the inner state-mutation step shared by
// markSaturated (which computes a fixed cooldown from current slot
// state — 11m active or 3m ghost) and MarkInUseSlotsForPathChange
// (which computes a precise per-slot cooldown based on lastUsedAt +
// VK allocation lifetime). Caller MUST hold cp.mu.
func (cp *credPool) applySaturationLocked(slot int, relay string, cooldown time.Duration, reason string) {
	if relay != "" {
		log.Printf("credpool: slot %d marked VK-saturated for %s — %s (on %s)",
			slot, cooldown.Round(time.Second), reason, relay)
	} else {
		log.Printf("credpool: slot %d marked VK-saturated for %s — %s",
			slot, cooldown.Round(time.Second), reason)
	}
	h := cp.histPtrLocked(slot, relay)
	if h.saturationTimer != nil {
		h.saturationTimer.Stop()
	}
	h.saturatedUntil = time.Now().Add(cooldown)
	h.saturationTimer = time.AfterFunc(cooldown, cp.broadcastSlotAvailable)
}

// MarkInUseSlotsForPathChange is called from Swift's NWPathMonitor on every
// real (deduped) network-path transition. For each pool slot that VK
// almost-certainly still holds allocations for (active>0 OR lastUsedAt
// within activeAllocationsWindow), mark it saturated proactively — same
// effect as if a conn had just hit 486 on the slot, but without the wasted
// allocate attempt + retry burst.
//
// Why this helps: without this, after a path change we typically see
// ~3 conns hit 486 in series on each in-use slot (slot 0 → 486 → mark,
// slot 1 → 486 → mark, slot 2 → 486 → mark) over ~0.5-1 seconds before
// credPool routing realises which slots are dead. With pre-emptive
// marking, conn 0 immediately sees slots 0/1/2 saturated and goes to
// fresh reserve slots (3/4/5/...) — no 486 burst, no log spam, no
// CPU/network churn.
//
// Slots with active=0 AND lastUsedAt > 10m ago (or never used) are NOT
// marked — they're either ghost-likely-expired or fresh-never-used, and
// in both cases VK has no allocations against them. Marking them would
// waste 11 minutes of an otherwise-fine slot.
//
// Why the lifetime is the window: at a path change the dying sessions'
// deallocates leave through the interface that has just gone — they do not
// reach the relay, and an allocation that was not given back holds its seat
// until it expires (600 s). So lastUsedAt + 600 s predicts when such a slot
// is safe to reuse. 🚫 Not because the relay ignores a deallocate: one that
// REACHES it frees the seat — one second later (measured 2026-09-21,
// seatcool.go; the 486s that build 69's wgForceReconnect test drew 0.4–0.8 s
// behind its Refresh(0) were that second).
//
// That is the UDP relay leg. Over TCP the relay's own TCP finds the
// connections gone — within about two minutes at the longest, measured —
// and the seats with them: the hold is tcpLostPathHold there, and a 486
// inside the window it opens is read as "not let go yet" (tcphold.go).
func (cp *credPool) MarkInUseSlotsForPathChange() {
	cp.mu.Lock()
	cp.pathChangedHealthLocked() // the relay marks were about the old network (credpool_relay.go)
	cp.mu.Unlock()
	const vkAllocLifetime = 600 * time.Second
	// Safety buffer: clock skew + jitter in VK's quota-release task.
	// If a slot becomes usable a few seconds before this expires the
	// cost is just one wasted allocate attempt that hits 486 and
	// re-marks via the existing path — bounded harm.
	const safetyBuffer = 30 * time.Second
	// Minimum age of lastUsedAt for "active-recent" classification to
	// fire. Below this threshold the slot was just-released by a conn
	// that briefly touched it during the current path-cascade — kernel
	// error killed the socket within ~ms of acquire, so no TURN
	// allocate could have completed (round-trip ~50-200ms minimum,
	// plus VK processing). Without this guard, MarkInUseSlotsForPathChange
	// fires AFTER the conn-retry-loop has already done acquire→release
	// cycles on previously-active slots, marking them all active-recent
	// even though no real VK quota was committed.
	//
	// Observed in vpn.wifi.1.log on 2026-05-11 09:05:51: WiFi→LTE
	// transition fired 3 active-now markings (legitimate) PLUS 3
	// active-recent markings on slots whose lastUsedAt was 0s ago
	// (just-released by reconnect-cycle). Result: pool dropped 12→6
	// fresh instead of expected 12→9. Build 76 fix.
	const minRealUseAge = 2 * time.Second

	cp.mu.Lock()
	defer cp.mu.Unlock()

	now := time.Now()
	// Track which slots got marked so the summary log line below can list
	// them explicitly. Defense in depth against losing a per-slot log line:
	// the per-slot lines emitted by applySaturationLocked carry full detail
	// (cooldown, active count, reason) and are normally what we read; the
	// list in the summary line is a backup so even if one per-slot line is
	// missing from the log for any reason, we can still tell which slots
	// were touched. Observed wifi-lte-wifi.1.log 2026-05-14 19:44:43:
	// `marked 3 in-use slots` summary count but only 2 per-slot lines (slot
	// 4's line missing). The actual slot 4 was demonstrably marked
	// (subsequent "skipping slot 4 (VK-saturated)" lines confirm) — only
	// the marking log itself was lost.
	markedSlots := make([]int, 0, cp.size)
	// live: sessions run on this pool's credentials right now — this event has
	// something to protect and counts for cascade detection. 🚨 Read from the
	// record of leases still out (credPool.holders), not from the entries: a
	// slot the grower refilled under its sessions starts its `active` at the NEW
	// identity's count, 0, and an entry-by-entry reading answered
	// "nothing live" with forty sessions up, leaving the cascade detector
	// unarmed (the field run of 2026-09-18). The per-slot marking below still
	// reads the entry's own `active`, and rightly: a refilled slot holds a new
	// identity with no allocation at the relay — nothing there to bench.
	live := len(cp.holders) > 0
	// given: the seats on which the relay has accepted an Allocate since the
	// last path change — confirmed use (pathask.go). Taken: what is accepted
	// from here on is confirmed against this change.
	given := cp.takeSeatsGivenLocked()
	cp.voidAsksOutLocked() // an ask that is out was made on the network before this event (fileask.go)
	for slot := 0; slot < cp.size && slot < len(cp.pool); slot++ {
		e := cp.pool[slot]
		// Skip empty/never-filled slots (no creds, no VK state)
		if e.creds == nil {
			continue
		}
		// The seats are the RELAY's they were created on (relayhist.go): a
		// slot is marked per relay it holds or held seats on — never by the
		// relay its connections would dial next (the user's review of
		// 2026-10-31: with the own relay first again after the path change,
		// the slot's ten seats on VK's relay went unmarked, and the own relay
		// dead again, the credential went back to VK into a 486 cascade).
		for _, relay := range cp.relaysWithHistoryLocked(slot) {
			// A relay without a quota (the list's host:port:0) holds no seats —
			// nothing to bench. A history whose relay is not known stands for
			// the relay the slot dials now.
			if relay != "" && cp.override.unlimited(relay) {
				continue
			}
			if d := cp.dialNowLocked(slot); relay == "" && d != "" && cp.override.unlimited(d) {
				continue
			}
			h := cp.histLocked(slot, relay)
			h.lastUsedAt = cp.lastUseOnLocked(slot, relay) // …by a session of a credential renewed under it too (relayseats.go)
			// Seats the relay has GIVEN since the last path change are
			// allocations of the network that has just gone, and they are
			// benched — a hold, a window and asks of their own — WHATEVER stands
			// on the slot:
			//   - the previous change's hold says nothing of them (an accepted
			//     ask does not drop it: passed over as "benched already", it ran
			//     out 49 s behind the second of a phone's two changes and every
			//     seat was handed out at once);
			//   - nor does a real 486's cooldown: with ninety seconds of it left
			//     the nine allocations lost are held by the relay past its end
			//     (the hold is set beside it — never shortening it — and no ask
			//     overcomes the cooldown: quotaUntil);
			//   - nor a last use under two seconds old (below): that filter is
			//     for acquire-and-fail cycles of a path already gone, and these
			//     seats the relay ACCEPTED.
			// 🚫 Only behind seats GIVEN: the same trouble reported twice, with
			// nothing allocated in between, leaves the hold as it stands — moved
			// at every event, it would never run out.
			again := given[cp.seatsKeyLocked(slot, e.creds.Username, relay)]
			// Skip already-saturated (re-marking is no-op but spams logs)
			if !again && !h.saturatedUntil.IsZero() && h.saturatedUntil.After(now) {
				continue
			}
			// Skip a relay already in load-from-disk pending state. Its
			// clock was set by loadFromDisk from a PRIOR session's last use +
			// credSaturationCooldown — VK's lingering allocations from before
			// this session are already correctly accounted for. Smart-pause
			// would re-mark it on the same last use, only extending the wait
			// by safetyBuffer (~30s) and confusing the log. Trust the clock.
			//
			// Observed in vpn.wifi-lte-wifi.3.log on 2026-05-10 23:52: pool
			// loaded from disk had slots 8/9/11 with lastUsedAt 36s ago →
			// pending until 23:58:25 (load-cooldown). Smart-pause at 23:52:21
			// re-marked them saturated until 23:58:56 (~30s later than load-
			// cooldown's natural expiry). No real harm but no real benefit
			// either, and it makes the saturation count misleading.
			if until := cp.clockLocked(slot, relay); !again && !until.IsZero() && until.After(now) {
				continue
			}
			active := e.active
			if relay != "" {
				active = cp.seatsOnLocked(slot, relay)
			}

			// Smart-pause anchor selection:
			//   active>0  → conns alive right now, refreshes every ~5m, so the
			//               latest allocation expires no later than now + 600s.
			//   active=0  → lastUsedAt is when the last seat on the relay was
			//               given back; VK still holds allocations for the
			//               remainder of 600s after the last refresh, bounded
			//               above by lastUsedAt + 600s.
			var anchor time.Time
			var reason string
			if active > 0 {
				anchor = now
				reason = fmt.Sprintf("path-change active-now (active=%d/%d, smart-pause)", active, cp.capOnLocked(relay))
			} else if !h.lastUsedAt.IsZero() &&
				(again || now.Sub(h.lastUsedAt) > minRealUseAge) && // (seats the relay GAVE were held, however lately their sessions ended)
				now.Sub(h.lastUsedAt) < activeAllocationsWindow {
				anchor = h.lastUsedAt
				age := now.Sub(h.lastUsedAt).Round(time.Second)
				reason = fmt.Sprintf("path-change active-recent (lastUsedAt %s ago, smart-pause)", age)
			} else {
				// Ghost-likely-expired (lastUsedAt > 10m), never-used,
				// OR just-released-during-this-path-cascade (lastUsedAt
				// within minRealUseAge — see comment on that constant).
				continue
			}

			// remaining = (anchor + hold) - now; the hold by the relay leg's
			// transport — the allocation's lifetime and the margin over UDP.
			remaining := cp.pathChangeHold(vkAllocLifetime+safetyBuffer) - now.Sub(anchor)
			if remaining <= 0 {
				continue
			}

			// 🚫 Never shortened: behind seats given a LONGER mark may stand — a
			// real 486's cooldown — and it stays.
			if now.Add(remaining).After(h.saturatedUntil) {
				cp.applySaturationLocked(slot, relay, remaining, reason)
			}
			cp.openPathWindowLocked(slot, relay, anchor.Add(tcpLostPathWindow))
			cp.openPathAskLocked(slot, relay, anchor, now)
			markedSlots = append(markedSlots, slot)
		}
	}

	if len(markedSlots) > 0 {
		log.Printf("credpool: path-change pre-emptive — marked %d in-use slots %v with smart-pause cooldowns", len(markedSlots), markedSlots)
	}

	// Adaptive pause-acquire selection. See cascadeDetectionWindow comment
	// for the full rationale.
	pauseDur := pauseAcquireAfterPathEvent // default 500ms
	cascade, dual := false, false
	if !cp.lastPathEventAt.IsZero() {
		gap := now.Sub(cp.lastPathEventAt)
		switch {
		case gap < pauseAcquireAfterPathEvent:
			// iOS dual-event: a follow-up of the armed event. The burst's
			// stamp moves with it, so the burst is measured from its LAST
			// event — as before the arming gate. The native transport holds
			// every seat through a burst (the restart fires 1 s after the
			// last path-up), csqtt releases every lease within ms of the
			// kick and its follow-ups find nothing live: without this the
			// third event of a ≥ 500 ms burst would read as a cascade there.
			dual = true
		case gap < cascadeDetectionWindow:
			// Cascade detected — previous event was 500ms-90s ago,
			// not iOS dual-event (< 500ms) and not isolated (≥ 90s).
			// Extend pause to block conn redistribution until network
			// stabilises.
			pauseDur = cascadePauseDuration
			cascade = true
			log.Printf("credpool: path-change cascade detected (gap %v from prev event) — extending pause to %v",
				gap.Round(time.Millisecond), cascadePauseDuration)
		}
	}
	deadline := now.Add(pauseDur)
	if deadline.After(cp.pauseAcquireUntil) {
		cp.pauseAcquireUntil = deadline
		cp.armPauseAcquireBroadcastLocked()
	}
	// Arm the detector only from an event that had something to protect,
	// that continued a chain, or that followed an armed event within the
	// dual-event range — see the ARMING note on cascadeDetectionWindow. A
	// first event on an idle pool (the tunnel's own start report; the first
	// event after a long outage killed every session) records nothing, so the
	// next real switch is judged on its own. 🚫 Not `len(markedSlots) > 0`: a
	// start on a warm cache marks disk-loaded "active-recent" slots with
	// active 0 and would arm exactly as before.
	if live || cascade || dual {
		cp.lastPathEventAt = now
	} else {
		log.Printf("credpool: path event with nothing live — not counted for cascade detection")
	}
}

// armPauseAcquireBroadcastLocked (re)schedules a one-shot broadcast on
// slotAvailableCh for the current pauseAcquireUntil deadline. Caller must
// hold cp.mu.
//
// This is what wakes conns parked in runConnection's dormancy select
// (proxy.go:1606) at the moment the credpool unblocks. Without it, a conn
// that entered dormancy during a path-change cascade waits out its full
// random dormantDuration before retrying — even if pauseAcquireUntil
// expired earlier. Empirically surfaced by vpn.wifi-lte-wifi.1.log
// 2026-05-15 13:03 where 30 conns idled 4m20s after the 30s cascade pause
// expired, recovery only happening when the 5-min watchdog kicked in.
//
// Stops any previously-armed timer first so re-arming on extension (next
// path event arriving before the prior pause expired) doesn't double-fire
// or fire at the OLD deadline. Stop+nil is safe even if the old timer
// already fired — Stop returns false in that case, no panic.
//
// Spurious broadcasts are harmless by broadcastSlotAvailable's design:
// a conn that wakes only to find no usable slot just re-parks on the
// next channel.
func (cp *credPool) armPauseAcquireBroadcastLocked() {
	if cp.pauseAcquireTimer != nil {
		cp.pauseAcquireTimer.Stop()
		cp.pauseAcquireTimer = nil
	}
	delay := time.Until(cp.pauseAcquireUntil)
	if delay <= 0 {
		return
	}
	cp.pauseAcquireTimer = time.AfterFunc(delay, cp.broadcastSlotAvailable)
}

// ExtendPauseAcquireForTransition extends pauseAcquireUntil without marking
// any slots. Used for path events that signal "transition in progress, real
// network not yet stable" — specifically iOS PathMonitor satisfied events
// with iface=other (which empirically means our own TUN device becoming
// os-default during the brief window between physical interfaces).
//
// Motivation: vpn.over24h.log 2026-05-13 15:26 outage. Sequence was:
//   T+0     requiresConnection cellular (Event 1)
//   T+162ms satisfied iface=other os-default=192.168.102.4 (our TUN!)
//   T+3.3s  satisfied iface=cellular (Event 3 — real new path)
//
// MarkInUseSlotsForPathChange on Event 1 correctly marked 6 active slots
// and set pauseAcquireUntil = now + 500ms. By the time Event 2 fired
// (162ms after Event 1) the pause was still alive. But the 500ms pause
// expired before Event 3 (3.3s later), so 26 conns acquired fresh slots
// 0/1/2 during the gap, then those allocations dropped/failed/got 486 →
// pool-wide saturation cascade → 10-minute outage.
//
// The proper fix isn't to call MarkInUseSlotsForPathChange on the .other
// event — there are no NEW active slots to mark (the slots are the same
// ones marked at Event 1). Instead we just extend the pause to cover the
// transition window so conns DON'T acquire during the misleading recovery.
//
// Existing pause-set-via-MarkInUseSlots stays untouched. This function
// only extends. Idempotent and safe to call multiple times — uses max().
func (cp *credPool) ExtendPauseAcquireForTransition(d time.Duration) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	deadline := time.Now().Add(d)
	if deadline.After(cp.pauseAcquireUntil) {
		cp.pauseAcquireUntil = deadline
		cp.armPauseAcquireBroadcastLocked()
	}
}

// tryFill is called by the background grower (see Proxy.growCredPool) to
// fill one empty/stale slot without blocking any caller. Returns true if
// the slot ended up fresh as a result — either because we filled it, or
// because someone else had already filled it by the time we looked.
//
// Respects cooldown (skip) and in-flight fetches (skip). Like get(), it
// does NOT hold mu across the VK fetch.
//
// abortIfAvailableGTE (0 = disabled, >0 = enabled): checked ONCE, before the
// fetch — if cp.countAvailableLocked() is already >= this value the fill is
// skipped (no VK call made, `fetching` never set) and false is returned. Used
// by the grower during cold start so it does not START a mint the conn-driven
// fetches in get() have made redundant.
//
// 🚨 A FETCH THAT WAS STARTED IS ALWAYS KEPT (2026-09-07). Until then a second
// checkpoint sat after the fetch and DISCARDED the credential when the
// conn-driven mints had reached the target during the grower's PoW window
// (0256116, 2026-05-14: "systematically over-shoots cold-start by 1",
// vpn.wifi.5/6.log). What that bought was only the maintenance stagger of ONE
// slot's expiry (2–5 min against a lifetime of hours): a credential sitting
// in a slot with active=0 makes no allocations, and conns fill compactly, so
// a fourth slot draws nobody while three have seats — the 486 cascade the
// cold-start cap in get() guards against is not this. What it cost, measured
// on 2026-09-07 with the sub-second start (the conn-driven mints are now the
// fast ones and the grower's the slow one, so the race is the NORMAL cold
// start, decided by a coin): a paid captcha solve and VK identity thrown
// away, `maintenance fill skipped/failed` logged about a SUCCESS, and the
// pool left at 3/12 for the 120–300 s maintenance interval (vpn.srtp.lte.2.log
// 23:10:30 → slot 3 only at 23:13:56; the Wi-Fi phone kept its grower's cred
// because it landed third). So after a cold start the pool may read 4/12
// where it used to read 3/12 — in exactly that race, and maintenance goes on
// from four.
func (cp *credPool) tryFill(slot int, allowCaptchaBlock bool, abortIfAvailableGTE int) bool {
	cp.mu.Lock()
	if slot < 0 || slot >= cp.size {
		cp.mu.Unlock()
		return false
	}
	for len(cp.pool) <= slot {
		cp.pool = append(cp.pool, credPoolEntry{})
	}
	if cp.isFreshLocked(slot) {
		cp.mu.Unlock()
		return true
	}
	// Defense in depth: pickSlotToFill already filters pending slots
	// for the background grower, but a direct tryFill caller (none in
	// the current code, but harmless future-proofing) shouldn't waste
	// a VK fetch on a slot that's about to become usable on its own.
	if cp.pendingLocked(slot) {
		cp.mu.Unlock()
		return true // pending counts as "filled" — the cred is there, just not yet usable
	}
	if time.Now().Before(cp.pool[slot].cooldownUntil) || cp.pool[slot].fetching {
		cp.mu.Unlock()
		return false
	}
	// Pre-fetch abort check (saves PoW). If conn-driven fetches in get()
	// have already pushed available past the cold-start target, this
	// fill is redundant.
	if abortIfAvailableGTE > 0 && cp.countAvailableLocked() >= abortIfAvailableGTE {
		cp.mu.Unlock()
		return false
	}
	// The relay-refusal breaker: the grower mints nothing during the pause
	// either (quotabreaker.go); get()'s park line says why, this stays quiet.
	if _, paused := cp.mintPausedLocked(time.Now()); paused {
		cp.mu.Unlock()
		return false
	}
	// The dead-mint pause (credpool_relay.go): the grower, too, mints nothing
	// while the last mint named only relays marked unreachable — its reserve
	// fills would land the same dead pair and lengthen the pause.
	if cp.health.now().Before(cp.deadMintUntil) {
		cp.mu.Unlock()
		return false
	}
	gen := cp.claimForFetchLocked(slot)
	cp.mu.Unlock()

	fetchStart := time.Now()
	addr, creds, err := cp.fetch(allowCaptchaBlock, slot)

	cp.mu.Lock()
	if err != nil {
		cp.noteFetchFailedLocked(err) // VK may have answered in it all the same
	} else {
		// 🚫 Before the slot is asked whose it is now: a fill whose slot changed hands while VK
		// was asked (a Resume) told nothing of VK's answer — and a fetch that FAILED behind
		// the same answer did (a review of a3fac4f).
		cp.noteFetchAnsweredLocked(creds, fetchStart)
	}
	if !cp.ownsLocked(slot, gen) {
		// The slot changed hands while we fetched — a Resume reset the pool
		// (invalidate), invalidateEntry cleared it, or a later claim took it.
		// Whatever sits there now (a conn-filled cred with its active count, a
		// fetch in flight) is not ours: no write, no `fetching` reset, no
		// cooldown. A credential we did get is kept in an empty slot if any.
		if err != nil {
			cp.mu.Unlock()
			log.Printf("credpool: background fill slot %d failed (%v) after the slot changed hands — nothing recorded", slot, err)
			return false
		}
		placed, why := cp.placeIntoEmptySlotLocked(addr, creds, 0)
		filled := cp.countFreshLocked()
		cp.mu.Unlock()
		if placed < 0 {
			log.Printf("credpool: slot %d changed hands during the background fetch — fetched cred dropped (%s)", slot, why)
			return false
		}
		log.Printf("credpool: slot %d changed hands during the background fetch — fetched cred placed into slot %d (%d/%d slots filled)", slot, placed, filled, cp.size)
		if placed < len(cp.authErrors) {
			cp.authErrors[placed].Store(0)
		}
		cp.saveToDisk()
		cp.broadcastSlotAvailable()
		return true
	}
	cp.pool[slot].fetching = false
	if err == nil {
		// No count-based checkpoint here: the fetch happened, the credential
		// is paid for, it goes into the slot whatever the count is now (see
		// the doc comment — the discard this replaced cost more than it
		// saved). The ownership check above is the only gate.
		// `active` from the record of leases still out on this (slot,
		// credential): 0 for a new identity — the old identity's sessions are
		// counted under THEIR key and their releases never reach this entry —
		// and the previous holders when the same credential is issued again.
		cp.placeLocked(slot, credPoolEntry{addr: addr, addrs: cp.candidatesForSlot(slot, creds), creds: creds, ts: time.Now(), minted: true, active: cp.outstandingLocked(slot, creds), gen: gen})
		_ = cp.noteMintLocked(slot)
		filled := cp.countFreshLocked()
		cp.mu.Unlock()
		log.Printf("credpool: background filled slot %d (%d/%d slots filled)", slot, filled, cp.size)
		if slot >= 0 && slot < len(cp.authErrors) {
			cp.authErrors[slot].Store(0)
		}
		cp.saveToDisk()
		// Background grower just turned a non-fresh slot into a fresh
		// one. Wake conns parked after a cascade ForceReconnect — they
		// can now acquire the freshly-filled slot instead of waiting
		// out their randomised retry timer.
		cp.broadcastSlotAvailable()
		return true
	}
	paused := cp.beginMintPauseLocked(slot, err) // …and the wake for its end: the grower is not the only one waiting for it
	cp.mu.Unlock()
	log.Printf("credpool: background fill slot %d failed (%v), cooldown %s", slot, err, paused.Round(time.Second))
	return false
}

// claimForFetchLocked marks slot as being fetched and returns the claim
// stamp the fetch must present when it publishes (ownsLocked). Caller holds
// cp.mu. Stamps are never reused, so a stamp taken before invalidate()
// rebuilt the pool can never match the zero entries it left.
func (cp *credPool) claimForFetchLocked(slot int) uint64 {
	cp.nextGen++
	cp.pool[slot].fetching = true
	cp.pool[slot].gen = cp.nextGen
	return cp.nextGen
}

// ownsLocked reports whether slot still carries the claim stamp gen, i.e.
// nothing has reset, cleared or re-claimed it since the fetch began. Caller
// holds cp.mu.
func (cp *credPool) ownsLocked(slot int, gen uint64) bool {
	return slot >= 0 && slot < len(cp.pool) && cp.pool[slot].gen == gen
}

// placeIntoEmptySlotLocked stores a credential whose original slot changed
// hands during its fetch into the first slot nobody holds (no credential, no
// fetch in flight) and returns that index — or -1 and the reason when it must
// not be kept, in which case the credential is dropped (one VK solve, nothing
// else). The entry gets its own fresh stamp. Caller holds cp.mu.
//
// 🚨 TWO REFUSALS (user's review, 2026-09-08 — reproduced 3/3: after ten
// leases on relay A the pool allowed an eleventh):
//
//  1. Cookie (VKAuth) mode: a slot IS a (call, relay) bucket — fetchFreshCreds
//     → cookieCredForSlot(slot) returns the SAME credential for the same slot
//     while its call's mint serves. After a reset the new fetch refills slot 0 with relay A's
//     credential; the late fetch returns that very credential and, moved into
//     the free slot 1 meant for relay B, would let the pool hand out ten more
//     allocations on A (VK's quota is per (identity, relay)) while counting
//     slot 1 as filled with B unused — 486s and an incomplete recovery. In
//     cookie mode a credential lives in its own slot or nowhere.
//  2. Any mode: a credential whose Username is already in the pool is a
//     duplicate of that slot (Username identifies the cred set — seedSlot's
//     dedup rule) and must not become a second copy of one quota.
//
// Anonymous credentials are unique per fetch, so relocation stays the normal
// outcome for them.
func (cp *credPool) placeIntoEmptySlotLocked(addr string, creds *TURNCreds, active int) (int, string) {
	if cookieAuthEnabled.Load() {
		return -1, "cookie mode: the credential is bound to its own slot's relay"
	}
	for len(cp.pool) < cp.size {
		cp.pool = append(cp.pool, credPoolEntry{})
	}
	if creds != nil {
		for i := range cp.pool {
			if cp.pool[i].creds != nil && cp.pool[i].creds.Username == creds.Username {
				return -1, fmt.Sprintf("duplicate of the credential already in slot %d", i)
			}
		}
	}
	for i := range cp.pool {
		if cp.pool[i].creds == nil && !cp.pool[i].fetching {
			cp.nextGen++
			cp.placeLocked(i, credPoolEntry{addr: addr, addrs: cp.candidatesForSlot(i, creds), creds: creds, ts: time.Now(), minted: true, active: cp.outstandingLocked(i, creds), gen: cp.nextGen})
			for n := 0; n < active; n++ {
				cp.seatLocked(i, cp.dialNowLocked(i)) // the caller's own seat(s) — `active` of them
			}
			return i, ""
		}
	}
	return -1, "no slot is empty"
}

// pickSlotToFill returns the index of a slot that is eligible for the
// background grower to attempt (empty or stale, not fetching, not on
// cooldown, not pending). Returns -1 if nothing to do right now.
//
// Pending slots (loaded from disk but waiting on saturation cooldown)
// are NOT picked: a fresh fetch would overwrite a cred that's about
// to become available on its own, wasting a VK API call (and risking
// captcha) for no benefit. Once the cooldown passes, the pending slot
// transitions to fresh and pickSlotToFill skips it as already-good.
func (cp *credPool) pickSlotToFill() int {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	for len(cp.pool) < cp.size {
		cp.pool = append(cp.pool, credPoolEntry{})
	}
	now := time.Now()
	for i := 0; i < cp.size; i++ {
		e := cp.pool[i]
		if cp.isFreshLocked(i) {
			continue // fresh (cred not yet near expiry)
		}
		if cp.pendingLocked(i) {
			continue // loaded from disk, waiting on saturation cooldown
		}
		if e.fetching {
			continue
		}
		if now.Before(e.cooldownUntil) {
			continue
		}
		return i
	}
	return -1
}

// invalidate drops every entry so the next get() refetches. Used on
// explicit session resets (Pause/Resume/ForceReconnect) and on captcha
// probes that need to force a fresh VK session.
func (cp *credPool) invalidate() {
	go cp.reresolveOverride("invalidate", false) // the credentials are gone; the list's names may point elsewhere by now (#105)
	cp.mu.Lock()
	n := 0
	for _, e := range cp.pool {
		if e.creds != nil {
			n++
		}
	}
	// Reset to pre-sized empty slice so subsequent ops (seedSlot
	// relocation, pickSlotToFill iteration) keep seeing the full
	// slot array; see newCredPool's pre-size comment.
	cp.pool = make([]credPoolEntry, cp.size)
	cp.mu.Unlock()
	if n > 0 {
		log.Printf("credpool: invalidated %d entries", n)
	}
}

// invalidateEntry drops one slot (by pool index, not necessarily a
// connIdx) so its cred is re-fetched on next need. Cooldown and
// fetching flags are cleared too.
//
// Callers should pass the slot that actually produced the bad cred —
// for conns that fell back via credPool.get fallback, that's the
// credSlot returned by get(), NOT the caller's connIdx.
//
// Persists the new pool state to disk so the next launch doesn't try
// to use this server-rejected cred (which would cost a 401 round-trip
// to discover the same thing). saveToDisk is a snapshot of current
// pool[].creds, so dropping the entry above is enough — no separate
// "delete from cache file" step.
//
// creds is the credential the relay rejected. A 401/403 for one the slot no
// longer holds must not drop what sits there now — another identity, freshly
// minted, with sessions of its own (holdsLocked; release has the full note).
func (cp *credPool) invalidateEntry(slot int, creds *TURNCreds) {
	if slot < 0 {
		return
	}
	cp.mu.Lock()
	dropped := cp.holdsLocked(slot, creds)
	stale := !dropped && slot < len(cp.pool) && cp.pool[slot].creds != nil
	if dropped {
		cp.pool[slot] = credPoolEntry{}
	}
	cp.mu.Unlock()
	if stale {
		log.Printf("credpool: an auth error on slot %d names a credential the slot no longer holds — the slot is kept (it was refilled since that lease)", slot)
	}
	if dropped {
		cp.saveToDisk()
	}
}

// broadcastSlotAvailable wakes every conn currently parked in
// runConnection's retry select on slotAvailableChannel(). Called from
// every pool mutation that can transition a slot toward usable: a fresh
// cred lands in a slot (seedSlot, tryFill success, get's Phase 2 fetch),
// a conn release frees per-slot capacity, or a saturation cooldown
// expires (via markSaturated's AfterFunc). The cooldown-expiry hook
// matters during 486-cascades: parked conns in their long randomised
// dormancy would otherwise miss the moment the slot becomes usable
// again and waste minutes sleeping past it.
//
// Implementation: close the current channel and swap in a new one. The
// close acts as a fan-out wake-up — all waiting conns observe the same
// closed channel and proceed simultaneously. A buffered single-slot
// channel would only wake one waiter, defeating the broadcast.
//
// Spurious calls are harmless: a conn that wakes up only to find no
// usable slot will fail get() again and re-park on the new channel.
func (cp *credPool) broadcastSlotAvailable() {
	cp.mu.Lock()
	oldCh := cp.slotAvailableCh
	cp.slotAvailableCh = make(chan struct{})
	cp.mu.Unlock()
	close(oldCh)
}

// slotAvailableChannel returns the channel a conn should select on to
// receive the next slot-available broadcast. Must be re-read after each
// wake-up since broadcastSlotAvailable replaces the field. A conn that was
// just PARKED by get() does not read it: the park error carries the channel
// that was current under the lock (poolParkError) — see Proxy.wakeChannelFor.
func (cp *credPool) slotAvailableChannel() <-chan struct{} {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return cp.slotAvailableCh
}

// snapshotSize returns (freshCount, withCredsCount, totalCapacity) of
// the pool — used by the stats endpoint so the UI can display
// "fresh / with-creds / total". Takes the lock briefly; safe to call
// from any goroutine.
//
// fresh counts slots usable for NEW conn allocations (entryIsFresh).
// withCreds counts slots that physically hold a cred — including ones
// past their expiry buffer or in pending state — i.e. slots where
// existing conns may still be alive on a now-stale cred until their
// VK-side allocation lifetime runs out. The two diverge whenever a
// slot's username-encoded expiry is within 30 min: the slot drops out
// of "fresh" (UI shows lower number) while existing conns continue
// functioning until VK actually invalidates the allocation.
func (cp *credPool) snapshotSize() (available int, withUsableCreds int, size int) {
	cp.mu.Lock()
	// "Available" = fresh AND not currently saturated. The Stats UI
	// "Pool" first number used to count `fresh` (entryIsFresh) which
	// missed saturatedUntil — back-to-back path transitions on
	// build 72 (vpn.wifi-lte-wifi.1.log 2026-05-10 23:03) showed
	// "Pool 8/8/8" while ALL 8 slots were saturated for the next
	// 4 minutes. Switching to countAvailableLocked makes the UI
	// reflect actual usability.
	available = cp.countAvailableLocked()
	// "WithUsableCreds" = slots whose cred hasn't crossed the
	// expiry buffer. Replaces the prior countWithCredsLocked which
	// counted ANY cred regardless of expiry — misleading when
	// background grower stalls (PoW rate-limited) and slots hold
	// stale creds that can't be refreshed (vpn.wifi-lte-wifi.1.log
	// on 2026-05-12: UI showed "6/12/12" while 6 of those 12 slots
	// had expired creds the grower had been failing to refresh for
	// 26+ minutes). The middle number now matches the user's mental
	// model of "viable creds the pool can fall back on".
	withUsableCreds = cp.countWithUnexpiredCredsLocked()
	size = cp.size
	cp.mu.Unlock()
	return
}

// distinctRelays counts the number of DISTINCT TURN relay addresses currently
// held across the pool's filled slots — i.e. how many independent
// (per-(userid,relay)≈10) quota buckets the conns are spread over. Surfaced as
// the 4th "Pool" stat: the whole point in cookie/VKAuth mode, and harmless/
// informative in anonymous mode.
func (cp *credPool) distinctRelays() int {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	seen := make(map[string]struct{})
	for i := range cp.pool {
		if cp.pool[i].creds != nil && cp.pool[i].addr != "" {
			seen[cp.pool[i].addr] = struct{}{}
		}
	}
	return len(seen)
}

// isFreshLocked assumes cp.mu is held. A slot is fresh iff it holds creds
// that will still be valid on the TURN server credExpiryBuffer from now (see
// parseCredExpiry for the expiry source) AND VK's clock on the relay the
// slot's connections dial NOW (dialNowLocked) has run out — the clock is the
// relay's: the seats the credential may still hold at THAT relay after the
// last session (relayhist.go; a relay without a quota has none). A hand-out
// asks the same of the relay picked for the connection (freshOnLocked);
// every readiness question about a live slot goes through this, pendingLocked
// or availableLocked, never through the entry alone (the scan test).
func (cp *credPool) isFreshLocked(slot int) bool {
	if slot < 0 || slot >= len(cp.pool) {
		return false
	}
	return cp.freshOnLocked(slot, cp.dialNowLocked(slot))
}

// pendingLocked assumes cp.mu is held: the slot holds a valid credential that
// waits for VK's clock on the relay its connections dial now. get()'s Phase 2,
// tryFill and pickSlotToFill leave such a slot alone — we'd rather wait ~10
// min for the prior session's allocations to expire on VK's side than spend
// 10-30 min chasing a fresh cred through PoW on a hostile day; once the
// clock passes the slot is fresh on its own. On a relay without a quota, or
// one the credential never held seats on, the same entry is fresh now
// (isFreshLocked), not pending.
func (cp *credPool) pendingLocked(slot int) bool {
	if slot < 0 || slot >= len(cp.pool) || !entryCredValid(cp.pool[slot]) {
		return false
	}
	return time.Now().Before(cp.clockLocked(slot, cp.dialNowLocked(slot)))
}

// availableLocked assumes cp.mu is held: the slot can hand out new TURN
// allocations RIGHT NOW — fresh AND no active VK-side saturation cooldown.
// Used by the StatsView "available" count so the user sees the actual
// usable-slot count, not a misleading total when all slots are saturated.
// isFreshLocked alone does NOT check saturatedUntil — it was designed for
// cred-validity checks, not runtime usability.
//
// Example: build 72 on 2026-05-10 23:03 had pool=8 with all 8 slots
// holding fresh creds (fresh for all) but all 8 also marked VK-saturated by
// smart-pause. UI showed "Pool 8/8/8" misleadingly when reality was 0
// usable. This predicate would have correctly reported 0.
func (cp *credPool) availableLocked(slot int) bool {
	if !cp.isFreshLocked(slot) {
		return false
	}
	return !time.Now().Before(cp.markLocked(slot, cp.dialNowLocked(slot)))
}

// availableForLocked assumes cp.mu is held: the slot can seat THIS connection
// right now as far as the clock and the marks go — fresh on the relay the
// connection would dial (peekAddrLocked: its cursor's) and not benched THERE,
// with a relay to dial. The cold-start cap counts by it (countAvailableForLocked):
// a connection parks to share only a slot it could share. Room is not its
// question — a full slot is provisioned, the cap's own rule. The SLOT's own
// question (the grower, the UI, the logs) stays availableLocked, on the relay
// the slot dials now; the two parted with the per-relay marks of 2026-10-31
// (the stands, 2026-11-01: a slot benched on B and free on silent, unmarked A
// read "ready" to the cap and was refused to the connection on B — nothing
// minted, nothing answered, A never marked, 0/6 for two minutes). In cookie
// mode a slot dials one relay and the two are one.
func (cp *credPool) availableForLocked(slot, connIdx int) bool {
	if slot < 0 || slot >= len(cp.pool) || !cp.hasRelayLocked(slot) {
		return false
	}
	addr := cp.peekAddrLocked(slot, connIdx)
	if addr == "" || !cp.freshOnLocked(slot, addr) {
		return false
	}
	return !time.Now().Before(cp.markLocked(slot, addr)) && !cp.silentRunBarsLocked(connIdx, slot, addr)
}

// countAvailableForLocked assumes cp.mu is held: the slots that could seat
// connIdx now (availableForLocked) — the cold-start cap's count.
func (cp *credPool) countAvailableForLocked(connIdx int) int {
	n := 0
	for i := range cp.pool {
		if cp.availableForLocked(i, connIdx) {
			n++
		}
	}
	return n
}

// entryCredValid: the entry holds a credential still valid on the TURN
// server credExpiryBuffer from now — the part of "fresh" that is the
// credential's own, whatever relay the slot dials.
func entryCredValid(e credPoolEntry) bool {
	return credsValid(e.creds)
}

// credsValid: the credential is one the pool hands out now — it is there, and
// still valid on the TURN server credExpiryBuffer from now.
func credsValid(creds *TURNCreds) bool {
	return credsValidAt(creds, time.Now())
}

// credsValidAt: the credential is one the pool will hand out AT `at`. What
// takes somebody's place in the pool is asked this of the moment its own
// wait is over, not of now: a credential with thirty minutes and five
// seconds left and ten seconds to wait is fit now and inside the half hour
// kept clear of an expiry before it can be used once (the user's review of
// bd1bd4c) — the seed in its slot, its further relays (seedsiblings.go), the
// credential the seed displaces (longerWaitSlotLocked).
func credsValidAt(creds *TURNCreds, at time.Time) bool {
	if creds == nil {
		return false
	}
	exp, ok := parseCredExpiry(creds.Username)
	if !ok {
		// Malformed username — treat as already expired so the next
		// fetch path replaces it. Safer than trusting an unparseable
		// cred indefinitely.
		return false
	}
	return at.Add(credExpiryBuffer).Before(exp)
}

// entryIsFresh is the slot-agnostic predicate behind isFreshLocked — the
// entry's own view, on a relay with a quota. Never asked of a live slot
// directly: the slot may dial a relay without a quota (the scan test).
//
// "Fresh" means the cred is usable RIGHT NOW: it has a valid VK-side
// expiry far enough in the future, and any saturation cooldown from
// a prior session has elapsed. Pending-but-loaded creds (creds != nil
// AND availableAt is in the future) are NOT fresh — get() will skip
// them so conns don't 486 against still-live allocations.
func entryIsFresh(e credPoolEntry) bool {
	if !entryCredValid(e) {
		return false
	}
	if !e.availableAt.IsZero() && time.Now().Before(e.availableAt) {
		return false
	}
	return true
}

// entryIsPending is the slot-agnostic predicate behind pendingLocked: the
// entry holds a cred that's load-from-disk-pending — present, with a valid
// expiry, but not yet past its saturation cooldown.
func entryIsPending(e credPoolEntry) bool {
	if e.creds == nil {
		return false
	}
	if e.availableAt.IsZero() || !time.Now().Before(e.availableAt) {
		return false
	}
	return entryCredValid(e)
}

// countFreshLocked assumes cp.mu is held.
func (cp *credPool) countFreshLocked() int {
	n := 0
	for i := range cp.pool {
		if cp.isFreshLocked(i) {
			n++
		}
	}
	return n
}

// countAvailableLocked assumes cp.mu is held. Same as countFreshLocked
// but ALSO excludes saturated slots — see availableLocked. Used for the
// UI "available" count.
func (cp *credPool) countAvailableLocked() int {
	n := 0
	for i := range cp.pool {
		if cp.availableLocked(i) && cp.health.hasCandidate(cp.candidatesLocked(i)) {
			n++
		}
	}
	return n
}

// countWithUnexpiredCredsLocked assumes cp.mu is held. Counts slots whose
//
// ⚠️ NOT "usable" — this is the Stats UI's MIDDLE number, deliberately the
// weakest predicate of the three: it ignores both the per-relay cooldown and
// saturation. Do not use it to decide whether a cred can be handed out; that is
// isFreshLocked (countFreshLocked) or availableLocked (countAvailableLocked).
// It was called countWithUsableCreds until 2026-07-29, and the cold-start cap
// above had been reading it as "usable" ever since build 150.
//
// cred has NOT crossed the credExpiryBuffer threshold — i.e. slots that
// will (or could) hand out new allocations once any current saturation
// or load-pending state passes. Excludes:
//   - empty slots (no cred)
//   - slots with expired / expiring-within-buffer creds (these are
//     effectively dead until background grower fetches a fresh cred)
//   - slots with unparseable cred username (treated as dead)
//
// Includes saturated and load-pending slots — those will recover on
// their own.
//
// Used by the StatsView "Pool" middle number so the user sees how many
// slots have a viable cred backing them, not just any cred. Replaces
// countWithCredsLocked usage in snapshotSize since 2026-05-12 build 82
// — the prior "any cred" semantic was misleading when background
// grower is stuck (e.g. PoW rate-limited) and slots hold stale creds
// that can't be refreshed.
func (cp *credPool) countWithUnexpiredCredsLocked() int {
	n := 0
	now := time.Now()
	for _, e := range cp.pool {
		if e.creds == nil {
			continue
		}
		exp, ok := parseCredExpiry(e.creds.Username)
		if !ok {
			continue
		}
		if !now.Add(credExpiryBuffer).Before(exp) {
			continue // expired or expiring within buffer
		}
		n++
	}
	return n
}

// logFreshTransitionsLocked compares per-slot isFreshLocked against the
// snapshot stored in freshLastTick from the previous runPeriodicSave
// tick. For each slot that just transitioned fresh→not-fresh, emits a
// log line with the inferred reason. Then refreshes freshLastTick for
// the next tick. Caller MUST hold cp.mu.
//
// Reason inference (priority order):
//   - "cred removed" — entry has no creds (e.g. background grower
//     cleared the slot)
//   - "load-pending" — availableAt is in the future (load-cooldown)
//   - "unparseable cred expiry" — parseCredExpiry failed
//   - "expiring within Xm buffer" — cred expiry is closer than
//     credExpiryBuffer (typically 30 min)
//   - "unknown" — fallthrough, none of the above (shouldn't happen
//     in practice)
//
// Note: smart-pause / 486 saturation does NOT trigger this log line
// because isFreshLocked doesn't check saturatedUntil — only
// availableLocked does. Saturation events have their own log line
// from markSaturated/applySaturationLocked.
func (cp *credPool) logFreshTransitionsLocked() {
	// Resize snapshot on first run or after pool growth. On first run
	// we just snapshot current state without logging — there's no
	// "transition" to report when we have no history.
	if len(cp.freshLastTick) != len(cp.pool) {
		cp.freshLastTick = make([]bool, len(cp.pool))
		for i := range cp.pool {
			cp.freshLastTick[i] = cp.isFreshLocked(i)
		}
		return
	}
	now := time.Now()
	for slot := range cp.pool {
		wasFresh := cp.freshLastTick[slot]
		nowFresh := cp.isFreshLocked(slot)
		if wasFresh && !nowFresh {
			e := cp.pool[slot]
			until := cp.clockLocked(slot, cp.dialNowLocked(slot))
			reason := "unknown"
			switch {
			case e.creds == nil:
				reason = "cred removed"
			case !until.IsZero() && now.Before(until):
				reason = fmt.Sprintf("moved to load-pending state (usable in %s)",
					time.Until(until).Round(time.Second))
			default:
				if exp, ok := parseCredExpiry(e.creds.Username); !ok {
					reason = "unparseable cred expiry"
				} else if !now.Add(credExpiryBuffer).Before(exp) {
					remaining := time.Until(exp).Round(time.Second)
					reason = fmt.Sprintf("cred expiring within %s buffer (cred expires in %s)",
						credExpiryBuffer, remaining)
				}
			}
			log.Printf("credpool: slot %d transitioned out of fresh — %s", slot, reason)
		} else if !wasFresh && nowFresh {
			// Symmetric to the fresh→not-fresh branch: log when a slot
			// silently becomes fresh. Most common cause: load-from-disk
			// pending state elapsing (availableAt crossed). Also covers
			// cases where seedSlot / background-fill produced a fresh
			// cred between ticks (those paths log their own success
			// line, so this is mildly redundant for them — accepted as
			// "all transitions visible" beats "guess from absence").
			e := cp.pool[slot]
			until := cp.histLocked(slot, cp.dialNowLocked(slot)).availableAt
			reason := "unknown"
			switch {
			case e.creds == nil:
				reason = "creds appeared (race; check seedSlot/background fill log)"
			case !until.IsZero() && !now.Before(until):
				elapsed := now.Sub(until).Round(time.Second)
				reason = fmt.Sprintf("load-cooldown elapsed (became usable %s ago)", elapsed)
			default:
				reason = "creds became valid (seeded or background-filled)"
			}
			log.Printf("credpool: slot %d transitioned to fresh — %s", slot, reason)
		}
		cp.freshLastTick[slot] = nowFresh
	}
}

// countWithCredsLocked assumes cp.mu is held. Counts slots that hold a
// non-nil cred pointer regardless of expiry — i.e. the same predicate
// saveToDisk uses to decide what to persist. The Stats UI shows this
// alongside the fresh count so the user can tell apart "cred is gone"
// from "cred is still in the slot but past its expiry buffer / pending /
// saturated" — those latter cases keep existing conns alive on the slot
// even though pickSlotToFill / get's Phase 1 won't grant new ones.
func (cp *credPool) countWithCredsLocked() int {
	n := 0
	for _, e := range cp.pool {
		if e.creds != nil {
			n++
		}
	}
	return n
}

// fatalCallError inspects a VK API error object and returns a CallUnavailableError
// if the error_code denotes a NON-retryable call/link problem, else nil. VK uses
// different code spaces per API family, so we accept both:
//   - calls.getAnonymousToken (legacy path): the 9xxx range — 9000 "Call not
//     found", 9008 "Join link is not valid", … all call-scoped and non-retryable
//     (as opposed to 14 "Captcha need").
//   - messages.getCallPreview / getAnonymCallToken (VK Calls free path): the 95x
//     block — 951 "Call not found", 954 "Invalid join link". Caught here BEFORE
//     the legacy fallback so we never solve a captcha for a doomed call/link.
// error_msg is passed through as the user-facing Message.
func fatalCallError(resp map[string]interface{}) *CallUnavailableError {
	errObj, ok := resp["error"].(map[string]interface{})
	if !ok {
		return nil
	}
	codeF, _ := errObj["error_code"].(float64)
	code := int(codeF)
	switch {
	case code == 951, code == 954: // VK Calls free path: Call not found / Invalid join link
	case code >= 9000 && code <= 9999: // legacy calls.getAnonymousToken: 9xxx call-domain
	default:
		return nil
	}
	msg, _ := errObj["error_msg"].(string)
	return &CallUnavailableError{Code: code, Message: msg}
}

// extractCaptcha checks if a VK API response contains error code 14 (captcha required).
// Returns captcha_sid, captcha URL, captcha_ts, and captcha_attempt.
// Prefers redirect_uri (new interactive captcha) over captcha_img (deprecated text captcha).
func extractCaptcha(resp map[string]interface{}) (sid, captchaURL string, captchaTs, captchaAttempt float64) {
	errObj, ok := resp["error"].(map[string]interface{})
	if !ok {
		return "", "", 0, 0
	}
	code, _ := errObj["error_code"].(float64)
	if int(code) != 14 {
		return "", "", 0, 0
	}

	// Log the full error for debugging
	if errJSON, err := json.Marshal(errObj); err == nil {
		log.Printf("vk: captcha error response: %s", string(errJSON))
	}

	// Prefer redirect_uri (new "I'm not a robot" captcha that works in browser)
	if uri, ok := errObj["redirect_uri"].(string); ok && uri != "" {
		captchaURL = uri
	} else {
		// Fallback to old captcha_img
		captchaURL, _ = errObj["captcha_img"].(string)
	}

	// captcha_sid can be string or number
	switch v := errObj["captcha_sid"].(type) {
	case string:
		sid = v
	case float64:
		sid = fmt.Sprintf("%.0f", v)
	}

	// Extract captcha_ts and captcha_attempt for success_token retry
	captchaTs, _ = errObj["captcha_ts"].(float64)
	captchaAttempt, _ = errObj["captcha_attempt"].(float64)
	if captchaAttempt == 0 {
		captchaAttempt = 1
	}

	return sid, captchaURL, captchaTs, captchaAttempt
}

// nextEmptyShowHint moves the "VK has no slider ready" counter, and exists as
// its own function so the rule can be TESTED — it is a silent property, and it
// was silently wrong.
//
// 🚨 `showType` is only VK's answer when the attempt got far enough to be
// answered. On a page we could not PARSE, `htmlSettings` is never even
// extracted, so the empty string is OUR zero value. Counting it accused VK of a
// verdict it never gave, and skipped the third attempt on top.
//
// 🚨 AND THE FIRST FIX OF THIS WAS DEAD CODE: it keyed on `powErr == nil`, but
// EVERY non-success return of solveCaptchaPoW carries a non-nil error, so the
// incrementing branch could never run — correct in isolation, unreachable in
// situ, with a test passing on a state the program cannot produce.
// *(User-caught, twice; hence an explicit stage flag rather than a proxy for
// one.)*
//
//	!reached               → the attempt says NOTHING about VK's intent: hold
//	reached, show ""       → VK answered, and answered "no challenge": count it
//	show non-empty         → VK named a challenge: reset
func nextEmptyShowHint(reached bool, showType string, consecutive int) int {
	if showType != "" {
		return 0
	}
	if !reached {
		return consecutive
	}
	return consecutive + 1
}
