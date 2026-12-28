package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	neturl "net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	"github.com/google/uuid"
)

// ─── Non-anonymous (cookie) cred path ──────────────────────────────────────
//
// When VK disables anonymous call join (the 2026-06-24 outage: okcdn
// vchat.joinConversationByLink rejects every freshly-minted anon token with
// error.webrtc.auth.anonym_token.not_found), the only known working fallback
// is a LOGGED-IN VK web session: the user supplies a burner account's
// `remixsid` cookie, and we mint TURN creds as that authenticated user
// instead of anonymously.
//
// Recipe ported from ildarmaga/pwdtt-client commit 550a6cc:
//
//   remixsid → login.vk.com/?act=web_token            → web access_token
//            → api.vk.com/method/calls.getSettings      → OK.ru public_key
//            → api.vk.com/method/messages.getCallToken  → authed call token + okcdn base
//            → okcdn auth.anonymLogin (session_data carries auth_token) → session_key
//            → okcdn vchat.joinConversationByLink (session_key, NO anonymToken) → turn_server
//
// Default OFF — gated by SetVKCookieAuth(true, "remixsid=…") from the bridge,
// which the iOS app sets only when the user enables cookie auth in Settings
// and a harvested cookie is present. This trades anonymity for connectivity
// (see project_vk_turn_proxy_ios.md / progress_june_24_2026…). NOT for the
// default anonymous flow.

const (
	vkCookieAppID      = "6287487" // VK_WEB app_id (same as the legacy mint apps)
	vkCookieAPIVersion = "5.280"
	vkCookieAppVersion = "1.1"
	okAppKeyDefault    = "CGMMEJLGDIHBABABA"
	// vkCookieHost is the VK web domain for the cookie-auth endpoints + Origin/
	// Referer (login.<host>/?act=web_token, api.<host>/method/{calls.getSettings,
	// messages.getCallToken}). FLIPPED to vk.ru for VK's vk.com->vk.ru migration
	// (the anon path already uses api.vk.ru — same backend). One revert point:
	// set back to "vk.com" if a live VKAuth burner-login test shows vk.ru rejects
	// a session cookie issued on .vk.com. The cookie harvest already accepts both
	// .vk.com and .vk.ru domains, so whichever family VK lands the session on works.
	vkCookieHost = "vk.ru"
)

// Package-level cookie-auth state, set from the bridge (mirrors the
// forceLegacyCaptcha pattern). GetVKCreds consults these on fresh fetches.
var (
	cookieAuthEnabled atomic.Bool
	cookieHeaderStore atomic.Value // string — the raw Cookie header, e.g. "remixsid=…"
	cookieAuthFatal   atomic.Value // string — non-empty when the cookie was rejected/expired (re-login required)
	cookieLinksStore  atomic.Value // []string — call-link IDs for the multi-relay cookie pool

	cookieMu            sync.Mutex
	cookieCache         = map[string]*cookieCachedCred{} // linkID -> last successful mint (multi-relay)
	cookieRelayList     []cookieRelayRef                 // deduped, ordered DISTINCT relay addrs (slot s -> [s])
	cookieRelaySeen     = map[string]bool{}              // relay-address dedup set
	cookieDiscoverIdx   int                              // # call links already minted for relay discovery
	cookieRelayAssigned = map[int]string{}               // slot -> the relay handed to it in this process (stable across refills while no other slot holds it)

	// cookieAssignMu guards cookieRelayAssigned ALONE and is never held across
	// I/O: the minter takes it for a moment under cookieMu, the pool under
	// cp.mu (syncMinterLocked → cookieNoteSlotRelay) — never cookieMu, which
	// the minter holds for the length of its HTTP request (the user's review
	// of 456: one slow mint held the whole pool for up to the fetch's 30 s).
	// Lock order: cookieMu → cookieAssignMu and cp.mu → cookieAssignMu; nothing
	// is taken under cookieAssignMu.
	cookieAssignMu sync.Mutex
)

// cookieKnowledge: what VK's answers have told the minter so far, for the pool to
// read WITHOUT a lock of the minter's — cookieMu is held for the length of a request,
// and the pool asks under its own lock, at every hand-out it might park
// (cookieNothingToHand). One immutable value behind one pointer, written under
// cookieMu at the end of everything that changes what it is made of
// (cookiePublishLocked).
type cookieKnowledge struct {
	calls  map[string]*TURNCreds // call → the latest credential VK gave for it (nil: none yet)
	relays []string              // the distinct relays VK has named, whichever request named them (cookieRelayList's addresses)
}

var cookieKnown atomic.Pointer[cookieKnowledge]

// cookiePublishLocked: the minter's knowledge as it stands now, for cookieKnown. Caller
// holds cookieMu.
func cookiePublishLocked() {
	k := &cookieKnowledge{calls: make(map[string]*TURNCreds, len(cookieCache))}
	for id, cc := range cookieCache {
		if cc != nil {
			k.calls[id] = cc.creds
		}
	}
	for _, ref := range cookieRelayList {
		k.relays = append(k.relays, ref.address)
	}
	cookieKnown.Store(k)
}

// cookieFreeFor: addr may be handed to slot — no other slot of the pool holds it
// (held), and it is not reserved for another slot in this process (assigned: two
// mints in flight must not take one relay). ONE question for the minter's choice
// and for what the pool is told of it (cookieNothingToHand).
func cookieFreeFor(slot int, held map[string]bool, assigned map[int]string, addr string) bool {
	if held[addr] {
		return false
	}
	for s, a := range assigned {
		if a == addr && s != slot {
			return false
		}
	}
	return true
}

// cookieNothingToHand: a mint for slot — one of VK's — would have nothing to hand, and
// no request to make that VK has not answered already: every call has been asked — by
// the discovery or by a request for other relays, each notes the relays it is told of —
// and its credential is one the pool hands out, and every relay they named is no use to
// this slot (noUse: another slot's; marked: one the pool will not dial yet — what the pool
// says) or reserved for another. Such a mint asks every call again, to be told what it was told (the dead-mint
// pause's own premise: VK keeps naming the same relays — credPool.worthMintingLocked);
// with calls that name ONE pair the slots beyond that pair stood vacant for good, and
// each asked every call anew inside the pause, one slot a floor: nine requests in two
// minutes with three calls (a review of 6553133). False for a fixed entry's slot,
// which wants a credential and no relay; false while a call is still to be asked, a
// credential is due, or a relay known is free — a mint has something to go on.
// waits: the relays known that ARE free for the slot and held back by a mark alone
// (marked) — when the first of them may be tried again there is something to hand, and
// nobody announces that moment but whoever asked here (credPool.healthParkLocked: the
// slot stands vacant, so no credential's own re-try names it — a connection slept
// to its own timer past a relay due half a minute earlier; a review of b7a5584).
// 🚫 Never cookieMu: the knowledge published (cookieKnown), and cookieAssignMu for a
// moment — the pool calls this under cp.mu.
func cookieNothingToHand(slot int, override []string, noUse []string, marked []string) (nothing bool, waits []string) {
	links, k, free, ok := cookieFreeRelaysFor(slot, override, noUse)
	if !ok {
		return false, nil
	}
	for _, l := range links {
		if !credsValid(k.calls[l]) {
			return false, nil
		}
	}
	for _, a := range free {
		if !slices.Contains(marked, a) {
			return false, nil
		}
		waits = append(waits, a)
	}
	return true, waits
}

// cookieFreeRelaysFor: the relays the minter knows that are FREE for slot, one of VK's — no other slot's (noUse), reserved
// for no other in this process, no fixed entry of the list (a fixed entry is a fixed slot's, whoever VK hands it to) — with
// the calls and the knowledge they were read from, out of ONE look. ok false: nothing is known yet, or the slot is a fixed
// entry's, or stands under a fixed list. ONE answer for «has the minter nothing to hand this slot» (cookieNothingToHand)
// and «has it a relay to dial for this slot now» (cookieHasRelayFor). 🚫 Never cookieMu.
func cookieFreeRelaysFor(slot int, override []string, noUse []string) (links []string, k *cookieKnowledge, free []string, ok bool) {
	links, k = cookieLinks(), cookieKnown.Load()
	if k == nil || len(links) == 0 {
		return nil, nil, nil, false
	}
	heldSet := make(map[string]bool, len(noUse))
	for _, a := range noUse {
		heldSet[a] = true
	}
	if len(override) > 0 {
		fixed, vkTail := (turnOverride{servers: override}).cookieShape()
		if slot < len(fixed) || !vkTail {
			return nil, nil, nil, false
		}
		for _, a := range fixed {
			heldSet[a] = true // a fixed entry is a fixed slot's, whoever VK hands it to
		}
	}
	assigned := cookieAssigned()
	for _, a := range k.relays {
		if cookieFreeFor(slot, heldSet, assigned, a) {
			free = append(free, a)
		}
	}
	return links, k, free, true
}

// cookieHasRelayFor: the minter knows a relay that a mint for slot — one of VK's — would hand and a connection could
// dial NOW: free for the slot (cookieFreeRelaysFor) and none of those the pool tells it to keep away from (avoid: under
// its quota clock, left unanswered, marked with no re-try due — credPool.quarantinedRelays). Narrower than «something to
// hand» (cookieNothingToHand's other side): a relay under its clock is something to hand — and what the mint then does
// is ask VK first, and land it to wait. The credential's term is not asked: a mint that renews one brings that relay
// all the same. 🚫 Never cookieMu — the pool calls this under cp.mu.
func cookieHasRelayFor(slot int, override []string, noUse []string, avoid []string) bool {
	_, _, free, _ := cookieFreeRelaysFor(slot, override, noUse)
	for _, a := range free {
		if !slices.Contains(avoid, a) {
			return true
		}
	}
	return false
}

// cookieMintCall asks VK for one call's credential. A variable for the tests (set
// and read under cookieMu).
var cookieMintCall = getVKCredsViaCookies

// cookieRequests counts the requests made: whether a mint made any is how a mint that
// failed is told from one that was held off. Guarded by cookieMu.
var cookieRequests int

// cookieAnswers counts the requests VK ANSWERED with a credential: whether a mint got
// one is how a credential VK has just vouched for is told from one out of the cache
// (TURNCreds.unasked). Guarded by cookieMu.
var cookieAnswers int

// cookieRequestEnded: when the latest request to VK ended, for whichever call and whatever
// came of it — a mint whose own time began before that has waited for it, or made it
// (cookieAskWordLocked). Guarded by cookieMu.
var cookieRequestEnded time.Time

// cookieAnswerBegan, cookieAnswerEnded: the two ends of the latest request VK answered
// (cookieRefreshLocked) — what a mint hands the pool with its credential. Guarded by cookieMu.
var cookieAnswerBegan, cookieAnswerEnded time.Time

// cookieCachedCred caches one call's minted (multi-relay) cred so both of its
// relays are served from a single mint until the cred nears expiry.
type cookieCachedCred struct {
	creds *TURNCreds // the last VK gave; nil: none yet
	at    time.Time  // when VK was asked last, whatever came of it (cookieAskAgainFloor)
	err   error      // what came of it, if nothing did
}

// askedJustNow: VK was asked for this call a moment ago — whatever it answered, it is
// not asked again yet.
func (cc *cookieCachedCred) askedJustNow() bool {
	return time.Now().Before(cc.askFrom())
}

// askFrom: the moment from which VK may be asked for this call (the zero time: at any).
// 🚫 "A credential to go on with" is what the POOL would hand out (credsValid), not one
// that has not expired: inside its last half hour it is nobody's, and the seconds'
// floor is for whoever has nothing (a review of 4ba4c87).
func (cc *cookieCachedCred) askFrom() time.Time {
	if cc == nil || cc.at.IsZero() {
		return time.Time{}
	}
	if credsValid(cc.creds) {
		return cc.at.Add(cookieAskAgainFloor)
	}
	return cc.at.Add(cookieAskAnewFloor)
}

// vkAnsweredError: a mint that handed NO credential — and in which VK answered a request all
// the same. asked, answered: the two ends of the latest such request. The error is the
// mint's own, word for word; what it carries beside is VK's word that the network works,
// which the pool takes with a failed fetch as with a credential
// (credPool.noteFetchFailedLocked).
//
// 🚫 That word travelled on the credential alone (TURNCreds.unasked). Two calls that name
// one pair, both relays held by other slots, one of them left unanswered: the third
// slot's mint asked VK twice, was answered twice, found no free relay and failed — and
// the pool, told nothing, left the streak open and the relay out of every hand-out. And
// a mint whose first call answers and whose slot's own call then hangs ends the same
// way: VK asked ten times in twenty minutes, answered ten times, nobody back (a review
// of c2f44d0).
type vkAnsweredError struct {
	asked, answered time.Time
	err             error
}

func (e *vkAnsweredError) Error() string { return e.err.Error() }
func (e *vkAnsweredError) Unwrap() error { return e.err }

// mintHeldOffError: the mint was NOT tried — VK had been asked for the call a moment
// ago, or the caller's time was over before its turn came. `until` is when it may be
// tried. 🚫 Not a failed mint: the pool puts a slot whose mint failed out for two minutes
// (beginMintPauseLocked), and a slot for which nobody asked VK was put out just the same
// — a start with a network event inside the floor's five seconds lost the second of
// its two slots to it, and two minutes (a review of 4ba4c87).
type mintHeldOffError struct {
	until time.Time
	err   error // what stands in its stead: the failure VK was asked in vain with, …
	late  bool  // the caller's time was over (cookieTimeLeft), not the floor's in force
}

func (e *mintHeldOffError) Error() string { return "not asked again yet: " + e.err.Error() }
func (e *mintHeldOffError) Unwrap() error { return e.err }

// cookieAskAgainFloor: VK is not asked for the same call again sooner than this
// behind the last time, however many relays the pool would rather avoid — a network
// that comes and goes asks at every change. Half a minute is what the pool itself
// waits behind a second change (cascadePauseDuration).
const cookieAskAgainFloor = 30 * time.Second

// cookieAskAnewFloor is the floor for a call with no credential to go on with: none was
// ever given, or the pool hands it out no more. It stops the slots that come one behind
// another with the same question; a slot it turns away may try when it ends
// (mintHeldOffError).
const cookieAskAnewFloor = 5 * time.Second

// cookieLeastTime: with less than this left of a caller's time VK is not asked — a
// request takes about a second, and one cut short by its caller would stand on record
// as VK's failure to answer for that call.
const cookieLeastTime = 2 * time.Second

// cookieMintTime is what a mint is given by whoever asks for one (the pool's two fetches,
// the app's probe): a caller's deadline that far ahead is the mint's whole time — and less
// of it is what a wait for cookieMu, or a request before, has left (cookieAskWordLocked).
const cookieMintTime = 30 * time.Second

// cookieAskAgainTimeout bounds such a request: it takes about a second, and while it
// is out its connection waits and the other slots' mints with it — behind a change of
// network VK may not answer at all, and there is a credential to fall back on.
const cookieAskAgainTimeout = 10 * time.Second

// cookieRelayRef pins a distinct TURN relay address to the call link that
// provides it (used to mint/refresh that relay's cred).
type cookieRelayRef struct {
	address string
	linkID  string
}

// ErrCookieRejected signals that the logged-in cookie is no longer accepted by
// VK (expired, invalidated, or incomplete) — re-login is required. It is
// distinct from a transient network error: GetVKCreds latches it into the
// cookie-auth fatal state (surfaced via Stats.AuthError) so the extension can
// stop the tunnel with a clear message instead of spinning on a dead cookie.
var ErrCookieRejected = errors.New("vk cookie rejected: expired/invalid/incomplete (re-login required)")

// SetVKCookieAuth enables/disables the cookie (logged-in) cred path and sets
// the Cookie header + the call links (one per relay-cluster — see
// cookieCredForSlot). Called from bridge.go (wgSetVKCookieAuth). Clears any
// prior fatal latch + the per-link mint cache — a (re)configure means the app
// supplied a fresh cookie / changed mode / changed the link set.
func SetVKCookieAuth(enabled bool, cookieHeader string, links []string) {
	cookieAuthEnabled.Store(enabled)
	cookieHeaderStore.Store(strings.TrimSpace(cookieHeader))
	cookieAuthFatal.Store("")
	norm := make([]string, 0, len(links))
	notVK := 0
	for _, l := range links {
		// Cookie mode joins VK calls with the signed-in account. A VK
		// WorkSpace link is not one: its code must never be asked of VK as a
		// call id (the call list may hold both kinds — the first line decides
		// the kind when cookie mode is off).
		if kind, _ := parseCallLink(l); kind != callLinkVK {
			notVK++
			continue
		}
		if id := cookieLinkID(l); id != "" {
			norm = append(norm, id)
		}
	}
	if notVK > 0 && enabled {
		log.Printf("vk: cookie auth: %d of the %d call links are VK WorkSpace links — not used in cookie mode", notVK, len(links))
	}
	cookieLinksStore.Store(norm)
	cookieMu.Lock()
	cookieCache = map[string]*cookieCachedCred{}
	cookieFirstTurnAt = map[string]time.Time{}
	cookieTurnKept = map[string]time.Time{}
	cookieRequestEnded = time.Time{}
	cookieRelayList = nil
	cookieRelaySeen = map[string]bool{}
	cookieDiscoverIdx = 0
	cookieAssignMu.Lock()
	cookieRelayAssigned = map[int]string{}
	cookieAssignMu.Unlock()
	cookiePublishLocked()
	cookieMu.Unlock()
}

// cookieNoteSlotRelay: the pool tells the minter what slot dials now under a
// TURN override list ("" — nothing): the reservation follows the placement
// and the re-binding (credPool.syncMinterLocked). The minter records its own
// pick through it too. Takes cookieAssignMu alone — 🚫 never cookieMu, which
// the minter holds across its HTTP request (the user's review of 456).
func cookieNoteSlotRelay(slot int, relay string) {
	cookieAssignMu.Lock()
	defer cookieAssignMu.Unlock()
	if relay == "" {
		delete(cookieRelayAssigned, slot)
		return
	}
	cookieRelayAssigned[slot] = relay
}

// cookieAssigned: a copy of the reservations, read under cookieAssignMu for
// a moment — what the minter decides by (under cookieMu, so two mints never
// decide at once; the pool's placement re-checks the truth under cp.mu).
func cookieAssigned() map[int]string {
	cookieAssignMu.Lock()
	defer cookieAssignMu.Unlock()
	out := make(map[int]string, len(cookieRelayAssigned))
	for s, a := range cookieRelayAssigned {
		out[s] = a
	}
	return out
}

func cookieLinks() []string {
	if v, ok := cookieLinksStore.Load().([]string); ok {
		return v
	}
	return nil
}

// cookieLinkID extracts a bare join-link id from a full URL or an id.
func cookieLinkID(s string) string {
	id := strings.TrimSpace(s)
	if i := strings.LastIndex(id, "join/"); i >= 0 {
		id = id[i+len("join/"):]
	}
	id = strings.TrimRight(id, "/")
	if i := strings.IndexAny(id, "?#"); i > 0 {
		id = id[:i]
	}
	return id
}

// cookieCredForSlot returns a SINGLE-relay TURN cred for pool slot `slot`. It
// discovers the set of DISTINCT relay addresses across the configured call links
// (minting each call once, and deduping by address), then maps slot s -> the s-th
// distinct relay. This guarantees no
// two slots share a (okcdn_userid, relay) bucket (each its own ~10-allocation
// quota; 2026-06-28 finding), even if okcdn hands overlapping relays across calls
// or fewer than 2 per call. If there are fewer distinct relays than slot+1, the
// slot is left unfilled with a clear error (instead of a 486 collision). Mints
// are cached per link and re-minted near expiry. NO captcha.
//
// With a TURN override list (2026-10-19) the slots are made of the LIST
// instead: slot s → its s-th relay, each its own (okcdn_userid, relay) quota —
// any VK credential works on any VK relay (measured) — and a list shorter than
// the slots asked for leaves the rest unfilled, as a short relay set does.
//
// `held` (2026-10-20) is what the pool already holds on its OTHER slots —
// loaded from disk, seeded by the app, minted earlier — and is never handed
// to this slot: the discovery list knows only this process's mints, and a
// slot loaded from the previous run (the user's run 9: slot 2 on a relay the
// mint then returned for slot 8 — one user id, one quota, 486 on the second)
// or the app's seed are not in it. A slot keeps the relay it was given while
// no other slot holds it (`cookieRelayAssigned`); the s-th distinct relay is
// still preferred when it is free, so a pool minted from scratch is shaped
// as before. Nothing free: the slot is left unfilled, the message says why.
//
// `avoid` (the pool's relays whose seats may still be held, or that refused the
// account) and the slots that hold theirs can cover every relay known here — and then
// VK is ASKED AGAIN, one call after another, until it names one that is free
// (cookieAskAgainLocked). 🚫 Not served
// from the mint of minutes ago: "a call's relays are stable across re-mints" was
// measured in June 2026 and is over — twenty-seven mints of one account in two days
// of December named fifty-two relays. A second change of network put both slots'
// re-mints back on the very relays it had lost, and the tunnel waited 46 and 60 s
// for their seats; the first one, with nothing in this cache yet, was back in three
// (a phone, build 519). Asked with none to be had at all as well: behind a change over
// two calls it is the order of the re-mints that decides whether the last slot finds
// its relays avoided or held — and a slot left unfilled is out for a mint's pause.
func cookieCredForSlot(ctx context.Context, slot int, override []string, held []string, avoid []string, unanswered []string) (cred *TURNCreds, mintErr error) {
	ch := vkCookieHeader()
	if ch == "" {
		return nil, fmt.Errorf("no VK cookie stored: %w", ErrCookieRejected)
	}
	links := cookieLinks()
	if len(links) == 0 {
		return nil, fmt.Errorf("cookie auth: no call links configured")
	}
	if slot < 0 {
		slot = 0
	}

	heldSet := make(map[string]bool, len(held))
	for _, a := range held {
		if a != "" {
			heldSet[a] = true
		}
	}
	// free: not held by another slot of the pool, not handed to another slot
	// in this process (two mints in flight must not take one relay). The
	// reservations read under cookieAssignMu (cookieAssigned), the decision
	// under cookieMu.
	free := func(addr string) bool { return cookieFreeFor(slot, heldSet, cookieAssigned(), addr) }

	// The list in cookie mode (turnOverride.cookieShape): the FIXED entries
	// take the slots 0..m-1; `$vkurls` takes every slot from m on — VK's
	// distinct relays, the discovery below with the slot counted from m.
	fixed, vkTail := (turnOverride{servers: override}).cookieShape()
	vslot := slot
	cookieMu.Lock()
	defer cookieMu.Unlock()
	defer cookiePublishLocked() // (before the unlock: what this mint learnt, for the pool — cookieKnown)
	// A mint that hands no credential may have heard VK all the same, and says so with its
	// error (vkAnsweredError). Behind the two below: they settle what the error IS.
	answers := cookieAnswers
	defer func() {
		if cred == nil && mintErr != nil && cookieAnswers != answers {
			mintErr = &vkAnsweredError{asked: cookieAnswerBegan, answered: cookieAnswerEnded, err: mintErr}
		}
	}()
	// Which of the two a mint left with nothing is: one that failed, or one held off.
	// 🚫 Having asked and met the floor is to have failed: a request of its own that
	// failed has that very floor behind it, and a slot held off by it would ask anew
	// every five seconds for as long as VK is down. But a mint that asked until its TIME
	// ran out is not done: the next worker goes on from the call it stopped at (a review
	// of 88dbeea) — and is as long about it, so that is no hurry either.
	before := cookieRequests
	defer func() {
		var off *mintHeldOffError
		if errors.As(mintErr, &off) && cookieRequests != before && !off.late {
			mintErr = off.err
		}
	}()
	// What this mint hands back says whether VK answered FOR IT: a credential out of
	// the cache — VK not asked, or asked in vain — is no answer of VK's, and the pool
	// takes none from it (credPool.noteFetchAnsweredLocked).
	defer func() {
		if cred != nil {
			cred.unasked = cookieAnswers == answers
			if !cred.unasked {
				// …and WHEN: the latest request VK answered in this mint — not
				// the mint's own two ends (it may have waited its turn for
				// cookieMu, and gone on to a call that did not answer).
				cred.vkAsked, cred.vkAnswered = cookieAnswerBegan, cookieAnswerEnded
			}
		}
	}()
	if len(override) > 0 {
		if slot >= len(fixed) && !vkTail {
			return nil, fmt.Errorf("cookie auth: the TURN override names %d relay(s) — slot %d unfilled (add relays to the list, or lower Connections)", len(fixed), slot)
		}
		if slot >= len(fixed) {
			vslot = slot - len(fixed)
			for _, a := range fixed {
				heldSet[a] = true // a fixed entry is a fixed slot's, whoever VK hands it to
			}
		}
	}
	if len(override) > 0 && slot < len(fixed) {
		override := fixed
		// The slot's entry: the one it was given before while the list still
		// names it and no other slot holds it, else its own index's, else the
		// first free — never one another slot holds (the user's review of 454:
		// a list resolved in another order made the index a twin of the slot
		// whose ten leases sit on that relay). None free: unfilled.
		relay := ""
		inList := func(a string) bool {
			for _, o := range override {
				if o == a {
					return true
				}
			}
			return false
		}
		// freeIn: free, and a reservation held by a slot BEYOND the list
		// reserves nothing — that slot dials nothing (the user's review of
		// 455: the list shrunk, slot 1's old reservation of B kept slot 0's
		// mint from B).
		freeIn := func(addr string) bool {
			if heldSet[addr] {
				return false
			}
			for s, a := range cookieAssigned() {
				if a == addr && s != slot && s < len(override) {
					return false
				}
			}
			return true
		}
		switch a := cookieAssigned()[slot]; {
		case a != "" && inList(a) && freeIn(a):
			relay = a
		case freeIn(override[slot]):
			relay = override[slot]
		default:
			for _, o := range override {
				if freeIn(o) {
					relay = o
					break
				}
			}
		}
		if relay == "" {
			return nil, fmt.Errorf("cookie auth: the TURN override names %d relay(s), every one held by another slot — slot %d unfilled (add relays to the list, or lower Connections)", len(override), slot)
		}
		cookieNoteSlotRelay(slot, relay)
		call := links[slot%len(links)]
		var kept time.Time // a call keeps its first turn till then (cookieTurnKept)
		if slices.Contains(unanswered, relay) {
			// Attempts on this slot's relay went unanswered and nothing has given a
			// verdict (credPool.unansweredRelays). The slot has no other relay to be
			// handed — what the pool lacks is word that the network works, and a
			// credential out of the cache is none: VK is asked, at its floor.
			// Answered, the streak ends and the relay is dialled again; unanswered,
			// the slot has what it had. 🚫 Not cut short: the credential in the
			// cache is no way on, and a VK that takes eleven seconds was asked
			// thirty times in twenty minutes and never heard. 🚫 And not the slot's
			// own call whatever came of it last (cookieEvidenceOrderLocked).
			// 🚫 ONE call a mint, the first that may be asked in the order below — and
			// its credential is the slot's (any call's serves a fixed relay): behind
			// another call's answer the slot's own, with nothing good in the cache,
			// was asked as well — thirty seconds more, the minter held all the while
			// (a review of 84da4a5).
			var order []string
			order, kept = cookieEvidenceOrderLocked(links, slot%len(links))
			for _, l := range order {
				if cookieCache[l].askedJustNow() {
					continue
				}
				cookieAskWordLocked(ctx, l, ch, slot, true)
				call = l
				break
			}
		}
		// 🚫 While a turn is kept this mint asks VK NOTHING — not for a credential that is
		// due either. The slot's own call, with nothing good in the cache, was asked right
		// here, past the order that said «nobody»: the minter was held for as long as that
		// call takes to fail, and the worker behind came to the call that keeps the turn
		// with four seconds once more — ten times in seven minutes (a review of c2f44d0).
		// What the cache holds is read, any call's; with nothing good there the mint is
		// held off till the floor is over — not failed: nobody was asked.
		var creds *TURNCreds
		err := error(&mintHeldOffError{until: kept, err: errTurnKept})
		if kept.IsZero() {
			creds, err = cookieMintCachedLocked(ctx, call, ch)
		}
		if err != nil {
			// A fixed entry is no relay of any call's: whichever call has a credential
			// that is good serves it, as this slot's own would.
			for _, linkID := range links {
				if cc := cookieCache[linkID]; cc != nil && credsValid(cc.creds) {
					creds, err = cc.creds, nil
					break
				}
			}
		}
		if err != nil {
			return nil, err
		}
		return &TURNCreds{Username: creds.Username, Password: creds.Password, Address: relay, Addresses: []string{relay}}, nil
	}
	byAddr := func(addr string) (cookieRelayRef, bool) {
		for _, ref := range cookieRelayList {
			if ref.address == addr {
				return ref, true
			}
		}
		return cookieRelayRef{}, false
	}
	// credFor: a credential the pool will hand out, for addr — its own call's, else
	// another call's that VK named this address with as well. 🚫 The list keeps ONE call
	// an address (the first that named it), and that call's credential may be the one
	// that is over: a second call answered with the same pair and a good credential, and
	// the slot was turned away with it in the cache (a review of 1ca5a3d).
	credFor := func(addr string) *TURNCreds {
		own, _ := byAddr(addr)
		for _, linkID := range append([]string{own.linkID}, links...) {
			if cc := cookieCache[linkID]; cc != nil && credsValid(cc.creds) && (linkID == own.linkID || slices.Contains(cc.creds.Addresses, addr)) {
				return cc.creds
			}
		}
		return nil
	}
	// avoid: relays whose quota clock runs in the pool (quarantined) — another
	// distinct relay is preferred, one of these taken only when nothing else is
	// free (the user's runs 6–7 of 2026-10-30: a fresh mint onto a relay used
	// minutes ago parked for the rest of the window).
	avoidSet := make(map[string]bool, len(avoid))
	for _, a := range avoid {
		avoidSet[a] = true
	}
	pickWith := func(ok func(string) bool) (cookieRelayRef, bool) {
		if a, got := cookieAssigned()[slot]; got && ok(a) {
			if ref, got := byAddr(a); got {
				return ref, true
			}
		}
		if vslot < len(cookieRelayList) && ok(cookieRelayList[vslot].address) {
			return cookieRelayList[vslot], true
		}
		for _, ref := range cookieRelayList {
			if ok(ref.address) {
				return ref, true
			}
		}
		return cookieRelayRef{}, false
	}
	pick := func() (cookieRelayRef, bool) {
		if ref, ok := pickWith(func(a string) bool { return free(a) && !avoidSet[a] }); ok {
			return ref, true
		}
		return pickWith(free)
	}

	// Discover distinct relays lazily until the slot's own (the s-th) is known
	// and something is free, or every call link has been minted (no more
	// relays to find).
	ref, ok := pick()
	// 🚫 With a relay in hand the search is for the slot's OWN relay, the s-th — a
	// preference of shape — and nothing it meets further on takes back what it has: a
	// call that does not answer, or the caller's time running out, left the slot with
	// neither and out for two minutes, with a free relay just named (a review of
	// 88dbeea). Nor is it waited for longer than any request for another relay.
	// 🚫 In hand is a relay that is free, none to avoid, AND comes with a credential the
	// pool will hand out. A free relay whose credential is over is a request still to be
	// made, and may fail: counted as in hand, it cut the search at ten seconds — one
	// before the next call would have named a good pair — and left the slot with
	// nothing (a review of 1ca5a3d).
	// 🚫 And it is ANY such relay, looked for in the order relays are chosen in — not the
	// one pick() prefers alone: with the preferred one free and its credential over, and
	// another beside it ready, the search waited its whole time for a call that hung, and
	// with a second left turned the slot away (a review of 37a2728). ONE question for
	// every place that asks it: how long to wait for something better, what to take when
	// the time is out, what to take behind a request that failed.
	ready := func() (cookieRelayRef, *TURNCreds, bool) {
		r, got := pickWith(func(a string) bool { return free(a) && !avoidSet[a] && credFor(a) != nil })
		if !got {
			return cookieRelayRef{}, nil, false
		}
		return r, credFor(r.address), true
	}
	inHand := func() bool { _, _, got := ready(); return got }
	var kept time.Time // a call keeps its first turn till then (cookieTurnKept): this mint asks VK nothing
	for (len(cookieRelayList) <= vslot || !ok) && cookieDiscoverIdx < len(links) {
		// 🚫 Not past a turn kept, where what this mint has in hand is a relay left unanswered —
		// a search for VK's word, then: a call still to be discovered was asked here, in front
		// of the order that says «nobody». One request, not a loop — and enough to leave the
		// worker behind short of its time again (a review of a3fac4f). The call stays one to
		// discover, by whoever comes next.
		if ok && slices.Contains(unanswered, ref.address) {
			if _, kept = cookieEvidenceOrderLocked(links, vslot/2); !kept.IsZero() {
				break
			}
		}
		if err := cookieTimeLeft(ctx); err != nil {
			if inHand() {
				break
			}
			return nil, err // the call stays one to discover, by whoever comes next
		}
		linkID := links[cookieDiscoverIdx]
		cookieDiscoverIdx++
		look, done := ctx, func() {}
		if inHand() {
			look, done = context.WithTimeout(ctx, cookieAskAgainTimeout)
		}
		creds, err := cookieMintCachedLocked(look, linkID, ch)
		done()
		// A call did not answer. What is known is not lost by it: a relay in hand; a free
		// one whose credential is still to be asked for (below); and one the pool avoids
		// that has a good credential — the next mint would hand that very relay out, so
		// calling this one failed bought two minutes and nothing else.
		if err != nil && ok && (!avoidSet[ref.address] || credFor(ref.address) != nil) {
			log.Printf("vk-cookie: slot %d: looking for a relay of its own, a call did not answer (%v) — it takes one that is known", slot, err)
			break
		}
		if err != nil {
			// The call used the time up, and another may be asked — one still to be
			// discovered, or one known that the request for other relays would turn to:
			// late, the next worker goes on with it (the same rule as below).
			if late := cookieTimeLeft(ctx); late != nil && slices.ContainsFunc(links, func(l string) bool { return !cookieCache[l].askedJustNow() }) {
				return nil, late
			}
			return nil, err
		}
		cookieNoteRelaysLocked(creds, linkID) // (a mint cached before the list knew of it)
		ref, ok = pick()
	}
	// late: a call that might have been asked was not, for want of time — as
	// cookieTimeLeft says it.
	var late error
	if !ok || avoidSet[ref.address] {
		// From the call this slot's relays come from (two a call), and on. 🚫 Not so
		// where what is asked for is VK's word that the network works — the relay in
		// hand was left unanswered: any call's answer is that word, each ask has the
		// mint's whole time, and a call that fails slowly at the head of the list
		// took all of it every time — two such ahead of one that answers: asked
		// twenty times each in twenty minutes, the third never (a review of 84da4a5).
		order, word := make([]string, len(links)), ok && slices.Contains(unanswered, ref.address)
		for i := range links {
			order[i] = links[(vslot/2+i)%len(links)]
		}
		if word {
			order, kept = cookieEvidenceOrderLocked(links, vslot/2)
		}
		first := true // the first turn of a search for VK's word: the first call in that order that may be asked
		for _, linkID := range order {
			if !cookieCache[linkID].askedJustNow() {
				if err := cookieTimeLeft(ctx); err != nil {
					late = err
				}
			}
			// Cut short only with something to fall back on, and that is the relay THIS
			// mint will hand out — the one picked, with a credential that is good.
			// 🚫 Not "some free relay with a good credential, one to avoid included":
			// the pick may be another, whose credential is over, and behind the request
			// cut at ten seconds a relay to avoid is not what is taken in its place — the
			// slot was left with nothing a second before the call named a free pair (a
			// review of d3c5d26).
			var answered bool
			if word && !cookieCache[linkID].askedJustNow() {
				answered, first = cookieAskWordLocked(ctx, linkID, ch, slot, first), false
			} else {
				answered = cookieAskAgainLocked(ctx, linkID, ch, slot, ok && credFor(ref.address) != nil) // (an ask for VK's word is cookieAskWordLocked's, above, and is never cut short: a relay left unanswered is nothing to fall back on)
			}
			if !answered {
				continue
			}
			if ref, ok = pick(); ok && !avoidSet[ref.address] {
				break
			}
		}
	}
	if !ok {
		unfilled := fmt.Errorf("cookie auth: only %d distinct TURN relay(s) from %d call link(s), %d held by other slots — slot %d unfilled (add more/different calls, or lower Connections)", len(cookieRelayList), len(links), len(heldSet), slot)
		var from time.Time // when VK may be asked for the first of the calls: it may name a free relay
		for i, linkID := range links {
			if at := cookieCache[linkID].askFrom(); i == 0 || at.Before(from) {
				from = at
			}
		}
		// 🚫 With nothing to fall back on the call asked first has the mint's whole time,
		// and may use it up and fail: the calls behind it were not asked then, and the
		// mint is not done — it is LATE. Called failed, the slot was out for two minutes
		// beside a call that would have named a free pair in a moment (a review of
		// 37a2728). The next worker goes on: the call that has just failed is kept from
		// it by its floor.
		if late != nil {
			return nil, &mintHeldOffError{until: time.Now(), late: true, err: unfilled}
		}
		return nil, &mintHeldOffError{until: from, err: unfilled}
	}
	// 🚫 The same with a relay picked and no credential that is good for it: the only
	// thing left is to ask its call, and that call is the one this mint has just asked
	// in vain — its floor stands, and the mint read as one that asked and met the floor:
	// failed, two minutes, beside a call there was no time for that would have named a
	// free pair (a review of d3c5d26).
	if late != nil && credFor(ref.address) == nil {
		return nil, late
	}
	cookieNoteSlotRelay(slot, ref.address) // 🚫 before the request: a slot whose mint fails keeps its relay, and the next one asks another call
	creds := credFor(ref.address)
	if creds == nil {
		// The relay picked has no credential that is good: its call is asked — no longer
		// than for any better relay while another is in hand — and where VK does not
		// answer, the relay in hand is as good a seat. 🚫 Not one the pool avoids: it may
		// have refused the account, and the slot's own relay is tried again in two minutes.
		look, done := ctx, func() {}
		if inHand() {
			look, done = context.WithTimeout(ctx, cookieAskAgainTimeout)
		}
		// 🚫 …and not while a turn is kept: the relay's own call is not asked past it either
		// (the fixed slot's mint, above).
		err := error(&mintHeldOffError{until: kept, err: errTurnKept})
		if kept.IsZero() {
			creds, err = cookieMintCachedLocked(look, ref.linkID, ch)
		}
		done()
		if err != nil {
			other, c, got := ready()
			if !got {
				return nil, err
			}
			ref, creds = other, c
			cookieNoteSlotRelay(slot, ref.address)
		}
	}
	return &TURNCreds{
		Username:  creds.Username,
		Password:  creds.Password,
		Address:   ref.address,
		Addresses: []string{ref.address},
	}, nil
}

// cookieSeedCred is the app's probe in cookie mode: slot 0's credential as
// cookieCredForSlot gives it — and with it EVERY relay VK named for that call.
// cookieCredForSlot cuts a mint to the slot's one relay (a slot IS a relay),
// so the probe's answer named one relay, the app's seed carried one, and a cold
// pool had nowhere to go from it without asking VK again — while the mint the
// probe had just paid for named the others. The list goes back to the app in
// turn_addresses, returns in seeded_turn.addresses, and the pool makes the
// further relays slots of the seed's credential (credPool.seedSiblingsLocked).
// The credential's own relay stands first. The list is taken from the cached
// mint this very credential came from (its username) — never another call's.
func cookieSeedCred(ctx context.Context) (*TURNCreds, error) {
	creds, err := cookieCredForSlot(ctx, 0, nil, nil, nil, nil)
	if err != nil {
		return nil, err
	}
	cookieMu.Lock()
	defer cookieMu.Unlock()
	for _, cc := range cookieCache {
		if cc != nil && cc.creds != nil && cc.creds.Username == creds.Username {
			creds.Addresses = dedupeAddrs(append([]string{creds.Address}, cc.creds.Addresses...))
		}
	}
	return creds, nil
}

// cookieNoteRelaysLocked: the relays VK named with a mint of linkID join the list of
// distinct ones. Caller holds cookieMu.
func cookieNoteRelaysLocked(creds *TURNCreds, linkID string) {
	for _, addr := range creds.Addresses {
		if addr != "" && !cookieRelaySeen[addr] {
			cookieRelaySeen[addr] = true
			cookieRelayList = append(cookieRelayList, cookieRelayRef{address: addr, linkID: linkID})
		}
	}
}

// cookieAskAgainLocked asks VK for linkID anew, for slot — every relay known for it is
// one the pool avoids or another slot's — and reports whether it answered. The new mint takes the cached
// one's place: a credential is the account's, good on every relay of VK's. Not sooner
// than cookieAskAgainFloor behind the last time. 🚫 A failure is no failure of the
// slot's mint by itself, a rejected cookie included: the slot gets what it got before VK
// was asked at all — a credential on a relay whose seats will be let go, if one is
// known; a cookie that is dead is told when a credential is really due. Caller holds cookieMu.
//
// short: there is a credential to fall back on, and the request is given up after
// cookieAskAgainTimeout. 🚫 Without one it has the caller's whole time: there is nothing
// to hurry back to.
func cookieAskAgainLocked(ctx context.Context, linkID, ch string, slot int, short bool) bool {
	if cookieCache[linkID].askedJustNow() || cookieTimeLeft(ctx) != nil {
		return false // 🚫 asked in vain counts as asked: the slots of one change came one after another, each with a request of its own for every call (a review of 346d07d)
	}
	log.Printf("vk-cookie: every relay known for slot %d is one to avoid now or another slot's — asking VK for others", slot)
	if short {
		var cancel func()
		ctx, cancel = context.WithTimeout(ctx, cookieAskAgainTimeout)
		defer cancel()
	}
	if _, err := cookieRefreshLocked(ctx, linkID, ch); err != nil {
		log.Printf("vk-cookie: asked for other relays in vain (%v) — slot %d is left with what is known", err, slot)
		return false
	}
	return true
}

// cookieFirstTurnAt: when each call last HAD the first turn of a search for VK's word — was the
// first asked in a mint and had what a first turn is for, that mint's whole time
// (cookieEvidenceOrderLocked). Written by cookieAskWordLocked alone. Guarded by cookieMu.
var cookieFirstTurnAt = map[string]time.Time{}

// cookieAskWordLocked asks VK for linkID in a search for VK's word — for a fixed slot and for
// one of VK's alike — as the call with the FIRST turn of that search (first) or as one
// behind it, and books the turn if the call has HAD it. Reports whether VK answered. Caller
// holds cookieMu.
//
// 🚫 The turn is a chance to answer with the mint's whole time, and a mint's time begins
// before it has the lock: with two connections asking, one stands in the queue while the
// other's request is out. Booked where the call was merely FIRST in a mint: a call not asked
// at all — under two seconds left — had had its turn, and the next mint, with all its time,
// went back to the call that does not answer (asked twenty-one times in twenty minutes, the
// one that answers never); and a call that answers in eleven seconds, asked with the four
// left behind another's twenty-six, was cut by its caller's deadline and had had its turn
// just the same — asked twenty times, never heard (a review of abaf93e). So:
//   - not asked: nothing is booked;
//   - asked with less than a mint's time (cookieMintTime, cookieLeastTime short of it at
//     most — and nothing short of it where a request ended inside this mint's own time)
//     and cut by the caller's own deadline:
//     nothing is booked — the call keeps its turn (cookieTurnKept);
//   - asked and answered, or failed of ITSELF, with whatever time: booked — it has shown
//     what it does; and asked with the whole time and cut by the deadline: booked — it hangs.
//
// A call asked BEHIND the first has no turn to be booked — but cut on what the first left,
// it keeps the next one just the same. 🚫 With nothing kept for it: a call whose credential
// in the cache is over has a floor of five seconds and took the first turn of every mint,
// its twenty-six seconds each time; the call behind it, which answers in eleven, was asked
// with the four left, cut, and was under its own thirty-second floor when the next mint
// came — twenty-nine times in twenty minutes, never heard (found by the worlds of a stale
// cache, beside a review of c2f44d0).
//
// 🚫 The floor is another matter and stands for every request made (cookieCachedCred.at).
func cookieAskWordLocked(ctx context.Context, linkID, ch string, slot int, first bool) bool {
	requests, began := cookieRequests, time.Now()
	end, bounded := ctx.Deadline()
	// short: less than a mint's time — what a wait, or a request before, has left. The least
	// time is let pass (a lock taken, a moment of scheduling), 🚫 but not where a request is
	// KNOWN to have ended inside this mint's own thirty seconds: behind a call that failed of
	// itself in 1.8 s the worker in the queue had 28.3 s — the whole time by that margin — and
	// a call that answers in twenty-nine was cut, booked, and asked so ten times in ten
	// minutes (a review of c2f44d0).
	short := bounded && (end.Sub(began) < cookieMintTime-cookieLeastTime || cookieRequestEnded.After(end.Add(-cookieMintTime)))
	answered := cookieAskAgainLocked(ctx, linkID, ch, slot, false)
	switch {
	case cookieRequests == requests:
	case !answered && short && ctx.Err() != nil:
		cookieTurnKept[linkID] = cookieCache[linkID].askFrom()
	case first:
		cookieFirstTurnAt[linkID] = began
		delete(cookieTurnKept, linkID)
	}
	return answered
}

// cookieTurnKept: the calls that keep a first turn they were asked for on a remainder
// (cookieAskWordLocked), each with the moment it may be asked again — its floor behind
// that request. Guarded by cookieMu.
//
// 🚫 Until then NO call is asked for VK's word (cookieEvidenceOrderLocked). The request
// that was cut has its floor like any other, and a call under its floor is passed over
// for the turn: the next mint — the one with its whole time — went straight back to the
// call that had just failed, held the minter for as long as that takes, and the one behind
// it in the queue came to the call that answers with four seconds again. Keeping the turn
// alone left such a world: two calls that fail in twenty-six seconds about one that answers
// in eleven — asked twenty-eight times in twenty minutes, never heard (measured beside the
// review's remedy for abaf93e). A mint that asks nobody is over at once, so
// whoever comes behind it has its whole time — and the call its turn.
// 🚫 Only for THAT floor: a call that somebody else goes on asking is passed over as ever.
var cookieTurnKept = map[string]time.Time{}

// cookieEvidenceOrderLocked: the order in which the calls are asked when what is wanted
// is VK's word that the network works — any call's answer is that. From the slot's own
// call on, as ever, while VK's last answer for that call was no failure. Behind a
// failure the first turn — the mint's whole time — goes to the call that may be asked
// now and has gone longest without it (one that never had it, first); the others follow
// in their usual order, with what the calls before them leave. NONE — nobody is asked now,
// and `kept` says till when — while a call keeps a turn it could not use (cookieTurnKept):
// 🚫 for nothing, a credential that is due included (the callers).
//
// Two reviews: asked of the slot's own call alone, a call that had stopped answering
// was asked forty times in twenty minutes beside one that answered (cd56879); and
// taken by «the call that may be asked soonest», the turns went to whichever call had
// FAILED soonest — one that fails in twenty seconds ahead of one that answers in
// eleven left the second ten seconds, every time (84da4a5). Caller holds cookieMu.
func cookieEvidenceOrderLocked(links []string, own int) (order []string, kept time.Time) {
	order = make([]string, len(links))
	for i := range links {
		order[i] = links[(own+i)%len(links)]
	}
	if cc := cookieCache[order[0]]; cc == nil || cc.err == nil {
		return order, time.Time{}
	}
	for l, till := range cookieTurnKept {
		if !time.Now().Before(till) || !slices.Contains(links, l) {
			delete(cookieTurnKept, l)
			continue
		}
		if kept.IsZero() || till.Before(kept) {
			kept = till
		}
	}
	if !kept.IsZero() {
		return nil, kept // the turn is that call's, and it may not be asked yet: nobody is
	}
	turn := -1
	for i, l := range order {
		if !cookieCache[l].askedJustNow() && (turn < 0 || cookieFirstTurnAt[l].Before(cookieFirstTurnAt[order[turn]])) {
			turn = i
		}
	}
	if turn <= 0 {
		return order, time.Time{}
	}
	out := append(make([]string, 0, len(order)), order[turn])
	return append(append(out, order[:turn]...), order[turn+1:]...), time.Time{}
}

// errTurnKept: what a mint held off by a turn kept says (mintHeldOffError.err).
var errTurnKept = errors.New("vk-cookie: a call keeps its first turn — VK is not asked before that call may be")

// cookieRefreshLocked asks VK for linkID — the ONE place that does, for a mint that is
// due as for one that looks for other relays — and records what came of it: that it
// was asked, always; the credential and the relays it names TOGETHER, if it answered.
// 🚫 A failure leaves the credential of before. 🚫 And the relays are not the affair of
// the caller that looks for them alone: an ordinary renewal named C and D, kept the
// credential and forgot the relays, and a change of network seconds behind it found
// nothing but the A and B it had just lost (a review of 346d07d). Caller holds cookieMu.
//
// 🚫 A caller whose time is over asks nothing, and nothing is recorded: with three calls
// hanging the fourth was "asked" on a context that had ended, and the next worker, with
// all its time, was told that VK does not answer for it (a review of 4ba4c87).
func cookieRefreshLocked(ctx context.Context, linkID, ch string) (*TURNCreds, error) {
	if err := cookieTimeLeft(ctx); err != nil {
		return nil, err
	}
	cookieRequests++
	began := time.Now()
	creds, err := cookieMintCall(ctx, linkID, ch)
	cc := cookieCache[linkID]
	if cc == nil {
		cc = &cookieCachedCred{}
		cookieCache[linkID] = cc
	}
	cc.at, cc.err = time.Now(), err
	cookieRequestEnded = cc.at
	if err != nil {
		return nil, err
	}
	cookieAnswers++
	cookieAnswerBegan, cookieAnswerEnded = began, cc.at
	cc.creds = creds
	cookieNoteRelaysLocked(creds, linkID)
	return creds, nil
}

// cookieTimeLeft: nil while the caller has the time a request takes; else the mint is
// held off — it may be tried at once, by a caller with time of its own.
func cookieTimeLeft(ctx context.Context) error {
	err := ctx.Err()
	if end, ok := ctx.Deadline(); err == nil && ok && time.Until(end) < cookieLeastTime {
		err = context.DeadlineExceeded
	}
	if err == nil {
		return nil
	}
	return &mintHeldOffError{until: time.Now(), late: true, err: fmt.Errorf("its time was over before VK could be asked: %w", err)}
}

// cookieMintCachedLocked returns the cached (or freshly minted) multi-relay cred
// for a call link; re-mints when the cached cred nears expiry — unless VK has just
// failed to answer for that call: then its failure is this mint's too. Caller holds cookieMu.
func cookieMintCachedLocked(ctx context.Context, linkID, ch string) (*TURNCreds, error) {
	cc := cookieCache[linkID]
	if cc == nil || cc.creds == nil || cookieCredStale(cc.creds) {
		if cc != nil && cc.err != nil && cc.askedJustNow() {
			return nil, &mintHeldOffError{until: cc.askFrom(), err: cc.err}
		}
		return cookieRefreshLocked(ctx, linkID, ch)
	}
	return cc.creds, nil
}

// cookieCredStale reports whether a cached cookie cred is within the pool's
// expiry buffer of its VK-supplied expiry (encoded in Username) — i.e. it's time
// to re-mint the call. Unparseable expiry → not stale (let the pool drive refresh).
func cookieCredStale(creds *TURNCreds) bool {
	exp, ok := parseCredExpiry(creds.Username)
	if !ok {
		return false
	}
	return time.Until(exp) < credExpiryBuffer
}

func vkCookieHeader() string {
	if v, ok := cookieHeaderStore.Load().(string); ok {
		return v
	}
	return ""
}

// setCookieAuthFatal / clearCookieAuthFatal / CookieAuthFatalError manage the
// "cookie is dead" latch that the iOS app reads via Stats.AuthError.
func setCookieAuthFatal(msg string) { cookieAuthFatal.Store(msg) }

func clearCookieAuthFatal() { cookieAuthFatal.Store("") }

// CookieAuthFatalError returns a non-empty message when cookie auth has hit an
// unrecoverable rejection (the cookie expired/invalid). The extension surfaces
// it via GetStats and stops the tunnel with a user-readable message.
func CookieAuthFatalError() string {
	if v, ok := cookieAuthFatal.Load().(string); ok {
		return v
	}
	return ""
}

// GetVKCredsViaCookies is the exported wrapper used by the standalone
// tools/cookie_test harness (and any caller without its own context).
func GetVKCredsViaCookies(linkID, cookieHeader string) (*TURNCreds, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return getVKCredsViaCookies(ctx, linkID, cookieHeader)
}

func getVKCredsViaCookies(ctx context.Context, linkID, cookieHeader string) (*TURNCreds, error) {
	cookieHeader = strings.TrimSpace(cookieHeader)
	if cookieHeader == "" {
		return nil, fmt.Errorf("empty cookie")
	}
	joinLink := strings.TrimSpace(linkID)
	if joinLink == "" {
		return nil, fmt.Errorf("empty join link")
	}

	client := newFreshSessionClient()
	ua := GetSessionUserAgent()

	// doForm POSTs a form-encoded body to a VK/OK endpoint carrying the
	// logged-in session cookie (and an optional Bearer access token).
	doForm := func(endpoint string, form neturl.Values, bearer string) (map[string]interface{}, error) {
		req, err := fhttp.NewRequestWithContext(ctx, "POST", endpoint, strings.NewReader(form.Encode()))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("User-Agent", ua)
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Origin", "https://"+vkCookieHost)
		req.Header.Set("Referer", "https://"+vkCookieHost+"/")
		req.Header.Set("Cookie", cookieHeader)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, err
		}
		var out map[string]interface{}
		if err := json.Unmarshal(body, &out); err != nil {
			return nil, fmt.Errorf("json: %w body=%s", err, truncForLog(string(body), 200))
		}
		if os.Getenv("VK_COOKIE_DEBUG") == "1" {
			log.Printf("vk-cookie: POST %s -> %s", endpoint, truncForLog(string(body), 400))
		}
		return out, nil
	}

	// Step 1: web_token — exchange the session cookie for a web access token.
	log.Printf("vk-cookie: web_token...")
	webResp, err := doForm("https://login."+vkCookieHost+"/?act=web_token",
		neturl.Values{"version": {"1"}, "app_id": {vkCookieAppID}}, "")
	if err != nil {
		return nil, fmt.Errorf("web_token: %w", err)
	}
	vkToken, _ := cookieRespStr(webResp, "data", "access_token")
	if vkToken == "" {
		// Empty token == the cookie is no longer a valid session (or the
		// cookie set is incomplete). Wrap ErrCookieRejected so GetVKCreds
		// latches the fatal "re-login required" state (Stats.AuthError) rather
		// than spinning. Raw response attached for diagnosis.
		return nil, fmt.Errorf("%w: web_token empty access_token; resp=%s", ErrCookieRejected, truncRespMap(webResp))
	}

	// Step 2: calls.getSettings — OK.ru application public_key.
	settingsResp, err := doForm("https://api."+vkCookieHost+"/method/calls.getSettings",
		neturl.Values{"v": {vkCookieAPIVersion}}, vkToken)
	if err != nil {
		return nil, fmt.Errorf("calls.getSettings: %w", err)
	}
	if e := cookieAPIError(settingsResp); e != "" {
		return nil, fmt.Errorf("calls.getSettings: %s", e)
	}
	appKey, _ := cookieRespStr(settingsResp, "response", "settings", "public_key")
	if appKey == "" {
		appKey, _ = cookieRespStr(settingsResp, "response", "public_key")
	}
	if appKey == "" {
		appKey = okAppKeyDefault
	}

	// Step 3: messages.getCallToken — authed call token + okcdn base url.
	callTokResp, err := doForm("https://api."+vkCookieHost+"/method/messages.getCallToken",
		neturl.Values{"v": {vkCookieAPIVersion}, "env": {"production"}}, vkToken)
	if err != nil {
		return nil, fmt.Errorf("messages.getCallToken: %w", err)
	}
	if e := cookieAPIError(callTokResp); e != "" {
		return nil, fmt.Errorf("messages.getCallToken: %s", e)
	}
	authToken, err := cookieRespStr(callTokResp, "response", "token")
	if err != nil {
		return nil, fmt.Errorf("messages.getCallToken: no token (resp=%v)", truncRespMap(callTokResp))
	}
	apiBaseURL, err := cookieRespStr(callTokResp, "response", "api_base_url")
	if err != nil {
		return nil, fmt.Errorf("messages.getCallToken: no api_base_url")
	}
	apiBaseURL = strings.TrimRight(apiBaseURL, "/")
	if !strings.HasSuffix(apiBaseURL, "/fb.do") {
		apiBaseURL += "/fb.do"
	}

	// Step 4: OK.ru anonymLogin — session_data carries the authed call token
	// (this is what distinguishes the logged-in path from the anonymous one).
	deviceID := uuid.New().String()
	sessionData, _ := json.Marshal(map[string]interface{}{
		"version":        3,
		"device_id":      deviceID,
		"client_version": vkCookieAppVersion,
		"client_type":    "SDK_JS",
		"auth_token":     authToken,
	})
	loginResp, err := doForm(apiBaseURL, neturl.Values{
		"method":          {"auth.anonymLogin"},
		"application_key": {appKey},
		"format":          {"JSON"},
		"session_data":    {string(sessionData)},
	}, "")
	if err != nil {
		return nil, fmt.Errorf("auth.anonymLogin: %w", err)
	}
	if e := cookieOKError(loginResp); e != "" {
		return nil, fmt.Errorf("auth.anonymLogin: %s", e)
	}
	sessionKey, err := cookieRespStr(loginResp, "session_key")
	if err != nil {
		return nil, fmt.Errorf("auth.anonymLogin: no session_key (resp=%v)", truncRespMap(loginResp))
	}

	// Step 5: join — TURN creds via session_key (NO anonymToken).
	joinResp, err := doForm(apiBaseURL, neturl.Values{
		"method":          {"vchat.joinConversationByLink"},
		"session_key":     {sessionKey},
		"application_key": {appKey},
		"format":          {"JSON"},
		"joinLink":        {joinLink},
		"isVideo":         {"false"},
		"isAudio":         {"false"},
		"protocolVersion": {"5"},
		"capabilities":    {"2F7F"},
	}, "")
	if err != nil {
		return nil, fmt.Errorf("join: %w", err)
	}
	if e := cookieOKError(joinResp); e != "" {
		return nil, fmt.Errorf("join: %s", e)
	}
	user, err := cookieRespStr(joinResp, "turn_server", "username")
	if err != nil {
		return nil, fmt.Errorf("join: no turn_server.username (resp=%v)", truncRespMap(joinResp))
	}
	pass, err := cookieRespStr(joinResp, "turn_server", "credential")
	if err != nil {
		return nil, fmt.Errorf("join: no turn_server.credential")
	}
	addrs := parseTURNAddrsFromResp(joinResp)
	if len(addrs) == 0 {
		return nil, fmt.Errorf("join: turn_server.urls empty")
	}

	log.Printf("vk-cookie: SUCCESS user=%s addrs=%v", user, addrs)
	return &TURNCreds{Username: user, Password: pass, Address: addrs[0], Addresses: addrs}, nil
}

// ─── small local helpers ───────────────────────────────────────────────────

func cookieRespStr(resp map[string]interface{}, keys ...string) (string, error) {
	var cur interface{} = resp
	for _, k := range keys {
		m, ok := cur.(map[string]interface{})
		if !ok {
			return "", fmt.Errorf("expected map at %q, got %T", k, cur)
		}
		cur = m[k]
	}
	s, ok := cur.(string)
	if !ok {
		return "", fmt.Errorf("expected string, got %T", cur)
	}
	return s, nil
}

// cookieAPIError extracts a VK API error ({"error":{"error_code":N,...}}).
func cookieAPIError(resp map[string]interface{}) string {
	errObj, ok := resp["error"].(map[string]interface{})
	if !ok {
		return ""
	}
	code, _ := errObj["error_code"].(float64)
	msg, _ := errObj["error_msg"].(string)
	if code == 0 && msg == "" {
		return ""
	}
	return fmt.Sprintf("error_code=%.0f %s", code, msg)
}

// cookieOKError extracts an OK.ru/okcdn error (top-level {"error_code":N,...}).
func cookieOKError(resp map[string]interface{}) string {
	code, ok := resp["error_code"].(float64)
	if !ok || code == 0 {
		return ""
	}
	msg, _ := resp["error_msg"].(string)
	return fmt.Sprintf("error_code=%.0f %s", code, msg)
}

func parseTURNAddrsFromResp(resp map[string]interface{}) []string {
	ts, ok := resp["turn_server"].(map[string]interface{})
	if !ok {
		return nil
	}
	urls, ok := ts["urls"].([]interface{})
	if !ok {
		return nil
	}
	var out []string
	for _, u := range urls {
		s, ok := u.(string)
		if !ok {
			continue
		}
		clean := strings.Split(s, "?")[0]
		addr := strings.TrimPrefix(strings.TrimPrefix(clean, "turn:"), "turns:")
		out = append(out, addr)
	}
	return out
}

func truncForLog(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func truncRespMap(m map[string]interface{}) string {
	b, _ := json.Marshal(m)
	return truncForLog(string(b), 240)
}
