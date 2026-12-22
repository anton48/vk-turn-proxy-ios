package main

// csqtt as the app's sixth transport — stage 5, variant B (2026-09-06).
//
// This file is ADDITIONS ONLY: its own handle registry and its own exports,
// and nothing in bridge.go changes. The Swift side holds a TunnelBackend
// enum whose kind decides which family of exports a handle is passed to, so
// a csqtt handle is never looked up in the WireGuard registry or vice versa
// (the two count from 1 independently, on purpose — the enum carries the
// kind, a number never does).
//
// What differs from the WireGuard path: there is no WireGuard device. The
// csqtt server hands the client a tunnel IP and DNS (TUNCONF), the client
// carries RAW IP packets over N TURN allocations, and this file pumps them
// between the TUN descriptor iOS gives us and csqtt.Client. Credentials
// come from the SAME pool policy as the native transport (proxy.CredPool:
// 10 allocations per identity, one relay anonymously, the cold-start cap,
// the grower's pace, the on-disk cache, cookie auth, the TURN override),
// through an adapter that turns the pool's slot into csqtt's credential
// lease. The pool uses its OWN cache file until D unifies the two.

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/logging"
	"golang.org/x/sys/unix"

	"github.com/cacggghp/vk-turn-proxy/pkg/csqtt"
	"github.com/cacggghp/vk-turn-proxy/pkg/proxy"

	"golang.zx2c4.com/wireguard/tun"
)

// csqttMTU is the tunnel MTU csqtt runs at: the server's TUN is 1300 and a
// larger packet from our side is dropped there (a 1280-byte QUIC initial
// does NOT fit under it either — 1300 minus the raw-IP framing the server
// counts; measured 2026-09-05). The user's explicit MTU still wins on the
// Swift side, as it does for WRAP-A.
const csqttMTU = 1300

// csqttTunOffset is where a packet starts inside the pump buffers. Darwin's
// utun wants the 4-byte address-family header in front of every packet, and
// wireguard-go's tun reads and writes it at offset-4 — so the offset must be
// at least 4. 16 is what wireguard-go itself uses.
const csqttTunOffset = 16

// csqttMaxPacket bounds one packet in the pumps. The tunnel MTU is 1300, but
// the TUN can hand us anything up to 64 KiB; a packet the server would drop
// is dropped here, with the counter, rather than growing the buffers.
const csqttMaxPacket = 65536

// csqttPrefix is the tunnel address's prefix length in the network settings.
// TUNCONF carries a bare IP; the server's subnet is a /24 with the gateway
// at .1 (stage 3, the console client).
const csqttPrefix = "/24"

// csqttConfig is what csqttStart reads out of the SAME proxy_config JSON the
// WireGuard path is given: the shared fields under their existing names plus
// the csqtt ones. json.Unmarshal ignores what it does not know on both
// sides, so ProxyConfig in bridge.go is untouched.
type csqttConfig struct {
	Server   string `json:"peer_addr"`       // the csqtt server, host:port (the profile's "Proxy Server")
	Password string `json:"csqtt_password"`  // HKDF input for the wire key AND GETCONF authentication
	DeviceID string `json:"csqtt_device_id"` // stable per install: the server binds an unbound password to it
	// Generation is the protocol the server speaks: "" or "2.1.9" — pkg/csqtt, as
	// every config before the field; "2.5" — pkg/csqtt25 (csqtt25_bridge.go). The
	// two are different protocols: a server answers the other one with silence.
	Generation string `json:"csqtt_generation"`

	VKLink                  string              `json:"vk_link"`
	NumConns                int                 `json:"num_conns"`
	UseUDP                  bool                `json:"use_udp"`
	InnerTrafficLog         bool                `json:"inner_traffic_log"`    // the once-a-minute inner traffic line (pkg/proxy/innertraffic.go); absent = off
	BoundedWrites           bool                `json:"csqtt_bounded_writes"` // pkg/csqtt/stall.go; absent = the unbounded write
	TurnServer              string              `json:"turn_server"`
	TurnPort                string              `json:"turn_port"`
	TurnServers             []string            `json:"turn_servers"` // the override as a LIST of host:port (2026-10-19); wins over the pair
	CredPoolCooldownSeconds int                 `json:"cred_pool_cooldown_seconds"`
	VKHostIPs               map[string][]string `json:"vk_host_ips"`
	SeededTURN              *struct {
		Address   string   `json:"address"`
		Username  string   `json:"username"`
		Password  string   `json:"password"`
		Addresses []string `json:"addresses,omitempty"` // as the native bridge's
	} `json:"seeded_turn"`
	UseCookieAuth      bool `json:"use_cookie_auth"`
	ForceLegacyCaptcha bool `json:"force_legacy_captcha"`
}

// csqttClient is what the bridge needs from csqtt.Client — an interface so
// the lifecycle can be tested against a fake on the host, where no VK relay
// answers.
type csqttClient interface {
	WritePacket(pkt []byte) error
	ReadPacket(ctx context.Context) ([]byte, error)
	Close() error
	Stats() csqtt.Stats
	Config() csqtt.ConfigResponse
	OnPathChange()
	WakeHealthCheck()
	Done() <-chan struct{}
	Err() error
}

// csqttDial is csqtt.Dial behind a variable, replaceable by tests.
var csqttDial = func(ctx context.Context, cfg csqtt.Config) (csqttClient, error) {
	c, err := csqtt.Dial(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// csqttNewPool is proxy.NewCredPool behind a variable, so tests can hand the
// pool a fetcher that mints nothing.
var csqttNewPool = func(ctx context.Context, cfg proxy.CredPoolConfig) *proxy.CredPool {
	return proxy.NewCredPool(ctx, cfg)
}

// packetDevice is the part of tun.Device the pumps use.
type packetDevice interface {
	Read(bufs [][]byte, sizes []int, offset int) (int, error)
	Write(bufs [][]byte, offset int) (int, error)
	Events() <-chan tun.Event
	Close() error
}

// csqttOpenTun wraps an ALREADY DUPLICATED descriptor as a utun device.
// Behind a variable so tests can substitute a socketpair-backed device with
// the same Read/Write contract; the production one is wireguard-go's
// darwin tun, which reads the address-family header itself.
var csqttOpenTun = func(dupFd int) (packetDevice, error) {
	f := os.NewFile(uintptr(dupFd), "/dev/tun")
	dev, err := tun.CreateTUNFromFile(f, 0)
	if err != nil {
		f.Close()
		return nil, err
	}
	return dev, nil
}

// csqttAcquireBackstop is how long the credential adapter waits for a slot
// before asking the pool again when no broadcast wakes it (a lost wake-up
// is then a delay, not a hang). Doubles up to csqttAcquireBackstopMax.
var (
	csqttAcquireBackstop    = 250 * time.Millisecond
	csqttAcquireBackstopMax = 5 * time.Second
)

// csqttSeededSettle mirrors wgStartVKBootstrap: with a seeded credential the
// first allocation would go out within milliseconds of extension launch,
// while iOS is still applying the VPN policy for the .connecting transition —
// the kernel then kills that socket mid-handshake. Without a seed the
// extension's own VK fetch provides the delay implicitly.
var csqttSeededSettle = 1500 * time.Millisecond

// csqttPumpJoinBudget bounds how long csqttTurnOff waits for the pumps after
// the client and the device are closed.
const csqttPumpJoinBudget = 2 * time.Second

// csqttDialJoinBudget bounds how long csqttTurnOff waits for a dial still in
// flight to come back after the cancel, so that the client it may return is
// closed BEFORE TurnOff returns (a stop in .connecting is exactly that
// moment). Dial answers a cancel at once; only the resolver is not
// cancellable. A variable so a test can shrink it.
var csqttDialJoinBudget = 2 * time.Second

// csqttEntry is one csqtt tunnel: its pool, its client once dialed, its
// device once attached, and the terminal error if it has one.
type csqttEntry struct {
	id      int32
	ctx     context.Context
	cancel  context.CancelFunc
	pool    *proxy.CredPool
	started time.Time
	mtu     int // the tunnel MTU of this tunnel's generation, for the provision

	dialed   chan struct{} // closed when csqttDial returned, either way
	clientMu sync.Mutex
	client   csqttClient // guarded by clientMu: set once by the start goroutine on success, nil before and on failure
	fatal    atomic.Pointer[string]

	devMu sync.Mutex
	dev   packetDevice
	pumps sync.WaitGroup

	// pump counters, reported through csqttLogPathSnapshot and the stop line
	tunIn, tunOut, tunTooBig, sendErr atomic.Int64
}

// fail records the tunnel's terminal error (first one wins) and ends its
// lifetime: Dial returns, the pumps stop, csqttWaitReady answers -1 and
// csqttGetError carries the text to Swift.
func (e *csqttEntry) fail(err error) {
	if err == nil {
		return
	}
	msg := csqttReason(err)
	if e.fatal.CompareAndSwap(nil, &msg) {
		log.Printf("csqtt: tunnel %d: TERMINAL: %s", e.id, msg)
	}
	e.cancel()
}

// csqttReason turns the client's terminal errors into what the user must
// DO — the app shows this text on the main screen. The server's own reasons
// are one word each (reference_csqtt_protocol_v3): device_mismatch is the
// one a link recipient hits, because a csqtt:// link carries no device id
// while the server may already have bound the password to one.
func csqttReason(err error) string {
	var denied *csqtt.DeniedError
	if errors.As(err, &denied) {
		switch denied.Reason {
		case "device_mismatch":
			return "the server has this password bound to ANOTHER Device ID. Enter that Device ID in this server's settings (Settings › server › Device ID), or ask the server's admin for a fresh password."
		case "wrong_password":
			return "the server rejected the password."
		case "expired":
			return "this password has expired on the server."
		case "invalid_worker_count":
			return "the server refuses this many connections — lower Connections in the server's settings."
		default:
			return "the server refused the session (" + denied.Reason + ")."
		}
	}
	if errors.Is(err, csqtt.ErrNoConfig) {
		return "the server has no tunnel address left for this device (its pool is full)."
	}
	return err.Error()
}

func (e *csqttEntry) errText() string {
	if p := e.fatal.Load(); p != nil {
		return *p
	}
	return ""
}

var (
	csqttTunnels   = make(map[int32]*csqttEntry)
	csqttTunnelsMu sync.Mutex
	csqttNextID    int32 = 1
)

// publishClient makes the client the dial returned visible to the handle's
// readers — unless the tunnel was cancelled first, in which case it stays
// the goroutine's to close. 🚨 The start goroutine publishes while Swift may
// already be calling wake / path-change / stats / snapshot / provision on
// the handle from its own callbacks (the race detector flagged
// WakeHealthCheck against the assignment, 2026-09-06), so every reader goes
// through clientNow; `dialed` orders only the readers that waited on it.
// And TurnOff cancels BEFORE it reads the field: this check-and-set is
// atomic with that read, so exactly one of them closes the client in every
// interleaving — a stop that lands between the dial's return and the
// publication included, which a check outside the lock left as a leak.
// The pumps take the client once, at attach, and never read the field.
func (e *csqttEntry) publishClient(ctx context.Context, c csqttClient) bool {
	e.clientMu.Lock()
	defer e.clientMu.Unlock()
	if ctx.Err() != nil {
		return false
	}
	if csqttAfterPublishCheck != nil {
		csqttAfterPublishCheck()
	}
	e.client = c
	return true
}

// Test hooks, nil in production. csqttAfterPublishCheck runs right after
// publishClient's ctx check and before the assignment — the instant a stop
// must not be able to slip into; csqttAfterAttachLookup runs in csqttAttach
// after the handle was resolved and before the device section — the same
// instant for the device.
var (
	csqttAfterPublishCheck func()
	csqttAfterAttachLookup func()
)

func (e *csqttEntry) clientNow() csqttClient {
	e.clientMu.Lock()
	defer e.clientMu.Unlock()
	return e.client
}

func csqttLookup(handle int32) *csqttEntry {
	csqttTunnelsMu.Lock()
	defer csqttTunnelsMu.Unlock()
	return csqttTunnels[handle]
}

// csqttPoolAdapter turns proxy.CredPool's slot into csqtt's credential lease.
type csqttPoolAdapter struct {
	pool  *proxy.CredPool
	fatal func(error)
	// sleep knows whether the process slept longer than an allocation lives
	// (csqtt_ghost.go); nil = never (a test that has no clock to drive).
	sleep *csqttSleepWatch
	// hold and clock are the tests': zero and nil = csqttGhostHold and the wall
	// clock. Fields of THIS adapter, not package variables — the leases of a
	// client that outlived its test read them from other goroutines.
	hold  time.Duration
	clock func() time.Time
}

func (a *csqttPoolAdapter) wallNow() time.Time {
	if a.clock != nil {
		return a.clock()
	}
	return csqttWallClock()
}

func (a *csqttPoolAdapter) ghostHold() time.Duration {
	if a.hold > 0 {
		return a.hold
	}
	return csqttGhostHold
}

// creds is csqtt.Config.Creds. Worker ids are 1-based, the pool's connIdx
// 0-based: worker k → k−1, so ten workers share one credential exactly as
// ten connections do. The pool never blocks: it answers "paused for the
// path-change settle", "cold-start cap — parking" or "no slot available"
// and the caller parks on SlotAvailable — which is taken BEFORE the failed
// Acquire, because a broadcast between the failure and the wait would
// otherwise be missed (the timer backstop turns that into a delay, never a
// hang). A captcha, a dead call link or a rejected cookie is TERMINAL for
// the tunnel: csqtt has no WebView to show, so the tunnel stops with the
// reason instead of retrying for the whole bootstrap budget.
func (a *csqttPoolAdapter) creds(ctx context.Context, workerID int) (csqtt.Credential, error) {
	idx := workerID - 1
	if idx < 0 {
		idx = 0
	}
	wait := csqttAcquireBackstop
	for {
		avail := a.pool.SlotAvailable()
		addr, creds, slot, err := a.pool.Acquire(idx)
		if err == nil {
			var once sync.Once
			var allocated atomic.Bool
			var madeAt atomic.Int64               // when the relay accepted the allocation, wall clock
			var outOfReach atomic.Pointer[string] // why the relay did not confirm the deallocate, if it did not
			var dialBegan atomic.Int64            // when this lease's dial began (Allocated says it)
			stamp := a.pool.HandStamp(idx)        // THIS hand-out's: what the lease reports later is about it
			return csqtt.Credential{
				TURNCredentials: csqtt.TURNCredentials{Username: creds.Username, Password: creds.Password, Address: addr},
				// A worker releases its lease right behind closing its relay — the
				// deallocate written. The VK relay keeps such a seat on the quota for
				// a second more, so a lease that HELD an allocation is released
				// behind that second (the pool goes on counting the seat); one whose
				// allocation never came about is released at once (seatcool.go).
				//
				// And one whose allocation the relay did not confirm released (a UDP
				// leg: the deallocate answered 437, or not at all) keeps its seat
				// counted for as long as that allocation can live on — csqtt_ghost.go.
				Release: func() {
					once.Do(func() {
						switch why := outOfReach.Load(); {
						case !allocated.Load():
							a.pool.Release(slot, creds, addr)
						case why != nil:
							csqttReleaseOutOfReach[*proxy.TURNCreds](a.pool, a.sleep, workerID, slot, creds, addr, time.Unix(0, madeAt.Load()), a.wallNow(), a.ghostHold(), *why)
						default:
							a.pool.ReleaseGivenBack(slot, creds, addr, time.Now())
						}
					})
				},
				Failed: func(err error, began time.Time) { a.refused(workerID, idx, slot, stamp, creds, addr, began, err) },
				Allocated: func(began time.Time) {
					madeAt.Store(a.wallNow().UnixNano())
					dialBegan.Store(began.UnixNano())
					allocated.Store(true)
					a.pool.NoteAllocatedAt(slot, creds, addr, began, stamp)
				},
				OutOfReach: func(why string) { outOfReach.Store(&why) },
				// The session is up: the server answered through this relay. A
				// relay marked for refusing the server (refused, below) has passed
				// its recovery check — the mark goes, as it does for native.
				Established: func() { a.pool.NotePeerUp(idx, stamp, addr, time.Unix(0, dialBegan.Load())) },
			}, nil
		}
		if terminal := csqttTerminalCredError(err); terminal != nil {
			a.fatal(terminal)
			return csqtt.Credential{}, terminal
		}
		select {
		case <-avail:
		case <-time.After(wait):
		case <-ctx.Done():
			return csqtt.Credential{}, ctx.Err()
		}
		if wait < csqttAcquireBackstopMax {
			wait *= 2
		}
	}
}

// refused is Credential.Failed: the relay's refusal becomes the pool's own
// bookkeeping, exactly as Proxy's SRTP session does — a 486 marks the slot
// saturated (its allocations are used up; the next Creds comes from another
// slot or a fresh mint), a 401/403 invalidates it (the credential is dead).
// A relay that never ANSWERED (a dial timeout, the retransmissions run out)
// is told to the pool's relay health — the worker's next credential names
// the next relay, and a relay is marked unreachable with evidence
// (relayhealth.go). Anything else is the worker's to retry. 🚨
// Without this the pool never hears of the refusal and hands the same
// exhausted credential back to the same worker on every retry — its slot
// selection cannot act on what it is not told (the user's review,
// 2026-09-06: two 486s, one mint, zero saturated slots).
func (a *csqttPoolAdapter) refused(workerID, connIdx, slot int, stamp uint64, creds *proxy.TURNCreds, addr string, attempt time.Time, err error) {
	switch {
	case proxy.IsRelayUnanswered(err):
		a.pool.NoteRelayUnanswered(connIdx, slot, creds, addr, attempt, err)
	case proxy.IsPeerRefused(err):
		// The relay answered the dial's CreatePermission for the csqtt server
		// with a refusal: its own word that it will not relay to this peer —
		// the pool marks it at once and the worker's next credential names
		// another relay (proxy's peerrefused.go). Before the auth case: a 403
		// on the permission is no dead credential.
		a.pool.NotePeerRefused(connIdx, addr, attempt)
	case proxy.IsQuotaError(err):
		cd := a.pool.MarkSaturatedAt(slot, creds, addr, attempt, stamp) // ordered by when the worker's dial began (the old network's 486 changes nothing), and the lease's own hand-out named
		log.Printf("csqtt: worker %d: TURN allocate quota error (486) on slot %d (cooldown %s) — the next credential comes from another slot",
			workerID, slot, cd.Round(time.Second))
	case proxy.IsAuthError(err):
		a.pool.InvalidateSlot(slot, creds)
		log.Printf("csqtt: worker %d: TURN auth error on slot %d — invalidated", workerID, slot)
	}
}

// csqttTerminalCredError names the credential failures no retry can fix
// from inside the extension; nil for the pool's transient answers.
func csqttTerminalCredError(err error) error {
	var captcha *proxy.CaptchaRequiredError
	if errors.As(err, &captcha) {
		return errors.New("VK requires a captcha to mint relay credentials. csqtt cannot show it here — enable VK account auth in Settings, or connect once with the SRTP transport (which can), then try csqtt again.")
	}
	var call *proxy.CallUnavailableError
	if errors.As(err, &call) {
		return fmt.Errorf("VK call link is unusable: %s", call.Error())
	}
	if msg := proxy.CookieAuthFatalError(); msg != "" {
		return fmt.Errorf("VK session rejected or expired (%s). Re-login in Settings.", msg)
	}
	return nil
}

// csqttNextIdentity is the (generation, salt) pair for a NEW session. The
// server keys its epoch on the pair and replaces every older session of the
// device when a different one arrives; the generation is kept strictly
// increasing across connects by persisting the last one beside the cred
// cache (the reference client persists a counter for the same reason).
func csqttNextIdentity(dir string) (uint64, string) {
	var prev uint64
	path := ""
	if dir != "" {
		path = filepath.Join(dir, "csqtt-generation")
		if b, err := os.ReadFile(path); err == nil {
			prev, _ = strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		}
	}
	gen, salt := csqtt.NewIdentity(prev)
	if path != "" {
		if err := os.WriteFile(path, []byte(strconv.FormatUint(gen, 10)), 0o600); err != nil {
			log.Printf("csqtt: could not persist the generation: %v", err)
		}
	}
	return gen, salt
}

// csqttCacheDir is where the pool's cache and the generation live: the App
// Group directory the log file is in, or nothing (no persistence) when
// Swift has not set a log path.
func csqttCacheDir() string { return logDir() }

// Starts a csqtt tunnel: the credential pool now, the client in a goroutine
// (credentials, N allocations, GETCONF → TUNCONF). No TUN yet. Returns a
// handle at once, -1 on unparseable JSON, -2 when the server or the
// password is missing. Observe progress with csqttWaitReady.
//
//export csqttStart
func csqttStart(proxyConfigJSON *C.char) C.int32_t {
	return C.int32_t(csqttStartImpl(C.GoString(proxyConfigJSON)))
}

func csqttStartImpl(proxyConfigJSON string) int32 {
	var cfg csqttConfig
	if err := json.Unmarshal([]byte(proxyConfigJSON), &cfg); err != nil {
		log.Printf("csqttStart: invalid config JSON: %v", err)
		return -1
	}
	if cfg.Server == "" || cfg.Password == "" {
		log.Printf("csqttStart: server (peer_addr) and csqtt_password are required")
		return -2
	}
	// The inner traffic line is the process's, as on the native path: this
	// start says what the profile asks for, on or off.
	proxy.SetInnerTrafficLog(cfg.InnerTrafficLog)
	gen25, known := csqttGeneration(cfg.Generation)
	if !known {
		log.Printf("csqttStart: refused — the config names a protocol generation this build does not know: %q", cfg.Generation)
		return -2
	}
	if gen25 {
		cfg.NumConns = csqtt25Workers(cfg.NumConns)
	} else {
		if cfg.NumConns <= 0 {
			cfg.NumConns = 1
		}
		if cfg.NumConns > csqtt.MaxWorkers {
			cfg.NumConns = csqtt.MaxWorkers
		}
	}

	// The same process-wide switches wgStartVKBootstrap applies: the
	// pre-resolved VK hosts (the extension cannot resolve them itself before
	// setTunnelNetworkSettings), the captcha-path flag, and cookie auth OFF
	// unless asked (the extension process is reused across connects). The
	// host map is REPLACED by this configuration's, an empty one included: it
	// belongs to the start, never to an earlier one.
	proxy.SetVKHostIPs(cfg.VKHostIPs)
	proxy.SetForceLegacyCaptcha(cfg.ForceLegacyCaptcha)
	if !cfg.UseCookieAuth {
		proxy.SetVKCookieAuth(false, "", nil)
	}

	dir := csqttCacheDir()
	cachePath := ""
	if dir != "" {
		// Its OWN file: two pools writing creds-pool.json in one process
		// would overwrite each other (the extension is reused across
		// connects). D unifies the pools and the file.
		cachePath = filepath.Join(dir, "creds-pool-csqtt.json")
	}
	var seed *proxy.TURNCreds
	if cfg.SeededTURN != nil && cfg.SeededTURN.Address != "" {
		// The seed has always named its own relay in Addresses here; the app's
		// list, when it sends one, follows it.
		seed = proxy.SeedCreds(cfg.SeededTURN.Address, cfg.SeededTURN.Username, cfg.SeededTURN.Password,
			append([]string{cfg.SeededTURN.Address}, cfg.SeededTURN.Addresses...))
		log.Printf("csqttStart: using pre-fetched TURN creds (addr=%s)", seed.Address)
	}

	ctx, cancel := context.WithCancel(context.Background())
	pool := csqttNewPool(ctx, proxy.CredPoolConfig{
		VKLink:      cfg.VKLink,
		NumConns:    cfg.NumConns,
		Cooldown:    time.Duration(cfg.CredPoolCooldownSeconds) * time.Second,
		CachePath:   cachePath,
		TurnServer:  cfg.TurnServer,
		TurnPort:    cfg.TurnPort,
		TurnServers: cfg.TurnServers,
		SeededTURN:  seed,
		ControlTCP:  !cfg.UseUDP,
	})
	e := &csqttEntry{ctx: ctx, cancel: cancel, pool: pool, started: time.Now(), dialed: make(chan struct{}), mtu: csqttMTU}
	if gen25 {
		e.mtu = csqtt25MTU
	}
	csqttTunnelsMu.Lock()
	e.id = csqttNextID
	csqttNextID++
	csqttTunnels[e.id] = e
	csqttTunnelsMu.Unlock()

	transport := "tcp"
	if cfg.UseUDP {
		transport = "udp"
	}
	// The bounded relay write (pkg/csqtt/stall.go): a relay that stops taking
	// bytes is judged after DefaultWriteStall and restarted, instead of holding
	// the whole uplink until the liveness rule does. The profile's switch; off —
	// or absent from an older config — is the unbounded write of every build
	// before 438.
	stall := time.Duration(0)
	if cfg.BoundedWrites {
		stall = csqtt.DefaultWriteStall
	}
	// 2.5 keeps no generation file: its engine takes the pair from the clock.
	var gen uint64
	var salt string
	if !gen25 {
		gen, salt = csqttNextIdentity(dir)
	}
	adapter := &csqttPoolAdapter{pool: pool, fatal: e.fail, sleep: &csqttSleepWatch{}}
	go adapter.sleep.run(ctx, csqttSleepStep)
	// Never the password: the config line Swift logs is the redacted one.
	if gen25 {
		log.Printf("csqttStart: tunnel %d: generation 2.5 — server=%s workers=%d relay=%s keys=auto mtu=%d cache=%v seeded=%v",
			e.id, cfg.Server, cfg.NumConns, transport, e.mtu, cachePath != "", seed != nil)
	} else {
		log.Printf("csqttStart: tunnel %d: server=%s device=%s workers=%d transport=%s write-bound=%s gen=%d cache=%v seeded=%v",
			e.id, cfg.Server, cfg.DeviceID, cfg.NumConns, transport, stall, gen, cachePath != "", seed != nil)
	}

	go func() {
		defer close(e.dialed)
		if seed != nil {
			select {
			case <-time.After(csqttSeededSettle):
			case <-ctx.Done():
				return
			}
		}
		server, err := csqttResolveServer(e.id, cfg.Server)
		if err != nil {
			e.fail(fmt.Errorf("csqtt server %q: %w", cfg.Server, err))
			return
		}
		var client csqttClient
		if gen25 {
			client, err = csqtt25Start(ctx, cfg, server, transport, adapter.creds)
		} else {
			client, err = csqttDial(ctx, csqtt.Config{
				Server: server, Password: cfg.Password, DeviceID: cfg.DeviceID,
				Generation: gen, Salt: salt, Workers: cfg.NumConns,
				Creds: adapter.creds, TURNTransport: transport, TURNLogLevel: logging.LogLevelWarn,
				WriteStall: stall,
				Logf:       log.Printf,
			})
		}
		if err != nil {
			e.fail(fmt.Errorf("csqtt: %w", err))
			return
		}
		// 🚨 A client that came back AFTER the tunnel was cancelled — TurnOff
		// during the dial, or Dial's select choosing TUNCONF over the
		// cancel when both were ready — has its own lifetime (Dial's ctx
		// only bounds the dial): nobody else will close it, and thirty
		// relays and their workers would live until jetsam.
		if !e.publishClient(ctx, client) {
			log.Printf("csqttStart: tunnel %d: dial finished after the stop — closing the client", e.id)
			_ = client.Close()
			return
		}
		// The first worker is live: the grower may fill the pool from here,
		// at the same pace the native transport's does.
		go pool.Grow(nil)
		// A client that stops on its own (DENIED is fatal for the whole
		// client) is a terminal failure Swift must hear about.
		go func() {
			select {
			case <-client.Done():
				if err := client.Err(); err != nil {
					e.fail(err)
				}
			case <-ctx.Done():
			}
		}()
		log.Printf("csqttStart: tunnel %d: ready (%s)", e.id, client.Config().Raw)
	}()
	return e.id
}

// Blocks up to timeoutMs for the first worker's TUNCONF: 1 ready, 0 still
// connecting, -1 terminal failure (csqttGetError has the text) or unknown
// handle.
//
//export csqttWaitReady
func csqttWaitReady(handle C.int32_t, timeoutMs C.int32_t) C.int32_t {
	return C.int32_t(csqttWaitReadyImpl(int32(handle), time.Duration(int64(timeoutMs))*time.Millisecond))
}

func csqttWaitReadyImpl(handle int32, timeout time.Duration) int32 {
	e := csqttLookup(handle)
	if e == nil {
		return -1
	}
	select {
	case <-e.dialed:
	case <-e.ctx.Done():
	case <-time.After(timeout):
		return 0
	}
	if e.errText() != "" || e.clientNow() == nil {
		return -1
	}
	return 1
}

// The provision the server handed the first worker, for the network
// settings: {"address":"<ip>/24","dns":"<a>[,<b>]","mtu":1300,"stream":"…"}.
// "" (caller frees) before ready or on an unknown handle.
//
//export csqttProvision
func csqttProvision(handle C.int32_t) *C.char {
	return C.CString(csqttProvisionImpl(int32(handle)))
}

func csqttProvisionImpl(handle int32) string {
	e := csqttLookup(handle)
	if e == nil {
		return ""
	}
	c := e.clientNow()
	if c == nil {
		return ""
	}
	return csqttProvisionJSON(c.Config(), e.mtu)
}

func csqttProvisionJSON(conf csqtt.ConfigResponse, mtu int) string {
	if conf.TunnelIP == "" {
		return ""
	}
	out := struct {
		Address string `json:"address"`
		DNS     string `json:"dns"`
		MTU     int    `json:"mtu"`
		Stream  string `json:"stream"`
	}{Address: conf.TunnelIP + csqttPrefix, DNS: conf.DNS, MTU: mtu, Stream: conf.StreamRevision}
	b, err := json.Marshal(out)
	if err != nil {
		return ""
	}
	return string(b)
}

// Attaches the TUN: duplicates tunFd (the caller keeps its own), wraps the
// duplicate as a utun device and starts the two pumps — ONE tun reader that
// is the only WritePacket caller, ONE ReadPacket loop writing to the tun —
// plus a drain of the device's event channel. 1 on success; -1 unknown
// handle, -2 already attached, not ready, or stopped, -3 dup failed, -4 the device.
//
//export csqttAttach
func csqttAttach(handle C.int32_t, tunFd C.int32_t) C.int32_t {
	return C.int32_t(csqttAttachImpl(int32(handle), int(tunFd)))
}

func csqttAttachImpl(handle int32, tunFd int) int32 {
	e := csqttLookup(handle)
	if e == nil {
		return -1
	}
	client := e.clientNow()
	if client == nil {
		log.Printf("csqttAttach: tunnel %d is not ready", e.id)
		return -2
	}
	if csqttAfterAttachLookup != nil {
		csqttAfterAttachLookup()
	}
	e.devMu.Lock()
	defer e.devMu.Unlock()
	// A stop that landed between the lookup above and this lock: TurnOff has
	// cancelled the ctx and read `dev` (nil) under devMu already, so a device
	// installed now would be nobody's to close — the dup'd TUN descriptor and
	// two pumps until jetsam. The check sits under the lock TurnOff reads
	// under, so exactly one of them owns the device.
	if e.ctx.Err() != nil {
		log.Printf("csqttAttach: tunnel %d is stopped — not attaching", e.id)
		return -2
	}
	if e.dev != nil {
		log.Printf("csqttAttach: tunnel %d already has a device", e.id)
		return -2
	}
	dupFd, err := dupFD(tunFd)
	if err != nil {
		log.Printf("csqttAttach: dup fd failed: %v", err)
		return -3
	}
	// Non-blocking, as wireguard-apple does before CreateTUNFromFile: the
	// reads then go through Go's poller and Close wakes the reader. A
	// blocking descriptor leaves the tun reader stuck in read(2) after
	// Close, and TurnOff would wait out its whole join budget.
	if err := unix.SetNonblock(dupFd, true); err != nil {
		log.Printf("csqttAttach: SetNonblock: %v", err)
		unix.Close(dupFd)
		return -3
	}
	dev, err := csqttOpenTun(dupFd)
	if err != nil {
		log.Printf("csqttAttach: open tun failed: %v", err)
		return -4
	}
	e.dev = dev
	e.pumps.Add(4)
	go e.pumpUp(dev, client)
	go e.pumpDown(dev, client)
	go e.drainEvents(dev)
	go e.logStatsEvery(client)
	log.Printf("csqttAttach: tunnel %d attached (fd %d → dup %d)", e.id, tunFd, dupFd)
	return 1
}

// csqttStatsEvery: the client's counters reach the log by themselves this
// often, as native's pathstats do. 🚨 The other two places that print them need
// an EVENT — a path change, the stop — and a log exported with the tunnel still
// up, from a run without a path change, had neither. A frozen process logs
// nothing; the ticker's first fire after an unfreeze is the line at the wake.
var csqttStatsEvery = 60 * time.Second

// logStatsEvery ends with the tunnel's context, and the stop joins it with the
// pumps.
func (e *csqttEntry) logStatsEvery(client csqttClient) {
	defer e.pumps.Done()
	tick := time.NewTicker(csqttStatsEvery)
	defer tick.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-tick.C:
			log.Printf("csqtt: pathstats tick: %s", csqttLine(client, e.tunIn.Load(), e.tunOut.Load()))
			if wire := csqttWireLine(client); wire != "" {
				log.Print(wire)
			}
		}
	}
}

// pumpUp: TUN → relays. The only caller of WritePacket (not concurrency-safe
// by contract). A packet the server would drop for size is counted and
// dropped here.
func (e *csqttEntry) pumpUp(dev packetDevice, client csqttClient) {
	defer e.pumps.Done()
	bufs := [][]byte{make([]byte, csqttTunOffset+csqttMaxPacket)}
	sizes := make([]int, 1)
	for {
		n, err := dev.Read(bufs, sizes, csqttTunOffset)
		if err != nil {
			if e.ctx.Err() == nil {
				log.Printf("csqtt: tunnel %d: tun read: %v", e.id, err)
			}
			return
		}
		if n == 0 {
			continue
		}
		pkt := bufs[0][csqttTunOffset : csqttTunOffset+sizes[0]]
		e.tunIn.Add(1)
		proxy.ObserveInnerOut(pkt)
		if err := client.WritePacket(pkt); err != nil {
			e.sendErr.Add(1)
		}
	}
}

// pumpDown: relays → TUN. csqtt's own out-queue (1024 packets, Dropped in
// its stats) is the bound on this side.
func (e *csqttEntry) pumpDown(dev packetDevice, client csqttClient) {
	defer e.pumps.Done()
	wbuf := make([]byte, csqttTunOffset+csqttMaxPacket)
	for {
		p, err := client.ReadPacket(e.ctx)
		if err != nil {
			return
		}
		if len(p) > csqttMaxPacket {
			e.tunTooBig.Add(1)
			continue
		}
		proxy.ObserveInnerIn(p)
		copy(wbuf[csqttTunOffset:], p)
		if _, err := dev.Write([][]byte{wbuf[:csqttTunOffset+len(p)]}, csqttTunOffset); err != nil {
			if e.ctx.Err() == nil {
				log.Printf("csqtt: tunnel %d: tun write: %v", e.id, err)
			}
			return
		}
		e.tunOut.Add(1)
	}
}

// drainEvents keeps the device's event channel from filling (wireguard-go's
// device would consume it; here nobody else does).
func (e *csqttEntry) drainEvents(dev packetDevice) {
	defer e.pumps.Done()
	for ev := range dev.Events() {
		log.Printf("csqtt: tunnel %d: tun event %v", e.id, ev)
	}
}

// Stops a csqtt tunnel: the client first (DISCONNECT best-effort, relays
// closed, bounded), then the device (which ends the tun reader), then the
// pumps are joined with a budget, then the pool writes its cache and stops
// minting. Safe on an unknown handle.
//
//export csqttTurnOff
func csqttTurnOff(handle C.int32_t) { csqttTurnOffImpl(int32(handle)) }

func csqttTurnOffImpl(handle int32) {
	csqttTunnelsMu.Lock()
	e, ok := csqttTunnels[handle]
	delete(csqttTunnels, handle)
	csqttTunnelsMu.Unlock()
	if !ok {
		return
	}
	started := time.Now()
	log.Printf("csqttTurnOff: tunnel %d stopping", e.id)
	e.cancel()
	// Ownership of the client is settled by publishClient's check-and-set
	// against the cancel above: a client published before the cancel is
	// closed HERE (its `dialed` is already closed, no wait), a client the
	// dial returns after the cancel is refused by publishClient and closed
	// by the start goroutine — never by both. The wait on `dialed` is so
	// that this call RETURNS only after that goroutine's own Close has run
	// (close(dialed) is deferred behind it): Swift's stopTunnel then
	// completes with the client down. Bounded: a dial that outlives the
	// budget closes its own client a moment later.
	select {
	case <-e.dialed:
	case <-time.After(csqttDialJoinBudget):
		log.Printf("csqttTurnOff: tunnel %d: the dial is still in flight after %s — its client will close itself", e.id, csqttDialJoinBudget)
	}
	if c := e.clientNow(); c != nil {
		// The client's counters, read BEFORE the Close — what Close leaves behind
		// is a torn-down client with nobody ready. 🚨 The snapshot below is
		// printed at PATH EVENTS alone, so without this line a run that has none —
		// a control that ends in a plain Disconnect — leaves no liveness counter
		// in its log at all (field, 2026-09-19: a pf-block control came back
		// without the one number that would have shown the re-sends acting).
		log.Printf("csqtt: pathstats at stop: %s", csqttLine(c, e.tunIn.Load(), e.tunOut.Load()))
		t := time.Now()
		_ = c.Close()
		log.Printf("csqttTurnOff: tunnel %d client.Close took %s", e.id, time.Since(t).Round(time.Millisecond))
	}
	e.devMu.Lock()
	dev := e.dev
	e.devMu.Unlock()
	if dev != nil {
		_ = dev.Close()
	}
	joined := make(chan struct{})
	go func() {
		e.pumps.Wait()
		close(joined)
	}()
	select {
	case <-joined:
	case <-time.After(csqttPumpJoinBudget):
		log.Printf("csqttTurnOff: tunnel %d pumps still running after %s — returning anyway", e.id, csqttPumpJoinBudget)
	}
	e.pool.Close()
	log.Printf("csqttTurnOff: tunnel %d stopped (total %s; tun in=%d out=%d toobig=%d senderr=%d)",
		e.id, time.Since(started).Round(time.Millisecond), e.tunIn.Load(), e.tunOut.Load(), e.tunTooBig.Load(), e.sendErr.Load())
}

// Path change (NWPathMonitor, satisfied on a real interface): the pool marks
// the slots in use and pauses acquires briefly, as it does for the native
// transport; the client takes a new identity and restarts every worker,
// releasing each old lease as its session ends.
//
//export csqttPathChanged
func csqttPathChanged(handle C.int32_t) { csqttPathChangedImpl(int32(handle)) }

func csqttPathChangedImpl(handle int32) {
	e := csqttLookup(handle)
	if e == nil {
		return
	}
	e.pool.OnPathChange()
	if c := e.clientNow(); c != nil {
		c.OnPathChange()
	}
}

// The iface=other transition (our own TUN briefly the default): extend the
// pool's acquire pause, as Proxy.OnPathTransition does, and nothing else.
//
//export csqttPathInTransition
func csqttPathInTransition(handle C.int32_t) {
	if e := csqttLookup(int32(handle)); e != nil {
		e.pool.ExtendPause(5 * time.Second)
	}
}

// Wake: every clock resets and every ready worker is probed; never waits for
// a relay write.
//
//export csqttWakeHealthCheck
func csqttWakeHealthCheck(handle C.int32_t) { csqttWakeHealthCheckImpl(int32(handle)) }

func csqttWakeHealthCheckImpl(handle int32) {
	if e := csqttLookup(handle); e != nil {
		if c := e.clientNow(); c != nil {
			c.WakeHealthCheck()
		}
	}
}

// One log line on demand, the csqtt shape of pathstats — Swift asks for it at
// every path event. The stop prints the same counters (csqttTurnOffImpl), and so
// does a ticker once a minute (logStatsEvery).
//
//export csqttLogPathSnapshot
func csqttLogPathSnapshot(handle C.int32_t, label *C.char) {
	csqttLogPathSnapshotImpl(int32(handle), C.GoString(label))
}

func csqttLogPathSnapshotImpl(handle int32, label string) {
	e := csqttLookup(handle)
	if e == nil {
		return
	}
	c := e.clientNow()
	if c == nil {
		log.Printf("csqtt: pathstats %s: not ready yet", label)
		return
	}
	log.Printf("csqtt: pathstats %s: %s", label, csqttLine(c, e.tunIn.Load(), e.tunOut.Load()))
}

// csqttLine is the counters' line of whichever generation the client is: a
// client that words its own (2.5's — another protocol, other counters) is
// asked for it, every other gets csqttStatsLine. The three places that print
// the counters all come through here.
func csqttLine(c csqttClient, tunIn, tunOut int64) string {
	if own, ok := c.(interface {
		StatsLine(tunIn, tunOut int64) string
	}); ok {
		return own.StatsLine(tunIn, tunOut)
	}
	return csqttStatsLine(c.Stats(), tunIn, tunOut)
}

// csqttWireLine is the tick's second line: the rhythm on the wire since the
// tick before, for a client that measures it (2.5's adapter); "" for one that
// does not. The tick's alone — the measure is a take, and the path-event
// snapshot and the stop must not start its next stretch.
func csqttWireLine(c csqttClient) string {
	if own, ok := c.(interface{ WireLine() string }); ok {
		return own.WireLine()
	}
	return ""
}

// csqttStatsLine is the ONE wording of the client's counters in the log: the
// path-event snapshot, the once-a-minute line and the stop line all print it, so
// whichever of them a log has is read by the same eye and the same grep — and a
// counter added here reaches all three.
func csqttStatsLine(s csqtt.Stats, tunIn, tunOut int64) string {
	return fmt.Sprintf("workers %d/%d ready (%d heard from lately), restarts %d, repairs %d, probes %d (+%d sent again, %d witnesses), rounds asked again %d, lost %d, deaf restart-alls %d; tun in=%d out=%d; write stalls %d, dead writes %d",
		s.Ready, s.Total, s.Live, s.Restarts, s.Repairs, s.Probes, s.Reprobes, s.Witnesses, s.RoundAsks, s.LostWorkers, s.DeafAll, tunIn, tunOut, s.WriteStalls, s.DeadWrites)
}

// Stats in the app's shape — the same struct the WireGuard path marshals,
// so the keys cannot drift from Swift's TunnelStats. active/total conns are
// LIVE/total workers (live = ready AND heard from lately — see csqtt.Stats),
// the RTT is the last relay allocation, reconnects are
// worker restarts; auth_error is the cookie latch exactly as on the native
// path (a csqtt terminal reason is csqttGetError's). "{}" on an unknown handle.
//
//export csqttGetStats
func csqttGetStats(handle C.int32_t) *C.char {
	return C.CString(csqttGetStatsImpl(int32(handle)))
}

func csqttGetStatsImpl(handle int32) string {
	e := csqttLookup(handle)
	if e == nil {
		return "{}"
	}
	b, err := json.Marshal(csqttAppStats(e))
	if err != nil {
		return "{}"
	}
	return string(b)
}

func csqttAppStats(e *csqttEntry) proxy.Stats {
	ps := e.pool.Stats()
	s := proxy.Stats{
		CredPoolFilled:         int32(ps.Available),
		CredPoolWithCreds:      int32(ps.WithCreds),
		CredPoolSize:           int32(ps.Size),
		CredPoolDistinctRelays: int32(ps.DistinctRelays),
		CredPoolQuotaRefusals:  ps.QuotaRefusals,
		CredPoolMintPausedSec:  int32((ps.MintPaused + time.Second - 1) / time.Second),
		TunnelUptimeSec:        int64(time.Since(e.started).Seconds()),
		// The cookie latch only, as on the native path: the app answers a
		// non-empty auth_error with its VK-session text and a disconnect.
		// csqtt's own terminal reason is csqttGetError's, which the
		// extension's watchdog turns into a stop with THAT reason.
		AuthError: proxy.CookieAuthFatalError(),
	}
	if c := e.clientNow(); c != nil {
		cs := c.Stats()
		s.TxBytes = cs.TxBytes
		s.RxBytes = cs.RxBytes
		// LIVE, not ready: a worker stays "ready" on an allocation the relay no
		// longer has (a freeze that outlasted it) until something restarts it,
		// and the screen once read 30/30 over a tunnel dead for three hours.
		s.ActiveConns = int32(cs.Live)
		s.TotalConns = int32(cs.Total)
		s.TurnRTTms = float64(cs.AllocateRTT) / 1e6
		s.Reconnects = cs.Restarts
	}
	return s
}

// The relay host to publish as serverAddress next time — the pool's answer,
// which is non-empty after a warm-cache start too. "" (caller frees) on an
// unknown handle.
//
//export csqttGetRelayIP
func csqttGetRelayIP(handle C.int32_t) *C.char {
	return C.CString(csqttGetRelayIPImpl(int32(handle)))
}

func csqttGetRelayIPImpl(handle int32) string {
	e := csqttLookup(handle)
	if e == nil {
		return ""
	}
	return e.pool.RelayIP()
}

// The terminal error, or "" (caller frees). Non-empty once csqttWaitReady
// has answered -1, or later when the client stopped on its own (DENIED).
//
//export csqttGetError
func csqttGetError(handle C.int32_t) *C.char {
	return C.CString(csqttGetErrorImpl(int32(handle)))
}

func csqttGetErrorImpl(handle int32) string {
	e := csqttLookup(handle)
	if e == nil {
		return ""
	}
	return e.errText()
}
