package main

/*
#include <stdint.h>
#include <stdlib.h>
#include <os/log.h>
#include <mach/mach.h>
#include <mach/task_info.h>

// Set GODEBUG=asyncpreemptoff=1 BEFORE Go runtime initializes.
// This prevents "fatal error: non-Go code disabled sigaltstack"
// on iOS Network Extensions where sigaltstack is disabled on some threads.
__attribute__((constructor))
static void disable_async_preempt(void) {
	setenv("GODEBUG", "asyncpreemptoff=1", 1);
}

// Write Go log messages to os_log (visible in Console.app)
static void go_os_log(const char *msg) {
	os_log_t log = os_log_create("com.vkturnproxy.tunnel", "go");
	os_log(log, "%{public}s", msg);
}

// Memory breakdown from Mach task_info(TASK_VM_INFO_DATA). Single
// kernel call returns all fields atomically (same snapshot moment) so
// Go side gets a coherent picture rather than separate calls per
// field. Returns all-zero struct on failure (caller treats as
// unavailable / skips logging).
//
// phys_footprint is the SAME number iOS jetsam evaluates against the
// per-process NE memory budget. The internal/external/reusable/
// compressed breakdown distinguishes Go-side from non-Go memory growth
// — added 2026-05-26 (build 138) after observing phys_footprint
// silently grow 22→50 MB in <50s with no log activity (jetsam at
// 16:26:45), which the Go-only memstats couldn't explain.
typedef struct {
	uint64_t phys_footprint;
	uint64_t internal;
	uint64_t external;
	uint64_t reusable;
	uint64_t compressed;
} go_vm_stats_t;

static go_vm_stats_t go_get_vm_stats(void) {
	task_vm_info_data_t info;
	mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
	go_vm_stats_t r = {0, 0, 0, 0, 0};
	kern_return_t kr = task_info(mach_task_self(), TASK_VM_INFO,
	                             (task_info_t)&info, &count);
	if (kr != KERN_SUCCESS) {
		return r;
	}
	r.phys_footprint = (uint64_t)info.phys_footprint;
	r.internal       = (uint64_t)info.internal;
	r.external       = (uint64_t)info.external;
	r.reusable       = (uint64_t)info.reusable;
	r.compressed     = (uint64_t)info.compressed;
	return r;
}
*/
import "C"

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/cacggghp/vk-turn-proxy/pkg/proxy"
	speedtestpkg "github.com/cacggghp/vk-turn-proxy/pkg/speedtest"
	"github.com/cacggghp/vk-turn-proxy/pkg/turnbind"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

// tunnelEntry holds a running tunnel's state.
type tunnelEntry struct {
	device *device.Device // guarded by tunnelsMu; written once by the attach (the device owns its bind)
	proxy  *proxy.Proxy   // set before the entry is registered; immutable after
}

// deviceNow is the ONLY way to read an entry's device. The attach installs
// it under tunnelsMu and wgTurnOff removes the entry under the same lock
// before reading it, so a stop that lands between the attach's pre-check
// and its install is seen by whichever runs second — the same window
// csqtt_bridge.go closed in build 364 (a device installed on a stopped
// tunnel is nobody's to close: the dup'd descriptor and wireguard-go's
// goroutines until the extension dies). Before this, TurnOff, wgSetConfig
// and wgGetConfig read the field bare, ordered only by Swift's call
// sequence (the review of 2026-09-06).
func (e *tunnelEntry) deviceNow() *device.Device {
	tunnelsMu.Lock()
	defer tunnelsMu.Unlock()
	return e.device
}

var (
	tunnels   = make(map[int32]*tunnelEntry)
	tunnelsMu sync.Mutex
	nextID    int32 = 1
)

// decodeWrapKey parses the hex string the user typed in Settings into
// the 32-byte key proxy.Config.WrapKey expects. Returns (nil, nil) when
// WRAP isn't requested so the typical no-WRAP setup hits no error path
// at all. Any non-empty error from the operator's input is logged and
// disables WRAP for the session — surfacing that in the extension log
// rather than failing silently inside proxy startup.
//
// Strips ALL whitespace from the input before hex decoding. Users
// frequently paste keys with a leading/trailing space (clipboard
// noise) or with internal spaces grouping the hex digits for
// readability. Both used to fail decoding with "encoding/hex: invalid
// byte: U+0020 ' '" — observed 2026-05-07. Any whitespace inside a
// hex key is unambiguously noise (no legitimate hex digit is whitespace),
// so silently stripping it is safe and correct.
func decodeWrapKey(useWrap bool, hexStr string) ([]byte, error) {
	if !useWrap {
		return nil, nil
	}
	hexStr = strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, hexStr)
	if hexStr == "" {
		return nil, fmt.Errorf("WRAP enabled but wrap_key_hex is empty")
	}
	key, err := hex.DecodeString(hexStr)
	if err != nil {
		return nil, fmt.Errorf("wrap_key_hex not valid hex: %w", err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("wrap_key_hex decodes to %d bytes (need 32)", len(key))
	}
	return key, nil
}

// ProxyConfig is the JSON config passed from Swift.
type ProxyConfig struct {
	VKLink      string   `json:"vk_link"`
	PeerAddr    string   `json:"peer_addr"`
	TurnServer  string   `json:"turn_server,omitempty"`
	TurnPort    string   `json:"turn_port,omitempty"`
	TurnServers []string `json:"turn_servers,omitempty"` // the override as a LIST of host:port (2026-10-19); wins over the pair
	UseDTLS     bool     `json:"use_dtls"`
	UseUDP      bool     `json:"use_udp"`
	// UseWrap enables the WRAP layer between DTLS and TURN ChannelData
	// (see proxy.Config.UseWrap and pkg/proxy/wrap.go). Requires the
	// peer server to be running cacggghp/vk-turn-proxy with matching
	// -wrap and -wrap-key flags (the upstream WRAP-aware build).
	//
	// NOTE 2026-05-20: WRAP no longer escapes VK's content classifier;
	// new code should set UseSrtp instead (see proxy.Config.UseSrtp).
	UseWrap bool `json:"use_wrap"`
	// WrapKeyHex is the 64-character hex encoding of the 32-byte
	// ChaCha20 shared key. Required when UseWrap is true and must
	// match the server's -wrap-key value exactly.
	WrapKeyHex string `json:"wrap_key_hex"`
	// SRTP-WRAP-S (samosvalishe/free-turn-proxy interop): UseWrapS turns on the
	// mode; ObfProfile picks the codec ("rtpopus"|"rtpopus2"|"rtpopus3");
	// ClientID is the first-DTLS-record allowlist id. Shared key = WrapKeyHex.
	UseWrapS   bool   `json:"use_wrap_s,omitempty"`
	ObfProfile string `json:"obf_profile,omitempty"`
	ClientID   string `json:"client_id,omitempty"`
	// UseSrtp enables the DTLS+SRTP transport (see pkg/proxy/srtpwrap
	// and proxy.Config.UseSrtp). Requires the peer server to be running
	// anton48/vk-turn-proxy add-server-srtp-layer with the -srtp flag.
	UseSrtp                 bool `json:"use_srtp"`
	NumConns                int  `json:"num_conns,omitempty"`
	CredPoolCooldownSeconds int  `json:"cred_pool_cooldown_seconds,omitempty"`
	// VKHostIPs is a hostname→[]IP map pre-resolved by the main app
	// before startVPNTunnel. The extension can't resolve VK hosts on
	// its own (no usable DNS context until setTunnelNetworkSettings,
	// which we deliberately defer until bootstrap completes), so the
	// main app — which has full network context — does the lookup
	// and hands us all A-records. The dialer (utls.go) tries each IP
	// in order until one accepts the connection, mirroring how the
	// system resolver normally walks an A-record set.
	VKHostIPs map[string][]string `json:"vk_host_ips,omitempty"`

	// SeededTURN, if non-zero, is a pre-fetched TURN credential set
	// from the main app's pre-bootstrap probe (see wgProbeVKCreds).
	// When present, the proxy seeds credPool slot 0 with it so the
	// first DTLS+TURN session establishes immediately, without any
	// VK API call (no captcha risk in the .connecting window where
	// the main app would be unable to display a WebView).
	SeededTURN *struct {
		Address   string   `json:"address"`
		Username  string   `json:"username"`
		Password  string   `json:"password"`
		Addresses []string `json:"addresses,omitempty"` // every relay VK returned with it (a fresh probe's); absent for a cached seed
	} `json:"seeded_turn,omitempty"`

	// ForceLegacyCaptcha, when true, makes GetVKCreds skip the captcha-free VK
	// Calls path so the legacy captchaNotRobot.* solver runs — for on-device
	// testing of the captcha fix (the free path is captcha-free, so the solver
	// never runs otherwise). Driven by an undocumented `forceLegacyCaptcha`
	// backup-JSON field. Default false → no production effect.
	ForceLegacyCaptcha bool `json:"force_legacy_captcha,omitempty"`

	// MemstatsFastTicks forces the memstats line (and everything that rides the
	// same tick — the sendCh residence histogram, the downlink reorder dump) to
	// a 1 s cadence instead of 10 s. Diagnostic, default false.
	//
	// It exists because 1 s was previously reachable only by tripping an
	// ALLOC-SPIKE, i.e. at moments the garbage collector chose: of three A/B
	// logs collected on 2026-08-11, one had 1 s ticks over the burst being
	// measured, one had them over the dead gap between runs, and one had none.
	// Carried here so it survives a reconnect; wgSetMemstatsFastTicks below is
	// the live path, because turning it on must not cost a re-dial of the thirty sessions.
	MemstatsFastTicks bool `json:"memstats_fast_ticks,omitempty"`

	// InnerTrafficLog turns on the once-a-minute line of what the phone's own
	// traffic meets inside the tunnel (pkg/proxy/innertraffic.go: connections
	// asked / answered / silent, DNS, other UDP — counts only). Diagnostic,
	// default false. Carried here so it survives a reconnect;
	// wgSetInnerTrafficLog below is the live path.
	InnerTrafficLog bool `json:"inner_traffic_log,omitempty"`

	// UplinkSynthMbit / UplinkSynthSec drive the paced synthetic uplink in
	// pkg/proxy/synth.go — a DIAGNOSTIC that splits the ~19 Mbit/s upload
	// ceiling into "above SendPacket" (WireGuard, inner TCP) versus "at or below
	// it" (our transport, the phone's sockets). It runs ONCE, after the pool is
	// up, then never again for the life of the tunnel. Driven by undocumented
	// `uplinkSynthMbit` / `uplinkSynthSec` backup-JSON fields, in the idiom of
	// forceLegacyCaptcha above. Zero → no production effect.
	//
	// 🚨 Read the answer as ΣUP in server1's conn-stats, never from the phone's
	// own line, which reports only what it OFFERED. And run the server with
	// -uplink-reseq=0, or it will hold the synthetic packets.
	UplinkSynthMbit float64 `json:"uplink_synth_mbit,omitempty"`
	UplinkSynthSec  int     `json:"uplink_synth_sec,omitempty"`

	// UplinkPaceKiB arms the per-allocation uplink token bucket — the client
	// pacer — at connect time, in KiB/s of COUNTED bytes per allocation. 0 (and
	// an absent field) is OFF, which is the shipped default and byte-for-byte
	// the behaviour this tunnel has always had.
	//
	// 🎯 THIS ONE HAS A SETTING BEHIND IT
	// (Settings › Advanced), so the value here is a projection of the switch and
	// not an undocumented knob. It rides the config so the choice survives a
	// reconnect; the live setter below is what makes the switch take effect
	// without one. Measured: at 247 KiB/s upload rose 30.3 → 46.6 Mbit/s and
	// uplink loss fell 2.04% → 0.059% on 30 connections under real traffic, at
	// the price of ~60 ms of loaded-upload ping. See pkg/proxy/uplinkpace.go.
	UplinkPaceKiB int `json:"uplink_pace_kib,omitempty"`

	// UplinkPaceBurstKiB is that bucket's capacity. 0 falls back to the shipped
	// PaceDefaultBurstKiB (16 KiB), which is the settled value: a sweep against
	// 2 KiB bought nothing on loss and cost 10.5% of goodput.
	UplinkPaceBurstKiB int `json:"uplink_pace_burst_kib,omitempty"`

	// UseCookieAuth selects the non-anonymous "VKAuth" cred path (a logged-in VK
	// session cookie → TURN creds; see pkg/proxy/creds_vkcookie.go). When true,
	// GetVKCreds uses ONLY the cookie path — NO fallback to the anonymous VK
	// Calls / legacy paths (the point is to keep working when VK disabled
	// anonymous join). The cookie itself is NOT carried in this JSON: the
	// extension reads it from the shared Keychain and pushes it via
	// wgSetVKCookieAuth, so it never persists in the VPN providerConfiguration.
	// Default false → anonymous paths as before.
	UseCookieAuth bool `json:"use_cookie_auth,omitempty"`

	// UseWrapA enables the "SRTP-WRAP-A" 4th transport mode — wire-compatible
	// with amurcanov's proxy-turn-vk-android server (see proxy.Config.UseWrapA
	// + pkg/proxy/wrapa.go + getconf.go). The server provisions WireGuard via
	// GETCONF, so the user enters NO WG keys — only the server address +
	// WrapAPassword. Mutually exclusive with use_srtp / use_dtls. After
	// bootstrap, call wgWaitWrapAProvision to fetch the minted WG config.
	UseWrapA bool `json:"use_wrap_a,omitempty"`
	// WrapAPassword is the shared secret: HKDF input for the obfuscation key
	// AND GETCONF authentication. Required when use_wrap_a is true.
	WrapAPassword string `json:"wrap_a_password,omitempty"`
	// DeviceID is the stable per-install identifier sent in GETCONF (the
	// server keys the minted WG device on it). The app should persist one in
	// the App Group; if empty, the proxy generates a per-session UUID.
	DeviceID string `json:"device_id,omitempty"`
}

// --- Phased startup (the APNs-through-tunnel refactor) ---
//
// The tunnel starts in three steps so Swift can defer setTunnelNetworkSettings
// until after VK bootstrap is done. (They replaced a single synchronous
// entry point, wgTurnOnWithTURN, which had no Swift caller since the split
// and was removed in build 384 — a second copy of the start sequence that
// every later fix had to be applied to twice.)
//
//   1. wgStartVKBootstrap   — kicks off VK API + TURN alloc + DTLS in a
//                             goroutine; returns a handle immediately, no
//                             TUN touched yet.
//   2. wgWaitBootstrapReady — blocks up to timeoutMs for the first conn
//                             to have a live DTLS+TURN session.
//   3. wgAttachWireGuard    — attaches a WireGuard device to the already-
//                             working proxy, taking over the provided tunFd.
//
// wgGetTURNServerIP remains unchanged; call it between steps 2 and 3 to get
// the TURN server IP before updating NEVPNProtocol.serverAddress.
// wgTurnOff / wgPause / wgResume / wgSetConfig / wgGetStats take the handle
// wgStartVKBootstrap returned — they just look up tunnelEntry.

// Starts VK bootstrap (API call, TURN allocation, DTLS handshake) in a
// background goroutine. Does NOT create a TUN device. Returns a tunnel
// handle immediately, or -1 on immediate config-parse failure.
//
// Observable bootstrap progress via wgWaitBootstrapReady: ready=1 once the
// first conn reports a live DTLS+TURN session, timeout=0 if the deadline
// expires, error=-1 on fatal failure before any conn came up. Captcha
// flows remain internal to Proxy — the bootstrap stays "not ready" until
// captcha is solved AND the first conn completes.
//
//export wgStartVKBootstrap
func wgStartVKBootstrap(proxyConfigJSON *C.char) C.int32_t {
	goProxyJSON := C.GoString(proxyConfigJSON)

	var pcfg ProxyConfig
	if err := json.Unmarshal([]byte(goProxyJSON), &pcfg); err != nil {
		log.Printf("wgStartVKBootstrap: invalid proxy config: %s", err)
		return -1
	}
	if pcfg.NumConns <= 0 {
		pcfg.NumConns = 1
	}

	// The host addresses the app resolved before startVPNTunnel belong to THIS
	// start, so the map is replaced by whatever this configuration carries —
	// an empty one too. The extension's process is reused across connects: a
	// map kept from an earlier start names another network's addresses and
	// another profile's override hosts, and the session clients dial by it.
	if len(pcfg.VKHostIPs) > 0 {
		log.Printf("wgStartVKBootstrap: using %d pre-resolved VK host IPs from main app", len(pcfg.VKHostIPs))
	}
	proxy.SetVKHostIPs(pcfg.VKHostIPs)
	proxy.SetForceLegacyCaptcha(pcfg.ForceLegacyCaptcha)
	proxy.SetMemstatsFastTicks(pcfg.MemstatsFastTicks)
	proxy.SetInnerTrafficLog(pcfg.InnerTrafficLog)
	// The pacer is applied at the one connect site there is (the legacy second
	// site went with wgTurnOnWithTURN in build 384) and again by
	// wgSetUplinkPace on a running tunnel.
	proxy.SetUplinkPace(pcfg.UplinkPaceKiB, pcfg.UplinkPaceBurstKiB)
	// Defensive: when cookie auth isn't requested, force it OFF (the extension
	// process can be reused across connects — clear any stale cookie state).
	// When it IS requested, the extension has already called wgSetVKCookieAuth
	// with the Keychain cookie before this, so leave that state intact.
	if !pcfg.UseCookieAuth {
		proxy.SetVKCookieAuth(false, "", nil)
	}

	// Seeded TURN creds from main app's pre-bootstrap captcha flow (optional).
	var seededTURN *proxy.TURNCreds
	if pcfg.SeededTURN != nil && pcfg.SeededTURN.Address != "" {
		seededTURN = proxy.SeedCreds(pcfg.SeededTURN.Address, pcfg.SeededTURN.Username, pcfg.SeededTURN.Password, pcfg.SeededTURN.Addresses)
		log.Printf("wgStartVKBootstrap: using pre-fetched TURN creds (addr=%s)", seededTURN.Address)
	}

	// Derive cred-cache path from logFilePath (already pointing into the
	// App Group container). Same directory, fixed filename. If logging
	// wasn't configured (logFilePath == ""), persistence is silently
	// disabled — credPool will treat empty path as "no persist".
	var credCachePath string
	if dir := logDir(); dir != "" {
		credCachePath = filepath.Join(dir, "creds-pool.json")
	}

	if pcfg.UseWrapS {
		pcfg.UseWrap = false // SRTP-WRAP-S and SRTP-WRAP are mutually exclusive
	}
	wrapKey, wrapErr := decodeWrapKey(pcfg.UseWrap || pcfg.UseWrapS, pcfg.WrapKeyHex)
	if wrapErr != nil {
		log.Printf("wgStartVKBootstrap: WRAP key invalid: %s — disabling WRAP", wrapErr)
		pcfg.UseWrap = false
		pcfg.UseWrapS = false
	}
	p := proxy.NewProxy(proxy.Config{
		UplinkSynthMbit:  pcfg.UplinkSynthMbit,
		UplinkSynthSec:   pcfg.UplinkSynthSec,
		PeerAddr:         pcfg.PeerAddr,
		TurnServer:       pcfg.TurnServer,
		TurnPort:         pcfg.TurnPort,
		TurnServers:      pcfg.TurnServers,
		VKLink:           pcfg.VKLink,
		UseDTLS:          pcfg.UseDTLS,
		UseUDP:           pcfg.UseUDP,
		UseWrap:          pcfg.UseWrap,
		WrapKey:          wrapKey,
		UseWrapS:         pcfg.UseWrapS,
		ObfProfile:       pcfg.ObfProfile,
		ClientID:         pcfg.ClientID,
		UseSrtp:          pcfg.UseSrtp,
		UseWrapA:         pcfg.UseWrapA,
		WrapAPassword:    pcfg.WrapAPassword,
		DeviceID:         pcfg.DeviceID,
		NumConns:         pcfg.NumConns,
		CredPoolCooldown: time.Duration(pcfg.CredPoolCooldownSeconds) * time.Second,
		SeededTURN:       seededTURN,
		CredCachePath:    credCachePath,
	})

	// Proxy.Start blocks until the first conn is ready or a fatal error
	// occurs; run it in a goroutine so this export returns immediately.
	// Start() already signals bootstrapDoneCh with the outcome.
	go func() {
		// Pre-bootstrap path: with seeded TURN creds the very first
		// conn would otherwise try its DTLS handshake within ~5ms of
		// extension launch, racing with iOS still applying the VPN
		// network policy on .connecting transition. The kernel kills
		// the UDP socket mid-handshake ("use of closed network
		// connection"), DTLS times out 30s later, tunnel fails.
		// Without seeded creds the extension's own VK API fetch takes
		// 1-3s and provides this delay implicitly. Add an explicit
		// 1.5s settle delay when we skipped that fetch.
		if seededTURN != nil {
			log.Printf("wgStartVKBootstrap: seeded-TURN path — sleeping 1.5s before first DTLS to let iOS network policy settle")
			time.Sleep(1500 * time.Millisecond)
		}
		if err := p.Start(); err != nil {
			log.Printf("wgStartVKBootstrap: proxy.Start failed: %v", err)
			// Proxy.Start already called signalBootstrapDone(err), so
			// wgWaitBootstrapReady will wake up with the error.
		}
	}()

	tunnelsMu.Lock()
	id := nextID
	nextID++
	tunnels[id] = &tunnelEntry{
		proxy: p,
		// device and bind stay nil until wgAttachWireGuard.
	}
	tunnelsMu.Unlock()

	log.Printf("wgStartVKBootstrap: tunnel %d bootstrap goroutine launched", id)
	return C.int32_t(id)
}

// Blocks up to timeoutMs waiting for VK bootstrap to report ready. Returns:
//
//	 1  → first conn established a live DTLS+TURN session
//	 0  → timeout (bootstrap still in progress; try again or give up)
//	-1  → fatal error before any conn came up, or tunnel handle not found
//
// Safe to call multiple times; the internal signal is replayed so later
// callers see the same outcome.
//
//export wgWaitBootstrapReady
func wgWaitBootstrapReady(tunnelHandle C.int32_t, timeoutMs C.int32_t) C.int32_t {
	id := int32(tunnelHandle)
	tunnelsMu.Lock()
	entry, ok := tunnels[id]
	tunnelsMu.Unlock()

	if !ok {
		log.Printf("wgWaitBootstrapReady: tunnel %d not found", id)
		return -1
	}

	timeout := time.Duration(int64(timeoutMs)) * time.Millisecond
	err := entry.proxy.WaitBootstrap(timeout)
	if err == nil {
		log.Printf("wgWaitBootstrapReady: tunnel %d ready", id)
		return 1
	}

	// Differentiate timeout from fatal error — callers (Swift) may want to
	// retry on timeout but fail-fast on error.
	if strings.Contains(err.Error(), "bootstrap timeout") {
		log.Printf("wgWaitBootstrapReady: tunnel %d timeout after %s", id, timeout)
		return 0
	}
	log.Printf("wgWaitBootstrapReady: tunnel %d failed: %v", id, err)
	return -1
}

// Attaches a WireGuard device to an already-bootstrapped proxy. The caller
// is expected to have observed wgWaitBootstrapReady return 1 first (so the
// first TURN conn is live). Creates the TUN from tunFd, wires it to a
// TURNBind over the proxy, applies the UAPI config, and brings the device up.
//
// Returns 1 on success, -1 if tunnel handle not found, -2 if a device is
// already attached, a negative code in -3..-6 for each setup step, or -7 when
// the tunnel was stopped during the attach (the device built here is closed here).
//
//export wgAttachWireGuard
func wgAttachWireGuard(tunnelHandle C.int32_t, wgConfigSettings *C.char, tunFd C.int32_t) C.int32_t {
	return C.int32_t(wgAttachWireGuardImpl(int32(tunnelHandle), C.GoString(wgConfigSettings), int(tunFd)))
}

// wgOpenTun and wgNewBind are the attach's two seams: production opens
// wireguard-go's tun over the dup'd descriptor and binds through the proxy;
// a test swaps in a socketpair device and a plain UDP bind so the whole
// attach — the device, Up, the install against the stop — runs on the host.
var wgOpenTun = func(dupFd int) (tun.Device, error) {
	tunFile := os.NewFile(uintptr(dupFd), "/dev/tun")
	dev, err := tun.CreateTUNFromFile(tunFile, 0)
	if err != nil {
		tunFile.Close()
		return nil, err
	}
	return dev, nil
}

var wgNewBind = func(p *proxy.Proxy) conn.Bind { return turnbind.NewTURNBind(p) }

// wgAfterAttachUp is a test hook that runs after the device is up and before
// it is installed on the entry — the instant a stop must not slip into; nil
// in production.
var wgAfterAttachUp func()

// -1 unknown handle, -2 already attached, -3/-4 the descriptor, -5/-6 the
// WireGuard config / Up, -7 the tunnel was stopped during the attach (the
// device built here is closed here), 1 attached.
func wgAttachWireGuardImpl(id int32, goSettings string, tunFd int) int32 {
	tunnelsMu.Lock()
	entry, ok := tunnels[id]
	tunnelsMu.Unlock()

	if !ok {
		log.Printf("wgAttachWireGuard: tunnel %d not found", id)
		return -1
	}
	if entry.deviceNow() != nil {
		log.Printf("wgAttachWireGuard: tunnel %d already has a WG device attached", id)
		return -2
	}

	// TURNBind pumps WG packets into/out of the already-started proxy.
	// Proxy.Start() is idempotent, so when WireGuard calls TURNBind.Open()
	// inside dev.Up() below, the second Start() is a no-op.
	bind := wgNewBind(entry.proxy)

	dupFd, err := dupFD(tunFd)
	if err != nil {
		log.Printf("wgAttachWireGuard: dup fd failed: %s", err)
		return -3
	}
	// Non-blocking BEFORE os.NewFile, as wireguard-apple's bridge does:
	// wireguard-go's CreateTUNFromFile sets nothing, and Go decides at
	// NewFile whether reads go through its poller. On a blocking descriptor
	// the device's TUN reader sits in read(2) and device.Close waits for it
	// until the utun delivers a packet — the stopped-during-attach path
	// below (a review probe: > 4 s on a blocking dup) and an idle tunnel's
	// stop. 🚫 It was NOT the ~330 ms of device.Close on every native stop
	// up to build 367 (367 on the phone: 329 ms, unchanged) — that was the
	// bind reporting the stopped proxy as context.Canceled, which
	// wireguard-go answers with a ⅓-s sleep; see pkg/turnbind.
	// The flag lives on the open file description, shared with Swift's fd —
	// exactly as on csqtt's path and in wireguard-apple.
	if err := unix.SetNonblock(dupFd, true); err != nil {
		log.Printf("wgAttachWireGuard: SetNonblock: %s", err)
		unix.Close(dupFd)
		return -3
	}
	tunDev, err := wgOpenTun(dupFd)
	if err != nil {
		log.Printf("wgAttachWireGuard: CreateTUNFromFile failed: %s", err)
		return -4
	}
	// Time the uplink read loop — see pkg/proxy/tunstats.go. Transparent
	// wrapper: only Read is intercepted, and only to measure where the loop's
	// time goes. It answers "is wireguard-go starved or slow?", which is the
	// one question left about the ~22 Mbit/s upload ceiling.
	tunDev = proxy.WrapTUNForStats(tunDev)
	// And let the inner traffic line see every packet where it passes the TUN,
	// both ways — see pkg/proxy/innertraffic.go. Transparent too; with the line
	// off (the default) a packet costs one atomic load.
	tunDev = proxy.WrapTUNForInner(tunDev)

	logger := device.NewLogger(device.LogLevelVerbose, "(wireguard-turn) ")
	dev := device.NewDevice(tunDev, bind, logger)

	if err := dev.IpcSet(goSettings); err != nil {
		log.Printf("wgAttachWireGuard: IpcSet: %s", err)
		dev.Close()
		return -5
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		// A stop that landed before the device came up: the failure is the
		// stop's (the answer is -7, "stopped during the attach", the same
		// outcome as below the install), not a -6 the caller would report as
		// a backend failure. The error is still logged for the record.
		// ⚖️ Not reachable with today's bind: after wgStartVKBootstrap the
		// TURNBind's Open is a no-op Start plus a flag, no fwmark is ever
		// set, so Up cannot fail — the branch answers for a bind that can
		// (the test drives it with one); the race the device sees takes the
		// post-Up check-and-set below.
		if !wgRegistered(id, entry) {
			log.Printf("wgAttachWireGuard: tunnel %d was stopped before the device came up (Up: %s)", id, err)
			return -7
		}
		log.Printf("wgAttachWireGuard: Up: %s", err)
		return -6
	}
	if wgAfterAttachUp != nil {
		wgAfterAttachUp()
	}

	// The install is a check-and-set against the stop: wgTurnOff removes the
	// entry from the registry under this lock BEFORE it reads the device, so
	// an entry no longer registered belongs to a stopped tunnel and the
	// device we just brought up is ours to close. Two attaches racing are
	// caught in the same section.
	tunnelsMu.Lock()
	registered := tunnels[id] == entry
	occupied := entry.device != nil
	if registered && !occupied {
		entry.device = dev
	}
	tunnelsMu.Unlock()
	if !registered {
		log.Printf("wgAttachWireGuard: tunnel %d was stopped during the attach — tearing down our device", id)
		dev.Close()
		return -7
	}
	if occupied {
		log.Printf("wgAttachWireGuard: tunnel %d raced — tearing down our device", id)
		dev.Close()
		return -2
	}

	log.Printf("wgAttachWireGuard: tunnel %d WireGuard attached", id)
	return 1
}

// wgRegistered reports whether entry is still the tunnel registered under id
// — false once wgTurnOff has unregistered it. Touches no device field: the
// install's own check-and-set (registration AND an empty device slot, in one
// section) stays where it is.
func wgRegistered(id int32, entry *tunnelEntry) bool {
	tunnelsMu.Lock()
	defer tunnelsMu.Unlock()
	return tunnels[id] == entry
}

//export wgTurnOff
func wgTurnOff(tunnelHandle C.int32_t) { wgTurnOffImpl(int32(tunnelHandle)) }

func wgTurnOffImpl(id int32) {
	// One critical section: unregister, then read what the tunnel owns. The
	// attach installs its device under the same lock and checks the
	// registration first, so whichever of the two runs second sees the
	// other — an attach still in flight closes its own device.
	tunnelsMu.Lock()
	entry, ok := tunnels[id]
	delete(tunnels, id)
	var dev *device.Device
	var prx *proxy.Proxy
	if ok {
		dev, prx = entry.device, entry.proxy
	}
	tunnelsMu.Unlock()

	if !ok {
		return
	}

	started := time.Now()
	hasDevice := dev != nil
	hasProxy := prx != nil
	log.Printf("wgTurnOff: tunnel %d stopping (device=%v proxy=%v)", id, hasDevice, hasProxy)

	// Order matters: stop proxy FIRST, device SECOND.
	//
	// Build 56 attempted "device.Close then proxy.StopWithTimeout" —
	// observed in vpn.wifi.3.log 2026-05-08 to never reach the
	// proxy.StopWithTimeout call: device.Close() blocked indefinitely
	// while proxy goroutines kept running ("proxy: session ended" lines
	// continued for the full 20 seconds of iOS' NESMVPNSessionStateStopping
	// timeout). Hypothesis: WG device.Close holds device.state.Lock and
	// waits in device.state.stopping.Wait() / tun.Close() for some
	// goroutine that, in turn, is blocked on proxy I/O — proxy keeps
	// reading/writing TUN until its ctx is cancelled. Classic deadlock:
	// WG waits proxy → proxy waits WG.
	//
	// By cancelling proxy first, its goroutines bail out, release their
	// hold on TUN read/write, and device.Close can complete cleanly.
	// Proxy.StopWithTimeout(2s) is the safety net — if some goroutine
	// won't exit promptly, we still proceed; the Go runtime reaps
	// leftovers when iOS terminates the extension after stopTunnel
	// returns its completionHandler.
	if hasProxy {
		ps := time.Now()
		prx.StopWithTimeout(2 * time.Second)
		log.Printf("wgTurnOff: tunnel %d proxy.Stop took %s", id, time.Since(ps).Round(time.Millisecond))
	}
	if hasDevice {
		ds := time.Now()
		dev.Close()
		log.Printf("wgTurnOff: tunnel %d device.Close took %s", id, time.Since(ds).Round(time.Millisecond))
	}
	log.Printf("wgTurnOff: tunnel %d stopped (total %s)", id, time.Since(started).Round(time.Millisecond))
}

//export wgSetConfig
func wgSetConfig(tunnelHandle C.int32_t, settings *C.char) C.int64_t {
	return C.int64_t(wgSetConfigImpl(int32(tunnelHandle), C.GoString(settings)))
}

func wgSetConfigImpl(id int32, goSettings string) int64 {
	tunnelsMu.Lock()
	entry, ok := tunnels[id]
	tunnelsMu.Unlock()

	if !ok {
		return -1
	}
	dev := entry.deviceNow()
	if dev == nil {
		log.Printf("wgSetConfig: tunnel %d has no WG device yet (call wgAttachWireGuard first)", id)
		return -3
	}
	if err := dev.IpcSet(goSettings); err != nil {
		log.Printf("wgSetConfig: %s", err)
		return -2
	}
	return 0
}

//export wgGetConfig
func wgGetConfig(tunnelHandle C.int32_t) *C.char {
	return C.CString(wgGetConfigImpl(int32(tunnelHandle)))
}

func wgGetConfigImpl(id int32) string {
	tunnelsMu.Lock()
	entry, ok := tunnels[id]
	tunnelsMu.Unlock()

	if !ok {
		return ""
	}
	dev := entry.deviceNow()
	if dev == nil {
		return ""
	}
	settings, err := dev.IpcGet()
	if err != nil {
		return ""
	}
	return settings
}

//export wgGetTURNServerIP
func wgGetTURNServerIP(tunnelHandle C.int32_t) *C.char {
	id := int32(tunnelHandle)
	tunnelsMu.Lock()
	entry, ok := tunnels[id]
	tunnelsMu.Unlock()

	if !ok {
		return C.CString("")
	}
	return C.CString(entry.proxy.TURNServerIP())
}

// For the SRTP-WRAP-A mode (use_wrap_a=true): blocks up to timeoutMs for the
// server to mint our WireGuard config via GETCONF over the WRAP-A transport,
// then returns it as JSON:
//
//	{"private_key_hex","peer_public_key_hex","address","dns","mtu",
//	 "keepalive_sec","uapi"}
//
// where "uapi" is the ready-to-IpcSet WireGuard config (server-minted keys +
// a fake loopback endpoint our turnbind ignores). The Swift side uses
// address/dns/mtu to build the NEPacketTunnelNetworkSettings and passes "uapi"
// to wgAttachWireGuard. Returns "" on timeout / error / when the tunnel is not
// in WRAP-A mode. Call this AFTER wgWaitBootstrapReady returns 1.
//
//export wgWaitWrapAProvision
func wgWaitWrapAProvision(tunnelHandle C.int32_t, timeoutMs C.int32_t) *C.char {
	id := int32(tunnelHandle)
	tunnelsMu.Lock()
	entry, ok := tunnels[id]
	tunnelsMu.Unlock()
	if !ok {
		log.Printf("wgWaitWrapAProvision: tunnel %d not found", id)
		return C.CString("")
	}

	timeout := time.Duration(int64(timeoutMs)) * time.Millisecond
	prov, err := entry.proxy.WaitWrapAProvision(timeout)
	if err != nil {
		log.Printf("wgWaitWrapAProvision: tunnel %d: %v", id, err)
		return C.CString("")
	}

	out := struct {
		PrivateKeyHex    string `json:"private_key_hex"`
		PeerPublicKeyHex string `json:"peer_public_key_hex"`
		Address          string `json:"address"`
		DNS              string `json:"dns"`
		MTU              int    `json:"mtu"`
		KeepaliveSec     int    `json:"keepalive_sec"`
		UAPI             string `json:"uapi"`
	}{
		PrivateKeyHex:    prov.PrivateKeyHex,
		PeerPublicKeyHex: prov.PeerPublicKeyHex,
		Address:          prov.Address,
		DNS:              prov.DNS,
		MTU:              prov.MTU,
		KeepaliveSec:     prov.KeepaliveSec,
		UAPI:             prov.UAPIConfig(),
	}
	data, err := json.Marshal(out)
	if err != nil {
		log.Printf("wgWaitWrapAProvision: tunnel %d marshal: %v", id, err)
		return C.CString("")
	}
	return C.CString(string(data))
}

//export wgGetStats
func wgGetStats(tunnelHandle C.int32_t) *C.char {
	id := int32(tunnelHandle)
	tunnelsMu.Lock()
	entry, ok := tunnels[id]
	tunnelsMu.Unlock()

	if !ok {
		return C.CString("{}")
	}

	stats := entry.proxy.GetStats()
	data, err := json.Marshal(stats)
	if err != nil {
		return C.CString("{}")
	}
	return C.CString(string(data))
}

//export wgPause
func wgPause(tunnelHandle C.int32_t) {
	id := int32(tunnelHandle)
	tunnelsMu.Lock()
	entry, ok := tunnels[id]
	tunnelsMu.Unlock()

	if !ok {
		return
	}

	log.Printf("wgPause: pausing tunnel %d", id)
	entry.proxy.Pause()
}

//export wgResume
func wgResume(tunnelHandle C.int32_t) {
	id := int32(tunnelHandle)
	tunnelsMu.Lock()
	entry, ok := tunnels[id]
	tunnelsMu.Unlock()

	if !ok {
		return
	}

	log.Printf("wgResume: resuming tunnel %d", id)
	entry.proxy.Resume()
}

//export wgWakeHealthCheck
func wgWakeHealthCheck(tunnelHandle C.int32_t) {
	id := int32(tunnelHandle)
	tunnelsMu.Lock()
	entry, ok := tunnels[id]
	tunnelsMu.Unlock()

	if !ok {
		return
	}

	entry.proxy.WakeHealthCheck()
}

// Pre-emptive saturation marking on iOS network-path change. Called
// from Swift's NWPathMonitor pathUpdateHandler after dedup. For each
// pool slot with active>0 OR lastUsedAt within ~10 min, marks the slot
// VK-saturated immediately instead of waiting for the next allocate
// attempt to hit 486 (which fires ~0.4-1s later anyway per build 69
// empirical test). Saves the 486 retry burst, routes fresh conns
// straight to the reserve slots.
//
// History: this was originally proposed alongside pre-emptive
// Refresh(0) ("Fix B"). Refresh(0) was empirically disproved 2026-05-10
// (VK ignores it — quota release is timer-bound to server-side 600s
// lifetime). This pre-emptive marking is what remains — it doesn't try
// to make VK release quota, it just stops US from wasting attempts on
// slots we already know are quota-locked.
//
// See evaluated_alternatives_pre_emptive_refresh.md for the empirical
// disproof of the Refresh(0) approach.
//
//export wgPathChanged
func wgPathChanged(tunnelHandle C.int32_t) {
	id := int32(tunnelHandle)
	tunnelsMu.Lock()
	entry, ok := tunnels[id]
	tunnelsMu.Unlock()

	if !ok || entry.proxy == nil {
		return
	}

	entry.proxy.OnPathChange()
}

// Pause-only path event handler. Called from Swift's NWPathMonitor on
// satisfied events with iface=other (which empirically means our own TUN
// device becoming os-default during the brief recursive-routing window
// between physical interface changes). Unlike wgPathChanged, this does
// NOT trigger smart-pause re-marking — there's no new active state to
// mark, the previous physical-iface unsatisfied event already handled
// that. Instead this extends the pause-acquire window (currently 5s) so
// conns don't acquire fresh slots during the misleading "recovery"
// state.
//
// Without this, the 500ms pause from the previous unsatisfied event
// expires before the real new physical iface arrives (~3s gap observed
// in vpn.over24h.log 2026-05-13 15:26 outage), allowing conns to acquire
// slots that will then host dead allocations + 486 cascade.
//
// See Proxy.OnPathTransition + credPool.ExtendPauseAcquireForTransition
// for full rationale.
//
// Path UP: a satisfied real interface (the path monitor's satisfied event on
// wifi/cellular/wired — NOT the unsatisfied one, and not iface=other). The
// proxy rotates its group session id at once and, one settle later,
// restarts every session that announced the old one: after a switch the old
// sessions are dead but the server keeps them in this client's downlink
// group for 150 s and they steal half the downlink onto dead allocations
// (variant A of the 2026-09-06 post-switch hole, pkg/proxy/pathrestart.go).
// wgPathChanged still runs for every event and does the pool marking.
//
//export wgPathUp
func wgPathUp(tunnelHandle C.int32_t) {
	id := int32(tunnelHandle)
	tunnelsMu.Lock()
	entry, ok := tunnels[id]
	tunnelsMu.Unlock()
	if !ok || entry.proxy == nil {
		return
	}
	entry.proxy.OnPathUp()
}

//export wgPathInTransition
func wgPathInTransition(tunnelHandle C.int32_t) {
	id := int32(tunnelHandle)
	tunnelsMu.Lock()
	entry, ok := tunnels[id]
	tunnelsMu.Unlock()

	if !ok || entry.proxy == nil {
		return
	}

	entry.proxy.OnPathTransition()
}

// Triggers a one-shot pathstats log line. Called by Swift's NWPathMonitor
// handler on every path transition so transient interfaces (e.g. cellular
// briefly visited during a wifi-cellular-wifi handover) appear in the
// pathstats log stream — the periodic 60s ticker can sample at most one
// state per minute and misses sub-minute transitions. The label argument
// is appended to "pathstats <label>" so the caller can mark each snapshot
// (e.g. "wifi-satisfied", "cellular-satisfied").
//
//export wgLogPathSnapshot
func wgLogPathSnapshot(tunnelHandle C.int32_t, label *C.char) {
	id := int32(tunnelHandle)
	tunnelsMu.Lock()
	entry, ok := tunnels[id]
	tunnelsMu.Unlock()

	if !ok || entry.proxy == nil {
		return
	}

	entry.proxy.LogPathSnapshot(C.GoString(label))
}

//export wgSolveCaptcha
func wgSolveCaptcha(tunnelHandle C.int32_t, answer *C.char) {
	id := int32(tunnelHandle)
	tunnelsMu.Lock()
	entry, ok := tunnels[id]
	tunnelsMu.Unlock()

	if !ok {
		return
	}

	goAnswer := C.GoString(answer)
	log.Printf("wgSolveCaptcha: tunnel %d, answer length=%d", id, len(goAnswer))
	entry.proxy.SolveCaptcha(goAnswer)
}

//export wgRefreshCaptchaURL
func wgRefreshCaptchaURL(tunnelHandle C.int32_t) *C.char {
	id := int32(tunnelHandle)
	tunnelsMu.Lock()
	entry, ok := tunnels[id]
	tunnelsMu.Unlock()

	if !ok {
		return C.CString("")
	}

	freshURL := entry.proxy.RefreshCaptchaURL()
	return C.CString(freshURL)
}

// Sets this process's cookie ("VKAuth") cred-path state. The caller — the main
// app before wgProbeVKCreds, or the extension before wgStartVKBootstrap — reads
// the harvested logged-in cookie from the shared Keychain and passes it here
// out-of-band. The cookie is deliberately NOT in ProxyConfig JSON so it never
// lands in the persisted VPN providerConfiguration. Pass enabled=0, cookie=""
// to force the anonymous paths. When enabled=1, GetVKCreds uses ONLY the cookie
// path (no anonymous fallback). linksJSON is a JSON array of call links — in
// cookie mode the pool spreads conns across each call's relays (~10 per relay).
// See pkg/proxy/creds_vkcookie.go.
//
//export wgSetVKCookieAuth
func wgSetVKCookieAuth(enabled C.int32_t, cookie *C.char, linksJSON *C.char) {
	var links []string
	if lj := C.GoString(linksJSON); lj != "" {
		_ = json.Unmarshal([]byte(lj), &links)
	}
	proxy.SetVKCookieAuth(enabled != 0, C.GoString(cookie), links)
}

// Sets the force-legacy-captcha diagnostic flag for THIS process. Call it in the
// main app before wgProbeVKCreds; the extension gets the same value through
// ProxyConfig.ForceLegacyCaptcha and needs no separate call.
//
// It has to be a separate entry point because the flag is process-global (a Go
// atomic), and the main app and the tunnel extension are different processes
// with their own copies of this library. Until build 213 only the extension's
// two ProxyConfig entry points set it, so the pre-bootstrap probe — which runs
// FIRST, in the app, and often supplies the only credential needed — always took
// the captcha-free path regardless of the setting. Device log 30.07: the probe
// logged "success via VK Calls captcha-free path" at 21:14:36 while the
// extension logged "vkcalls skipped (force legacy captcha)" five seconds later.
//
//export wgSetForceLegacyCaptcha
func wgSetForceLegacyCaptcha(enabled C.int32_t) {
	proxy.SetForceLegacyCaptcha(enabled != 0)
}

// Forces the 1 s memstats cadence on or off in THIS process, without a
// reconnect. Called by the extension when the app sends `set_memstats_fast:`,
// and by both ProxyConfig entry points from MemstatsFastTicks.
//
// 🚨 THE LIVE PATH IS THE POINT. The same value also rides ProxyConfig, which
// would be enough if the switch were only ever set before connecting — but the
// case that matters is deciding mid-session that the next few minutes are worth
// recording at 1 s, and applying it through a reconnect would tear down the
// thirty sessions and measure the restart instead of the thing.
//
// The extension is the only process that runs logMemStatsLoop, so unlike
// wgSetForceLegacyCaptcha this needs no companion call in the main app.
//
//export wgSetMemstatsFastTicks
func wgSetMemstatsFastTicks(enabled C.int32_t) {
	proxy.SetMemstatsFastTicks(enabled != 0)
}

// Turns the once-a-minute inner traffic line on or off in THIS process, without
// a reconnect — every transport: the native device and the csqtt pumps show
// their packets to the same counter. Called by the extension when the app sends
// `set_inner_traffic:`, and by both start paths from their config's
// inner_traffic_log.
//
//export wgSetInnerTrafficLog
func wgSetInnerTrafficLog(enabled C.int32_t) {
	proxy.SetInnerTrafficLog(enabled != 0)
}

// Applies the uplink pacer to the RUNNING tunnel. kib is KiB/s of counted bytes
// per allocation, 0 = off; burstKiB 0 falls back to the shipped 16 KiB.
//
// 🚨 SAME REASON AS wgSetMemstatsFastTicks ABOVE: the value already rides
// ProxyConfig, which covers "set it, then connect". This covers the case the
// switch is actually for — flipping it on a live tunnel — where a reconnect
// would tear down and re-dial the thirty sessions and hand the user a stall
// as the price of a setting. Verified live on device across seven toggles.
//
//export wgSetUplinkPace
func wgSetUplinkPace(kib C.int32_t, burstKiB C.int32_t) {
	proxy.SetUplinkPace(int(kib), int(burstKiB))
	if kib > 0 {
		log.Printf("wgSetUplinkPace: uplink pacer ON at %d KiB/s per allocation, burst %d KiB",
			int(kib), int(burstKiB))
	} else {
		log.Printf("wgSetUplinkPace: uplink pacer OFF")
	}
}

// Returns the current cookie ("VKAuth") fatal-auth message, or "" if none. The
// extension polls this after bootstrap (cookie mode only): a non-empty value
// means the logged-in cookie was rejected/expired during a background refresh,
// so the extension stops the tunnel with a user-readable message (it can't show
// a login WebView from the background). Process-global; no handle needed. Caller
// frees the returned C string.
//
//export wgGetAuthError
func wgGetAuthError() *C.char {
	return C.CString(proxy.CookieAuthFatalError())
}

// probeFailure is the probe's answer for a failure that is neither a captcha
// nor a call that is gone. "message" is for the user's own screen — a
// WorkSpace failure with the service's own words behind ours; "log" is what
// the app writes to the log file: the error's text, which holds none of them
// (proxy.WorkspaceFailureDetail says why). For the other fronts the two are
// the same text. Plain Go, so that a test reaches it.
func probeFailure(resp map[string]interface{}, err error) {
	resp["status"] = "error"
	resp["message"] = proxy.WorkspaceFailureDetail(err)
	resp["log"] = err.Error()
	// Let Swift distinguish a dead/expired cookie (→ show a clear re-login
	// message) from other probe errors.
	if errors.Is(err, proxy.ErrCookieRejected) {
		resp["cookie_rejected"] = true
	}
}

// wgProbeVKCreds runs one round of GetVKCreds from the main app's process,
// outside any tunnel session. Used by the pre-bootstrap captcha flow to
// pre-solve VK captcha before startVPNTunnel — Step 4's deferred-tunnel-
// settings architecture means the main app loses kernel-level network
// access the moment startVPNTunnel is called, so any captcha encountered
// after that has nowhere to go (extension can't show UI; main app can't
// reach VK to render the WebView). Solving captcha here, while the main
// app still has full network, avoids the deadlock.
//
// Inputs (all C strings; "" / 0 mean "not provided"):
//
//	linkID, vkHostIPsJSON         — required
//	savedSID, savedKey, savedTs,
//	savedAttempt, savedToken1,
//	savedClientID                 — set on retry after the user solved
//	                                the captcha in a WebView; the entire
//	                                tuple is reused as-is to retry step2.
//
// Returns a malloc'd C string with one of these JSON shapes; caller frees:
//
//	{"status":"ok","success_token":"...","saved_token1":"...","client_id":"...",
//	 "turn_address":"host:port","turn_username":"...","turn_password":"..."}
//	{"status":"captcha","captcha_url":"...","sid":"...","ts":...,
//	 "attempt":...,"token1":"...","client_id":"...","is_rate_limit":false}
//	{"status":"error","message":"...","log":"..."}
//
//export wgProbeVKCreds
func wgProbeVKCreds(linkID, vkHostIPsJSON, savedSID, savedKey, savedToken1, savedClientID *C.char, savedTs, savedAttempt C.double) *C.char {
	gLinkID := C.GoString(linkID)
	gHostIPsJSON := C.GoString(vkHostIPsJSON)
	gSavedSID := C.GoString(savedSID)
	gSavedKey := C.GoString(savedKey)
	gSavedToken1 := C.GoString(savedToken1)
	gSavedClientID := C.GoString(savedClientID)

	// The host addresses the caller resolved for THIS probe — as
	// wgStartVKBootstrap does for a start: the dialers read package-level
	// state (utls.go, sessiondial.go), and the probe runs in the app's
	// process, which lives across connects. The map is replaced on every
	// probe: with none handed over, or a list that does not parse, it is
	// emptied — never left as an earlier probe's.
	hostIPs := probeHostIPs(gHostIPsJSON)
	if len(hostIPs) > 0 {
		log.Printf("wgProbeVKCreds: applied %d pre-resolved VK host IPs", len(hostIPs))
	}
	proxy.SetVKHostIPs(hostIPs)

	resp := map[string]interface{}{}
	creds, err := proxy.GetVKCreds(gLinkID, nil, gSavedSID, gSavedKey, float64(savedTs), float64(savedAttempt), gSavedToken1, gSavedClientID)
	if err != nil {
		if cerr, ok := err.(*proxy.CaptchaRequiredError); ok {
			resp["status"] = "captcha"
			resp["captcha_url"] = cerr.ImageURL
			resp["sid"] = cerr.SID
			resp["ts"] = cerr.CaptchaTs
			resp["attempt"] = cerr.CaptchaAttempt
			resp["token1"] = cerr.Token1
			resp["client_id"] = cerr.ClientID
			resp["is_rate_limit"] = cerr.IsRateLimit
		} else if cuerr, ok := err.(*proxy.CallUnavailableError); ok {
			// Non-retryable VK call/link error (call ended/deleted, invalid
			// link). Swift shows a "проблема со звонком" message + stops, instead
			// of the generic "не удалось подключиться".
			resp["status"] = "error"
			resp["message"] = cuerr.Message
			resp["call_unavailable"] = true
			resp["code"] = cuerr.Code
		} else {
			probeFailure(resp, err)
		}
	} else {
		resp["status"] = "ok"
		resp["turn_address"] = creds.Address
		resp["turn_username"] = creds.Username
		resp["turn_password"] = creds.Password
		// EVERY relay VK returned with the credential, not only the first: the
		// app hands them back in seeded_turn.addresses, and the pool's seed can
		// then fail over on a cold cache (proxy.SeedCreds).
		if len(creds.Addresses) > 0 {
			resp["turn_addresses"] = creds.Addresses
		}
	}

	out, mErr := json.Marshal(resp)
	if mErr != nil {
		out = []byte(fmt.Sprintf(`{"status":"error","message":"marshal failed: %s"}`, mErr.Error()))
	}
	return C.CString(string(out))
}

// probeHostIPs reads the host→addresses list a probe was handed: nil for none,
// and nil for one that does not parse — whole, a half-read list is not the
// caller's list.
func probeHostIPs(js string) map[string][]string {
	if js == "" {
		return nil
	}
	var m map[string][]string
	if err := json.Unmarshal([]byte(js), &m); err != nil {
		return nil
	}
	return m
}

// workspaceCallAnswer is wgCreateWorkspaceCall's answer: the JSON the app
// reads. Plain Go, apart from the export, so that a test reaches it — a test
// cannot call an exported cgo function.
//
//	{"status":"ok","link":"https://calls.myteam.mail.ru/join/<code>"}
//	{"status":"captcha","message":"…"}   the service asked for a captcha
//	{"status":"network","kind":"…","message":"…"}
//	                                     the network's own failure — no answer was read;
//	                                     kind is a few words for a person, "" when it has no name
//	{"status":"error","message":"…"}     anything else, in the error's own words
//
// Every failure carries "log" beside its message: the step and the kind of the
// failure in OUR words (proxy.WorkspaceFailureForLog). The message is for the
// user's own screen and has the service's own words behind ours
// (proxy.WorkspaceFailureDetail); what the app writes to the log file is "log".
func workspaceCallAnswer(create func() (string, error)) string {
	resp := map[string]interface{}{}
	link, err := create()
	var network *proxy.WorkspaceNetworkError
	switch {
	case err == nil:
		resp["status"] = "ok"
		resp["link"] = link
	case errors.Is(err, proxy.ErrWorkspaceCaptcha):
		resp["status"] = "captcha"
		resp["message"] = proxy.WorkspaceFailureDetail(err)
		resp["log"] = proxy.WorkspaceFailureForLog(err)
	case errors.As(err, &network):
		// By the error's TYPE, as a captcha is — the words of a refusal may
		// speak of the network too.
		resp["status"] = "network"
		resp["kind"] = network.Kind
		resp["message"] = proxy.WorkspaceFailureDetail(err)
		resp["log"] = proxy.WorkspaceFailureForLog(err)
	default:
		resp["status"] = "error"
		resp["message"] = proxy.WorkspaceFailureDetail(err)
		resp["log"] = proxy.WorkspaceFailureForLog(err)
	}
	out, mErr := json.Marshal(resp)
	if mErr != nil {
		out = []byte(`{"status":"error","message":"the answer could not be encoded"}`)
	}
	return string(out)
}

// wgCreateWorkspaceCall creates a new VK WorkSpace call as a guest — no
// login — from the calling process (the main app's "Get WorkSpace call URL"
// control) and answers with its link. Blocking: six HTTPS requests.
//
//export wgCreateWorkspaceCall
func wgCreateWorkspaceCall() *C.char {
	return C.CString(workspaceCallAnswer(proxy.CreateWorkspaceCall))
}

//export wgVersion
func wgVersion() *C.char {
	return C.CString("0.1.0-turn")
}

func dupFD(fd int) (int, error) {
	return unix.Dup(fd)
}

// --- Shared log file support (fully async, zero impact on caller timing) ---

var (
	logFileMu   sync.Mutex
	logFilePath string
	logChan     chan string
)

// logDir is the directory of the log file Swift set (the App Group), or ""
// before it did — read under logFileMu, which wgSetLogFilePath writes under.
func logDir() string {
	logFileMu.Lock()
	p := logFilePath
	logFileMu.Unlock()
	if p == "" {
		return ""
	}
	return filepath.Dir(p)
}

func startLogWriter() {
	logChan = make(chan string, 512)
	go func() {
		// Buffer messages locally until logFilePath is set by Swift via
		// wgSetLogFilePath. Without this, init()-time log calls (the
		// GOMEMLIMIT line, the FreeOSMemory scheduled-periodic line,
		// etc.) hit a race: if this writer goroutine is scheduled
		// BEFORE wgSetLogFilePath's body runs, p == "" and the
		// messages are silently dropped. Empirically this race fired
		// inconsistently — build 130 captured the GOMEMLIMIT line, build
		// 131 did not, with no code changes affecting the writer.
		//
		// Buffer cap at 1000 lines prevents unbounded growth in case
		// wgSetLogFilePath is never called (e.g., in tests or some
		// failure mode). Init() typically emits a handful of lines so
		// 1000 is generous.
		var pending []string
		const pendingCap = 1000
		for line := range logChan {
			logFileMu.Lock()
			p := logFilePath
			logFileMu.Unlock()
			if p == "" {
				if len(pending) < pendingCap {
					pending = append(pending, line)
				}
				continue
			}
			f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
			if err != nil {
				continue
			}
			// Flush any buffered init()-time messages first, in order.
			for _, prev := range pending {
				f.WriteString(prev)
			}
			pending = nil
			f.WriteString(line)
			// Batch-drain (build 154): write any further already-queued lines
			// within this SAME open, so a bootstrap burst (hundreds of
			// lines/sec) doesn't pay an open+close syscall per line. The
			// previous per-line open/close couldn't drain logChan fast enough,
			// the buffer (512) filled, and the NON-blocking osLogWriter sender
			// silently dropped the overflow — losing most file logs under load
			// while os_log (USB) still got everything. Reopening per BATCH (not
			// holding the handle across iterations) stays correct across the
			// Swift-side rotation rename (vpn.log → vpn.log.1).
		drain:
			for {
				select {
				case more := <-logChan:
					f.WriteString(more)
				default:
					break drain
				}
			}
			f.Close()
		}
	}()
}

//export wgSetLogFilePath
func wgSetLogFilePath(path *C.char) {
	p := C.GoString(path)
	logFileMu.Lock()
	logFilePath = p
	logFileMu.Unlock()
	log.Printf("wgSetLogFilePath: %s", p)

	// Side-effect: derive companion paths in the same App Group container.
	// Both main app (wgProbeVKCreds path) and extension (wgStartVKBootstrap
	// path) call wgSetLogFilePath at startup with the same App Group dir,
	// so each process sees the captured browser profile cache the main
	// app's CaptchaWKWebView writes into vk_profile.json. Empty path
	// disables — solveCaptchaPoW silently falls back to generated fp.
	if p != "" {
		profilePath := filepath.Join(filepath.Dir(p), "vk_profile.json")
		proxy.SetVKProfilePath(profilePath)
		log.Printf("wgSetLogFilePath: vk_profile.json path = %s", profilePath)

		// Redirect this process's stderr to the SAME vpn.log file that
		// SharedLogger writes to. Rationale: our normal log.Printf path
		// uses osLogWriter (doesn't touch stderr), so the only writers
		// to stderr are the Go runtime itself (panic messages,
		// runtime.throw, "fatal error: ...", full goroutine dumps on
		// crash) and any C library that aborts. iOS Network Extensions
		// get killed before any stderr line lands in os_log on a
		// fatal-runtime path, so without this redirect we never see
		// what Go was complaining about — the .ips file just shows
		// runtime.raise_trampoline.abi0 at the top of the panicking
		// thread with no message.
		//
		// Using vpn.log (rather than a separate panic.log) means the
		// existing in-app "share logs" flow surfaces the panic without
		// any UI changes — the panic dump just lands at the end of the
		// log the user already knows how to fetch. There's a minor
		// risk of byte-level interleaving with SharedLogger's writes
		// since both fds write to the same file, but for diagnostic
		// purposes it's acceptable: O_APPEND on both fds makes each
		// write atomic up to PIPE_BUF (typically 4KB on iOS), and the
		// per-line panic text plus goroutine-dump prefixes ("fatal
		// error:", "goroutine N [...]") are unmistakable when grep'd
		// out of the otherwise timestamp-prefixed log.
		if f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			if dupErr := unix.Dup2(int(f.Fd()), int(os.Stderr.Fd())); dupErr != nil {
				log.Printf("wgSetLogFilePath: stderr redirect to %s failed: %v", p, dupErr)
				_ = f.Close()
			} else {
				log.Printf("wgSetLogFilePath: stderr redirected to %s (pid=%d) — Go runtime panics will land in this log", p, os.Getpid())
				// Keep f alive; the underlying fd is now duplicated
				// onto stderr. Closing f would only close the original
				// handle, not the dup'd stderr, so leaking f is fine.
				_ = f
			}
		} else {
			log.Printf("wgSetLogFilePath: failed to open stderr redirect target %s: %v", p, err)
		}
	}
}

// osLogWriter writes Go log output to os_log (visible in Console.app)
// AND queues it to the async file writer (zero blocking on caller).
type osLogWriter struct{}

func (osLogWriter) Write(p []byte) (int, error) {
	s := strings.TrimRight(string(p), "\n")
	msg := C.CString(s)
	defer C.free(unsafe.Pointer(msg))
	C.go_os_log(msg)
	// Build timestamped line using local timezone (set via wgSetTimezoneOffset)
	now := time.Now()
	if tz := goTZ.Load(); tz != nil {
		now = now.In(tz)
	}
	ts := now.Format("15:04:05.000000")
	line := fmt.Sprintf("[Go] %s %s\n", ts, s)
	// Non-blocking send to async writer; drop if buffer full (never block caller)
	select {
	case logChan <- line:
	default:
	}
	return len(p), nil
}

// goTZ holds the local timezone offset set from Swift (iOS Go runtime lacks
// tzdata). Written by wgSetTimezoneOffset on Swift's thread at every start and
// read by every logging goroutine — atomic, like its neighbour logFilePath is
// locked (the review of 2026-09-07).
var goTZ atomic.Pointer[time.Location]

//export wgSetTimezoneOffset
func wgSetTimezoneOffset(offsetSeconds C.int) {
	off := int(offsetSeconds)
	tz := time.FixedZone(fmt.Sprintf("UTC%+d", off/3600), off)
	goTZ.Store(tz)
	log.Printf("timezone set to %s (offset %ds)", tz, off)
}

func init() {
	// Belt-and-suspenders: also set via Go in case C constructor didn't run first
	os.Setenv("GODEBUG", "asyncpreemptoff=1")
	// Start async log file writer
	startLogWriter()
	// Route all Go logs to os_log so they show in Console.app
	log.SetOutput(osLogWriter{})
	// Use no flags — we add our own timestamp with local timezone in osLogWriter
	log.SetFlags(0)

	// Soft cap on Go runtime memory footprint to defend against the iOS
	// NetworkExtension ~50 MB jetsam limit (Type E in
	// failure_patterns_taxonomy.md).
	//
	// The limit covers everything Go has mapped from the OS except
	// goroutine stacks: heap + MSpan/MCache/BuckHash + GC bookkeeping +
	// the runtime's own scratch. As the live footprint approaches the
	// limit, Go's GC runs more aggressively AND returns idle pages to
	// the OS more eagerly — directly addressing the "sys gets stuck at
	// the high-water mark" pattern observed in vpn.wifi.3 (after a
	// transient allocation burst at 14:48 took sys from 37 → 46 MB,
	// heap-alloc fell back to baseline within one GC cycle but sys
	// stayed at 46 MB for the rest of the session — Go's lazy default
	// release behaviour was leaving us 4 MB from jetsam after a single
	// spike).
	//
	// 40 MB was the original choice for DTLS+WG path. Lowered to 35 MB
	// in build 130 after sysdiagnose PowerLog (2026-05-24) confirmed that
	// SRTP path was being killed by JETSAM_REASON_MEMORY_PERPROCESSLIMIT
	// (ReasonCode=7, Namespace=1) — see open_problem_srtp_silent_extension_
	// restarts.md. SRTP uses ~5 MB more than DTLS+WG (probe sender + NAT
	// keepalive per conn, pion DTLS-SRTP state, scratch buffers), so the
	// previous 40 MB limit + Go runtime overhead + spikes during heap
	// pressure routinely pushed phys_footprint past iOS NE's ~50 MB
	// ceiling. 35 MB = 70% of ceiling (Go community standard); below 60%
	// (30 MB) risks GC death spiral on SRTP path where steady-state heap-
	// inuse is already 11-14 MB + stacks ~4 MB + runtime ~5 MB = ~23 MB
	// minimum floor.
	//
	// Empirical baseline at 35 MB cap is TBD — needs soak after build 130.
	// Trade-offs vs 40 MB: ~2-3× more GC cycles, possibly +5-10% CPU
	// during heavy traffic, possible throughput regression of a few % in
	// speedtest. If those regress noticeably, bump back to 38 MB. If
	// jetsam still fires at 35 MB, the next lever is reducing live
	// working set (smaller per-conn buffers, fewer goroutines, lower
	// NumConns) rather than dropping the limit further.
	debug.SetMemoryLimit(35 << 20)
	log.Printf("bridge: GOMEMLIMIT set to 35 MB (soft cap for jetsam defence — lowered from 40 MB in build 130)")

	// Periodic debug.FreeOSMemory() — added in build 131 after build 130
	// soak confirmed Fix A reduced but did not eliminate JETSAM_REASON_
	// MEMORY_PERPROCESSLIMIT events. Root cause: SetMemoryLimit makes Go
	// MARK idle pages as returnable (heap-released grows), but Go's default
	// scavenger is lazy about actually unmapping them from the address
	// space — pages stay mapped until kernel pressure forces release. iOS
	// jetsam PERPROCESSLIMIT can count mapped pages (not just resident),
	// so even with heap-released=22 MB the extension can be killed for
	// "too much memory mapped" during a sleep cycle.
	//
	// Empirical episode (vpn.wifi.0.log 2026-05-24 16:39:54): rss=24.4 MB
	// sys=45.8 MB heap-released=22.2 MB immediately before sleep → JETSAM
	// fired during the ~6-minute deep-sleep window with no further
	// allocations from our side. sys peak from a 16:18-16:19 speedtest
	// burst stuck at 45.8 MB for 20+ minutes because Go's scavenger hadn't
	// yet unmapped the released pages. FreeOSMemory() forces the unmap
	// immediately.
	//
	// 60s interval = balance between responsiveness (catches high-water-
	// mark spikes within a minute of the spike subsiding) and overhead
	// (FreeOSMemory is heavier than a normal GC — ~10-50ms on phone-class
	// CPU when there's a lot to scavenge, microseconds when there isn't).
	// Net cost in idle: negligible. Net cost during traffic burst: small
	// jitter once per minute, well below user-perceptible threshold.
	go func() {
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			debug.FreeOSMemory()
		}
	}()
	log.Printf("bridge: scheduled periodic debug.FreeOSMemory() every 60s (build 131)")

	// Wire the proxy's memstats logger to read this process's
	// task_vm_info breakdown via the Mach task_info bridge (see
	// go_get_vm_stats in the cgo preamble). Single kernel call per
	// memstats tick returns phys_footprint + internal/external/
	// reusable/compressed pages atomically. phys_footprint is what
	// iOS jetsam evaluates; the breakdown distinguishes Go-side from
	// non-Go memory growth so we can attribute spikes when
	// runtime.MemStats alone gives an incomplete picture.
	//
	// Replaces the old proxy.PhysFootprintFn (which returned only
	// phys_footprint as a single uint64) — see proxy.TaskVMInfo doc
	// for field semantics.
	proxy.TaskVMInfoFn = func() proxy.TaskVMInfo {
		r := C.go_get_vm_stats()
		return proxy.TaskVMInfo{
			PhysFootprint: uint64(r.phys_footprint),
			Internal:      uint64(r.internal),
			External:      uint64(r.external),
			Reusable:      uint64(r.reusable),
			Compressed:    uint64(r.compressed),
		}
	}
}

func main() {}

// ─── In-app speed test ──────────────────────────────────────────────────────
//
// These four run in the APP process, never in the extension: a 32-flow load
// generator next to the extension's ~50 MB jetsam budget is what builds 130-146
// were about. They are also POLLED rather than callback-driven — the app already
// polls stats, and it keeps this surface to four plain C functions with no
// callback lifetime to get wrong across the boundary.
//
// 🚨 The engine is the VENDORED fork at third_party/speedtest-go, and both
// go.mod files carry a `replace` onto it. Upstream turns the thread count into a
// ceiling for a controller that was measured cutting 16 workers to 1 in five
// seconds; if a build ever resolves upstream instead, the "Threads" knob stops
// meaning threads and every fixed-t comparison becomes noise.

//export wgSpeedtestServers
func wgSpeedtestServers() *C.char {
	list, err := speedtestpkg.Servers(context.Background())
	if err != nil {
		out, _ := json.Marshal(map[string]string{"error": err.Error()})
		return C.CString(string(out))
	}
	out, err := json.Marshal(list)
	if err != nil {
		return C.CString(`{"error":"marshal server list"}`)
	}
	return C.CString(string(out))
}

// Asks OOKLA for servers matching a query, instead of filtering the nearby list.
// A query of digits is looked up by id; anything else is a keyword search.
//
// 🚨 It exists because the nearby list is built from the APPARENT IP: a user
// whom Ookla places on the wrong side of a sea never sees their own city's
// server in it, however they spell the search. Same JSON shape as
// wgSpeedtestServers, same {"error": ...} on failure.
//
//export wgSpeedtestFindServers
func wgSpeedtestFindServers(query *C.char) *C.char {
	list, err := speedtestpkg.FindServers(context.Background(), C.GoString(query))
	if err != nil {
		out, _ := json.Marshal(map[string]string{"error": err.Error()})
		return C.CString(string(out))
	}
	out, err := json.Marshal(list)
	if err != nil {
		return C.CString(`{"error":"marshal server list"}`)
	}
	return C.CString(string(out))
}

//export wgSpeedtestStart
func wgSpeedtestStart(cfgJSON *C.char) *C.char {
	var cfg speedtestpkg.Config
	if err := json.Unmarshal([]byte(C.GoString(cfgJSON)), &cfg); err != nil {
		return C.CString("bad config: " + err.Error())
	}
	if err := speedtestpkg.Start(cfg); err != nil {
		return C.CString(err.Error())
	}
	return C.CString("")
}

//export wgSpeedtestPoll
func wgSpeedtestPoll() *C.char {
	out, err := json.Marshal(speedtestpkg.Snapshot())
	if err != nil {
		return C.CString(`{"state":"error","error":"marshal snapshot"}`)
	}
	return C.CString(string(out))
}

//export wgSpeedtestCancel
func wgSpeedtestCancel() {
	speedtestpkg.Cancel()
}
