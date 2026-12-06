#ifndef WIREGUARD_TURN_H
#define WIREGUARD_TURN_H

#include <stdint.h>

/// 🚨 Every function declared here is a `//export` in the Go sources and every
/// export is declared here — WireGuardBridge/wg_bridge_test.go compares the
/// two sets, so a removed export leaves no dangling declaration and a new one
/// cannot be forgotten. (wgTurnOnWithTURN and wgSetLogger, dead since the split
/// startup, went in build 384.)

/// Start VK bootstrap (API call, TURN allocation, DTLS handshake) in a
/// background goroutine. Does NOT create a TUN device yet. Returns a tunnel
/// handle that can be passed to wgWaitBootstrapReady / wgGetTURNServerIP /
/// wgAttachWireGuard.
/// @param proxyConfigJSON JSON string with proxy configuration
/// @return Tunnel handle (>0), or -1 on invalid config JSON
int32_t wgStartVKBootstrap(const char *proxyConfigJSON);

/// Wait for VK bootstrap to report ready (first conn has a live DTLS+TURN
/// session). Blocks up to timeoutMs. Safe to call multiple times on the
/// same handle; the internal signal is replayed so subsequent callers see
/// the same outcome.
/// @param tunnelHandle Handle from wgStartVKBootstrap
/// @param timeoutMs Deadline for readiness in milliseconds (e.g. 120000)
/// @return  1 on ready, 0 on timeout, -1 on fatal error / unknown handle
int32_t wgWaitBootstrapReady(int32_t tunnelHandle, int32_t timeoutMs);

/// Attach a WireGuard device to a tunnel whose proxy is already running.
/// Creates the TUN from tunFd, wires it via TURNBind to the proxy, applies
/// the UAPI config, and brings the device up. Call this AFTER
/// setTunnelNetworkSettings has returned and you have the real tunFd.
/// @param tunnelHandle Handle from wgStartVKBootstrap
/// @param wgConfigSettings UAPI configuration string
/// @param tunFd File descriptor of the TUN device
/// @return  1 on success, negative on error:
///   -1: unknown handle
///   -2: device already attached
///   -3: failed to duplicate tunFd
///   -4: failed to create TUN device
///   -5: failed to apply WireGuard config
///   -6: failed to bring up device
///   -7: the tunnel was stopped during the attach (the device built here is
///       closed here; nothing to tear down). An expected outcome of a stop
///       racing the start, not a failure — the provider reports it as the
///       stop's by its own stop flag, which also covers a stop that lands
///       before the attach (this export then answers -1: unknown handle).
int32_t wgAttachWireGuard(int32_t tunnelHandle, const char *wgConfigSettings, int32_t tunFd);

/// Stop a tunnel: tears down the WG device if one was attached and stops the
/// underlying proxy. A no-op on an unknown handle.
/// @param tunnelHandle Handle returned by wgStartVKBootstrap
void wgTurnOff(int32_t tunnelHandle);

/// Update WireGuard configuration.
/// @return 0 on success, negative on error
int64_t wgSetConfig(int32_t tunnelHandle, const char *settings);

/// Get current WireGuard configuration (UAPI format).
/// @return Configuration string (caller must free)
const char *wgGetConfig(int32_t tunnelHandle);

/// Get the TURN server IP discovered after connecting.
/// @return IP address string (caller must free), empty if not yet connected
const char *wgGetTURNServerIP(int32_t tunnelHandle);

/// WRAP-A (SRTP-WRAP-A mode): block up to timeoutMs for amurcanov's server to
/// mint our WireGuard config via GETCONF, then return it as JSON:
///   {"private_key_hex","peer_public_key_hex","address","dns","mtu",
///    "keepalive_sec","uapi"}
/// "uapi" is ready to pass to wgAttachWireGuard; address/dns/mtu feed the
/// NEPacketTunnelNetworkSettings. Call AFTER wgWaitBootstrapReady returns 1
/// when use_wrap_a is set. Returns "" (caller must free) on timeout/error or
/// when the tunnel is not in WRAP-A mode.
/// @return JSON string (caller must free)
const char *wgWaitWrapAProvision(int32_t tunnelHandle, int32_t timeoutMs);

/// Get tunnel statistics as JSON.
/// @return JSON string (caller must free), empty "{}" if tunnel not found
const char *wgGetStats(int32_t tunnelHandle);

/// Pause all proxy connections (call from sleep()).
void wgPause(int32_t tunnelHandle);

/// Resume proxy connections (call from wake()).
void wgResume(int32_t tunnelHandle);

/// Run a fast-path health check on the tunnel (call from wake()).
/// If any pion permission/binding errors have accumulated, forces an
/// immediate reconnect so the user doesn't hit a silently-degraded tunnel
/// right after unlocking the phone.
void wgWakeHealthCheck(int32_t tunnelHandle);

/// Emit one pathstats log line on demand. Called by Swift's NWPathMonitor
/// pathUpdateHandler so transient interfaces (e.g. cellular briefly
/// visited during a wifi-cellular-wifi handover) appear in the pathstats
/// stream — the periodic 60s ticker can miss sub-minute transitions.
/// @param label Free-form short string appended to "pathstats <label>"
///              in the log line; usually the new path description.
void wgLogPathSnapshot(int32_t tunnelHandle, const char *label);

/// Pre-emptive saturation marking on iOS network-path change. Called from
/// Swift's NWPathMonitor pathUpdateHandler after dedup. For each pool
/// slot with active>0 OR lastUsedAt within ~10 min, marks the slot
/// VK-saturated immediately instead of waiting for the next allocate
/// attempt to hit 486. Cheap, no-op for slots that aren't in use.
/// See Proxy.OnPathChange / credPool.MarkInUseSlotsForPathChange.
void wgPathChanged(int32_t tunnelHandle);

/// Path UP: a SATISFIED real interface (wifi/cellular/wired), after
/// wgPathChanged. The proxy rotates its group session id at once and, one
/// settle (1 s) later, restarts every session that announced the old one —
/// after a switch the old sessions are dead but the server keeps them in this
/// client's downlink group for 150 s and they steal half the downlink onto
/// dead allocations. Not for the unsatisfied event (no path to rebuild on)
/// nor for iface=other (see wgPathInTransition). See pkg/proxy/pathrestart.go.
void wgPathUp(int32_t tunnelHandle);

/// Pause-only path event handler for iOS satisfied events with iface=other
/// (recursive-routing fallback through our own TUN — typically observed
/// during the gap between physical interface changes). Extends the
/// pause-acquire window so conns don't grab fresh slots during this
/// misleading "recovery" state. Does NOT trigger smart-pause re-marking.
/// See Proxy.OnPathTransition / credPool.ExtendPauseAcquireForTransition.
void wgPathInTransition(int32_t tunnelHandle);

/// Provide captcha answer to unblock pending credential fetch.
void wgSolveCaptcha(int32_t tunnelHandle, const char *answer);

/// Refresh captcha URL by making a fresh VK API request.
/// Call this right before showing WebView to ensure the URL is not stale.
/// @return Fresh captcha redirect_uri (caller must free), empty string on failure
const char *wgRefreshCaptchaURL(int32_t tunnelHandle);

/// Set the path to the shared log file (App Group container).
/// Go log output will be appended to this file in addition to os_log.
void wgSetLogFilePath(const char *path);

/// Set timezone offset in seconds (e.g. 10800 for UTC+3).
/// Go runtime on iOS has no tzdata, so this aligns Go log timestamps with local time.
void wgSetTimezoneOffset(int offsetSeconds);

/// Set the cookie ("VKAuth") cred-path state for this process. Call BEFORE
/// wgProbeVKCreds (main app) or wgStartVKBootstrap (extension) when the user
/// has enabled VKAuth: read the harvested logged-in cookie from the shared
/// Keychain and pass it here. The cookie is passed out-of-band (NOT in the
/// ProxyConfig JSON) so it never persists in the VPN providerConfiguration.
/// @param enabled 1 = cookie path ONLY (no anonymous fallback); 0 = anonymous
/// @param cookie  Raw Cookie header ("remixsid=…; p=…"); "" when disabling
/// @param links_json JSON array of call links — the cookie pool spreads conns
///        across each call's relays (~10 per relay). "" / "[]" = none.
void wgSetVKCookieAuth(int32_t enabled, const char *cookie, const char *links_json);

/// Set the force-legacy-captcha diagnostic flag (Settings › Advanced ›
/// Diagnostics) for THIS process. Call BEFORE wgProbeVKCreds in the main app.
/// The extension does not need it — it gets the same value through
/// ProxyConfig.force_legacy_captcha.
///
/// Separate entry point because the flag is process-global and the app and the
/// extension are different processes: before build 213 only the extension
/// honoured it, so the pre-bootstrap probe still used the captcha-free path and
/// the setting looked like it worked only sometimes.
/// @param enabled 1 = skip the captcha-free VK Calls path; 0 = normal
void wgSetForceLegacyCaptcha(int32_t enabled);

/// Force the 1s memstats cadence (Settings > Advanced > Diagnostics) in THIS
/// process, taking effect on a tunnel that is already connected.
///
/// The same value arrives in ProxyConfig.memstats_fast_ticks at the next start;
/// this entry point exists because the case worth supporting is deciding
/// mid-session that the next few minutes deserve 1s resolution, and applying
/// that through a reconnect would re-ramp 30 connections over ~107s and record
/// the ramp instead of the thing being measured.
///
/// Only the extension runs the memstats loop, so unlike wgSetForceLegacyCaptcha
/// there is nothing for the main app to call.
/// @param enabled 1 = 1s ticks; 0 = the normal 10s cadence
void wgSetMemstatsFastTicks(int32_t enabled);

/// Turn the once-a-minute inner traffic line on (non-zero) or off in this
/// process, without a reconnect — every transport. The line says what the
/// device's own traffic met inside the tunnel (connections asked / answered /
/// silent, DNS, other UDP), as counts only. Also set at each start from the
/// config's inner_traffic_log.
void wgSetInnerTrafficLog(int32_t enabled);

/// Apply the uplink pacer (Settings > Advanced) to a tunnel that is already
/// connected: a per-allocation token bucket over the counted wire bytes VK
/// meters, which turns our bursts into a stream the relay's policer does not
/// cut.
///
/// The same pair rides ProxyConfig.uplink_pace_kib / uplink_pace_burst_kib at
/// the next start, so this entry point exists only so that flipping the switch
/// does not cost a reconnect and its ~107s thirty-connection ramp.
///
/// Only the extension runs the send loops, so nothing in the main app calls it.
/// @param kib KiB/s of counted bytes per allocation; 0 = off (the default)
/// @param burstKiB bucket capacity in KiB; 0 = the shipped 16 KiB
void wgSetUplinkPace(int32_t kib, int32_t burstKiB);

/// Returns the current cookie ("VKAuth") fatal-auth message, or "" if none.
/// The extension polls this after bootstrap (cookie mode only) — a non-empty
/// value means the saved cookie was rejected/expired in the background, so the
/// extension stops the tunnel with a clear message. Caller must free().
const char *wgGetAuthError(void);

/// Probe VK credentials in the main-app process before startVPNTunnel,
/// to pre-solve any captcha while the main app still has full network
/// access (Step 4's deferred-tunnel-settings architecture cuts off
/// main-app network the moment startVPNTunnel runs, leaving the WebView
/// captcha flow no path to VK).
/// @param linkID VK call invite link ID (last path component of vk_link)
/// @param vkHostIPsJSON Hostname→[]IP map (JSON), pre-resolved by main app
/// @param savedSID Captcha SID from previous round, "" on first call
/// @param savedKey success_token from user's WebView solve, "" on first
/// @param savedToken1 step1 access_token from previous round, "" on first
/// @param savedClientID VK client_id pinned for retry (must match savedToken1)
/// @param savedTs captcha_ts from previous round, 0 on first
/// @param savedAttempt captcha_attempt from previous round, 0 on first
/// @return JSON string (caller must free()):
///   {"status":"ok",       "turn_address":"...","turn_username":"...",
///                         "turn_password":"..."}
///   {"status":"captcha",  "captcha_url":"...","sid":"...","ts":...,
///                         "attempt":...,"token1":"...","client_id":"...",
///                         "is_rate_limit":false}
///   {"status":"error",    "message":"..."}
const char *wgProbeVKCreds(const char *linkID, const char *vkHostIPsJSON,
                           const char *savedSID, const char *savedKey,
                           const char *savedToken1, const char *savedClientID,
                           double savedTs, double savedAttempt);

/// Create a new VK WorkSpace call as a guest — no login, no cookie — and
/// return its link. Runs in the CALLING process (the main app's "Get
/// WorkSpace call URL" control). Blocking: six HTTPS requests; call it off
/// the main thread. Nothing is minted and no tunnel is involved.
///
/// Returns a JSON C string — caller must free():
///   {"status":"ok",      "link":"https://calls.myteam.mail.ru/join/<code>"}
///   {"status":"captcha", "message":"..."}
///   {"status":"error",   "message":"..."}
const char *wgCreateWorkspaceCall(void);

/// Get library version.
/// @return Version string
const char *wgVersion(void);

/// ─── In-app speed test ──────────────────────────────────────────────────────
///
/// These run in the APP process, not the extension. All four are POLLED rather
/// than callback-driven, so there is no callback lifetime to manage across the
/// boundary; the caller starts a run and then reads snapshots.
///
/// Every returned string is a C string the CALLER MUST free().

/// Fetch the selectable server list as a JSON array, or {"error": "..."}.
/// NOTE: the list is built from this device's APPARENT address, so with the
/// tunnel up it describes servers near the EXIT and with it down servers near
/// the user. Say which in the UI — the same "auto" otherwise measures two
/// different paths without telling anyone.
/// @return JSON, caller frees
const char *wgSpeedtestServers(void);

/* Ask Ookla for servers matching a query rather than filtering the nearby list.
   Digits are looked up by id, anything else is a keyword search. The nearby list
   comes from the apparent IP, so it can omit the server in your own city. */
const char *wgSpeedtestFindServers(const char *query);

/// Start a run. Takes the config as JSON (server_id, threads, direction,
/// duration_sec, research, debug).
/// @return empty string on success, an error message otherwise; caller frees
const char *wgSpeedtestStart(const char *cfgJSON);

/// Read the current snapshot as JSON: state, stage, per-direction library and
/// raw figures, actual duration, backlog, confirmation ratio and warnings.
/// @return JSON, caller frees
const char *wgSpeedtestPoll(void);

/// Cancel a run in progress. Idempotent.
void wgSpeedtestCancel(void);

/// ─── csqtt — the sixth transport (stage 5, variant B) ──────────────────────
///
/// A csqtt tunnel has its OWN handle space and its own exports: these handles
/// are never valid for the wg* functions above, nor the other way round. The
/// Swift side keeps the kind next to the number (TunnelBackend) and never
/// searches one registry with the other's handle. There is no WireGuard
/// device on this path — the server hands out the tunnel IP and DNS, and the
/// bridge pumps raw IP packets between the TUN and N TURN allocations.
/// Credentials come from the same pool policy as the native transport.
///
/// Every returned string is a C string the CALLER MUST free().

/// Start a csqtt tunnel: the credential pool now, the client in a background
/// goroutine (credentials, N allocations, GETCONF → TUNCONF). Does NOT touch
/// the TUN. Takes the SAME proxy_config JSON as wgStartVKBootstrap plus
/// "csqtt_password" and "csqtt_device_id"; "peer_addr" is the csqtt server.
/// @return handle (>0); -1 invalid JSON; -2 server or password missing
int32_t csqttStart(const char *proxyConfigJSON);

/// Block up to timeoutMs for the first worker's TUNCONF.
/// @return 1 ready, 0 still connecting, -1 terminal failure (csqttGetError
///         has the reason) or unknown handle
int32_t csqttWaitReady(int32_t handle, int32_t timeoutMs);

/// The provision the server handed the first worker, for the network
/// settings: {"address":"<ip>/24","dns":"<a>[,<b>]","mtu":1300,"stream":"…"}.
/// "" before ready or on an unknown handle. The user's explicit MTU still
/// outranks "mtu", as it does for WRAP-A.
const char *csqttProvision(int32_t handle);

/// Attach the TUN after setTunnelNetworkSettings returned: duplicates tunFd
/// (the caller keeps its own descriptor) and starts the packet pumps.
/// @return 1 ok; -1 unknown handle (a stop that already ran deletes it);
///         -2 not ready, already attached, or stopped between the lookup and
///         the device lock; -3 dup failed; -4 the device could not be opened
int32_t csqttAttach(int32_t handle, int32_t tunFd);

/// Stop a csqtt tunnel within a bounded time: the client (DISCONNECT
/// best-effort, relays closed), the device, the pumps, then the credential
/// pool writes its cache and stops minting. Safe on an unknown handle.
void csqttTurnOff(int32_t handle);

/// Path change (a real interface): the pool marks its in-use slots and
/// pauses acquires briefly, the client takes a NEW identity and restarts
/// every worker — the csqtt shape of wgPathChanged.
void csqttPathChanged(int32_t handle);

/// The iface=other transition: extends the pool's acquire pause only, as
/// wgPathInTransition does.
void csqttPathInTransition(int32_t handle);

/// Wake: every clock resets, every ready worker is probed at once. Never
/// waits for a relay write.
void csqttWakeHealthCheck(int32_t handle);

/// One log line on demand (workers ready, restarts, repairs, pump counters),
/// the csqtt shape of wgLogPathSnapshot.
void csqttLogPathSnapshot(int32_t handle, const char *label);

/// Stats as JSON in the SAME shape wgGetStats returns (Swift's TunnelStats):
/// active/total conns are ready/total workers, turn_rtt_ms the last relay
/// allocation, reconnects the worker restarts. auth_error stays the cookie
/// latch as on the native path; a csqtt terminal reason is csqttGetError's,
/// which the extension's watchdog turns into a stop. "{}" if unknown.
const char *csqttGetStats(int32_t handle);

/// The relay host to publish as serverAddress next time — non-empty after a
/// warm-cache start too (the pool answers, not the last fresh mint). "" if
/// unknown.
const char *csqttGetRelayIP(int32_t handle);

/// The terminal error, or "". Non-empty once csqttWaitReady answered -1, or
/// later when the client stopped on its own (a DENIED from the server).
const char *csqttGetError(int32_t handle);

#endif /* WIREGUARD_TURN_H */
