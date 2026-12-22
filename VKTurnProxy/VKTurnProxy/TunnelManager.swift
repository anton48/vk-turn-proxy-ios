import Foundation
import Network
import NetworkExtension
import UIKit

// MARK: - Tunnel Statistics

struct TunnelStats: Codable {
    var txBytes: Int64 = 0
    var rxBytes: Int64 = 0
    var activeConns: Int32 = 0
    var totalConns: Int32 = 0
    var turnRTTms: Double = 0
    var dtlsHandshakeMs: Double = 0
    var reconnects: Int64 = 0
    // Number of slots AVAILABLE for new conn allocations RIGHT NOW:
    // cred is fresh (valid VK expiry, past load cooldown) AND not
    // currently VK-saturated (no active smart-pause from a recent path
    // change or 486). Field name is legacy — populated from
    // countAvailableLocked since build 73 (was countFreshLocked which
    // missed saturatedUntil and showed misleading "8/8/8" when all
    // slots were locked, vpn.wifi-lte-wifi.1.log 2026-05-10).
    var credPoolFilled: Int32 = 0
    // Slots whose cred is still WITHIN the expiry buffer (not expired,
    // not within ~30m of expiring). Includes saturated and load-pending
    // slots — those will recover on their own. Excludes slots with
    // expired or expiring-soon creds, since the background grower
    // would need a successful PoW to refresh them.
    //
    // Field name is legacy ("WithCreds") — semantic was tightened in
    // build 82 to "WithUsableCreds" after vpn.wifi-lte-wifi.1.log on
    // 2026-05-12 showed "6/12/12" while 6 of those 12 slots held
    // expired creds the grower had been failing to refresh for 26+
    // minutes (PoW rate-limited by VK). The looser "any cred" semantic
    // misled the user into thinking the pool was healthier than it was.
    var credPoolWithCreds: Int32 = 0
    var credPoolSize: Int32 = 0
    // Distinct TURN relay addresses held across the pool's filled slots — the 4th
    // "Pool" number. Each relay is an independent ~10-allocation quota bucket, so
    // this is the real spread (esp. in cookie/VKAuth mode).
    var credPoolDistinctRelays: Int32 = 0
    /// The relay-refusal breaker (build 389): 486s the pool was told of this
    /// session, and the seconds left of its mint pause. Optional — decoding
    /// must survive a stats JSON without the keys (the simulator mock, an
    /// older extension).
    var credPoolQuotaRefusals: Int64?
    var credPoolMintPausedSec: Int32?
    // Seconds since the extension's Proxy was created. Source of truth
    // for the StatsView Uptime box — see fetchStats where it gets
    // converted to a Date origin for the live ticker. Authoritative
    // because the extension survives main-app jetsam/respawn cycles
    // that reset any locally-stamped origin.
    var tunnelUptimeSec: Int64 = 0
    var captchaImageURL: String?
    var captchaSID: String?
    // Non-empty when cookie (VKAuth) auth hit an unrecoverable rejection. The
    // main app reads it during stats polling → shows a message + stops the tunnel.
    var authError: String?

    enum CodingKeys: String, CodingKey {
        case txBytes = "tx_bytes"
        case rxBytes = "rx_bytes"
        case activeConns = "active_conns"
        case totalConns = "total_conns"
        case turnRTTms = "turn_rtt_ms"
        case dtlsHandshakeMs = "dtls_handshake_ms"
        case reconnects
        case credPoolFilled = "cred_pool_filled"
        case credPoolWithCreds = "cred_pool_with_creds"
        case credPoolSize = "cred_pool_size"
        case credPoolDistinctRelays = "cred_pool_distinct_relays"
        case credPoolQuotaRefusals = "cred_pool_quota_refusals"
        case credPoolMintPausedSec = "cred_pool_mint_paused_sec"
        case tunnelUptimeSec = "tunnel_uptime_sec"
        case captchaImageURL = "captcha_image_url"
        case captchaSID = "captcha_sid"
        case authError = "auth_error"
    }
}

/// Everything that changes on the 2-second stats poll, split out of
/// `TunnelManager` into an observable of its own.
///
/// This split is load-bearing, not tidiness: `ContentView` owns the
/// `NavigationView` and holds `TunnelManager` as a `@StateObject`, so ANY
/// `@Published` change on the manager re-renders the view that hosts the
/// navigation stack — and on iOS 26 that tears down whatever screen is pushed.
/// With these counters on the manager, a connected tunnel popped the user out
/// of a server's settings back to Settings every 2 seconds (GitHub #65; the
/// reporter pinned it exactly: "выкидывает с той же частотой, с которой
/// обновляется стата"). Reproduced in isolation on an iOS 26.3 simulator with
/// nothing but a 2s `@Published` tick, and fixed by this split.
///
/// Rule of thumb for anything added here later: if it changes while the tunnel
/// is merely running, it belongs on this object; if it changes when the user
/// does something (status, errors, captcha), it belongs on `TunnelManager`.
/// Only views BELOW the navigation links may observe this — re-rendering a
/// pushed screen is harmless, re-rendering their host is not.
@MainActor
final class TunnelLiveStats: ObservableObject {
    @Published var stats = TunnelStats()
    // Set when tunnel transitions into .connected, cleared on any other
    // status. StatsView reads this via TimelineView to show live uptime.
    @Published var connectedAt: Date?
    /// True once a stats reply has arrived in the current polling session.
    /// Until then `stats` is still the all-zero initial value and must not be
    /// rendered as if it were measured — that zero is the absence of an answer,
    /// not an answer of zero.
    @Published var statsReceivedOnce = false
    /// True while the extension's stats replies aren't reaching us, so
    /// `stats` holds nothing meaningful. Drives the visible warning; the
    /// counters themselves are gated on `statsReceivedOnce` and go blank
    /// immediately, without waiting for this to trip.
    @Published var statsChannelDown = false
    @Published var txRate: Double = 0  // bytes/sec
    @Published var rxRate: Double = 0  // bytes/sec
    @Published var internetRTTms: Double = 0  // ms, TCP connect to 1.1.1.1
}

extension TunnelConfig {
    /// Build the tunnel configuration for a server profile.
    ///
    /// ONE builder, used by both the Connect button and the Live Activity's
    /// switch intent. They must not each assemble this by hand: the last time a
    /// value was computed in one place and not passed on, the connection cap sat
    /// dead in a local for nineteen builds (163 → 182).
    ///
    /// vkLink / VKAuth / forceLegacyCaptcha are GLOBAL, not per-server.
    static func make(for s: ServerProfile) -> TunnelConfig {
        let d = UserDefaults.standard
        let vkLink = d.string(forKey: "vkLink") ?? ""
        let lines = vkLink.split(whereSeparator: { $0.isNewline })
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        let turnServers = parseTurnServers(s.turnServerOverride)
        // Global (Settings › Advanced), not per-server: what drives this number
        // is the network path, which follows the phone rather than the profile.
        let storedMTU = TunnelMTU.stored(in: d)
        return TunnelConfig(
            privateKey: s.privateKey,
            peerPublicKey: s.peerPublicKey,
            presharedKey: s.presharedKey.isEmpty ? nil : s.presharedKey,
            tunnelAddress: s.tunnelAddress,
            dnsServers: s.dnsServers,
            allowedIPs: "0.0.0.0/0",
            mtu: String(TunnelMTU.resolve(storedMTU)),
            mtuExplicit: storedMTU != TunnelMTU.automatic,
            vkLink: lines.first ?? vkLink,
            cookieLinks: CallListRules.cookieModeLines(lines), // cookie mode joins VK calls: a WorkSpace line is not one
            peerAddress: s.peerAddress,
            useDTLS: s.useDTLS,
            useWrap: s.useWrap,
            wrapKeyHex: s.wrapKeyHex,
            useSrtp: s.useSrtp,
            useWrapA: s.useWrapA,
            wrapAPassword: s.wrapAPassword,
            deviceID: s.deviceID,
            useWrapS: s.useWrapS,
            obfProfile: s.obfProfile,
            clientID: s.clientID,
            useCsqtt: s.useCsqtt,
            csqttPassword: s.csqttPassword,
            csqttDeviceID: s.csqttDeviceID,
            csqttBoundedWrites: s.csqttBoundedWrites,
            csqttGeneration: s.csqttGeneration,
            useUDP: s.useUDP,
            forceLegacyCaptcha: d.bool(forKey: "forceLegacyCaptcha"),
            uplinkSynthMbit: d.double(forKey: "uplinkSynthMbit"),
            uplinkSynthSec: d.integer(forKey: "uplinkSynthSec"),
            memstatsFastTicks: d.bool(forKey: "memstatsFastTicks"),
            innerTrafficLog: d.bool(forKey: "innerTrafficLog"),
            uplinkPaceKiB: UplinkPace.stored(in: d),
            useCookieAuth: d.bool(forKey: "VKAuth"),
            numConnections: s.numConnections,
            credPoolCooldownSeconds: s.credPoolCooldownSeconds,
            turnServerOverrides: turnServers,
            turnServerOverrideText: s.turnServerOverride,
            serverID: s.id,
            serverName: s.serverName
        )
    }

    /// "host:port" -> (host, port), or nil when empty/malformed (= no override).
    /// Splits on the LAST colon so IPv4:port parses cleanly.
    /// parseTurnServers reads the profile's TURN override field as a list of
    /// host:port[:quota[:pace]] entries separated by commas, semicolons, spaces or
    /// newlines (the quota field — the relay's limit, 0 = none — and the pace
    /// field — the relay's pace in KiB/s, 0 = no pacer — travel to Go as
    /// typed); `$vkurls` (any case) is kept as the word for VK's own relays
    /// (GitHub #105 (2)); an entry that is neither is dropped (the editor warns
    /// about it). Duplicates are dropped, order is kept.
    static func parseTurnServers(_ raw: String) -> [String] {
        var out: [String] = []
        for part in raw.split(whereSeparator: { ",; \n\t\r".contains($0) }) {
            var t = String(part)
            if t.lowercased() == ConfigValidation.turnServersVK { t = ConfigValidation.turnServersVK }
            guard ConfigValidation.isTurnOverrideEntry(t), !out.contains(t) else { continue }
            out.append(t)
        }
        return out
    }

    /// turnOverrideHosts: the DNS names in the override list — the hosts that
    /// are not IP literals (`$vkurls`, no host:port, is skipped; the quota and
    /// pace fields are stripped first) — for the pre-resolution beside the VK hosts
    /// (GitHub #105, 2026-10-29). The extension's own resolver lost 5 s to a
    /// timeout on the first dial and iOS refuses a name as the tunnel's remote
    /// address; the main app resolves on the physical path before the
    /// extension starts, and Go turns each name into its IPs before the pool
    /// keys anything on it.
    static func turnOverrideHosts(_ servers: [String]) -> [String] {
        var out: [String] = []
        for entry in servers {
            let s = TurnOverrideEntry.parse(entry)?.hostPort ?? entry
            guard let colon = s.lastIndex(of: ":") else { continue }
            let host = String(s[..<colon]).trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            guard !host.isEmpty, !out.contains(host) else { continue }
            var v4 = in_addr(), v6 = in6_addr()
            if inet_pton(AF_INET, host, &v4) == 1 || inet_pton(AF_INET6, host, &v6) == 1 { continue }
            out.append(host)
        }
        return out
    }
}

/// A one-shot claim, so a checked continuation is resumed exactly once when a
/// reply and a deadline race. Resuming twice is a crash, not a warning, and both
/// arms run on threads we do not choose — hence the lock rather than a Bool.
private final class DirectReplyOnce {
    private let lock = NSLock()
    private var used = false
    func claim() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if used { return false }
        used = true
        return true
    }
}

@MainActor
class TunnelManager: ObservableObject {
    /// One instance for the whole process. The Live Activity intents run in the
    /// app but outside any view, and they must drive the very manager the UI is
    /// showing — two instances would mean two NEVPNStatus observers and a UI
    /// that disagrees with what the island just did.
    static let shared = TunnelManager()

    @Published var status: NEVPNStatus = .disconnected
    @Published var errorMessage: String?
    /// A notice, not an error: what the main screen says in place of a stop
    /// reason when the user cancelled the start themselves (DisconnectReason).
    /// Its own slot so the view styles it as information; cleared wherever a
    /// new attempt begins and when the tunnel connects.
    @Published var noticeMessage: String?

    /// The server the RUNNING session was started with — NOT the selected one.
    /// nil when nothing is running, and also when this app attached to a tunnel
    /// whose profile carries no identity (started by a build before this one).
    /// → SessionServer.swift for why the two must not be the same value.
    @Published private(set) var sessionServer: NamedServer?

    /// DIRECT mode (issue #72): traffic goes around the tunnel while the VK
    /// connections stay up.
    ///
    /// 🎯 DERIVED FROM THE PROFILE, NEVER STORED — the truth is
    /// `includeAllNetworks == false && enforceRoutes == true` on the VPN
    /// configuration, so it cannot drift the way a second copy would.
    ///
    /// 🚨 TWO DIFFERENT EVENTS, AND SAYING THEM IN ONE BREATH READS AS A
    /// CONTRADICTION *(it did — user-caught)*:
    ///
    ///   - **the APP restarts** while the tunnel keeps running: nothing rewrote
    ///     the profile, so DIRECT is still on and this reads it back at attach.
    ///     The switch survives.
    ///   - **the TUNNEL is reconnected** through `connect()`: that path rebuilds
    ///     the profile with `includeAllNetworks = true`, so DIRECT ends. That is
    ///     also the recovery path if anything ever goes wrong.
    ///   - 🚨 **and the third case, which the question above uncovered**: iOS
    ///     restarting the EXTENSION on its own (jetsam) does neither — the
    ///     profile still says DIRECT while `startTunnel` applies the full
    ///     routes. The extension now re-applies DIRECT at startup for exactly
    ///     that, or the switch would say DIRECT while everything was tunnelled.
    @Published private(set) var directMode = false

    /// What went wrong with the LAST routing change, shown under the DIRECT
    /// switch itself.
    ///
    /// 🚨 DELIBERATELY NOT THE SHARED `errorMessage`. Two reasons, both learned
    /// here: that one is about connecting and is cleared by flows that have
    /// nothing to do with routing, so a routing failure could outlive its cause
    /// or be wiped by an unrelated success — and clearing it from here would
    /// erase a VPN error that still matters. A dedicated field can be cleared
    /// the moment a routing change is CONFIRMED, which is the only event that
    /// actually resolves it. *(User-caught: a successful retry left the old
    /// routing error on screen.)*
    @Published private(set) var directModeError: String?
    /// True while a change is in flight, so the switch can refuse a second tap.
    @Published private(set) var directModeBusy = false

    /// The poll-driven counters. A plain `let`, deliberately NOT `@Published`:
    /// observing it from here would re-couple every 2-second update to
    /// `ContentView` and bring back the pop this split exists to fix.
    let live = TunnelLiveStats()

    /// Polls sent since the last reply. Counting POLLS rather than elapsed
    /// time matters: wall-clock since the last success also grows while the
    /// timer isn't firing at all (backgrounded, suspended), which trips a
    /// time-based check for a channel that was never actually asked.
    private var missedStatsPolls = 0
    private var statsChannelLoggedReason: String?

    /// Flip the stats channel to "down" and say why — once per reason, since
    /// the poll runs every 2s and would otherwise flood the log.
    private func noteStatsChannelDown(_ reason: String) {
        if statsChannelLoggedReason != reason {
            statsChannelLoggedReason = reason
            SharedLogger.shared.log("[AppDebug] stats channel unavailable — \(reason)")
            NSLog("[TunnelManager] stats channel unavailable — %@", reason)
        }
        if !live.statsChannelDown { live.statsChannelDown = true }
    }

    private var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?
    private var foregroundObserver: NSObjectProtocol?
    private var statsTimer: Timer?

    // For rate calculation
    private var prevTx: Int64 = 0
    private var prevRx: Int64 = 0
    private var prevTime: Date = Date()
    @Published var captchaPending = false
    @Published var captchaImageURL: String?
    @Published var captchaSID: String?

    /// Result of a pre-bootstrap WebView captcha session. Reported back
    /// to the connect() probe loop via `preBootstrapResolver`.
    enum PreBootstrapCaptchaResult {
        case solved(token: String)  // user solved → success_token
        case refresh                // JS posted state:limit → re-probe fresh
        case dismissed              // user pressed Done / abort
    }

    // Pre-bootstrap captcha resolver — set when connect() is awaiting a
    // captcha solution from the WebView before calling startVPNTunnel.
    // Reuses the same captchaPending sheet but routes solveCaptcha into
    // the continuation instead of the extension IPC path.
    private var preBootstrapResolver: CheckedContinuation<PreBootstrapCaptchaResult, Never>?

    // True from the moment connect() starts the pre-bootstrap probe loop
    // until either startVPNTunnel is called (NEVPNStatus takes over) or
    // probe fails. The UI checks this OR status==.connecting to render
    // the "Connecting" state — without it, the user sees no visual
    // change for the ~5-15 seconds the probe takes.
    @Published var preBootstrapInProgress = false
    /// The running pre-bootstrap attempt — connect()'s body as its own task, so
    /// Disconnect can cancel it before anything reaches iOS (there is no
    /// tunnel to stop yet; only this task).
    private var connectAttempt: Task<Void, Never>?
    /// Set the moment startVPNTunnel() went out: an attempt that ends without
    /// it never reached iOS and is abandoned in the gate (DisconnectReason),
    /// so its pending mark cannot claim a session started elsewhere.
    private var attemptStartedTunnel = false
    // Set true when JS detector in the WebView reports the loaded page is
    // "Attempt limit reached" (no interactive element, error text visible).
    // UI renders an overlay with a progress indicator while this is true.
    // Cleared when the WebView reloads to a working captcha (JS posts
    // state:ready) or when the sheet is dismissed / captcha resolves.
    @Published var captchaLimitReached = false
    // Incremented on each auto-refresh attempt. Shown in the overlay UI.
    @Published var captchaRefreshAttempt = 0
    // Max consecutive auto-refresh attempts before we stop and surface an
    // error. 6 × 10s interval = up to 60s of auto-retries.
    let maxCaptchaRefreshAttempts = 6
    // Interval between auto-refresh attempts (seconds).
    private let captchaRefreshInterval: TimeInterval = 10
    // Timer driving the periodic auto-refresh while captchaLimitReached=true.
    // Created by onCaptchaLimitDetected, invalidated by onCaptchaReady /
    // onCaptchaSheetDismissed / captcha-resolved / max-attempts.
    private var captchaAutoRefreshTimer: Timer?
    private var lastCaptchaShowTime: Date?  // prevent rapid re-show

    init() {
        Task {
            await ensureManagerLoaded()
        }
        // Restart stats polling when app returns from background
        foregroundObserver = NotificationCenter.default.addObserver(
            forName: UIApplication.willEnterForegroundNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                guard let self = self else { return }
                if self.status == .connected {
                    self.startStatsPolling(reset: false)
                }
                // Coming back to the foreground is not a status change, so the
                // observer below never fires — without this the Live Activity
                // would stay marked stale forever once its staleDate passed,
                // even with the app open and the truth in hand.
                self.syncLiveActivity()
                // If the auto-refresh overlay was up when the app went to
                // background, the scheduled Timer stopped firing (iOS
                // suspends timers in background apps). When we come back
                // the overlay is still visible but no refresh is happening.
                // Re-trigger the auto-refresh from scratch so the timer
                // resumes ticking and immediately fires an initial refresh.
                if self.captchaLimitReached {
                    self.debugLog("captcha auto-refresh: app returned to foreground while overlay still visible — re-triggering auto-refresh (previous attempt=\(self.captchaRefreshAttempt))")
                    self.captchaAutoRefreshTimer?.invalidate()
                    self.captchaAutoRefreshTimer = nil
                    self.captchaLimitReached = false  // reset so onCaptchaLimitDetected doesn't early-return
                    self.onCaptchaLimitDetected()
                }
            }
        }
    }

    // MARK: - Public API

    func connect(config: TunnelConfig) async {
        // Single-flight: if a connect() is already running (probe loop in
        // progress), drop the new request. Without this, repeatedly tapping
        // Connect during the Preparing phase spawns concurrent probe loops
        // that compete for the captchaPending sheet and burn through VK
        // rate-limit budget in parallel.
        if preBootstrapInProgress {
            SharedLogger.shared.log("[AppDebug] TunnelManager.connect: already in progress, ignoring duplicate")
            return
        }
        errorMessage = nil
        // 🚨 The attempt starts HERE, not when iOS first reports `.connecting`.
        // Pre-bootstrap runs for seconds before that, and clearing the slot on
        // the line above is precisely what would let a fetch from the previous
        // death slip through its guard during the wait.
        noticeMessage = nil
        disconnectGate.attemptBegan()
        preBootstrapInProgress = true
        defer { preBootstrapInProgress = false }
        // The attempt runs as its OWN task: a Disconnect tapped during
        // pre-bootstrap — seconds to minutes of the app's own work before
        // startVPNTunnel() — cancels it here, and the body says so through the
        // notice when it unwinds (the user's finding on 397: that tap used to
        // run the Connect branch and be swallowed as a duplicate).
        attemptStartedTunnel = false
        let attempt = Task { @MainActor [self] in
            await self.runConnectAttempt(config: config)
        }
        connectAttempt = attempt
        defer { connectAttempt = nil }
        await attempt.value
        if !attemptStartedTunnel { disconnectGate.attemptAbandoned() }
    }

    /// True when Disconnect cancelled this attempt before the tunnel started:
    /// nothing reached iOS, so there is no completion, no stop reason and no
    /// error to show — the notice says what happened, once.
    @discardableResult
    private func attemptCancelled() -> Bool {
        guard Task.isCancelled else { return false }
        if noticeMessage != DisconnectReasonGate.cancelledByUserText {
            SharedLogger.shared.log("[AppDebug] TunnelManager.connect: cancelled by the user before the tunnel started — nothing reached iOS")
            noticeMessage = DisconnectReasonGate.cancelledByUserText
        }
        return true
    }

    /// connect()'s body, as the task Disconnect can cancel. Cancellation is
    /// checked after each wait and, in applyConfigurationAndStart, right before
    /// startVPNTunnel(); the settle sleep there throws on it.
    private func runConnectAttempt(config: TunnelConfig) async {

        // Go's time zone and log file for this process, before anything of
        // the attempt lets Go log (the probe first). One rule, shared with
        // the other caller of the library outside a tunnel: GoRuntimeLog.
        GoRuntimeLog.prepare()

        do {
            let manager = try await getOrCreateManager()
            if attemptCancelled() { return }

            // Build UAPI config string for WireGuard. Throws KeyError with a
            // user-readable message if any of the Base64 keys can't be decoded
            // — caught below and surfaced via `errorMessage`, so the user sees
            // "Private Key is not valid Base64…" instead of a cryptic
            // "hex string does not fit the slice" from wireguard-go.
            let wgConfig = try buildUAPIConfig(config: config)

            // Resolve VK API hostnames here, in the main-app process — the
            // extension can't do this reliably itself before
            // setTunnelNetworkSettings (and we defer that until after
            // bootstrap). Run on a background queue so the UI thread isn't
            // blocked by CFHost (~30-100 ms per host on a healthy network).
            //
            // DIAGNOSTIC (build 167): dump interfaces + address families FIRST,
            // unconditionally, so a "can't assign requested address"
            // (EADDRNOTAVAIL) on the VK resolve/dial below can be correlated
            // with whether the device actually has a usable IPv4 source address.
            logNetworkInterfaces()
            if !config.turnServerOverrideText.isEmpty {
                SharedLogger.shared.log("[AppDebug] TunnelManager.connect: TURN relay override as written in the settings: \(config.turnServerOverrideText)")
            }
            // Which names: CallListRules.hostsResolvedBeforeStart — VK's, the call
            // API, the front the first link selects, the override list's DNS
            // names (#105). Unbounded here: the user is watching this start.
            let vkHostIPs = await preResolveHosts(config: config, within: nil)
            if attemptCancelled() { return }
            if !vkHostIPs.isEmpty {
                SharedLogger.shared.log("[AppDebug] TunnelManager.connect: pre-resolved VK hosts: \(vkHostIPs)")
            } else {
                SharedLogger.shared.log("[AppDebug] TunnelManager.connect: WARNING — pre-resolved VK hosts list is empty")
            }
            // DIAGNOSTIC (build 168): which local SOURCE does the kernel pick
            // for a VK IPv4 destination (or EADDRNOTAVAIL if none) — the true
            // "requested/assigned source" behind "can't assign requested address".
            logSourceSelection(vkHostIPs)

            // ----------------------------------------------------------------
            // Pre-bootstrap captcha probe.
            //
            // We solve VK captcha here, in the main-app process, BEFORE
            // calling startVPNTunnel. Two reasons:
            //
            //  1. Step 4 architecture (deferred-setTunnelNetworkSettings +
            //     includeAllNetworks=true) takes the main app's network
            //     stack down at kernel level the moment startVPNTunnel runs
            //     and brings it back only after the tunnel reaches
            //     .connected. The WebView captcha flow needs network in the
            //     main app process — which it has now (status .disconnected,
            //     full physical interface) and won't have during .connecting.
            //
            //  2. The PoW + slider auto-solvers in Go work in 90%+ of cases.
            //     When they don't, we need a human in the loop, and that
            //     loop is only viable here.
            //
            // Loop: probe → if captcha → WebView → user solves → loop with
            // the saved {sid, key, ts, attempt, token1, client_id} state.
            // On success the probe returns TURN credentials we hand to the
            // extension to seed credPool slot 0, so the first conn comes up
            // immediately without another VK round-trip.
            // ----------------------------------------------------------------
            let linkID = CallListRules.probeLinkID(config.vkLink)
            let hostIPsJSONStr = Self.hostIPsJSON(vkHostIPs)

            var savedSID = ""
            var savedKey = ""
            var savedToken1 = ""
            var savedClientID = ""
            var savedTs: Double = 0
            var savedAttempt: Double = 0
            // Clear the on-disk cred cache when the auth mode (anon vs cookie/
            // VKAuth) changed since the last connect: anon and burner creds must
            // NOT bleed across modes — a burner cred carried into anonymous mode
            // would DEANONYMIZE it (the okcdn user-id IS the burner account). The
            // extension loads its cache on bootstrap — creds-pool.json for the
            // native pool, creds-pool-csqtt.json for csqtt's — so BOTH are deleted
            // here (main app, before startVPNTunnel) on a mode switch.
            // 🚨 A cache that SURVIVED the reset stops the attempt: the extension
            // would load it whatever the mode is.
            if let blocked = clearCredCacheIfAuthModeChanged(config: config) {
                errorMessage = blocked
                return
            }

            var seededTURN: (address: String, username: String, password: String)? = nil
            // Every relay VK named with a FRESH seed (the probe's answer) — handed to
            // the extension's pool beside the seed, so that a cold cache has a second
            // relay to move to. Empty for a cached seed: its twin on disk carries them.
            var seedAddresses: [String] = []

            if config.useCookieAuth {
                // ── VKAuth (non-anonymous cookie) pre-bootstrap ──────────────
                // No captcha here. Ensure a valid logged-in cookie (show the
                // login WebView if missing/expired), push it into the main-app
                // Go runtime, then do ONE cookie-probe to validate it + seed the
                // first TURN cred. NO anonymous fallback (matches the Go side).
                UserDefaults(suiteName: "group.com.vkturnproxy.app")?.removeObject(forKey: "vkauth_error")

                if !VKCookieStore.isValid() {
                    SharedLogger.shared.log("[AppDebug] VKAuth: no valid cookie — presenting login WebView")
                    let login = await awaitVKLogin()
                    if attemptCancelled() { return } // a late login answer after a Disconnect must not act
                    switch login {
                    case .harvested(let header, let expiry):
                        VKCookieStore.save(cookieHeader: header, expiry: expiry)
                        SharedLogger.shared.log("[AppDebug] VKAuth: cookie harvested (expires \(expiry))")
                    case .cancelled:
                        SharedLogger.shared.log("[AppDebug] VKAuth: login cancelled — aborting")
                        errorMessage = "Вход в VK отменён"
                        return
                    }
                }
                guard let cookieHeader = VKCookieStore.validCookieHeader() else {
                    errorMessage = "Нет действительной VK-сессии. Войдите в Настройках."
                    return
                }
                let linksJSON = (try? String(data: JSONSerialization.data(withJSONObject: config.cookieLinks), encoding: .utf8)) ?? "[]"
                cookieHeader.withCString { cptr in
                    linksJSON.withCString { lptr in
                        wgSetVKCookieAuth(1, cptr, lptr)
                    }
                }

                let cookieProbe = await probeVKCreds(linkID: linkID, vkHostIPsJSON: hostIPsJSONStr)
                if attemptCancelled() { return } // a late probe answer after a Disconnect: no error, no captcha
                switch cookieProbe {
                case .ok(let addr, let user, let pass, let addrs):
                    // VK's own address: the TURN override (a list since 2026-10-19)
                    // is applied by the extension's pool when the credential is
                    // handed out — to this seed, to cached ones, to every mint.
                    seededTURN = (addr, user, pass)
                    seedAddresses = addrs
                    SharedLogger.shared.log("[AppDebug] VKAuth: TURN creds via cookie path (addr=\(addr))")
                case .cookieRejected:
                    SharedLogger.shared.log("[AppDebug] VKAuth: cookie rejected by VK — aborting")
                    errorMessage = "VK перестал принимать сохранённую сессию. Войдите заново (Настройки → Log in to VK)."
                    return
                case .captcha:
                    SharedLogger.shared.log("[AppDebug] VKAuth: unexpected captcha in cookie mode — aborting")
                    errorMessage = "Не удалось подключиться (неожиданная капча в режиме VK-аккаунта)."
                    return
                case .callUnavailable(let code, let msg):
                    SharedLogger.shared.log("[AppDebug] VKAuth: call unavailable (code=\(code)): \(msg)")
                    errorMessage = "VK returns error: \(msg)"
                    return
                case .error(let msg, let logged):
                    SharedLogger.shared.log("[AppDebug] VKAuth: probe error: \(logged)")
                    errorMessage = "Не удалось подключиться: \(msg)"
                    return
                }
            } else {
                // Reset any stale cookie state in the main-app Go runtime so the
                // anonymous probe below isn't accidentally gated on it.
                wgSetVKCookieAuth(0, "", "[]")

            // Cache fast-path: the extension persists every successfully-
            // fetched VK cred to creds-pool.json in the App Group container
            // (see pkg/proxy/creds.go credPool.saveToDisk). On a typical
            // reconnect within the cred's ~8h validity window, we already
            // have a still-valid cred sitting on disk — using it as the
            // seeded TURN cred lets the extension establish the first conn
            // without ANY VK API call, captcha, or rate-limit risk.
            //
            // If loadValidCred() returns nil (no file / expired entries /
            // parse error), we fall through to the normal probe loop and
            // the extension's credPool will repopulate the cache on its
            // first successful fetch.
            if let cached = CredCache.loadValidCred(useCookieAuth: config.useCookieAuth, relayLegTCP: !config.useUDP, csqtt: config.useCsqtt) {
                seededTURN = cached
                SharedLogger.shared.log("[AppDebug] pre-bootstrap: using cached TURN cred from disk (addr=\(cached.address)), skipping captcha probe")
            } else {
                SharedLogger.shared.log("[AppDebug] pre-bootstrap: no usable cached cred (no file or all entries expired), starting captcha probe")
            }

            probeLoop: for attempt in 1...5 where seededTURN == nil {
                SharedLogger.shared.log("[AppDebug] pre-bootstrap probe attempt \(attempt)/5")
                let result = await probeVKCreds(
                    linkID: linkID,
                    vkHostIPsJSON: hostIPsJSONStr,
                    savedSID: savedSID,
                    savedKey: savedKey,
                    savedToken1: savedToken1,
                    savedClientID: savedClientID,
                    savedTs: savedTs,
                    savedAttempt: savedAttempt
                )
                if attemptCancelled() { return } // a late probe answer after a Disconnect: no captcha, no error, no retry
                switch result {
                case .ok(let addr, let user, let pass, let addrs):
                    // VK's own address. The TURN override (a list since 2026-10-19)
                    // is the extension's pool's business: applied when the credential
                    // is handed out, to this seed, to cached ones and to every mint
                    // alike (issue #102: the app-side rewrite never reached a cache).
                    seededTURN = (addr, user, pass)
                    seedAddresses = addrs
                    SharedLogger.shared.log("[AppDebug] pre-bootstrap: TURN creds acquired (addr=\(addr))")
                    break probeLoop
                case .captcha(let url, let sid, let ts, let captchaAttempt, let token1, let clientID, let isRateLimit):
                    if isRateLimit {
                        errorMessage = "VK временно ограничивает запросы, попробуйте через минуту"
                        SharedLogger.shared.log("[AppDebug] pre-bootstrap: rate limit — aborting")
                        return
                    }
                    SharedLogger.shared.log("[AppDebug] pre-bootstrap: captcha required (sid=\(sid), client_id=\(clientID)), showing WebView")
                    let webViewResult = await awaitPreBootstrapCaptcha(url: url)
                    if attemptCancelled() { return } // the captcha closed after a Disconnect: no retry
                    switch webViewResult {
                    case .solved(let solvedKey):
                        SharedLogger.shared.log("[AppDebug] pre-bootstrap: user solved captcha (\(solvedKey.count) chars), retrying probe")
                        savedSID = sid
                        savedKey = solvedKey
                        savedToken1 = token1
                        savedClientID = clientID
                        savedTs = ts
                        savedAttempt = captchaAttempt
                    case .refresh:
                        // VK rate-limited the current session (state:limit
                        // in WebView). Drop saved state — next probe gets
                        // a brand-new VK session via wgProbeVKCreds and
                        // hopefully a non-ERROR_LIMIT captcha.
                        //
                        // Wait 10s before the next probe. The old build's
                        // mid-session auto-refresh used the same cadence and
                        // it eventually got VK to return a non-rate-limited
                        // captcha; spamming probes back-to-back keeps the
                        // rate-limit window active and VK keeps returning
                        // ERROR_LIMIT every time.
                        SharedLogger.shared.log("[AppDebug] pre-bootstrap: re-probing with fresh session after state:limit (waiting 10s for VK rate-limit to ease)")
                        savedSID = ""
                        savedKey = ""
                        savedToken1 = ""
                        savedClientID = ""
                        savedTs = 0
                        savedAttempt = 0
                        try? await Task.sleep(nanoseconds: 10_000_000_000)
                        if attemptCancelled() { return } // `try?` swallows the cancel — the loop must not go on
                    case .dismissed:
                        SharedLogger.shared.log("[AppDebug] pre-bootstrap: user dismissed captcha — aborting")
                        return
                    }
                case .cookieRejected(let msg):
                    // Not expected on the anonymous path; treat as a hard error.
                    SharedLogger.shared.log("[AppDebug] pre-bootstrap: unexpected cookieRejected: \(msg)")
                    errorMessage = "Не удалось подключиться: \(msg)"
                    return
                case .callUnavailable(let code, let msg):
                    SharedLogger.shared.log("[AppDebug] pre-bootstrap: call unavailable (code=\(code)): \(msg)")
                    errorMessage = "VK returns error: \(msg)"
                    return
                case .error(let msg, let logged):
                    SharedLogger.shared.log("[AppDebug] pre-bootstrap: error: \(logged)")
                    errorMessage = "Не удалось подключиться: \(msg)"
                    return
                }
            }
            } // end anonymous path (`else` of `if config.useCookieAuth`)

            guard let seeded = seededTURN else {
                SharedLogger.shared.log("[AppDebug] pre-bootstrap: exhausted 5 attempts without success")
                errorMessage = "Не удалось получить креды после 5 попыток captcha"
                return
            }

            if attemptCancelled() { return }
            try await applyConfigurationAndStart(config: config,
                                                 vkHostIPs: vkHostIPs,
                                                 seededTURN: seeded,
                                                 seedAddresses: seedAddresses)
        } catch is CancellationError {
            // Disconnect cancelled the attempt before the tunnel started (the
            // settle sleep or checkCancellation threw): the notice, no error.
            attemptCancelled()
        } catch {
            if attemptCancelled() { return } // a cancelled attempt's other failure is not news
            errorMessage = Self.connectFailure(error)
        }
    }

    /// Drop the on-disk cred cache when the VK auth mode changed since the last
    /// connect, and record the mode this connect runs in.
    ///
    /// Must run BEFORE anything reads `CredCache` — that is the whole point, and
    /// the reason it is a separate method rather than part of
    /// `applyConfigurationAndStart`. Both entry points read the cache: connect()
    /// seeds slot 0 from it before the probe, and the Live Activity switch seeds
    /// from it too.
    ///
    /// The trigger is NOT "this action changed the mode" — a server switch never
    /// can, VKAuth being global. It is "the mode of THIS connect differs from the
    /// last one", which a switch absolutely can hit: toggle VKAuth in Settings
    /// while the tunnel is up, then switch profiles from the island, and that
    /// switch is the first connect under the new mode. Skipping it would reuse a
    /// burner cred in anonymous mode, which DEANONYMISES the burner (the okcdn
    /// user-id is the account).
    ///
    /// 🚨 Returns the reason this connect must NOT proceed, or nil. The marker
    /// moves to the new mode only when the reset succeeded (`AuthModeCacheGuard`):
    /// a swallowed failure used to connect on the old mode's cache AND mark the
    /// mode as changed, so the next attempt skipped the clear altogether.
    func clearCredCacheIfAuthModeChanged(config: TunnelConfig) -> String? {
        let curAuthMode = config.useCookieAuth ? "cookie" : "anon"
        let last = UserDefaults.standard.string(forKey: "lastConnectAuthMode")
        let decision = AuthModeCacheGuard.run(last: last, current: curAuthMode) {
            SharedLogger.shared.log("[AppDebug] auth mode changed (\(last ?? "?") → \(curAuthMode)) — clearing cred cache")
            try BackupManager.resetTurnCache()
        }
        if let marker = decision.marker {
            UserDefaults.standard.set(marker, forKey: "lastConnectAuthMode")
        }
        if case .blocked(let reason) = decision.outcome {
            SharedLogger.shared.log("[AppDebug] auth mode changed but a cred cache SURVIVED the reset — not connecting; the mode marker stays \"\(last ?? "?")\" so the next attempt clears again")
            return reason
        }
        return nil
    }

    /// Block until the tunnel has settled into a terminal state.
    ///
    /// Called from INSIDE a Live Activity intent's perform(): once perform()
    /// returns the app is suspended and would never observe the transition, so a
    /// stop that was merely *requested* leaves the card frozen on
    /// "Disconnecting". A disconnect takes ~1.75s (build 59) against a measured
    /// ~28s perform() budget.
    func awaitTerminal(timeout: TimeInterval = 15) async {
        let deadline = Date().addingTimeInterval(timeout)
        while status != .disconnected && status != .invalid && Date() < deadline {
            try? await Task.sleep(nanoseconds: 200_000_000)
        }
    }

    /// Fetch ONE fresh TURN cred for the Live Activity switch, without any UI.
    ///
    /// This restores the half of `connect()` the split had dropped, and it has
    /// to be here: the switch path used to pass `seededTURN: nil` whenever the
    /// on-disk cache had nothing usable, on the assumption that the extension
    /// would fetch its own. It will not. The credpool's cold-start cap counts
    /// slots that merely sit in their VK per-relay cooldown as "usable", so a
    /// pool of three cooling creds satisfies a cold-start target of three and it
    /// parks instead of fetching — bootstrap then retries until a cooldown
    /// expires, minutes later. Device log 29.07 vpn.13:
    ///   `cold-start cap (3 usable+inflight >= 3 target) — parking to share`
    /// The app's Connect button never hits this because it always probes first;
    /// this makes the switch behave the same way.
    ///
    /// NON-INTERACTIVE by construction: one attempt, and anything that would
    /// need a human (captcha) says so — `.captcha` — rather than trying to show
    /// a WebView that a background intent cannot present anyway; whether that
    /// start goes ahead unseeded is UnseededStartPolicy's call (csqtt: no, the
    /// captcha is terminal there; native: yes, as before). Usually the free
    /// path answers in ~3s (vpn.11: 16:44:34.9 → 16:44:37.4).
    enum UIlessProbe {
        case seed(address: String, username: String, password: String, addresses: [String])
        case captcha
        case failed
    }

    private func probeFreshCredWithoutUI(config: TunnelConfig, vkHostIPs: [String: [String]]) async -> UIlessProbe {
        let linkID = CallListRules.probeLinkID(config.vkLink)

        if config.useCookieAuth {
            guard let cookieHeader = VKCookieStore.validCookieHeader() else {
                SharedLogger.shared.log("[AppDebug] live-activity: no valid VK cookie — starting unseeded")
                return .failed
            }
            let linksJSON = (try? String(data: JSONSerialization.data(withJSONObject: config.cookieLinks),
                                         encoding: .utf8)) ?? "[]"
            cookieHeader.withCString { cptr in
                linksJSON.withCString { lptr in wgSetVKCookieAuth(1, cptr, lptr) }
            }
        } else {
            // Same guard connect() uses: make sure a stale cookie-mode setting
            // can't gate the anonymous probe.
            wgSetVKCookieAuth(0, "", "[]")
        }

        switch await probeVKCreds(linkID: linkID, vkHostIPsJSON: Self.hostIPsJSON(vkHostIPs)) {
        case .ok(let addr, let user, let pass, let addrs):
            // VK's own address; the TURN override is applied by the pool at hand-out.
            SharedLogger.shared.log("[AppDebug] live-activity: fresh TURN cred acquired (addr=\(addr))")
            return .seed(address: addr, username: user, password: pass, addresses: addrs)
        case .captcha:
            SharedLogger.shared.log("[AppDebug] live-activity: captcha required — cannot solve from a background intent")
            return .captcha
        default:
            SharedLogger.shared.log("[AppDebug] live-activity: cred probe failed — starting unseeded")
            return .failed
        }
    }

    /// Wait, bounded, for the tunnel to actually come up.
    ///
    /// Without this the card is left saying "Connecting…" indefinitely: the app
    /// is suspended the moment perform() returns, NEVPNStatusDidChange only
    /// reaches a RUNNING app, and nothing else may update a Live Activity. The
    /// device log (29.07 vpn.9) showed exactly that — tunnel up at 15:44:10,
    /// card still "Connecting" minutes later.
    ///
    /// It fits comfortably: that switch took 5.6s end to end against a measured
    /// ~28s perform() budget. 15s is the cap, leaving margin for the intent to
    /// publish the final state afterwards; a connect slower than that keeps the
    /// honest "Connecting…", which staleDate will eventually qualify.
    func awaitConnected(timeout: TimeInterval = 12) async {
        let deadline = Date().addingTimeInterval(timeout)
        while status != .connected && Date() < deadline {
            try? await Task.sleep(nanoseconds: 250_000_000)
        }
    }

    /// Switch the active server and reconnect — the action behind the Live
    /// Activity's server picker (GitHub #64 stage 2). The app has no equivalent
    /// single action: in Settings you change the active profile and the running
    /// tunnel keeps going on the old one until you Disconnect/Connect by hand.
    ///
    /// Order matters, and it is the opposite of the obvious one:
    ///  1. STOP first. Writing providerConfiguration while a session is live is
    ///     undefined territory, and activating the profile first would make
    ///     syncLiveActivity publish the NEW name while the OLD tunnel still
    ///     carries traffic — the card would assert something untrue.
    ///  2. Only then activate + reconfigure, with nothing running to disturb.
    ///  3. Start and return WITHOUT waiting: bootstrap can take up to 120s, far
    ///     past the intent budget, and the extension does it under the system's
    ///     watch anyway.
    /// Why a reconnect is happening. 🚨 The log line used to say
    /// `live-activity: switch` unconditionally — true for the picker and FALSE
    /// for the routing repair, which can be triggered from the Advanced switch
    /// with no card involved at all. A log that names the wrong cause is worse
    /// than one that names none: it sends the next reader to the wrong feature.
    enum ReconnectReason: String {
        case userPickedServer = "server picked on the Live Activity"
        case directRepair = "repairing an unconfirmed routing change"
    }

    /// What the switch did — the DIRECT repair reads it to say the truth about
    /// the tunnel (a refused start is not a rebuilt tunnel).
    enum SwitchOutcome: Equatable {
        case started
        case refusedUnseeded(reason: String)
        /// The auth mode changed and a cred cache of the old mode survived the reset.
        case refusedUncleared(reason: String)
        case failed
    }

    @discardableResult
    func switchAndReconnect(to serverId: UUID, because reason: ReconnectReason) async -> SwitchOutcome {
        guard let server = ServerStore.shared.servers.first(where: { $0.id == serverId }) else { return .failed }
        // Same reason as connect(): this is where the attempt begins, and it runs
        // for a while before any status transition.
        noticeMessage = nil
        disconnectGate.attemptBegan()
        attemptStartedTunnel = false
        // An attempt that never reaches iOS — a refused unseeded start, a failed
        // apply — leaves no mark on the gate (400), whichever way it returns.
        defer { if !attemptStartedTunnel { disconnectGate.attemptAbandoned() } }
        SharedLogger.shared.log("[AppDebug] reconnect → \"\(server.serverName)\" "
            + "[\(server.modeLabel)] — \(reason.rawValue)")
        // 🚨 HOLD THE CARD FIRST. This passes through `.disconnected`, on which
        // the controller ends the Live Activity — and ending it while the app is
        // in the background is UNRECOVERABLE. It is done here rather than at each
        // call site because one call site did not do it: the DIRECT repair,
        // which reconnects precisely when a card is on screen showing routing.
        if #available(iOS 16.2, *) {
            LiveActivityController.shared.holdThroughReconnect()
        }

        if status != .disconnected && status != .invalid {
            stopTunnelInternally() // the OLD session's stop is the app's own, not the user's cancel of the new start
            await awaitTerminal()
        }

        ServerStore.shared.activate(serverId)
        let config = TunnelConfig.make(for: server)
        // 🚨 A cache that SURVIVED the reset refuses the switch: the tunnel is
        // stopped by now and stays so, the reason in the app — as 404's refusal.
        if let blocked = clearCredCacheIfAuthModeChanged(config: config) {
            errorMessage = blocked
            if #available(iOS 16.2, *) {
                await LiveActivityController.shared.releaseHold()
            }
            return .refusedUncleared(reason: blocked)
        }
        // The names the probe below and then the extension dial by — the same
        // pre-resolution the Connect button makes (preResolveHosts), which this
        // path went without: its probe was handed no addresses and its start
        // none either, so every request for credentials of such a tunnel
        // depended on a resolver. Behind the stop for the probe's own reason:
        // with the old tunnel up the names would be asked through it. Bounded,
        // because this may be a Live Activity intent, whose time is counted, and
        // with a cached credential nothing else here waits for the network.
        let vkHostIPs = await preResolveHosts(config: config, within: Self.uiLessPreResolveBudget)
        // A cached cred is free; otherwise go and get one, exactly as the
        // Connect button does — see probeFreshCredWithoutUI for why the
        // extension cannot be left to do it. The probe runs AFTER the stop on
        // purpose: the app's own sockets are captured by the tunnel, and a
        // probe through it would show VK the server's address, not ours.
        var seed = CredCache.loadValidCred(useCookieAuth: config.useCookieAuth, relayLegTCP: !config.useUDP, csqtt: config.useCsqtt)
        var seedAddresses: [String] = []  // a fresh probe's relay list; a cached seed has its twin on disk
        var probe: UnseededStartPolicy.Probe = seed == nil ? .failed : .seeded
        if seed == nil {
            switch await probeFreshCredWithoutUI(config: config, vkHostIPs: vkHostIPs) {
            case .seed(let address, let username, let password, let addresses):
                seed = (address, username, password)
                seedAddresses = addresses
                probe = .seeded
            case .captcha:
                probe = .captcha
            case .failed:
                probe = .failed
            }
        }
        // 🚨 A csqtt start the probe already knows will meet a captcha is not
        // started: the captcha is terminal inside csqtt's extension, so the
        // start would only die a few seconds later with "csqtt cannot show it
        // here". The tunnel is stopped by now and stays so; the app says why
        // and waits for Connect, whose probe shows the captcha. Native goes on
        // unseeded as before (§168's decisions).
        let entry: UnseededStartPolicy.Entry = reason == .directRepair
            ? .directRepair : .pickerSwitch(serverName: server.serverName)
        if case .stopAndWait(let why) = UnseededStartPolicy.decide(
            transport: config.useCsqtt ? .csqtt : .native, entry: entry, probe: probe) {
            SharedLogger.shared.log("[AppDebug] live-activity: csqtt start without a seed refused — the probe met a captcha; the tunnel stays stopped, the user presses Connect")
            errorMessage = why
            if #available(iOS 16.2, *) {
                await LiveActivityController.shared.releaseHold()
            }
            return .refusedUnseeded(reason: why)
        }
        do {
            try await applyConfigurationAndStart(config: config, vkHostIPs: vkHostIPs, seededTURN: seed, seedAddresses: seedAddresses)
            // Stay alive long enough to SEE it come up, so the card can be told.
            await awaitConnected()
            return .started
        } catch {
            // Reaches saveToPreferences() through applyConfigurationAndStart just
            // as connect() does, so on an unentitled build it produced the same
            // bare "permission denied". Found by the harness check that the
            // diagnosis has no un-wired call site left.
            errorMessage = Self.connectFailure(error)
            SharedLogger.shared.log("[AppDebug] live-activity: switch failed — \(error.localizedDescription)")
            return .failed
        }
    }

    /// Everything from "we already know what to connect with" onward: build the
    /// WireGuard + proxy configuration, write it into the VPN profile, and start
    /// the tunnel. No network of its own, no captcha, no cred fetch — it
    /// completes in well under a second.
    ///
    /// Split out of `connect()` for the Live Activity's switch-server intent
    /// (GitHub #64 stage 2), which must NOT run the pre-bootstrap probe:
    ///  - the probe runs in THIS process, and an intent's process is suspended
    ///    the moment perform() returns. Measured on iOS 26.3: a detached task
    ///    gets ZERO further execution, so an in-flight cred fetch would just die;
    ///  - its captcha half needs a WebView, which a background intent can show no
    ///    more than the extension can.
    /// The extension fetches creds itself during bootstrap, and that is run by
    /// the system, so it survives our suspension.
    ///
    /// `seededTURN` is optional here: pass a cached cred when one is at hand (it
    /// seeds credPool slot 0 and saves a VK round-trip) or nil to let the
    /// extension fetch. `vkHostIPs` is what the extension's requests for
    /// credentials are dialled by (a host it lacks goes to the resolver by name)
    /// — 🚨 with NO default: every way a start begins hands over what
    /// preResolveHosts gave it, and a caller that has nothing says so in its
    /// own text. The extension replaces its map with this one, an empty one
    /// included.
    func applyConfigurationAndStart(
        config: TunnelConfig,
        vkHostIPs: [String: [String]],
        seededTURN: (address: String, username: String, password: String)? = nil,
        seedAddresses: [String] = []
    ) async throws {
        let manager = try await getOrCreateManager()
        let wgConfig = try buildUAPIConfig(config: config)

            // Build proxy config JSON, seeding credPool slot 0 with the
            // pre-fetched TURN creds.
            if config.effectiveNumConnections != config.numConnections {
                SharedLogger.shared.log("[AppDebug] cookie mode: Connections \(config.numConnections) → \(config.effectiveNumConnections) (\(config.cookieLinks.count) call link(s) × 20)")
            }
            let proxyConfig = buildProxyConfig(config: config, vkHostIPs: vkHostIPs, seededTURN: seededTURN, seedAddresses: seedAddresses)

            // Pick serverAddress. iOS always excludes serverAddress from the
            // tunnel per Apple's documented rule. We set it to the TURN IP we
            // allocate against, by historical convention.
            //
            // CORRECTION 2026-06-08: this used to claim serverAddress MUST
            // match the relay or conns "recursive-route → 0.5 Mbps".
            // EMPIRICALLY FALSE (08.06.2026/vpn.change.address.log): conns on a
            // relay != serverAddress carry full speed idle + speedtest — the
            // extension's own TURN sockets never traverse its own tunnel, so
            // serverAddress's per-IP exemption is NOT load-bearing for the data
            // path. The "155→90 → 0.5 Mbps" anecdote below was almost certainly
            // a DEAD old relay, not recursion. We keep the priority order
            // (harmless) but a mismatch does not break anything. See proxy.go
            // resolveTURNAddr + evaluated_alternatives_turn_endpoint_rotation.md.
            //
            // Priority order:
            //   1. The TURN IP from pre-bootstrap (seeded.address) — what
            //      conn 0 allocates against.
            //   2. The cached TURN IP from a previous session — used only if
            //      pre-bootstrap somehow didn't run (defensive; normally we
            //      always have seeded.address here).
            //   3. The VPS peerAddress as last-resort fallback.
            let shared = UserDefaults(suiteName: "group.com.vkturnproxy.app")
            let savedTurnIP = shared?.string(forKey: "lastTurnServerIP") ?? ""
            // Parse host from seeded.address ("host:port" format).
            let seededHost: String = {
                guard let s = seededTURN else { return "" }
                let parts = s.address.split(separator: ":", maxSplits: 1).map(String.init)
                return parts.first ?? ""
            }()
            let serverAddress: String
            if !seededHost.isEmpty {
                serverAddress = seededHost
                SharedLogger.shared.log("[AppDebug] TunnelManager.connect: using freshly-fetched TURN IP \(seededHost) as serverAddress")
                // Update the cache so future fallbacks are also fresh.
                if seededHost != savedTurnIP {
                    shared?.set(seededHost, forKey: "lastTurnServerIP")
                }
            } else if !savedTurnIP.isEmpty {
                serverAddress = savedTurnIP
                SharedLogger.shared.log("[AppDebug] TunnelManager.connect: using cached TURN IP \(savedTurnIP) as serverAddress (no seeded address)")
            } else {
                serverAddress = config.peerAddress
                SharedLogger.shared.log("[AppDebug] TunnelManager.connect: no TURN IP available, using peerAddress \(config.peerAddress) as serverAddress")
            }

            // Set provider configuration
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = "com.vkturnproxy.app.tunnel"
            proto.serverAddress = serverAddress
            proto.providerConfiguration = [
                "wg_config": wgConfig,
                // WHICH profile this session is running. The extension ignores
                // both keys; they exist so that an app relaunched over a live
                // tunnel can say what it is connected TO instead of naming
                // whatever happens to be selected. → SessionServer.swift.
                "server_id": config.serverID?.uuidString ?? "",
                "server_name": config.serverName,
                "proxy_config": proxyConfig,
                "tunnel_address": config.tunnelAddress,
                "dns_servers": config.dnsServers,
                "mtu": config.mtu,
                // Whether the number above was chosen by the user — see
                // TunnelConfig.mtuExplicit for what it decides.
                "mtu_explicit": config.mtuExplicit,
                // WRAP-A: tells the extension to fetch the GETCONF-minted WG
                // config (wgWaitWrapAProvision) and override wg_config +
                // address/dns/mtu after bootstrap, since the user entered none.
                "use_wrap_a": config.useWrapA,
                // csqtt: tells the extension to start pkg/csqtt (csqttStart)
                // instead of the WireGuard bootstrap and to take the tunnel
                // address/DNS from the server's TUNCONF (csqttProvision).
                "use_csqtt": config.useCsqtt,
                // VKAuth: tells the extension to read the logged-in cookie from
                // the shared Keychain and push it via wgSetVKCookieAuth before
                // bootstrap (the cookie itself is NOT in this config).
                "use_cookie_auth": config.useCookieAuth,
                // VKAuth call links (cookie mode): the pool spreads conns across
                // each call's 2 TURN relays. Not a secret — just call link IDs.
                "vk_cookie_links": config.cookieLinks
            ]

            // Full-tunnel mode (Step 4 of the APNs-through-tunnel refactor).
            // includeAllNetworks=true is the ONLY documented mechanism that
            // pulls APNs (Apple Push Notification Service) traffic into the
            // VPN on iOS — which is the goal of this whole refactor: pushes
            // keep arriving when the device is on Wi-Fi going through the
            // tunnel.
            //
            // Trade-offs we accept:
            //  - excludedRoutes become inert (Apple ignores them). So the
            //    only always-excluded destinations are: serverAddress
            //    (set to the TURN relay IP above, see Step 3), Apple's
            //    built-in always-excluded list (DHCP, captive networks,
            //    cellular-services-direct…), and — iOS 16.4+ — whatever
            //    we gate with the flags below.
            //  - excludeLocalNetworks=true keeps LAN reachable even with
            //    the full tunnel up (printers, AirPlay, etc.).
            //  - excludeAPNs=false / excludeCellularServices=false
            //    (both iOS 16.4+) override Apple's default where these
            //    system-service categories bypass the tunnel — we want
            //    them IN the tunnel so the user on Wi-Fi keeps receiving
            //    pushes via our VPS.
            //
            // Saving a profile whose includeAllNetworks changed re-prompts
            // iOS for VPN permission on the next connect. This is a
            // one-time UX cost for existing users.
            proto.includeAllNetworks = true
            proto.excludeLocalNetworks = true
            if #available(iOS 16.4, *) {
                proto.excludeAPNs = false
                proto.excludeCellularServices = false
            }

            let apply = { (m: NETunnelProviderManager) in
                m.protocolConfiguration = proto
                m.localizedDescription = "VK TURN Proxy"
                m.isEnabled = true
            }
            apply(manager)

            try await Self.saveReloadingIfStale(manager, reapply: apply)

            // NECP settle delay before startVPNTunnel.
            //
            // Empirically observed (vpn YESGLITCH 2026-04-30 17:32:48):
            // saveToPreferences() with includeAllNetworks=true triggers iOS
            // NECP rule rebuild that briefly nulls all primary interfaces
            // (en0, pdp_ip0) for ~370 ms. If startVPNTunnel() races into
            // PreparingNetwork during that window, iOS aborts the session
            // with stop reason 4 (NEUnrecoverableNetworkChange / "No
            // network available"). The first extension instance dies, iOS
            // auto-relaunches a second one ~800 ms later — visible as the
            // cosmetic "preparing → connecting → connected → disconnecting
            // → disconnected → connected" UI glitch.
            //
            // 700 ms covers the empirical 370 ms blackout with margin and
            // is unnoticeable on top of the multi-second pre-bootstrap
            // captcha flow that already runs before connect().
            //
            // TEMP for diagnostics — do not commit until verified across
            // a handful of connect/disconnect cycles.
            try await Task.sleep(nanoseconds: 700_000_000)

            // 🚨 RECORDED HERE, in the one place that starts a tunnel, and not
            // at the two call sites: `connect()` and `switchAndReconnect()` both
            // arrive here, and a guard each caller must remember is one the next
            // caller forgets (build 328's lesson, in the same file).
            // ⚖️ If the start below throws, this is left set — harmless, because
            // every reader gates it on a LIVE status, which a failed start never
            // reaches.
            if let id = config.serverID {
                sessionServer = NamedServer(id: id, name: config.serverName)
            }
            // The last moment a Disconnect during pre-bootstrap can still
            // prevent the start: past this line the stop goes to iOS and the
            // start's completion names it (DisconnectReason).
            try Task.checkCancellation()
            try manager.connection.startVPNTunnel()
            attemptStartedTunnel = true
    }

    /// The app's OWN stop — a server switch tearing down the old session, the
    /// VKAuth self-stop: never the user's cancel of a start, so no intent is
    /// recorded (the switch used to go through disconnect(), and since 399 the
    /// old session's death would have read "cancelled by the user").
    private func stopTunnelInternally() {
        SharedLogger.shared.log("[AppDebug] TunnelManager: stopping the tunnel internally (not the user's cancel)")
        manager?.connection.stopVPNTunnel()
    }

    func disconnect() {
        // An attempt still in pre-bootstrap has not reached iOS: cancel the
        // task (its body publishes the notice as it unwinds) — AND still record
        // the intent and issue the stop below, for the window where
        // startVPNTunnel() already went out and iOS has not reported
        // .connecting yet; a stop on a connection that never started is a no-op.
        if preBootstrapInProgress, let attempt = connectAttempt {
            SharedLogger.shared.log("[AppDebug] TunnelManager.disconnect: cancelling the attempt in pre-bootstrap")
            attempt.cancel()
        }
        // The user's intent, recorded BEFORE the stop: a stop during the start
        // completes that start with the provider's stop error, which iOS then
        // reports as the last disconnect error — and only this record lets the
        // observer read it as the user's own Disconnect, not a death.
        disconnectGate.stopRequestedByUser()
        manager?.connection.stopVPNTunnel()
    }

    /// Ask the extension to hit the VK API again and return a fresh
    /// captcha redirect_uri. Used by the "Attempt limit reached" auto-
    /// refresh loop to rotate the captcha session and by the initial
    /// captcha-detected path to avoid showing a stale URL after the app
    /// spent time in the background.
    ///
    /// Previously this also asked the extension to "suspend DNS" —
    /// remove the tunnel default route so the WebView could reach VK via
    /// the physical interface. In full-tunnel mode (includeAllNetworks=
    /// true, Step 4), excludedRoutes are ignored and there is no default
    /// route to remove: the WebView traffic either goes through the
    /// tunnel (when it's alive — poolCreds keeps at least one conn up)
    /// or is dropped (all conns dead — recoverable only via
    /// Disconnect+Connect). So we just refresh the URL.
    func refreshCaptchaURL() {
        guard let session = manager?.connection as? NETunnelProviderSession else { return }
        guard let msg = "refresh_captcha_url".data(using: .utf8) else { return }
        do {
            try session.sendProviderMessage(msg) { [weak self] responseData in
                guard let self = self,
                      let data = responseData,
                      let freshURL = String(data: data, encoding: .utf8),
                      !freshURL.isEmpty else { return }
                DispatchQueue.main.async {
                    self.captchaImageURL = freshURL
                }
            }
        } catch {}
    }

    /// Push the "1 s memstats ticks" switch to a RUNNING extension, so turning
    /// it on does not require a reconnect.
    ///
    /// 🚨 That is the whole reason this exists rather than relying on the same
    /// value in proxyConfig: the case worth supporting is deciding mid-session
    /// that the next few minutes deserve 1 s resolution, and reconnecting to
    /// apply it would re-ramp 30 connections over ~107 s — measuring the ramp
    /// instead of the thing. proxyConfig still carries it, for the next connect.
    ///
    /// No-op when the tunnel is not up; the value is read from UserDefaults at
    /// the next start, so nothing is lost.
    func applyMemstatsFastTicks() {
        let on = UserDefaults.standard.bool(forKey: "memstatsFastTicks")
        guard let session = manager?.connection as? NETunnelProviderSession,
              let msg = "set_memstats_fast:\(on ? 1 : 0)".data(using: .utf8) else { return }
        try? session.sendProviderMessage(msg) { _ in }
    }

    /// Push the inner traffic line's switch (Settings › Advanced) to a RUNNING
    /// extension, as the switch above is. proxyConfig carries it for the next
    /// connect; a tunnel that is not up reads it from UserDefaults at its start.
    func applyInnerTrafficLog() {
        let on = UserDefaults.standard.bool(forKey: "innerTrafficLog")
        guard let session = manager?.connection as? NETunnelProviderSession,
              let msg = "set_inner_traffic:\(on ? 1 : 0)".data(using: .utf8) else { return }
        try? session.sendProviderMessage(msg) { _ in }
    }

    /// Push the uplink pacer's setting to a RUNNING extension — same reasoning as
    /// the switch above: the alternative is charging a reconnect for a toggle.
    ///
    /// 🚨 `UserDefaults.standard`, because that is what `currentConfig()` reads and
    /// what `@AppStorage` writes. Reading a different store here would give a
    /// switch that shows one thing while the tunnel does another — the split-brain
    /// shape of the re-signed-IPA App Group defect (#59), where
    /// `UserDefaults(suiteName:)` does not return nil, it just answers wrongly.
    ///
    /// 🚨 AND IT MUST NOT BE FIRE-AND-FORGET, WHICH IS WHAT IT WAS FIRST WRITTEN AS.
    /// `try? session.sendProviderMessage(msg) { _ in }` swallows BOTH the send
    /// error and the extension's own `"bad"` reply. Flip the switch while the
    /// tunnel is `.connecting`, or before `manager` has finished loading, or
    /// through a momentary IPC failure, and: the message is dropped, the config
    /// for the RUNNING session still holds the old value, nothing re-syncs at
    /// `.connected` — and the UI shows the new state. The tunnel then keeps the
    /// old shaping until the next reconnect, which reads as *"it works,
    /// sometimes"*. *(User-caught, 2026-08-17.)*
    ///
    /// ⇒ Deliver only when the session is actually up, believe only an explicit
    /// `ok`, and otherwise mark the sync PENDING so the `.connected` transition
    /// re-sends it. Every outcome is logged, because the failure this replaces was
    /// invisible.
    ///
    /// ⚠️ Its sibling `applyMemstatsFastTicks` is deliberately left fire-and-forget:
    /// losing it costs log resolution, not traffic shaping.
    /// 🚨 AND A RETRY THAT ONLY RUNS ON A FUTURE TRANSITION IS NOT A RETRY.
    /// Hanging the re-send off `.connected` alone loses it in two ordinary
    /// situations, both user-caught:
    ///
    ///   - **cold attach to a tunnel that is already up.** `NEVPNStatusDidChange`
    ///     fires on future transitions only, so the initial `.connected` never
    ///     runs the branch — the same trap this file already documents for
    ///     `connectedAt` and the stats poll. It bites hardest right after the
    ///     production reset: UserDefaults says OFF while a tunnel started by a
    ///     diagnostic build is still pacing at 247, and nothing reconciles them.
    ///   - **a failure while the status stays `.connected`.** There is no next
    ///     transition to wait for, so the pending flag would sit there forever.
    ///
    /// ⇒ the setting is RE-ASSERTED at attach, `flushPendingUplinkPace()` is
    /// called from both the initial-connected block and the notification, and a
    /// bounded timer retries while the tunnel stays up.
    private var paceSync = UplinkPaceSync()
    private var paceRetryScheduled = false

    /// Reads DIRECT's state back out of the VPN profile. Cheap, and the only
    /// place `directMode` is ever assigned outside a change we made ourselves.
    func refreshDirectMode() {
        guard let proto = manager?.protocolConfiguration else { return }
        var enforced = false
        if #available(iOS 14.2, *) { enforced = proto.enforceRoutes }
        adoptDirectMode(!proto.includeAllNetworks && enforced)
    }

    /// The ONE place `directMode` is written, so that every surface showing it
    /// is updated by the same act that changes it.
    ///
    /// 🚨 IT IS A FUNCTION BECAUSE THE ASYMMETRY BIT. `directMode` is
    /// `@Published`, so the SwiftUI switch in Advanced follows any assignment for
    /// free — while the Live Activity is a separate process that only learns
    /// through an explicit push. A correction written straight into the property
    /// therefore fixed the switch and left the CARD wrong, and only when the
    /// change had come from the card did anything push afterwards. Two surfaces,
    /// one of them updating itself, is exactly how a write gets forgotten.
    ///
    /// ⚖️ The push is not awaited here: this runs either in the foreground (the
    /// Advanced switch) or from KVO. The Live Activity's own handler awaits its
    /// publish separately, because that path is the one that ends in suspension.
    private func adoptDirectMode(_ value: Bool) {
        guard directMode != value else { return }
        directMode = value
        if #available(iOS 16.2, *) {
            LiveActivityController.shared.refreshNow()
        }
    }

    /// DIRECT mode (issue #72): route traffic around the tunnel WITHOUT tearing
    /// it down, so the 30 VK connections — the expensive part — survive.
    ///
    /// ✅ MEASURED ON DEVICE, 2026-08-17 (`17.08/direct.txt`), before this was a
    /// feature: the TUN descriptor Go holds is unchanged across seven applies
    /// (fd 5 → 5), the pool never rebuilds (`sock=30` throughout, zero new TURN
    /// allocations), the session stays `.connected`, and the TUN goes from
    /// 1176 pkt/s to **1 pkt/s** — WireGuard keepalives only — and back. The
    /// cost is one `setTunnelNetworkSettings` of ~420 ms, which the user sees
    /// as at most one lost ping.
    ///
    /// 🚨 WHY IT HAS TO TOUCH THE PROFILE. `enforceRoutes` is what makes
    /// `includedRoutes` binding, and Apple states it is IGNORED while
    /// `includeAllNetworks` is true — they are mutually exclusive. Routes alone
    /// cannot do this in the mode we ship, so DIRECT is
    /// `IAN=false + enforceRoutes=true` plus an empty route table.
    ///
    /// ⚠️ AND IT TURNS THE KILL SWITCH OFF WHILE IT IS ON. `includeAllNetworks`
    /// is what guarantees nothing leaks if the tunnel drops; in DIRECT that
    /// guarantee is exactly what the user is asking to suspend. The footer says
    /// so, because a switch that silently removes a protection is worse than no
    /// switch.
    ///
    /// 🚨 WHY IT HAS TO BE THE PROFILE, after a wrong turn of mine.
    /// `enforceRoutes` is the property that makes `includedRoutes` /
    /// `excludedRoutes` binding, and Apple states it is **ignored while
    /// `includeAllNetworks` is true** — the two are mutually exclusive. So
    /// routes alone cannot deliver DIRECT in the mode this app ships (IAN is
    /// what carries APNs through the tunnel), and the toggle necessarily
    /// changes the profile: `IAN=false + enforceRoutes=true` on the way in.
    ///
    /// 🚨 EXPECT A BRIEF NETWORK BLACKOUT, AND IT IS OUR OWN MEASUREMENT, not a
    /// guess: this file already records that `saveToPreferences()` with a
    /// changed `includeAllNetworks` "triggers iOS NECP rule rebuild that
    /// briefly nulls all primary interfaces (en0, pdp_ip0) for ~370 ms"
    /// (2026-04-30). Apple's own forum thread 731793 describes the same thing
    /// as a bug they fixed on newer systems — that it is *survivable* is
    /// exactly what this run is for. The status is sampled afterwards so a
    /// tunnel that dies quietly cannot look like a success.
    ///
    /// ⚠️ Changing IAN also re-prompts iOS for VPN permission on the NEXT
    /// connect (recorded above, where the profile is built).
    /// Where a routing change was asked for.
    ///
    /// 🚨 It is in the LOG, not just for tidiness. Both surfaces reach this one
    /// function and wrote identical lines, so a round trip verified from a log
    /// could not be told apart from the Advanced switch being flipped twice —
    /// and if something ever goes wrong from the CARD specifically, the log
    /// would not say the card was involved. The Live Activity path is also the
    /// riskier one: it runs while the app is in the background, on borrowed
    /// time inside perform().
    enum DirectChangeSource: String {
        case advancedSwitch = "the Advanced switch"
        case liveActivity = "the Live Activity"
        case shortcut = "Shortcuts"
    }

    /// 🚨 `from` is REQUIRED, deliberately. A defaulted parameter is a parameter
    /// call sites forget, and the whole point is that every call site says which
    /// surface it is — a compile error at each of them is the only thing that
    /// keeps that true as sites are added.
    @discardableResult
    func setDirectMode(_ direct: Bool, from source: DirectChangeSource) async -> DirectOutcome {
        func note(_ s: String) {
            SharedLogger.shared.log("[App] direct: \(s) [asked from \(source.rawValue)]")
        }

        guard let manager = self.manager else {
            note("no VPN manager loaded — ignored")
            return .noManager
        }
        guard manager.connection.status == .connected else {
            // Off a live tunnel the change would be pointless: the next connect
            // rebuilds the profile from scratch and puts IAN back.
            note("tunnel is not connected (status=\(manager.connection.status.rawValue)) — ignored")
            refreshDirectMode()
            return .notConnected
        }
        if directModeBusy {
            note("a change is already in flight — ignored")
            return .busy
        }
        directModeBusy = true
        defer { directModeBusy = false }
        // A new attempt supersedes the previous verdict. It is set again below
        // unless this one is CONFIRMED — silence must never clear it.
        directModeError = nil

        let t0 = Date()
        do {
            // Load, mutate, save: a stale in-memory profile cannot be saved.
            try await manager.loadFromPreferences()
            guard let proto = manager.protocolConfiguration as? NETunnelProviderProtocol else {
                note("protocolConfiguration is not an NETunnelProviderProtocol — aborting")
                return .failed("The VPN profile could not be read.")
            }
            // 🚨 `proto` IS A CLASS, so the two assignments below mutate the very
            // object `manager.protocolConfiguration` — and `refreshDirectMode()`
            // — will read back. If the save fails, that object still carries a
            // change the system never accepted, and reading it reports the
            // FAILURE AS A SUCCESS. Keep the old pair so the mutation can be
            // undone before anything reads it. *(User-caught.)*
            let previousIAN = proto.includeAllNetworks
            var previousEnforce = false
            if #available(iOS 14.2, *) { previousEnforce = proto.enforceRoutes }

            proto.includeAllNetworks = !direct
            if #available(iOS 14.2, *) { proto.enforceRoutes = direct }
            manager.protocolConfiguration = proto
            do {
                try await manager.saveToPreferences()
            } catch {
                proto.includeAllNetworks = previousIAN
                if #available(iOS 14.2, *) { proto.enforceRoutes = previousEnforce }
                manager.protocolConfiguration = proto
                throw error
            }
            note("profile saved (\(direct ? "DIRECT" : "tunnelled")) in "
                + "\(Int(Date().timeIntervalSince(t0) * 1000)) ms")
        } catch {
            note("🚨 could not save the profile: \(error.localizedDescription)")
            // Fourth NE call site, and the one the harness could not see: its
            // check was scoped to `errorMessage =`, so a bare framework string
            // published as `directModeError` slipped past. saveToPreferences()
            // here refuses for exactly the same reasons it refuses on connect.
            directModeError = Self.failureText("Could not switch routing", error)
            // The in-memory restore above fixes the object we hold; re-reading
            // fixes anything else that moved. Only then may the switch refresh.
            try? await manager.loadFromPreferences()
            refreshDirectMode()
            return .failed(directModeError ?? "Could not switch routing.")
        }

        // 🎯 THE EXTENSION ALSO WATCHES THE PROFILE ITSELF (KVO on
        // protocolConfiguration — measured firing on device), so the routes
        // would follow even if this message were lost. That is exactly why a
        // lost REPLY must not roll the profile back: the change may well have
        // landed, and undoing it would switch the routes a second time. So the
        // message is sent, its answer is WAITED for, and when it does not come
        // the extension is ASKED what the routes actually are.
        let ack = await confirmDirectApplied(direct)
        refreshDirectMode()
        // 🚨 THE TWO DIRECTIONS ARE NOT SYMMETRIC, which is why an unconfirmed
        // result cannot simply be logged:
        //
        //   Unconfirmed ON  — worst case the traffic is still TUNNELLED. The
        //     kill switch is still on, nothing leaks, and the user merely does
        //     not get the bypass they asked for. Say so and let them retry.
        //
        //   Unconfirmed OFF — worst case the traffic is still going AROUND the
        //     tunnel while the profile has already put `includeAllNetworks`
        //     back and the switch, the Live Activity and the status all say
        //     "tunnelled". That is unprotected traffic under a UI claiming
        //     protection, and it is the one outcome this feature must never
        //     produce. *(User-caught: `.silent` still looked like success, and
        //     ON → OFF is where it is dangerous.)*
        switch ack {
        case .applied(let actual) where actual == direct:
            // The ONLY event that resolves a routing error is a confirmation.
            directModeError = nil
            note("confirmed by the extension: routes are "
                + (actual ? "DIRECT — traffic goes around the tunnel" : "tunnelled"))
            return .confirmed
        case .applied(let actual):
            note("🚨 the extension reports the routes are \(actual ? "DIRECT" : "tunnelled") "
                + "while the profile now asks for \(direct ? "DIRECT" : "tunnelled")")
            // 🚨 BELIEVE THE EXTENSION, NOT THE PROFILE. refreshDirectMode()
            // above derives the state from the saved profile — which holds what
            // was REQUESTED — so after a confirmed mismatch every surface would
            // report the change as done. On the Live Activity that is not merely
            // cosmetic: the button's label is derived from it, so a DIRECT that
            // demonstrably did NOT happen was offering "Via VPN", i.e. to undo
            // something that never occurred, while what the user needs is to try
            // DIRECT again.
            //
            // This is build 310's finding — the profile treated as the applied
            // state — arriving on a surface that did not exist then.
            //
            // Through adoptDirectMode, so the CARD is corrected too: a plain
            // assignment updates the @Published switch and leaves the other
            // process showing the value the profile asked for.
            adoptDirectMode(actual)
            await directChangeUnconfirmed(
                wanted: direct,
                message: direct
                    ? "Routing did not switch — traffic is still going through the tunnel."
                    : "Routing did not switch back — traffic was still going around the tunnel.",
                from: source)
            return .unconfirmed(directModeError ?? "Routing could not be confirmed.")
        case .silent:
            note("⚠️ the extension did not answer, twice — the state of the routes is UNKNOWN")
            await directChangeUnconfirmed(
                wanted: direct,
                message: direct
                    ? "No answer from the tunnel — routing may not have switched."
                    : "No answer from the tunnel — routing may still be bypassed.",
                from: source)
            return .unconfirmed(directModeError ?? "Routing could not be confirmed.")
        }
    }

    /// A routing change that was not confirmed. Surfaces it under the switch,
    /// and for the dangerous direction repairs it the one way that cannot
    /// itself fail to be confirmed.
    private func directChangeUnconfirmed(wanted direct: Bool,
                                        message: String,
                                        from source: DirectChangeSource) async {
        directModeError = message
        // An unconfirmed ON is safe: at worst nothing changed and the tunnel is
        // still carrying everything. Leave the retry to the user rather than
        // charging them a reconnect — which would end DIRECT anyway.
        guard !direct else { return }

        // The source belongs on THIS line above all others: it is the one that
        // reports a possible leak, and the Live Activity path is where it is
        // most likely — that repair runs on borrowed time inside perform().
        SharedLogger.shared.log("[App] direct: 🚨 an unconfirmed return to the tunnel may be a LEAK "
            + "— reconnecting, which rebuilds the full-tunnel routes from scratch "
            + "[asked from \(source.rawValue)]")
        directModeError = message + " Reconnecting to restore it."
        let outcome = await switchAndReconnect(to: ServerStore.shared.activeServerId, because: .directRepair)
        refreshDirectMode()
        if case .refusedUnseeded(let why) = outcome {
            // Not rebuilt: a csqtt start the probe knew would meet a captcha was
            // refused, and the tunnel stays stopped until Connect.
            directModeError = "Routing could not be confirmed, and the tunnel could not be rebuilt from here. " + why
        } else if case .refusedUncleared(let blocked) = outcome {
            // Not rebuilt either: the old auth mode's cred cache could not be deleted.
            directModeError = "Routing could not be confirmed, and the tunnel could not be rebuilt from here. " + blocked
        } else if directMode {
            // The rebuilt profile should be full-tunnel; if it is not, say so
            // rather than leaving the switch to imply everything is fine.
            directModeError = "Reconnected, but routing is still bypassing the tunnel."
        } else {
            directModeError = "Routing could not be confirmed, so the tunnel was rebuilt."
        }
    }

    /// What the extension said about the routes, as opposed to what we asked for.
    private enum DirectAck {
        /// The extension reported the state its routes are ACTUALLY in.
        case applied(Bool)
        /// Nothing answered, twice. `sendProviderMessage` can accept a message
        /// and never call back — the same failure the stats watchdog exists for.
        case silent
    }

    /// Sends `set_direct:` and waits for the extension's report of the state it
    /// actually applied; if that is lost, asks again with `get_direct` rather
    /// than guessing.
    private func confirmDirectApplied(_ want: Bool) async -> DirectAck {
        // ~420 ms measured per apply on device, and a request that arrives while
        // one is in flight is applied after it — so two applies plus slack. Past
        // this the reply is not slow, it is gone.
        if let applied = DirectRouteSync.parseReply(
            await directRoundTrip("set_direct:\(want ? 1 : 0)", timeout: 5.0)) {
            return .applied(applied)
        }
        SharedLogger.shared.log("[App] direct: no reply to set_direct — asking what the routes are")
        if let applied = DirectRouteSync.parseReply(await directRoundTrip("get_direct", timeout: 2.0)) {
            return .applied(applied)
        }
        return .silent
    }

    /// One provider-message round trip with a deadline. Returns nil when the
    /// send throws or nothing answers in time.
    private func directRoundTrip(_ message: String, timeout: TimeInterval) async -> String? {
        guard let session = manager?.connection as? NETunnelProviderSession,
              let data = message.data(using: .utf8) else { return nil }
        return await withCheckedContinuation { (cont: CheckedContinuation<String?, Never>) in
            // The reply and the deadline race, and resuming a checked
            // continuation twice is a crash, so exactly one of them may win.
            let once = DirectReplyOnce()
            do {
                try session.sendProviderMessage(data) { reply in
                    guard once.claim() else { return }
                    cont.resume(returning: reply.flatMap { String(data: $0, encoding: .utf8) } ?? "")
                }
            } catch {
                if once.claim() { cont.resume(returning: nil) }
                return
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + timeout) {
                if once.claim() { cont.resume(returning: nil) }
            }
        }
    }


    /// A NEW intent: the user changed the switch, or the app is re-asserting the
    /// stored value against a tunnel it did not start.
    func applyUplinkPaceFromSettings() {
        paceSync.intend()
        sendUplinkPace()
    }

    /// Deliver whatever is outstanding, if anything. Safe to call at any time —
    /// it is a no-op when the extension has already confirmed the newest intent.
    func flushPendingUplinkPace() {
        guard paceSync.isPending else { return }
        sendUplinkPace()
    }

    private func sendUplinkPace() {
        let kib = UplinkPace.stored(in: .standard)
        guard let session = manager?.connection as? NETunnelProviderSession,
              session.status == .connected,
              let data = "set_uplink_pace:\(kib),\(UplinkPace.burstKiB)".data(using: .utf8)
        else {
            SharedLogger.shared.log("[App] uplink-pace: \(kib) KiB/s not delivered — the tunnel "
                + "is not connected; it stays outstanding and is re-sent on .connected")
            return
        }
        // 🚨 The revision is captured BEFORE the send and quoted back by the
        // completion, so a slow reply for an older intent cannot clear a newer
        // one. See UplinkPaceSync.
        let rev = paceSync.willSend()
        do {
            try session.sendProviderMessage(data) { [weak self] reply in
                let ok = reply.flatMap { String(data: $0, encoding: .utf8) } == "ok"
                Task { @MainActor in
                    guard let self = self else { return }
                    self.paceSync.acknowledge(revision: rev, ok: ok)
                    SharedLogger.shared.log("[App] uplink-pace: the extension "
                        + "\(ok ? "acknowledged" : "REFUSED") \(kib) KiB/s (rev \(rev))"
                        + (self.paceSync.isPending ? " — still outstanding, will retry" : ""))
                }
            }
        } catch {
            SharedLogger.shared.log("[App] uplink-pace: send failed for rev \(rev) "
                + "(\(error.localizedDescription)) — will retry while the tunnel is up")
        }
        scheduleUplinkPaceRetry()
    }

    /// The timer half of the contract: a completion that NEVER ARRIVES leaves the
    /// intent outstanding, and there is no event to hang the retry on.
    private func scheduleUplinkPaceRetry() {
        guard !paceRetryScheduled else { return }
        paceRetryScheduled = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) { [weak self] in
            guard let self = self else { return }
            self.paceRetryScheduled = false
            guard self.paceSync.isPending else { return }
            guard (self.manager?.connection as? NETunnelProviderSession)?.status == .connected
            else { return } // .connected will flush it
            guard self.paceSync.canRetry else {
                SharedLogger.shared.log("[App] uplink-pace: 🚨 GIVING UP after "
                    + "\(UplinkPaceSync.maxAttempts) attempts — the tunnel may be running a "
                    + "different pace than Settings shows. Reconnect to resync.")
                return
            }
            self.sendUplinkPace()
        }
    }

    /// Send debug log message to extension (appears in vpn.log).
    private func debugLog(_ message: String) {
        guard let session = manager?.connection as? NETunnelProviderSession,
              let msg = "debug_log:\(message)".data(using: .utf8) else { return }
        try? session.sendProviderMessage(msg) { _ in }
    }

    /// Route captcha-WebView log messages into the vpn.log stream.
    ///
    /// We use TWO paths in parallel because they fail in different
    /// situations:
    ///
    ///  1. `SharedLogger.shared.log(...)` — writes directly to the App
    ///     Group `vpn.log` from the main-app process. The original
    ///     comment for this method claimed main-app has no direct
    ///     access; that's incorrect — both targets have the
    ///     `group.com.vkturnproxy.app` App Group entitlement, and
    ///     `[AppDebug]` lines from TunnelManager have always worked
    ///     this way. This path is critical during PRE-BOOTSTRAP
    ///     captcha (extension not yet running, sendProviderMessage
    ///     can't deliver), which is exactly the case for issue #5
    ///     "blank captcha" reports — vpn.from.github.log on
    ///     2026-05-07 had `pre-bootstrap: captcha required` followed
    ///     by `pre-bootstrap: user dismissed captcha — aborting` 13.6
    ///     seconds later with ZERO `[captcha-view]` events between
    ///     them, masking what the WebView actually did.
    ///
    ///  2. `debugLog(...)` (via sendProviderMessage to extension) —
    ///     redundant once path 1 is in place, kept for symmetry with
    ///     other diagnostic events that go through it. Cost is one
    ///     extra log line per event during mid-session captcha when
    ///     both paths reach the file. Acceptable for diagnostic.
    ///
    /// If we ever drop path 2, drop here. Until then duplicate lines
    /// in the log are accepted as the price of always-visible
    /// captcha-view events.
    func logFromCaptchaView(_ message: String) {
        SharedLogger.shared.log("[captcha-view] \(message)")
        debugLog("[captcha-view] \(message)")
    }

    // MARK: - Captcha auto-refresh ("Attempt limit reached" recovery)
    //
    // When VK responds to our captcha fetch with the "Attempt limit reached"
    // error page (non-interactive, shows only Done), sitting still does
    // nothing — VK expects us to come back with a fresh client_id / session.
    // The JS detector inside CaptchaWKWebView posts `state:limit` to Swift
    // after 2.5s of page load; that triggers `onCaptchaLimitDetected()` here.
    // We then start a Timer that periodically calls `refreshCaptchaURL()` —
    // which asks the extension for a fresh captcha URL via
    // wgRefreshCaptchaURL. The fresh URL flows back through `captchaImageURL`
    // → SwiftUI rebind → `CaptchaWKWebView.updateUIView` reloads the same
    // WKWebView → JS fires again → either `state:limit` (still bad, timer
    // keeps going) or `state:ready` (working captcha, we stop the timer
    // and hide the overlay).

    /// Called from WebView JS detector when the loaded page is in
    /// limit-reached state. Idempotent — multiple calls while a timer is
    /// already running are no-ops.
    func onCaptchaLimitDetected() {
        // Pre-bootstrap mode owns ALL captcha state — JS in the WebView
        // posts state:limit twice for the same captcha (once from the
        // captchaNotRobot.check fetch hook on ERROR_LIMIT, once from the
        // 2.5s DOM heuristic). The first call resolves the continuation
        // with .refresh and nils the resolver; the second arrives ~470ms
        // later. Without this guard, the second call fell through into
        // the mid-session auto-refresh timer (max 6 × 10s), which then
        // ran in parallel with pre-bootstrap's own 10s wait + next
        // probe — surfacing a stale "3/6 attempts" UI on a captcha that
        // pre-bootstrap had already moved past.
        //
        // Mid-session auto-refresh timer is for the OLD build's
        // mid-session captcha path, where Proxy is already running and
        // wgRefreshCaptchaURL returns a fresh URL from the proxy. In
        // pre-bootstrap mode there's no Proxy yet — wgRefreshCaptchaURL
        // returns "" — and the right re-fetch path is wgProbeVKCreds,
        // which the connect() probe loop already drives.
        if preBootstrapInProgress {
            if let resolver = preBootstrapResolver {
                debugLog("pre-bootstrap captcha: state:limit detected → re-probing with fresh session")
                preBootstrapResolver = nil
                captchaPending = false
                captchaImageURL = nil
                resolver.resume(returning: .refresh)
            } else {
                debugLog("pre-bootstrap captcha: duplicate state:limit ignored (resolver already consumed)")
            }
            return
        }

        if captchaAutoRefreshTimer != nil {
            debugLog("captcha auto-refresh: limit_detected arrived while timer already running, ignoring duplicate")
            return
        }
        debugLog("captcha auto-refresh: limit_detected, starting (interval=\(Int(captchaRefreshInterval))s, max=\(maxCaptchaRefreshAttempts) attempts)")
        captchaLimitReached = true
        captchaRefreshAttempt = 0
        // Kick off the first refresh immediately — no reason to wait 10s on
        // the first one.
        triggerCaptchaRefresh(reason: "initial")
        captchaAutoRefreshTimer = Timer.scheduledTimer(withTimeInterval: captchaRefreshInterval, repeats: true) { [weak self] _ in
            self?.triggerCaptchaRefresh(reason: "timer")
        }
    }

    /// Called from WebView JS detector when the loaded page has a visible
    /// interactive captcha element. Cancels any running auto-refresh timer
    /// and clears the limit-reached UI state.
    func onCaptchaReady() {
        if captchaAutoRefreshTimer == nil && !captchaLimitReached {
            return  // nothing to stop, no log noise
        }
        debugLog("captcha auto-refresh: captcha_ready, stopping timer (attempt was \(captchaRefreshAttempt))")
        stopCaptchaAutoRefresh()
    }

    /// Called from the sheet's onDismiss closure (user pressed Done / X).
    /// Ensures the timer doesn't keep firing after the WebView is gone.
    func onCaptchaSheetDismissed() {
        if captchaAutoRefreshTimer != nil {
            debugLog("captcha auto-refresh: sheet dismissed by user, stopping timer (attempt was \(captchaRefreshAttempt))")
            stopCaptchaAutoRefresh()
        }
        // Pre-bootstrap path: user gave up. Resolve continuation with
        // .dismissed so connect() unwinds cleanly without leaking the
        // awaiter.
        if let resolver = preBootstrapResolver {
            preBootstrapResolver = nil
            resolver.resume(returning: .dismissed)
        }
    }

    private func stopCaptchaAutoRefresh() {
        captchaAutoRefreshTimer?.invalidate()
        captchaAutoRefreshTimer = nil
        captchaLimitReached = false
        // Clear any "VK временно ограничивает запросы" message set by a
        // previous exhausted cycle. This runs in two recovery cases:
        //   - onCaptchaReady: a subsequent auto-refresh attempt found a
        //     solvable captcha — the rate limit has lifted, so the old
        //     message is stale.
        //   - onCaptchaSheetDismissed: user closed the WebView; the
        //     message served its purpose (explained why they're seeing the
        //     "attempt limit reached" page) and no longer needs to persist.
        // Note: triggerCaptchaRefresh sets errorMessage AFTER calling us, so
        // clearing it here doesn't interfere with the exhausted-cycle path.
        errorMessage = nil
        // captchaRefreshAttempt intentionally not reset — makes it easier to
        // see the final attempt count in logs / debugger. Zeroed on next
        // onCaptchaLimitDetected() call.
    }

    private func triggerCaptchaRefresh(reason: String) {
        captchaRefreshAttempt += 1
        if captchaRefreshAttempt > maxCaptchaRefreshAttempts {
            debugLog("captcha auto-refresh: exhausted (\(maxCaptchaRefreshAttempts) attempts), giving up")
            stopCaptchaAutoRefresh()
            // Only surface the error if the tunnel isn't actually up. If
            // we're connected, the captcha refresh was for a stale request
            // that's no longer relevant — showing red "rate-limited" text
            // next to a green Connected status confuses the user. Verified
            // empirically in vpn.wifi.36.log where bootstrap finished
            // successfully and tunnel reached .connected, then auto-refresh
            // (still running for the dismissed pre-bootstrap captcha)
            // exhausted and put the error on screen.
            if status != .connected {
                errorMessage = "VK временно ограничивает запросы. Подождите минуту и попробуйте снова."
            }
            return
        }
        debugLog("captcha auto-refresh: attempt \(captchaRefreshAttempt)/\(maxCaptchaRefreshAttempts) (reason: \(reason)) — requesting fresh URL")
        // refreshCaptchaURL() asks the extension to call wgRefreshCaptchaURL
        // and returns the fresh URL via the IPC response, which populates
        // captchaImageURL. SwiftUI then rebinds the sheet content, our
        // updateUIView sees the URL change and reloads the WKWebView.
        // Same mechanism the first-open path uses; we just call it on a
        // schedule while VK is giving us ERROR_LIMIT pages.
        refreshCaptchaURL()
    }

    func solveCaptcha(answer: String) {
        // Pre-bootstrap path: connect() is awaiting the answer.
        if let resolver = preBootstrapResolver {
            preBootstrapResolver = nil
            captchaPending = false
            captchaImageURL = nil
            resolver.resume(returning: .solved(token: answer))
            return
        }
        // Existing mid-session path: forward to extension via IPC.
        guard let session = manager?.connection as? NETunnelProviderSession else { return }
        guard let msg = "solve_captcha:\(answer)".data(using: .utf8) else { return }
        do {
            try session.sendProviderMessage(msg) { _ in
                // Don't clear captchaPending here — let the stats polling
                // detect the transition (captcha_image_url becomes empty
                // + activeConns > 0) and clear the UI state. In full-tunnel
                // mode there's nothing else to do after captcha: tunnel
                // settings were already applied during bootstrap.
            }
        } catch {
            // Extension might not be running
        }
    }

    /// Show the captcha WebView and await the user's response. Returns
    /// one of three outcomes (see PreBootstrapCaptchaResult):
    ///   - .solved(token):  user passed the captcha; success_token captured
    ///   - .refresh:        JS detector reported state:limit (VK rate-
    ///                      limited the current session) → connect()'s
    ///                      probe loop should iterate with a fresh probe
    ///                      instead of trying to resolve the stale URL
    ///   - .dismissed:      user pressed Done / aborted
    func awaitPreBootstrapCaptcha(url: String) async -> PreBootstrapCaptchaResult {
        let result: PreBootstrapCaptchaResult = await withCheckedContinuation { (cont: CheckedContinuation<PreBootstrapCaptchaResult, Never>) in
            DispatchQueue.main.async {
                self.preBootstrapResolver = cont
                self.captchaImageURL = url
                self.captchaPending = true
            }
        }
        return result
    }

    // MARK: - VKAuth login WebView (cookie harvest)

    // Drives the embedded VK-login sheet in ContentView during the cookie
    // pre-bootstrap. Mirrors the captcha sheet mechanism (captchaPending +
    // preBootstrapResolver).
    @Published var vkLoginPending = false
    private var vkLoginResolver: CheckedContinuation<VKAuthResult, Never>?

    /// Presents the VK-login WebView and suspends until the user logs in
    /// (cookie harvested) or cancels.
    func awaitVKLogin() async -> VKAuthResult {
        return await withCheckedContinuation { (cont: CheckedContinuation<VKAuthResult, Never>) in
            DispatchQueue.main.async {
                self.vkLoginResolver = cont
                self.vkLoginPending = true
            }
        }
    }

    /// Called by ContentView when the login sheet finishes; resumes awaitVKLogin.
    func onVKLoginResult(_ result: VKAuthResult) {
        vkLoginPending = false
        if let r = vkLoginResolver {
            vkLoginResolver = nil
            r.resume(returning: result)
        }
    }

    // MARK: - Private

    /// The tunnel's status read from the connection ITSELF, and nil when no
    /// profile is loaded.
    ///
    /// 🚨 NOT the `@Published status` mirror. That is written at attach and then
    /// only by `NEVPNStatusDidChange`, which a suspended process does not
    /// receive — so an intent waking a warm app can read a value from hours ago,
    /// and `ensureManagerLoaded` does not help because the manager is already
    /// there. nil also distinguishes "no profile" from "not connected", which
    /// the mirror cannot: with no manager it is still its initial
    /// `.disconnected`. *(User-caught.)*
    var liveStatus: NEVPNStatus? { manager?.connection.status }

    /// The load `init` starts, so a second caller joins it instead of racing it.
    private var managerLoad: Task<Void, Never>?

    /// Wait for the VPN manager, loading it only if nobody else already is.
    ///
    /// 🚨 SINGLE-FLIGHT, not "load if nil". `init` starts an unawaited load and a
    /// background-launched App Intent asks immediately; the first version of this
    /// fixed that race by starting a SECOND concurrent load — two
    /// `loadAllFromPreferences` calls and two racing writes to `manager` and
    /// `errorMessage`. *(User-caught.)*
    func ensureManagerLoaded() async {
        if manager != nil { return }
        if let inFlight = managerLoad {
            await inFlight.value
            return
        }
        let task = Task { await loadManager() }
        managerLoad = task
        await task.value
        managerLoad = nil
    }

    private func loadManager() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = managers.first {
                self.manager = existing
                observeStatus(existing)
            }
        } catch {
            errorMessage = Self.failureText("Failed to load VPN config", error)
        }
    }

    /// Compose the message for a refused VPN-configuration call, and log the
    /// full explanation.
    ///
    /// NetworkExtension answers an unentitled build with its own
    /// `configurationPermissionDenied`, whose localized description is the bare
    /// words "permission denied" — naming neither a cause nor anything the user
    /// can do, while the cause is readable from our own code signature.
    ///
    /// The NSError domain and code are carried deliberately: the STRING does not
    /// discriminate. "permission denied" is also what a prompt answered with
    /// "Don't Allow" produces, and until now both were interpolated through
    /// `localizedDescription` and thrown away, so no report could tell them
    /// apart.
    /// Compose the user-facing text for a failed call, and log what happened.
    ///
    /// The classification is `VPNConfigFailure.classify` — a pure function in its
    /// own file precisely so the harness can fail a WRONG VERDICT rather than
    /// only a missing line. Three narrowings of this rule have shipped defects
    /// that a source scan could not see.
    ///
    /// 🚨 Logging is UNCONDITIONAL. The domain and code are the data this
    /// diagnosis exists to collect, and a gate that declines to explain an error
    /// must still record it — otherwise the one case nobody has captured (a
    /// prompt answered "Don't Allow") stays uncaptured forever.
    ///
    /// 🚨 The os_log channel is not redundant with the file one.
    /// `SharedLogger.shared.log` is `guard let url = fileURL else { return }` — a
    /// silent no-op when the App Group container is unavailable, which is the
    /// state of every re-signed build, i.e. the same population that hits the
    /// missing entitlement. `logDiagnostic` reaches os_log, which the Logs screen
    /// falls back to reading — but only as a FALLBACK, so on a healthy build the
    /// file is still where the user looks.
    private static func failureText(_ prefix: String?, _ error: Error) -> String {
        let ns = error as NSError
        let ent = AppEntitlements.current
        let onScreen = prefix.map { "\($0): \(error.localizedDescription)" }
                    ?? error.localizedDescription

        let headline: String?
        let detail: String?
        switch VPNConfigFailure.classify(ns, entitlements: ent) {
        case .plain:
            headline = nil; detail = nil
        case .diagnose:
            headline = ent.vpnPermissionHeadline(); detail = ent.vpnPermissionDiagnosis()
        case .savedConfigurationSuspect:
            headline = ent.savedConfigurationHeadline(); detail = ent.savedConfigurationDiagnosis()
        }

        let record = "\(prefix ?? "VPN call failed"): \(error.localizedDescription) "
                   + "[\(ns.domain) \(ns.code)]"
                   + (detail.map { "\n" + $0 } ?? "")
        SharedLogger.shared.log("[AppDebug] " + record)
        if detail != nil {
            SharedLogger.logDiagnostic(record, category: "VPNConfig")
        }
        return headline.map { onScreen + "\n" + $0 } ?? onScreen
    }

    /// A connect fails for many reasons that have nothing to do with the VPN
    /// configuration — captcha, creds, network, a dead call link — so its text is
    /// left exactly as the thrower wrote it unless the classifier says otherwise.
    private static func connectFailure(_ error: Error) -> String {
        failureText(nil, error)
    }

    /// `saveToPreferences()` + `loadFromPreferences()`, retried ONCE through a
    /// reload when iOS says the configuration we are holding is out of date.
    ///
    /// This is the pair WireGuard-apple guards on in `startActivation`, and we
    /// had no retry on either: a stale generation — another process, or our own
    /// extension, having touched the profile since we loaded it — surfaced as a
    /// dead-end message the user could only answer by trying again by hand.
    ///
    /// 🚨 `reapply` is not optional. `loadFromPreferences()` overwrites the
    /// manager's in-memory properties from what is on disk, so a retry that
    /// skipped it would save back whatever iOS just handed us — silently
    /// discarding the configuration this connect exists to apply, and doing it on
    /// the success path where nothing would ever report it.
    ///
    /// ⚖️ Exactly one retry, deliberately. A loop here is a reconnect loop
    /// against a condition this side cannot fix; if the second write fails the
    /// error propagates and is classified like any other.
    private static func saveReloadingIfStale(
        _ manager: NETunnelProviderManager,
        reapply: (NETunnelProviderManager) -> Void
    ) async throws {
        do {
            try await manager.saveToPreferences()
        } catch let error as NSError where VPNConfigFailure.isStaleConfiguration(error) {
            SharedLogger.shared.log(
                "[AppDebug] saveToPreferences: \(error.localizedDescription) "
                + "[\(error.domain) \(error.code)] — reloading and retrying once")
            try await manager.loadFromPreferences()
            reapply(manager)
            try await manager.saveToPreferences()
        }
        try await manager.loadFromPreferences()
    }

    private func getOrCreateManager() async throws -> NETunnelProviderManager {
        if let manager = self.manager {
            return manager
        }
        let manager = NETunnelProviderManager()
        self.manager = manager
        observeStatus(manager)
        return manager
    }

    /// Decides when a stop reason is worth asking for, and whether a late answer
    /// still belongs to the cycle on screen. → DisconnectReason.swift for the
    /// three ordering defects it exists to prevent.
    private var disconnectGate = DisconnectReasonGate()

    private func observeStatus(_ manager: NETunnelProviderManager) {
        statusObserver.map { NotificationCenter.default.removeObserver($0) }
        status = manager.connection.status
        _ = disconnectGate.observe(status)
        fetchStopReasonAtAttach(manager)
        // App-relaunch case: the tunnel may already be running in
        // .connected when we attach. NEVPNStatusDidChange only fires on
        // future transitions, so the switch below would never run for
        // this initial state and connectedAt would stay nil — making
        // StatsView show "Connected" alongside Uptime "—" until the
        // tunnel happens to bounce. Set connectedAt now so live uptime
        // starts ticking immediately. The clock origin will be "when
        // the app re-attached" rather than the actual tunnel start
        // time (we don't have that — the extension would need to report
        // it via stats), but for a status box that's fine: the user
        // mainly cares about the "is it ticking" visual cue, not the
        // absolute number.
        if status == .connected && live.connectedAt == nil {
            live.connectedAt = Date()
        }
        // 🚨 AND THE SESSION'S SERVER IS RECOVERED HERE, for the same reason as
        // the two blocks below: this is the only place an already-running tunnel
        // is seen. Without it, an app relaunched over a live tunnel has no idea
        // what that tunnel is running and would fall back to the selected
        // profile — the exact false claim SessionServer.swift exists to prevent.
        if status == .connected || status == .connecting || status == .reasserting {
            let cfg = (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
            if let idString = cfg?["server_id"] as? String, let id = UUID(uuidString: idString) {
                let name = (cfg?["server_name"] as? String) ?? ""
                sessionServer = NamedServer(id: id, name: name)
            }
            // ⚖️ Deliberately no `else`: a profile written by an older build
            // carries neither key, and leaving `sessionServer` nil is what makes
            // the caption say "server unknown" rather than guess.
        }
        // The DIRECT switch reads its state out of the profile, and this is the
        // only place an already-running tunnel is seen. Without it the switch
        // would show "off" after an app relaunch while the tunnel is routing
        // around itself — the same class of split-brain the pacer's re-assert
        // exists for.
        refreshDirectMode()
        // 🚨 AND THE PACE IS RE-ASSERTED HERE, FOR THE SAME REASON AS BOTH BLOCKS
        // AROUND IT: this is the ONLY place that sees an already-running tunnel.
        // A toggle applied to a session this app did not start would otherwise
        // never be delivered — and the case that makes it concrete is the
        // production reset, which puts UserDefaults at OFF while a tunnel started
        // by a diagnostic build is still pacing at 247. Re-asserting is idempotent;
        // not re-asserting leaves the switch and the tunnel disagreeing silently.
        // 🚨 AND IT COVERS .connecting AND .reasserting TOO, because what matters
        // here is recording the INTENT, not delivering it. Relaunch the app while
        // a tunnel started by a diagnostic build is still coming up: `paceSync` is
        // empty again, the production reset has already put UserDefaults at OFF,
        // and a `.connected`-only re-assert creates nothing — so the later
        // transition flushes an empty queue and the session keeps pacing from the
        // provider config it started with. In the two transitional states the send
        // guard simply leaves the intent outstanding until `.connected` arrives.
        // *(User-caught, 2026-08-17 — the third shape of this same trap.)*
        switch status {
        case .connected, .connecting, .reasserting:
            applyUplinkPaceFromSettings()
        default:
            break
        }
        // ...and for the same reason the stats poll has to be started here.
        // Both of its other entry points miss a cold launch onto a running
        // tunnel: the switch below only runs on FUTURE transitions, and
        // willEnterForeground is not posted when an app launches — it needs a
        // background→foreground round trip. Without this the timer never
        // started, no get_stats was ever sent, and every counter sat at "—"
        // for the whole session (build 187 screenshot) while Uptime, computed
        // locally, ticked away next to it. Force-quitting and reopening the app
        // reproduced it every time; backgrounding and returning "fixed" it,
        // because that finally posted willEnterForeground.
        //
        // Pre-existing — the same three call sites are there in build 163 —
        // but invisible until build 184 stopped rendering the untouched
        // TunnelStats() as real zeros: "0/0 conns, 0 B" reads as a connected
        // but idle tunnel, "—" reads as the bug it always was.
        if status == .connected {
            startStatsPolling(reset: false)
        }
        // Launching with the tunnel already up: adopt/refresh the Live Activity
        // now, otherwise it would only appear after the next status change —
        // which for a stable tunnel may be hours away.
        syncLiveActivity()

        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: manager.connection,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                guard let self = self else { return }
                let newStatus = manager.connection.status
                self.debugLog("NEVPNStatus changed: \(newStatus.rawValue) captchaPending=\(self.captchaPending)")
                self.status = newStatus
                // Fed for EVERY status, not only terminal ones: the gate needs
                // to see a session become live in order to know, later, that
                // something actually died.
                let deathGeneration = self.disconnectGate.observe(newStatus)
                switch newStatus {
                case .connected:
                    // Stamp the moment we first reach .connected so StatsView
                    // can render a live uptime via TimelineView. Don't reset
                    // on .connecting/.reasserting cycles inside an existing
                    // session — those count as part of the same uptime.
                    if self.live.connectedAt == nil {
                        self.live.connectedAt = Date()
                    }
                    // (Re)start polling, preserving captcha state across reconnects
                    self.startStatsPolling(reset: false)
                    // A pace change made while the tunnel was down, connecting,
                    // or through a failed IPC never reached the extension. The
                    // session that just came up carries the value in its config,
                    // so this is belt-and-braces for the case where it did not —
                    // and it is the only thing standing between a lost message
                    // and a switch that lies until the next reconnect.
                    self.flushPendingUplinkPace()
                    // A reconnect rebuilds the profile with IAN=true, so DIRECT
                    // is off again — make the switch say so.
                    self.refreshDirectMode()
                    // Once the tunnel is actually up, any error message left
                    // over from a captcha-limit exhaustion or other transient
                    // failure is stale — clear it so the user isn't told
                    // "VK временно ограничивает запросы" while staring at a
                    // green 10/10 Connected status.
                    self.errorMessage = nil
                    self.noticeMessage = nil
                    // Cancel any auto-refresh timer still running for the
                    // pre-bootstrap captcha session: the tunnel got up via
                    // a different path (PoW succeeded on a later probe, or
                    // user solved on a fresh probe iteration), the original
                    // captcha sheet is moot. Without this the timer would
                    // continue ticking until exhaust, then set errorMessage
                    // back to the "rate-limited" text on top of a green
                    // Connected status.
                    if self.captchaAutoRefreshTimer != nil {
                        self.debugLog("captcha auto-refresh: tunnel reached .connected — cancelling pending refresh timer")
                        self.stopCaptchaAutoRefresh()
                    }
                case .connecting, .reasserting:
                    // CRITICAL for Step 4 architecture (deferred-setTunnelNetworkSettings):
                    // When the PoW auto-solver fails on a captcha it can't crack, the
                    // proxy goroutine surfaces the captcha redirect_uri via get_stats
                    // and waits (proxy: "captcha required during startup, waiting for
                    // solution"). The wgWaitBootstrapReady call in the extension's
                    // startTunnel blocks for up to 120s on this. If the main-app
                    // WebView path doesn't poll during .connecting, captchaImageURL
                    // is never surfaced, the WebView never appears, and bootstrap
                    // times out — user sees a silent failure with no chance to solve
                    // the captcha. Polling here closes the loop: main-app sees the
                    // URL, shows the WebView, user solves captcha, solve_captcha
                    // message unblocks the goroutine, bootstrap completes.
                    //
                    // .reasserting included for the same reason — when iOS triggers
                    // a tunnel re-establishment mid-session (e.g. network change),
                    // we go through bootstrap again and may need a fresh captcha.
                    self.startStatsPolling(reset: false)
                case .disconnected, .invalid:
                    // Terminal states — full cleanup
                    self.stopStatsPolling()
                    self.resetCaptchaState()
                    self.live.connectedAt = nil
                    // The session is over, so nothing is running any server.
                    self.sessionServer = nil
                    // If the extension self-stopped due to a rejected VKAuth
                    // cookie, it wrote the reason to the App Group before
                    // cancelling — surface it (and clear it so it shows once).
                    if let shared = UserDefaults(suiteName: "group.com.vkturnproxy.app"),
                       let ae = shared.string(forKey: "vkauth_error"), !ae.isEmpty {
                        self.errorMessage = "Сессия VK отклонена или истекла. Войдите заново в Настройках."
                        shared.removeObject(forKey: "vkauth_error")
                    }
                    // 🚨 Position in this handler is NOT what gives the VKAuth
                    // branch above precedence — an async answer always lands
                    // after everything synchronous here, wherever the call sits.
                    // What defers to it is `mayPublish` requiring the message
                    // slot to be EMPTY on arrival. An earlier version compared
                    // the slot against a snapshot taken when the fetch was
                    // issued; placed after VKAuth, that snapshot captured
                    // VKAuth's own message, the two compared equal, and the
                    // guard permitted the very overwrite it existed to prevent.
                    //
                    // The death is asked about under the generation ITS session
                    // went live under (the gate's `liveGeneration`). A server
                    // switch announces the new attempt while the old session
                    // still runs, so the old session's stop arrives here with an
                    // earlier generation than the attempt's — its answer is the
                    // previous session's, and mayPublish drops it (the user's
                    // review of 400).
                    if let g = deathGeneration, g != self.disconnectGate.generation {
                        SharedLogger.shared.log("[AppDebug] the previous session's stop (generation \(g)) is asked about under its own generation — the attempt begun since (generation \(self.disconnectGate.generation)) will not be captioned by it")
                    }
                    // ⚖️ nil on a user-initiated Disconnect, so an ordinary stop
                    // reports nothing. Per Apple's note the error is OURS when
                    // the extension cancelled the tunnel itself, so the
                    // provider's own reason surfaces here too.
                    if #available(iOS 16.0, *), let generation = deathGeneration {
                        manager.connection.fetchLastDisconnectError { stop in
                            Task { @MainActor in
                                guard self.disconnectGate.mayPublish(
                                        fetchedUnder: generation,
                                        messageNow: self.errorMessage) else { return }
                                guard let stop else {
                                    // No reason recorded: an ordinary stop —
                                    // unless the user stopped a session that
                                    // never connected. iOS files that as a
                                    // clean user stop when the stop's
                                    // completion beats the start's, so the
                                    // app's own record decides (the phone,
                                    // 2026-09-16 19:26: status 2 at the tap,
                                    // nil here, nothing shown).
                                    if self.disconnectGate.userCancelledTheStart(generation) {
                                        SharedLogger.shared.log("[AppDebug] the start was cancelled by the user's Disconnect — shown as a notice, not an error (iOS recorded no reason)")
                                        self.noticeMessage = DisconnectReasonGate.cancelledByUserText
                                    }
                                    return
                                }
                                if self.disconnectGate.wasCancelledByUser(stop, fetchedUnder: generation) {
                                    // The user's own Disconnect during the start:
                                    // a notice, not "The tunnel stopped" (Sep 14 §116).
                                    SharedLogger.shared.log("[AppDebug] the start was cancelled by the user's Disconnect — shown as a notice, not an error")
                                    self.noticeMessage = DisconnectReasonGate.cancelledByUserText
                                } else {
                                    self.errorMessage = Self.failureText("The tunnel stopped", stop)
                                }
                            }
                        }
                    } else if let generation = deathGeneration,
                              self.disconnectGate.userCancelledTheStart(generation) {
                        // No fetch API before iOS 16: the app's own record is all
                        // there is for the user's cancel of a start.
                        SharedLogger.shared.log("[AppDebug] the start was cancelled by the user's Disconnect — shown as a notice, not an error (no stop reason API)")
                        self.noticeMessage = DisconnectReasonGate.cancelledByUserText
                    }
                default:
                    // .disconnecting only — keep polling/state, the tunnel
                    // may recover momentarily (e.g., sleep/wake cycle).
                    break
                }
                // Mirror the new state onto the Live Activity. After the switch
                // so it sees the connectedAt this transition just set/cleared.
                self.syncLiveActivity()
            }
        }
    }

    /// P2: the tunnel may ALREADY be dead when the app launches.
    ///
    /// `NEVPNStatusDidChange` only ever delivers FUTURE transitions, so the
    /// switch in `observeStatus` cannot see a death that happened while the app
    /// was not running — which is precisely the case a user opens the app to
    /// have explained.
    ///
    /// ⚠️ `.disconnected` only. `.invalid` at attach means there is no usable
    /// configuration, not that a tunnel died, and `saveToPreferences()` passes
    /// through it routinely.
    /// ⚠️ And it fills an EMPTY slot only: this reason may be hours old, so it
    /// must never displace something about the session the user is looking at.
    /// 🚨 It captures a GENERATION like the observer path does. Without one, a
    /// fetch issued at attach could still be in flight while the user connects
    /// and the tunnel then dies — and its answer, describing a death from before
    /// the app launched, would publish against the new one. Checking the status
    /// cannot see that: both moments are `.disconnected`.
    private func fetchStopReasonAtAttach(_ manager: NETunnelProviderManager) {
        guard #available(iOS 16.0, *), manager.connection.status == .disconnected,
              errorMessage == nil else { return }
        let generation = disconnectGate.generation
        manager.connection.fetchLastDisconnectError { stop in
            guard let stop else { return }
            Task { @MainActor in
                guard self.status == .disconnected,
                      self.disconnectGate.mayPublish(fetchedUnder: generation,
                                                     messageNow: self.errorMessage)
                else { return }
                self.errorMessage = Self.failureText("The tunnel had stopped", stop)
            }
        }
    }

    /// Re-publish the Live Activity now. Used by Settings › Advanced when the
    /// master switch flips, so the card appears or disappears on the tap rather
    /// than at the next status change.
    func refreshLiveActivity() {
        syncLiveActivity()
    }

    /// What may be CLAIMED about the server right now — ONE copy, so the main
    /// screen, the Live Activity card and the mid-switch push cannot disagree.
    /// Three surfaces answering the same question separately is how two of them
    /// went on naming the selected server. → SessionServer.swift.
    var serverCaption: ServerCaption {
        let active = ServerStore.shared.activeServer
        return SessionServerLabel.caption(
            status: status,
            session: sessionServer,
            selected: NamedServer(id: active.id, name: active.serverName))
    }

    /// Push the current tunnel state to the Live Activity (GitHub issue #64).
    /// No-op below iOS 16.1 and whenever no activity is warranted; see
    /// LiveActivityController for the lifecycle.
    ///
    /// 🚨 THE CARD NAMES THE RUNNING SESSION, NOT THE SELECTION — a change of
    /// active server that has not reconnected must not reach it. The tempting
    /// shortcut is `ServerStore.activeServer`, and it is right only while a
    /// switch REQUIRES a reconnect; a tapped connection link changes the
    /// selection with no reconnect at all. → SessionServer.swift.
    private func syncLiveActivity() {
        // The one shared rule; an empty name means NAME NOTHING, never the
        // selection. → SessionServer.swift.
        LiveActivityBridge.sync(status: status,
                                connectedAt: live.connectedAt,
                                serverName: serverCaption.cardName)
    }

    private func startStatsPolling(reset: Bool = true) {
        statsTimer?.invalidate()
        statsTimer = nil
        if reset {
            live.stats = TunnelStats()
            live.txRate = 0
            live.rxRate = 0
            live.internetRTTms = 0
        }
        prevTx = 0
        prevRx = 0
        prevTime = Date()
        // Start each polling session as "nothing received yet", so the UI shows
        // "—" from the first frame and only switches to numbers once a reply has
        // actually arrived. A healthy extension answers the immediate fetch
        // below within milliseconds, so this is invisible there; on a build
        // where the channel is refused it never flips, which is the point.
        live.statsReceivedOnce = false
        // Grace-start the watchdog that raises the visible warning: the first
        // reply legitimately takes a moment, and flashing "unavailable" on every
        // connect would be its own kind of lie.
        missedStatsPolls = 0
        live.statsChannelDown = false
        statsChannelLoggedReason = nil
        // Fetch immediately, then every 2 seconds.
        // Add to .common RunLoop mode so the timer fires even during
        // UI animations (e.g., SwiftUI sheet dismiss transitions).
        fetchStats()
        let timer = Timer(timeInterval: 2.0, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.fetchStats()
            }
        }
        RunLoop.main.add(timer, forMode: .common)
        statsTimer = timer
    }

    private func stopStatsPolling() {
        statsTimer?.invalidate()
        statsTimer = nil
        // Do NOT clear captcha state here — it must survive across
        // transient status changes (sleep/wake, reasserting).
        // Captcha state is cleared in resetCaptchaState() on terminal disconnect.
        live.stats = TunnelStats()
        live.txRate = 0
        live.rxRate = 0
        live.internetRTTms = 0
    }

    /// Clear all captcha-related state. Only called on terminal disconnect.
    private func resetCaptchaState() {
        captchaPending = false
        captchaImageURL = nil
        captchaSID = nil
        lastCaptchaShowTime = nil
    }

    private var pingCounter: Int = 0

    /// Ask the extension to dump its own os_log ring buffer, used as a
    /// fallback by the in-app Logs UI when SharedLogger's App Group
    /// file is unreachable. Per-process os_log entries can only be
    /// read by their own process (iOS sandbox), so we ferry the
    /// extension's tail across via providerMessage. Returns nil on
    /// any RPC error; empty string on RPC success with no entries.
    func fetchExtensionOSLogs() async -> String? {
        guard let session = manager?.connection as? NETunnelProviderSession else { return nil }
        guard let msg = "get_logs".data(using: .utf8) else { return nil }
        return await withCheckedContinuation { continuation in
            do {
                try session.sendProviderMessage(msg) { response in
                    if let data = response, let str = String(data: data, encoding: .utf8) {
                        continuation.resume(returning: str)
                    } else {
                        continuation.resume(returning: "")
                    }
                }
            } catch {
                continuation.resume(returning: nil)
            }
        }
    }

    private func fetchStats() {
        guard let session = manager?.connection as? NETunnelProviderSession else { return }
        guard let msg = "get_stats".data(using: .utf8) else { return }
        // Watchdog: sendProviderMessage can fail two ways — it throws (caught
        // below), or it is accepted and the reply never arrives. On a
        // third-party re-signed build the OS refuses the channel outright
        // ("process N is not entitled to establish IPC with plugins of type
        // com.vkturnproxy.app"), and every counter then sits at 0 while the
        // tunnel is genuinely up — which reads as "the VPN is broken" and is
        // what GitHub #7/#8 actually were. Time-based so both modes are caught.
        //
        // Five unanswered polls (~10s). The 4s of build 185 was far too eager:
        // a healthy 30-conn session on device tripped it SEVENTEEN times in one
        // run (28.07.2026/vpn.0.log) because a busy extension legitimately
        // answers late. This watchdog exists to report a channel that is
        // permanently refused, not to editorialise about latency — and each
        // spurious trip toggled a banner in ContentView, i.e. changed the view
        // tree inside a NavigationView, which in this app has a history of
        // popping whatever screen is pushed. The user-visible blanks do not
        // wait for this: they are gated on statsReceivedOnce and appear at once.
        if status == .connected {
            missedStatsPolls += 1
            if missedStatsPolls >= 5 {
                noteStatsChannelDown("no reply to \(missedStatsPolls) consecutive polls")
            }
        }
        do {
            try session.sendProviderMessage(msg) { [weak self] response in
                Task { @MainActor in
                    guard let self = self, let data = response else { return }
                    if let newStats = try? JSONDecoder().decode(TunnelStats.self, from: data) {
                        self.missedStatsPolls = 0
                        self.live.statsReceivedOnce = true
                        // Keep the Live Activity's staleDate rolling forward
                        // while the app is alive: a session left open longer
                        // than the stale window would otherwise start claiming
                        // it doesn't know a state we are actively watching.
                        // Throttled inside the controller — this fires every 2s.
                        self.syncLiveActivity()
                        if self.live.statsChannelDown {
                            self.live.statsChannelDown = false
                            self.debugLog("stats channel recovered")
                        }
                        self.statsChannelLoggedReason = nil
                        let now = Date()
                        let dt = now.timeIntervalSince(self.prevTime)
                        if dt > 0 && self.prevTx > 0 {
                            self.live.txRate = Double(newStats.txBytes - self.prevTx) / dt
                            self.live.rxRate = Double(newStats.rxBytes - self.prevRx) / dt
                        }
                        self.prevTx = newStats.txBytes
                        self.prevRx = newStats.rxBytes
                        self.prevTime = now
                        self.live.stats = newStats

                        // VKAuth: the extension reports a fatal cookie rejection
                        // via auth_error. Surface it and stop the tunnel (we
                        // can't show a login WebView from the background).
                        if let ae = newStats.authError, !ae.isEmpty {
                            self.debugLog("VKAuth: stats.auth_error='\(ae)' — stopping tunnel")
                            self.errorMessage = "Сессия VK отклонена или истекла. Войдите заново в Настройках."
                            self.stopTunnelInternally()
                            return
                        }

                        // Sync connectedAt from extension-reported uptime so
                        // the StatsView Uptime ticker reflects how long the
                        // *tunnel* (extension's Proxy instance) has actually
                        // been running, not how long it's been since the main
                        // app last attached. Without this, iOS jetsam'ing the
                        // main app during sleep and re-launching it on next
                        // foreground used to reset the locally-stamped origin
                        // — observed in vpn.lte.0.log on 2026-05-03 where two
                        // "App launched" events at 11:56 and 12:04 collapsed
                        // a 40+ minute connected session into a "0:07" Uptime
                        // display.
                        //
                        // Only sync when the tunnel is actually .connected
                        // and the extension reports a positive uptime. The
                        // observeStatus initial-stamp fallback still seeds
                        // connectedAt for the brief window before the first
                        // stats poll responds; this just refines it once the
                        // authoritative value is available.
                        if self.status == .connected && newStats.tunnelUptimeSec > 0 {
                            let originFromExtension = now.addingTimeInterval(-TimeInterval(newStats.tunnelUptimeSec))
                            // Avoid pointless re-publishes when the value
                            // doesn't move — drift is at most a few hundred
                            // milliseconds per poll due to RPC latency, so
                            // anything <1s is just noise that would force
                            // SwiftUI to re-render TimelineView dependents.
                            if let existing = self.live.connectedAt,
                               abs(existing.timeIntervalSince(originFromExtension)) < 1 {
                                // close enough, keep current
                            } else {
                                self.live.connectedAt = originFromExtension
                            }
                        }

                        // Captcha detection and route restoration logic.
                        //
                        // Primary trigger: activeConns > 0 means the DTLS/TURN proxy
                        // successfully connected — captcha is truly resolved.
                        // This replaces the fragile 5-second time-based debounce which
                        // failed because Timer.scheduledTimer uses .default RunLoop mode
                        // and doesn't fire during SwiftUI sheet-dismiss animations.
                        let captchaURL = newStats.captchaImageURL
                        let hasCaptcha = captchaURL != nil && !captchaURL!.isEmpty

                        // Debug: log every stats poll when captcha state is relevant
                        if self.captchaPending || hasCaptcha {
                            self.debugLog("stats: hasCaptcha=\(hasCaptcha) pending=\(self.captchaPending) conns=\(newStats.activeConns)")
                        }

                        if hasCaptcha {
                            if !self.captchaPending {
                                // Only show captcha UI if there are NO active connections.
                                // If connections are alive, traffic flows and the Go-side
                                // probe goroutine will handle captcha retry automatically.
                                // Showing captcha sheet with active connections causes
                                // annoying empty-sheet loops (VK returns stale URLs).
                                if newStats.activeConns > 0 {
                                    self.debugLog("captcha DETECTED but activeConns=\(newStats.activeConns), ignoring (connections alive)")
                                } else {
                                    self.captchaPending = true
                                    self.captchaImageURL = captchaURL
                                    self.captchaSID = newStats.captchaSID
                                    self.lastCaptchaShowTime = Date()
                                    // Ask the extension for a fresh URL just in case
                                    // this stats URL is stale (e.g., app spent time in
                                    // background between Go publishing the URL and us
                                    // rendering the WebView). Does not block.
                                    self.refreshCaptchaURL()
                                    self.debugLog("captcha DETECTED, activeConns=0, refreshed URL")
                                    // DIAGNOSTIC: try URLSession to the same URL the
                                    // WebView is about to load. If URLSession works
                                    // while WebView reports "offline", the issue is
                                    // specific to WKWebView's Web Content Process,
                                    // not main-app network access.
                                    if let urlStr = captchaURL {
                                        self.runCaptchaURLSessionDiagnostic(urlString: urlStr)
                                    }
                                }
                            } else if self.captchaImageURL != captchaURL {
                                // URL changed (e.g., periodic probe got a fresh captcha URL)
                                self.captchaImageURL = captchaURL
                                self.captchaSID = newStats.captchaSID
                                self.debugLog("captcha URL CHANGED")
                            }
                        } else if self.captchaPending && newStats.activeConns > 0 {
                            // Captcha URL is empty AND we have active connections.
                            // This is the reliable signal that captcha was resolved
                            // and the proxy reconnected successfully. In full-tunnel
                            // mode there are no deferred routes to restore — tunnel
                            // settings were applied once in the extension's
                            // setTunnelNetworkSettings call after bootstrap-ready.
                            self.debugLog("captcha RESOLVED — activeConns=\(newStats.activeConns)")
                            self.captchaPending = false
                            self.captchaImageURL = nil
                            self.captchaSID = nil
                            self.lastCaptchaShowTime = nil
                            // If the auto-refresh timer is still ticking (e.g. a
                            // token was captured while overlay was visible),
                            // tear it down explicitly so it can't fire after
                            // the sheet has dismissed.
                            if self.captchaAutoRefreshTimer != nil {
                                self.debugLog("captcha auto-refresh: captcha RESOLVED, stopping timer")
                                self.stopCaptchaAutoRefresh()
                            }
                        }
                    }
                }
            }
        } catch {
            // Before, this was swallowed with "Extension might not be running"
            // — true during startup, but it also hid a permanent IPC denial for
            // the entire session. Record it; the UI shows "—" rather than a
            // fabricated 0.
            noteStatsChannelDown("sendProviderMessage failed: \(error.localizedDescription)")
        }

        // Measure internet RTT every 5th poll (~10 sec) to avoid flooding
        pingCounter += 1
        if pingCounter % 5 == 0 {
            measureInternetRTT()
        }
    }

    private func measureInternetRTT() {
        let start = CFAbsoluteTimeGetCurrent()
        let connection = NWConnection(
            host: NWEndpoint.Host("1.1.1.1"),
            port: NWEndpoint.Port(integerLiteral: 443),
            using: .tcp
        )
        let queue = DispatchQueue(label: "rtt-ping")
        var done = false
        connection.stateUpdateHandler = { [weak self] state in
            guard !done else { return }
            switch state {
            case .ready:
                done = true
                let elapsed = (CFAbsoluteTimeGetCurrent() - start) * 1000
                connection.cancel()
                self?.publishInternetRTT(.connected(milliseconds: elapsed))
            case .failed(_):
                done = true
                connection.cancel()
                self?.publishInternetRTT(.failed)
            case .cancelled:
                done = true
            default:
                break
            }
        }
        connection.start(queue: queue)

        // Timeout after 5 seconds. A connect that is still `.waiting` by then (no
        // route, a dead tunnel) never reaches `.failed` — this is where a dead
        // tunnel is SEEN, and the box must say so (InternetRTTReading).
        queue.asyncAfter(deadline: .now() + 5) { [weak self] in
            if !done {
                done = true
                connection.cancel()
                self?.publishInternetRTT(.timedOut)
            }
        }
    }

    /// Every outcome of a measurement reaches the box through the one rule — a
    /// failed or timed-out connect CLEARS it, it never leaves the last good
    /// value standing.
    private nonisolated func publishInternetRTT(_ outcome: InternetRTTReading.Outcome) {
        Task { @MainActor [weak self] in
            self?.live.internetRTTms = InternetRTTReading.value(after: outcome)
        }
    }

    // MARK: - Config Builders

    /// Thrown by parseWireGuardKey when the user-entered key can't be decoded
    /// to a 32-byte WireGuard key. `localizedDescription` is surfaced via
    /// `TunnelManager.errorMessage` and shown in the UI, so it must be
    /// understandable by a non-technical user.
    enum KeyError: Error, LocalizedError {
        case empty(field: String)
        case invalidBase64(field: String)
        case wrongLength(field: String, got: Int)
        case controlChars(field: String)

        var errorDescription: String? {
            switch self {
            case .empty(let f):
                return "\(f) is empty. Paste the Base64 key from your WireGuard config."
            case .invalidBase64(let f):
                return "\(f) is not valid Base64. Expected 44 characters ending with '=' (output of `wg genkey`)."
            case .wrongLength(let f, let got):
                return "\(f) decoded to \(got) bytes, expected 32. Did you paste the wrong key?"
            case .controlChars(let f):
                return "\(f) contains control characters and was rejected."
            }
        }
    }

    /// Convert a user-entered WireGuard key from Base64 to hex (required by
    /// wireguard-go UAPI). Tolerant of:
    ///   - leading/trailing whitespace and newlines (common when pasting
    ///     from `.conf` files or `wg genkey | pbcopy`),
    ///   - URL-safe Base64 (`-_` instead of `+/`),
    ///   - internal whitespace (via `.ignoreUnknownCharacters`).
    /// Returns a 64-char hex string on success; throws a KeyError otherwise.
    private func parseWireGuardKey(_ input: String, field: String) throws -> String {
        var cleaned = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if cleaned.isEmpty {
            throw KeyError.empty(field: field)
        }
        // Accept URL-safe Base64 by normalizing to standard alphabet.
        cleaned = cleaned
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        guard let data = Data(base64Encoded: cleaned, options: [.ignoreUnknownCharacters]) else {
            throw KeyError.invalidBase64(field: field)
        }
        guard data.count == 32 else {
            throw KeyError.wrongLength(field: field, got: data.count)
        }
        return data.map { String(format: "%02x", $0) }.joined()
    }

    /// Reject a value containing ASCII control characters (CR/LF/etc.).
    /// Free-form fields (peerAddress, allowedIPs) are interpolated verbatim into
    /// the newline-delimited wireguard-go UAPI config, so an embedded newline
    /// from an imported link/backup would inject arbitrary UAPI directives
    /// (e.g. a hidden second peer). Fail closed rather than strip.
    private func assertNoControlChars(_ v: String, field: String) throws {
        if v.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7f }) {
            throw KeyError.controlChars(field: field)
        }
    }

    private func buildUAPIConfig(config: TunnelConfig) throws -> String {
        // WRAP-A: the user enters no WireGuard keys — amurcanov's server mints
        // them via GETCONF and the extension applies the result
        // (wgWaitWrapAProvision) instead of this string. Return a harmless
        // placeholder so connect() doesn't fail Base64 validation on the empty
        // key fields.
        if config.useWrapA {
            return ""
        }
        // csqtt: no WireGuard device at all — the extension pumps raw IP
        // between the TUN and the csqtt client; the same placeholder.
        if config.useCsqtt {
            return ""
        }
        var lines: [String] = []
        lines.append("private_key=\(try parseWireGuardKey(config.privateKey, field: "Private Key"))")
        lines.append("replace_peers=true")
        lines.append("public_key=\(try parseWireGuardKey(config.peerPublicKey, field: "Peer Public Key"))")

        // Endpoint -- this is the "fake" endpoint that WireGuard will use.
        // TURNBind intercepts it, so the actual value doesn't matter much,
        // but we set it to the peer server address for correctness.
        try assertNoControlChars(config.peerAddress, field: "Peer Address")
        lines.append("endpoint=\(config.peerAddress)")

        if config.persistentKeepalive > 0 {
            lines.append("persistent_keepalive_interval=\(config.persistentKeepalive)")
        }

        for allowedIP in config.allowedIPs.split(separator: ",") {
            let trimmed = allowedIP.trimmingCharacters(in: .whitespaces)
            try assertNoControlChars(trimmed, field: "Allowed IP")
            lines.append("allowed_ip=\(trimmed)")
        }

        if let psk = config.presharedKey, !psk.isEmpty {
            lines.append("preshared_key=\(try parseWireGuardKey(psk, field: "Preshared Key"))")
        }

        return lines.joined(separator: "\n")
    }

    /// LEGACY per-install device identifier for WRAP-A GETCONF, persisted in
    /// the App Group. Until build 180 this single hidden value was THE device ID
    /// for every configuration; since 181 it lives per-server in
    /// `ServerProfile.deviceID` (editable in Settings, carried in full backups),
    /// and ServerStore seeds this value into existing WRAP-A servers on first
    /// launch. Kept as the fallback for the one case that remains: a WRAP-A
    /// server whose field is empty — the server keys the WireGuard peer + IP it
    /// mints on this value, so sending an empty one (Go would generate a
    /// throwaway per session) would re-provision the tunnel on every connect.
    /// Still NOT included in connection links: device identity, not deployment
    /// config, so two devices never collide on the server's WG-peer pool.
    private func wrapADeviceID() -> String {
        let suite = UserDefaults(suiteName: "group.com.vkturnproxy.app")
        if let existing = suite?.string(forKey: "wrapADeviceID"), !existing.isEmpty {
            return existing
        }
        let id = UUID().uuidString
        suite?.set(id, forKey: "wrapADeviceID")
        SharedLogger.shared.log("[AppDebug] WRAP-A: generated stable deviceID \(id)")
        return id
    }

    /// Per-install fallback for a csqtt profile whose Device ID is EMPTY (a
    /// restored backup or an old `servers_v1` blob — the edit screen and the
    /// link importer mint one, `init(from:)` cannot). The csqtt server binds
    /// the password to the first device id it sees, so a fresh UUID per
    /// connect would work exactly once and then be DENIED:device_mismatch
    /// (user-caught 2026-09-06); this is WRAP-A's wrapADeviceID() for csqtt.
    private func csqttFallbackDeviceID() -> String {
        let suite = UserDefaults(suiteName: "group.com.vkturnproxy.app")
        if let existing = suite?.string(forKey: "csqttDeviceID"), !existing.isEmpty {
            return existing
        }
        let id = UUID().uuidString
        suite?.set(id, forKey: "csqttDeviceID")
        SharedLogger.shared.log("[AppDebug] csqtt: generated stable fallback deviceID \(id)")
        return id
    }

    private func buildProxyConfig(
        config: TunnelConfig,
        vkHostIPs: [String: [String]],
        seededTURN: (address: String, username: String, password: String)? = nil,
        seedAddresses: [String] = []
    ) -> String {
        var dict: [String: Any] = [
            "vk_link": config.vkLink,
            "peer_addr": config.peerAddress,
            "use_dtls": config.useDTLS,
            "use_udp": config.useUDP,
            "force_legacy_captcha": config.forceLegacyCaptcha,
            "uplink_synth_mbit": config.uplinkSynthMbit,
            "uplink_synth_sec": config.uplinkSynthSec,
            "memstats_fast_ticks": config.memstatsFastTicks,
            // The once-a-minute inner traffic line — every transport reads it.
            "inner_traffic_log": config.innerTrafficLog,
            // The rate rides the config so the choice survives a reconnect; 0 = off,
            // which is exactly what the Go side's PaceOff means. The burst is not a
            // setting — it is settled at 16 KiB — but it travels with the rate so
            // the two can never be applied from different places.
            "uplink_pace_kib": config.uplinkPaceKiB,
            "uplink_pace_burst_kib": UplinkPace.burstKiB,
            "use_wrap": config.useWrap,
            "wrap_key_hex": config.wrapKeyHex,
            "use_srtp": config.useSrtp,
            "num_conns": config.effectiveNumConnections,
            "cred_pool_cooldown_seconds": config.credPoolCooldownSeconds,
            "turn_servers": config.turnServerOverrides,
            "use_cookie_auth": config.useCookieAuth
        ]
        // WRAP-A (amurcanov interop): the server provisions WireGuard via
        // GETCONF, so we send the password + a stable deviceID instead of WG
        // keys. Gated so non-WRAP-A users don't get the keys (or a generated
        // deviceID) in their proxy config at all.
        if config.useWrapA {
            dict["use_wrap_a"] = true
            dict["wrap_a_password"] = config.wrapAPassword
            // Trimmed because the field is hand-editable and pasting an ID
            // easily brings a trailing newline; a whitespace-only value must
            // count as "unset" and take the legacy fallback rather than reach
            // GETCONF as a blank identity.
            let devID = config.deviceID.trimmingCharacters(in: .whitespacesAndNewlines)
            dict["device_id"] = devID.isEmpty ? wrapADeviceID() : devID
        }
        // csqtt (stage 5): the extension routes this config to csqttStart
        // instead of wgStartVKBootstrap; peer_addr is the csqtt server. The
        // device identity is per server (minted when the mode is chosen) and
        // must stay constant — the server binds the password to it.
        if config.useCsqtt {
            dict["use_csqtt"] = true
            dict["csqtt_password"] = config.csqttPassword
            // Empty → the PERSISTENT fallback, never a one-shot UUID: the
            // server binds the password to whatever id connects first.
            let devID = config.csqttDeviceID.trimmingCharacters(in: .whitespacesAndNewlines)
            dict["csqtt_device_id"] = devID.isEmpty ? csqttFallbackDeviceID() : devID
            // Build 438: the bounded relay write (pkg/csqtt/stall.go); absent = off.
            dict["csqtt_bounded_writes"] = config.csqttBoundedWrites
            // Which protocol the server speaks; absent = 2.1.9, what every
            // config before the field meant (the bridge refuses a name it
            // does not know rather than guess).
            if !config.csqttGeneration.isEmpty {
                dict["csqtt_generation"] = config.csqttGeneration
            }
        }
        // SRTP-WRAP-S (samosvalishe/free-turn-proxy): obf profile + Client-ID on
        // the SRTP+WRAP data path. wrap_key_hex is already set above.
        if config.useWrapS {
            dict["use_wrap_s"] = true
            dict["obf_profile"] = config.obfProfile
            dict["client_id"] = config.clientID
        }
        if !vkHostIPs.isEmpty {
            dict["vk_host_ips"] = vkHostIPs
        }
        if let s = seededTURN {
            dict["seeded_turn"] = SeededTURNConfig.object(address: s.address, username: s.username,
                                                          password: s.password, addresses: seedAddresses)
        }

        guard let data = try? JSONSerialization.data(withJSONObject: dict),
              let str = String(data: data, encoding: .utf8) else {
            return "{}"
        }
        return str
    }

    /// Resolve VK API hostnames in the main-app process, where we have a
    /// fully-populated network context (DHCP/carrier DNS, sandbox-readable
    /// resolv.conf, working SCDynamicStore, etc.). The resulting host→IP
    /// map is passed to the extension via providerConfiguration so it can
    /// dial these hosts by IP — its own DNS resolution is unreliable
    /// before setTunnelNetworkSettings is called, and we deliberately
    /// don't call setTunnelNetworkSettings until after VK bootstrap.
    ///
    /// Synchronous CFHost: each host typically resolves in 10-50 ms on a
    /// healthy network. With three hosts and a strict 2s budget it adds
    /// well under a second to the connect path. If resolution fails for
    /// some host we just skip it — the extension will get whatever subset
    /// resolved and may still succeed (e.g. login.vk.ru resolved, the
    /// rest will be looked up if needed).
    /// Diagnostic: try several network paths from the main-app process
    /// at the moment captcha is detected (status = .connecting, captcha
    /// pending). The extension can clearly reach VK at this point (it's
    /// solving PoW / fetching captcha API), so the question is which
    /// main-app path also works:
    ///
    ///   1. URLSession (default) — uses iOS Reachability monitor, fast-
    ///      fails with -1009 if monitor says "no network". This is what
    ///      WKWebView uses under the hood and what fails today.
    ///   2. URLSession with waitsForConnectivity=true — tells iOS NOT to
    ///      fail on reachability, attempt the connect anyway.
    ///   3. NWConnection raw TCP — Network framework, lowest level the
    ///      main app can reach without dropping to POSIX sockets. If
    ///      this works while (1) fails, we know the network path is
    ///      open and only the Reachability monitor is lying.
    ///
    /// All three fire in parallel so we see which combination works.
    nonisolated private func runCaptchaURLSessionDiagnostic(urlString: String) {
        guard let url = URL(string: urlString), let host = url.host else { return }
        SharedLogger.shared.log("[AppDebug] [diag] starting 3-way diagnostic → \(host)")

        // 1. Default URLSession — same behavior as WKWebView.
        var request1 = URLRequest(url: url)
        request1.timeoutInterval = 8
        let session1 = URLSession(configuration: .ephemeral)
        session1.dataTask(with: request1) { _, response, error in
            if let error = error as NSError? {
                SharedLogger.shared.log("[AppDebug] [diag] (1) URLSession default: FAIL \(error.domain) code=\(error.code) — \(error.localizedDescription)")
            } else if let http = response as? HTTPURLResponse {
                SharedLogger.shared.log("[AppDebug] [diag] (1) URLSession default: OK HTTP \(http.statusCode)")
            }
        }.resume()

        // 2. URLSession with waitsForConnectivity=true — bypass the
        // Reachability fast-fail, attempt connect even if monitor says
        // "offline". timeoutIntervalForResource caps total wait so we
        // don't hang forever if the path really is dead.
        let cfg2 = URLSessionConfiguration.ephemeral
        cfg2.waitsForConnectivity = true
        cfg2.timeoutIntervalForRequest = 8
        cfg2.timeoutIntervalForResource = 10
        let session2 = URLSession(configuration: cfg2)
        var request2 = URLRequest(url: url)
        request2.timeoutInterval = 8
        session2.dataTask(with: request2) { _, response, error in
            if let error = error as NSError? {
                SharedLogger.shared.log("[AppDebug] [diag] (2) URLSession waitsForConnectivity=true: FAIL \(error.domain) code=\(error.code) — \(error.localizedDescription)")
            } else if let http = response as? HTTPURLResponse {
                SharedLogger.shared.log("[AppDebug] [diag] (2) URLSession waitsForConnectivity=true: OK HTTP \(http.statusCode)")
            }
        }.resume()

        // 3. Raw NWConnection TCP — Network framework, sidesteps URLSession's
        // pre-flight Reachability check. Just opens a TLS connection and
        // reports whether it gets to "ready" state.
        let port = NWEndpoint.Port(integerLiteral: UInt16(url.port ?? 443))
        let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(host), port: port)
        let conn = NWConnection(to: endpoint, using: .tls)
        let started = Date()
        conn.stateUpdateHandler = { state in
            switch state {
            case .ready:
                let ms = Int(Date().timeIntervalSince(started) * 1000)
                SharedLogger.shared.log("[AppDebug] [diag] (3) NWConnection TLS: READY in \(ms)ms")
                conn.cancel()
            case .failed(let err):
                SharedLogger.shared.log("[AppDebug] [diag] (3) NWConnection TLS: FAIL \(err.localizedDescription)")
                conn.cancel()
            case .waiting(let err):
                SharedLogger.shared.log("[AppDebug] [diag] (3) NWConnection TLS: WAITING — \(err.localizedDescription)")
            default:
                break
            }
        }
        conn.start(queue: .global(qos: .userInitiated))
        // Hard cap — cancel after 8s if we never reached ready/failed.
        DispatchQueue.global().asyncAfter(deadline: .now() + 8) {
            if conn.state != .cancelled {
                SharedLogger.shared.log("[AppDebug] [diag] (3) NWConnection TLS: TIMED OUT in current state \(conn.state)")
                conn.cancel()
            }
        }
    }

    // MARK: - Pre-bootstrap captcha probe

    enum ProbeResult {
        case ok(address: String, username: String, password: String, addresses: [String])
        case captcha(url: String, sid: String, ts: Double, attempt: Double, token1: String, clientID: String, isRateLimit: Bool)
        case cookieRejected(message: String)
        case callUnavailable(code: Int, message: String)
        /// `message` is for the user's own screen; `log` is what may be
        /// written to the log file. 🚫 Never the other way round: a message
        /// can carry a service's own words (a WorkSpace refusal has quoted
        /// the session key back), and the log file is what users send us.
        case error(message: String, log: String)
    }

    /// Calls Go-side wgProbeVKCreds. Returns parsed result. Synchronous,
    /// runs on a background queue (Task.detached) — CFHost / TLS / VK API
    /// over uTLS together can take several seconds.
    nonisolated private func probeVKCreds(
        linkID: String,
        vkHostIPsJSON: String,
        savedSID: String = "",
        savedKey: String = "",
        savedToken1: String = "",
        savedClientID: String = "",
        savedTs: Double = 0,
        savedAttempt: Double = 0
    ) async -> ProbeResult {
        return await Task.detached(priority: .userInitiated) {
            // Set here rather than at the call sites: this is the only funnel to
            // wgProbeVKCreds, so no present or future caller can forget it.
            //
            // It has to be set at all because the flag is process-global in Go
            // and the app and the extension are separate processes — the
            // extension gets it from ProxyConfig, the app has to say so itself.
            // Without this the probe, which runs FIRST and often supplies the
            // only credential needed, always took the captcha-free path and the
            // setting looked as if it worked only sometimes (device log 30.07).
            wgSetForceLegacyCaptcha(
                UserDefaults.standard.bool(forKey: "forceLegacyCaptcha") ? 1 : 0)
            let cResult: UnsafePointer<CChar>? = linkID.withCString { l in
                vkHostIPsJSON.withCString { h in
                    savedSID.withCString { s in
                        savedKey.withCString { k in
                            savedToken1.withCString { t in
                                savedClientID.withCString { c in
                                    wgProbeVKCreds(l, h, s, k, t, c, savedTs, savedAttempt)
                                }
                            }
                        }
                    }
                }
            }
            guard let cResult = cResult else {
                return ProbeResult.error(message: "wgProbeVKCreds returned NULL", log: "wgProbeVKCreds returned NULL")
            }
            let jsonStr = String(cString: cResult)
            free(UnsafeMutableRawPointer(mutating: cResult))

            guard let data = jsonStr.data(using: .utf8),
                  let dict = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                return ProbeResult.error(message: "wgProbeVKCreds invalid JSON: \(jsonStr.prefix(200))",
                                         log: "wgProbeVKCreds invalid JSON (\(jsonStr.count) characters)")
            }
            let status = dict["status"] as? String ?? ""
            switch status {
            case "ok":
                return .ok(
                    address: dict["turn_address"] as? String ?? "",
                    username: dict["turn_username"] as? String ?? "",
                    password: dict["turn_password"] as? String ?? "",
                    addresses: SeededTURNConfig.probeAddresses(dict["turn_addresses"])
                )
            case "captcha":
                return .captcha(
                    url: dict["captcha_url"] as? String ?? "",
                    sid: dict["sid"] as? String ?? "",
                    ts: dict["ts"] as? Double ?? 0,
                    attempt: dict["attempt"] as? Double ?? 0,
                    token1: dict["token1"] as? String ?? "",
                    clientID: dict["client_id"] as? String ?? "",
                    isRateLimit: dict["is_rate_limit"] as? Bool ?? false
                )
            default:
                let msg = dict["message"] as? String ?? "unknown probe error"
                if (dict["cookie_rejected"] as? Bool) == true {
                    return .cookieRejected(message: msg)
                }
                if (dict["call_unavailable"] as? Bool) == true {
                    return .callUnavailable(code: dict["code"] as? Int ?? 0, message: msg)
                }
                // The bridge's words for the log; without them nothing of the
                // message is written, only that there was one.
                return .error(message: msg, log: dict["log"] as? String ?? "a probe error with no words for the log")
            }
        }.value
    }

    /// Resolve VK API hostnames in the main-app process. Returns the
    /// FULL list of IPv4 addresses for each host so the extension can
    /// fall through them on connect failure — relying on a single IP
    /// is brittle when VK rotates DNS A-records or when an upstream
    /// network path to one specific IP is temporarily unreachable.
    /// Which names is CallListRules.hostsResolvedBeforeStart's to say; this
    /// asks them one after another and takes as long as the resolver does.
    nonisolated private func resolveVKHosts(_ hosts: [String]) -> [String: [String]] {
        var resolved: [String: [String]] = [:]
        for host in hosts {
            let ips = resolveHost(host)
            if !ips.isEmpty {
                resolved[host] = ips
            }
        }
        return resolved
    }

    /// How long the start without UI gives the pre-resolution, all names
    /// together. A healthy resolver answers each in 30–100 ms.
    private static let uiLessPreResolveBudget: TimeInterval = 3

    /// The ONE pre-resolution, for every way a start begins — the Connect
    /// button's and the one without UI. What it returns goes to the probe (as
    /// JSON) and to the extension (applyConfigurationAndStart), both.
    ///
    /// `within` nil: one name after another, as long as it takes. Otherwise
    /// all names at once and only what answered inside the bound
    /// (BoundedLookups).
    private func preResolveHosts(config: TunnelConfig, within: TimeInterval?) async -> [String: [String]] {
        let hosts = CallListRules.hostsResolvedBeforeStart(
            useCookieAuth: config.useCookieAuth, link: config.vkLink,
            overrideHosts: TunnelConfig.turnOverrideHosts(config.turnServerOverrides))
        return await Task.detached(priority: .userInitiated) { [self] in
            guard let within else { return self.resolveVKHosts(hosts) }
            return BoundedLookups.gather(hosts, within: within) { self.resolveHost($0) }
        }.value
    }

    /// The map as the probe takes it; "" for an empty one (the probe then
    /// empties its own).
    nonisolated private static func hostIPsJSON(_ vkHostIPs: [String: [String]]) -> String {
        if !vkHostIPs.isEmpty,
           let data = try? JSONSerialization.data(withJSONObject: vkHostIPs),
           let str = String(data: data, encoding: .utf8) {
            return str
        }
        return ""
    }

    /// One name's IPv4 addresses, by the system's resolver; none if it gave none.
    nonisolated private func resolveHost(_ host: String) -> [String] {
        do {
            let cfhost = CFHostCreateWithName(nil, host as CFString).takeRetainedValue()
            var info: DarwinBoolean = false
            guard CFHostStartInfoResolution(cfhost, .addresses, nil),
                  let addrs = CFHostGetAddressing(cfhost, &info)?.takeUnretainedValue() as? [Data] else {
                return []
            }
            var ips: [String] = []
            for addrData in addrs {
                let ip: String? = addrData.withUnsafeBytes { (ptr: UnsafeRawBufferPointer) -> String? in
                    guard let saPtr = ptr.baseAddress?.assumingMemoryBound(to: sockaddr.self) else {
                        return nil
                    }
                    if saPtr.pointee.sa_family == sa_family_t(AF_INET) {
                        let sin = saPtr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                        var addr = sin.sin_addr
                        var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                        if inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                            return String(cString: buf)
                        }
                    }
                    return nil
                }
                if let ip = ip, !ips.contains(ip) {
                    ips.append(ip)
                }
            }
            return ips
        }
    }

    /// DIAGNOSTIC (build 167): logs every network interface and the address
    /// family (IPv4 / IPv6) of each of its addresses, plus up/running/loopback
    /// flags, and a summary of whether any NON-loopback IPv4/IPv6 address
    /// exists. Called unconditionally right before the pre-bootstrap VK
    /// resolve+dial so a "can't assign requested address" (EADDRNOTAVAIL)
    /// failure can be tied to whether the device actually has a usable IPv4
    /// source address at that moment. getifaddrs is a sub-millisecond syscall.
    nonisolated private func logNetworkInterfaces() {
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0, let first = ifap else {
            SharedLogger.shared.log("[AppDebug] netif: getifaddrs failed (errno \(errno))")
            return
        }
        defer { freeifaddrs(ifap) }

        var entries: [String] = []
        var hasGlobalIPv4 = false
        var hasGlobalIPv6 = false
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = ptr {
            ptr = cur.pointee.ifa_next
            let ifa = cur.pointee
            guard let sa = ifa.ifa_addr else { continue }
            let family = sa.pointee.sa_family
            let name = String(cString: ifa.ifa_name)
            let flags = ifa.ifa_flags
            let up = (flags & UInt32(IFF_UP)) != 0
            let running = (flags & UInt32(IFF_RUNNING)) != 0
            let loopback = (flags & UInt32(IFF_LOOPBACK)) != 0

            var famLabel = ""
            var addrStr = ""
            if family == sa_family_t(AF_INET) {
                famLabel = "IPv4"
                var a = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
                var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                if inet_ntop(AF_INET, &a, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                    addrStr = String(cString: buf)
                }
                if !loopback { hasGlobalIPv4 = true }
            } else if family == sa_family_t(AF_INET6) {
                famLabel = "IPv6"
                var a = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee.sin6_addr }
                var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                if inet_ntop(AF_INET6, &a, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil {
                    addrStr = String(cString: buf)
                }
                if !loopback { hasGlobalIPv6 = true }
            } else {
                continue  // skip AF_LINK and other non-IP families
            }
            let fl = "\(up ? "U" : "-")\(running ? "R" : "-")\(loopback ? "L" : "-")"
            entries.append("\(name)/\(famLabel)/\(fl) \(addrStr)")
        }
        SharedLogger.shared.log("[AppDebug] netif (non-loopback IPv4=\(hasGlobalIPv4) IPv6=\(hasGlobalIPv6)): \(entries.joined(separator: " | "))")
    }

    /// DIAGNOSTIC (build 168): source-selection probe. Does a UDP "connect"
    /// (route+source selection only — NO packets are sent) to a public IPv4 VK
    /// destination and logs which LOCAL source address the kernel would pick for
    /// it — or the errno if it can't (EADDRNOTAVAIL = "can't assign requested
    /// address" = no usable IPv4 source, the exact failure we're chasing). Also
    /// probes a reference IPv6 destination for contrast. Runs in the main-app
    /// pre-bootstrap window where the VK cred fetch actually dials.
    nonisolated private func logSourceSelection(_ vkHostIPs: [String: [String]]) {
        let v4Dest = vkHostIPs["api.vk.ru"]?.first
            ?? vkHostIPs["login.vk.ru"]?.first
            ?? vkHostIPs.values.first(where: { !$0.isEmpty })?.first
            ?? "1.1.1.1"
        let v4 = probeSourceV4(dest: v4Dest, port: 443)
        let v6 = probeSourceV6(dest: "2606:4700:4700::1111", port: 443)
        SharedLogger.shared.log("[AppDebug] src-probe: IPv4→\(v4Dest):443 source=\(v4) | IPv6→[2606:4700:4700::1111]:443 source=\(v6)")
    }

    /// UDP4 connect (no packets) → the local IPv4 source the kernel selects for
    /// `dest`, or "connect-errno=N(...)" (49 = EADDRNOTAVAIL = no IPv4 source).
    nonisolated private func probeSourceV4(dest: String, port: UInt16) -> String {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        if fd < 0 { return "socket-errno=\(errno)" }
        defer { close(fd) }
        var sa = sockaddr_in()
        sa.sin_family = sa_family_t(AF_INET)
        sa.sin_port = port.bigEndian
        let pton = dest.withCString { inet_pton(AF_INET, $0, &sa.sin_addr) }
        if pton != 1 { return "bad-dest(\(dest))" }
        let c = withUnsafePointer(to: &sa) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if c != 0 { let e = errno; return "connect-errno=\(e)(\(String(cString: strerror(e))))" }
        var local = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let g = withUnsafeMutablePointer(to: &local) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
        }
        if g != 0 { return "getsockname-errno=\(errno)" }
        var addr = local.sin_addr
        var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        _ = inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN))
        return "\(String(cString: buf)):\(UInt16(bigEndian: local.sin_port))"
    }

    /// UDP6 counterpart of probeSourceV4.
    nonisolated private func probeSourceV6(dest: String, port: UInt16) -> String {
        let fd = socket(AF_INET6, SOCK_DGRAM, 0)
        if fd < 0 { return "socket-errno=\(errno)" }
        defer { close(fd) }
        var sa = sockaddr_in6()
        sa.sin6_family = sa_family_t(AF_INET6)
        sa.sin6_port = port.bigEndian
        let pton = dest.withCString { inet_pton(AF_INET6, $0, &sa.sin6_addr) }
        if pton != 1 { return "bad-dest(\(dest))" }
        let c = withUnsafePointer(to: &sa) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
        if c != 0 { let e = errno; return "connect-errno=\(e)(\(String(cString: strerror(e))))" }
        var local = sockaddr_in6()
        var len = socklen_t(MemoryLayout<sockaddr_in6>.size)
        let g = withUnsafeMutablePointer(to: &local) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
        }
        if g != 0 { return "getsockname-errno=\(errno)" }
        var addr = local.sin6_addr
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        _ = inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN))
        return "[\(String(cString: buf))]:\(UInt16(bigEndian: local.sin6_port))"
    }

    /// Diagnostic: try a TCP+TLS handshake from the main-app process to
    /// each pre-resolved IP. Logs whether the IP is reachable from this
    /// network. If main app reports the same "no route to host" — the IP
    /// genuinely isn't reachable, not an extension routing bug.
    nonisolated private func diagnoseIPReachability(_ hostIPs: [String: [String]]) {
        for (host, ips) in hostIPs {
            for ip in ips {
                guard let url = URL(string: "https://\(ip)/") else { continue }
                var request = URLRequest(url: url)
                request.setValue(host, forHTTPHeaderField: "Host")
                request.timeoutInterval = 5
                let session = URLSession(configuration: .ephemeral)
                SharedLogger.shared.log("[AppDebug] [diag] reachability ping → \(host) @ \(ip)")
                let task = session.dataTask(with: request) { _, response, error in
                    if let error = error as NSError? {
                        SharedLogger.shared.log("[AppDebug] [diag] \(host) @ \(ip): FAIL \(error.domain) code=\(error.code) — \(error.localizedDescription)")
                    } else if let http = response as? HTTPURLResponse {
                        SharedLogger.shared.log("[AppDebug] [diag] \(host) @ \(ip): OK HTTP \(http.statusCode)")
                    } else {
                        SharedLogger.shared.log("[AppDebug] [diag] \(host) @ \(ip): no response, no error")
                    }
                }
                task.resume()
            }
        }
    }

}

// MARK: - Tunnel Configuration Model

struct TunnelConfig {
    // WireGuard
    var privateKey: String = ""
    var peerPublicKey: String = ""
    var presharedKey: String?
    var tunnelAddress: String = "192.168.102.3/24"
    var dnsServers: String = "1.1.1.1"
    var allowedIPs: String = "0.0.0.0/0"
    var mtu: String = String(TunnelMTU.standard)
    /// True when the user set the MTU by hand (Settings › Advanced). It decides
    /// precedence on SRTP-WRAP-A only: without it the server's GETCONF value
    /// wins as it always has, with it the user's number does — otherwise the
    /// setting would silently do nothing on exactly those servers.
    var mtuExplicit: Bool = false
    var persistentKeepalive: Int = 25

    // Proxy
    var vkLink: String = ""  // primary call link (first line); anon + serverAddress
    // All call links (cookie/VKAuth mode): each adds 2 TURN relays. First == vkLink.
    var cookieLinks: [String] = []
    var peerAddress: String = ""  // vk-turn-proxy server host:port
    var useDTLS: Bool = true
    // WRAP layer: ChaCha20-XOR every UDP packet between DTLS and TURN
    // ChannelData so VK's payload classifier can't recognise DTLS+WG
    // and tag the destination endpoint. Requires the configured
    // peerAddress to be a server running cacggghp/vk-turn-proxy with
    // matching -wrap and -wrap-key — without that, DTLS handshake
    // fails (server XOR's plain bytes, garbage hits DTLS state machine).
    var useWrap: Bool = false
    // 32-byte ChaCha20 key as 64 hex chars; required when useWrap=true,
    // must match the server's -wrap-key value exactly.
    var wrapKeyHex: String = ""
    // SRTP transport: frames tunnel traffic as DTLS+SRTP+RTP so VK's
    // TURN-relay content classifier sees it as legitimate WebRTC media
    // and does not apply the per-allocation shape policy. Requires the
    // peer server (peerAddress above) to be running anton48/vk-turn-
    // proxy add-server-srtp-layer with the -srtp flag — typically on a
    // separate port from the legacy DTLS+WG listener. Empirical 2026-
    // 05-19/20: sustained 200+ KB/s per conn with 0% loss; 30-conn
    // production layout yields ~50 Mbps total tunnel throughput (vs
    // ~2 Mbps for the standard DTLS+WG path).
    var useSrtp: Bool = false
    // WRAP-A (amurcanov-compatible) 4th transport mode. The peer is
    // amurcanov's proxy-turn-vk-android server; it provisions our WireGuard
    // keypair + IP via GETCONF over a WRAP-A+DTLS channel, so the user enters
    // NO WG keys — only peerAddress + wrapAPassword. NOT SRTP despite the UI
    // grouping. See pkg/proxy/wrapa.go + getconf.go; the extension fetches the
    // minted config via wgWaitWrapAProvision after bootstrap.
    var useWrapA: Bool = false
    // Shared secret for WRAP-A: HKDF input for the obfuscation key AND GETCONF
    // authentication. One field. Required when useWrapA=true.
    var wrapAPassword: String = ""
    // Device identity sent with GETCONF; the server keys the WireGuard peer +
    // tunnel IP it mints on it, so it must be stable across reconnects. A
    // per-server, user-editable field since build 181 (ServerProfile.deviceID);
    // empty falls back to the legacy App-Group value — see wrapADeviceID().
    var deviceID: String = ""
    // SRTP-WRAP-S (samosvalishe/free-turn-proxy interop): obf-profile
    // (rtpopus/rtpopus2/rtpopus3) + a Client-ID record over the SRTP+WRAP data
    // path. Reuses wrapKeyHex as the shared key; the user still enters WG keys.
    var useWrapS: Bool = false
    var obfProfile: String = "rtpopus"
    var clientID: String = ""
    // csqtt (stage 5, 2026-09-06): amurcanov's csqtt server. The sixth
    // transport, with its OWN fields — WRAP-A (wdtt) is alive and keeps its
    // own. No WireGuard: the extension starts pkg/csqtt through csqttStart,
    // the server hands out the tunnel IP and DNS, and the user enters only
    // peerAddress + the password. The password rides proxy_config like WRAP-A's.
    var useCsqtt: Bool = false
    var csqttPassword: String = ""
    var csqttDeviceID: String = ""
    // csqtt, build 438: the bounded relay write — see ServerProfile.
    var csqttBoundedWrites: Bool = true
    // csqtt: the server's protocol generation — see ServerProfile.
    var csqttGeneration: String = ""
    // 2026-05-18 empirical: VK's new per-cred TURN allocation-rate
    // throttle (introduced ~16:00 MSK that day) applies ONLY to UDP-
    // transport allocations. 11×10 = 110 TCP-control allocations on a
    // single cred = 0 quota errors, vs ~36-58% quota errors on UDP for
    // the same cred. Blackhole rate (~58%) and shape rate (~12-17%) are
    // unchanged between transports — those mechanisms operate on the
    // forwarded UDP payload, not on the control channel. Switching to
    // TCP-control client↔relay leg restores pool stability without
    // architectural churn (no need for connsPerSlot=2 / pool=18 etc).
    // Bonus: some ISP whitelists drop UDP entirely but pass TCP, so this
    // also helps for that class of restricted networks.
    var useUDP: Bool = false
    // forceLegacyCaptcha: on-device captcha-test toggle (build 149) — skip the
    // captcha-free VK Calls path so the legacy captchaNotRobot.* solver runs.
    // Settings › Advanced › Diagnostics since build 212; before that it was
    // reachable only by hand-editing a backup. Default false → no production
    // effect.
    var forceLegacyCaptcha: Bool = false
    // uplinkSynthMbit / uplinkSynthSec: the paced synthetic uplink in
    // pkg/proxy/synth.go — a diagnostic that splits the ~19 Mbit/s upload
    // ceiling into "above SendPacket" vs "at or below it". No UI: set them by
    // hand in a backup, like forceLegacyCaptcha before build 212. Zero → off,
    // which is the shipped state. 🚨 The answer is server1's ΣUP, not the
    // phone's own line, and the server must run with -uplink-reseq=0.
    var uplinkSynthMbit: Double = 0
    var uplinkSynthSec: Int = 0
    // memstatsFastTicks: force the memstats line — and everything riding the
    // same tick, the sendCh residence histogram and the downlink reorder dump —
    // to 1 s instead of 10 s. Settings › Advanced › Diagnostics (build 229).
    // Carried here so it survives a reconnect; the live path that avoids one is
    // TunnelManager.applyMemstatsFastTicks(). Default false.
    var memstatsFastTicks: Bool = false
    // innerTrafficLog: the once-a-minute line of what the device's own traffic
    // meets inside the tunnel (connections asked / answered / silent, DNS,
    // other UDP — counts only). Settings › Advanced › Logging. Carried here so
    // it survives a reconnect; the live path is
    // TunnelManager.applyInnerTrafficLog(). Default false.
    var innerTrafficLog: Bool = false
    /// The uplink pacer's rate in KiB/s of counted bytes per allocation, 0 = off
    /// (Settings › Advanced). DEFAULT OFF — and the default lives here as well as
    /// in `UplinkPace.off`, because a config built without going through
    /// `currentConfig()` must not silently arm a shaper.
    var uplinkPaceKiB: Int = UplinkPace.off
    // VKAuth: when true, the cred path uses ONLY the logged-in VK cookie (no
    // anonymous fallback). The cookie itself lives in the Keychain
    // (VKCookieStore); this flag flows to Go via proxy_config use_cookie_auth.
    var useCookieAuth: Bool = false
    var numConnections: Int = 30 // configurable from Settings; VK allows ~10 simultaneous TURN allocations per cred set, so 30 conns spreads over ceil(N/10) = 3 cred sets plus a "+1 reserve" (4 total slots). 30 strikes a useful balance: enough parallelism for high-throughput single sessions, few enough to avoid overwhelming VK's per-IP rate-limit on cred refresh.
    // Per-slot cooldown after a failed fetch (typically captcha required).
    // Slot stays in cooldown for this long before being eligible to retry.
    // Shorter = pool recovers faster when VK cools down, longer = less VK
    // pressure but slower recovery. Default 150s — long enough for VK to
    // forget our captcha-failure rate-limit window without making real
    // failed-cred recovery feel laggy.
    var credPoolCooldownSeconds: Int = 150
    /// The TURN relay override as a LIST of host:port (2026-10-19; one entry
    /// before). Applied by the extension's pool when a credential is handed
    /// out — cached credentials included; the relays are tried in order and a
    /// relay that stops answering is marked, the next one taken. Empty = VK's.
    var turnServerOverrides: [String] = []
    /// The override field as the user wrote it, for the log alone: the parsed
    /// list drops what it cannot read and the resolved one hides the rest.
    var turnServerOverrideText: String = ""
    /// WHICH profile this config was built from. Carried so the one place that
    /// starts a tunnel can record what the session is running (SessionServer.swift).
    /// A caller cannot forget to pass it, which is the point: the previous
    /// arrangement had every SURFACE ask the store instead, and the store
    /// answers a different question.
    var serverID: UUID?
    var serverName: String = ""
}

extension TunnelConfig {
    /// Ceiling on simultaneous conns in cookie (VKAuth) mode, for `callLinks`
    /// VK call links.
    ///
    /// The okcdn TURN quota is per (burner account, relay) and sits at ~10
    /// allocations, and each call link yields 2 distinct relays — so one link
    /// supports ~20 conns on a single burner, two links ~40, and so on, up to a
    /// global ceiling of 50. Verified on device 2026-06-28: 30 conns from one
    /// burner across 3 call links.
    ///
    /// The floor of 2 keeps a configuration with no usable link from collapsing
    /// to zero conns; connect is gated on a non-empty vkLink anyway.
    static func cookieConnCap(callLinks: Int) -> Int {
        min(50, max(2, callLinks * 20))
    }

    /// Ceiling on the Connections slider in anonymous mode.
    ///
    /// 🚨 A CEILING, NOT A DEFAULT. The shipped default stays 30
    /// (`TunnelConfig.numConnections`) — decided 2026-08-09 after the N=60
    /// runs. 60 is offered to whoever wants it and is not what a fresh
    /// install gets: jetsam is peak-sensitive, the evidence for 60 is a
    /// handful of short runs rather than a soak, and in-burst GC roughly
    /// doubles between N=50 and N=60 (below). Do not re-propose raising the
    /// default without a multi-hour soak at the target N.
    ///
    /// ⚠️ AND IT IS A MEMORY BUDGET, NOT A VK LIMIT. VK issues the allocations
    /// happily — 50 on a single relay was verified 2026-08-08 with zero 486,
    /// and throughput scales linearly (59.3 / 79.1 / 98.6 Mbit/s offered at
    /// N=30/40/50, 103 at N=60). What bounds this is the Network Extension's
    /// ~50 MB jetsam budget, which kills silently and without warning.
    ///
    /// Measured peak phys_footprint — the exact number iOS jetsam evaluates,
    /// read via task_info(TASK_VM_INFO) and logged as `rss=`:
    ///
    ///   N=30 → 26.6 MB   N=40 → 32.9 MB   N=50 → 33.4 MB   N=60 → 33.8 MB
    ///
    /// The growth is not linear in N, and the flat step from 40 upward is not
    /// luck: Go's `sys` saturates at ~37 MB because GOMEMLIMIT is 35, so the
    /// runtime collects harder rather than growing. The structural per-conn
    /// cost is small — ~11.6 goroutines ≈ 48 KB of stack — while the visible
    /// jumps come from transient heap during download bursts (heap-alloc at
    /// peak is 16.8 MB at N=40, 50 AND 60), which tracks traffic, not
    /// connection count.
    ///
    /// 🚨 And raising it trades headroom for a ceiling that may not be reachable
    /// anyway: the far end frequently fails to feed even 50 conns — the pacer
    /// bound only ~25% of ticks in the 2026-08-08 evening runs. Before raising
    /// it again, run the target N and check TWO numbers in the memstats line —
    /// peak `rss` and GC cycles per tick. Under ~40 MB with no material rise in
    /// GC is safe; 42-45 MB or a clear jump in GC means GOMEMLIMIT is binding,
    /// and the question becomes that limit rather than this one.
    ///
    /// ⚠️ READ THE GC NUMBER ONLY OVER LOADED TICKS. A whole-run average is
    /// diluted by idle ones and hides the trend: 10.7/tick at N=60 becomes
    /// 54.4 restricted to ticks carrying >20k packets, and the in-burst series
    /// 25.6 / 29.7 / 46.9 / 54.4 at N=30/40/50/60 rises monotonically —
    /// invisible in the diluted figure, which once produced the wrong verdict
    /// "GC is not materially above N=50". That climb is the known precursor of
    /// the build 130-146 GC death-spiral.
    static let anonConnCap = 60

    /// The conn count actually handed to Go — the stored Connections setting,
    /// clamped by `cookieConnCap` when the cookie path is in use.
    ///
    /// Non-destructive by design: the user's stored setting is never rewritten,
    /// so raising it while a call link is temporarily missing (or switching
    /// between anonymous and cookie mode) doesn't lose it. It lives here rather
    /// than at the connect call site because it was written there first and the
    /// result was computed and then dropped — every conn above the cap reached
    /// Go, found the cookie cred pool (sized 2×links) saturated, and churned
    /// forever on "cold-start cap — parking to share instead of over-fetching"
    /// (observed 2026-07-25, 1 link + 30 conns: conns 20-29 retrying every few
    /// seconds indefinitely). As a property of the config it cannot be skipped.
    var effectiveNumConnections: Int {
        guard useCookieAuth else { return numConnections }
        return min(numConnections, Self.cookieConnCap(callLinks: cookieLinks.count))
    }
}
