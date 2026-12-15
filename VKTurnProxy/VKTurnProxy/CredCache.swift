// CredCache.swift
//
// Reads creds-pool.json from the App Group container shared with the
// Network Extension. The extension writes this file (see Go-side
// credPool.saveToDisk in pkg/proxy/creds.go) after every successful
// VK cred fetch and after every cred invalidation.
//
// Purpose on the app side: before kicking off a pre-bootstrap captcha
// probe in TunnelManager.connect(), check whether we have a still-valid
// cred cached from a recent session. If yes, use it as the seeded TURN
// cred and skip the entire VK API + captcha round-trip — most of the
// "user reconnected within ~8h" cases never need to talk to VK at all.
//
// The file is intentionally NOT cleaned up on app side. The Go side is
// the only writer; we only read. Stale entries (past their VK-encoded
// expiry) are filtered at read time by parsing the username's
// `<unix_expiry>:<key_id>` prefix per draft-uberti-behave-turn-rest.

import Foundation

/// One persisted slot. Mirrors the Go-side credCacheEntry exactly.
///
/// `last_used_at` is the most recent moment the extension saw a conn
/// holding a TURN allocation against this cred (Unix seconds, 0 = slot
/// was filled but never used — typically the "+1 reserve" slot in the
/// pool). Drives the per-slot saturation check in loadValidCred.
struct CredCacheEntry: Codable {
    let slot: Int
    let address: String
    /// Every relay VK returned WITH this credential (`address` is the first) —
    /// Go's `addresses`, 2026-10-19; absent in files from before it. HERE for
    /// the same reason as `mode` below: BackupManager encodes this struct into
    /// the backup and back into creds-pool.json on a restore, and a mirror
    /// without the field would drop the other relays on the way.
    let addresses: [String]?
    let username: String
    let password: String
    let last_used_at: Int64?
    /// Relay → the last moment a seat of this credential on THAT relay was
    /// held (Unix seconds) — Go's `used_on`, 2026-10-31: VK's quota is per
    /// (identity, relay), so the pool keeps the history per relay and asks
    /// the clock of the relay a slot dials. HERE for the same reason as
    /// `addresses`: BackupManager encodes this struct into the backup and back
    /// into creds-pool.json on a restore, and a mirror without the field
    /// would drop every relay's clock on the way. Absent in files from before
    /// it (the pool then reads `last_used_at` as every relay's).
    let used_on: [String: Int64]?
}

/// On-disk JSON shape. Mirrors the Go-side credCacheFile.
///
/// `mode` is the kind of identity the pool that wrote the file mints —
/// `CredCache.modeAnon` or `CredCache.modeCookie` (Go-side credCacheModeAnon /
/// credCacheModeCookie, build 441); absent in files from before it, which are
/// anonymous ones. It is HERE, not only in Go, because BackupManager encodes
/// this struct into the backup and back into creds-pool.json on a restore: a
/// mirror without the field dropped it on the way, and the restored file came
/// back as an anonymous one — a cookie pool refused its own creds, and an
/// account's creds restored under an anonymous connect would have seeded it.
struct CredCacheFile: Codable {
    let version: Int
    let saved_at: Int64
    let mode: String?
    let creds: [CredCacheEntry]
    /// Cookie mode's quota clocks: relay → the last moment a lease on it ended
    /// (Unix seconds) — Go's `relay_used_at`, 2026-10-20. The clock belongs to
    /// the RELAY (one account, one quota of ten per relay), not to a slot, so it
    /// lives beside the entries and outlives the slots that were dropped. HERE
    /// for the same reason as `mode` and `addresses`: BackupManager encodes this
    /// struct into the backup and back into creds-pool.json on a restore, and a
    /// mirror without the field would drop every clock on the way. Absent in
    /// files from before it (the Go pool then migrates the entries' own history).
    let relay_used_at: [String: Int64]?
    /// The relay leg the stamps in this file were made over — Go's `relay_leg`
    /// ("tcp" / "udp"), 2026-12-14. A stamp of use written AND read over TCP
    /// holds `CredCache.tcpSaturationCooldown`, not the ten minutes: over TCP
    /// the relay's own TCP gives a vanished client up within about two minutes.
    /// Absent in files from before it, and in a file that still carries another
    /// leg's stamps — every stamp there keeps the ten minutes. HERE for the same
    /// reason as `mode`: BackupManager encodes this struct into the backup and
    /// back into creds-pool.json on a restore.
    let relay_leg: String?
    /// Cookie mode: relay → the last 486 on it that was saturation (Unix
    /// seconds) — Go's `relay_refused_at`, 2026-12-14. The pool tells a refusal
    /// (ten minutes whatever the leg: the account's quota, which another device
    /// may hold) from a use. Carried here for the backup round trip; the seed
    /// rule below reads the entries' own last use and not this.
    let relay_refused_at: [String: Int64]?
}

/// The decoder, by hand for ONE reason: `creds` may be null. A pool that has no
/// credential left still writes a file worth keeping — the relays' clocks and
/// refusals — and Go wrote its empty list as `null` until 2026-12-15; the
/// synthesized decoder threw on it, and BackupManager's `try?` then left the
/// whole cache out of a backup without a word. Null and absent are an empty
/// list. (In an extension, so that the memberwise initializer stays.)
extension CredCacheFile {
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        version = try c.decode(Int.self, forKey: .version)
        saved_at = try c.decode(Int64.self, forKey: .saved_at)
        mode = try c.decodeIfPresent(String.self, forKey: .mode)
        creds = try c.decodeIfPresent([CredCacheEntry].self, forKey: .creds) ?? []
        relay_used_at = try c.decodeIfPresent([String: Int64].self, forKey: .relay_used_at)
        relay_leg = try c.decodeIfPresent(String.self, forKey: .relay_leg)
        relay_refused_at = try c.decodeIfPresent([String: Int64].self, forKey: .relay_refused_at)
    }
}

enum CredCache {
    /// Schema version we recognize. Files with a different version are
    /// treated as absent — Go side will rewrite when the extension next
    /// runs, after which the app sees the supported format.
    ///
    /// Bumped to 2 with per-entry last_used_at, replacing a coarser
    /// file-level cooldown that masked the "+1 reserve" slot's
    /// availability after recent disconnects.
    static let supportedVersion = 2

    /// Safety margin before the username-encoded expiry at which we stop
    /// trusting a cached cred. Aligned with the Go-side credExpiryBuffer
    /// (`pkg/proxy/creds.go`, also 30 min) so a cred that passes the
    /// app-side check is also one the extension will keep using past
    /// bootstrap.
    ///
    /// Earlier this was 60s on the theory that "60s is enough for the
    /// extension to seed slot 0 and open the first DTLS+TURN session."
    /// vpn.wifi.7.log on 2026-05-02 showed why that's wrong:
    ///
    ///   - User did Disconnect → immediate Connect
    ///   - All slots loaded from disk were either within their
    ///     saturation cooldown (recent active conns, ~1m22s ago) or
    ///     close to expiry. Slot 1 had 6m17s left — passed the old 60s
    ///     guard, was returned as the seed.
    ///   - Go side received the seed, but its 30-min expiry buffer
    ///     rejected the cred as "expiring within 30m0s, skipping". The
    ///     seeded slot 0 was now non-fresh from get()'s perspective.
    ///   - First conn fell into Phase 2 fetch (need fresh cred), which
    ///     surfaced VK's hostile-mode captcha (slider:ERROR).
    ///   - WebView fallback fired, but `startTunnel` had already
    ///     transitioned NEVPNStatus to .connecting; iOS preliminary
    ///     route changes left the WebView with no usable internet
    ///     (main-app diag: "Internet connection appears to be offline"),
    ///     captcha never displayed, bootstrap timed out.
    ///
    /// With the guard at 30 min, the borderline cred is recognised here
    /// as unusable; loadValidCred returns nil; TunnelManager.connect
    /// runs the pre-bootstrap captcha probe in main-app context BEFORE
    /// startTunnel — and main-app context still has working internet.
    /// Captcha auto-solves or falls back to a WebView that can actually
    /// load. Worst case the user solves the captcha manually; either
    /// way the tunnel comes up with a long-lived cred instead of one
    /// the extension will throw away in 6 minutes.
    static let expiryGuard: TimeInterval = 30 * 60

    /// Per-slot saturation cooldown. VK allocates at most 10 concurrent
    /// TURN allocations per cred set, with each allocation's server-side
    /// lifetime ~600s. When a session ends, pion's Refresh(lifetime=0)
    /// over UDP is best-effort — VK frequently keeps the previous
    /// session's allocations live until they expire. Reusing the same
    /// cred within that window 486s every bootstrap allocation, and the
    /// extension can't recover before iOS kills it on startTunnel
    /// timeout (~17s observed).
    ///
    /// Slots with last_used_at == 0 (background-grower-filled but never
    /// used by any conn) are safe regardless of file age: VK has no
    /// allocations on them. The "+1 reserve" slot is the typical case.
    ///
    /// vpn.wifi.9.log on 2026-05-01 showed the failure mode this fixes:
    /// reconnect 6 minutes after disconnect entered an infinite
    /// preparing → connecting → disconnecting loop because the only
    /// persisted slot was reused with VK's lingering allocations.
    static let saturationCooldown: TimeInterval = 600

    /// The cooldown for a stamp written over a TCP relay leg when the connect
    /// about to be made is over TCP too — Go's `tcpFileStampHold`, the same
    /// number the pool applies to the same file: the two minutes and eight
    /// seconds within which VK's relay lets a vanished TCP client's seat go
    /// (measured 2026-12-12), and the minute by which a kill can come behind the
    /// last save. With the ten minutes above, a reconnect a few minutes behind a
    /// stop found no usable cred here and went to VK for a fresh one — which the
    /// pool then held on the same clock anyway.
    static let tcpSaturationCooldown: TimeInterval = 190

    /// Go's word for a TCP relay leg in the file.
    static let legTCP = "tcp"

    /// The cooldown that applies to this file's stamps for a connect whose
    /// relay leg is TCP (`relayLegTCP`) or UDP. Written AND read over TCP: the
    /// short one; anything else — a file written over UDP, one that does not
    /// say, a connect over UDP — the ten minutes.
    static func cooldown(for f: CredCacheFile, relayLegTCP: Bool) -> TimeInterval {
        relayLegTCP && f.relay_leg == legTCP ? tcpSaturationCooldown : saturationCooldown
    }

    /// The two modes a cache file can be in — the Go pool's words.
    static let modeAnon = "anon"
    static let modeCookie = "cookie"

    /// The mode a connect is in, in the file's words.
    static func mode(useCookieAuth: Bool) -> String { useCookieAuth ? modeCookie : modeAnon }

    /// Is this file the current mode's? The Go pool's rule exactly: a file
    /// without the field is an anonymous one. The other mode's file gives NO
    /// seed — an account's cred seeded into an anonymous session deanonymises
    /// the account; the guard in connect clears the cache on a mode CHANGE, but
    /// a restored backup never changed it.
    static func fileIsForMode(_ f: CredCacheFile, useCookieAuth: Bool) -> Bool {
        (f.mode ?? modeAnon) == mode(useCookieAuth: useCookieAuth)
    }

    /// The cache file of the pool a connect will run — in the App Group
    /// container, beside vpn.log: the native transports' creds-pool.json, or
    /// csqtt's own creds-pool-csqtt.json (TurnCacheFiles). The seed is read
    /// from the file the pool itself loads. Read from the native file whatever
    /// the transport, a csqtt start was seeded with a credential by the NATIVE
    /// pool's stamps, minutes older than the csqtt pool's own.
    static func cacheURL(csqtt: Bool) -> URL? {
        FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: "group.com.vkturnproxy.app"
        )?.appendingPathComponent(TurnCacheFiles.name(csqtt: csqtt))
    }

    /// Loads the cache and returns the first valid cred (any slot), or
    /// nil if the file is missing, unreadable, version-mismatched, the other
    /// mode's, or every entry is expired/expiring soon.
    ///
    /// Validity check: parses `<unix_expiry>:<key_id>` from username,
    /// requires `expiry - now > 60s`. Malformed usernames are skipped.
    static func loadValidCred(useCookieAuth: Bool, relayLegTCP: Bool, csqtt: Bool) -> (address: String, username: String, password: String)? {
        guard let url = cacheURL(csqtt: csqtt) else { return nil }
        guard let data = try? Data(contentsOf: url) else { return nil }
        guard let f = try? JSONDecoder().decode(CredCacheFile.self, from: data) else {
            return nil
        }
        return validCred(in: f, now: Date().timeIntervalSince1970, useCookieAuth: useCookieAuth, relayLegTCP: relayLegTCP)
    }

    /// The decision behind loadValidCred, on a decoded file: Foundation only, so
    /// the swiftcheck harness runs it on fixtures.
    static func validCred(in f: CredCacheFile, now: TimeInterval, useCookieAuth: Bool, relayLegTCP: Bool) -> (address: String, username: String, password: String)? {
        guard f.version == supportedVersion else { return nil }
        guard fileIsForMode(f, useCookieAuth: useCookieAuth) else {
            SharedLogger.shared.log("[AppDebug] CredCache: the cache holds \(f.mode ?? modeAnon) identities and this connect is \(mode(useCookieAuth: useCookieAuth)) — no seed from it")
            return nil
        }

        var skipReasons: [String] = []
        let cooldown = cooldown(for: f, relayLegTCP: relayLegTCP)

        for entry in f.creds {
            // Username format per draft-uberti-behave-turn-rest is
            // "<unix_expiry_timestamp>:<key_id>". Anything else means
            // the Go side wrote something we don't recognize — skip
            // rather than crashing on it.
            guard let colonIdx = entry.username.firstIndex(of: ":") else {
                skipReasons.append("slot \(entry.slot) malformed username")
                continue
            }
            let expiryStr = String(entry.username[..<colonIdx])
            // The username comes from an imported backup (BackupManager writes
            // config.turnPool to creds-pool.json verbatim), so the expiry is
            // untrusted. Reject non-finite (NaN / ±Inf) and out-of-range values
            // before ANY `Int(expiry - now)` conversion below — Int(Double)
            // traps on NaN/Inf/overflow, which would crash the app on every
            // connect until the cache is manually reset. Upper bound
            // 4_102_444_800 = 2100-01-01 UTC (a real TURN expiry is now + ~8h).
            guard let expiry = Double(expiryStr), expiry.isFinite,
                  expiry > 0, expiry < 4_102_444_800 else {
                skipReasons.append("slot \(entry.slot) unparseable/implausible expiry")
                continue
            }
            if expiry - now <= expiryGuard {
                skipReasons.append("slot \(entry.slot) expiring in \(Int(expiry - now))s")
                continue
            }

            // Per-slot saturation check. last_used_at == 0 (or absent)
            // means the slot was filled but no conn ever held a TURN
            // allocation on it — typical of the "+1 reserve" slot —
            // and is safe to use regardless of how recent the file is.
            if let lastUsed = entry.last_used_at, lastUsed > 0 {
                let sinceUse = now - TimeInterval(lastUsed)
                if sinceUse >= 0 && sinceUse < cooldown {
                    skipReasons.append("slot \(entry.slot) last used \(Int(sinceUse))s ago")
                    continue
                }
            }

            // First entry that passes all checks wins.
            SharedLogger.shared.log("[AppDebug] CredCache: using slot \(entry.slot) (addr=\(entry.address), expires in \(Int(expiry - now))s, last_used_at=\(entry.last_used_at ?? 0))")
            return (entry.address, entry.username, entry.password)
        }

        if !skipReasons.isEmpty {
            SharedLogger.shared.log("[AppDebug] CredCache: no usable cached cred — skipped: \(skipReasons.joined(separator: ", "))")
        }
        return nil
    }
}
