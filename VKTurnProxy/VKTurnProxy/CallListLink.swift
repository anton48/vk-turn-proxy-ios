import Foundation

// A `vkturnproxy://` link that carries the VK call links ALONE
// (anton48/vk-turn-proxy-ios#119).
//
// The envelope is the connection link's own — `{version, type, settings}` in
// base64 behind `vkturnproxy://import?data=` — and `type` says which payload it
// is: "connection" adds a server, "calls" replaces the GLOBAL call list and
// touches no server. One such link serves a whole group: it holds no key.
//
// 🚫 The kind is decided by `type` and by nothing else. A connection payload
// that lacks its server is an ERROR, never a call-list update: if the absence
// of a field chose the action, a truncated server link would replace the calls
// in silence.
//
// Foundation only, so tools/swiftcheck RUNS all of it: the dispatch, the line
// rules, the wording and the write into UserDefaults.

/// The `settings` of a "calls" payload.
struct CallListSettings: Codable, Equatable {
    /// The call links, one per line — the same field and the same shape as the
    /// global setting it replaces.
    let vkLink: String
    /// Optional: the "Use VK account (cookie) auth" switch. Absent keeps the
    /// device's own.
    var vkAuth: Bool? = nil
}

struct CallListLink: Codable, Equatable {
    let version: Int
    let type: String
    let settings: CallListSettings
}

/// A "calls" payload that passed every rule: what the confirmation shows and
/// what Import writes are this one value.
struct CallListImport: Equatable {
    /// The accepted call links, in the link's order, each once.
    let links: [String]
    /// Lines of the payload that are not VK call links. They are left out and
    /// the confirmation says how many.
    let skipped: Int
    let vkAuth: Bool?
    /// How many of `links` are VK WorkSpace links — joined as a guest, and
    /// only outside cookie mode; the confirmation says so.
    var workspace: Int = 0
}

/// Which service a call link belongs to — which way its credentials are got.
enum CallLinkKind: Equatable {
    /// A VK call: the signed-in account in cookie mode.
    case vk
    /// A VK WorkSpace (VK Teams) call: a guest join, no VK account.
    case workspace
}

enum LinkPayloadKind: Equatable {
    case connection
    case calls
}

enum LinkPayloadError: Error, Equatable, LocalizedError {
    case notJSON(String)
    case version(Int)
    case unknownType(String)
    case noCallLinks(skipped: Int)
    case tooManyCallLinks(Int)

    var errorDescription: String? {
        switch self {
        case .notJSON(let detail):
            return "Connection link JSON: \(detail)"
        case .version(let v):
            return "Link version \(v) is not supported by this build."
        case .unknownType(let t):
            // The type is the sender's text: letters, digits, - and _ only, and
            // not much of it, before it goes into an alert.
            let shown = String(t.filter { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" }.prefix(24))
            return "Unknown link type '\(shown)' (this build knows 'connection' and 'calls')"
        case .noCallLinks(let skipped):
            return skipped == 0
                ? "The link carries no VK call link."
                : "None of the link's \(skipped) line\(skipped == 1 ? "" : "s") is a VK call link."
        case .tooManyCallLinks(let n):
            return "The link carries \(n) call links; at most \(CallListRules.maxLinks) are accepted."
        }
    }
}

enum LinkPayload {
    static let connectionType = "connection"
    static let callsType = "calls"

    private struct Envelope: Decodable {
        let version: Int
        let type: String
    }

    /// Which payload this is — from the envelope alone, before any `settings`
    /// is decoded, so a payload is never tried as one kind and then as another.
    static func kind(of data: Data, supportedVersion: Int) throws -> LinkPayloadKind {
        let envelope: Envelope
        do {
            envelope = try JSONDecoder().decode(Envelope.self, from: data)
        } catch {
            throw LinkPayloadError.notJSON(error.localizedDescription)
        }
        guard envelope.version == supportedVersion else {
            throw LinkPayloadError.version(envelope.version)
        }
        switch envelope.type {
        case connectionType: return .connection
        case callsType: return .calls
        default: throw LinkPayloadError.unknownType(envelope.type)
        }
    }
}

enum CallListRules {
    /// One call link is two relays and about twenty connections, and the app
    /// caps a tunnel at fifty: twenty links are spares many times over. More
    /// than that in one link is refused whole — a list cut short in silence
    /// would look complete.
    static let maxLinks = 20

    static let vkLinkKey = "vkLink"
    static let vkAuthKey = "VKAuth"

    /// The host of a VK WorkSpace call link — what makes a link that kind, here
    /// and in Go (creds_workspace.go's workspaceCallsHost; swiftcheck compares
    /// the two) — and the WorkSpace API its guest join talks to, resolved
    /// beside VK's hosts before a connect.
    static let workspaceCallsHost = "calls.myteam.mail.ru"
    static let workspaceAPIHost = "u.myteam.vmailru.net"

    /// The call API every way of getting TURN credentials ends with — VK's own
    /// and WorkSpace's (Go: creds_workspace.go's workspaceOKAPIServer; swiftcheck
    /// compares the two). Resolved before every connect: the extension asks it
    /// again at each later mint, and must not depend on a resolver for that
    /// once the tunnel is up (pkg/proxy/sessiondial.go).
    static let callAPIHost = "calls.okcdn.ru"

    /// The API host of the VK Calls app: the anonymous path's first three
    /// requests go to it, before anything is asked of the call API (Go:
    /// creds_vkcalls.go's vkCallsAPIHost; swiftcheck compares the two).
    static let vkCallsAPIHost = "api.vk.me"

    /// VK's own hosts, asked in every mode.
    static let vkHosts = ["login.vk.ru", "api.vk.ru", "id.vk.ru"]

    /// The names resolved before a start — in the app's process, on the
    /// physical path — for a profile with this auth mode, this first call link
    /// and these TURN override names. The addresses are what the probe and
    /// then the extension dial their requests for credentials by, for the
    /// tunnel's whole life (pkg/proxy/sessiondial.go): a name that is missing
    /// here is left to a resolver at every later mint.
    ///
    /// VK's hosts and the call API in every mode; with the cookie switch off
    /// the ONE front the first line selects — WorkSpace's API for a WorkSpace
    /// link, the VK Calls API for any other; the override's names last. One
    /// rule for every way a start begins: the Connect button's and the one
    /// without UI (the card's switch, a DIRECT repair).
    static func hostsResolvedBeforeStart(useCookieAuth: Bool, link: String, overrideHosts: [String]) -> [String] {
        var hosts = vkHosts + [callAPIHost]
        if !useCookieAuth {
            hosts.append(isWorkspaceLink(link) ? workspaceAPIHost : vkCallsAPIHost)
        }
        for host in overrideHosts where !hosts.contains(host) { hosts.append(host) }
        return hosts
    }

    /// The call's token if `line` is a call link of either kind, nil if it is
    /// anything else.
    static func callToken(_ line: String) -> String? { callLink(line)?.token }

    /// The kind and the token if `line` is a call link, nil if it is anything
    /// else.
    ///
    /// https only; `vk.com` / `vk.ru` with `/call/join/<token>`, or `vk.me` with
    /// `/join/<token>` (an `m.` or `www.` in front allowed), or the WorkSpace
    /// calls host — as written, no prefix — with `/join/<code>`; no user, port,
    /// query or fragment; the token 16–128 characters of the URL-safe alphabet.
    /// The line comes from outside, so it is matched whole — the manual field's
    /// "has a last path component" is not the rule here. (No length or
    /// character guard of its own: the token's alphabet and length, checked on
    /// the path as written, already refuse whatever such a guard would.)
    static func callLink(_ line: String) -> (kind: CallLinkKind, token: String)? {
        let t = line.trimmingCharacters(in: .whitespaces)
        guard let c = URLComponents(string: t),
              c.scheme?.lowercased() == "https",
              c.user == nil, c.password == nil, c.port == nil,
              c.query == nil, c.fragment == nil,
              var host = c.host?.lowercased() else { return nil }
        // The kind is read off the host AS WRITTEN, before a prefix is dropped:
        // `www.` in front of the WorkSpace host is another host (Go reads it
        // so too) — it is VK's kind by this line and no VK host by the switch.
        let kind: CallLinkKind = host == workspaceCallsHost ? .workspace : .vk
        for prefix in ["www.", "m."] where host.hasPrefix(prefix) {
            host = String(host.dropFirst(prefix.count))
            break
        }
        let lead: String
        switch host {
        case "vk.com", "vk.ru": lead = "/call/join/"
        case "vk.me": lead = "/join/"
        case workspaceCallsHost where kind == .workspace: lead = "/join/"
        default: return nil
        }
        // The path AS WRITTEN: `path` would hand back an escape already decoded,
        // and a token is never spelled with one.
        let path = c.percentEncodedPath
        guard path.hasPrefix(lead) else { return nil }
        let token = String(path.dropFirst(lead.count))
        guard (16...128).contains(token.count),
              token.unicodeScalars.allSatisfy({ isTokenScalar($0) }) else { return nil }
        return (kind, token)
    }

    /// Whether `link` leads to the WorkSpace calls host. The HOST alone decides,
    /// leniently — this is asked of what a person typed into the field, and Go
    /// (parseCallLink) reads the link itself by the same rule: any scheme or
    /// none, any case, a port, a query; a link with a user part is nobody's.
    static func isWorkspaceLink(_ link: String) -> Bool {
        let t = link.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let c = URLComponents(string: t.contains("://") ? t : "https://" + t),
              c.user == nil, c.password == nil else { return false }
        return c.host?.lowercased() == workspaceCallsHost
    }

    /// What the pre-bootstrap probe hands Go for the first call link. A VK link
    /// goes as its last path component, as it always did. A WorkSpace link goes
    /// WHOLE: its code alone would be read as a VK call id, and Go's reader
    /// tells the kind by the host.
    static func probeLinkID(_ link: String) -> String {
        if isWorkspaceLink(link) { return link.trimmingCharacters(in: .whitespacesAndNewlines) }
        return URL(string: link)?.lastPathComponent ?? ""
    }

    /// The lines cookie mode joins with the signed-in account: VK's. A
    /// WorkSpace line is not one — it is counted nowhere in that mode.
    static func cookieModeLines(_ lines: [String]) -> [String] {
        lines.filter { !isWorkspaceLink($0) }
    }

    private static func isTokenScalar(_ s: Unicode.Scalar) -> Bool {
        switch s.value {
        case 0x30...0x39, 0x41...0x5a, 0x61...0x7a: return true   // 0-9 A-Z a-z
        case 0x2d, 0x5f: return true                               // - _
        default: return false
        }
    }

    /// A call link the app has just made goes FIRST in the list and the other
    /// lines are kept: line one is the call the next connect uses — the whole
    /// point of making one. nil when the link is a line of the list already.
    /// The ONE rule both "Get … call URL" controls use.
    static func insertingFirst(_ link: String, into lines: [String]) -> String? {
        let made = link.trimmingCharacters(in: .whitespacesAndNewlines)
        if lines.contains(made) { return nil }
        return ([made] + lines).joined(separator: "\n")
    }

    /// The non-empty lines of a call list, as the app reads the global setting.
    static func lines(_ raw: String) -> [String] {
        raw.split(whereSeparator: { $0.isNewline })
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }

    /// Runs the payload's lines through the rules: a line that is no call link
    /// is counted and left out, a call named twice (by any of its hosts) is
    /// taken once, and a payload with none or with too many is refused.
    static func accept(_ settings: CallListSettings) throws -> CallListImport {
        var links: [String] = []
        var seen = Set<String>()
        var skipped = 0
        var workspace = 0
        for line in lines(settings.vkLink) {
            guard let link = callLink(line) else {
                skipped += 1
                continue
            }
            // The kind is part of the name: a VK token and a WorkSpace code
            // that happen to be spelled alike are two calls.
            if seen.insert("\(link.kind):\(link.token)").inserted {
                links.append(line)
                if link.kind == .workspace { workspace += 1 }
            }
        }
        if links.isEmpty { throw LinkPayloadError.noCallLinks(skipped: skipped) }
        if links.count > maxLinks { throw LinkPayloadError.tooManyCallLinks(links.count) }
        return CallListImport(links: links, skipped: skipped, vkAuth: settings.vkAuth, workspace: workspace)
    }

    /// Decodes a payload whose envelope said "calls" and checks it.
    static func decode(_ data: Data) throws -> CallListImport {
        let link: CallListLink
        do {
            link = try JSONDecoder().decode(CallListLink.self, from: data)
        } catch {
            throw LinkPayloadError.notJSON(error.localizedDescription)
        }
        return try accept(link.settings)
    }

    /// The confirmation: what is replaced by what, that no server is touched,
    /// and what the cookie switch will be.
    static func message(for imp: CallListImport, currentList: String, currentVKAuth: Bool) -> String {
        let n = imp.links.count
        let old = lines(currentList).count
        var text = "Replace the VK call links with the \(n) from this link? "
        text += old == 0
            ? "This device has none now."
            : "The \(old) on this device will be removed."
        text += " No server is added or changed."
        if imp.skipped > 0 {
            text += imp.skipped == 1
                ? " 1 line of the link is not a VK call link and will be skipped."
                : " \(imp.skipped) lines of the link are not VK call links and will be skipped."
        }
        if let v = imp.vkAuth, v != currentVKAuth {
            text += " Turns \"Use VK account (cookie) auth\" \(v ? "ON" : "OFF")."
        }
        if imp.vkAuth ?? currentVKAuth {
            // The switch is NAMED in whichever sentence speaks of it: «that
            // switch» stands only right behind the «Turns …» sentence, which
            // is said only when the link changes the switch. With the switch
            // already on, nothing above has named it.
            let lead = currentVKAuth ? "\"Use VK account (cookie) auth\" is on:" : "With that switch on,"
            text += " \(lead) your signed-in VK account joins these calls — import call links only from someone you trust."
        }
        if imp.workspace > 0 {
            text += " " + workspaceNote(imp.workspace, of: n)
        }
        return text
    }

    /// The caption under the call-link field when the list holds a WorkSpace
    /// link: what happens to it in the mode the switch selects. nil when there
    /// is nothing to say — no such line, or one that is not first with the
    /// switch off (that mode uses the first line alone, as it always did).
    static func fieldNote(lines: [String], cookieAuth: Bool) -> String? {
        if cookieAuth {
            let w = lines.count - cookieModeLines(lines).count
            guard w > 0 else { return nil }
            return "\(w) VK WorkSpace link\(w == 1 ? "" : "s") in the list \(w == 1 ? "is" : "are") not used in cookie mode."
        }
        guard let first = lines.first, isWorkspaceLink(first) else { return nil }
        return "VK WorkSpace link: joined as a guest, with no VK account."
    }

    /// What is said of the WorkSpace links among `n`: how they are joined and
    /// when they are used at all.
    static func workspaceNote(_ w: Int, of n: Int) -> String {
        let which = w == n
            ? (n == 1 ? "It is a VK WorkSpace link" : "They are VK WorkSpace links")
            : "\(w) of them \(w == 1 ? "is a VK WorkSpace link" : "are VK WorkSpace links")"
        return which + ": joined as a guest, with no VK account — used when first in the list with the cookie switch OFF, and not used with it ON."
    }

    /// Writes the list — REPLACING the one there — and the switch if the link
    /// carries it; returns how many links there were before.
    @discardableResult
    static func apply(_ imp: CallListImport, to defaults: UserDefaults) -> Int {
        let old = lines(defaults.string(forKey: vkLinkKey) ?? "").count
        defaults.set(imp.links.joined(separator: "\n"), forKey: vkLinkKey)
        if let v = imp.vkAuth { defaults.set(v, forKey: vkAuthKey) }
        return old
    }

    /// The receipt shown after Import.
    static func receipt(new: Int, old: Int) -> String {
        "VK call links replaced: \(new) now (\(old) before). No server was added or changed. Reconnect to use them."
    }
}

/// Blocking lookups, one per key, all at once — and only as long as the caller
/// has. What has answered when `within` runs out is returned; a lookup still
/// out then is left to end by itself and its answer is dropped.
///
/// For the names resolved before a start without UI: that start may run
/// inside a Live Activity intent, whose time is counted, and with a cached
/// credential it asks nothing else of the network — a resolver that does not
/// answer must not be what it waits for. A name left out goes to the resolver
/// later, by name, as every name did before the app resolved any.
enum BoundedLookups {
    private final class Answers: @unchecked Sendable {
        private let lock = NSLock()
        private var found: [String: [String]] = [:]
        func put(_ key: String, _ value: [String]) { lock.lock(); found[key] = value; lock.unlock() }
        func all() -> [String: [String]] { lock.lock(); defer { lock.unlock() }; return found }
    }

    static func gather(_ keys: [String], within: TimeInterval,
                       lookup: @escaping @Sendable (String) -> [String]) -> [String: [String]] {
        let answers = Answers()
        let group = DispatchGroup()
        for key in keys {
            group.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                let value = lookup(key)
                if !value.isEmpty { answers.put(key, value) }
                group.leave()
            }
        }
        _ = group.wait(timeout: .now() + within)
        return answers.all()
    }
}
