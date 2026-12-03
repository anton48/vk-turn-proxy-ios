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

    /// The call's token if `line` is a VK call link, nil if it is anything else.
    ///
    /// https only; `vk.com` / `vk.ru` with `/call/join/<token>`, or `vk.me` with
    /// `/join/<token>` (an `m.` or `www.` in front allowed); no user, port,
    /// query or fragment; the token 16–128 characters of the URL-safe alphabet.
    /// The line comes from outside, so it is matched whole — the manual field's
    /// "has a last path component" is not the rule here. (No length or
    /// character guard of its own: the token's alphabet and length, checked on
    /// the path as written, already refuse whatever such a guard would.)
    static func callToken(_ line: String) -> String? {
        let t = line.trimmingCharacters(in: .whitespaces)
        guard let c = URLComponents(string: t),
              c.scheme?.lowercased() == "https",
              c.user == nil, c.password == nil, c.port == nil,
              c.query == nil, c.fragment == nil,
              var host = c.host?.lowercased() else { return nil }
        for prefix in ["www.", "m."] where host.hasPrefix(prefix) {
            host = String(host.dropFirst(prefix.count))
            break
        }
        let lead: String
        switch host {
        case "vk.com", "vk.ru": lead = "/call/join/"
        case "vk.me": lead = "/join/"
        default: return nil
        }
        // The path AS WRITTEN: `path` would hand back an escape already decoded,
        // and a token is never spelled with one.
        let path = c.percentEncodedPath
        guard path.hasPrefix(lead) else { return nil }
        let token = String(path.dropFirst(lead.count))
        guard (16...128).contains(token.count),
              token.unicodeScalars.allSatisfy({ isTokenScalar($0) }) else { return nil }
        return token
    }

    private static func isTokenScalar(_ s: Unicode.Scalar) -> Bool {
        switch s.value {
        case 0x30...0x39, 0x41...0x5a, 0x61...0x7a: return true   // 0-9 A-Z a-z
        case 0x2d, 0x5f: return true                               // - _
        default: return false
        }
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
        for line in lines(settings.vkLink) {
            guard let token = callToken(line) else {
                skipped += 1
                continue
            }
            if seen.insert(token).inserted {
                links.append(line)
            }
        }
        if links.isEmpty { throw LinkPayloadError.noCallLinks(skipped: skipped) }
        if links.count > maxLinks { throw LinkPayloadError.tooManyCallLinks(links.count) }
        return CallListImport(links: links, skipped: skipped, vkAuth: settings.vkAuth)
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
            text += " With that switch on, your signed-in VK account joins these calls — import call links only from someone you trust."
        }
        return text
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
