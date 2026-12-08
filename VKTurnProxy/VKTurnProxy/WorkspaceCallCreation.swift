// WorkspaceCallCreation.swift
//
// The ONE rule for the "Get WorkSpace call URL" control: how the answer of the
// creation is read, what a press does to the call list, what the line under
// the control says — and that only ONE creation runs at a time.
//
// A VK WorkSpace call can be created by a GUEST — no VK account, no login.
// The app's Go library does it in the app's own process
// (wgCreateWorkspaceCall); what comes back is a link of the WorkSpace calls
// host, put FIRST in the call list exactly as "Get VK call URL" puts its own.
// From there on nothing is new: the tunnel joins that link as a guest, like
// any other WorkSpace link.
//
// 🚨 The link is read a SECOND time here, by the list's own rule
// (CallListRules.callLink): Go's reader has taken it already, and a link the
// two readers do not agree on would sit in the field as a line the app skips.
// So one that this side does not read as a WorkSpace call link is refused in
// words and never written.
//
// 🚨 A press that added NO link must not look like one that did. The line
// under the control was drawn alike for both — small and grey, in the place
// where the last creation's "Call created…" stood — and a press with no network
// came back as a line nobody saw, with nothing in the log (2026-12-08). So an
// outcome says whether its line is a WARNING (`Applied.isWarning`), the
// network's own failure is said in words before the library's text, and both
// the press and its outcome are lines of the log (`pressLogLine`, `logLine`).
//
// 🚫 The LOG never carries the library's text of a failure. That text may be
// the service's own — a refusal's message has quoted the session key back —
// and the log file is what a user exports and sends. The screen shows it (it
// is the user's own screen); the log gets the library's `log` words for the
// failure: its step, its kind, a refusal's numeric code.
//
// Foundation only, so that the harness RUNS it.

import Foundation

enum WorkspaceCallCreation {
    enum Outcome: Equatable {
        case created(link: String)
        /// The service asked for a captcha; nothing was created.
        case captcha
        /// The network's own failure: no answer of the service was read.
        /// `kind` is a few words for a person ("no such host"; "" when it has
        /// no name), `detail` the library's text — for the screen —, `log`
        /// the library's words for the log.
        case network(kind: String, detail: String, log: String = "")
        /// Any other failure: its text — for the screen — and the words for
        /// the log, which are NOT that text when it is the library's.
        case failed(String, log: String = "")
    }

    /// What a press did: the list to store (nil — the list stays as it is) and
    /// the line under the control.
    struct Applied: Equatable {
        let list: String?
        let status: String

        /// The press added no link — a captcha, a failure, a link that was
        /// there already: the line is drawn as a warning, not as the quiet
        /// line of a created call.
        var isWarning: Bool { list == nil }
    }

    /// One creation at a time for the whole app: `begin` answers whether THIS
    /// press owns it. Held by an object that outlives the screens
    /// (`WorkspaceCallCreator`) — a screen's own state would let a second
    /// press through as soon as the screen is opened again.
    struct Operation {
        private(set) var inFlight = false

        mutating func begin() -> Bool {
            if inFlight { return false }
            inFlight = true
            return true
        }

        mutating func end() { inFlight = false }
    }

    /// The line while a creation is under way.
    static let creatingStatus = "Creating a VK WorkSpace call…"

    /// The log's line of a press that began a creation.
    static let pressLogLine = "[UI] user pressed Get WorkSpace call URL"

    /// The log's line of what a press came to, on ONE line. A created call, a
    /// captcha and a link already in the list are said as on the screen —
    /// words of this file. 🚫 A failure is NOT: the screen's line carries the
    /// library's text, which may be the service's; the log gets this file's
    /// words and the library's `log` words. 🚫 Never the link — no line here
    /// carries it.
    static func logLine(_ outcome: Outcome, _ applied: Applied) -> String {
        let said: String
        switch outcome {
        case .created, .captcha:
            said = applied.status
        case let .network(kind, _, log):
            said = networkWords(kind) + (log.isEmpty ? "" : "\n" + log)
        case let .failed(_, log):
            said = "No call link was obtained: " + (log.isEmpty ? "the reason is on the screen and is kept out of the log" : log)
        }
        return "[UI] Get WorkSpace call URL: " + said.split(whereSeparator: \.isNewline).joined(separator: " — ")
    }

    /// The network's failure in words; the kind in them when it has a name.
    private static func networkWords(_ kind: String) -> String {
        let what = kind.isEmpty ? "a network error" : "a network error (\(kind))"
        return "No call link was obtained: \(what). Check the connection and try again."
    }

    /// Reads wgCreateWorkspaceCall's answer; nil is "the call returned nothing".
    static func outcome(bridgeAnswer: String?) -> Outcome {
        guard let text = bridgeAnswer, let data = text.data(using: .utf8),
              let dict = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            let why = "the app's network library gave no readable answer"
            return .failed(why, log: why)
        }
        switch dict["status"] as? String {
        case "ok":
            let link = (dict["link"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            guard CallListRules.callLink(link)?.kind == .workspace else {
                let why = "VK answered with a link this app does not read as a VK WorkSpace call link"
                return .failed(why, log: why)
            }
            return .created(link: link)
        case "captcha":
            return .captcha
        case "network":
            let kind = (dict["kind"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            let detail = (dict["message"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            return .network(kind: kind, detail: detail, log: logWords(dict))
        default:
            let message = (dict["message"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            return .failed(message.isEmpty ? "no reason was given" : message, log: logWords(dict))
        }
    }

    /// The library's words for the log about a failure — "log", never
    /// "message".
    private static func logWords(_ dict: [String: Any]) -> String {
        (dict["log"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// A created link goes FIRST, the other lines are kept (the one rule both
    /// "Get … call URL" controls use); whether the next connect will use it
    /// depends on the cookie switch, and the line says which.
    static func apply(_ outcome: Outcome, to lines: [String], cookieAuth: Bool) -> Applied {
        switch outcome {
        case let .created(link):
            guard let list = CallListRules.insertingFirst(link, into: lines) else {
                return Applied(list: nil, status: "VK returned a link that is already in the list.")
            }
            return Applied(list: list, status: cookieAuth
                ? "Call created and added as the first link. It is not used while “Use VK account (cookie) auth” is on."
                : "Call created and added as the first link. The next connect joins it as a guest.")
        case .captcha:
            // Not "before creating the call": a captcha may answer the REPEAT
            // of a creation whose first sending was taken with its answer
            // lost — the call may exist. What is known is that no link came.
            return Applied(list: nil, status: "VK asked for a captcha. No call link was obtained. Try again later or from another network.")
        case let .network(kind, detail, _):
            // In words first — the library's text is a URL and "dial tcp:
            // lookup …" — and still "no link was obtained", never "not
            // created": a request whose answer was lost may have made the call.
            let said = networkWords(kind)
            return Applied(list: nil, status: detail.isEmpty ? said : said + "\n" + detail)
        case let .failed(why, _):
            // Not "the call was not created": a call may exist all the same —
            // its link did not reach us, or the answer was lost on its way.
            return Applied(list: nil, status: "No call link was obtained: \(why)")
        }
    }

    /// Carries an outcome out against the STORED call list and cookie switch —
    /// read now, when the creation has ended, not when it was asked for — and
    /// returns what was done: the line to show and whether it is a warning. A
    /// link made meanwhile by anything else stays in the list under this one.
    static func store(_ outcome: Outcome, in defaults: UserDefaults) -> Applied {
        let lines = CallListRules.lines(defaults.string(forKey: CallListRules.vkLinkKey) ?? "")
        let applied = apply(outcome, to: lines, cookieAuth: defaults.bool(forKey: CallListRules.vkAuthKey))
        if let list = applied.list { defaults.set(list, forKey: CallListRules.vkLinkKey) }
        return applied
    }
}
