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
// Foundation only, so that the harness RUNS it.

import Foundation

enum WorkspaceCallCreation {
    enum Outcome: Equatable {
        case created(link: String)
        /// The service asked for a captcha; nothing was created.
        case captcha
        case failed(String)
    }

    /// What a press did: the list to store (nil — the list stays as it is) and
    /// the line under the control.
    struct Applied: Equatable {
        let list: String?
        let status: String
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

    /// Reads wgCreateWorkspaceCall's answer; nil is "the call returned nothing".
    static func outcome(bridgeAnswer: String?) -> Outcome {
        guard let text = bridgeAnswer, let data = text.data(using: .utf8),
              let dict = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return .failed("the app's network library gave no readable answer")
        }
        switch dict["status"] as? String {
        case "ok":
            let link = (dict["link"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            guard CallListRules.callLink(link)?.kind == .workspace else {
                return .failed("VK answered with a link this app does not read as a VK WorkSpace call link")
            }
            return .created(link: link)
        case "captcha":
            return .captcha
        default:
            let message = (dict["message"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            return .failed(message.isEmpty ? "no reason was given" : message)
        }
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
            return Applied(list: nil, status: "VK asked for a captcha before creating the call. Try again later or from another network.")
        case let .failed(why):
            // Not "the call was not created": a call may exist all the same —
            // its link did not reach us, or the answer was lost on its way.
            return Applied(list: nil, status: "No call link was obtained: \(why)")
        }
    }

    /// Carries an outcome out against the STORED call list and cookie switch —
    /// read now, when the creation has ended, not when it was asked for — and
    /// returns the line to show. A link made meanwhile by anything else stays
    /// in the list under this one.
    static func store(_ outcome: Outcome, in defaults: UserDefaults) -> String {
        let lines = CallListRules.lines(defaults.string(forKey: CallListRules.vkLinkKey) ?? "")
        let applied = apply(outcome, to: lines, cookieAuth: defaults.bool(forKey: CallListRules.vkAuthKey))
        if let list = applied.list { defaults.set(list, forKey: CallListRules.vkLinkKey) }
        return applied.status
    }
}
