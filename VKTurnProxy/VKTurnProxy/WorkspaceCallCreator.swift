import SwiftUI

/// The ONE creation of a VK WorkSpace call the app can have under way.
///
/// 🚨 Why this is not state of the settings screen: the creation is a task
/// that goes on after the screen is left, and a screen opened again is a NEW
/// view with new state — its control was free while the first creation was
/// still running, a second press made a second call, and whichever finished
/// last put its link first. So the lock lives here, in an object that outlives
/// every screen, and is taken AT THE PRESS — before anything is awaited.
///
/// For the same reason the outcome is carried out against the STORED call list
/// (`WorkspaceCallCreation.store`), read when the creation ends: a view that
/// asked for it may be gone by then, and its copy of the list old.
///
/// The settings screen observes this object; the screen that hosts the
/// navigation must not (a re-render there pops what is pushed).
final class WorkspaceCallCreator: ObservableObject {
    static let shared = WorkspaceCallCreator()

    /// A creation is under way — the control is off.
    @Published private(set) var creating = false
    /// The line under the control: the creation under way, then its outcome.
    @Published private(set) var status = ""
    /// That line is a WARNING — the press added no link (no network, a
    /// captcha, a refusal). Drawn like the line of a created call it was not
    /// seen at all.
    @Published private(set) var statusIsWarning = false

    private var operation = WorkspaceCallCreation.Operation()

    private init() {}

    /// A press of "Get WorkSpace call URL". A press while a creation is under
    /// way does nothing: every creation makes a call on VK's side.
    @MainActor
    func press() {
        guard operation.begin() else { return }
        creating = true
        status = WorkspaceCallCreation.creatingStatus
        statusIsWarning = false
        say(WorkspaceCallCreation.pressLogLine)
        Task { @MainActor in
            let outcome = await WorkspaceCallsAPI.createCall()
            let applied = WorkspaceCallCreation.store(outcome, in: .standard)
            status = applied.status
            statusIsWarning = applied.isWarning
            say(WorkspaceCallCreation.logLine(outcome, applied))
            operation.end()
            creating = false
        }
    }

    /// The press and what it came to are lines of the log: the screen that
    /// showed the outcome may be gone, and a log that ends at Go's last line
    /// does not tell a failure that returned from a creation still under way.
    private func say(_ line: String) {
        NSLog("%@", line)
        SharedLogger.shared.log(line)
    }
}
