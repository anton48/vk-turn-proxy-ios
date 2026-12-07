import Foundation

/// Creates a VK WorkSpace call as a guest through the app's Go library —
/// the same code the tunnel's guest join is made of, run here in the APP's
/// process (as the pre-bootstrap probe is).
///
/// Why Go and not a second implementation in Swift: the requests, the web
/// client's keys and the reader of a call link live there once; a copy here
/// would be a second place to keep in step with VK.
enum WorkspaceCallsAPI {
    /// Blocking in Go (six HTTPS requests), so off the main thread. The
    /// answer is read by the one rule, `WorkspaceCallCreation.outcome`.
    static func createCall() async -> WorkspaceCallCreation.Outcome {
        await Task.detached(priority: .userInitiated) {
            // No connect may have run in this launch yet: without this the
            // creation's lines are stamped in UTC and stay out of the log
            // file until one does.
            GoRuntimeLog.prepare()
            guard let answer = wgCreateWorkspaceCall() else {
                return WorkspaceCallCreation.outcome(bridgeAnswer: nil)
            }
            let text = String(cString: answer)
            free(UnsafeMutableRawPointer(mutating: answer))
            return WorkspaceCallCreation.outcome(bridgeAnswer: text)
        }.value
    }
}
