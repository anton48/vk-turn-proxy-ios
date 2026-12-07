import Foundation

/// The Go library's log setup for THIS process — its time zone and the shared
/// log file — in the one place every caller of the library goes through
/// before it lets Go do something worth a log line.
///
/// 🚨 Why it is not just "done at connect": the Go runtime in the app's
/// process is separate from the extension's and starts with NEITHER set. Its
/// lines are then stamped in UTC and held in memory, and reach the file only
/// when a connect sets the path — or never, if none follows in that launch. A
/// call created from Settings before any connect logged its six requests
/// three hours "earlier" than the lines around them, and only once Connect
/// was pressed (a device log, 2026-12-07). So whatever starts work in Go
/// outside a connect calls this first.
///
/// Both calls are safe to repeat: a connect has always made them every time.
enum GoRuntimeLog {
    static func prepare() {
        // The time zone BEFORE the path: setting the path logs at once, and
        // that first line ("wgSetLogFilePath: …") should carry local time.
        wgSetTimezoneOffset(Int32(TimeZone.current.secondsFromGMT()))

        // Redirect Go's log output to the file SharedLogger writes. Without
        // it the app-side Go lines (the pre-bootstrap probe's vk:, pow:,
        // slider: …; a call's creation) never reach the log the user sends.
        // Both processes append to the same file via the App Group path —
        // fine for diagnostic logs.
        if let path = SharedLogger.shared.logFilePath {
            path.withCString { ptr in
                wgSetLogFilePath(UnsafeMutablePointer(mutating: ptr))
            }
        }
    }
}
