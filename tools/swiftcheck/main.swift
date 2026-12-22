// A standalone check for the app's dependency-free Swift invariants, compiled
// against the REAL source files rather than copies:
//
//   ./tools/swiftcheck/run.sh          (from the repository root)
//
// 🚨 THE COMMAND LIVES IN run.sh, NOT HERE. A compile line written into a comment
// goes stale the first time a section adds a source, and then the *documented* way
// to run the harness is broken while the harness itself is fine. One copy, and it
// is executable so it cannot drift silently.
//
// (the file is named main.swift because Swift allows top-level code in that one
// file only, and a multi-file compile rejects it anywhere else)
//
// 🚨 WHY IT IS NOT AN XCTest. The app has no test target, and adding one touches
// the scheme that `install.sh` and `release.sh` drive — not something to change in
// the middle of a measurement series. The types it asserts about depend on
// Foundation alone, so they compile standalone, and this file is the whole
// harness.
//
// WHAT IT GUARDS, and every one of these fails SILENTLY on a device:
//
//   • the two retirements of state that removed UIs left behind — each must fire,
//     must fire exactly ONCE (so the user's own later choice survives), must not
//     fire on a clean install, and must cover EVERY representation the diagnostic
//     builds wrote (the pacer had two: a Bool and a rate);
//   • the pacer's setting reads back as the one shipped rate, and OFF stays off;
//   • the two ENDS of the live-toggle message agree — a mismatch there is the
//     worst failure mode in the feature, because the toggle then does nothing on
//     a running tunnel and works perfectly after the next reconnect;
//   • the pacer's @AppStorage key is not observed by the navigation HOST, which
//     is how build 177 and issue #65 popped a pushed screen;
//   • EACH retirement is actually CALLED at launch, and ordered before the first
//     reader of its keys. Guarding the function and not its call site is the shape
//     that once bought a green suite and an empty log;
//   • the chunking machinery stays removed — it cannot coexist with a pacer that
//     reserves once per dequeue;
//   • the live-toggle bookkeeping: an intent is outstanding before it is sent, a
//     LATE acknowledgement cannot clear a newer one, silence is not success, and
//     the retry is bounded. The delivery itself needs a live
//     NETunnelProviderSession and cannot be tested — so everything decidable
//     without one was moved into a value type that can be.

import Foundation
import NetworkExtension

var failures = 0

func check(_ ok: Bool, _ what: String) {
    if ok {
        print("  ok   \(what)")
    } else {
        print("  FAIL \(what)")
        failures += 1
    }
}

func freshDefaults(_ name: String) -> UserDefaults {
    let d = UserDefaults(suiteName: name)!
    d.removePersistentDomain(forName: name)
    return d
}

/// Reads a source file for the scanning sections. A missing file FAILS rather
/// than returning "" quietly: a guard that scans text passes vacuously the moment
/// the file it scans is renamed, and that is the failure mode these sections are
/// most exposed to.
func source(_ path: String) -> String {
    guard let s = try? String(contentsOfFile: path, encoding: .utf8) else {
        check(false, "reading \(path) — a scan over a missing file would pass vacuously")
        return ""
    }
    return s
}

/// `source()` with `//` line comments removed.
///
/// 🚨 A source scan that reads PROSE tests the documentation, not the code —
/// this project has had a guard go red on a correct tree for exactly that
/// reason. Section 38 scans for the strict `String(contentsOf` call, and the
/// comment explaining why that call was removed names it, so the scan has to
/// see the code alone.
/// ⚠️ Naive by design: it also cuts inside a string literal containing `//`
/// (a URL, say). None of the scans below depend on one.
func codeWithoutComments(_ path: String) -> String {
    source(path)
        .split(separator: "\n", omittingEmptySubsequences: false)
        .map { line -> String in
            if let r = line.range(of: "//") { return String(line[line.startIndex..<r.lowerBound]) }
            return String(line)
        }
        .joined(separator: "\n")
}

/// Do these snippets appear in this order? 🚨 Only meaningful beside a COUNT:
/// a forward scan is satisfied by a duplicate between two markers.
/// Defined ONCE — it had been copied into three `do` blocks, which is the
/// second anchor problem in a different dress.
func inOrder(_ body: String, _ steps: [String]) -> Bool {
    var from = body.startIndex
    for step in steps {
        guard let r = body.range(of: step, range: from..<body.endIndex) else { return false }
        from = r.upperBound
    }
    return true
}

print("UplinkPace — the production reset, and the shipped rate")

// 5. 🚨 TWO DIAGNOSTIC REPRESENTATIONS, NOT ONE. Builds 296-298 wrote the Bool
//    `uplinkPaceOn` (defaulting to ON for measurement) and 299-302 wrote RATES
//    into `uplinkPaceKiB` itself. Both must be zeroed, and neither may be carried
//    over: migrating either would make the shipped default a lie on exactly the
//    devices that took the measurements. *(The first port cleared only the Bool.)*
do {
    let d = freshDefaults("pacecheck.retired-on")
    d.set(true, forKey: UplinkPace.retiredBoolKey)

    var logged: [String] = []
    let fired = UplinkPace.resetToProductionDefaultOnce(in: d, log: { logged.append($0) })

    check(fired, "the retired test switch is cleared")
    check(d.object(forKey: UplinkPace.retiredBoolKey) == nil,
          "and it is REMOVED, so it cannot outlive its own meaning")
    check(UplinkPace.stored(in: d) == UplinkPace.off,
          "🚨 the pacer comes up OFF — the retired ON must NOT be carried into the new key")
    check(logged.count == 1, "the retirement is announced")
}

// 5b. 🚨 AND THE REPRESENTATION THE FIRST PORT MISSED: a device that ran the RATE
//     SWEEP (builds 299-302) has no Bool at all — it has 247/260/270 sitting in
//     the production key itself. Clearing only the Bool returns early there, and
//     `stored()` turns whatever is left into 247, so the one device that measured
//     the feature would enter production with the pacer ON.
do {
    let d = freshDefaults("pacecheck.sweep-rate")
    d.set(270, forKey: UplinkPace.key)          // left by the sweep; no Bool anywhere

    var logged: [String] = []
    let fired = UplinkPace.resetToProductionDefaultOnce(in: d, log: { logged.append($0) })

    check(fired, "a diagnostic RATE is reset even with no retired Bool present")
    check(UplinkPace.stored(in: d) == UplinkPace.off,
          "🚨 the sweep device comes up OFF — this is the case the first port shipped wrong")
    check(logged.count == 1 && logged[0].contains("270"),
          "and the reset names the rate it removed")
}

// 6. Once only, for the same reason as the chunk key: whatever the user chooses
//    afterwards has to survive the next launch.
do {
    let d = freshDefaults("pacecheck.once")
    d.set(true, forKey: UplinkPace.retiredBoolKey)
    _ = UplinkPace.resetToProductionDefaultOnce(in: d)

    d.set(UplinkPace.onKiB, forKey: UplinkPace.key) // the user turns it on
    check(!UplinkPace.resetToProductionDefaultOnce(in: d), "the retirement does not fire twice")
    check(UplinkPace.stored(in: d) == UplinkPace.onKiB, "and the user's own choice survives")
}

// 7. A clean install: nothing to clear, and OFF is the default that reaches the
//    tunnel.
do {
    let d = freshDefaults("pacecheck.clean")
    check(!UplinkPace.resetToProductionDefaultOnce(in: d), "nothing to clear on a clean install")
    check(UplinkPace.stored(in: d) == UplinkPace.off, "the pacer is OFF by default")
    check(!UplinkPace.isOn(in: d), "and isOn agrees with stored")
}

// 8. Any non-zero value means ON AT THE ONE SHIPPED RATE. The sweep measured 260
//    and 270 as strictly worse (0.486% and 0.898% loss against 247's 0.0046%), so
//    a backup carrying one of them — or a hand-edited number — must not put the
//    tunnel on a rate the app does not offer. And 1 must never survive as a rate:
//    1 KiB/s is what a Bool read through `integer(forKey:)` looks like, and it
//    would throttle the uplink to nothing while looking deliberate.
do {
    let d = freshDefaults("pacecheck.clamp")
    for raw in [1, 100, 247, 260, 270, 9999] {
        d.set(raw, forKey: UplinkPace.key)
        check(UplinkPace.stored(in: d) == UplinkPace.onKiB,
              "a stored \(raw) reads as the shipped \(UplinkPace.onKiB) KiB/s")
    }
    d.set(0, forKey: UplinkPace.key)
    check(UplinkPace.stored(in: d) == UplinkPace.off, "and 0 stays off")
}

print("UplinkSynth — the load generator with no screen")

// 9. The synthetic generator is armed only by two undocumented backup fields, so
//    a value left over from a measurement session would keep PUSHING traffic on
//    the user's own uplink with nothing on screen saying so.
do {
    let d = freshDefaults("synthcheck.stale")
    d.set(30.0, forKey: UplinkSynth.mbitKey)
    d.set(600, forKey: UplinkSynth.secKey)

    var logged: [String] = []
    let fired = UplinkSynth.clearStaleValueOnce(in: d, log: { logged.append($0) })

    check(fired, "a stale load generator is cleared")
    check(d.object(forKey: UplinkSynth.mbitKey) == nil && d.object(forKey: UplinkSynth.secKey) == nil,
          "BOTH keys go — a rate without a duration still arms it")
    check(logged.count == 1 && logged[0].contains("30"),
          "the retirement is announced and names what it removed")

    let d2 = freshDefaults("synthcheck.clean")
    check(!UplinkSynth.clearStaleValueOnce(in: d2), "nothing to clear on a clean install")
}

print("UplinkPaceSync — the delivery bookkeeping")

// 14. A fresh app has nothing outstanding, and an intent makes it outstanding
//     IMMEDIATELY — before any send. The first version set its flag only when a
//     send FAILED, so a completion that never arrived left nothing to retry.
//
//     SABOTAGE SEEN TO FAIL: make `intend()` not bump the revision. Compiles;
//     the intent is then never pending and no retry can fire.
do {
    var s = UplinkPaceSync()
    check(!s.isPending, "a fresh sync has nothing outstanding")
    s.intend()
    check(s.isPending, "an intent is outstanding the moment it is made, before any send")
    _ = s.willSend()
    check(s.isPending, "🚨 and SENDING does not clear it — only an acknowledgement does")
}

// 15a. 🚨🚨 THE MONOTONIC ACKNOWLEDGEMENT, AND THE FIRST VERSION OF THIS TEST DID
//      NOT DEFEND IT. It ran ack(rev1) while rev2 was outstanding and asserted
//      "still pending" — which stays true under the sabotage it NAMED (dropping
//      the `revision > acknowledgedRevision` comparison leaves acked = 1 < 2), so
//      the guard was green on the broken code and I reported a different, stronger
//      sabotage as validating it. *(User-caught, 2026-08-17.)*
//
//      The property is that the mark never ROLLS BACK: acknowledge the newest
//      revision, then let the stale reply for an older one arrive.
//
//      SABOTAGE SEEN TO FAIL: drop the `revision > acknowledgedRevision` half of
//      the guard in `acknowledge`, exactly as written. Compiles; the late reply
//      then moves the mark backwards and re-opens a delivered intent.
do {
    var s = UplinkPaceSync()
    let rev1 = s.intend()
    _ = s.willSend()
    let rev2 = s.intend()
    _ = s.willSend()

    s.acknowledge(revision: rev2, ok: true)          // the newest intent lands
    check(!s.isPending, "the newest revision clears the intent")

    s.acknowledge(revision: rev1, ok: true)          // ...and rev1 finally answers
    check(s.acknowledgedRevision == rev2,
          "🚨 a late ok for rev \(rev1) must not roll the mark back from rev \(rev2)")
    check(!s.isPending,
          "🚨 and it must not re-open a delivery that already happened")
}

// 15b. THE OTHER HALF OF THE SAME RACE: while a NEWER intent is outstanding — its
//      own send having failed — a stale ok for the older one must not report
//      everything delivered. This is the sequence the first test used, kept
//      because it catches a different shortcut.
//
//      SABOTAGE SEEN TO FAIL: `acknowledgedRevision = desiredRevision` on any ok.
//      Compiles; the stale reply then clears the newer intent.
do {
    var s = UplinkPaceSync()
    let rev1 = s.intend()
    _ = s.willSend()
    let rev2 = s.intend()
    _ = s.willSend()                                  // this attempt fails, silently

    s.acknowledge(revision: rev1, ok: true)
    check(s.isPending,
          "🚨 a late ok for rev \(rev1) leaves rev \(rev2) outstanding — the extension "
          + "is still on the old value")
    s.acknowledge(revision: rev2, ok: true)
    check(!s.isPending, "and the reply for the newest revision does clear it")
}

// 16. Only an explicit `ok` counts. A refusal, or a reply that is not `ok`, must
//     leave the intent outstanding rather than being read as delivery.
do {
    var s = UplinkPaceSync()
    let rev = s.intend()
    _ = s.willSend()
    s.acknowledge(revision: rev, ok: false)
    check(s.isPending, "a refusal leaves the intent outstanding")
}

// 17. The retry is BOUNDED, because it runs on a timer for as long as the tunnel
//     is up: an unbounded one would spin forever against an extension that is
//     never going to answer. A NEW intent starts the budget again.
do {
    var s = UplinkPaceSync()
    s.intend()
    for _ in 0..<UplinkPaceSync.maxAttempts { _ = s.willSend() }
    check(!s.canRetry, "the attempts for one intent are bounded")
    check(s.isPending, "...and giving up does not pretend the value was delivered")
    s.intend()
    check(s.canRetry, "a new intent gets a fresh budget")
}

print("The live-toggle message — both ends of it")

// 10. 🚨 THE WORST FAILURE MODE IN THE FEATURE, and the one no unit test can
//     reach: `TunnelManager` and `PacketTunnelProvider` are different PROCESSES
//     and do not compile together. If the sender's format and the receiver's
//     parser disagree, the toggle silently does nothing on a running tunnel —
//     and then works perfectly at the next reconnect, because the same value also
//     rides ProxyConfig. That reads as "it works, sometimes", which is the
//     hardest kind of report to act on.
//
//     So this is a source scan, deliberately, and it is scoped as tightly as the
//     property allows: the prefix must appear on both sides, and the number of
//     comma-separated fields the sender writes must equal the number the receiver
//     requires.
do {
    let tm = source("VKTurnProxy/VKTurnProxy/TunnelManager.swift")
    let pt = source("VKTurnProxy/PacketTunnel/PacketTunnelProvider.swift")
    let marker = "\"set_uplink_pace:"

    // The sender's literal, from the opening quote to the closing one.
    func literalAfter(_ m: String, in s: String) -> String? {
        guard let r = s.range(of: m) else { return nil }
        var out = ""
        var i = r.upperBound
        while i < s.endIndex {
            if s[i] == "\"" { return out }
            out.append(s[i])
            i = s.index(after: i)
        }
        return nil
    }

    // Commas OUTSIDE `\( … )` are the field separators; commas inside an
    // interpolation belong to Swift, not to the wire format.
    func fieldCount(_ lit: String) -> Int {
        var plain = ""
        var depth = 0
        var i = lit.startIndex
        while i < lit.endIndex {
            let next = lit.index(after: i)
            if lit[i] == "\\", next < lit.endIndex, lit[next] == "(" {
                depth += 1
                i = lit.index(i, offsetBy: 2)
                continue
            }
            if depth > 0 {
                if lit[i] == "(" { depth += 1 }
                if lit[i] == ")" { depth -= 1 }
                i = next
                continue
            }
            plain.append(lit[i])
            i = next
        }
        return plain.filter { $0 == "," }.count + 1
    }

    guard let sent = literalAfter(marker, in: tm) else {
        check(false, "TunnelManager no longer sends a set_uplink_pace: message")
        exit(1)
    }
    guard let recvRange = pt.range(of: "set_uplink_pace:") else {
        check(false, "PacketTunnelProvider no longer handles set_uplink_pace:")
        exit(1)
    }
    let window = String(pt[recvRange.upperBound...].prefix(1200))
    guard let cr = window.range(of: "parts.count == "),
          let expected = Int(window[cr.upperBound...].prefix(while: { $0.isNumber })) else {
        check(false, "the receiver no longer states how many fields it requires")
        exit(1)
    }

    check(fieldCount(sent) == expected,
          "both ends agree on \(expected) fields (the sender writes \(fieldCount(sent)))")
    check(window.contains("guard") && window.contains("return"),
          "a malformed message is refused rather than half-applied")
}

// 17b. 🚨 AND THE BOOKKEEPING IS WORTH NOTHING IF NOBODY DRIVES IT. Two call
//      sites decide whether an outstanding intent is ever delivered, and BOTH
//      were missing in the first version: the cold-attach block (the only place
//      that sees a tunnel this app did not start — `NEVPNStatusDidChange` fires
//      on FUTURE transitions only) and the `.connected` branch of the
//      notification. A source scan, because neither can run without a live
//      NETunnelProviderSession.
//
//      SABOTAGE SEEN TO FAIL: delete the re-assert from the attach block.
//      Compiles; a tunnel started by another build then keeps its old pace while
//      Settings shows the new one.
do {
    let tm = source("VKTurnProxy/VKTurnProxy/TunnelManager.swift")

    if let call = tm.range(of: "applyUplinkPaceFromSettings()\n        default:") {
        // The states the attach re-assert covers sit just above the call.
        let lead = String(tm[..<call.lowerBound].suffix(220))
        for state in [".connected", ".connecting", ".reasserting"] {
            check(lead.contains(state),
                  "🚨 the attach re-assert covers \(state) — an app relaunched while the old "
                  + "tunnel is still coming up would otherwise create no intent at all")
        }
    } else {
        check(false, "the cold-attach re-assert is gone — nothing reconciles a running tunnel")
    }

    if let transition = tm.range(of: "case .connected:") {
        let window = String(tm[transition.upperBound...].prefix(2500))
        check(window.contains("flushPendingUplinkPace()"),
              "and an outstanding intent is flushed on the .connected transition")
    } else {
        check(false, "the .connected branch is gone")
    }

    check(tm.contains("scheduleUplinkPaceRetry"),
          "a timer retries a delivery whose completion never arrives — silence is not success")
}

print("The SwiftUI pop rule, and the launch-time calls")

// 11. 🚨 THE KEY MUST NOT BE OBSERVED BY THE NAVIGATION HOST. ContentView hosts
//     the NavigationView, so any @AppStorage it declares re-renders it on write —
//     and re-rendering the host tears down whatever is pushed. That is the exact
//     cause of build 177 and GitHub #65, and an unused declaration still counts,
//     because @AppStorage subscribes whether or not the value is read.
do {
    let advanced = source("VKTurnProxy/VKTurnProxy/AdvancedView.swift")
    let content = source("VKTurnProxy/VKTurnProxy/ContentView.swift")

    check(advanced.contains("@AppStorage(UplinkPace.key)"),
          "the pacer's key is declared on the pushed screen that owns the switch")
    check(!content.contains("UplinkPace.key") && !content.contains("uplinkPaceKiB"),
          "🚨 and NOT in ContentView, which hosts the NavigationView")
}

// 12. 🚨 THE RETIREMENTS MUST BE CALLED, AT LAUNCH, AND **EACH** OF THEM MUST BE
//     ORDERED — the first version of this section compared only the FIRST call
//     against the reader, so moving either of the others below it left the suite
//     green while the commit message claimed otherwise. A loop over the calls that
//     checks only existence is not a check on order. *(User-caught, 2026-08-17.)*
do {
    let app = source("VKTurnProxy/VKTurnProxy/VKTurnProxyApp.swift")
    guard let store = app.range(of: "_ = ServerStore.shared") else {
        check(false, "could not locate the launch sequence to order the retirements against")
        exit(1)
    }
    for call in ["UplinkPace.resetToProductionDefaultOnce",
                 "UplinkSynth.clearStaleValueOnce"] {
        guard let r = app.range(of: call) else {
            check(false, "\(call) is called at launch")
            continue
        }
        check(r.lowerBound < store.lowerBound,
              "\(call) runs BEFORE anything that reads its keys")
    }
}

// 13. 🚫 THE CHUNKING MACHINERY MUST STAY REMOVED ON THE SWIFT SIDE TOO. It was
//     deleted because packets 2..K of a chunk were written after a SINGLE pace
//     reservation, so the bucket metered one packet in K while reporting ENGAGED.
//     The Go guard covers the core; this one covers the config the app builds.
do {
    let tm = source("VKTurnProxy/VKTurnProxy/TunnelManager.swift")
    check(!tm.contains("uplink_chunk_k") && !tm.contains("UplinkChunk"),
          "the app no longer sends a chunk size to the tunnel")
    check(!FileManager.default.fileExists(atPath: "VKTurnProxy/VKTurnProxy/UplinkChunk.swift"),
          "and UplinkChunk.swift is gone rather than dormant")
}

print("DirectRouteSync — one apply at a time, last intent wins")

// 18. 🚨🚨 THE DEFECT THIS TYPE EXISTS FOR, AND IT IS THE ONE A FLAG CANNOT SEE.
//     Build 308-309 kept a single `routesAreDirect` Bool, read at the top of the
//     applier and written in its completion. Everything between is a window in
//     which the flag still reads the OLD value, so an OFF arriving while ON is in
//     flight compared false != false, called itself a no-op, and returned — then
//     ON completed and the routes were DIRECT while the profile and the switch
//     both said OFF, with nothing left to reconcile them.
//
//     SABOTAGE SEEN TO FAIL: make `finish` return nil instead of
//     `startIfNeeded()`. Compiles, and it is the OLD CODE EXACTLY — the
//     completion writes the state it finished with and nothing reconciles what
//     arrived meanwhile — so the queued OFF is never applied and the machine
//     settles at ON with the profile saying OFF.
//
//     ⚠️ AND THE SABOTAGE I FIRST WROTE HERE DOES NOT REDDEN THIS SECTION: with
//     the `guard inFlight == nil` dropped, `intend(false)` still returns nil
//     because at that instant `desired == applied == false`, so every assertion
//     below stays green. That guard is what section 19 tests; this one tests the
//     completion. Two properties, two sabotages — a section validated by the
//     wrong one is a section validated by nothing. *(Caught by running it.)*
do {
    var s = DirectRouteSync(applied: false)

    let first = s.intend(true)
    check(first == true, "an intent on an idle machine starts that apply")

    let second = s.intend(false)
    check(second == nil, "a flip WHILE ONE IS IN FLIGHT starts nothing…")
    check(s.desired == false, "…but is recorded as the desired state")
    check(s.inFlight == true, "and the running apply is still the old one")

    let queued = s.finish(ok: true)
    check(queued == false, "🚨 the LATE completion hands the queued flip straight on")
    check(s.applied == true, "the routes are momentarily what the finished apply left")

    check(s.finish(ok: true) == nil, "and when that one lands there is nothing owed")
    check(s.applied == false && s.isSettled,
          "🚨 ON in flight → OFF → late ON completion ends at OFF, which is the whole point")
}

// 19. 🚨 ONE TAP, TWO PATHS, ONE APPLY. DIRECT is delivered by KVO on the profile
//     AND by the `set_direct:` message, which normally carry the SAME state. With
//     the old flag both passed the guard while the first apply was in flight, so a
//     single toggle started two concurrent `setTunnelNetworkSettings`.
//
//     SABOTAGE SEEN TO FAIL: the same one as above — dropping the in-flight guard
//     makes the second path return `true` here instead of nil.
do {
    var s = DirectRouteSync(applied: false)
    check(s.intend(true) == true, "the first path starts the apply")
    check(s.intend(true) == nil, "🚨 the second path with the SAME state starts nothing")
    check(s.finish(ok: true) == nil, "and the single completion settles it")
    check(s.applied == true && s.isSettled, "routes DIRECT, nothing outstanding")
}

// 20. A FAILED APPLY MUST NOT MOVE `applied`, must be retried, and the retry must
//     be BOUNDED — the retry is self-driving (a completion starts the next apply),
//     so an unbounded one would spin for the life of the session against a
//     provider that will never accept the settings.
//
//     SABOTAGE SEEN TO FAIL: set `applied = value` unconditionally in `finish`
//     (drop the `if ok`). Compiles; the machine then believes a failed apply
//     worked, settles immediately, and reports DIRECT to the app.
do {
    var s = DirectRouteSync(applied: false)

    // Count the applies the machine actually STARTS, driving it exactly as the
    // provider does: `intend` returns the first, every `finish` returns the next.
    // ⚠️ The first version of this loop counted them by hand and was one short —
    // my arithmetic, not the code's, which is why the expectation prints the
    // value it got. (Same slip as build 284's; the fix is the same.)
    var started = 0
    var next = s.intend(true)
    while next != nil {
        started += 1
        check(s.applied == false, "🚨 a FAILED apply never moves `applied`")
        next = s.finish(ok: false)
    }

    check(started == DirectRouteSync.maxAttempts,
          "a failing apply is retried and STOPS at maxAttempts "
          + "(\(DirectRouteSync.maxAttempts)); started \(started)")
    check(s.isStuck, "🚨 and it SAYS it is stuck — the old code failed silently")
    check(!s.isSettled, "a stuck machine is not a settled one")
    check(s.desired == true && s.applied == false,
          "the intent stays unmet rather than being forgotten")

    check(s.intend(true) == true, "a fresh intent gets a fresh budget")
}

// 21. THE STATE THE APP IS TOLD IS `applied`, NEVER `desired`. The whole reason
//     the reply carries a value at all is that build 309 answered "ok" for the
//     attempt and the app then displayed the profile it had just written.
do {
    var s = DirectRouteSync(applied: false)
    _ = s.intend(true)
    check(s.desired == true && s.applied == false,
          "🚨 mid-flight the two disagree, and only `applied` describes the routes")
    _ = s.finish(ok: false)
    check(s.applied == false, "a failure keeps them disagreeing rather than papering over it")
}

// 22. 🚨 THE STARTUP MODE IS A CONSTRUCTOR ARGUMENT, NOT A SECOND APPLY. iOS can
//     restart the extension alone, and 309 then applied FULL routes, declared the
//     tunnel ready and re-applied DIRECT — a second ~420 ms
//     `setTunnelNetworkSettings`, a window of tunnelled traffic the user believed
//     was going around, and a fresh chance for the TUN fd to move.
do {
    var s = DirectRouteSync(applied: true)
    check(s.isSettled && s.applied == true,
          "a tunnel that came up DIRECT is already settled — nothing to apply")
    check(s.intend(true) == nil, "and the profile agreeing with it starts no apply at all")
    check(s.intend(false) == false, "while a genuine change still does")
}

// 23. THE PROVIDER'S REPLY IS PARSED STRICTLY BY THE APP — an unreadable answer is
//     NOT a confirmation, because "no answer" and "yes" must never be the same
//     thing. Mirrors TunnelManager.parseDirectReply.
do {
    check(DirectRouteSync.parseReply("direct=1") == true, "a bare reply parses")
    check(DirectRouteSync.parseReply("direct=0 want=0 busy=0") == false,
          "and so does the get_direct form with extra fields")
    check(DirectRouteSync.parseReply("direct=1 want=0 busy=1") == true,
          "the APPLIED field is the one read, not want")
    check(DirectRouteSync.parseReply("ok") == nil, "🚨 the old 'ok' reply is not a state")
    check(DirectRouteSync.parseReply("") == nil && DirectRouteSync.parseReply(nil) == nil,
          "and silence is not a state either")
    check(DirectRouteSync.parseReply("direct=yes") == nil, "a malformed value is refused, not guessed")
}

// 24. 🚨 AN UNCONFIRMED ROUTING CHANGE MUST REACH THE SCREEN, AND ONLY A
//     CONFIRMATION MAY CLEAR IT. This is the two-part-hookup trap: a `@Published`
//     nobody renders is a green suite and a silent failure, and the dangerous
//     half is ON → OFF, where an unconfirmed result leaves traffic possibly
//     outside a tunnel the UI says is carrying it.
//
//     FOUR SABOTAGES, EACH RUN AND EACH REDDENING EXACTLY ONE CHECK:
//       a. delete the `if let problem = tunnel.directModeError` row from
//          AdvancedView — the state survives and nothing renders it;
//       b. write the save failure to `errorMessage` again;
//       c. drop `guard !direct else { return }` — an unconfirmed ON would then
//          reconnect too, which ends the DIRECT the user just asked for;
//       d. replace the `switchAndReconnect` call — an unconfirmed OFF would be
//          reported and left alone, which is the leak this section exists for.
//     ⚠️ The comment first named a fifth that reddens NOTHING ("clear
//     directModeError in the .silent branch"): no check here reads that branch.
//     Predicting a sabotage is not running one — see the twelfth instance in
//     feedback_tests_must_be_seen_to_fail.
do {
    let adv = source("VKTurnProxy/VKTurnProxy/AdvancedView.swift")
    let tm = source("VKTurnProxy/VKTurnProxy/TunnelManager.swift")

    check(adv.contains("tunnel.directModeError"),
          "🚨 the DIRECT switch RENDERS its own error — a @Published nobody shows is not a report")
    check(tm.contains("@Published private(set) var directModeError"),
          "and routing has its OWN error field, not the shared errorMessage")
    check(!tm.contains("errorMessage = \"Could not switch routing"),
          "🚨 routing failures no longer write to the shared errorMessage, which unrelated flows clear")

    // The reconnect fallback exists and is reached only for the unsafe direction.
    let fn = tm.range(of: "private func directChangeUnconfirmed")
    check(fn != nil, "the unconfirmed-change handler exists")
    let body = fn.map { String(tm[$0.lowerBound...].prefix(1400)) } ?? ""
    check(body.contains("guard !direct else { return }"),
          "🚨 an unconfirmed ON is left to the user — it cannot leak, and a reconnect would end DIRECT")
    check(body.contains("switchAndReconnect"),
          "🚨 but an unconfirmed OFF REBUILDS the tunnel — the only repair that cannot itself be unconfirmed")
}

// ─────────────────────────────────────────────────────────────────────────────
// 25. THE RESULT IS RENDERED FROM THE RUN, NOT FROM THE SCREEN'S CONTROLS.
//
//     The knobs are @AppStorage bindings that keep living after Run is pressed,
//     so a finished result rendered from them changes when the user touches a
//     picker. Concretely: a download-only run grew an "Upload 0.0 Mbit/s" row on
//     a tap that measured nothing.
//
//     SABOTAGES RUN, each reddening exactly one check:
//       a. render `if direction != "upload"` in SpeedTestResultView instead of
//          `run.ranDownload`;
//       b. delete `startedRun` from the runner — the view then has nothing to
//          render from and falls back to the bindings.
do {
    let result = source("VKTurnProxy/VKTurnProxy/SpeedTestResultView.swift")
    let runner = source("VKTurnProxy/VKTurnProxy/SpeedTestRunner.swift")
    let view = source("VKTurnProxy/VKTurnProxy/SpeedTestView.swift")

    check(runner.contains("private(set) var startedRun: SpeedTestRunConfig?"),
          "🚨 the runner records the config the run STARTED with")
    check(result.contains("run.ranDownload") && result.contains("run.ranUpload"),
          "🚨 the result picks its rows from the RUN, not from the live Direction binding")
    check(!result.contains("@AppStorage"),
          "🚨 the result view owns no live bindings at all")
    check(view.contains("SpeedTestResultView(run:"),
          "and the screen passes the recorded run into it")

    // The parameters are history once a run starts.
    let cfg = SpeedTestRunConfig(serverID: "1", serverLabel: "x", threads: 8,
                                 direction: "download", durationSec: 15)
    check(cfg.ranDownload && !cfg.ranUpload,
          "a download-only run reports one direction, whatever the picker says later")
}

// ─────────────────────────────────────────────────────────────────────────────
// 26. THE PATH LABEL DESCRIBES THE WHOLE RUN, NOT ITS FIRST INSTANT.
//
//     DIRECT is a LIVE route switch (~420 ms) and the runner deliberately
//     outlives the screen, so a run can span two paths. Reading the path once at
//     start records something that may simply not be true of the bytes measured
//     — and the old code did exactly that under a comment arguing for it.
//
//     SABOTAGES RUN:
//       a. `isAttributable` returning `true` unconditionally — the "changed"
//          check goes red, the single-path one stays green;
//       b. `record` appending unconditionally — a stable run reports a change.
do {
    check(SpeedTestPath.current(connected: false, directMode: false) == .vpnOff,
          "no tunnel ⇒ VPN off")
    check(SpeedTestPath.current(connected: true, directMode: false) == .throughVPN,
          "connected, not DIRECT ⇒ through the tunnel")
    check(SpeedTestPath.current(connected: true, directMode: true) == .directMode,
          "🚨 DIRECT is labelled, never refused — measuring without the tunnel is the arm users want")

    var stable = SpeedTestPathTrace(.throughVPN)
    stable.record(.throughVPN)
    stable.record(.throughVPN)
    check(stable.isAttributable && stable.label == SpeedTestPath.throughVPN.rawValue,
          "a run that stayed put is attributable and says so plainly")

    var moved = SpeedTestPathTrace(.throughVPN)
    moved.record(.directMode)
    check(!moved.isAttributable,
          "🚨 a run whose route changed is NOT attributable to either path")
    check(moved.label.contains("CHANGED"),
          "🚨 and the result says so instead of picking one of them")

    var andBack = SpeedTestPathTrace(.throughVPN)
    andBack.record(.directMode)
    andBack.record(.throughVPN)
    check(andBack.seen.count == 3,
          "returning to the first path is two changes, not zero — the run still spanned both")
}

// ─────────────────────────────────────────────────────────────────────────────
// 27. THE SERVER LIST IS DESCRIBED BY THE PATH IT WAS FETCHED ON.
//
//     Ookla builds the list from the apparent IP, so it is "near your exit" with
//     the tunnel up and "near you" with it down. The header used to be computed
//     from the LIVE tunnel state while the rows were whatever had been fetched
//     earlier — so after a switch it confidently described a neighbourhood the
//     rows did not come from. A header that lies is worse than none.
//
//     SABOTAGES RUN:
//       a. `header(now:)` ignoring `fetchedOn` and branching on `now` — the
//          stale-header check reddens, the fresh one stays green;
//       b. `staleNotice` returning nil always.
do {
    let picker = source("VKTurnProxy/VKTurnProxy/SpeedTestServerPicker.swift")
    let list = SpeedTestServerList(servers: [], fetchedOn: .throughVPN)

    check(list.header(now: .throughVPN) == "Servers near your EXIT",
          "a fresh list names the exit's neighbourhood")
    check(list.header(now: .vpnOff).contains("before the route changed"),
          "a stale list says so")
    // 🚨 THE DISCRIMINATING CASE, and the reason this check exists at all: the
    // rows were fetched through the tunnel, we are now looking at them with the
    // tunnel off, and the header must still describe THE ROWS — near the EXIT —
    // not where the device is now. An earlier version of this section only
    // asserted the "before the route changed" suffix, which comes from isStale;
    // it stayed GREEN when header() was rewired to branch on `now`.
    check(list.header(now: .vpnOff).contains("near your EXIT"),
          "🚨 a stale header describes the ROWS' neighbourhood, not the current one")
    check(SpeedTestServerList(servers: [], fetchedOn: .vpnOff)
            .header(now: .throughVPN).contains("near you")
          && !SpeedTestServerList(servers: [], fetchedOn: .vpnOff)
            .header(now: .throughVPN).contains("EXIT"),
          "🚨 and the same the other way round — a list fetched off-VPN never claims the exit")
    check(list.staleNotice(now: .vpnOff) != nil && list.staleNotice(now: .throughVPN) == nil,
          "the notice appears only when the rows and the route disagree")
    check(list.staleNotice(now: .vpnOff)?.contains("pinned server is unaffected") == true,
          "🚨 and it does NOT clear the pin — pinning one id across tunnel states is the " +
          "only thing that makes a VPN-on/off pair comparable")
    check(picker.contains("runner.serverList?.header(now: livePath)"),
          "🚨 the picker asks the LIST for its header instead of computing one from the live state")
}

// ─────────────────────────────────────────────────────────────────────────────
// 28. 🚨 THE Go↔Swift WIRE CONTRACT, WHICH FAILS ASYMMETRICALLY.
//
//     A field Go sends and Swift ignores is silent and harmless. A non-Optional
//     Swift CodingKey for a field Go does NOT send is FATAL: the synthesized
//     decoder throws, and the screen sits at "running" for ever.
//
//     So this checks BOTH directions over the Go source of truth.
//
//     SABOTAGES RUN:
//       a. remove `window_sec` from the Swift CodingKeys — "decoded by Swift"
//          reddens;
//       b. add a bogus `case ghost = "ghost"` key — "sent by Go" reddens.
do {
    let goSrc = source("pkg/speedtest/speedtest.go")
    // 🚨 The Swift wire types moved to their own file so the harness could
    // COMPILE them; a scan still pointed at the runner would find no CodingKeys
    // and report every Go field as undecoded — on a correct tree. Read both.
    let swiftSrc = source("VKTurnProxy/VKTurnProxy/SpeedTestWire.swift")
        + source("VKTurnProxy/VKTurnProxy/SpeedTestRunner.swift")

    // Every `json:"name"` tag inside one Go struct. Plain scanning, no regex
    // literals: a `"` cannot appear inside one.
    func goTags(after marker: String) -> Set<String> {
        guard let start = goSrc.range(of: marker) else {
            check(false, "🚨 anchor \(marker) missing from the Go source — every check below would be vacuous")
            return []
        }
        var body = String(goSrc[start.upperBound...])
        if let close = body.range(of: "\n}\n") { body = String(body[..<close.lowerBound]) }
        var out = Set<String>()
        for piece in body.components(separatedBy: "json:\"").dropFirst() {
            let tag = piece.prefix { $0 != "\"" && $0 != "," }
            if !tag.isEmpty { out.insert(String(tag)) }
        }
        return out
    }

    let phaseTags = goTags(after: "type Phase struct")
    let progressTags = goTags(after: "type Progress struct")
    check(phaseTags.count > 8 && progressTags.count > 8,
          "the Go structs were parsed (\(phaseTags.count) phase, \(progressTags.count) progress fields)")

    // Every wire name Swift will accept: the renamed `case x = "y"` form plus the
    // bare `case a, b, c` form, where the property name IS the wire name.
    var swiftKeys = Set<String>()
    for line in swiftSrc.components(separatedBy: "\n") {
        let t = line.trimmingCharacters(in: CharacterSet.whitespaces)
        guard t.hasPrefix("case ") else { continue }
        let rest = String(t.dropFirst(5))
        if let eq = rest.range(of: "= \"") {
            let name = rest[eq.upperBound...].prefix { $0 != "\"" }
            swiftKeys.insert(String(name))
        } else {
            for name in rest.components(separatedBy: ",") {
                let n = name.trimmingCharacters(in: CharacterSet.whitespaces)
                if !n.isEmpty && !n.contains(" ") { swiftKeys.insert(n) }
            }
        }
    }
    check(swiftKeys.count > 15, "the Swift CodingKeys were parsed (\(swiftKeys.count) keys)")

    // Every field Go sends must be decoded — otherwise it silently never reaches
    // the screen, which is how warmup_sec was shipped and then dropped.
    let goAll = phaseTags.union(progressTags)
    let undecoded = goAll.subtracting(swiftKeys)
    check(undecoded.isEmpty,
          "🚨 every field Go sends is decoded by Swift (missing: \(undecoded.sorted()))")

    // And nothing Swift insists on may be absent from Go.
    let unknown = swiftKeys.subtracting(goAll)
    check(unknown.isEmpty,
          "🚨 Swift decodes nothing Go does not send — a key Go dropped throws and freezes the screen (extra: \(unknown.sorted()))")
}

// ─────────────────────────────────────────────────────────────────────────────
// 29. THE SPEED TEST'S KEYS ARE NOT OBSERVED BY THE NAVIGATION HOST.
//
//     An unused @AppStorage is still SUBSCRIBED, so declaring one of these in
//     ContentView — which hosts the NavigationView — makes any write tear down
//     whatever is pushed. That is the build-177/issue-65 pop trap.
do {
    let content = source("VKTurnProxy/VKTurnProxy/ContentView.swift")
    check(!content.contains("speedTest"),
          "🚨 no speedTest @AppStorage key is declared in the NavigationView host")
    check(content.contains("SpeedTestView(tunnel: tunnel)"),
          "and the screen is reached from MainNavigationLinks, which does not observe the tunnel")
}

// ─────────────────────────────────────────────────────────────────────────────
// 30. A POLL THAT CANNOT BE READ MUST SAY SO, NOT FREEZE.
//
//     The decode used to be `try?` with a bare `return`: a wire mismatch left the
//     screen on its last value, the 2 Hz timer never invalidated and the Run
//     button never came back. Killing the app was the only way out.
do {
    let runner = source("VKTurnProxy/VKTurnProxy/SpeedTestRunner.swift")
    check(!runner.contains("try? JSONDecoder().decode(SpeedTestProgress.self"),
          "🚨 the progress decode is not silently discarded")
    check(runner.contains("stopPolling()"),
          "and there is one place that stops the timer")
    let poll = runner.range(of: "private func poll()")
    let body = poll.map { String(runner[$0.lowerBound...].prefix(1400)) } ?? ""
    check(body.contains("catch"),
          "🚨 a decode failure is caught")
    check(body.contains("built from different versions"),
          "🚨 and reported as what it is — the app and the engine disagreeing about the wire")
}

// ─────────────────────────────────────────────────────────────────────────────
// 31. AUTOMATIC SERVER SELECTION IS ANNOUNCED, AND IT SHOUTS ONLY WHEN IT MOVED.
//
//     Ookla selects from the apparent IP. Three runs on an unchanged path,
//     minutes apart, picked 31309 / 31309 / 69521 — so the obvious use of this
//     screen, pressing Run twice and comparing, can silently compare two
//     different servers.
//
//     🚫 It deliberately does NOT warn on every automatic run: `auto` is the
//     default, most people will never pin anything, and painting every result
//     orange teaches them that orange means nothing. The loud case is the one
//     that actually cost them a comparison.
//
//     SABOTAGES RUN, each reddening exactly one check:
//       a. `isWarning` returning true for `.automatic` — the "quiet" check goes
//          red, the moved one stays green;
//       b. `of(...)` ignoring `pinnedID` — the pinned check goes red;
//       c. dropping the `previous != ranOn` comparison — the moved check goes red.
do {
    let result = source("VKTurnProxy/VKTurnProxy/SpeedTestResultView.swift")

    // A pinned run is comparable by construction and says nothing.
    let pinned = SpeedTestServerChoice.of(pinnedID: "31309", ranOn: "31309", previous: "69521")
    check(pinned == .pinned && pinned.note == nil && !pinned.isWarning,
          "a pinned server produces no note at all — nothing about it is surprising")

    // First automatic run: a quiet note, not a warning.
    let first = SpeedTestServerChoice.of(pinnedID: "", ranOn: "31309", previous: nil)
    check(first == .automatic && first.note != nil && !first.isWarning,
          "🚫 the first automatic run explains itself QUIETLY — orange on every run trains " +
          "people to ignore orange")

    // Automatic, same server as before: still quiet.
    let steady = SpeedTestServerChoice.of(pinnedID: "", ranOn: "31309", previous: "31309")
    check(steady == .automatic && !steady.isWarning,
          "automatic selection that stayed put is not a problem and is not reported as one")

    // Automatic, and it MOVED — the case that cost a comparison.
    let moved = SpeedTestServerChoice.of(pinnedID: "", ranOn: "69521", previous: "31309")
    check(moved == .automaticMoved(from: "31309", to: "69521"),
          "🚨 a moved automatic selection is recognised as such")
    check(moved.isWarning,
          "🚨 and it is the ONE case that warns — two runs on different servers are not comparable")
    check(moved.note?.contains("31309") == true && moved.note?.contains("69521") == true,
          "the warning names both servers, so the user can see what changed")

    // A run that never reached a server must not become a baseline.
    let noServer = SpeedTestServerChoice.of(pinnedID: "", ranOn: "", previous: "31309")
    check(!noServer.isWarning,
          "a run that selected no server at all does not accuse the next one of moving")

    check(result.contains("previousServerID"),
          "the result view is given the previous run's server — without it 'moved' is unanswerable")
    check(result.contains("serverChoice.isWarning"),
          "🚨 and it renders the two cases differently, which is the whole point of the split")

    // 🚨 The engine string names the METHODOLOGY; only the app build names the
    // BINARY. Two builds can share every number in the engine string, so a
    // result without this cannot be traced to the code that produced it.
    check(result.contains("app build"),
          "🚨 the result carries the app build, not only the engine version")
    check(result.contains("CFBundleVersion"),
          "and it reads it from the bundle rather than duplicating a constant")
}

// ─────────────────────────────────────────────────────────────────────────────
// 32. THE BASELINE IS THE LAST SUCCESSFUL *AUTOMATIC* RUN, AND A REFUSED START
//     IS NOT A RESULT.
//
//     Two false readings were live:
//       - a PINNED run set the baseline, so pin 31309 → unpin → run auto → the
//         screen accused automatic selection of moving when the USER had moved
//         the pin;
//       - a run that errored or was stopped set it too, though it produced
//         nothing to compare against.
//
//     And a refused start faked a `progress` with state "error". The result
//     section renders only when `startedRun` is set, so on the FIRST attempt
//     that error appeared nowhere at all — the button did nothing — and once a
//     previous run existed it rendered inside THAT run's section.
//
//     SABOTAGES RUN, each reddening exactly one check:
//       a. drop `wasAutomatic` from updatesBaseline — the pinned check reddens;
//       b. accept state "error" as well — the stopped-run check reddens;
//       c. set `progress` instead of `refusal` on a start failure — the runner
//          scan reddens.
do {
    let runner = source("VKTurnProxy/VKTurnProxy/SpeedTestRunner.swift")

    check(SpeedTestServerChoice.updatesBaseline(state: "done", wasAutomatic: true, ranOn: "31309"),
          "a successful automatic run becomes the baseline")
    check(!SpeedTestServerChoice.updatesBaseline(state: "done", wasAutomatic: false, ranOn: "31309"),
          "🚨 a PINNED run does not — the user moving their own pin is not automatic selection moving")
    check(!SpeedTestServerChoice.updatesBaseline(state: "error", wasAutomatic: true, ranOn: "31309"),
          "🚨 a stopped or failed run does not — it produced nothing to compare against")
    check(!SpeedTestServerChoice.updatesBaseline(state: "done", wasAutomatic: true, ranOn: ""),
          "and a run that never reached a server has no id to offer")

    // A refused start must reach the user through `refusal`, not through a
    // fabricated result.
    check(runner.contains("refusal = startError"),
          "🚨 a start failure is reported as a REFUSAL, which is rendered whether or not a " +
          "previous run exists")
    check(!runner.contains("p.error = startError"),
          "🚨 and it no longer fabricates a progress object, which the result section either " +
          "hides entirely or attributes to the PREVIOUS run")
    check(runner.contains("lastAutomaticServerID"),
          "the baseline is named for what it holds")
}

// ─────────────────────────────────────────────────────────────────────────────
// 33. THE PICKER CAN REACH A SERVER THE NEARBY LIST DOES NOT CONTAIN.
//
//     The nearby list is built from the APPARENT IP. Measured: a user in Funchal
//     was placed by Ookla at [40.851, -8.399] on the mainland, so the list held
//     Lisbon servers 249 km from nobody and NOT the server in their own city —
//     the one with sub-millisecond latency. No amount of local filtering reaches
//     it; `search=` on Ookla's own endpoint does, and so does an id.
//
//     And the distance shown is Ookla's estimate from that same wrong place: the
//     Funchal server read 1186 km via search and 975 km via id. Latency is the
//     measured one, so it leads.
//
//     SABOTAGES RUN, each reddening exactly one check:
//       a. `proximity` printing latency even when it is 0 — the unknown check;
//       b. drop the "est." from the distance — the labelling check;
//       c. remove the searchServers call from the picker — the reach check.
do {
    let picker = source("VKTurnProxy/VKTurnProxy/SpeedTestServerPicker.swift")
    let runner = source("VKTurnProxy/VKTurnProxy/SpeedTestRunner.swift")

    let measured = SpeedTestServer(id: "31551", name: "Funchal", sponsor: "MEO",
                                   country: "Portugal", host: "h:8080",
                                   distanceKm: 1186, latencyMs: 0.8)
    // 🚨 THIS CHECK USED TO ACCEPT "0 ms" — the exact rendering that later turned
    // out to be the defect: a real 0.3 ms printed as 0 and became
    // indistinguishable from "not measured". An assertion loose enough to pass
    // on the broken output is not a guard. It now demands the VALUE.
    check(measured.proximity.contains("0.8 ms"),
          "🚨 a sub-millisecond latency is shown WITH its decimal, not rounded to 0 ms")
    check(SpeedTestServer(id: "1", name: "n", sponsor: "s", country: "c", host: "h",
                          distanceKm: 10, latencyMs: 24).proximity.contains("24 ms"),
          "and an ordinary latency keeps whole milliseconds")
    check(measured.proximity.contains("est."),
          "🚨 and the distance is labelled an ESTIMATE — Ookla computes it from where it " +
          "believes you are, which was measured wrong by 1186 km")

    // A lookup by id performs no ping, so there is no latency to show.
    let byID = SpeedTestServer(id: "31551", name: "Funchal", sponsor: "MEO",
                               country: "Portugal", host: "h:8080",
                               distanceKm: 975, latencyMs: 0)
    check(!byID.proximity.contains("ms"),
          "🚨 an unmeasured latency is OMITTED, never printed as 0 ms — that would read as " +
          "sub-millisecond, which is exactly the value this server really has and would be " +
          "true by accident")

    check(runner.contains("wgSpeedtestFindServers"),
          "🚨 the runner can ask OOKLA, not only filter the rows it holds")
    check(picker.contains("runner.searchServers(query)"),
          "🚨 and the picker offers it — otherwise a server outside the nearby list is " +
          "unreachable however it is spelled")
    check(picker.contains("NOT necessarily near you"),
          "search results are kept apart from the nearby list and say so")
}

// ─────────────────────────────────────────────────────────────────────────────
// 34. THE SEARCH HAS ITS OWN STATE, AND IT IS ONE VALUE.
//
//     Three defects, all from splitting one thing into several:
//       - the search shared serversLoading/serversError with the nearby list, so
//         a failed search blanked a perfectly good list and offered a "Try
//         again" that retried the OTHER operation;
//       - query and results were separate @Published properties, so from the
//         start of a new search until it finished the OLD results were shown
//         under the NEW heading;
//       - a late completion could resurrect results after Clear search.
//
//     The state type makes a mismatched query UNREPRESENTABLE — a result carries
//     the query it answers — and a generation counter makes a stale completion
//     unapplicable.
//
//     SABOTAGES RUN, each reddening exactly one check:
//       a. give `.results` no query — the pairing check stops compiling, so
//          instead: make `query` return nil for `.results`;
//       b. drop the generation bump from clearSearch;
//       c. write serversError from the search path again.
do {
    let runner = source("VKTurnProxy/VKTurnProxy/SpeedTestRunner.swift")
    let picker = source("VKTurnProxy/VKTurnProxy/SpeedTestServerPicker.swift")

    // A result cannot exist apart from the query it answers.
    let found = SpeedTestSearchState.results(
        query: "Funchal",
        list: SpeedTestServerList(servers: [], fetchedOn: .throughVPN))
    check(found.query == "Funchal",
          "🚨 results carry the query they answer — the heading cannot describe another search")
    check(SpeedTestSearchState.searching(query: "Funchal").isSearching,
          "a search in flight is distinguishable from one that finished")
    check(SpeedTestSearchState.idle.query == nil,
          "idle is about no query at all")
    check(SpeedTestSearchState.failed(query: "x", message: "boom").query == "x",
          "a failure names the query that failed, so 'Search again' retries THAT one")

    check(runner.contains("searchGeneration"),
          "🚨 a generation counter exists — otherwise a slow search resurrects itself after Clear")
    check(runner.contains("generation == self.searchGeneration"),
          "🚨 and the completion is DROPPED unless it is the current one")
    let clear = runner.range(of: "func clearSearch()")
    let clearBody = clear.map { String(runner[$0.lowerBound...].prefix(220)) } ?? ""
    check(clearBody.contains("searchGeneration += 1"),
          "🚨 clearing bumps it too — a search in flight when the user clears must not come back")

    // The two operations do not share their failure channel.
    // Scoped to searchServers: loadServers legitimately writes serversError, and
    // an unscoped scan would just be asserting that the nearby list has no error
    // path at all.
    let fn = runner.range(of: "func searchServers(")
    let searchBody = fn.map { String(runner[$0.lowerBound...].prefix(2000)) } ?? ""
    check(!searchBody.isEmpty, "searchServers was found — otherwise the check below is vacuous")
    check(!searchBody.contains("serversError"),
          "🚨 the search does not write the NEARBY list's error, which would blank a good list")
    check(!searchBody.contains("serversLoading"),
          "🚨 nor its loading flag, which would hide the list behind the wrong spinner")
    // Fragment only: the source contains a string interpolation, which cannot be
    // written literally here without becoming one.
    check(picker.contains("Search for ") && picker.contains("failed:"),
          "and the search reports its own failure, naming its own query")
    check(picker.contains("runner.searchServers(query)"),
          "🚨 'Search again' retries the SEARCH, not the nearby-list fetch")
}

// ─────────────────────────────────────────────────────────────────────────────
// 35. A LATENCY BELONGS TO THE PATH IT WAS MEASURED ON.
//
//     Latency is now the number the picker leads with and tells people to choose
//     by — which makes it the number that most needs a path. A search run
//     through the tunnel kept showing its latencies after a switch to DIRECT,
//     where they describe a route no longer in use.
//
//     🎯 The search reuses SpeedTestServerList rather than growing its own
//     staleness rule: a second copy of a rule is how two copies drift apart, and
//     this project has paid for that more than once.
//
//     SABOTAGES RUN, each reddening exactly one check:
//       a. latencyNotice ignoring isStale — the fresh-path check;
//       b. it returning a notice even with no measured latencies — the
//          nothing-to-warn-about check;
//       c. searchServers capturing the path at COMPLETION instead of at start —
//          not scannable, so it is stated in the comment there and left to
//          review.
do {
    let picker = source("VKTurnProxy/VKTurnProxy/SpeedTestServerPicker.swift")
    let runner = source("VKTurnProxy/VKTurnProxy/SpeedTestRunner.swift")

    let measured = SpeedTestServer(id: "31551", name: "Funchal", sponsor: "MEO",
                                   country: "Portugal", host: "h", distanceKm: 1186,
                                   latencyMs: 5.6)
    let onVPN = SpeedTestServerList(servers: [measured], fetchedOn: .throughVPN)

    check(onVPN.latencyNotice(now: .throughVPN) == nil,
          "on the same route the latencies stand and nothing is said")
    check(onVPN.latencyNotice(now: .directMode) != nil,
          "🚨 after the route changes the latencies are disclaimed — they describe the old path")
    check(onVPN.latencyNotice(now: .directMode)?.contains("Through VPN") == true,
          "and the notice names the route they WERE measured on")

    // Nothing measured, nothing to disclaim.
    let unmeasured = SpeedTestServer(id: "1", name: "n", sponsor: "s", country: "c",
                                     host: "h", distanceKm: 10, latencyMs: 0)
    check(SpeedTestServerList(servers: [unmeasured], fetchedOn: .throughVPN)
            .latencyNotice(now: .vpnOff) == nil,
          "a list with no measured latency says nothing about latency")

    // 🚨 ONE GUARD FOR BOTH FETCHES. Go allows one activity at a time; this side
    // used two separate flags and could start both, whereupon Go's `busy:`
    // refusal replaced a perfectly good nearby list with an error this side had
    // caused. The two are triggered from different places, so only a shared
    // predicate keeps them apart.
    //
    // Sabotage run: restore `guard !serversLoading` in loadServers — the first
    // check reddens, the second stays green.
    check(runner.contains("var isFetchingServers: Bool { serversLoading || search.isSearching }"),
          "🚨 one predicate covers the nearby fetch AND the search")
    let loadFn = runner.range(of: "func loadServers()")
    let loadBody = loadFn.map { String(runner[$0.lowerBound...].prefix(400)) } ?? ""
    check(loadBody.contains("guard !isFetchingServers"),
          "🚨 and the nearby fetch takes it — otherwise it starts on top of a running search")
    let searchFn = runner.range(of: "func searchServers(")
    let searchGuard = searchFn.map { String(runner[$0.lowerBound...].prefix(300)) } ?? ""
    check(searchGuard.contains("!isFetchingServers"),
          "as does the search")

    check(runner.contains("let fetchedOn = Self.currentPath()"),
          "🚨 the search records the path at the START — recording it at completion would " +
          "stamp results with the route the user had already switched to")
    check(picker.contains("list.latencyNotice(now: livePath)"),
          "🚨 and the SEARCH results carry the notice too, not only the nearby list")
}

// ─────────────────────────────────────────────────────────────────────────────
// 36. DIRECT FROM THE LIVE ACTIVITY (build 326).
//
//     The point of the button is to step around the VPN for one site and back
//     without opening the app, Settings and Advanced — and without tearing the
//     tunnel down, which is what makes DIRECT worth having at all.
//
//     Four things have to hold, and each has a recorded reason:
//       - the field is OPTIONAL on the wire. A card started by an older build
//         is decoded by the NEW widget; a non-Optional Bool throws .keyNotFound
//         and breaks a card nobody can refresh until the app next runs. This is
//         the same trap as compactClock and as the ServerProfile wipe.
//       - a routing change PUSHES the card. Nothing else does: a DIRECT flip
//         does not move the tunnel's status, which is what sync() is driven by,
//         so without this the card would claim traffic is tunnelled while it is
//         not.
//       - the intent is AWAITED in the handler. perform() ends and the app is
//         suspended; an un-awaited change would leave the card stale.
//       - THREE buttons, never four. The island's expanded .bottom region
//         silently CLIPS the rest — a fourth would not fail to build, it would
//         simply not be there.
//
//     SABOTAGES RUN, each reddening exactly one check:
//       a. make `direct` non-Optional in ContentState;
//       b. drop the refreshNow() call from refreshDirectMode;
//       c. drop the `await` in the .setDirect handler.
do {
    let attrs = source("VKTurnProxy/VKTurnProxy/VPNActivityAttributes.swift")
    let intents = source("VKTurnProxy/VKTurnProxy/LiveActivityIntents.swift")
    let controller = source("VKTurnProxy/VKTurnProxy/LiveActivityController.swift")
    let tunnel = source("VKTurnProxy/VKTurnProxy/TunnelManager.swift")
    let widget = source("VKTurnProxy/VKTurnProxyWidget/VPNLiveActivity.swift")

    check(attrs.contains("var direct: Bool?"),
          "🚨 the routing state on the wire is OPTIONAL — a non-Optional Bool breaks every card " +
          "started by an older build, and no one can refresh it")
    check(intents.contains("case setDirect(Bool)") && intents.contains("struct SetDirectIntent"),
          "the action and its intent exist")
    // 🚨 SCOPED TO THE CASE BODY, AND IT CHECKS FOR THE ESCAPE TOO. A first
    // version asserted only that the string "await ...setDirectMode" appeared
    // anywhere — which `Task { await ... }` satisfies perfectly, and that is
    // exactly the defect: a Task detaches the work from perform(), the app is
    // suspended, and the change may never finish. The sabotage passed. Third
    // time today an assertion of mine was loose enough to accept the thing it
    // was written to forbid.
    let caseStart = controller.range(of: "case .setDirect(let direct):")
    let caseBody = caseStart.map { String(controller[$0.lowerBound...].prefix(1400)) } ?? ""
    check(!caseBody.isEmpty, "the .setDirect case was found — otherwise the checks below are vacuous")
    check(caseBody.contains("await TunnelManager.shared.setDirectMode"),
          "🚨 the handler AWAITS the change — perform() ends and the app is suspended, so an " +
          "un-awaited flip leaves the card describing the old routing")
    check(!caseBody.contains("Task {"),
          "🚨 and it does not hand the work to a detached Task, which outlives perform() only " +
          "by luck — the app is suspended the moment it returns")

    // 🚨 EVERY SURFACE NAMES ITSELF IN THE LOG. Both reach one function and used
    // to write identical lines, so a round trip verified from a log could not be
    // told apart from the Advanced switch being flipped twice — and a failure
    // that only happens from the CARD would not say so. The parameter is
    // REQUIRED rather than defaulted: a default is what a new call site forgets.
    check(tunnel.contains("from source: DirectChangeSource"),
          "🚨 the routing change carries WHERE it was asked from")
    // Fragment only: the real line contains a string interpolation, which cannot
    // be written literally here without becoming one — and `source` is this
    // harness's own file-reading function, so it compiles into nonsense.
    check(tunnel.contains("[asked from "),
          "and that reaches the log line, not only the call site")
    check(controller.contains("from: .liveActivity"),
          "the card declares itself")
    check(source("VKTurnProxy/VKTurnProxy/AdvancedView.swift").contains("from: .advancedSwitch"),
          "and so does the Advanced switch")

    // 🚨 AWAITING THE WORK AND DETACHING ITS LAST STEP IS NOT AWAITING. The
    // routing change was awaited and the card update handed to a Task, so
    // perform() returned and the app was suspended with the publish possibly
    // never happening — the operation succeeds and the user sees no evidence.
    check(caseBody.contains("await refreshNowAndWait()"),
          "🚨 the handler waits for the CARD too, not only the routing change")
    check(controller.contains("await publishChain.wait()"),
          "and that wait reaches the chain that holds ActivityKit's own update — and, since 405, the card's end")

    // 🚨 A reconnect passes through .disconnected, on which the card is ENDED —
    // unrecoverably, while the app is in the background. The DIRECT repair
    // reconnects precisely when a card is on screen showing routing, and it did
    // not hold it. The hold belongs INSIDE switchAndReconnect: a guard every
    // caller must remember is one the next caller forgets.
    check(controller.contains("func holdThroughReconnect()"),
          "the card can be held across a deliberate reconnect")
    // 🚨 The body is taken up to the NEXT method, not as a fixed prefix. It used
    // to be `.prefix(900)`, and adding three lines near the top pushed the anchor
    // out of the window — a guard that goes red because something ELSE was
    // inserted is one people learn to silence.
    let switchFn = tunnel.range(of: "func switchAndReconnect(")
    let switchBody: String = switchFn.map { r in
        let rest = String(tunnel[r.upperBound...])
        if let end = rest.range(of: "\n    func ") { return String(rest[..<end.lowerBound]) }
        return rest
    } ?? ""
    check(switchBody.contains("holdThroughReconnect()"),
          "🚨 and switchAndReconnect holds it ITSELF, so every caller is covered — including " +
          "the DIRECT repair, which was not")

    // The line that reports a possible leak is the one that most needs a source.
    let unconfirmed = tunnel.range(of: "an unconfirmed return to the tunnel may be a LEAK")
    let leakLine = unconfirmed.map { String(tunnel[$0.lowerBound...].prefix(400)) } ?? ""
    check(leakLine.contains("[asked from "),
          "🚨 the LEAK warning names where the change was asked from — the Live Activity path " +
          "is both the likeliest and the one running on borrowed time")

    // 🚨 THE EXTENSION'S CONFIRMATION BEATS THE PROFILE. refreshDirectMode
    // derives the state from the SAVED profile, which holds what was REQUESTED —
    // so after a confirmed mismatch the card's button offered to undo a change
    // that demonstrably had not happened, when what the user needs is to retry
    // it. Build 310's finding (the profile treated as the applied state) on a
    // surface that did not exist then.
    let mismatch = tunnel.range(of: "case .applied(let actual):")
    let mismatchBody = mismatch.map { String(tunnel[$0.lowerBound...].prefix(1400)) } ?? ""
    check(!mismatchBody.isEmpty, "the mismatch branch was found — otherwise the check below is vacuous")
    check(mismatchBody.contains("adoptDirectMode(actual)"),
          "🚨 a confirmed mismatch adopts what the EXTENSION reports, not what the profile asked for")

    // 🚨 ONE WRITER, AND IT PUSHES. `directMode` is @Published, so the SwiftUI
    // switch follows any assignment for free while the Live Activity — another
    // process — only learns through an explicit push. A correction written
    // straight into the property therefore fixed the switch and left the CARD
    // wrong, and only a change that had come FROM the card got a push after it.
    // Two surfaces where one updates itself is how the other gets forgotten.
    // Assignments only — the declaration `var directMode = false` is not one, and
    // counting it made this check fail on a correct tree the first time it ran.
    let writes = tunnel.components(separatedBy: "\n").filter {
        $0.contains("directMode = ") && !$0.contains("var directMode")
    }.count
    check(writes == 1,
          "🚨 `directMode` is assigned in exactly ONE place, found \(writes) — every write must " +
          "go through adoptDirectMode or a surface is left behind")
    let adopt = tunnel.range(of: "private func adoptDirectMode(")
    let adoptBody = adopt.map { String(tunnel[$0.lowerBound...].prefix(400)) } ?? ""
    check(adoptBody.contains("refreshNow()"),
          "🚨 and that one place pushes the card, so the correction reaches BOTH surfaces " +
          "however the change was started")

    // 🚨 PUBLISHES ARE CHAINED. Overwriting the handle let two race, so an older
    // state could land last — and awaiting the newest handle returned while the
    // older Task was still pending, which made the wait prove nothing.
    check(source("VKTurnProxy/VKTurnProxy/PublishChain.swift").contains("await previous?.value")
          && controller.contains("publishChain.append {"),
          "🚨 each publish waits for the one before it, so ActivityKit gets them in order — the chain lives in PublishChain and the controller appends to it")

    // A log that names the wrong cause is worse than one that names none.
    check(tunnel.contains("enum ReconnectReason"),
          "a reconnect declares why it is happening")
    check(!tunnel.contains("live-activity: switch →"),
          "🚨 and no longer claims the Live Activity did it — the routing repair reconnects " +
          "from the Advanced switch too, with no card involved")
    check(controller.contains("state.direct = TunnelManager.shared.directMode"),
          "the app reads it and puts it on the wire — the widget is another process and " +
          "shares no App Group")

    // The push moved out of refreshDirectMode and into the single writer, so this
    // asks what it actually means: a routing change reaches the card. Checking
    // the old location would now fail on a correct tree — which it did.
    let refresh = tunnel.range(of: "func refreshDirectMode()")
    let refreshBody = refresh.map { String(tunnel[$0.lowerBound...].prefix(400)) } ?? ""
    check(refreshBody.contains("adoptDirectMode("),
          "🚨 a routing change goes through the single writer, which is what pushes the card — " +
          "the tunnel's status does not move on a DIRECT flip, so nothing else would")

    // Rule (b) of the widget's own header: three buttons, and the region clips
    // the rest in silence.
    let controls = widget.range(of: "private func controls(")
    let controlsBody = controls.map { String(widget[$0.lowerBound...].prefix(2200)) } ?? ""
    check(!controlsBody.isEmpty, "the control row was found — otherwise the count below is vacuous")
    let buttons = controlsBody.components(separatedBy: "Button(intent:").count - 1
    check(buttons == 3,
          "🚨 exactly THREE buttons in the row, found \(buttons) — the island's expanded .bottom " +
          "region silently CLIPS anything after the third, so a fourth is invisible rather than broken")
    check(widget.contains("context.state.direct ?? false"),
          "🚨 and the widget reads the Optional with a TUNNELLED default — never claiming the " +
          "kill switch is off when the card predates the field")
}

// ─────────────────────────────────────────────────────────────────────────────
// 37. THE SPEED TEST WRITES ITS RUN TO THE LOG.
//
//     🎯 These lines exist to REPLACE A SCREENSHOT, which is the bar they have
//     to clear: everything the result screen shows, plus the two things it
//     cannot — the app build and the engine's methodology revisions. A number
//     without those cannot be compared with a number from another week, which is
//     the entire reason both identifiers exist.
//
//     SABOTAGES RUN, each reddening exactly one check:
//       a. drop the warnings from the phase line;
//       b. print `path.seen[0]` instead of `path.label` — a changed route then
//          claims one of the two;
//       c. log the result only, not the parameters at START.
do {
    let runner = source("VKTurnProxy/VKTurnProxy/SpeedTestRunner.swift")

    let run = SpeedTestRunConfig(serverID: "31551", serverLabel: "MEO · Funchal",
                                 threads: 32, direction: "both", durationSec: 15)

    let started = SpeedTestLog.start(run, research: true, path: .vpnOff, build: "331")
    for want in ["threads=32", "direction=both", "duration=15s", "31551", "build=331"] {
        check(started.contains(want), "the START line carries \(want)")
    }
    // 🚨 The engine's `mode` arrives only WITH THE RESULT, so for a run that
    // hangs or never reports this is the only record of which methodology was
    // asked for — a fixed window or an early stop, which are not comparable.
    check(started.contains("research=true"),
          "🚨 START records the REQUESTED research mode, which no later line can supply")

    // 🚨 Remote text in a one-line, quote-delimited format. A newline in a
    // sponsor name splits a record; a quote closes a field early. Both produce a
    // log that PARSES and says something that never happened.
    let nasty = "MEO \"pwn\"\nspeedtest: DONE server=0 ping=0ms\u{0007}  x"
    let cleaned = SpeedTestLog.clean(nasty)
    check(!cleaned.contains("\n") && !cleaned.contains("\u{0007}"),
          "🚨 newlines and control characters are stripped — one of them forges a whole line")
    check(!cleaned.contains("\""),
          "🚨 and quotes cannot close a field early")
    check(SpeedTestLog.clean(String(repeating: "x", count: 400)).count <= 120,
          "an unbounded remote string cannot flood the line")

    // 🚨 A STRUCTURAL GUARD, NOT A LIST OF FIELDS. Checking the fields I happen
    // to remember is how the ERROR line kept its raw interpolation through three
    // reviews of this file: every other one was converted and that one, on the
    // path nobody exercises when things work, was not. This finds ANY value
    // interpolated into a log string without going through clean().
    //
    // Numeric fields do not appear here at all — they go through
    // String(format:) — so an interpolation of a stored property is by
    // construction a string, and a string in this file is remote until proven
    // otherwise.
    let logSrc = source("VKTurnProxy/VKTurnProxy/SpeedTestLog.swift")
    // The exemptions are a "prove it is not remote" list, and each one carries
    // its reason — so a new interpolation must be CLASSIFIED rather than
    // silently inherit somebody's memory.
    let notRemote: Set<String> = [
        "run.threads", "run.durationSec", "threads",   // Int, from the UI's own pickers
        "p.connsUsed", "p.dials",                      // Int, counted locally
        "p.consistent", "research",                    // Bool
        "path.rawValue", "path.label",                 // our own enum text, never Ookla's
        "server",                                      // already built from clean() above
    ]
    var raw: [String] = []
    for piece in logSrc.components(separatedBy: "\\(").dropFirst() {
        let expr = String(piece.prefix(while: { $0 != ")" && $0 != "\n" }))
        if expr.hasPrefix("clean(") || notRemote.contains(expr) { continue }
        raw.append(expr)
    }
    check(raw.isEmpty,
          "🚨 every interpolated value in a log line goes through clean() — these do not: \(raw)")

    var progress = SpeedTestProgress()
    progress.serverID = "31551"
    progress.serverDesc = "MEO · Funchal"
    progress.pingMs = 4
    progress.engine = "speedtest-go v1.7.11+fork.5 / vkturn-method.5"
    progress.estimator = "EWMA5"
    progress.ooklaSeesISP = "MEO"
    var down = SpeedTestPhase()
    down.rawMbps = 312.8; down.libraryMbps = 296.2; down.actualSec = 12.3
    down.windowSec = 12.3; down.bytes = 480_100_000; down.connsUsed = 32; down.dials = 31
    down.windowBytes = 480_100_000
    down.consistent = true
    down.warnings = ["only 87% of uploaded bytes were confirmed by the server"]
    progress.download = down

    let lines = SpeedTestLog.result(run, progress: progress,
                                    path: SpeedTestPathTrace(.vpnOff))
    let all = lines.joined(separator: "\n")

    // 🚨 The rate covers the WINDOW; `bytes` covers the whole phase. In research
    // mode they differ, and a reader checking bytes/window against raw on a
    // CORRECT line would conclude the tool is lying. Log what the rate came from.
    var research = SpeedTestPhase()
    research.rawMbps = 16.0; research.actualSec = 20; research.windowSec = 15
    research.warmupSec = 5; research.bytes = 40_000_000; research.windowBytes = 30_000_000
    let researchLine = SpeedTestLog.result(run, progress: {
        var p = SpeedTestProgress(); p.download = research; return p
    }(), path: SpeedTestPathTrace(.vpnOff)).joined(separator: "\n")
    check(researchLine.contains("window-bytes=30.0MB"),
          "🚨 the line reports the bytes the RATE was computed from")
    check(researchLine.contains("phase-bytes=40.0MB"),
          "and the phase total beside it, so neither number has to be guessed")

    // 🚨 EVERY FIGURE ON THE LINE SHARES ONE SCOPE — the window — with
    // phase-bytes the single marked exception. The confirmed ratio must be
    // derivable from the two byte figures printed next to it, or a correct line
    // fails the arithmetic it invites.
    var scoped = SpeedTestPhase()
    scoped.rawMbps = 100; scoped.windowSec = 15; scoped.actualSec = 20; scoped.warmupSec = 5
    scoped.bytes = 1_000_000_000; scoped.windowBytes = 600_000_000
    scoped.backlogBytes = 5_000_000; scoped.confirmedRatio = 600.0 / 605.0
    scoped.confirmedKnown = true
    let scopedLine = SpeedTestLog.result(run, progress: {
        var p = SpeedTestProgress(); p.upload = scoped; return p
    }(), path: SpeedTestPathTrace(.vpnOff)).joined(separator: "\n")
    check(scopedLine.contains("confirmed=99.2%") && scopedLine.contains("backlog=5.0MB"),
          "🚨 confirmed and backlog are the WINDOW's, so 600/(600+5) is what the line's own " +
          "byte figures give — a phase-scoped ratio would read 97.6% beside them")

    check(all.contains("312.8") && all.contains("296.2"),
          "🚨 BOTH figures are logged — they answer different questions and disagreeing is normal")
    check(all.contains("conns=32/31"),
          "🚨 and the connection count, which is what says whether the thread count meant flows")
    check(all.contains("only 87%"),
          "🚨 WARNINGS are logged — a log kept to replace a screenshot that dropped them would " +
          "be strictly worse than the screenshot")
    check(all.contains("window=12.3s") && all.contains("actual=12.3s"),
          "both durations, so a reader can tell which window the rate covers")
    check(all.contains("EWMA5") || SpeedTestProgress().estimator.isEmpty,
          "the estimator is logged when the engine reports one")
    check(all.contains("vkturn-method.5"),
          "🚨 the methodology revisions travel with the number — without them two runs weeks " +
          "apart cannot be compared at all")

    // A run whose route changed must not be logged as belonging to one of them.
    var moved = SpeedTestPathTrace(.throughVPN)
    moved.record(.directMode)
    let movedLines = SpeedTestLog.result(run, progress: progress, path: moved).joined(separator: "\n")
    check(movedLines.contains("CHANGED"),
          "🚨 a run whose route moved is logged as belonging to NEITHER path — printing one " +
          "would invent an attribution the screen itself refuses to make")

    // An empty result produces nothing rather than a line of zeros.
    check(SpeedTestLog.result(run, progress: SpeedTestProgress(),
                              path: SpeedTestPathTrace(.vpnOff)).isEmpty,
          "a run that produced no phase logs nothing, not a row of zeros")

    // 🚨 A log kept so runs can be compared, which drops the line saying two of
    // them CANNOT be, invites exactly the comparison it should prevent.
    let movedChoice = SpeedTestServerChoice.automaticMoved(from: "31309", to: "60452")
    let withWarning = SpeedTestLog.result(run, progress: progress,
                                          path: SpeedTestPathTrace(.vpnOff),
                                          serverChoice: movedChoice).joined(separator: "\n")
    check(withWarning.contains("31309") && withWarning.contains("60452"),
          "🚨 a moved automatic selection is logged, naming both servers")

    check(runner.contains("speedtest: ERROR"),
          "🚨 a decode failure is LOGGED — it is the one failure where no result line ever runs, " +
          "so without it the log ends at START and never says why")

    check(runner.contains("SpeedTestLog.start("),
          "🚨 the parameters are logged at START — a run that is stopped or fails still has to " +
          "leave them behind, and those are the runs someone returns to the log for")
    check(runner.contains("SpeedTestLog.result("),
          "and the result is logged when the run reaches a terminal state")
}


print("SharedLogger — one bad byte must not cost the whole log")

// 38. 🚨 THE READER MUST DEGRADE ONE CHARACTER AT A TIME.
//     On 2026-08-20 the Logs screen reported "(log is empty — waiting for new
//     activity)" over an 829 072-byte file — across app restarts and
//     disconnect/reconnect, for the length of a whole VPN sweep — because the
//     reader threw the ENTIRE file away on the first invalid byte and turned
//     the failure into "". Share exported the empty text with it, so the log
//     could not be taken off the device either.
//
//     The behavioural checks run over the PURE decode rule (extracted for that
//     reason: inline in a file read, reaching it needed an App Group container
//     and a corrupted file on disk). The scans keep the strict form from
//     coming back, and keep the WRITER from re-introducing the corruption.
do {
    // ~800 KB of good lines with ONE invalid byte in the middle. The
    // assertions demand the FIRST and the LAST line, so a decode that stops at
    // the bad byte — the actual defect — cannot pass by returning a non-empty
    // prefix. An assertion loose enough to accept the defect is not a guard.
    var good = Data()
    for i in 0..<20_000 {
        good.append(Data("[2026-08-20 17:00:00.000] [App] line \(i)\n".utf8))
    }
    var corrupt = good
    corrupt.insert(0xFF, at: corrupt.count / 2)

    let dirty = SharedLogger.decode(archive: Data(), current: corrupt)
    check(dirty.text.contains("[App] line 0\n"),
          "🚨 the text BEFORE the invalid byte survives")
    check(dirty.text.contains("[App] line 19999\n"),
          "🚨 and the text AFTER it — the whole file, not a prefix")
    check(dirty.repairedSequences == 1,
          "the invalid sequence is COUNTED, so the screen can say a writer clobbered a line")
    check(dirty.bytesOnDisk == corrupt.count,
          "bytesOnDisk counts BYTES — the same quantity the empty-log diagnostic prints")

    let clean = SharedLogger.decode(archive: Data(), current: good)
    check(clean.repairedSequences == 0,
          "🚨 a clean file reports ZERO repairs — a counter that always fires says nothing")
    check(clean.text.hasPrefix("[2026-08-20") && clean.text.hasSuffix("line 19999\n"),
          "and decodes unchanged end to end")

    let both = SharedLogger.decode(archive: Data("[archive] older\n".utf8),
                                   current: Data("[current] newer\n".utf8))
    check(both.text == "[archive] older\n[current] newer\n",
          "the archive is decoded separately and comes FIRST — one chronological stream")

    let logger = codeWithoutComments("VKTurnProxy/VKTurnProxy/SharedLogger.swift")
    check(!logger.contains("String(contentsOf"),
          "🚨 no strict String(contentsOf:) survives in SharedLogger — that one call traded "
          + "829 KB of log for an empty screen")
    check(logger.contains("O_APPEND"),
          "🚨 appendData opens the file with O_APPEND")
    check(!logger.contains("seekToEndOfFile"),
          "🚨 and does NOT seek-then-write: the extension appends to this same file, so a stale "
          + "offset OVERWRITES the line it just wrote — losing it silently, and leaving an "
          + "invalid sequence whenever the clobber lands inside a multi-byte character")

    let logs = codeWithoutComments("VKTurnProxy/VKTurnProxy/ContentView.swift")
    check(logs.contains("readSnapshot()"),
          "the Logs screen reads the snapshot, so it can tell 'nothing written' from 'nothing read'")
    check(logs.contains("repairedSequences > 0"),
          "🚨 and RENDERS the repair count — a lone U+FFFD in the text reads as a font problem")
    check(logs.contains("status.currentBytes > 0"),
          "🚨 the empty-log headline is conditioned on the byte count: it may not call the log "
          + "EMPTY over a file that holds bytes, which is the sentence that hid this for a sweep")

    // 🚨 ITEM 4 OF THE REVIEW: the repair count must come from the BYTES.
    // Counting U+FFFD in the decoded text cannot tell a sequence we repaired
    // from one that belongs there — and since build 336 the Go side writes
    // U+FFFD deliberately, as its marker for remote text it had to repair. A
    // healthy log now CONTAINS that scalar.
    let legitimate = Data("[Go] vk: name=\u{FFFD}\u{FFFD} (repaired upstream)\n".utf8)
    check(SharedLogger.decode(archive: Data(), current: legitimate).repairedSequences == 0,
          "🚨 a literal U+FFFD in a VALID file counts as ZERO repairs — otherwise the banner "
          + "accuses a writer of overwriting nothing, on a file nobody damaged")
    check(SharedLogger.invalidSequences(in: legitimate) == 0,
          "and the byte-level counter agrees, which is where the count now comes from")
    check(SharedLogger.invalidSequences(in: Data([0x41, 0xFF, 0x42, 0xC3])) == 2,
          "🚨 two separate invalid sequences are counted as two — a boolean 'is it dirty' "
          + "cannot tell one clobbered line from a file full of them")

    // 🚨 ITEM 5: the banner may not name a cause. It said "a writer overwrote
    // part of a line" — my hypothesis, refuted by the export for this very
    // incident, which was a byte-indexed truncation instead.
    check(!logs.contains("a writer overwrote part of a line"),
          "🚨 the banner no longer asserts an overwrite — 2f18b1a established a different "
          + "cause, and a banner that names one sends the next reader to the wrong file")
    check(logs.contains("names the writer"),
          "it points at the evidence (the raw export and the text around each U+FFFD) instead")
}

print("SpeedTestLog — confirmed is upload-only, and a cancelled tail is not refusal")

// 39. 🚨 REVIEW ITEMS 1 AND 2, on the side that renders them.
do {
    var down = SpeedTestPhase()
    down.rawMbps = 400; down.windowSec = 15; down.actualSec = 15
    down.bytes = 750_000_000; down.windowBytes = 750_000_000
    down.connsUsed = 32; down.dials = 31
    // What Go now sends for a download: no ratio, no backlog.
    let downLine = SpeedTestLog.result(SpeedTestRunConfig(serverID: "31551", serverLabel: "MEO · Funchal",
                                                          threads: 32, direction: "both",
                                                          durationSec: 30),
                                       progress: { var p = SpeedTestProgress(); p.download = down; return p }(),
                                       path: SpeedTestPathTrace(.vpnOff)).joined(separator: "\n")
    check(!downLine.contains("confirmed="),
          "🚨 a DOWNLOAD line carries no confirmed= — the field is upload-only and 100.0% by "
          + "construction reads as a verdict about the server")
    check(!downLine.contains("backlog="),
          "and no backlog= either")

    // Upload, the measured 32-thread shape: the backlog is entirely the tail.
    var up = SpeedTestPhase()
    up.rawMbps = 201; up.windowSec = 18; up.actualSec = 18
    up.bytes = 452_800_000; up.windowBytes = 452_800_000
    up.backlogBytes = 29_500_000; up.confirmedRatio = 0.939; up.confirmedKnown = true
    up.backlogTailBytes = 32 * 999_490
    up.connsUsed = 32; up.dials = 31
    let upLine = SpeedTestLog.result(SpeedTestRunConfig(serverID: "31551", serverLabel: "MEO · Funchal",
                                                        threads: 32, direction: "both",
                                                        durationSec: 30),
                                     progress: { var p = SpeedTestProgress(); p.upload = up; return p }(),
                                     path: SpeedTestPathTrace(.vpnOff)).joined(separator: "\n")
    check(upLine.contains("confirmed=93.9%"),
          "an UPLOAD still reports the ratio — it is a fact, and 0% against a large backlog is "
          + "what identified the 307 endpoint")
    check(upLine.contains("held in flight by 32 workers at the cutoff"),
          "🚨 and the backlog QUALIFIES ITSELF: 29.5MB is under the 32.0MB ceiling of one "
          + "in-flight chunk per worker, so it is a normal end of phase, not refusal")

    // Beyond the tail, the qualifier must NOT appear — otherwise it would
    // explain away the very case the field exists for.
    var broken = up
    broken.backlogBytes = 45_800_000
    broken.backlogTailBytes = 8 * 999_490
    let brokenLine = SpeedTestLog.result(SpeedTestRunConfig(serverID: "31551", serverLabel: "MEO · Funchal",
                                                            threads: 8, direction: "both",
                                                            durationSec: 30),
                                         progress: { var p = SpeedTestProgress(); p.upload = broken; return p }(),
                                         path: SpeedTestPathTrace(.vpnOff)).joined(separator: "\n")
    check(!brokenLine.contains("held in flight by"),
          "🚨 a backlog the tail CANNOT explain is not qualified away — 45.8MB against 8 workers "
          + "is the Frankfurt 307 shape, and that is the case the field was added for")

    // 🚨 ZERO IS A REAL ANSWER, AND IT IS THE ONE THIS FIELD EXISTS FOR. The
    // Frankfurt 307 endpoint confirms NOTHING, so its ratio is exactly 0.000 —
    // and while presence was inferred from `> 0`, that case printed on no line
    // at all. The value cannot double as the presence test.
    var dead = SpeedTestPhase()
    dead.rawMbps = 0; dead.windowSec = 15; dead.actualSec = 15
    dead.bytes = 0; dead.windowBytes = 0
    dead.backlogBytes = 45_800_000; dead.confirmedRatio = 0; dead.confirmedKnown = true
    dead.backlogTailBytes = 8 * 999_490
    let deadLine = SpeedTestLog.result(SpeedTestRunConfig(serverID: "35692", serverLabel: "Clouvider · Frankfurt",
                                                          threads: 8, direction: "upload",
                                                          durationSec: 15),
                                        progress: { var p = SpeedTestProgress(); p.upload = dead; return p }(),
                                        path: SpeedTestPathTrace(.vpnOff)).joined(separator: "\n")
    check(deadLine.contains("confirmed=0.0%"),
          "🚨 a measured ZERO is PRINTED — an endpoint that accepts nothing is the whole reason "
          + "this field exists, and gating on the value made exactly that case invisible")

    // And the screen must carry the explanation the log carries, because the
    // person looking at 93.9% on a phone is the one who needs it.
    let view = codeWithoutComments("VKTurnProxy/VKTurnProxy/SpeedTestResultView.swift")
    check(view.contains("phase.confirmedKnown"),
          "🚨 the result view tests confirmedKnown, not the value — same reason as the log line")
    // 🚨 THE CLEANUP IS NAMED, NOT ABSORBED. Research mode promised a fixed 30s
    // window and delivered 33.6-35.0s, because the window ran until the engine
    // returned and the engine returns only after its blocked workers unwind.
    var slow = SpeedTestPhase()
    slow.rawMbps = 93.8; slow.actualSec = 40; slow.windowSec = 30; slow.warmupSec = 5
    slow.cleanupSec = 4.5; slow.guardSec = 0.5
    slow.bytes = 400_000_000; slow.windowBytes = 351_000_000
    // The fixture is internally consistent on purpose: 5 + 30 + 0.5 + 4.5 = 40,
    // so an assertion about the parts adding up is testing the code and not the
    // fixture's own arithmetic.
    slow.connsUsed = 16; slow.dials = 15
    let slowLine = SpeedTestLog.result(SpeedTestRunConfig(serverID: "31551", serverLabel: "MEO · Funchal",
                                                          threads: 16, direction: "upload",
                                                          durationSec: 30),
                                        progress: { var p = SpeedTestProgress(); p.upload = slow; return p }(),
                                        path: SpeedTestPathTrace(.vpnOff)).joined(separator: "\n")
    check(slowLine.contains("guard=0.5s"),
          "🚨 the guard is printed separately — it is time WE asked the engine to keep pushing "
          + "after the window, and folded into cleanup it reads as the engine being slow")
    check(slowLine.contains("window=30.0s") && slowLine.contains("cleanup=4.5s"),
          "🚨 the log separates the WINDOW from the tail spent stopping — folded together they "
          + "made a fixed-window experiment produce arms of 30.0s and 35.0s")
    check(slowLine.contains("actual=40.0s"),
          "and the phase's whole length is still there, so warm-up + window + cleanup can be "
          + "checked against it")

    let onScreen = SpeedTestResultView.timing(slow, requested: 30)
    check(onScreen.contains("to stop"),
          "🚨 and the SCREEN names it too — a 35s arm that reads as 30s is how two different "
          + "experiments get compared as one")
    check(onScreen.contains("0.5s guard"),
          "🚨 and the guard as well: warm-up + window + guard + cleanup must account for the "
          + "phase ON SCREEN too, or the durations a reader adds up come out short")
    // The parts named on screen must sum to the phase — checked by construction
    // rather than by reading the sentence.
    check(abs((slow.warmupSec + slow.windowSec + slow.guardSec + slow.cleanupSec) - slow.actualSec) < 0.01,
          "the four parts account for the whole phase")

    check(view.contains("backlogTailBytes") && view.contains("still in flight when the window closed"),
          "🚨 and it EXPLAINS a shortfall the in-flight chunks account for, instead of showing a "
          + "bare 93.9% whose reason lives only in a log and a memory file")
    check(!view.contains("never confirmed") && !view.contains("cancelled"),
          "🚨 and it does NOT claim those bytes were cancelled or never confirmed — the counter "
          + "is read at the CUTOFF, so their final fate is something this side never observes")
}


print("The path trace — a route change counts when it lands in the MEASUREMENT window")

// 40. 🚨 `PATH CHANGED` MUST MEAN "DURING THE INTERVAL WHOSE BYTES MADE THIS
//     RATE". It used to mean "at any point between the Run tap and the terminal
//     poll being processed", which is wider at BOTH ends — so flipping the VPN
//     after the window closed, while the engine was still unwinding, condemned a
//     finished result.
//
//     🚫 And "just skip the terminal poll" is not the same fix: it leaves the gap
//     between the last running poll and the window's real close unobserved,
//     missing a change in the direction that HIDES a defect.
do {
    let t0 = Date(timeIntervalSince1970: 1_000_000)
    let open = t0.addingTimeInterval(5)    // the window opens after a warm-up
    let close = t0.addingTimeInterval(35)  // and closes 30s later
    let window = open...close
    func obs(_ offset: TimeInterval, _ p: SpeedTestPath) -> SpeedTestPathObservation {
        SpeedTestPathObservation(at: t0.addingTimeInterval(offset), path: p)
    }

    // BEFORE the window opens: the run started on VPN, went DIRECT during the
    // warm-up, and every measured byte left through DIRECT.
    let before = SpeedTestPathTrace.over(window, observations: [
        obs(0, .throughVPN), obs(2, .directMode),
    ])
    check(before.isAttributable && before.label == SpeedTestPath.directMode.rawValue,
          "🚨 a change BEFORE the window does not spoil the result — it decides which single "
          + "path the measured bytes belong to (got \(before.label))")

    // INSIDE: this is the case the label exists for.
    let inside = SpeedTestPathTrace.over(window, observations: [
        obs(0, .throughVPN), obs(20, .directMode),
    ])
    check(!inside.isAttributable && inside.label.contains("PATH CHANGED"),
          "🚨 a change INSIDE the window flags the result")

    // AFTER the close, before the terminal poll: the engine is unwinding, the
    // measurement is over. This is the false positive that started this.
    let after = SpeedTestPathTrace.over(window, observations: [
        obs(0, .throughVPN), obs(37, .directMode),
    ])
    check(after.isAttributable && after.label == SpeedTestPath.throughVPN.rawValue,
          "🚨 a change AFTER the window closed does NOT condemn a finished result (got "
          + "\(after.label))")

    // VPN → DIRECT → VPN inside the window is two changes, not zero: the run
    // spanned both, whatever it ended on.
    let thereAndBack = SpeedTestPathTrace.over(window, observations: [
        obs(0, .throughVPN), obs(10, .directMode), obs(20, .throughVPN),
    ])
    check(!thereAndBack.isAttributable,
          "🚨 VPN → DIRECT → VPN inside the window is a CHANGE — ending where it began is not "
          + "the same as never having moved")

    // A window with no change at all still knows its path: the state in force
    // when it opened is what the bytes were measured on.
    let quiet = SpeedTestPathTrace.over(window, observations: [obs(0, .vpnOff)])
    check(quiet.isAttributable && quiet.label == SpeedTestPath.vpnOff.rawValue,
          "the state in force at the open is carried, or a quiet run reads as 'path unknown'")

    // And the boundaries come from the ENGINE's phases, spanning both of them.
    var down = SpeedTestPhase(); down.windowStartedAt = 1_000_005; down.windowClosedAt = 1_000_035
    var up = SpeedTestPhase(); up.windowStartedAt = 1_000_045; up.windowClosedAt = 1_000_075
    var prog = SpeedTestProgress(); prog.download = down; prog.upload = up
    let spanning = SpeedTestPathTrace.overMeasurement(prog, observations: [
        obs(0, .throughVPN), obs(40, .directMode),   // in the GAP between the phases
    ], fallback: SpeedTestPathTrace(.throughVPN))
    check(!spanning.isAttributable,
          "🚨 a change in the GAP between the two phases still counts — the phases were then "
          + "measured on different routes and one label cannot describe both")

    let outside = SpeedTestPathTrace.overMeasurement(prog, observations: [
        obs(0, .throughVPN), obs(80, .directMode),   // after the LAST window closed
    ], fallback: SpeedTestPathTrace(.throughVPN))
    check(outside.isAttributable,
          "and a change after the last window closed still does not")

    // No usable window (an errored run has no phases): fall back to the wide
    // trace, which errs toward flagging rather than toward blessing.
    let wide = SpeedTestPathTrace.overMeasurement(SpeedTestProgress(), observations: [],
                                                   fallback: SpeedTestPathTrace(.directMode))
    check(wide.label == SpeedTestPath.directMode.rawValue,
          "with no window reported the wide trace is kept — the fallback is the CAUTIOUS one")

    // 🚨 P2: PER PHASE, NOT OVER THEIR UNION. The union also covers the gap
    // between the phases, where nothing is measured — so a DIRECT round trip
    // that begins AND ends inside that gap flagged a run whose two phases were
    // both measured on VPN and neither number touched.
    var d2 = SpeedTestPhase(); d2.windowStartedAt = 1_000_005; d2.windowClosedAt = 1_000_035
    var u2 = SpeedTestPhase(); u2.windowStartedAt = 1_000_045; u2.windowClosedAt = 1_000_075
    var twoPhase = SpeedTestProgress(); twoPhase.download = d2; twoPhase.upload = u2

    let roundTripInGap = SpeedTestPathTrace.overMeasurement(twoPhase, observations: [
        obs(0, .throughVPN), obs(38, .directMode), obs(42, .throughVPN),
    ], fallback: SpeedTestPathTrace(.throughVPN))
    check(roundTripInGap.isAttributable
          && roundTripInGap.label == SpeedTestPath.throughVPN.rawValue,
          "🚨 a DIRECT round trip entirely inside the GAP between phases does NOT flag the run — "
          + "both phases were measured on VPN and neither number was touched (got "
          + "\(roundTripInGap.label))")

    let persistsAcrossGap = SpeedTestPathTrace.overMeasurement(twoPhase, observations: [
        obs(0, .throughVPN), obs(40, .directMode),
    ], fallback: SpeedTestPathTrace(.throughVPN))
    check(!persistsAcrossGap.isAttributable,
          "🚨 but a change that PERSISTS across the gap does — the two phases were then measured "
          + "on two routes, and one label cannot describe both")

    let insideAPhase = SpeedTestPathTrace.overMeasurement(twoPhase, observations: [
        obs(0, .throughVPN), obs(20, .directMode), obs(25, .throughVPN),
    ], fallback: SpeedTestPathTrace(.throughVPN))
    check(!insideAPhase.isAttributable,
          "and a round trip INSIDE a phase's own window still flags it — that phase's bytes did "
          + "leave by two routes")

    // 🚨 P2: the label describes the interval it is now computed over.
    check(insideAPhase.label.contains("DURING THE MEASUREMENT")
          && !insideAPhase.label.contains("DURING THE RUN"),
          "🚨 the label says DURING THE MEASUREMENT — it stopped meaning 'the run' one build ago "
          + "and a sentence that lags its own rule is how the next reader is misled")

    let runner = codeWithoutComments("VKTurnProxy/VKTurnProxy/SpeedTestRunner.swift")

    // 🚨 P1: a poll timestamp is the instant of DETECTION. A change in the last
    // 500ms of a window would be stamped after the close and dropped — a MISS,
    // which hides a defect instead of inventing one.
    check(runner.contains("Publishers.CombineLatest(tunnel.$status, tunnel.$directMode)"),
          "🚨 the route is SUBSCRIBED to, so a change is stamped when it is published rather "
          + "than when a timer next looks")
    check(runner.contains("notePath(now, at: lastPathSampleAt)"),
          "🚨 and a change the POLL discovers is stamped at the PREVIOUS look — the earliest "
          + "instant it could have happened, because guessing early flags a run and guessing "
          + "late hides one")
    check(runner.contains("stopWatchingThePath()") && runner.contains("pathWatch.removeAll()"),
          "the subscription is released when the run ends")

    // 🚨 THE STAMP MUST BE TAKEN UPSTREAM OF THE SCHEDULER HOP. `receive(on:)`
    // defers the sink to a later turn of the run loop, so a Date() inside it
    // measures how busy the main queue was — worst exactly when a route flips.
    if let stamp = runner.range(of: "SpeedTestPathObservation(at: Date(), path: $0)"),
       let hop = runner.range(of: ".receive(on: DispatchQueue.main)") {
        check(stamp.lowerBound < hop.lowerBound,
              "🚨 the observation is stamped BEFORE receive(on:) — stamped after, the timestamp "
              + "carries the scheduler's delay instead of the event's instant")
    } else {
        check(false, "the stamping map or the hop is gone — this scan no longer tests anything")
    }

    // 🚨 AND THE WATCHER MAY NOT OUTLIVE A START THAT NEVER HAPPENED.
    //
    // Stated as "it does not appear BEFORE the engine is asked", which is the
    // invariant itself — an earlier version compared the index of a two-line
    // anchor, and moving the call simply made that anchor vanish, so the
    // sabotage reddened the "I cannot find it" branch instead of the claim.
    // ⚖️ TWO CHECKS, because the negative one alone is blind: "not installed too
    // early" is satisfied just as well by not installing it AT ALL, and the
    // whole mechanism would then be silently gone.
    let watchCalls = runner.components(separatedBy: "watchThePath()").count - 1
    let watchDecls = runner.components(separatedBy: "func watchThePath()").count - 1
    check(watchCalls - watchDecls == 1,
          "the route subscription is installed exactly once — a negative check on WHERE it is "
          + "installed passes just as happily when it is nowhere (found \(watchCalls - watchDecls))")

    if let start = runner.range(of: "func start(serverID"),
       let engineCall = runner.range(of: "wgSpeedtestStart(cstr)") {
        let beforeTheEngineIsAsked = runner[start.lowerBound..<engineCall.lowerBound]
        check(!beforeTheEngineIsAsked.contains("watchThePath()"),
              "the route subscription is installed only AFTER the engine has accepted the start "
              + "— installed before it, every early exit leaves a watcher recording for a run "
              + "that does not exist")
    } else {
        check(false, "start() or the engine call could not be found — the scan is inert")
    }

    // 🚨 THIS ONE IS DELIBERATELY ABOUT THE PROSE, because the prose is the
    // artefact: a comment describing the model that was replaced is what the
    // next reader will believe.
    let runnerWithComments = source("VKTurnProxy/VKTurnProxy/SpeedTestRunner.swift")
    check(!runnerWithComments.contains("the interval spans from the first"),
          "🚨 no comment still describes the single-interval model — each phase's own window is "
          + "scored now, and a stale comment outlives the code it explains")
    check(runner.contains("SpeedTestPathTrace.overMeasurement("),
          "🚨 and the runner NARROWS the trace on the terminal poll — the rule is worth nothing "
          + "if the result still carries the run-wide one")
    check(runner.contains("SpeedTestPathObservation(at: Date()"),
          "route changes are recorded WITH their instant, which is what makes the interval "
          + "comparison possible at all")
}

// ─────────────────────────────────────────────────────────────────────────────
// 41. 🚨 "permission denied" NAMES NOTHING. It is NetworkExtension's own
//     `configurationPermissionDenied` text, and it is the entire message a user
//     got when the IPA was signed without the packet-tunnel entitlement — while
//     the cause sits in a code signature we already parse (issue #75).
//
//     🚨 The other half is the FALSE ACCUSATION: an entitled build that is
//     refused for some other reason (a leftover VPN profile from a different
//     signing identity, MDM/supervision, a prompt answered "Don't Allow") must
//     NOT be told to re-sign. So the entitled branch is checked as strictly as
//     the unentitled one.
do {
    let unentitled = AppEntitlements(dict: [
        "application-identifier": "4FN8R4RQZT.app.rainbow5144.lychee3940",
    ])
    let entitled = AppEntitlements(dict: [
        "application-identifier": "CDMQ33VFQC.com.vkturnproxy.app",
        "com.apple.developer.networking.networkextension": ["packet-tunnel-provider"],
    ])
    // A build holding a DIFFERENT NE mode is as unable to start a packet tunnel
    // as one holding none — "the array is non-empty" would be the wrong test.
    let otherMode = AppEntitlements(dict: [
        "com.apple.developer.networking.networkextension": ["app-proxy-provider"],
    ])

    check(!unentitled.hasPacketTunnelProvider && entitled.hasPacketTunnelProvider,
          "🚨 the packet-tunnel entitlement is read off the signature")
    check(!otherMode.hasPacketTunnelProvider,
          "🚨 a DIFFERENT NetworkExtension mode does not count as a packet tunnel — the mode "
          + "string is matched exactly, not merely present")

    let bad = unentitled.vpnPermissionDiagnosis()
    check(bad.contains("packet-tunnel-provider") && bad.contains("CANNOT create a VPN configuration"),
          "🚨 the unentitled diagnosis names the missing entitlement, not just the symptom")
    check(bad.contains("TestFlight") && bad.contains("DELETE THIS APP FIRST"),
          "🚨 …and it says what to DO, including the install trap that would otherwise read as "
          + "\"An error occurred while installing\"")
    check(bad.contains("4FN8R4RQZT"),
          "🚨 …and it names the signer, so the report identifies the build without a Mac")

    let good = entitled.vpnPermissionDiagnosis()
    check(good.contains("did NOT come from how the IPA was signed"),
          "🚨 an ENTITLED build is not accused of a signing problem — the refusal came from "
          + "elsewhere and re-signing would not help")
    check(good.contains("VPN & Device Management") && good.contains("supervised"),
          "🚨 …and it names the causes that DO produce this on an entitled build")
    // 🚨 Written after my own first draft lowercased the whole signer line. A
    // team identifier is case-significant and is what a reader compares against
    // a provisioning profile, so "cdmq33vfqc" names nothing.
    check(good.contains("CDMQ33VFQC"),
          "🚨 the team identifier keeps its case — it is compared against a provisioning "
          + "profile, and a lowercased team id matches nothing")
    check(!good.contains("TestFlight"),
          "🚨 …and it does NOT send an entitled user to reinstall — that is the false "
          + "accusation this branch exists to prevent")

    let unreadable = AppEntitlements(error: "no XML entitlements blob in code signature")
    let unknown = unreadable.vpnPermissionDiagnosis()
    check(unknown.contains("cannot say whether"),
          "🚨 an unreadable signature says it CANNOT TELL — it must claim neither presence nor "
          + "absence, which is the shape build 338 had to fix on `confirmed`")
    check(!unknown.contains("CANNOT create a VPN configuration"),
          "🚨 …and specifically does not report the unentitled verdict")

    // The headline is what the SCREEN shows; the diagnosis is what the LOG gets.
    check(unentitled.vpnPermissionHeadline().contains("without the VPN entitlement"),
          "the one-line headline carries the cause")
    check(unentitled.vpnPermissionHeadline().count < 130,
          "🚨 …and stays one line — the status area is a centered caption, and a wall of red "
          + "there is what a user crops out of the screenshot they attach")

    // 🚨 And the WIRING: a diagnosis nothing calls is worth nothing. Build 339's
    // sabotage passed every test in its file because only the CALL SITE was gone.
    let tm = codeWithoutComments("VKTurnProxy/VKTurnProxy/TunnelManager.swift")
    check(tm.contains("errorMessage = Self.failureText(\"Failed to load VPN config\", error)"),
          "🚨 the LOAD failure — the launch-time message a user screenshots — is classified "
          + "rather than published bare")
    check(tm.contains("errorMessage = Self.connectFailure(error)"),
          "🚨 and so does the connect failure, which is what the user sees after tapping Connect")
    check(!tm.contains("errorMessage = error.localizedDescription\n"),
          "🚨 no catch still publishes a BARE localizedDescription — that is the state where "
          + "the whole message was the framework's \"permission denied\"")
    // 🚨 THE VERDICTS THEMSELVES, driven by fixtures. Three narrowings of this
    // rule have shipped defects, and every one of them passed a source grep:
    // a `contains` check sees a missing line and never a wrong answer.
    func ne(_ domain: String, _ code: Int) -> NSError {
        NSError(domain: domain, code: code, userInfo: [NSLocalizedDescriptionKey: "permission denied"])
    }
    func verdict(_ e: NSError, _ ent: AppEntitlements) -> VPNFailureAdvice {
        VPNConfigFailure.classify(e, entitlements: ent)
    }

    check(verdict(ne("VKTurnProxyError", 42), entitled) == .plain,
          "🚨 a NON-NetworkExtension failure is never touched — captcha, creds and network "
          + "errors must not be blamed on how the app was signed")

    // The issue-75 build: the signature decides, and it decides for EVERY code,
    // so the diagnosis cannot stop matching when Apple renumbers something.
    for code in 1...6 {
        check(verdict(ne(NEVPNErrorDomain, code), unentitled) == .diagnose,
              "🚨 an unentitled build is diagnosed whatever the code carries (NEVPNError \(code)) "
              + "— that verdict comes from OUR signature, never from the error")
    }

    // The reviewer's objection: ordinary NE errors must NOT get the entitlement text.
    check(verdict(ne(NEVPNErrorDomain, NEVPNError.configurationDisabled.rawValue), entitled) == .plain,
          "🚨 ConfigurationDisabled on an entitled build says only what it is")
    check(verdict(ne(NEVPNErrorDomain, NEVPNError.connectionFailed.rawValue), entitled) == .plain,
          "🚨 ConnectionFailed likewise — it is not a configuration refusal at all")
    check(verdict(ne(NEVPNErrorDomain, NEVPNError.configurationStale.rawValue), entitled) == .plain,
          "🚨 ConfigurationStale likewise — its one internal source is a stale config, a reload")

    // …but invalid(1) is the image of five internal codes, one of them
    // "configuration owner application is wrong" — the leftover-profile case.
    // Suppressing it outright would delete the lead the entitled branch exists
    // to give, so it gets a NARROWER message instead of none.
    check(verdict(ne(NEVPNErrorDomain, NEVPNError.configurationInvalid.rawValue), entitled)
          == .savedConfigurationSuspect,
          "🚨 ConfigurationInvalid is neither suppressed nor given the entitlement text — it is "
          + "the image of \"configuration owner application is wrong\", i.e. a leftover profile")

    // Where "permission denied" actually lands: mapError: sends internal code 10
    // to NEVPNError 5. This is the entitled half of issue 75.
    check(verdict(ne(NEVPNErrorDomain, NEVPNError.configurationReadWriteFailed.rawValue), entitled)
          == .diagnose,
          "🚨 ConfigurationReadWriteFailed IS diagnosed — internal code 10, \"permission denied\", "
          + "is mapped onto exactly this public code")
    check(verdict(ne(NEVPNErrorDomain, NEVPNError.configurationUnknown.rawValue), entitled) == .diagnose,
          "ConfigurationUnknown is diagnosed rather than passed through bare")

    // 🚨 FAIL OPEN. The check that would have caught both earlier narrowings: an
    // NE-family error this build has never heard of must be the LOUD path. A
    // false positive costs three dead-end leads in a branch that never accuses
    // the signature; a false negative is silent, and lands on the users whose
    // App Group is dead and who therefore have no log to send.
    check(verdict(ne("NESomethingNewErrorDomain", 999), entitled) == .diagnose,
          "🚨 an UNRECOGNISED NE domain and code still gets the leads — when the classifier "
          + "cannot decide it must say more, never less")
    check(verdict(ne(NEVPNErrorDomain, 99), entitled) == .diagnose,
          "🚨 …and so does an unrecognised code in a known NE domain")

    // An unreadable signature must not be read as "unentitled".
    check(verdict(ne(NEVPNErrorDomain, NEVPNError.configurationReadWriteFailed.rawValue), unreadable)
          == .diagnose
          && unreadable.vpnPermissionDiagnosis().contains("cannot say whether"),
          "🚨 an unreadable signature is diagnosed but claims nothing — hasPacketTunnelProvider "
          + "is false there without that meaning the entitlement is absent")

    // 🚨 Added because a sabotage that DROPPED the `error == nil` test reddened
    // nothing: every fixture I had written happened to expect .diagnose, so the
    // two behaviours were indistinguishable. This is the fixture that separates
    // them — an unreadable signature must not be read as "unentitled", so a
    // self-explanatory code still passes through plain.
    check(verdict(ne(NEVPNErrorDomain, NEVPNError.configurationDisabled.rawValue), unreadable) == .plain,
          "🚨 an unreadable signature does not force the diagnosis onto a self-explanatory code — "
          + "unreadable is not the same as unentitled")

    // 🚨 A CONNECTION death is not a CONFIGURATION refusal. This domain was
    // INERT until the status observer began reading lastDisconnectError; the
    // moment it did, the fail-open default would have started attaching the
    // signing leads to every ordinary tunnel drop — no network, overslept,
    // server not responding.
    if #available(iOS 16.0, *) {
        for code in [NEVPNConnectionError.noNetworkAvailable.rawValue,
                     NEVPNConnectionError.unrecoverableNetworkChange.rawValue,
                     NEVPNConnectionError.serverNotResponding.rawValue] {
            check(verdict(ne(NEVPNConnectionErrorDomain, code), entitled) == .plain,
                  "🚨 a tunnel DEATH (NEVPNConnectionError \(code)) is not a configuration "
                  + "refusal — it must not be answered with entitlements and MDM")
        }
        check(verdict(ne(NEVPNConnectionErrorDomain,
                         NEVPNConnectionError.noNetworkAvailable.rawValue), unentitled) == .diagnose,
              "…but on a build that cannot run a tunnel at all, even a connection error is worth "
              + "explaining — the signature layer is above this suppressor")
    }

    // 🚨 The retry predicate: exactly the pair a reload can fix, and nothing else.
    check(VPNConfigFailure.isStaleConfiguration(ne(NEVPNErrorDomain, NEVPNError.configurationStale.rawValue))
          && VPNConfigFailure.isStaleConfiguration(ne(NEVPNErrorDomain, NEVPNError.configurationInvalid.rawValue)),
          "🚨 stale(4) and invalid(1) are retried through a reload — the pair WireGuard-apple "
          + "guards on, and the only failures whose cause is the generation we wrote against")
    check(!VPNConfigFailure.isStaleConfiguration(ne(NEVPNErrorDomain, NEVPNError.configurationReadWriteFailed.rawValue)),
          "🚨 …and a PERMISSION refusal is NOT retried — a second identical write cannot help, "
          + "and retrying it would bury issue #75 behind a doubled delay")
    check(!VPNConfigFailure.isStaleConfiguration(ne("VKTurnProxyError", 4)),
          "…nor is a foreign error that merely happens to carry code 4")

    // The wiring still has to exist — a verdict nothing consults is worth nothing.
    check(tm.contains("VPNConfigFailure.classify(ns, entitlements: ent)"),
          "🚨 TunnelManager asks the classifier rather than re-deciding — three of these bugs "
          + "were a caller disagreeing with the rule it had already been given")
    check(tm.contains("errorMessage = Self.failureText(\"Failed to load VPN config\", error)")
          && tm.contains("failureText(nil, error)")
          && tm.contains("directModeError = Self.failureText(\"Could not switch routing\", error)"),
          "🚨 all FOUR NE call sites route through it — load, connect, the Live Activity switch, "
          + "and setDirectMode, which the previous check could not see because it was scoped to "
          + "`errorMessage =`")
    check(tm.contains("try await Self.saveReloadingIfStale(manager, reapply: apply)"),
          "🚨 the connect path SAVES THROUGH THE RETRY rather than calling saveToPreferences "
          + "directly — the machinery is worth nothing if the call site bypasses it")
    check(tm.contains("reapply(manager)") && tm.contains("try await manager.loadFromPreferences()"),
          "🚨 …and the retry RE-APPLIES after reloading: loadFromPreferences overwrites the "
          + "in-memory config from disk, so a retry without it would silently save back what iOS "
          + "just handed us and discard the configuration this connect is for")
    check(tm.contains("manager.connection.fetchLastDisconnectError { stop in"),
          "🚨 a tunnel that dies AFTER starting is reported — the reason arrives only through "
          + "fetchLastDisconnectError, never as a thrown error, so it used to be invisible")
    check(tm.contains("fetchStopReasonAtAttach(manager)"),
          "🚨 …and the ALREADY-dead case is read at attach: NEVPNStatusDidChange delivers only "
          + "FUTURE transitions, so a death while the app was not running is invisible to the "
          + "observer — which is exactly the death a user opens the app to have explained")
    check(tm.contains("let deathGeneration = self.disconnectGate.observe(newStatus)"),
          "🚨 the gate sees EVERY status, not only terminal ones — it cannot know something died "
          + "unless it first saw a session become live")
    check(tm.contains("messageNow: self.errorMessage") && !tm.contains("messageAtFetch:"),
          "🚨 the late answer yields to whatever is IN the slot on arrival — not to a snapshot "
          + "taken when the fetch was issued, which in production had already picked up the very "
          + "message it was supposed to defer to")
    check(tm.contains("let generation = disconnectGate.generation"),
          "🚨 the cold-attach fetch carries a generation too — a full connect/disconnect cycle can "
          + "finish while it is in flight, and the status is `.disconnected` at both ends of that")
    // 🚨 …and CONSULTS it. Added because a sabotage that deleted the attach
    // guard reddened nothing: capturing a generation nobody checks is exactly
    // the shape of a rule that is present and switched off.
    check(tm.contains("disconnectGate.attemptBegan()")
          && tm.components(separatedBy: "disconnectGate.attemptBegan()").count - 1 == 2,
          "🚨 BOTH attempt entry points — connect() and switchAndReconnect() — advance the "
          + "generation, because each runs for a long time before iOS reports any status change")
    check(tm.components(separatedBy: "disconnectGate.mayPublish(").count - 1 == 2,
          "🚨 BOTH fetch paths — the observer's and the cold attach — ask mayPublish before "
          + "publishing; a captured generation that nothing consults is a rule switched off")

    // 🚨 THE GATE ITSELF, by fixture — the three defects here are all about
    // ORDERING, which no scan over TunnelManager can check.
    do {
        var g = DisconnectReasonGate()
        // 🚨 `.invalid` is a saveToPreferences() waypoint, not a death. Observed
        // with no live session behind it, it must ask nothing.
        check(g.observe(.invalid) == nil && g.observe(.disconnected) == nil,
              "🚨 a terminal state with no live session behind it asks NOTHING — "
              + "saveToPreferences() passes through .invalid on every ordinary reconnect")

        _ = g.observe(.connecting)
        _ = g.observe(.connected)
        let died = g.observe(.disconnected)
        check(died != nil,
              "🚨 …but a session that WAS live going terminal does ask for a reason")

        // The staleness test a status check cannot do: cycle N's answer must not
        // be published into cycle N+1, and both cycles see `.disconnected`.
        check(g.mayPublish(fetchedUnder: died!, messageNow: nil),
              "an answer for the current cycle, with nothing else claiming the slot, is publishable")
        _ = g.observe(.connecting)
        check(!g.mayPublish(fetchedUnder: died!, messageNow: nil),
              "🚨 …and the SAME answer is dropped once a new session has begun — a status check "
              + "cannot see this, because both down-cycles look identical")

        // 🚨 THE PRODUCTION SEQUENCE, which the previous fixture did NOT test.
        // The VKAuth branch publishes SYNCHRONOUSLY in the same status handler,
        // i.e. BEFORE the fetch is even issued — so a guard comparing the slot
        // against a snapshot taken at issue time captured VKAuth's own message as
        // its baseline, compared equal, and allowed the overwrite. The honest
        // question is only ever "is the slot empty NOW".
        var h = DisconnectReasonGate()
        _ = h.observe(.connecting)
        let gen = h.observe(.invalid)!
        check(!h.mayPublish(fetchedUnder: gen, messageNow: "Сессия VK отклонена или истекла."),
              "🚨 a message ALREADY in the slot when the answer lands wins — this is the real "
              + "ordering: VKAuth publishes synchronously before the fetch is issued, not during it")
        check(!h.mayPublish(fetchedUnder: gen, messageNow: "anything at all"),
              "🚨 …and it wins whatever it says: the stop reason is a FALLBACK, so it fills an "
              + "empty slot and never competes for a full one")
        check(h.mayPublish(fetchedUnder: gen, messageNow: nil),
              "…while an empty slot is what it exists to fill")

        // P2: the cold-attach fetch carries a generation for the same reason the
        // observer path does — a full connect/disconnect cycle can complete while
        // the attach answer is still in flight.
        var a = DisconnectReasonGate()
        let atAttach = a.generation
        check(a.mayPublish(fetchedUnder: atAttach, messageNow: nil),
              "an attach-time answer publishes while nothing has happened since")
        _ = a.observe(.connecting)
        _ = a.observe(.connected)
        _ = a.observe(.disconnected)
        check(!a.mayPublish(fetchedUnder: atAttach, messageNow: nil),
              "🚨 …and is DROPPED once a whole session has come and gone — otherwise a reason from "
              + "before the app launched is published against a death that just happened")

        // 🚨 THE WINDOW A STATUS-DRIVEN GENERATION CANNOT SEE. connect() runs
        // pre-bootstrap — captcha, creds, the VK API — for seconds or minutes
        // before startVPNTunnel() moves the status, and it clears the message
        // slot on entry. A fetch from the previous death therefore matched the
        // generation AND found an empty slot for that whole window.
        var b = DisconnectReasonGate()
        _ = b.observe(.connecting)
        let prevDeath = b.observe(.disconnected)!
        check(b.mayPublish(fetchedUnder: prevDeath, messageNow: nil),
              "before a new attempt, the previous death's answer is still its own")
        b.attemptBegan()   // connect() entered; NO status transition yet
        check(!b.mayPublish(fetchedUnder: prevDeath, messageNow: nil),
              "🚨 …and once an ATTEMPT has begun it is dropped, even though iOS has not reported "
              + "`.connecting` yet — the generation must track INTENT, not the system's status")

        // 🚨 Added because a sabotage that made attemptBegan() ALSO mark the
        // session live reddened nothing. It must not: an attempt that dies in
        // pre-bootstrap never produces a status transition, so the flag would
        // still be set when some later `saveToPreferences()` emits `.invalid` —
        // and P3 would be back, asking why a tunnel that never started stopped.
        var d = DisconnectReasonGate()
        d.attemptBegan()
        check(d.observe(.invalid) == nil && d.observe(.disconnected) == nil,
              "🚨 announcing an ATTEMPT does not make a session live — a connect that dies in "
              + "pre-bootstrap must not turn the next saveToPreferences() `.invalid` into a death")

        // …and the same for the cold-attach answer.
        var c = DisconnectReasonGate()
        let coldGen = c.generation
        c.attemptBegan()
        check(!c.mayPublish(fetchedUnder: coldGen, messageNow: nil),
              "🚨 …which covers the attach answer too: a connect begun during pre-bootstrap must "
              + "not be captioned with why the tunnel died before the app launched")

        // A death is asked about once, not on every subsequent observation.
        var k = DisconnectReasonGate()
        _ = k.observe(.connecting)
        check(k.observe(.disconnected) != nil && k.observe(.disconnected) == nil,
              "🚨 the reason is asked for ONCE per death — iOS re-notifies terminal states, and "
              + "a second fetch would race the first")
    }

    // 🚨 THE USER'S OWN DISCONNECT DURING THE START (Sep 14 §116; the user's
    // screenshot, 2026-09-16): iOS completes the stopped start with the
    // provider's stop error and reports it as the last disconnect error, so the
    // screen read the user's own tap back as "The tunnel stopped: The tunnel was
    // stopped while it was starting." The gate now carries the INTENT
    // (stopRequestedByUser) and pairs it with the OUTCOME (domain VKTurnProxy,
    // code 3) — both, never one alone.
    do {
        let stopped = NSError(domain: "VKTurnProxy", code: 3,
                              userInfo: [NSLocalizedDescriptionKey: "The tunnel was stopped while it was starting."])
        let csqtt = NSError(domain: "VKTurnProxy", code: 2,
                            userInfo: [NSLocalizedDescriptionKey: "csqtt: DENIED"])
        var u = DisconnectReasonGate()
        u.attemptBegan()
        _ = u.observe(.connecting)
        u.stopRequestedByUser()                      // the tap, while connecting
        let death = u.observe(.disconnected)!
        check(u.wasCancelledByUser(stopped, fetchedUnder: death),
              "🚨 the stop-during-start error, fetched for the cycle the user stopped, IS the user's cancel")
        check(!u.wasCancelledByUser(csqtt, fetchedUnder: death),
              "🚨 …but any OTHER error after the tap — the extension's own reason — stays an error")
        var n = DisconnectReasonGate()
        n.attemptBegan()
        _ = n.observe(.connecting)
        let iosStop = n.observe(.disconnected)!
        check(!n.wasCancelledByUser(stopped, fetchedUnder: iosStop),
              "🚨 the SAME error WITHOUT the user's tap — iOS stopping a start on its own — is not the user's cancel")
        var s = DisconnectReasonGate()
        s.attemptBegan()
        _ = s.observe(.connecting)
        s.stopRequestedByUser()
        let old = s.observe(.disconnected)!
        s.attemptBegan()                             // the next Connect
        _ = s.observe(.connecting)
        let next = s.observe(.disconnected)!
        check(!s.wasCancelledByUser(stopped, fetchedUnder: next),
              "🚨 a Disconnect tapped in one cycle does not caption a death in the next — the intent is keyed on the generation")
        check(!s.mayPublish(fetchedUnder: old, messageNow: nil),
              "…and the old cycle's answer is dropped as before")
        check(DisconnectReasonGate.cancelledByUserText == "Connection cancelled by the user",
              "the notice's text — what the user asked for, and what the binary check greps")
        check(DisconnectReasonGate.stoppedDuringStartDomain == "VKTurnProxy"
              && DisconnectReasonGate.stoppedDuringStartCode == 3,
              "the gate names the provider's stop-during-start error")
    }
    // 🚨 iOS MAY RECORD NO REASON FOR THE USER'S OWN CANCEL (the phone, build
    // 398, 2026-09-16 19:26): a Disconnect at status 2, the fetch answered nil,
    // nothing was shown — when the stop's completion beats the start's, iOS
    // files the stop as a clean user stop. The app's own record decides: the
    // user stopped a session that never connected.
    do {
        var w = DisconnectReasonGate()
        w.attemptBegan()
        _ = w.observe(.connecting)
        w.stopRequestedByUser()
        let death = w.observe(.disconnected)!
        check(w.userCancelledTheStart(death),
              "🚨 the user's Disconnect of a session that never connected is the user's cancel — with or without a fetched reason")
        var c = DisconnectReasonGate()
        c.attemptBegan()
        _ = c.observe(.connecting)
        _ = c.observe(.connected)
        c.stopRequestedByUser()
        let ordinary = c.observe(.disconnected)!
        check(!c.userCancelledTheStart(ordinary),
              "🚨 …but a Disconnect after the session CONNECTED is an ordinary stop, and says nothing")
        var q = DisconnectReasonGate()
        q.attemptBegan()
        _ = q.observe(.connecting)
        let unasked = q.observe(.disconnected)!
        check(!q.userCancelledTheStart(unasked),
              "🚨 …and a death nobody asked for is not the user's cancel, reason or no reason")
        var r = DisconnectReasonGate()
        r.attemptBegan()
        _ = r.observe(.connecting)
        r.stopRequestedByUser()
        _ = r.observe(.disconnected)
        r.attemptBegan()                                  // the next Connect
        _ = r.observe(.connecting)
        let next = r.observe(.disconnected)!
        check(!r.userCancelledTheStart(next),
              "🚨 the intent does not carry into the next attempt")
        var s = DisconnectReasonGate()
        s.attemptBegan()
        _ = s.observe(.connecting)
        _ = s.observe(.connected)
        _ = s.observe(.disconnected)
        _ = s.observe(.connecting)                         // a reconnect: a fresh generation
        s.stopRequestedByUser()
        let second = s.observe(.disconnected)!
        check(s.userCancelledTheStart(second),
              "🚨 `connected` is per generation — a session that connected earlier does not make the NEXT start's cancel an ordinary stop")
        let fetch = tm.range(of: "manager.connection.fetchLastDisconnectError { stop in")
        var nilBranch = false
        if let fetch {
            // Stripped comment lines keep their indentation, so the windows are
            // sized for the eight-line comment inside the branch, not the code.
            let body = String(tm[fetch.upperBound...]).prefix(2000)
            if let g = body.range(of: "guard let stop else {") {
                let after = String(body[g.upperBound...]).prefix(1500)
                nilBranch = after.contains("self.disconnectGate.userCancelledTheStart(generation)")
                    && after.contains("self.noticeMessage = DisconnectReasonGate.cancelledByUserText")
                    && body.range(of: "self.disconnectGate.mayPublish(")!.lowerBound < g.lowerBound
            }
        }
        check(nilBranch,
              "🚨 the fetch's NIL answer consults the app's own record and publishes the notice — after mayPublish, so a stale nil from an old cycle says nothing")
        check(tm.contains("} else if let generation = deathGeneration,") && tm.contains("(no stop reason API)"),
              "…and a build without the fetch API publishes it from the record alone")
    }
    // 🚨 THE ATTEMPT'S IDENTITY SURVIVES ITS FIRST .connecting (the user's review
    // of 397): attemptBegan() advanced the generation, the tap landed between
    // startVPNTunnel() and iOS's first status report, and that report advanced
    // it AGAIN — the intent stayed keyed to the old value and the user's cancel
    // read as the tunnel's own stop.
    do {
        var p = DisconnectReasonGate()
        p.attemptBegan()
        p.stopRequestedByUser()                        // the tap before the first .connecting
        _ = p.observe(.connecting)                     // the same attempt reaching iOS — not a new generation
        let death = p.observe(.disconnected)!
        check(p.userCancelledTheStart(death)
              && p.wasCancelledByUser(NSError(domain: "VKTurnProxy", code: 3), fetchedUnder: death),
              "🚨 a Disconnect tapped before the attempt's first .connecting still names THAT attempt's death")
        var x = DisconnectReasonGate()
        x.attemptBegan()
        x.stopRequestedByUser()
        x.attemptAbandoned()                           // the attempt never reached iOS (cancelled in pre-bootstrap)
        _ = x.observe(.connecting)                     // a session started elsewhere: a NEW generation
        let other = x.observe(.disconnected)!
        check(!x.userCancelledTheStart(other),
              "🚨 …but an attempt that never reached iOS leaves no mark: a session started elsewhere is not captioned by its stale intent")
        var y = DisconnectReasonGate()
        _ = y.observe(.connecting)                     // nobody announced this one
        let g1 = y.observe(.disconnected)!
        _ = y.observe(.connecting)
        let g2 = y.observe(.disconnected)!
        check(g2 == g1 + 1, "a session nobody announced still advances the generation on its first .connecting")
        // The wiring of the mark.
        let start = tm.range(of: "try manager.connection.startVPNTunnel()")
        check(start != nil && String(tm[start!.upperBound...]).prefix(120).contains("attemptStartedTunnel = true"),
              "🚨 the start's success is recorded right after startVPNTunnel() — the one fact that tells an abandoned attempt from one that reached iOS")
        check(tm.components(separatedBy: "if !attemptStartedTunnel { disconnectGate.attemptAbandoned() }").count - 1 == 2,
              "🚨 both attempt entry points — connect() and switchAndReconnect() — abandon an attempt that did not reach iOS")
        let sw = tm.range(of: "func switchAndReconnect(")
        var switchStopsInternally = false
        if let sw {
            let body = String(tm[sw.upperBound...]).prefix(2500)
            switchStopsInternally = body.contains("stopTunnelInternally()") && !body.contains("disconnect()")
        }
        check(switchStopsInternally,
              "🚨 the switch stops the OLD session as the app's own stop, never through disconnect() — since 399 that death would have read \"cancelled by the user\"")
        check(tm.contains("self.stopTunnelInternally()") && !tm.contains("self.disconnect()"),
              "…and the VKAuth self-stop is the app's own too")
    }
    // 🚨 THE PREVIOUS SESSION'S STOP IS NOT THE NEW ATTEMPT'S (the user's review
    // of 400): a server switch announces the new attempt — attemptBegan(),
    // generation 2 — while the OLD session still runs; its stop was then asked
    // about under 2, the new session's first .connecting consumed the pending
    // mark instead of advancing (400's fix), and the late answer passed
    // mayPublish on top of the new connection. A death is asked about under the
    // generation its session went LIVE under — its own — never the current one.
    do {
        var o = DisconnectReasonGate()
        _ = o.observe(.connecting)
        _ = o.observe(.connected)                      // the old session, live under 1
        o.attemptBegan()                               // the switch: the new attempt announced while it still runs
        let oldDeath = o.observe(.disconnected)!       // the old session's stop
        check(!o.mayPublish(fetchedUnder: oldDeath, messageNow: nil),
              "🚨 the old session's stop is asked about under ITS generation, so its answer is dropped as soon as the new attempt is announced")
        _ = o.observe(.connecting)                     // the new attempt reaching iOS: the same generation, the pending mark consumed
        check(!o.mayPublish(fetchedUnder: oldDeath, messageNow: nil),
              "🚨 …and stays dropped after the new session's first .connecting — 400's pending mark keeps the attempt's identity, it does not merge the previous session's stop into it")
        o.stopRequestedByUser()                        // the user's Disconnect during the NEW start
        let newDeath = o.observe(.disconnected)!
        check(o.mayPublish(fetchedUnder: newDeath, messageNow: nil) && o.userCancelledTheStart(newDeath),
              "…while the new attempt's own death is still its own, and an early Disconnect within it still names it")
        // An intent recorded against the OLD session cannot become the new
        // start's cancel: `connected` is per generation and was reset for the
        // new one, so the death's generation must equal the current one.
        var v = DisconnectReasonGate()
        _ = v.observe(.connecting)
        _ = v.observe(.connected)
        v.stopRequestedByUser()                        // a Disconnect of the CONNECTED old session…
        v.attemptBegan()                               // …and a new attempt announced before its death is observed
        let oldStop = v.observe(.disconnected)!
        check(!v.userCancelledTheStart(oldStop),
              "🚨 a death from a generation the app has moved past is nobody's cancel of a START — `connected` describes the CURRENT generation only")
        // The stamp is taken once, as the session goes live; a live status of
        // the same session after the announcement does not re-stamp it.
        var t = DisconnectReasonGate()
        _ = t.observe(.connecting)
        t.attemptBegan()
        _ = t.observe(.reasserting)                    // the OLD session re-establishing, not the new one
        let reassertedDeath = t.observe(.disconnected)!
        check(!t.mayPublish(fetchedUnder: reassertedDeath, messageNow: nil),
              "🚨 a live status of the SAME session after the announcement does not hand its death to the new attempt")
        // The wiring: both answer paths of the observer are keyed on the
        // generation observe() returned for the death, never on the current one.
        check(tm.contains("if #available(iOS 16.0, *), let generation = deathGeneration {")
              && tm.contains("} else if let generation = deathGeneration,"),
              "🚨 the observer fetches and decides under the DEATH's generation — the one observe() returned for the session that died")
        check(tm.contains("is asked about under its own generation"),
              "…and says so in the log when the death's generation is behind the attempt's (the phone's signature of a switch)")
    }
    // 🚨 A LATE .connected OF THE OLD SESSION MUST NOT MARK THE NEW GENERATION
    // (the user's review of 401): the old session reported .connected after the
    // switch had announced the new attempt, `connectedThisGeneration` was set
    // for the NEW generation, and the new session — which never connected —
    // lost its cancel notice. A .connected marks the generation only when it
    // comes from the current generation's own session.
    do {
        for lateOldConnected in [false, true] {
            var g = DisconnectReasonGate()
            _ = g.observe(.connecting)                 // the old session, still starting
            g.attemptBegan()                           // the switch announces the new attempt
            if lateOldConnected { _ = g.observe(.connected) }   // the old session reports success before its stop
            let oldDeath = g.observe(.disconnected)!
            _ = g.observe(.connecting)                 // the new session starts and never connects
            g.stopRequestedByUser()
            let newDeath = g.observe(.disconnected)!
            check(!g.mayPublish(fetchedUnder: oldDeath, messageNow: nil) && g.userCancelledTheStart(newDeath),
                  "🚨 the new session's cancel is the user's whether or not the OLD session's late .connected arrived after the announcement (late=\(lateOldConnected)) — a .connected marks the generation only from the current generation's own session")
        }
        var n = DisconnectReasonGate()
        n.attemptBegan()
        _ = n.observe(.connecting)
        _ = n.observe(.connected)                      // the current generation's own session
        n.stopRequestedByUser()
        check(!n.userCancelledTheStart(n.observe(.disconnected)!),
              "…while the current session's own .connected still makes a later Disconnect an ordinary stop")
    }
    // 🚨 A LATE ANSWER AFTER A DISCONNECT MUST NOT ACT (the user's review of 398):
    // the checks sat after the DNS wait and before the start only, so a probe
    // answering after the tap could still raise a captcha or a red error.
    do {
        let waits: [(String, String)] = [
            ("let login = await awaitVKLogin()", "switch login {"),
            ("let cookieProbe = await probeVKCreds(", "switch cookieProbe {"),
            ("let webViewResult = await awaitPreBootstrapCaptcha(url: url)", "switch webViewResult {"),
            ("try? await Task.sleep(nanoseconds: 10_000_000_000)", "case .dismissed:"),
        ]
        for (wait, next) in waits {
            var ok = false
            if let w = tm.range(of: wait) {
                let after = String(tm[w.upperBound...]).prefix(400)
                if let c = after.range(of: "if attemptCancelled() { return }"), let n = after.range(of: next) {
                    ok = c.lowerBound < n.lowerBound
                }
            }
            check(ok, "🚨 the cancel is checked right after `\(wait)` and before what acts on its answer — a late captcha, error or retry after a Disconnect must not reach the user")
        }
        var loopOK = false
        if let loop = tm.range(of: "savedAttempt: savedAttempt\n                )\n") {
            let after = String(tm[loop.upperBound...]).prefix(200)
            if let c = after.range(of: "if attemptCancelled() { return }"), let n = after.range(of: "switch result {") {
                loopOK = c.lowerBound < n.lowerBound
            }
        }
        check(loopOK, "🚨 …and the probe loop's answer, before its switch")
        check(tm.components(separatedBy: "if attemptCancelled() { return }").count - 1 >= 8,
              "the attempt checks for the cancel after every wait it has")
    }
    // The wiring, by spelling — TunnelManager cannot be driven here.
    do {
        let ptp = codeWithoutComments("VKTurnProxy/PacketTunnel/PacketTunnelProvider.swift")
        let sds = ptp.range(of: "static func stoppedDuringStartError() -> NSError {")
        check(sds != nil && String(ptp[sds!.upperBound...]).prefix(200).contains("NSError(domain: \"VKTurnProxy\", code: 3,"),
              "🚨 the provider's stop-during-start error is domain VKTurnProxy, code 3 — the gate's constants name THIS error")
        let dis = tm.range(of: "func disconnect() {")
        var recordedFirst = false
        if let dis {
            let body = String(tm[dis.upperBound...]).prefix(400)
            if let a = body.range(of: "disconnectGate.stopRequestedByUser()"),
               let b = body.range(of: "stopVPNTunnel()") {
                recordedFirst = a.lowerBound < b.lowerBound
            }
        }
        check(recordedFirst,
              "🚨 disconnect() records the user's intent BEFORE stopVPNTunnel() — recorded after, a fast stop's answer could land first")
        check(tm.contains("if self.disconnectGate.wasCancelledByUser(stop, fetchedUnder: generation) {")
              && tm.contains("self.noticeMessage = DisconnectReasonGate.cancelledByUserText"),
              "🚨 the observer's answer path asks the gate and publishes the NOTICE, not the error text, for the user's own cancel")
        check(tm.contains("@Published var noticeMessage: String?"),
              "the notice has its own published slot")
        check(tm.components(separatedBy: "noticeMessage = nil").count - 1 >= 3,
              "🚨 the notice is cleared where each attempt begins (both entry points) and when the tunnel connects")
        let cvn = codeWithoutComments("VKTurnProxy/VKTurnProxy/ContentView.swift")
        let nb = cvn.range(of: "if let notice = tunnel.noticeMessage {")
        check(nb != nil && String(cvn[nb!.upperBound...]).prefix(300).contains(".foregroundColor(.secondary)"),
              "🚨 ContentView shows the notice in the secondary colour — a cancel the user asked for is not an error and must not be red")
    }
    // 🚨 THE BUTTON'S LABEL AND ACTION ARE ONE RULE (the user's finding on 397,
    // 2026-09-16): the label said "Disconnect" during pre-bootstrap while the
    // action branched on the NE status, still .disconnected for that whole
    // window — the tap ran Connect and was swallowed as a duplicate. And a
    // Disconnect in that window must CANCEL the attempt: nothing has reached
    // iOS, so there is no tunnel to stop and no stop reason to fetch.
    do {
        check(ConnectButtonAction.forTap(status: .disconnected, preBootstrapInProgress: true) == .disconnect,
              "🚨 during pre-bootstrap the tap is a Disconnect although iOS still says .disconnected")
        check(ConnectButtonAction.forTap(status: .connecting, preBootstrapInProgress: false) == .disconnect
              && ConnectButtonAction.forTap(status: .connected, preBootstrapInProgress: false) == .disconnect,
              "…and while iOS says connecting or connected")
        check(ConnectButtonAction.forTap(status: .disconnected, preBootstrapInProgress: false) == .connect
              && ConnectButtonAction.forTap(status: .invalid, preBootstrapInProgress: false) == .connect,
              "…while an idle tunnel takes a Connect")
        check(ConnectButtonAction.disconnect.label == "Disconnect" && ConnectButtonAction.connect.label == "Connect",
              "the label is the action's")
        let cvb = codeWithoutComments("VKTurnProxy/VKTurnProxy/ContentView.swift")
        check(cvb.components(separatedBy: "ConnectButtonAction.forTap(status: tunnel.status, preBootstrapInProgress: tunnel.preBootstrapInProgress)").count - 1 == 1
              && cvb.contains("private var buttonText: String { buttonAction.label }")
              && cvb.contains("if buttonAction == .disconnect {")
              && !cvb.contains("if tunnel.status == .connected || tunnel.status == .connecting {"),
              "🚨 ContentView takes BOTH the label and the action from the one rule — no status test of its own in the button")
        check(tm.contains("private var connectAttempt: Task<Void, Never>?")
              && tm.contains("connectAttempt = attempt")
              && tm.contains("await attempt.value"),
              "🚨 connect() runs its body as a stored task — the only thing a Disconnect in pre-bootstrap can cancel")
        let dis = tm.range(of: "func disconnect() {")
        var cancelsFirst = false
        if let dis {
            let body = String(tm[dis.upperBound...]).prefix(700)
            if let a = body.range(of: "attempt.cancel()"), let b = body.range(of: "disconnectGate.stopRequestedByUser()") {
                cancelsFirst = a.lowerBound < b.lowerBound && body.contains("if preBootstrapInProgress, let attempt = connectAttempt {")
            }
        }
        check(cancelsFirst,
              "🚨 disconnect() cancels a pre-bootstrap attempt AND still records the intent and stops — the window after startVPNTunnel() and before .connecting needs both")
        let start = tm.range(of: "try manager.connection.startVPNTunnel()")
        check(start != nil && String(tm[..<start!.lowerBound]).suffix(120).contains("try Task.checkCancellation()"),
              "🚨 the last check sits right before startVPNTunnel() — past it the stop goes to iOS and the gate takes over")
        check(tm.contains("} catch is CancellationError {") && tm.contains("private func attemptCancelled() -> Bool")
              && tm.contains("noticeMessage = DisconnectReasonGate.cancelledByUserText"),
              "🚨 a cancelled attempt ends in the NOTICE, never in connectFailure's error text")
        check(tm.components(separatedBy: "if attemptCancelled() { return }").count - 1 >= 3,
              "the attempt checks for the cancel after each of its waits, not only at the end")
    }
    // 🚨 "Get VK call URL" IS GATED BY THE SAVED LOGIN, NOT BY THE TOGGLE (the
    // user's report, 2026-09-16): the OAuth flow cannot log in by itself (VK's
    // sign-in form inside it is broken — issue #69's finding), so without the
    // saved cookie pair the button flashed an empty screen and then blamed a
    // login that did not exist. One rule decides the control's enabled state
    // and the caption under it; the cookie-auth toggle is not an input.
    do {
        let past = Date(timeIntervalSinceNow: -60)
        let future = Date(timeIntervalSinceNow: 3600)
        let none = VKCallCreationGate.state(loginExpiry: nil)
        let expired = VKCallCreationGate.state(loginExpiry: past)
        let live = VKCallCreationGate.state(loginExpiry: future)
        check(none == .noLogin && !VKCallCreationGate.isAvailable(none),
              "🚨 with no saved VK login the control is unavailable")
        check(expired == .loginExpired(past) && !VKCallCreationGate.isAvailable(expired),
              "🚨 …and with an expired one — the flow would flash and fail the same way")
        check(live == .available && VKCallCreationGate.isAvailable(live) && VKCallCreationGate.reason(live) == nil,
              "…while a live login enables it with no caption")
        let whyNone = VKCallCreationGate.reason(none) ?? ""
        let whyExpired = VKCallCreationGate.reason(expired) ?? ""
        check(whyNone.contains("Unavailable without a saved VK login") && whyNone.contains("Use VK account (cookie) auth") && whyNone.contains("turned off again"),
              "🚨 the caption says WHY and HOW: no saved login, log in under the cookie-auth toggle, the toggle may go off again")
        check(whyExpired.contains("expired") && whyExpired.contains("Use VK account (cookie) auth"),
              "…and names the expiry when that is the reason")
        let gateSrc = codeWithoutComments("VKTurnProxy/VKTurnProxy/VKCallCreationGate.swift")
        check(!gateSrc.contains("vkAuthEnabled") && gateSrc.contains("static func state(loginExpiry: Date?, now: Date = Date()) -> State"),
              "🚨 the rule takes the saved login's expiry and nothing else — the cookie-auth toggle is not the condition")
        let cvg = codeWithoutComments("VKTurnProxy/VKTurnProxy/ContentView.swift")
        let label = cvg.range(of: "Label(\"Get VK call URL\", systemImage: \"phone.badge.plus\")")
        check(label != nil && String(cvg[label!.upperBound...]).prefix(200).contains(".disabled(!VKCallCreationGate.isAvailable(vkCallGate))"),
              "🚨 the button is disabled by the rule, right after its label")
        check(cvg.contains("if let why = VKCallCreationGate.reason(vkCallGate) {")
              && cvg.contains("private var vkCallGate: VKCallCreationGate.State {")
              && cvg.contains("VKCallCreationGate.state(loginExpiry: vkCookieInfo?.expiry)"),
              "🚨 the caption under the button comes from the same rule, fed from the saved login's record")
        check(cvg.contains("vkCallStatus = VKCallCreationGate.reason(vkCallGate)")
              && !cvg.contains("Uses the saved VK login if there is one."),
              "🚨 the flow's needs-login answer defers to the rule's reason, and the description no longer calls the login optional")
    }
    // 🚨 THE "Internet" BOX NEVER SHOWS A STALE ANSWER AS THE CURRENT ONE (the
    // user's screenshot, 2026-09-19: "28 ms" over a tunnel dead for three
    // hours). The box is the app's TCP connect through the tunnel; it was
    // written only on success, so a failed or timed-out connect left the last
    // good value standing. Every outcome now goes through one rule, and a
    // measurement that did not complete clears the box ("—").
    do {
        typealias R = InternetRTTReading
        check(R.value(after: .connected(milliseconds: 28.4)) == 28.4, "a completed connect shows its time")
        check(R.value(after: .failed) == 0 && R.value(after: .timedOut) == 0,
              "🚨 a failed or timed-out connect CLEARS the box — 0 is what the screen renders as \"—\"")
        check(R.value(after: .connected(milliseconds: 0)) == 0 && R.value(after: .connected(milliseconds: -3)) == 0,
              "a nonsensical time is no reading")

        let tm = codeWithoutComments("VKTurnProxy/VKTurnProxy/TunnelManager.swift")
        var body = ""
        if let from = tm.range(of: "private func measureInternetRTT() {"),
           let to = tm.range(of: "\n    }\n", range: from.upperBound..<tm.endIndex) {
            body = String(tm[from.upperBound..<to.lowerBound])   // the scope ends at the function's closing brace
        }
        check(!body.isEmpty, "measureInternetRTT is where the harness expects it")
        check(body.contains("publishInternetRTT(.connected(milliseconds: elapsed))")
              && body.contains("publishInternetRTT(.failed)")
              && body.contains("publishInternetRTT(.timedOut)"),
              "🚨 all three ends of a measurement — connected, failed, timed out — publish their outcome")
        check(!body.contains("internetRTTms"),
              "🚨 the measurement writes the box through the rule only — no direct write that could skip the failed arms")
        check(tm.contains("self?.live.internetRTTms = InternetRTTReading.value(after: outcome)")
              && tm.components(separatedBy: "internetRTTms = ").count - 1 == 3,
              "the box has three writers: the rule's, and the two resets on disconnect")
        let cv = codeWithoutComments("VKTurnProxy/VKTurnProxy/ContentView.swift")
        check(cv.contains("live.internetRTTms > 0 ? String(format: \"%.0f ms\", live.internetRTTms) : \"—\""),
              "the screen renders a cleared box as \"—\"")
    }
    // 🚨 AN UNSEEDED csqtt START THAT WILL MEET A CAPTCHA IS NOT STARTED (§168,
    // the user's decisions, 2026-09-16): from the Live Activity's picker and the
    // DIRECT repair the app cannot show the captcha WebView, and a captcha on
    // csqtt's first credential is terminal in the extension — the start would
    // only die with "csqtt cannot show it here". The policy takes the transport
    // (native joins later by one line); the tunnel stays stopped with the reason
    // in the app, and Connect's probe shows the captcha.
    do {
        typealias P = UnseededStartPolicy
        let picker = P.Entry.pickerSwitch(serverName: "Sel1-csqtt")
        for entry in [picker, P.Entry.directRepair] {
            for probe in [P.Probe.seeded, .captcha, .failed] {
                check(P.decide(transport: .native, entry: entry, probe: probe) == .start,
                      "native starts as before whatever the probe found (\(probe)) — its extension has its own captcha path")
            }
            check(P.decide(transport: .csqtt, entry: entry, probe: .seeded) == .start
                  && P.decide(transport: .csqtt, entry: entry, probe: .failed) == .start,
                  "csqtt starts with a seed, and after a transient probe failure (the extension retries those itself)")
        }
        var whyPicker = ""
        var whyRepair = ""
        if case .stopAndWait(let r) = P.decide(transport: .csqtt, entry: picker, probe: .captcha) { whyPicker = r }
        if case .stopAndWait(let r) = P.decide(transport: .csqtt, entry: .directRepair, probe: .captcha) { whyRepair = r }
        check(!whyPicker.isEmpty && !whyRepair.isEmpty,
              "🚨 csqtt + a captcha on the probe → stop and wait for Connect, from the picker and from the repair alike")
        check(whyPicker.contains("Switching to “Sel1-csqtt”") && whyPicker.contains("csqtt cannot show") && whyPicker.contains("press Connect"),
              "🚨 the picker's reason names the server, the transport's limit and the way out")
        check(whyRepair.contains("Restoring the tunnel") && whyRepair.contains("press Connect"),
              "…and the repair's names the repair")
        // The wiring.
        var probeTyped = false
        if let pf = tm.range(of: "private func probeFreshCredWithoutUI(config: TunnelConfig, vkHostIPs: [String: [String]]) async -> UIlessProbe {") {
            let body = String(tm[pf.upperBound...]).prefix(2200)
            probeTyped = body.contains("return .captcha\n") && body.contains("return .failed") && body.contains("return .seed(address:")
        }
        check(probeTyped, "🚨 the UI-less probe tells a captcha from a transient failure — the policy cannot decide on nil")
        var refusal = false
        if let sw = tm.range(of: "func switchAndReconnect(") {
            let body = String(tm[sw.upperBound...]).prefix(7000)
            if let d = body.range(of: "UnseededStartPolicy.decide("),
               let e = body.range(of: "errorMessage = why"),
               // Scoped to the ARM: since 408 the function releases the hold in an
               // earlier arm too (a surviving cred cache), and "the first
               // releaseHold in the function" would be that one.
               let r = body.range(of: "LiveActivityController.shared.releaseHold()", range: e.upperBound..<body.endIndex),
               let ret = body.range(of: "return .refusedUnseeded(reason: why)"),
               let start = body.range(of: "try await applyConfigurationAndStart(config: config, vkHostIPs: vkHostIPs, seededTURN: seed") {
                refusal = d.lowerBound < e.lowerBound && e.lowerBound < r.lowerBound && r.lowerBound < ret.lowerBound
                    && ret.lowerBound < start.lowerBound
                    && body.contains("transport: config.useCsqtt ? .csqtt : .native")
            }
        }
        check(refusal, "🚨 the switch asks the policy after the probe and, on stop-and-wait, sets the reason, releases the card's hold and returns BEFORE any start — the transport from the profile")
        check(tm.contains("if case .refusedUnseeded(let why) = outcome {") && tm.contains("could not be rebuilt from here"),
              "🚨 the DIRECT repair reads the outcome and does not claim a rebuilt tunnel after a refused start")
        check(tm.contains("csqtt start without a seed refused"),
              "…and the refusal is logged (the phone's signature)")
        let lac = codeWithoutComments("VKTurnProxy/VKTurnProxy/LiveActivityController.swift")
        var releases = false
        if let rh = lac.range(of: "func releaseHold() async {") {
            // The window ends at the function's closing brace: a fixed 120 chars
            // reached into the NEXT declaration — `private func pushNow()` — and
            // stayed green with the push removed (the sabotage caught it).
            let after = String(lac[rh.upperBound...])
            let body = after.range(of: "\n    }").map { String(after[..<$0.lowerBound]) } ?? String(after.prefix(120))
            releases = body.contains("switchDeadline = nil") && body.contains("await refreshNowAndWait()") && !body.contains("Task {")
        }
        check(releases, "🚨 releasing the hold clears the switch window AND awaits the publish that follows — the card's end included — instead of leaving Connecting… on screen or returning with the end still pending")
    }
    // 🚨 THE END OF THE CARD IS A PUBLISH, AND THE WAIT COVERS IT (the user's
    // review of 404, on a stand with ActivityKit substituted): end() ran in a
    // Task outside the publish chain, so refreshNowAndWait() returned while
    // Activity.end was pending — and an intent's process is suspended the
    // moment its handler returns, so the card the app had "ended" stayed up.
    // One chain for updates and ends; the refusal path awaits it. The chain is
    // DRIVEN here: a gated link holds the wait, and the links run in order.
    do {
        final class Probe: @unchecked Sendable {
            let lock = NSLock()
            var order: [Int] = []
            var returned = false
            var gate: CheckedContinuation<Void, Never>?
            var earlyReturn = true
            var finalCount = 0
            func note(_ i: Int) { lock.lock(); order.append(i); lock.unlock() }
            func setGate(_ c: CheckedContinuation<Void, Never>) { lock.lock(); gate = c; lock.unlock() }
            func takeGate() -> CheckedContinuation<Void, Never>? { lock.lock(); defer { lock.unlock() }; let g = gate; gate = nil; return g }
            func markReturned() { lock.lock(); returned = true; lock.unlock() }
            func isReturned() -> Bool { lock.lock(); defer { lock.unlock() }; return returned }
        }
        let probe = Probe()
        let done = DispatchSemaphore(value: 0)
        Task.detached {
            var chain = PublishChain()
            chain.append {                                   // link 1: an update ActivityKit has not taken yet
                await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in probe.setGate(c) }
                probe.note(1)
            }
            chain.append { probe.note(2) }                   // link 2: the end, queued behind it
            let waiter = Task { await chain.wait(); probe.markReturned() }
            try? await Task.sleep(nanoseconds: 150_000_000)
            probe.earlyReturn = probe.isReturned()           // the handler "returned" here on 404's shape
            var gate = probe.takeGate()
            var tries = 0
            while gate == nil && tries < 200 {               // link 1 may not have reached its gate yet
                try? await Task.sleep(nanoseconds: 10_000_000)
                gate = probe.takeGate(); tries += 1
            }
            gate?.resume()                                   // ActivityKit completes the update
            await waiter.value
            probe.finalCount = chain.count
            done.signal()
        }
        done.wait()
        check(!probe.earlyReturn,
              "🚨 the wait does not return while a link is still with ActivityKit — the stand's 'Activity.end completed=false' after the handler returned")
        check(probe.isReturned() && probe.order == [1, 2],
              "🚨 …and returns once every link has run, in the order appended — the end behind the update it was queued after (got \(probe.order))")
        check(probe.finalCount == 2, "the chain counts its links")
        // The wiring, by spelling.
        let lac2 = codeWithoutComments("VKTurnProxy/VKTurnProxy/LiveActivityController.swift")
        func fnBody(_ src: String, _ sig: String) -> String? {
            guard let r = src.range(of: sig) else { return nil }
            let after = String(src[r.upperBound...])
            return after.range(of: "\n    }").map { String(after[..<$0.lowerBound]) }
        }
        let endBody = fnBody(lac2, "private func end() {") ?? ""
        check(endBody.contains("publishChain.append {") && endBody.contains("await activity.end(nil, dismissalPolicy: .immediate)") && !endBody.contains("Task {"),
              "🚨 end() is a link of the publish chain, not a Task of its own")
        let updBody = fnBody(lac2, "private func update(_ state: VPNActivityAttributes.ContentState) {") ?? ""
        check(updBody.contains("publishChain.append {") && !updBody.contains("Task {"),
              "…and so is update()")
        let waitBody = fnBody(lac2, "func refreshNowAndWait() async {") ?? ""
        check(waitBody.contains("await publishChain.wait()") && !lac2.contains("publishInFlight"),
              "🚨 refreshNowAndWait awaits the chain — the one wait, nothing left of the old handle")
        var refusalAwaits = false
        if let sw = tm.range(of: "func switchAndReconnect(") {
            let body = String(tm[sw.upperBound...]).prefix(7000)
            if let e = body.range(of: "errorMessage = why"), let ret = body.range(of: "return .refusedUnseeded(reason: why)") {
                let arm = String(body[e.upperBound..<ret.lowerBound])
                refusalAwaits = arm.contains("await LiveActivityController.shared.releaseHold()") && !arm.contains("Task {")
            }
        }
        check(refusalAwaits, "🚨 the refusal path AWAITS the hold's release — an intent's handler must not return with the card's end in flight")
    }
    // 🚨 "FORGET THE CACHED CREDENTIALS" REACHES EVERY CACHE FILE (build 407).
    // The extension keeps two — creds-pool.json (the native pool) and
    // creds-pool-csqtt.json (csqtt's own pool: two pool objects in one reused
    // extension process save whole snapshots, so they do not share a file) —
    // and until 407 BackupManager.resetTurnCache() knew the first only. It has
    // two callers: the Settings action, and clearCredCacheIfAuthModeChanged —
    // where a burner credential left in csqtt's file was loaded into the next
    // ANONYMOUS csqtt session (the okcdn user-id is the burner account). So
    // the list lives once, in TurnCacheFiles, the reset is RUN here on a
    // scratch directory, and the names are pinned against the Go side.
    //
    // 🚨 Build 408, two holes of 407 found in review on a stand. (1) ABSENCE
    // WAS INFERRED FROM fileExists, which answers false when the path cannot be
    // examined too — on a directory without access rights the reset reported
    // both files "already absent" with both still on disk; only a confirmed
    // ENOENT from the removal is absence. (2) THE GUARD SWALLOWED THE FAILURE
    // (`try?`) AND MOVED THE MODE MARKER ANYWAY: the connect went on with the
    // old mode's cache — the real Go pool took a cached cookie-mode identity in
    // preference to a fresh anonymous seed — and the next attempt skipped the
    // clear. A survivor now BLOCKS the connect and leaves the marker alone.
    do {
        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appendingPathComponent("swiftcheck-turncache-\(UUID().uuidString)")
        try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: dir) }
        func seed(_ names: [String]) {
            for n in names { _ = fm.createFile(atPath: dir.appendingPathComponent(n).path, contents: Data("{}".utf8)) }
        }
        func exists(_ n: String) -> Bool { fm.fileExists(atPath: dir.appendingPathComponent(n).path) }
        let native = "creds-pool.json", csqtt = "creds-pool-csqtt.json", profile = "vk_profile.json"

        seed([native, csqtt, profile])
        let both = TurnCacheFiles.reset(in: dir)
        check(Set(both.deleted) == [native, csqtt] && both.absent.isEmpty && both.failed.isEmpty
              && !exists(native) && !exists(csqtt),
              "🚨 a reset deletes BOTH cache files — the native pool's and csqtt's (got deleted=\(both.deleted) absent=\(both.absent))")
        check(exists(profile), "…and nothing else in the container (the captured browser profile has a reset of its own)")
        let again = TurnCacheFiles.reset(in: dir)
        check(again.deleted.isEmpty && Set(again.absent) == [native, csqtt] && again.failed.isEmpty,
              "idempotent: files already gone are success, not a failure (got absent=\(again.absent) failed=\(again.failed))")
        seed([csqtt])
        let onlyCsqtt = TurnCacheFiles.reset(in: dir)
        check(onlyCsqtt.deleted == [csqtt] && onlyCsqtt.absent == [native] && onlyCsqtt.failed.isEmpty && !exists(csqtt),
              "🚨 csqtt's file alone is deleted — a user who only ever ran csqtt has no native file, and that must not end the reset")
        // A failure on one file must not leave the other untouched: after an
        // auth-mode change the post-condition wanted is "NO file survives".
        final class FirstFileFails: FileManager {
            override func removeItem(at URL: URL) throws {
                if URL.lastPathComponent == "creds-pool.json" { throw CocoaError(.fileWriteNoPermission) }
                try super.removeItem(at: URL)
            }
        }
        seed([native, csqtt])
        let partial = TurnCacheFiles.reset(in: dir, fileManager: FirstFileFails())
        check(Array(partial.failed.keys) == [native] && partial.deleted == [csqtt] && exists(native) && !exists(csqtt),
              "🚨 a file that cannot be deleted is reported AND the next one is still deleted (got failed=\(partial.failed.keys.sorted()) deleted=\(partial.deleted))")

        // 🚨 The reviewer's stands, on REAL directories. A directory that can be
        // read but not written: nothing can be deleted, both files survive.
        func locked(_ mode: Int, _ run: (URL) -> Void) {
            let d = fm.temporaryDirectory.appendingPathComponent("swiftcheck-turncache-locked-\(UUID().uuidString)")
            try? fm.createDirectory(at: d, withIntermediateDirectories: true)
            for n in [native, csqtt] { _ = fm.createFile(atPath: d.appendingPathComponent(n).path, contents: Data("{}".utf8)) }
            try? fm.setAttributes([.posixPermissions: mode], ofItemAtPath: d.path)
            run(d)
            try? fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: d.path)
            let survived = [native, csqtt].filter { fm.fileExists(atPath: d.appendingPathComponent($0).path) }
            check(survived == [native, csqtt], "   (the stand is real: both files are still on disk once the directory is unlocked — got \(survived))")
            try? fm.removeItem(at: d)
        }
        locked(0o555) { d in
            let r = TurnCacheFiles.reset(in: d)
            check(Set(r.failed.keys) == [native, csqtt] && r.deleted.isEmpty && r.absent.isEmpty,
                  "🚨 a read-only directory: both files are reported as SURVIVORS (got failed=\(r.failed.keys.sorted()) absent=\(r.absent))")
        }
        // …and a directory with NO access rights: fileExists answers false for
        // both files there, which 407 read as "already absent".
        locked(0o000) { d in
            let r = TurnCacheFiles.reset(in: d)
            check(Set(r.failed.keys) == [native, csqtt] && r.absent.isEmpty && r.deleted.isEmpty,
                  "🚨 a directory without access rights: a path that cannot be EXAMINED is a survivor, never 'absent' (got failed=\(r.failed.keys.sorted()) absent=\(r.absent))")
        }
        // The same, without the file system's help: a FileManager whose
        // fileExists always answers false (cannot examine / a file that appeared
        // after a pre-check) and whose removal fails on permission.
        final class CannotExamine: FileManager {
            override func fileExists(atPath path: String) -> Bool { false }
            override func removeItem(at URL: URL) throws { throw CocoaError(.fileWriteNoPermission) }
        }
        let blind = TurnCacheFiles.reset(in: dir, fileManager: CannotExamine())
        check(Set(blind.failed.keys) == [native, csqtt] && blind.absent.isEmpty,
              "🚨 absence is never inferred from fileExists — a permission error with fileExists=false is a survivor (got absent=\(blind.absent))")
        final class PosixNoEntry: FileManager {
            override func removeItem(at URL: URL) throws { throw NSError(domain: NSPOSIXErrorDomain, code: Int(ENOENT)) }
        }
        let posix = TurnCacheFiles.reset(in: dir, fileManager: PosixNoEntry())
        check(Set(posix.absent) == [native, csqtt] && posix.failed.isEmpty,
              "a confirmed ENOENT — in POSIX's own domain too — is absence (got failed=\(posix.failed.keys.sorted()))")
        check(!TurnCacheFiles.isNoSuchFile(CocoaError(.fileWriteNoPermission)) && !TurnCacheFiles.isNoSuchFile(NSError(domain: "anything", code: 4))
              && TurnCacheFiles.isNoSuchFile(CocoaError(.fileNoSuchFile)),
              "only ENOENT qualifies: not a permission error, not the same code in a foreign domain")

        // 🚨 The guard's decision. The marker means "the caches on disk belong to
        // this mode" — it moves only when the reset succeeded.
        do {
            struct Boom: Error, LocalizedError { var errorDescription: String? { "creds-pool-csqtt.json: permission denied" } }
            var calls = 0
            let first = AuthModeCacheGuard.run(last: nil, current: "anon") { calls += 1 }
            check(first.outcome == .unchanged && first.marker == "anon" && calls == 0, "no record of a previous connect: nothing to clear, the marker is set")
            let same = AuthModeCacheGuard.run(last: "cookie", current: "cookie") { calls += 1 }
            check(same.outcome == .unchanged && same.marker == "cookie" && calls == 0, "the same mode: the reset is not even called")
            let ok = AuthModeCacheGuard.run(last: "cookie", current: "anon") { calls += 1 }
            check(ok.outcome == .cleared && ok.marker == "anon" && calls == 1, "the mode changed and the reset succeeded: cleared, the marker moves")
            // The reviewer's sequence: the cookie cache cannot be deleted.
            var stored: String? = "cookie"
            var attempts = 0
            func connectAnon() -> AuthModeCacheGuard.Outcome {
                let d = AuthModeCacheGuard.run(last: stored, current: "anon") { attempts += 1; throw Boom() }
                if let m = d.marker { stored = m }
                return d.outcome
            }
            let a1 = connectAnon()
            var blockedText = ""
            if case .blocked(let why) = a1 { blockedText = why }
            check(!blockedText.isEmpty && stored == "cookie",
                  "🚨 a cache that SURVIVED the reset blocks the connect and the marker stays on the OLD mode (stored=\(stored ?? "nil"))")
            check(blockedText.contains("VK-account (cookie)") && blockedText.contains("anonymous") && blockedText.contains("permission denied") && blockedText.contains("Reset TURN Cache"),
                  "…and the reason names both modes, the failure and the way out")
            let a2 = connectAnon()
            var stillBlocked = false
            if case .blocked = a2 { stillBlocked = true }
            check(stillBlocked && attempts == 2,
                  "🚨 the NEXT attempt clears again — a marker already moved would have skipped it (reset attempts=\(attempts))")
        }

        // The names are the Go side's: a rename there must redden here, or the
        // reset silently stops reaching the file the extension really writes.
        let goNative = codeWithoutComments("WireGuardBridge/bridge.go")
        let goCsqtt = codeWithoutComments("WireGuardBridge/csqtt_bridge.go")
        check(goNative.contains("filepath.Join(dir, \"\(native)\")") && TurnCacheFiles.names.contains(native),
              "🚨 the native pool's cache file is named as bridge.go names it")
        check(goCsqtt.contains("filepath.Join(dir, \"\(csqtt)\")") && TurnCacheFiles.names.contains(csqtt),
              "🚨 csqtt's cache file is named as csqtt_bridge.go names it")
        check(TurnCacheFiles.names.count == 2, "two caches, two names — a third pool's file is added HERE, with its own pin")

        // The wiring, by spelling: one rule, reached by both callers.
        func body(_ src: String, _ sig: String) -> String {
            guard let r = src.range(of: sig) else { return "" }
            let after = String(src[r.upperBound...])
            return after.range(of: "\n    }").map { String(after[..<$0.lowerBound]) } ?? ""
        }
        let bm = codeWithoutComments("VKTurnProxy/VKTurnProxy/BackupManager.swift")
        let resetBody = body(bm, "static func resetTurnCache() throws {")
        check(resetBody.contains("TurnCacheFiles.reset(in: dir)") && !resetBody.contains("removeItem("),
              "🚨 BackupManager.resetTurnCache goes through TurnCacheFiles — it deletes no single file of its own")
        check(resetBody.contains("if !result.failed.isEmpty {") && resetBody.contains("throw BackupError.writeFailed("),
              "…and a file that survived is an error the caller sees, not a log line")
        let filesSrc = codeWithoutComments("VKTurnProxy/VKTurnProxy/TurnCacheFiles.swift")
        let coreBody = body(filesSrc, "static func reset(in directory: URL, fileManager: FileManager = .default) -> ResetResult {")
        check(coreBody.contains("if isNoSuchFile(error) {") && !coreBody.contains("fileExists("),
              "🚨 the reset decides absence from the removal's own error — no fileExists anywhere in it")
        let modeBody = body(tm, "func clearCredCacheIfAuthModeChanged(config: TunnelConfig) -> String? {")
        check(modeBody.contains("try BackupManager.resetTurnCache()") && !modeBody.contains("try?") && !modeBody.contains("removeItem(") && !modeBody.contains("cacheURL"),
              "🚨 the auth-mode change clears the caches through the same rule and does NOT swallow its failure (no `try?`)")
        check(modeBody.contains("AuthModeCacheGuard.run(last: last, current: curAuthMode) {")
              && modeBody.contains("if let marker = decision.marker {")
              && modeBody.components(separatedBy: "forKey: \"lastConnectAuthMode\"").count == 3
              && modeBody.contains("if case .blocked(let reason) = decision.outcome {") && modeBody.contains("return reason"),
              "🚨 the mode marker is written ONLY from the guard's decision (one read, one conditional write) and a block is returned to the caller")
        var connectStops = false
        if let c = tm.range(of: "if let blocked = clearCredCacheIfAuthModeChanged(config: config) {\n                errorMessage = blocked\n                return\n            }") {
            // …and it stands BEFORE the first thing that reads the cache or probes.
            let after = String(tm[c.upperBound...])
            connectStops = after.range(of: "CredCache.loadValidCred(useCookieAuth: config.useCookieAuth, relayLegTCP: !config.useUDP, csqtt: config.useCsqtt)") != nil
                && !String(tm[..<c.lowerBound]).hasSuffix("_ = ")
        }
        check(connectStops, "🚨 connect() stops on a surviving cache — before anything reads the cache or probes")
        var switchStops = false
        if let sw = tm.range(of: "func switchAndReconnect(") {
            let sbody = String(tm[sw.upperBound...]).prefix(7000)
            if let g = sbody.range(of: "if let blocked = clearCredCacheIfAuthModeChanged(config: config) {"),
               let seedRead = sbody.range(of: "CredCache.loadValidCred(useCookieAuth: config.useCookieAuth, relayLegTCP: !config.useUDP, csqtt: config.useCsqtt)"), g.lowerBound < seedRead.lowerBound {
                let arm = String(sbody[g.upperBound..<seedRead.lowerBound])
                switchStops = arm.contains("errorMessage = blocked") && arm.contains("await LiveActivityController.shared.releaseHold()")
                    && arm.contains("return .refusedUncleared(reason: blocked)")
            }
        }
        check(switchStops, "🚨 the switch path refuses on a surviving cache — the reason in the app, the card's hold released, before the cache is read")
        check(tm.contains("} else if case .refusedUncleared(let blocked) = outcome {"),
              "…and the DIRECT repair says the tunnel was not rebuilt, as for 404's refusal")
        check(tm.components(separatedBy: "clearCredCacheIfAuthModeChanged(config:").count == 4,
              "the guard has exactly two callers (plus its declaration) — a third must decide what a block means for it")
        let settings = codeWithoutComments("VKTurnProxy/VKTurnProxy/ContentView.swift")
        let handleBody = body(settings, "private func handleReset() {")
        check(handleBody.contains("try BackupManager.resetTurnCache()") && !handleBody.contains("creds-pool.json deleted"),
              "the Settings action calls the rule, and its alert no longer names one file")
    }
    // 🚨 P1, caught in review: SharedLogger.shared.log is `guard let url = fileURL
    // else { return }`, so on a build with no App Group container it is a SILENT
    // no-op — and that is the SAME population that hits the missing VPN
    // entitlement, both being consequences of re-signing. The headline says "see
    // Logs"; without the os_log channel the Logs screen would have nothing.
    check(tm.contains("SharedLogger.logDiagnostic(record, category: \"VPNConfig\")"),
          "🚨 the full diagnosis goes to os_log, which survives a missing App Group — the "
          + "file-backed logger is a silent no-op there, and that is exactly the build that "
          + "needs this text")
    check(tm.contains("SharedLogger.shared.log(\"[AppDebug] \" + record)"),
          "🚨 …and to the shared file too, because the Logs screen only FALLS BACK to os_log: "
          + "on a healthy build the file is where the user actually looks")
    check(tm.contains("[\\(ns.domain) \\(ns.code)]"),
          "🚨 the NSError domain and code reach the log — the STRING does not discriminate, "
          + "since a prompt answered \"Don't Allow\" also reads \"permission denied\"")
}

// ─────────────────────────────────────────────────────────────────────────────
print("The main screen's active-server controls, and the link importer")

// 32. 🚨 THE ACTIVE SERVER IS READ AT RENDER TIME BY A VIEW THAT OBSERVES THE
//     STORE, AND THE NAVIGATION HOST SUBSCRIBES TO NEITHER.
//
//     Two failure directions, and BOTH have happened here:
//       • observe the store on `ContentView` → every edit keystroke re-renders
//         the NavigationView host and pops the pushed editor (build 177, #65);
//       • snapshot it into `@State` on `ContentView` → nothing refreshes the
//         snapshot when the active server changes while the main screen is on
//         top, which is what a tapped connection link does. The subtitle named
//         the previous server while Connect, reading the store live, used the
//         new one. *(Review-caught, 3d7b9953.)*
//     Only a child view satisfies both, which is why this asserts WHERE the
//     reads live rather than that any single line is present.
//
//     ⚠️ Comments are stripped: this scan matches names the surrounding prose is
//     full of, and a scan reddening on its own documentation has happened four
//     times in this project.
do {
    let content = codeWithoutComments("VKTurnProxy/VKTurnProxy/ContentView.swift")

    // SettingsView lives in this file too and legitimately declares
    // @AppStorage("vkLink"), so the host must be isolated before scanning.
    guard let start = content.range(of: "struct ContentView: View {"),
          let hostEnd = content.range(of: "\nprivate struct MainNavigationLinks",
                                      range: start.upperBound..<content.endIndex) else {
        check(false, "could not isolate ContentView — every check below would pass vacuously")
        exit(1)
    }
    let host = String(content[start.upperBound..<hostEnd.lowerBound])

    check(!host.contains("@AppStorage"),
          "🚨 the NavigationView host declares no @AppStorage — an unused one still SUBSCRIBES")
    check(!host.contains("ServerStore"),
          "🚨 …and does not read ServerStore either, in any form")
    check(!content.contains("activeServerName"),
          "🚨 the historical snapshot identifier is gone — a snapshot is stale from the moment a "
          + "link changes the active server without a screen being popped")
    // 🚨 …AND THE IDENTIFIER IS NOT THE INVARIANT. Forbidding one name forbids one
    // name: the same defect under any other spelling passes. `@State ` (with the
    // space) does not match `@StateObject`, so the host keeps its tunnel and may
    // hold no per-render copy of anything at all. *(Review-caught, 63f25071.)*
    check(!host.contains("@State "),
          "🚨 …and the host holds NO @State whatsoever, so the snapshot cannot come back under a "
          + "different name")
    check(host.contains("ActiveServerControls(tunnel: tunnel)"),
          "the server-dependent controls are reached as a child view")

    guard let cs = content.range(of: "private struct ActiveServerControls: View {"),
          // NOT the "// MARK: - Server Mode" line that follows it: comments are
          // stripped above, so a comment anchor is not there to be found — and
          // the guard below then reports "inert" instead of the invariant.
          let ce = content.range(of: "\nenum ServerMode",
                                 range: cs.upperBound..<content.endIndex) else {
        check(false, "could not isolate ActiveServerControls — the checks below would pass vacuously")
        exit(1)
    }
    let child = String(content[cs.upperBound..<ce.lowerBound])

    check(child.contains("@ObservedObject private var store = ServerStore.shared"),
          "the child OBSERVES the store, so an import or a Live Activity switch re-renders it")
    check(child.contains("store.activeServer"),
          "…and reads the active server from it at render time")
    // 🚨 THE CHECK ABOVE IS SATISFIED BY THE CONNECT ACTION ALONE. That is exactly
    // the shape of the original defect — Connect read the store live while the
    // subtitle came from a stored copy — so "the child mentions store.activeServer
    // somewhere" cannot be the whole claim. Two statements close it: the child
    // holds no @State at all, and the SUBTITLE itself interpolates a live read.
    // *(Review-caught, 63f25071.)*
    check(!child.contains("@State "),
          "🚨 the child holds NO @State either — a copy of anything the store owns is the "
          + "subtitle-vs-Connect split back, whatever it is called")
    guard let bodyR = child.range(of: "var body: some View {") else {
        check(false, "could not find ActiveServerControls.body — the subtitle check would pass vacuously")
        exit(1)
    }
    let childBody = String(child[bodyR.upperBound...])
    // ⚖️ THIS CHECK MOVED RATHER THAN LOOSENED. It used to require the subtitle to
    // interpolate `store.activeServer.serverName`, and that became WRONG code the
    // moment the selected server stopped being the right answer for a live tunnel
    // (§34). The scan now pins only WHERE the text comes from; WHAT it says is
    // covered by fixtures, which is strictly stronger than any scan.
    check(childBody.contains("Text(caption.subtitle)"),
          "🚨 the subtitle is the shared caption, not a string this view builds — three surfaces "
          + "answering the same question separately is how two of them kept naming the selected "
          + "server while a different one was running")
    check(childBody.contains("caption.pendingSelection"),
          "…and the view renders the pending-selection note, or a selection that will not take "
          + "effect until the next connect is invisible")
    check(!childBody.contains("Connected to \\("),
          "🚨 …and it does NOT build that sentence itself — a second copy of the rule is how the "
          + "card and the screen drifted apart in the first place")
    check(child.contains("@ObservedObject var tunnel: TunnelManager"),
          "🚨 the tunnel is OBSERVED here, not passed-and-read: SwiftUI may skip re-evaluating a "
          + "child whose stored properties are unchanged, and a class reference never changes")
    check(child.contains("private var connectBlocked: Bool") && child.contains(".disabled(connectBlocked)"),
          "the Connect gate is computed and applied in the same view that renders the name — "
          + "while they lived apart, one could follow the new server and the other the old")
}

// 33. ONE ALERT AT A TIME, ONE CONSUMER, ONE APPLY PATH.
//
//     `consume()` used to take the URL unconditionally, so a second link
//     arriving while the confirm alert was up replaced `pending` underneath it
//     and Import applied a configuration the user had not read. The importer is
//     mounted always now, so that is far easier to reach than when Settings was
//     the only consumer. *(Review-caught, 3d7b9953.)*
//
//     ⚖️ Scan-only: ConnectionLinkPrompt pulls in BackupManager and ServerStore,
//     so it cannot be compiled standalone the way the value types above are.
do {
    let imp = codeWithoutComments("VKTurnProxy/VKTurnProxy/ConnectionLinkImport.swift")
    let content = codeWithoutComments("VKTurnProxy/VKTurnProxy/ContentView.swift")

    check(imp.contains("guard !showConfirm, !showResult else { return }"),
          "🚨 a URL arriving while an alert is up stays PARKED instead of replacing the link "
          + "the user is currently reading")
    // 🚨 THE FULL LINE, NOT THE MODIFIER. Asserting `.onChange(of: showConfirm)`
    // appears is green on an EMPTY handler — and then a URL parked under an alert
    // waits for an .onAppear this view may never get again. My sabotage deleted
    // the whole line, which is a stronger edit than the invariant: it proved that
    // SOME breakage is caught, not this one. *(Review-caught, 63f25071.)*
    //
    // ⚖️ The handler is `settle()` rather than `consume()` since the in-flight
    // link has to be RELEASED as well — this check followed that rename instead
    // of being loosened, and it now pins both halves of what settle() does.
    check(imp.contains(".onChange(of: showConfirm) { _ in settle() }")
          && imp.contains(".onChange(of: showResult) { _ in settle() }"),
          "…and each alert's dismissal re-enters the take path, or the parked URL would wait for "
          + "an .onAppear that may never come")
    // 🚨 AND THE HANDLER'S BODY, IN ORDER — not just its first two lines.
    //
    // Pinning the `.onChange` line and then `guard … / inbox.finish()` still let
    // `settle()` lose its `consume()` call with the WHOLE SUITE GREEN, which is
    // the reviewer's original objection surviving one level in: a URL parked
    // under an alert then waits for an `.onAppear` this importer may never get.
    // The check followed the rename and stopped one line short of the behaviour.
    // *(Re-raised by the user against the fixed code, and confirmed by
    // sabotage before this was written.)*
    //
    // ⚖️ Asserted over the body as COUNT PLUS ORDER, not as a verbatim block: a
    // comment inserted mid-body would break a multi-line match on correct code,
    // and this project has reddened on its own prose four times already.
    //
    // 🚨 AND THE COUNT IS WHAT MAKES THE ORDER MEAN ANYTHING. A forward scan
    // proves the steps CAN be read in sequence, so it is satisfied by a
    // DUPLICATE between two markers: `guard → consume → finish → consume`
    // passes it, and passes a "nothing before the guard" check too. That code
    // is broken in production — the premature `consume()` opens the NEXT
    // transaction and raises its prompt, and the `finish()` behind it then wipes
    // that transaction's phase, so the link on screen has no dedupe window and a
    // later take can overwrite it. With each step pinned at EXACTLY ONE
    // occurrence, order is a statement about where that occurrence is, and a
    // separate "not before" check is not needed at all.
    // *(User-caught, fourth round on this one function: presence → order →
    // order in both directions → count. Each round a level finer, and the shape
    // of the previous fix is what admitted the next defect.)*
    func countIn(_ body: String, _ needle: String) -> Int {
        body.components(separatedBy: needle).count - 1
    }
    func bodyOf(_ decl: String) -> String? {
        guard let d = imp.range(of: decl),
              let e = imp.range(of: "\n    }", range: d.upperBound..<imp.endIndex) else { return nil }
        return String(imp[d.upperBound..<e.lowerBound])
    }
    let theGuard = "guard !showConfirm, !showResult else { return }"
    let theTake = "guard let url = inbox.take() else { return }"

    if let settle = bodyOf("private func settle() {") {
        check(countIn(settle, "inbox.finish()") == 1 && countIn(settle, "consume()") == 1
              && inOrder(settle, [theGuard, "inbox.finish()", "consume()"]),
              "🚨 the dismissal path GUARDS, then releases ONCE, then takes the next one ONCE — "
              + "releasing early drops the link out of the dedupe window while it is still on "
              + "screen, consuming early opens the next transaction and lets the release behind "
              + "it wipe that one's phase, and not consuming leaves a parked URL waiting for an "
              + ".onAppear that may never come")
    } else {
        check(false, "could not find settle() — the order check would be vacuous")
    }
    if let consume = bodyOf("private func consume() {") {
        check(countIn(consume, "inbox.recoverIfAbandoned()") == 1 && countIn(consume, "inbox.take()") == 1
              && inOrder(consume, [theGuard, "inbox.recoverIfAbandoned()", theTake]),
              "🚨 …and the take path reconciles an abandoned transaction ONCE, BEFORE taking ONCE "
              + "— which is only safe because the guard above says this consumer has no alert of "
              + "its own")
        let afterTake = (consume.range(of: theTake)?.upperBound) ?? consume.endIndex
        check(["showConfirm = true", "showResult = true"].allSatisfy {
                  countIn(consume, $0) == 1 && consume.range(of: $0, range: afterTake..<consume.endIndex) != nil
              },
              "🚨 …and it raises the prompt or the report EXACTLY ONCE EACH and ONLY AFTER a link "
              + "has been taken. Raising before the take leaves every consume() setting both "
              + "flags with nothing to show, which locks the guard at the top at `true` for ever "
              + "and the import path never runs again")

        // 🚨 AND EACH RAISE BELONGS TO ITS OWN BRANCH, WITH ITS PAYLOAD ALREADY
        // SET. Counting them and placing them after the take says nothing about
        // WHICH branch each sits in: swapping the two passes every check above
        // and inverts the feature — a valid link raises the RESULT alert over an
        // empty title and message and is never imported, while an invalid one
        // raises the CONFIRM alert whose `presenting: pending` is nil, so it
        // shows nothing at all. *(User-caught.)*
        //
        // ⚖️ The claim is READINESS BEFORE PRESENTATION, which also covers a
        // raise placed above its own payload inside the right branch — and it
        // deliberately does NOT pin `resultTitle` against `resultMessage`, since
        // their mutual order is free.
        if let d = consume.range(of: "do {"),
           let c = consume.range(of: "} catch {", range: d.upperBound..<consume.endIndex) {
            let success = String(consume[d.upperBound..<c.lowerBound])
            let failure = String(consume[c.upperBound..<consume.endIndex])
            check(inOrder(success, ["pending = try", "showConfirm = true"])
                  && !success.contains("showResult = true"),
                  "🚨 the SUCCESS branch parses into `pending` and only then raises the CONFIRM "
                  + "alert — which renders `presenting: pending`, so raising it first presents "
                  + "nothing, and raising the RESULT alert here inverts the feature")
            check(inOrder(failure, ["resultTitle =", "showResult = true"])
                  && inOrder(failure, ["resultMessage =", "showResult = true"])
                  && !failure.contains("showConfirm = true"),
                  "🚨 …and the FAILURE branch fills the title AND the message before raising the "
                  + "REPORT — a receipt raised over an empty message is a blank alert, and the "
                  + "confirm alert here would ask the user to import a link that did not parse")
            // 🚨 AND IT MUST NOT END THE TRANSACTION. Composing the complaint is
            // not the user reading it; ending here drops the link having told
            // them nothing at all.
            //
            // ⚖️ Folded into this branch split rather than kept as its own scan:
            // that one anchored the end of the region on `showResult = true`, so
            // a sabotage that moved THAT line made it report *"could not locate
            // the invalid-link branch"* — red for the wrong reason, which is the
            // failure mode this file has a section about. One region, one anchor.
            check(!failure.contains("markTerminal"),
                  "🚨 …and building the invalid-link message does NOT end the transaction — that "
                  + "happens when the user dismisses the message, not when it is composed")
        } else {
            check(false, "could not split consume() into its branches — the checks above would be vacuous")
        }
    } else {
        check(false, "could not find consume() — the checks above would be vacuous")
    }
    // 🚨 THE TWO HALVES OF SURVIVING A TORN-DOWN IMPORTER, and both are call
    // sites the harness cannot reach: an irreversible step must be ANNOUNCED, and
    // a fresh consumer must RECONCILE. Missing the first re-imports a deployment;
    // missing the second strands the link for the session.
    for (call, what) in [("inbox.markTerminal(.applied)", "the import"),
                         ("inbox.markTerminal(.declined)", "Cancel"),
                         ("inbox.markTerminal(.reported)", "the OK that closes a complaint")] {
        check(imp.components(separatedBy: call).count - 1 == 1,
              "🚨 \(what) ends the transaction in its OWN handler — a dismissal hook runs on a "
              + "view that survives, and the case that matters is the one that does not")
    }
    check(!content.contains("ConnectionLinkInbox"),
          "🚨 ContentView is not a second consumer of the inbox — two consumers race for one "
          + "pendingURL, so a prompt is swallowed or shown twice")
    check(!content.contains("handleConnectionLinkURL"),
          "and the dead URL handler is gone rather than left as an invitation to re-attach it")
    check(!content.contains("BackupManager.applyConnectionLink"),
          "🚨 ContentView does not apply a link itself")
    check(content.contains("ConnectionLinkPrompt.apply(link)")
          && content.contains("ConnectionLinkPrompt.importedTitle"),
          "…the paste path goes through the shared apply AND the shared title — sharing only "
          + "the wording is what let the apply step drift")

    // WHERE the importer is mounted (2026-12-08). On the navigation's root page
    // it went off screen with the page whenever a screen was pushed: the link
    // was taken, the flag raised, and no alert was presented until the user
    // came back — a link tapped with Settings open "did nothing".
    let app = codeWithoutComments("VKTurnProxy/VKTurnProxy/VKTurnProxyApp.swift")
    check(countIn(app, ".background(ConnectionLinkImporter())") == 1
          && inOrder(app, ["WindowGroup {", "ContentView()", ".onOpenURL { url in", ".background(ConnectionLinkImporter())"]),
          "🚨 the consumer of tapped links is mounted ONCE, at the WINDOW, beside the hook that "
          + "parks them — there it is on screen whatever screen is pushed")
    check(!content.contains("ConnectionLinkImporter"),
          "🚨 …and on NO page of the navigation: a page that is off screen presents no alert, "
          + "so the prompt of a link tapped with Settings open waited for the main screen")

    // From the window it CAN present over anything — so it must not: raised
    // while a sheet of a screen below is up, its alert closes that sheet.
    let theWait = "guard !Self.anotherPresentationIsUp() else { lookAgainLater(); return }"
    if let consume = bodyOf("private func consume() {") {
        check(countIn(consume, theWait) == 1
              && inOrder(consume, [theGuard, theWait, "inbox.recoverIfAbandoned()", theTake]),
              "🚨 a link is not taken while somebody else's sheet or alert is up — it stays "
              + "parked, untouched, and is looked at again; asked BEHIND the guard on this "
              + "view's own alerts, so what the window shows then is another's")
    } else {
        check(false, "could not find consume() — the wait check would be vacuous")
    }
    if let up = bodyOf("static func anotherPresentationIsUp() -> Bool {") {
        check(inOrder(up, ["UIApplication.shared.connectedScenes", "as? UIWindowScene", ".windows",
                           ".contains { $0.rootViewController?.presentedViewController != nil }"]),
              "…asked of the app's own windows: is anything presented from a root controller")
    } else {
        check(false, "could not find anotherPresentationIsUp()")
    }
    if let again = bodyOf("private func lookAgainLater() {") {
        check(countIn(again, "consume()") == 1
              && inOrder(again, ["guard !lookAgainPending, !inbox.queued.isEmpty else { return }",
                                 "lookAgainPending = true",
                                 "DispatchQueue.main.asyncAfter(deadline: .now() + Self.lookAgainDelay) {",
                                 "lookAgainPending = false", "consume()"]),
              "🚨 a parked link is looked at again after a moment — ONE look at a time, only "
              + "while a link is queued, and the mark is cleared BEFORE the look so that a link "
              + "still parked arms the next one")
    } else {
        check(false, "could not find lookAgainLater()")
    }

    // The VK login sheet of Settings is offered by the switch's own setter — the
    // USER's flip. A watch on the stored value fired for an import's write too,
    // while the import's receipt alert was going up: both were lost.
    let toggle: String = {
        guard let a = content.range(of: "Toggle(\"Use VK account (cookie) auth\", isOn: Binding("),
              let z = content.range(of: "}))", range: a.upperBound..<content.endIndex) else { return "" }
        return String(content[a.lowerBound..<z.upperBound])
    }()
    check(inOrder(toggle, ["get: { vkAuthEnabled }", "set: { on in", "vkAuthEnabled = on",
                           "if on && !VKCookieStore.isValid() {", "showVKAuthLogin = true"]),
          "🚨 turning the cookie switch on BY HAND offers the VK login when none is saved")
    check(!content.contains(".onChange(of: vkAuthEnabled)") && countIn(content, "showVKAuthLogin = true") == 2,
          "🚨 …and nothing else does but the \"Log in to VK…\" row: an import that turns the "
          + "switch on raises its own receipt, and two presentations raised at once show neither")
}

// ─────────────────────────────────────────────────────────────────────────────
print("What the app may CLAIM about the server, and the link queue")

// 34. 🚨 THE SELECTED SERVER IS NOT THE RUNNING ONE, AND THREE SURFACES USED TO
//     ANSWER THAT QUESTION SEPARATELY.
//
//     `ServerStore.activeServer` is what the NEXT connect will use. A tapped
//     connection link changes it with no reconnect anywhere, so while a tunnel
//     is up "Connected to <active server>" is a claim about a session that is
//     running something else. The card is the worse surface of the two: it
//     outlives the app, so the false sentence can sit on the Lock Screen.
//
//     ⚠️ NO RUN CAN COVER THIS. There is no VPN in the simulator, so `.connected`
//     is unreachable there, and on a device every case costs a reconnect cycle.
//     That is exactly why the rule is a value type driven by fixtures.
do {
    let alpha = NamedServer(id: UUID(), name: "Alpha")
    let beta = NamedServer(id: UUID(), name: "Beta")

    let idle = SessionServerLabel.caption(status: .disconnected, session: nil, selected: beta)
    check(idle.subtitle == "Server: Beta" && idle.cardName == "Beta" && idle.pendingSelection == nil,
          "with nothing running, the screen names the SELECTED server and says nothing else")

    let agreeing = SessionServerLabel.caption(status: .connected, session: alpha, selected: alpha)
    check(agreeing.subtitle == "Connected to Alpha" && agreeing.pendingSelection == nil,
          "a session whose server is still the selected one reads exactly as before")

    // 🚨 THE CASE THE TYPE EXISTS FOR.
    let diverged = SessionServerLabel.caption(status: .connected, session: alpha, selected: beta)
    check(diverged.subtitle == "Connected to Alpha",
          "🚨 an import that switches the selection under a LIVE tunnel does not rename what is "
          + "connected — the session runs what it was started with")
    check(diverged.cardName == "Alpha",
          "🚨 …and the Live Activity names the same server, not the selection")
    check(diverged.pendingSelection?.contains("Beta") == true,
          "…while the new selection IS surfaced, or the import reads as having done nothing")

    let unknown = SessionServerLabel.caption(status: .connected, session: nil, selected: beta)
    check(!unknown.subtitle.contains("Beta") && unknown.cardName.isEmpty,
          "🚨 attached to a tunnel of unknown provenance, it names NOTHING — falling back to the "
          + "selection here is the very claim being prevented")

    check(SessionServerLabel.caption(status: .connecting, session: beta, selected: beta).subtitle
            == "Connecting to Beta",
          "a starting session names the server it is starting")
    check(SessionServerLabel.caption(status: .disconnecting, session: alpha, selected: beta).subtitle
            == "Server: Beta",
          "…and a session on its way out stops claiming to be connected")

    // 🚨 SAME NAME, DIFFERENT PROFILE. `ServerStore.update` does not uniquify, so
    // a rename can produce two profiles called the same thing; comparing names
    // would call them equal and swallow the note.
    let twin = NamedServer(id: UUID(), name: "Alpha")
    check(SessionServerLabel.caption(status: .connected, session: alpha, selected: twin)
            .pendingSelection != nil,
          "🚨 the two are compared by ID — two profiles can carry one name after a rename")
}

// 35. 🚨 A QUEUE, NOT A SLOT. Only one link can be confirmed at a time, so a URL
//     arriving while an alert is up must wait — and with a single slot each new
//     arrival overwrote the waiting one, so of several links tapped in a row
//     only the last was ever acted on, silently. *(User-caught.)*
// ⚙️ The inbox is @MainActor (its only writers are `.onOpenURL` and a View), and
// top-level code here is not, so the fixtures run inside `assumeIsolated` — which
// is honest rather than a workaround: this harness IS the main thread.
MainActor.assumeIsolated {
    let inbox = ConnectionLinkInbox.shared
    // @MainActor because a nested func does not inherit the closure's isolation.
    @MainActor func reset() {
        inbox.finish()
        while inbox.take() != nil { inbox.finish() }
    }
    reset()   // a singleton: start from a known state

    let first = URL(string: "vkturnproxy://import?data=one")!
    let second = URL(string: "vkturnproxy://import?data=two")!
    inbox.deliver(first)
    inbox.deliver(second)
    check(inbox.queued.count == 2,
          "🚨 a second URL arriving under a live alert does not replace the first")
    check(inbox.take() == first, "…and they come back OLDEST first, in the order the user tapped them")
    check(inbox.take() == nil,
          "🚨 …one at a time: a second take cannot overwrite a transaction it knows nothing about")
    inbox.finish()
    check(inbox.take() == second, "…and the next one follows once the first is finished")
    reset()

    inbox.deliver(first)
    inbox.deliver(first)
    check(inbox.queued.count == 1,
          "a double-tap on ONE link is one intent while it WAITS")
    // 🚨 …AND WHILE IT IS OPEN, which is where the window used to end.
    _ = inbox.take()
    check(inbox.phase == .recoverable(first), "taking a link OPENS a transaction on it")
    inbox.deliver(first)
    check(inbox.queued.isEmpty,
          "🚨 a repeat of the link CURRENTLY BEING PROMPTED is refused — the dedupe window is "
          + "*queued or open*, not *queued*")
    inbox.markTerminal(.applied)
    inbox.deliver(first)
    check(inbox.queued.isEmpty,
          "…and still refused while the RESULT alert reports on it")
    inbox.finish()
    inbox.deliver(first)
    check(inbox.queued == [first],
          "🚨 …and the window CLOSES when the transaction ends: re-tapping the same link later "
          + "is a new intent, or that link would be un-importable for the rest of the session")
    reset()

    // 36. 🚨 THE IMPORTER'S @State DOES NOT OUTLIVE ITS IDENTITY AND THE INBOX
    //     DOES, so a transaction can be ABANDONED mid-flight — in this app by the
    //     very thing the importer was split out to survive, the NavigationView
    //     host re-rendering. The two phases must end DIFFERENTLY, and a flag
    //     cannot tell them apart: that is why this is a phase.
    //     *(User-caught; the previous round's comment called this "guarded" and
    //     nothing on that path called finish().)*
    inbox.deliver(first)
    _ = inbox.take()
    inbox.recoverIfAbandoned()          // the view vanished while CONFIRMING
    check(inbox.phase == .idle && inbox.queued == [first],
          "🚨 an unanswered prompt goes BACK to the queue — the user never saw an outcome, so "
          + "they must still get to answer it")
    check(inbox.take() == first, "…and the next importer is handed the same link")
    reset()

    inbox.deliver(second)
    inbox.deliver(first)
    _ = inbox.take()                    // opens on `second`
    inbox.recoverIfAbandoned()
    check(inbox.queued == [second, first],
          "…and it goes back at the FRONT, keeping its place ahead of what arrived behind it")
    reset()

    inbox.deliver(first)
    _ = inbox.take()
    inbox.markTerminal(.applied)        // the user tapped Import
    inbox.recoverIfAbandoned()          // …and THEN the view vanished
    check(inbox.phase == .idle && inbox.queued.isEmpty,
          "🚨🚨 a link that was already APPLIED is DROPPED, not re-offered — re-offering it "
          + "imports the same deployment a second time, and a flag that only says *in flight* "
          + "cannot tell the two apart")
    reset()

    // 🚨 THE TWO CASES THE PHASE WAS REFRAMED FOR. Neither is about
    // irreversibility — both are about whether the user has SEEN the outcome,
    // and the first cut got them wrong in opposite directions. *(User-caught.)*
    // ⚖️ WORDED FOR WHAT THIS ACTUALLY DRIVES. The inbox cannot tell an unreadable
    // link from an unanswered one — both are simply `recoverable` — so the claim
    // here is the inbox-level one, and what makes an unread COMPLAINT recoverable
    // is the importer not ending the transaction when it composes the message.
    // That is the scan above, not this fixture. *(Caught while writing it: the
    // first wording said "an UNREADABLE link", which is more than it covers —
    // the same trap as the three collected in feedback_tests_must_be_seen_to_fail.)*
    inbox.deliver(first)
    _ = inbox.take()
    inbox.recoverIfAbandoned()
    check(inbox.queued == [first],
          "a transaction still `recoverable` when its view died is offered again, whatever put "
          + "it in that phase")
    _ = inbox.take()
    inbox.markTerminal(.reported)       // now they have read it
    inbox.recoverIfAbandoned()
    check(inbox.queued.isEmpty,
          "…and once the complaint HAS been read it is dropped, not repeated")
    reset()

    inbox.deliver(first)
    _ = inbox.take()
    inbox.markTerminal(.declined)       // Cancel, in the button's own handler
    inbox.recoverIfAbandoned()
    check(inbox.queued.isEmpty,
          "🚨 a DECLINED link does not come back as a fresh prompt — Cancel ends it where it is "
          + "pressed, not in a dismissal hook the dying view never runs")
    reset()

    inbox.deliver(first)
    _ = inbox.take()
    inbox.markTerminal(.applied)
    inbox.markTerminal(.reported)       // the OK that closes the receipt
    check(inbox.phase == .terminal(first, .applied),
          "🚨 the FIRST reason wins — otherwise the button that merely closes a receipt would "
          + "relabel an import as a complaint, and the log would name the wrong cause")
    reset()

    // ⚖️ This one has NO sabotage of its own, and that is worth saying rather
    // than leaving to be assumed: every plausible way to break recovery (a
    // `default:` that re-queues `openURL` unconditionally, for instance) leaves
    // the idle case a no-op anyway, so it reddens under P5's sabotage or not at
    // all. It stays as a boundary assertion, not as a validated guard.
    inbox.recoverIfAbandoned()
    check(inbox.phase == .idle && inbox.queued.isEmpty,
          "recovering when nothing was abandoned does nothing (boundary; no sabotage of its own)")

    for i in 0..<(ConnectionLinkInbox.capacity + 4) {
        inbox.deliver(URL(string: "vkturnproxy://import?data=\(i)")!)
    }
    check(inbox.queued.count == ConnectionLinkInbox.capacity,
          "the queue is BOUNDED — a published property that can grow without limit is a queue "
          + "nobody bounded")
    check(inbox.queued.first == URL(string: "vkturnproxy://import?data=0")!,
          "…and it is the NEWEST that is refused: what is already queued was asked for first")
    reset()
}

// ─────────────────────────────────────────────────────────────────────────────
print("The Live Activity names the session, not the selection")

// 37. 🚨 BOTH PUBLISHERS OF THE CARD'S NAME GO THROUGH THE ONE SHARED RULE.
//
//     The card is the worst surface for the session-vs-selection confusion,
//     because it outlives the app: "Connected to <a server that is not
//     running>" can sit on the Lock Screen for hours. Two places publish it —
//     TunnelManager.syncLiveActivity and LiveActivityController.pushNow — and
//     both used to read `ServerStore.activeServer` directly.
//
//     ⚖️ GUARDED IN THE CODE, NOT IN THE PROSE. A reviewer found the widget
//     contract and the sync doc still describing the OLD rule, which is the
//     `873a927` species — a comment that argues for the defect. The comments are
//     fixed, but a scan over them cannot be the guard: the corrected text names
//     `ServerStore.activeServer` as the thing it is NOT, so a prose scan would
//     redden on correct code. What a later change would actually break is the
//     ARGUMENT, so that is what this pins.
//
//     🚨 And it pins it as COUNT PLUS SOURCE rather than as an absence: banning
//     `serverName: ServerStore` leaves `let n = ServerStore…; serverName: n`
//     wide open — the instance-shaped hole this file now has five instances of.
do {
    func bodyOf(_ src: String, _ decl: String) -> String? {
        guard let d = src.range(of: decl),
              let e = src.range(of: "\n    }", range: d.upperBound..<src.endIndex) else { return nil }
        return String(src[d.upperBound..<e.lowerBound])
    }
    let tm = codeWithoutComments("VKTurnProxy/VKTurnProxy/TunnelManager.swift")
    let lac = codeWithoutComments("VKTurnProxy/VKTurnProxy/LiveActivityController.swift")

    for (who, src, decl, expected) in [
        ("TunnelManager.syncLiveActivity", tm, "private func syncLiveActivity() {", "serverName: serverCaption.cardName"),
        ("LiveActivityController.pushNow", lac, "private func pushNow() {", "serverName: tunnel.serverCaption.cardName"),
    ] {
        guard let body = bodyOf(src, decl) else {
            check(false, "could not find \(who) — the check below would be vacuous")
            continue
        }
        check(body.components(separatedBy: "serverName:").count - 1 == 1 && body.contains(expected),
              "🚨 \(who) names the card from the shared caption and from nothing else — the "
              + "selection reaching this argument is a sentence about a session that is not "
              + "running, on a surface that outlives the app")
    }

    // …and the caption itself still refuses to fall back when the session is
    // unknown. The fixtures in §34 cover the rule; this covers the ONE call that
    // feeds it, because a caller passing `selected` as `session` would satisfy
    // every fixture while making the distinction vanish.
    guard let caption = bodyOf(tm, "var serverCaption: ServerCaption {") else {
        check(false, "could not find serverCaption — the check below would be vacuous")
        exit(1)
    }
    check(caption.contains("session: sessionServer") && caption.contains("selected: NamedServer("),
          "🚨 …and the caption is built with the SESSION in the session slot — passing the "
          + "selection there satisfies every fixture and erases the distinction entirely")
}

// ─────────────────────────────────────────────────────────────────────────────
print("DIRECT mode in Shortcuts (GitHub #78)")

// 38. 🚨 ONLY A CONFIRMATION IS SUCCESS.
//
//     Three of the five outcomes leave `directModeError` unset — the early exits
//     take it — so an intent that reported failure by looking for a published
//     error would answer "done" to an automation that changed nothing.
do {
    check(DirectOutcome.confirmed.automationFailure == nil,
          "a confirmed switch is the only success")
    for (outcome, what) in [(DirectOutcome.notConnected, "not connected"),
                            (.noManager, "no VPN profile loaded"),
                            (.busy, "already in flight"),
                            (.failed("the profile could not be saved"), "a failed save"),
                            (.unconfirmed("no answer from the tunnel"), "an unconfirmed switch")] {
        check((outcome.automationFailure ?? "").isEmpty == false,
              "🚨 \(what) fails the automation, with something to read")
    }
    check(DirectOutcome.failed("saving was refused").automationFailure == "saving was refused"
          && DirectOutcome.unconfirmed("no answer").automationFailure == "no answer",
          "…and the reason travels through rather than being replaced by a generic one")
    // 🚨 THESE TWO ARE NOT THE SAME SITUATION. `init` only starts an unawaited
    // load, so a background-launched intent can find no manager while the tunnel
    // is up — and answering "not connected" there is a lie about a live tunnel.
    // 🚨 …and the difference is not only what they SAY. With no manager the
    // tunnel's state is unknown, and publishing the initial `.disconnected` ends
    // a live card irreversibly from the background.
    check(DirectOutcome.noManager.tunnelStateIsKnown == false
          && [DirectOutcome.confirmed, .notConnected, .busy,
              .failed("x"), .unconfirmed("y")].allSatisfy(\.tunnelStateIsKnown),
          "🚨 only .noManager leaves the tunnel's state unknown — every other outcome has read "
          + "the profile, so refusing to publish on those would hide real changes")
    check(DirectOutcome.noManager.automationFailure != DirectOutcome.notConnected.automationFailure,
          "🚨 no profile loaded and not connected say DIFFERENT things — they were collapsed "
          + "into one answer, which told an automation the live tunnel was down")
}

// 39. 🚨 THE INTENT'S THREE STRUCTURAL DECISIONS, none of which shows up in a run.
do {
    let rs = codeWithoutComments("VKTurnProxy/VKTurnProxy/RoutingShortcuts.swift")
    check(rs.contains("struct SetDirectRoutingIntent: AppIntent") && !rs.contains("LiveActivityIntent"),
          "🚨 it is an AppIntent, NOT a LiveActivityIntent — that one forwards to a handler the "
          + "app installs at launch, which is a silent no-op when an automation fires while the "
          + "app is not running")
    check(rs.contains("static var openAppWhenRun: Bool = false"),
          "🚨 …and it does not open the app: an automation fires while the user is opening "
          + "something else")
    // 🚨 AND IT AWAITS STRAIGHT THROUGH. An earlier version boxed the await at
    // 12 s and let the work run on, which has it backwards: with no scene the
    // process lives exactly as long as perform() has not returned, so an early
    // return is what abandons the leak repair — a reconnect that outlasts any
    // box worth putting on a Shortcut. The form that closes the class is having
    // no concurrency machinery here at all.
    check(!rs.contains("withTaskGroup") && !rs.contains("Task.sleep") && !rs.contains("Task {"),
          "🚨 …and nothing races or boxes the call: with openAppWhenRun false the process is "
          + "alive only while perform() runs, so returning early is what kills the leak repair")
    check(inOrder(rs, ["ensureManagerLoaded()", "setDirectMode("]),
          "🚨 …and it waits for the VPN manager BEFORE asking — init only kicks off an unawaited "
          + "load, and a background-launched intent asks first and would be told, wrongly, that "
          + "the tunnel is not connected")
    check(rs.contains("from: .shortcut"),
          "the change is attributed to Shortcuts in the log, like every other call site")
    // 🚨 The default authenticationPolicy is .alwaysAllowed — Apple defines it as
    // running on a LOCKED device. Turning the VPN's protection off is not a
    // decision to inherit from a default.
    check(rs.contains("static var authenticationPolicy: IntentAuthenticationPolicy = .requiresAuthentication"),
          "🚨 …and it does not run from a locked device: the policy is stated, not defaulted")
    // 🚨 Same suspension the Live Activity's button has: perform() returns, the
    // process goes away, and an unawaited card push never lands.
    check(inOrder(rs, ["Self.apply(direct)",
                       "outcome.tunnelStateIsKnown",
                       "await LiveActivityController.shared.refreshNowAndWait()"]),
          "🚨 …and it AWAITS the card refresh after the change and ONLY when the tunnel's state "
          + "is known — refreshDirectMode calls the unawaited push, and publishing an unknown "
          + "state ENDS the card, which cannot be undone from the background")

    let tm = codeWithoutComments("VKTurnProxy/VKTurnProxy/TunnelManager.swift")
    // Counted, not spelled: the invariant is that NOBODY reaches loadManager()
    // except the single-flight wrapper, so a new caller anywhere reddens. Two
    // occurrences = its own declaration plus that one call.
    check(tm.contains("if let inFlight = managerLoad {")
          && tm.components(separatedBy: "loadManager()").count - 1 == 2,
          "🚨 …and the manager load is SINGLE-FLIGHT, joined rather than restarted, with "
          + "ensureManagerLoaded its ONLY caller: the first repair of the race started a second "
          + "concurrent loadAllFromPreferences instead of awaiting the one already running")
}

// ─────────────────────────────────────────────────────────────────────────────
print("Get Connection Status")

// 40. WHAT AN AUTOMATION IS TOLD ABOUT THE TUNNEL.
do {
    check(ConnectionReport.text(for: .connected) == "Connected"
          && ConnectionReport.text(for: .disconnected) == "Disconnected",
          "the two states the action promises")
    check(ConnectionReport.text(for: .reasserting) == ConnectionReport.connected,
          "⚖️ reasserting is CONNECTED — the session is up and re-establishing a path, and "
          + "calling that disconnected would have an automation tear down a tunnel that is fine")
    check(ConnectionReport.text(for: .connecting) == ConnectionReport.disconnected
          && ConnectionReport.text(for: .disconnecting) == ConnectionReport.disconnected
          && ConnectionReport.text(for: .invalid) == ConnectionReport.disconnected,
          "🚨 …and nothing else is: the answer is about a SESSION existing, and connecting has "
          + "none yet while disconnecting is losing one")

    let rs = codeWithoutComments("VKTurnProxy/VKTurnProxy/RoutingShortcuts.swift")
    guard let d = rs.range(of: "struct GetConnectionStatusIntent"),
          let e = rs.range(of: "\n}", range: d.upperBound..<rs.endIndex) else {
        check(false, "could not isolate GetConnectionStatusIntent — the checks below would be vacuous")
        exit(1)
    }
    let body = String(rs[d.upperBound..<e.lowerBound])
    // 🚨 COUNT PLUS ORDER. Order alone is satisfied by a SECOND read after the
    // load, which is exactly what the sabotage for this check did — the lesson
    // from two days ago, repeated in the check written to carry it.
    check(body.components(separatedBy: "liveStatus").count - 1 == 1
          && inOrder(body, ["ensureManagerLoaded()", "liveStatus"]),
          "🚨 it reads the status ONCE, and after waiting for the manager — init only starts an "
          + "unawaited load, and a background-launched intent would report a LIVE tunnel as "
          + "Disconnected")
    // 🚨 …AND FROM THE CONNECTION, NOT THE MIRROR. `@Published status` is written
    // at attach and then only by NEVPNStatusDidChange, which a suspended process
    // never receives — a warm launch would answer with a status from hours ago,
    // and ensureManagerLoaded cannot help because the manager is already there.
    check(!body.contains("TunnelManager.shared.status"),
          "🚨 …and never from the published mirror, which a suspended app stops being told about")
    check(inOrder(body, ["guard let status", "throw"]),
          "🚨 …and no profile THROWS rather than answering Disconnected, which would be a guess "
          + "dressed as a fact")
    check(body.contains("static var openAppWhenRun: Bool = false")
          && body.contains("IntentAuthenticationPolicy = .alwaysAllowed"),
          "…and both policies are stated rather than inherited")
    // 🚨 A DIALOG THE RETURN TYPE DOES NOT ADVERTISE IS NEVER SHOWN.
    // `.result(value:dialog:)` compiles against a plain `ReturnsValue`, and the
    // action then runs, returns its value and displays NOTHING — in every state,
    // with no warning. The error path still shows, which is what made it look
    // like the intent was not running at all. *(User-caught on device.)*
    check(!body.contains("dialog:") || body.contains("ProvidesDialog"),
          "🚨 …and an intent that passes a dialog DECLARES ProvidesDialog in its return type, or "
          + "the dialog is silently dropped")

    // 🚨 EVERY intent is surfaced. `AppShortcutsProvider` is what fills the app's
    // page under Shortcuts › Library › Apps — an intent missing from it is
    // invisible THERE while still turning up in the action search, which is how
    // Get Connection Status shipped. Derived from the declarations, so a new
    // intent that nobody surfaces reddens without anyone editing this check.
    let declared = rs.components(separatedBy: "struct ").dropFirst().compactMap { part -> String? in
        guard let colon = part.firstIndex(of: ":") else { return nil }
        let name = String(part[part.startIndex..<colon])
        return name.hasSuffix("Intent") ? name : nil
    }
    check(declared.count >= 2, "found \(declared.count) intents — the sweep below would be thin")
    guard let ps = rs.range(of: "struct RoutingAppShortcuts") else {
        check(false, "could not find the AppShortcutsProvider")
        exit(1)
    }
    let provider = String(rs[ps.upperBound...])
    for name in declared {
        check(provider.contains("intent: \(name)("),
              "🚨 \(name) has an AppShortcut entry — without one it is missing from the app's "
              + "page in the Shortcuts library, however findable it is in the action search")
    }
}

print("The relay-refusal breaker's stats — two optional keys, one box that appears only on a 486")

// 🚨 THE 486 COUNTER AND THE MINT PAUSE REACH THE APP (build 389, the relay-
//    refusal breaker in pkg/proxy/quotabreaker.go). The two keys are OPTIONAL
//    in TunnelStats — the synthesized decoder throws on a missing required
//    key, and the simulator mock / an older extension emit stats without
//    them — and the main screen shows a box only once a 486 has been seen:
//    a healthy session never has one, so the Conns/Reconnects row keeps its
//    two boxes.
do {
    let tm = codeWithoutComments("VKTurnProxy/VKTurnProxy/TunnelManager.swift")
    check(tm.contains("var credPoolQuotaRefusals: Int64?") && tm.contains("var credPoolMintPausedSec: Int32?"),
          "🚨 TunnelStats declares credPoolQuotaRefusals / credPoolMintPausedSec as OPTIONALS — a required key breaks decoding of a stats JSON without it")
    check(tm.contains("case credPoolQuotaRefusals = \"cred_pool_quota_refusals\"") && tm.contains("case credPoolMintPausedSec = \"cred_pool_mint_paused_sec\""),
          "TunnelStats maps the two keys the Go Stats emit (cred_pool_quota_refusals, cred_pool_mint_paused_sec)")
    let cv = codeWithoutComments("VKTurnProxy/VKTurnProxy/ContentView.swift")
    if let box = cv.range(of: "StatBox(title: \"486\"") {
        let before = String(cv[..<box.lowerBound].suffix(200))
        check(before.contains("if let refusals = live.stats.credPoolQuotaRefusals, refusals > 0 {"),
              "🚨 the 486 box must be conditional on a non-zero count — shown always, it is a third box on every healthy session")
        let after = String(cv[box.lowerBound...].prefix(400))
        check(after.contains("credPoolMintPausedSec") && after.contains("mint paused"),
              "the 486 box's sub line names the mint pause while it is in force")
    } else {
        check(false, "could not find the 486 StatBox in ContentView")
    }
}

print("The tunnel backend — every handle-bound bridge call goes through one enum")

// 🚨 TWO HANDLE SPACES, ONE NUMBER. Since stage 5 (csqtt, variant B) the Go
//    bridge has two registries — wg* and csqtt* — and a handle is a plain
//    Int32 in either. A csqtt handle passed to a wg* export finds nothing (or,
//    worse, a WireGuard tunnel with the same number). The rule that keeps
//    them apart is structural: the provider holds a `TunnelBackend`, whose
//    case carries the kind, and NO handle-bound export is called anywhere else.
//    A source scan is the only guard that can see a direct call creeping back.
do {
    let provider = codeWithoutComments("VKTurnProxy/PacketTunnel/PacketTunnelProvider.swift")
    let backend = codeWithoutComments("VKTurnProxy/PacketTunnel/TunnelBackend.swift")
    // Every export that takes a tunnel handle, both families. Process-global
    // exports (wgSetLogFilePath, wgSetVKCookieAuth, wgSetUplinkPace,
    // wgGetAuthError, …) take no handle and are deliberately NOT listed.
    let handleBound = [
        "wgStartVKBootstrap", "wgWaitBootstrapReady", "wgAttachWireGuard", "wgTurnOff",
        "wgPathChanged", "wgPathUp", "wgPathInTransition", "wgWakeHealthCheck", "wgLogPathSnapshot",
        "wgGetStats", "wgGetTURNServerIP", "wgWaitWrapAProvision", "wgSolveCaptcha",
        "wgRefreshCaptchaURL", "wgPause", "wgResume",
        "csqttStart", "csqttWaitReady", "csqttProvision", "csqttAttach", "csqttTurnOff",
        "csqttPathChanged", "csqttPathInTransition", "csqttWakeHealthCheck",
        "csqttLogPathSnapshot", "csqttGetStats", "csqttGetRelayIP", "csqttGetError",
    ]
    for name in handleBound {
        check(!provider.contains(name + "("),
              "🚨 PacketTunnelProvider calls \(name)( directly — a handle-bound export must go "
              + "through TunnelBackend, whose case says which registry the number belongs to")
    }
    // Not vacuous: the provider does hold a backend and route through it, and
    // the enum does reach both families.
    check(provider.contains("private var backend: TunnelBackend?") && provider.contains("backend.attach(")
          && provider.contains("backend.turnOff()") && provider.contains("backend.waitReady("),
          "the provider holds a TunnelBackend and starts/attaches/stops through it — else the scan above proves nothing")
    check(!provider.contains("tunnelHandle"),
          "🚨 a bare `tunnelHandle` is back in the provider — the number without its kind")
    // 🚨 THE BACKEND IS READ FROM SEVERAL QUEUES (start, stop, wake, the path
    //    monitor, app messages): its storage sits behind a lock, reached only
    //    through the computed property — a plain stored property is the same
    //    data race one layer above the Go one build 364 fixed.
    check(provider.contains("private let backendLock = NSLock()") && provider.contains("private var _backend: TunnelBackend?"),
          "🚨 the provider's backend must be a locked computed property over _backend")
    let backendStores = provider.components(separatedBy: "_backend").count - 1
    check(backendStores == 5,
          "🚨 _backend is touched outside the property and clearBackend (\(backendStores) mentions, want the declaration + get + set + clearBackend's compare and clear)")
    // 🚨 A failure branch clears ONLY the backend it owns (check-and-set under
    //    the lock): a blind `self.backend = nil` after a stop would clear a
    //    backend a later start installed.
    check(!provider.contains("self.backend = nil") && provider.contains("private func clearBackend(_ owned: TunnelBackend)"),
          "🚨 a blind `self.backend = nil` is back — every clear goes through clearBackend(owned)")
    // 🚨 THE PATH-UP HOOK FIRES ONLY ON A SATISFIED REAL INTERFACE, right after
    //    pathChanged. On an unsatisfied event there is no path to rebuild the
    //    sessions on; on iface=other the transition branch runs instead. Without
    //    the hook the post-switch hole (150 s of half the downlink onto dead
    //    allocations) is back.
    if let pc = provider.range(of: "backend.pathChanged()") {
        let window = String(provider[pc.upperBound...].prefix(400))
        check(window.contains("if path.status == .satisfied {") && window.contains("backend.pathUp()"),
              "🚨 backend.pathUp() must follow backend.pathChanged() under `path.status == .satisfied`")
    } else {
        check(false, "could not find backend.pathChanged() in the provider")
    }
    check(backend.contains("wgPathUp("), "TunnelBackend reaches wgPathUp")
    // 🚨 THE PATH-IDENTITY GATE IS SEEDED BEFORE THE BACKEND EXISTS. The start's
    //    own path report arrives while `backend` is nil (the backend is built
    //    later in startTunnel); until 2026-09-11 the essential identity was
    //    recorded only on a forwarded event, so the FIRST event after the
    //    backend appeared — a dns flag flip after a wake, same wifi, same ssid
    //    (vpn 2026-09-11 17:29:00) — compared against nil and went to the bridge:
    //    50 csqtt workers restarted, 5 slots marked for 10m30s. The identity is
    //    computed once, before the backend lookup, and stored on the nil branch.
    if let seed = provider.range(of: "[PathMonitor] no backend yet — path identity seeded (") {
        let before = String(provider[..<seed.lowerBound])
        let essentialDecl = before.range(of: "let essential = self.pathEssentialIdentity(path)", options: .backwards)
        let backendRead = before.range(of: "let backendNow = self.backend", options: .backwards)
        let seedStore = before.range(of: "self.lastPathEssentialIdentity = essential", options: .backwards)
        check(essentialDecl != nil && backendRead != nil && seedStore != nil
              && essentialDecl!.lowerBound < backendRead!.lowerBound
              && backendRead!.lowerBound < seedStore!.lowerBound,
              "🚨 the path identity is computed, then the backend read once, then the identity stored on the nil-backend branch")
        let after = String(provider[seed.upperBound...].prefix(1200))
        check(after.contains("if let backend = backendNow {") && after.contains("if essential == self.lastPathEssentialIdentity {"),
              "🚨 the forwarded path uses the SAME backend read and the SAME essential value the seed used")
        check(provider.components(separatedBy: "self.lastPathEssentialIdentity = essential").count - 1 == 2,
              "🚨 exactly two stores of the path identity: the seed (backend nil) and the gate (event forwarded)")
    } else {
        check(false, "could not find the path-identity seed log line in the provider")
    }
    for name in ["wgWaitBootstrapReady", "csqttWaitReady", "wgAttachWireGuard", "csqttAttach",
                 "wgTurnOff", "csqttTurnOff", "wgGetStats", "csqttGetStats",
                 "wgPathChanged", "csqttPathChanged", "wgWakeHealthCheck", "csqttWakeHealthCheck"] {
        check(backend.contains(name + "("), "TunnelBackend reaches \(name) — both families, one enum")
    }
    // 🚨 THE csqtt PASSWORD MUST NOT REACH THE LOG. The provider logs the whole
    //    proxy config at start; that line is what users send us. The redaction
    //    has to sit on that very line, not exist somewhere.
    check(provider.contains("proxyConfig=\\(ProxyConfigRedaction.redacted(proxyConfigJSON))"),
          "🚨 the proxy-config log line is not redacted — csqtt_password would land in vpn.log")
    check(!provider.contains("proxyConfig=\\(proxyConfigJSON)"),
          "🚨 the raw proxy-config log line is back")
    // 🚨 And the masking is STRUCTURAL: the provider names no secret key and
    //    edits no text. Build 355's regex over the serialized JSON stopped at
    //    the \" of a password containing a quote and logged the rest of it.
    check(!provider.contains("csqtt_password") && !provider.contains("replacingOccurrences"),
          "🚨 the provider names a secret key or edits the config text itself — the key list and the "
          + "masking live in ProxyConfigRedaction (parsed JSON, masked by key)")

    // 🚨 "THE TUN MOVED" IS DECIDED BY THE utun's NAME, NOT BY A DESCRIPTOR
    //    NUMBER. The bridge dup(2)s the descriptor it is handed, and a dup is
    //    the same utun under another number; on 2026-09-06 the csqtt attach
    //    dup'd fd 6 to fd 5, the lowest-fd scan answered 5, and a healthy DIRECT
    //    switch was reported as a moved descriptor and the tunnel torn down.
    if let apply = provider.range(of: "private func performDirectApply(") {
        let body = String(provider[apply.upperBound...].prefix(4000))
        check(body.contains("attachedTunName") && body.contains("utunDescriptors()"),
              "🚨 performDirectApply must compare the utun NAME over every utun descriptor")
        check(!body.contains("fdAfter != self.attachedTunFd"),
              "🚨 the descriptor-NUMBER comparison is back in performDirectApply — a dup of the "
              + "attached fd below its number reads as a move")
    } else {
        check(false, "could not find performDirectApply — the name check would be vacuous")
    }
    check(provider.contains("self.attachedTunName = self.utunName(of: tunFd)"),
          "the attach records the utun's name, or the check above compares against \"\"")

    // 🚨 stopTunnel stops BOTH watchdogs. The csqtt one polls csqttGetError on a
    //    5 s timer; left running past turnOff it asks a dead handle for the
    //    life of the appex — harmless in outcome ("" on an unknown handle), a
    //    leak in fact.
    if let stop = provider.range(of: "override func stopTunnel(") {
        let body = String(provider[stop.upperBound...].prefix(600))
        check(body.contains("stopAuthErrorWatchdog()") && body.contains("stopCsqttWatchdog()"),
              "🚨 stopTunnel must stop the cookie watchdog AND the csqtt watchdog")
    } else {
        check(false, "could not find stopTunnel")
    }

    // 🚨 AN EMPTY csqtt DEVICE ID FALLS BACK TO A PERSISTENT ONE, NEVER A
    //    ONE-SHOT UUID. The server binds the password to the first device id
    //    that connects; a fresh UUID per connect works once and is then
    //    DENIED:device_mismatch for ever. WRAP-A's wrapADeviceID() is the model.
    let tunnelManager = codeWithoutComments("VKTurnProxy/VKTurnProxy/TunnelManager.swift")
    check(tunnelManager.contains("dict[\"csqtt_device_id\"] = devID.isEmpty ? csqttFallbackDeviceID() : devID"),
          "🚨 csqtt_device_id must fall back to csqttFallbackDeviceID(), the per-install persistent one")
    check(!tunnelManager.contains("csqtt_device_id\"] = devID.isEmpty ? UUID()"),
          "🚨 a one-shot UUID is back as the csqtt device id fallback")
    check(tunnelManager.contains("suite?.string(forKey: \"csqttDeviceID\")") && tunnelManager.contains("suite?.set(id, forKey: \"csqttDeviceID\")"),
          "the fallback reads and writes the App Group key — or it is not persistent")

    // 🚨 …AND THE FALLBACK IS NOT WHAT THE USER MEETS: an empty csqtt Device ID
    //    BLOCKS Connect, because the id that goes out must be the one on screen
    //    (the user has to match the server's). 2026-09-06: a cleared field
    //    connected with an invisible UUID and was denied with nothing to fix.
    let contentView = codeWithoutComments("VKTurnProxy/VKTurnProxy/ContentView.swift")
    if let gate = contentView.range(of: "private var configValidationError: String? {") {
        let body = String(contentView[gate.upperBound...].prefix(1500))
        check(body.contains("ConfigValidation.csqttPassword(") && body.contains("ConfigValidation.csqttDeviceID("),
              "🚨 the Connect gate must require BOTH the csqtt password and the Device ID")
    } else {
        check(false, "could not find configValidationError")
    }
    // 🚨 THE csqtt CONNECT FORM IS RECOGNISED BY `csqtt://connect?`, WITH THE
    //    `?`: a legacy `csqtt://<password>@<host>:<port>` link whose password
    //    starts with "connect" also starts with "csqtt://connect" and was
    //    parsed as the query form (§60 audit item 10). Scan-only: the parser
    //    lives in BackupManager, which the harness cannot compile. On the RAW
    //    source: codeWithoutComments cuts a line at its first `//`, which the
    //    `csqtt://` literal itself contains.
    let backup = source("VKTurnProxy/VKTurnProxy/BackupManager.swift")
    check(backup.contains("hasPrefix(\"csqtt://connect?\")") && !backup.contains("hasPrefix(\"csqtt://connect\")"),
          "the csqtt connect form is told from the legacy form by `csqtt://connect?`, never by the bare `csqtt://connect`")

    // ── wdtt:// and csqtt:// `#fragment` = the server's name (GitHub #81), and
    //    the freeturn:// `wg` field (GitHub #86, their commit 9da2c8e) — build 382.
    //    The two helpers are Foundation-only and RUN here; the parsers that call
    //    them live in BackupManager (scan-only, see above). Reviewed by three
    //    agents before landing; every fixture below is a case one of them raised.
    do {
        let (body, frag) = ConnectionLinkFragment.split("wdtt://203.0.113.16:443:51820:0:pw:AbC#🇩🇪 Germany-1")
        check(body == "wdtt://203.0.113.16:443:51820:0:pw:AbC" && frag == "🇩🇪 Germany-1",
              "the fragment is cut at the FIRST '#'; everything after it is the name")
        check(ConnectionLinkFragment.split("no-fragment").1 == nil, "no '#' → no fragment")
        check(ConnectionLinkFragment.split("a#b#c").1 == "b#c", "a '#' inside the name is kept")
        check(ConnectionLinkFragment.serverName(from: "%F0%9F%87%A9%F0%9F%87%AA%20Germany-1") == "🇩🇪 Germany-1",
              "a TAPPED link's fragment arrives percent-encoded and is decoded")
        check(ConnectionLinkFragment.serverName(from: "🇩🇪 Германия-1") == "🇩🇪 Германия-1",
              "a PASTED fragment is taken as typed")
        check(ConnectionLinkFragment.serverName(from: "100% VPN") == "100% VPN",
              "a '%' that is not an escape stays literal")
        check(ConnectionLinkFragment.serverName(from: "  Home\r\nlab\u{7f} ") == "Homelab",
              "control characters are removed and the ends trimmed — a name is persisted and logged")
        check(ConnectionLinkFragment.serverName(from: "Home\u{2028}lab\u{202E}x\u{85}y") == "Homelabxy",
              "🚨 line/paragraph separators, bidi overrides and C1 controls are removed — a name reads on one line, forwards")
        check(ConnectionLinkFragment.serverName(from: "🏳️‍🌈 pride") == "🏳️‍🌈 pride",
              "the zero-width joiner is kept — a composite emoji stays one glyph")
        check(ConnectionLinkFragment.serverName(from: "") == nil && ConnectionLinkFragment.serverName(from: "   ") == nil
              && ConnectionLinkFragment.serverName(from: nil) == nil,
              "an empty fragment names nothing — ServerStore assigns ServerN as before")
        check(ConnectionLinkFragment.serverName(from: String(repeating: "x", count: 100))?.count == ConnectionLinkFragment.maxLength,
              "a name is cut at maxLength characters")
        check(ConnectionLinkFragment.clean("50%25 off") == "50%25 off", "clean() never percent-decodes — the rule for a JSON name")

        let priv = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
        let priv2 = "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ="
        let pub = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
        let psk = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="
        let hpk = "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk="
        // free-turn's relay.conf template at 9da2c8e (scripts/install.sh, the
        // `relay_conf` heredoc) VERBATIM — spacing, key order, every key — with
        // values as its default install generates them: Jc 4…6, Jmin 10, Jmax
        // 50, S1–S3 random ≥ 15, S4 = 12, H1–H4 = 1…4, HPK = 32 random bytes,
        // Endpoint = WG_ENDPOINT (127.0.0.1:9000). Compare against upstream
        // here when their template moves.
        let ftConf = """
        [Interface]
        Address = 10.13.13.2/32
        DNS = 1.1.1.1, 1.0.0.1
        PrivateKey = \(priv)
        Jc = 5
        Jmin = 10
        Jmax = 50
        S1 = 37
        S2 = 71
        S3 = 22
        S4 = 12
        H1 = 1
        H2 = 2
        H3 = 3
        H4 = 4
        HeaderProtectionKey = \(hpk)
        ContentPaddingAddition = 10
        RekeyAfterTime = 110
        RekeyTimeout = 5
        RejectAfterTime = 160
        KeepaliveTimeout = 10
        MaxHandshakeAttempts = 15
        RandomTrailers = on
        DisableCookies = on

        [Peer]
        PublicKey = \(pub)
        AllowedIPs = 0.0.0.0/0, ::/0
        Endpoint = 127.0.0.1:9000
        PersistentKeepalive = 25
        """
        if let c = WireGuardConfText.parse(ftConf) {
            check(c.privateKey == priv && c.peerPublicKey == pub && c.presharedKey == nil,
                  "free-turn's relay.conf: the key pair is taken, there is no PSK")
            check(c.tunnelAddress == "10.13.13.2/32", "the Address entry is the tunnel address")
            check(c.dnsServers == "1.1.1.1,1.0.0.1", "DNS is comma-joined without spaces — dnsServers' own form")
            check(c.awgKeys.count == 20 && c.awgKeys.first == "Jc" && c.awgKeys.contains("HeaderProtectionKey")
                  && c.awgKeys.contains("DisableCookies"),
                  "every AmneziaWG key of the template (20) is reported, in its own spelling")
            check(c.awgWireChanging == ["S1", "S2", "S3", "S4", "HeaderProtectionKey", "RandomTrailers"],
                  "🚨 the WIRE-changing subset is S1–S4 ≠ 0, HeaderProtectionKey and RandomTrailers on; H1–H4 at 1…4 and Jc/Jmin/Jmax are not")
        } else {
            check(false, "free-turn's relay.conf template parses")
        }
        let plain = "\u{FEFF}[Interface]\r\nprivatekey = \(priv2)\r\nPrivateKey = \(priv) # the one that counts\r\naddress = fd00::2/128, 192.168.102.3\r\nDNS = 1.1.1.1 # cloudflare\r\n; a comment\r\n[Peer] # main\r\nPublicKey=\(pub)\r\n[Peer]\r\nPublicKey = \(hpk)\r\nPresharedKey = \(psk)\r\n"
        if let c = WireGuardConfText.parse(plain) {
            check(c.awgKeys.isEmpty && c.awgWireChanging.isEmpty, "a plain WireGuard conf reports no AmneziaWG keys")
            check(c.privateKey == priv, "🚨 a repeated PrivateKey: the LAST wins, as wg(8) does")
            check(c.peerPublicKey == pub && c.presharedKey == nil,
                  "🚨 only the FIRST [Peer] counts — the second peer's PresharedKey is not attached to the first peer's key")
            check(c.tunnelAddress == "192.168.102.3/32", "an IPv6 entry FIRST is skipped; an IPv4 without a prefix gets /32")
            check(c.dnsServers == "1.1.1.1", "🚨 a `#` starts a comment anywhere on the line (wg's rule) — the comment is not part of the DNS")
        } else {
            check(false, "a plain WireGuard conf with a BOM, CRLF, lower-case keys, inline comments and a commented section header parses")
        }
        let awgOff = "[Interface]\nPrivateKey = \(priv)\nJc = 4\nS1 = 0\nS2 = 0\nH1 = 5\nRandomTrailers = off\n[Peer]\nPublicKey = \(pub)\n"
        check(WireGuardConfText.parse(awgOff)?.awgWireChanging == ["H1"],
              "S = 0 and RandomTrailers = off are not wire-changing; H1 ≠ 1 is")
        check(WireGuardConfText.parse("[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = \(pub)\n") == nil,
              "no PrivateKey → nil (the link imports without WireGuard settings, as before the field existed)")
        check(WireGuardConfText.parse("[Interface]\nPrivateKey = \(priv)\n[Peer]\nPublicKey = notakey\n") == nil,
              "🚨 a PublicKey that is not 32 base64 bytes → nil, never a broken profile")
        check(WireGuardConfText.parse("[Interface]\nPrivateKey = \(priv)\n[Peer]\nPublicKey = \(pub)\nPresharedKey = short\n")?.presharedKey == nil,
              "a malformed PresharedKey is dropped, the pair is kept")
        check(WireGuardConfText.parse("[Interface]\nPrivateKey = \(priv)\nAddress = my.host.name, 300.1.1.1/32, 10.0.0.2/33\n[Peer]\nPublicKey = \(pub)\n")?.tunnelAddress == nil,
              "🚨 a hostname, an octet > 255 or a prefix > 32 is not a tunnel address — the profile keeps its default and the text says so")
        check(WireGuardConfText.parse("garbage") == nil && WireGuardConfText.parse("") == nil, "garbage → nil")
        // wg-quick's DNS rule (src/wg-quick/linux.bash): split on commas AND
        // whitespace; an address is a server, anything else a search domain.
        // A search domain or a space-joined pair handed to NEDNSSettings.servers
        // breaks its contract (user's review, 2026-09-12).
        let dnsMix = "[Interface]\nPrivateKey = \(priv)\nDNS = 10.13.13.1, corp.example\nDNS = 1.1.1.1 8.8.8.8 2606:4700:4700::1111 lab.local\n[Peer]\nPublicKey = \(pub)\n"
        if let c = WireGuardConfText.parse(dnsMix) {
            check(c.dnsServers == "10.13.13.1,1.1.1.1,8.8.8.8,2606:4700:4700::1111",
                  "🚨 DNS: only ADDRESSES become servers — commas and spaces both separate, IPv6 literals count")
            check(c.dnsSearchDomains == ["corp.example", "lab.local"],
                  "🚨 DNS: the non-address entries are search domains, reported separately")
        } else {
            check(false, "a conf with a mixed DNS line parses")
        }
        check(WireGuardConfText.parse("[Interface]\nPrivateKey = \(priv)\nDNS = corp.example\n[Peer]\nPublicKey = \(pub)\n")?.dnsServers == nil,
              "a DNS line with search domains only yields no servers (the device keeps its DNS)")
        let dnss = WireGuardConfText.splitDNS("1.1.1.1, 10.0.0.1 example.org host:53")
        check(dnss.servers == ["1.1.1.1", "10.0.0.1"] && dnss.search == ["example.org", "host:53"],
              "splitDNS is the one rule for a link's own `dnss` too — host:port is not an IPv6 literal")

        // The parsers (scan-only, RAW source: the literals contain `//`).
        let backup = source("VKTurnProxy/VKTurnProxy/BackupManager.swift")
        func parserBody(_ fn: String) -> String {
            guard let r = backup.range(of: "static func " + fn + "(") else { return "" }
            let rest = backup[r.upperBound...]
            if let end = rest.range(of: "\n    static func ") { return String(rest[..<end.lowerBound]) }
            return String(rest)
        }
        let wdtt = parserBody("parseWdttLink"), csqtt = parserBody("parseCsqttLink"), ft = parserBody("parseFreeturnLink")
        check(wdtt.contains("body.split(separator: \":\", maxSplits: 5, omittingEmptySubsequences: false)"),
              "🚨 wdtt://: the colon split stops after the fifth ':' — a ':' inside the name (\"DE: Berlin\") is kept")
        check(wdtt.contains("ConnectionLinkFragment.split(parts[5])"),
              "🚨 wdtt://: the '#' is looked for in the LAST field only — a '#' in the password field is not a name")
        check(wdtt.contains("serverName: ConnectionLinkFragment.serverName(from: fragment)"),
              "wdtt://: the fragment names the server")
        if let s = csqtt.range(of: "ConnectionLinkFragment.split(trimmed)"), let u = csqtt.range(of: "URLComponents(string: link)") {
            check(s.lowerBound < u.lowerBound,
                  "🚨 csqtt://connect?: the fragment is cut BEFORE URLComponents — a pasted name with a space or an emoji is not a valid URL")
        } else {
            check(false, "csqtt://connect?: the fragment split precedes URLComponents(string: link)")
        }
        check(csqtt.contains("ConnectionLinkFragment.split(String(body[body.index(after: at)...]))"),
              "🚨 csqtt:// legacy: the '#' is looked for after the LAST '@' — a '#' in the password survives")
        check(csqtt.components(separatedBy: "fragment = frag").count == 3,
              "🚨 csqtt://: BOTH forms keep the fragment they cut (`fragment = frag` twice) — cutting it and dropping it would parse fine and name nothing")
        check(csqtt.contains("settings.serverName = ConnectionLinkFragment.serverName(from: fragment)"),
              "csqtt://: the fragment names the server")
        check(ft.contains("WireGuardConfText.parse(text)") && ft.contains("obj[\"wg\"] as? String"),
              "freeturn://: the `wg` field goes through WireGuardConfText")
        check(ft.contains("if dnsServers == nil, let d = wg?.dnsServers { dnsServers = d }"),
              "freeturn://: the link's own `dnss` wins over the conf's DNS")
        check(ft.contains("privateKey: wg?.privateKey, peerPublicKey: wg?.peerPublicKey, presharedKey: wg?.presharedKey")
              && ft.contains("tunnelAddress: wg?.tunnelAddress"),
              "freeturn://: the key pair, the PSK and the tunnel address come from the conf (nil-preserve when there is none)")
        check(ft.contains("awgWireParametersIgnored: (wg?.awgWireChanging.isEmpty ?? true) ? nil : wg?.awgWireChanging")
              && ft.contains("wgConfUnreadable: wgUnreadable ? true : nil"),
              "🚨 freeturn://: the AmneziaWG note and the unreadable flag are PLUMBED into the settings — the text can only say what it is told")
        check(ft.contains("vkLink: \"\"") && !ft.contains("UserDefaults.standard.string(forKey: \"vkLink\")"),
              "🚨 freeturn://: vkLink is EMPTY (applyConnectionLink skips it) — not the device's current value passed back, so the text can tell 'not included' from 'included'")
        check(ft.contains("serverName = ConnectionLinkFragment.clean(n)"),
              "freeturn://: the JSON `name` goes through the same cleaning rule as a fragment")
        check(ft.contains("let (servers, search) = WireGuardConfText.splitDNS(dns)")
              && ft.contains("dnsSearch.append(contentsOf: wg?.dnsSearchDomains ?? [])")
              && ft.contains("dnsSearchDomainsIgnored: dnsSearch.isEmpty ? nil : dnsSearch"),
              "🚨 freeturn://: `dnss` goes through splitDNS (addresses only) and the search domains of both sources are plumbed to the text")
        check(backup.contains("static func applyConnectionLink(_ link: ConnectionLink) -> ServerProfile {"),
              "applyConnectionLink returns the server it created — the receipt names what actually landed")
        let prompt = codeWithoutComments("VKTurnProxy/VKTurnProxy/ConnectionLinkImport.swift")
        check(prompt.contains("let keys = s.privateKey != nil") && prompt.contains("let vk = !s.vkLink.isEmpty"),
              "🚨 the WRAP-S confirmation is composed from the LINK (keys present? call link present?), not from the mode")
        check(prompt.contains("WireGuard keys and the VK call link are NOT included — enter them manually.")
              && prompt.contains("WireGuard keys are NOT included — enter them manually.")
              && prompt.contains("The VK call link is NOT included — enter it manually.")
              && prompt.contains("The VK call link is global and will be updated."),
              "all four key/call-link combinations have their sentence")
        check(prompt.contains("if s.tunnelAddress != nil { from.append(\"tunnel address\") }")
              && prompt.contains("if s.dnsServers != nil { from.append(\"DNS\") }")
              && prompt.contains("has no IPv4 address"),
              "🚨 'tunnel address' and 'DNS' are claimed only when they were actually taken; a missing IPv4 address is said")
        check(prompt.contains("s.wgConfUnreadable == true") && prompt.contains("could not be read"),
              "a wg section with no usable key pair is reported as unreadable, not as 'not included'")
        check(prompt.contains("s.dnsSearchDomainsIgnored") && prompt.contains("search domains in the link"),
              "ignored DNS search domains are named in the confirmation")
        check(prompt.contains("s.awgWireParametersIgnored") && prompt.contains("AmneziaWG config") && prompt.contains("text += awg")
              && prompt.contains("$0.isLetter || $0.isNumber"),
              "🚨 an AmneziaWG conf's wire-changing parameters are named IN the confirmation text (appended, not just composed), through a letters-and-digits filter")
        check(prompt.contains("let created = BackupManager.applyConnectionLink(link)") && prompt.contains("Added \\\"\\(created.serverName)\\\""),
              "the receipt shows the name the server actually got")
    }
    let editView = codeWithoutComments("VKTurnProxy/VKTurnProxy/ServerEditView.swift")
    check(editView.contains("hint(ConfigValidation.csqttDeviceID(draft.csqttDeviceID, onEditScreen: true))"),
          "the edit screen shows the Device ID requirement under the field, in the edit screen's wording")
    // 🚨 THE MAIN SCREEN GENERATES NOTHING, so its wording must not say "open
    //    this screen again" (§60 audit item 11, 2026-09-08): it points to
    //    Settings. Pinned at both ends — the main screen's call does not ask
    //    for the edit screen's wording, and the default wording has no "this
    //    screen" in it.
    check(!contentView.contains("csqttDeviceID(s.csqttDeviceID, onEditScreen: true)"),
          "the main screen must not use the edit screen's Device ID wording")
    let configValidation = codeWithoutComments("VKTurnProxy/VKTurnProxy/ConfigValidation.swift")
    if let fn = configValidation.range(of: "static func csqttDeviceID(_ s: String, onEditScreen: Bool = false)") {
        let body = String(configValidation[fn.upperBound...].prefix(900))
        let editWording = body.range(of: "if onEditScreen {")
        let editEnd = editWording.flatMap { body.range(of: "}", range: $0.upperBound..<body.endIndex) }
        let mainWording = editEnd.map { String(body[$0.upperBound...].prefix(400)) } ?? ""
        check(editWording != nil && mainWording.contains("Settings") && !mainWording.contains("this screen"),
              "the main screen's Device ID wording points to Settings and never says \"this screen\"")
    } else {
        check(false, "could not find csqttDeviceID(_:onEditScreen:)")
    }
    check(editView.contains("if draft.useCsqtt && draft.csqttDeviceID.isEmpty {"),
          "the edit screen fills an empty csqtt Device ID with a visible one")
}

print("The provider's cross-queue state — the watchdog slots behind the lock, the path state on one queue, a stop during the start is no failure")

// 🚨 §65's LEFTOVERS (2026-09-07, closed in build 384). After the native
//    bridge's device went behind tunnelsMu and the provider's backend behind
//    backendLock, three things stayed bare in the provider: (a) the two
//    watchdog timer slots, written by the start, by the timer's own handler
//    and by stopTunnel — three contexts on one stored property; (b) the
//    path-monitor state, written on pathMonitorQueue on a non-wifi event but
//    on NEHotspotNetwork.fetchCurrent's OWN queue on a wifi one, and cleared
//    from stopTunnel's thread; (c) the bridge's -7 (stopped during the attach)
//    logged as ERROR and completed as a backend failure although it is the
//    stop's expected outcome. Each is pinned by SHAPE, because none of the
//    three can be exercised by the harness: the provider compiles only with
//    NetworkExtension.
do {
    let provider = codeWithoutComments("VKTurnProxy/PacketTunnel/PacketTunnelProvider.swift")

    // (a) The two slots exist, and are reached ONLY as swapWatchdog's key path —
    //     one install from the start, one clear from the stop; no bare cancel
    //     or store anywhere (that is the race).
    for slot in ["_authErrorTimer", "_csqttWatchdog"] {
        check(provider.contains("private var \(slot): DispatchSourceTimer?"),
              "the \(slot) slot is declared as a stored optional timer")
        let mentions = provider.components(separatedBy: slot).count - 1
        check(mentions == 3,
              "🚨 \(slot) is touched outside swapWatchdog (\(mentions) mentions, want the declaration + the start's install + the stop's clear)")
        let keyPathUses = provider.components(separatedBy: "swapWatchdog(\\.\(slot), ").count - 1
        check(keyPathUses == 2,
              "🚨 \(slot) must be reached ONLY as swapWatchdog's key path — install and clear (\(keyPathUses) uses)")
        check(!provider.contains("\(slot)?.cancel()") && !provider.contains("\(slot) = ") && !provider.contains("\(slot)?."),
              "🚨 a bare cancel or store on \(slot) is back — three contexts on one stored property")
    }
    // swapWatchdog's shape: ONE critical section around the slot AND the stop
    // flag (read the displaced timer, read the flag, store the new timer or
    // nothing), the cancels after it — the displaced timer always, the
    // incoming one when the stop has run.
    if let swap = provider.range(of: "private func swapWatchdog(") {
        let body = String(provider[swap.upperBound...].prefix(900))
        check(inOrder(body, ["backendLock.lock()", "let displaced = self[keyPath: slot]", "let stopped = _stopRequested",
                             "self[keyPath: slot] = stopped ? nil : timer", "backendLock.unlock()",
                             "displaced?.cancel()", "if stopped { timer?.cancel() }"]),
              "🚨 swapWatchdog: lock → read the slot → read the stop flag → store (nothing after the stop) → unlock → cancel the displaced timer → cancel the refused one, in that order")
        check(body.components(separatedBy: "backendLock.lock()").count - 1 == 1
              && body.components(separatedBy: "self[keyPath: slot] = ").count - 1 == 1,
              "swapWatchdog takes the lock once and stores once — the order pin above is not satisfied by a duplicate")
    } else {
        check(false, "could not find swapWatchdog in the provider")
    }
    // A start INSTALLS its timer before it RESUMES it: a stop between the two
    // then cancels the new timer instead of missing a timer that resumes after
    // the stop. (A cancelled suspended source may still be resumed — that is
    // how it is released.)
    for (start, slot) in [("private func startAuthErrorWatchdog()", "_authErrorTimer"),
                          ("private func startCsqttWatchdog(", "_csqttWatchdog")] {
        if let s = provider.range(of: start) {
            let body = String(provider[s.upperBound...].prefix(1400))
            let install = "swapWatchdog(\\.\(slot), timer)"
            check(inOrder(body, [install, "timer.resume()"]) && !inOrder(body, ["timer.resume()", install]),
                  "🚨 \(start) must install the timer (swapWatchdog) BEFORE timer.resume() — resumed first, a stop between the two misses it")
        } else {
            check(false, "could not find \(start) in the provider")
        }
    }
    check(provider.components(separatedBy: "timer.resume()").count - 1 == 2,
          "exactly two timer.resume() calls in the provider (one per watchdog) — the order pins above are not satisfied by a duplicate")

    // (b) The SSID-fetch callback hops back onto pathMonitorQueue BEFORE it
    //     stores the SSID and runs the event; the path state is written on
    //     that queue alone.
    if let fetch = provider.range(of: "NEHotspotNetwork.fetchCurrent {") {
        let body = String(provider[fetch.upperBound...].prefix(2400))
        check(inOrder(body, ["pathMonitorQueue.async {", "currentWiFiSSID = ", "process()"]),
              "🚨 the fetchCurrent callback must hop onto pathMonitorQueue BEFORE it writes currentWiFiSSID and runs process() — fetchCurrent answers on its own queue")
        if let hop = body.range(of: "pathMonitorQueue.async {") {
            check(!String(body[..<hop.lowerBound]).contains("currentWiFiSSID"),
                  "🚨 currentWiFiSSID is written before the hop onto pathMonitorQueue")
        }
    } else {
        check(false, "could not find NEHotspotNetwork.fetchCurrent in the provider")
    }
    //     …and stopPathMonitoring clears the three fields ON the queue, after
    //     the cancel — never from stopTunnel's thread.
    if let stop = provider.range(of: "private func stopPathMonitoring()") {
        let body = String(provider[stop.upperBound...].prefix(1000))
        check(inOrder(body, ["swapPathMonitor(nil)", "pathMonitorQueue.async", "self.lastPathDescription = nil",
                             "self.lastPathEssentialIdentity = nil", "self.currentWiFiSSID = nil"]),
              "🚨 stopPathMonitoring: take the monitor out under the lock (swapPathMonitor), then clear the three path-state fields INSIDE pathMonitorQueue.async")
        if let q = body.range(of: "pathMonitorQueue.async") {
            let beforeHop = String(body[..<q.lowerBound])
            check(!beforeHop.contains("lastPathDescription") && !beforeHop.contains("lastPathEssentialIdentity")
                  && !beforeHop.contains("currentWiFiSSID"),
                  "🚨 stopPathMonitoring clears path state from stopTunnel's thread — the §65 race")
        }
    } else {
        check(false, "could not find stopPathMonitoring in the provider")
    }
    check(provider.components(separatedBy: "lastPathDescription = nil").count - 1 == 1
          && provider.components(separatedBy: "lastPathEssentialIdentity = nil").count - 1 == 1,
          "the path state is cleared in exactly one place — the order pin above is not satisfied by a duplicate")

    // (b2) A NIL SSID IS UNKNOWN, NOT ANOTHER NETWORK (2026-11-03, the user's
    //      25-minute sleep run on 471: the wake's path event came without an
    //      SSID — fetchCurrent answered nil — and the next event three minutes
    //      later had it again; the essential identity changed twice and every
    //      healthy session was restarted twice, 40/120 on the screen). Two
    //      rules, pinned by shape: a nil from fetchCurrent on a wifi path is
    //      asked AGAIN once, after a pause, before the event is judged; and a
    //      nil that stands on a satisfied wifi path CARRIES the last known SSID
    //      forward — the identity keeps it, the log line says it is carried.
    check(provider.contains("private var carriedWiFiSSID = false"),
          "the carried-SSID flag is declared (a nil on wifi carries the last known SSID forward)")
    check(provider.contains("private let wifiSSIDRetryDelay: TimeInterval = "),
          "the pause before a nil SSID is asked again is a named constant")
    if let fetch = provider.range(of: "NEHotspotNetwork.fetchCurrent {") {
        let body = String(provider[fetch.upperBound...].prefix(3000))
        check(inOrder(body, ["pathMonitorQueue.async {", "network?.ssid", "self.carriedWiFiSSID = false",
                             "asyncAfter(deadline: .now() + self.wifiSSIDRetryDelay)", "self.carriedWiFiSSID = true", "process()"]),
              "🚨 a nil SSID on wifi is asked again once after the pause, and a nil that stands on a satisfied path carries the last known SSID — before process() judges the event")
        check(body.contains("path.status == .satisfied, self.currentWiFiSSID != nil"),
              "🚨 the carry needs a SATISFIED wifi path and a last known SSID — anything else clears the SSID as before")
    } else {
        check(false, "could not find NEHotspotNetwork.fetchCurrent in the provider (b2)")
    }
    if let ident = provider.range(of: "private func pathEssentialIdentity(") {
        let body = String(provider[ident.upperBound...].prefix(1800))
        check(body.contains("components.append(\"ssid=\\\"\\(ssid)\\\"\")") && !body.contains("carried"),
              "🚨 the essential identity carries the SSID itself and never the carried marker — a carried SSID is the same network")
    } else {
        check(false, "could not find pathEssentialIdentity in the provider")
    }
    if let desc = provider.range(of: "private func describePath(") {
        let body = String(provider[desc.upperBound...].prefix(2600))
        check(body.contains("carriedWiFiSSID ? \" (carried)\" : \"\""),
              "the log line says when the SSID is carried, not fetched")
    } else {
        check(false, "could not find describePath in the provider")
    }
    if let stop = provider.range(of: "private func stopPathMonitoring()") {
        let body = String(provider[stop.upperBound...].prefix(1200))
        check(inOrder(body, ["self.currentWiFiSSID = nil", "self.carriedWiFiSSID = false"]),
              "stopPathMonitoring clears the carried flag with the SSID, on the queue")
    }

    // (b3) A LATE ANSWER FOR A SUPERSEDED PATH EVENT IS DROPPED (the review of
    //      603721b, 2026-11-03): the SSID fetch and its 1.5-s retry complete
    //      later than the event they belong to, with that event's path
    //      captured — a cellular event handled in between, then the old
    //      answer judged the OLD wifi path: the state rolled back, pathChanged
    //      and pathUp ran again, slots were marked and sessions restarted for
    //      a network the phone had left; a deferred unsatisfied landing after
    //      a newer satisfied left the gate on a path that was gone. Pinned by
    //      shape: every event bumps a generation at the top of the handler;
    //      the retry and the fetch answer act only while their event is the
    //      latest — the answer's check sits between the hop onto the queue
    //      and the first store; the stop bumps the generation before it
    //      clears, so nothing in flight lands after it.
    check(provider.contains("private var pathEventGeneration: UInt64 = 0"),
          "the path event generation is declared")
    if let handler = provider.range(of: "monitor.pathUpdateHandler = { [weak self] path in") {
        let body = String(provider[handler.upperBound...].prefix(600))
        check(inOrder(body, ["guard let self = self else { return }", "self.pathEventGeneration &+= 1",
                             "let generation = self.pathEventGeneration", "let process = {"]),
              "🚨 the handler bumps the generation and takes its own copy BEFORE anything else — every event supersedes every earlier one")
    } else {
        check(false, "could not find the path update handler in the provider")
    }
    if let ask = provider.range(of: "func askSSID() {") {
        let body = String(provider[ask.upperBound...].prefix(500))
        check(inOrder(body, ["guard generation == self.pathEventGeneration else {", "return", "asks += 1",
                             "NEHotspotNetwork.fetchCurrent {"]),
              "🚨 a retry for a superseded event asks nothing — the check comes before the fetch")
    } else {
        check(false, "could not find askSSID in the provider")
    }
    if let fetch = provider.range(of: "NEHotspotNetwork.fetchCurrent {") {
        let body = String(provider[fetch.upperBound...].prefix(3200))
        check(inOrder(body, ["pathMonitorQueue.async {", "guard generation == self.pathEventGeneration else {", "return",
                             "network?.ssid"]),
              "🚨 the fetch answer is judged against the generation right after the hop and before any store")
        if let hop = body.range(of: "pathMonitorQueue.async {"),
           let gate = body.range(of: "guard generation == self.pathEventGeneration", range: hop.upperBound..<body.endIndex) {
            let between = String(body[hop.upperBound..<gate.lowerBound])
            check(!between.contains("currentWiFiSSID =") && !between.contains("carriedWiFiSSID =") && !between.contains("process()"),
                  "🚨 nothing is stored and no event is run between the hop and the generation check")
        }
    } else {
        check(false, "could not find NEHotspotNetwork.fetchCurrent in the provider (b3)")
    }
    if let stop = provider.range(of: "private func stopPathMonitoring()") {
        let body = String(provider[stop.upperBound...].prefix(1400))
        check(inOrder(body, ["pathMonitorQueue.async", "self.pathEventGeneration &+= 1", "self.lastPathDescription = nil"]),
              "🚨 the stop invalidates every pending fetch and retry — the bump on the queue, before the clear")
    }
    check(provider.components(separatedBy: "pathEventGeneration &+= 1").count - 1 == 2,
          "the generation moves in exactly two places — the handler and the stop (the order pins above are not satisfied by a duplicate)")
    check(provider.components(separatedBy: "generation == self.pathEventGeneration").count - 1 == 2,
          "the generation is checked in exactly two places — the retry and the fetch answer")

    // (b4) THE LOSS OF THE NETWORK IS JUDGED AT ONCE, NEVER DEFERRED FOR AN
    //      SSID (the review of 1bd32b0, 2026-11-03): an unsatisfied wifi event
    //      deferred for the SSID retry and then superseded by the restore on
    //      the same SSID inside 1.5 s left the restore equal to the state
    //      before the loss — a flag-only flip, no pathChanged, no pathUp, the
    //      bridge never told. The fetch, its retry and the carry belong to a
    //      SATISFIED wifi path; anything else goes straight to process() with
    //      the SSID cleared.
    if let handler = provider.range(of: "monitor.pathUpdateHandler = { [weak self] path in"),
       let started = provider.range(of: "monitor.start(queue: pathMonitorQueue)", range: handler.upperBound..<provider.endIndex) {
        // The handler's body alone — describePath and pathEssentialIdentity
        // test the interface the same way, for a different purpose.
        let body = String(provider[handler.upperBound..<started.lowerBound])
        check(body.contains("if path.usesInterfaceType(Network.NWInterface.InterfaceType.wifi), path.status == .satisfied {"),
              "🚨 the SSID fetch is entered only on a SATISFIED wifi path — a loss is judged at once")
        check(!body.contains("if path.usesInterfaceType(Network.NWInterface.InterfaceType.wifi) {"),
              "🚨 no bare wifi test guards the fetch — an unsatisfied wifi event must not wait for an SSID")
        if let branch = body.range(of: "path.status == .satisfied {"),
           let elseAt = body.range(of: "} else {", range: branch.upperBound..<body.endIndex) {
            let tail = String(body[elseAt.upperBound...].prefix(400))
            check(inOrder(tail, ["self.currentWiFiSSID = nil", "self.carriedWiFiSSID = false", "process()"]),
                  "🚨 the other branch clears the SSID and the carry and judges the event now")
        } else {
            check(false, "could not find the fetch branch's else in the handler")
        }
    } else {
        check(false, "could not find the path update handler's bounds (b4)")
    }

    // (c) A STOP DURING THE START IS THE STOP'S OUTCOME, NOT A FAILURE — for
    //     the whole start and both backends, not for the native attach's -7
    //     window alone (the review of 2026-09-14: the common window is the
    //     bootstrap wait, where a stop reads -1 on both backends, and csqtt's
    //     attach answers -1 / -2 for it). stopTunnel raises `_stopRequested`
    //     under backendLock before it clears or turns anything off; every
    //     failure branch after the backend exists ends in failStart, which
    //     reads the flag: stopped → a plain log line, clearBackend, the
    //     stoppedDuringStartError NSError; otherwise the branch's own line and
    //     error exactly as before, plus the VKAuth watchdog and the path
    //     monitor stopped (a failed start had left both running).
    check(provider.contains("private var _stopRequested = false"), "the stop flag is declared")
    let flagMentions = provider.components(separatedBy: "_stopRequested").count - 1
    check(flagMentions == 6,
          "🚨 _stopRequested is touched outside its sites (\(flagMentions) mentions, want the declaration, the locked getter, startTunnel's reset, stopTunnel's set, swapWatchdog's and swapPathMonitor's reads)")
    if let getter = provider.range(of: "private var stopRequested: Bool {") {
        let body = String(provider[getter.upperBound...].prefix(200))
        check(inOrder(body, ["backendLock.lock()", "defer { backendLock.unlock() }", "return _stopRequested"]),
              "the stop flag is read under backendLock")
    } else {
        check(false, "could not find the stopRequested getter in the provider")
    }
    if let start = provider.range(of: "override func startTunnel(") {
        let body = String(provider[start.upperBound...].prefix(1500))
        check(inOrder(body, ["backendLock.lock()", "_stopRequested = false", "backendLock.unlock()", "startPathMonitoring()"]),
              "startTunnel lowers the stop flag under the lock before it starts anything")
    } else {
        check(false, "could not find startTunnel in the provider")
    }
    if let stop = provider.range(of: "override func stopTunnel(") {
        let body = String(provider[stop.upperBound...].prefix(3000))
        check(inOrder(body, ["backendLock.lock()", "_stopRequested = true", "backendLock.unlock()", "stopPathMonitoring()",
                             "stopAuthErrorWatchdog()", "stopCsqttWatchdog()", "backend.turnOff()"]),
              "🚨 stopTunnel raises the stop flag under the lock BEFORE the clears and turnOff — a start's failure branch and a late watchdog install decide by it")
    } else {
        check(false, "could not find stopTunnel in the provider")
    }
    // 🚨 THE FLAG DECIDES WHAT IS SAID, NEVER WHAT IS DONE. Build 384's first
    //    cut skipped turnOff on the flag; stopTunnel then read a backend that
    //    clear had emptied and nobody turned the Go tunnel off (the user's
    //    review, both completions called, turnOff zero times). The teardown
    //    runs in full on both arms, turnOff BEFORE clearBackend, so whoever
    //    finds the slot empty may rely on the tunnel being off.
    if let f = provider.range(of: "private func failStart(") {
        let body = String(provider[f.upperBound...].prefix(1500))
        check(inOrder(body, ["let stopped = stopRequested", "logMsg(stopped ? ", "the tunnel was stopped during the start", ": line)",
                             "stopAuthErrorWatchdog()", "stopPathMonitoring()", "backend.turnOff()", "clearBackend(backend)",
                             "completionHandler(stopped ? Self.stoppedDuringStartError() : error)"]),
              "🚨 failStart: read the flag once, log the stop's line or the branch's, then ONE teardown — the VKAuth watchdog, the path monitor, turnOff, clear — and the completion carries the stop's error or the branch's, in that order")
        if let end = body.range(of: "\n    }\n") {
            check(!String(body[..<end.lowerBound]).contains("return"),
                  "🚨 failStart returns early — a branch that skips part of the teardown on the flag is the hole of 2026-09-14")
        } else {
            check(false, "could not find the end of failStart")
        }
        check(body.components(separatedBy: "backend.turnOff()").count - 1 == 1
              && body.components(separatedBy: "clearBackend(backend)").count - 1 == 1,
              "failStart turns off once and clears once — the order pin above is not satisfied by a duplicate")
    } else {
        check(false, "🚨 could not find failStart in the provider — every failure branch after the backend exists must end there")
    }
    // The monitor's slot: swapped under the lock like the watchdog slots
    // (stopTunnel and failStart may both stop it from different threads — an
    // ARC race on a plain stored reference, seen as an abort on a stand).
    check(provider.contains("private var _pathMonitor: NWPathMonitor?"), "the path monitor's slot is declared")
    let monitorMentions = provider.components(separatedBy: "_pathMonitor").count - 1
    check(monitorMentions == 3,
          "🚨 _pathMonitor is touched outside swapPathMonitor (\(monitorMentions) mentions, want the declaration + the helper's read and store)")
    check(!provider.contains("pathMonitor?.cancel()") && !provider.contains("pathMonitor = monitor") && !provider.contains("pathMonitor = nil"),
          "🚨 a bare cancel or store on the path monitor is back — two threads on one stored reference")
    if let swap = provider.range(of: "private func swapPathMonitor(") {
        let body = String(provider[swap.upperBound...].prefix(900))
        check(inOrder(body, ["backendLock.lock()", "let displaced = _pathMonitor", "let stopped = _stopRequested",
                             "_pathMonitor = stopped ? nil : monitor", "backendLock.unlock()",
                             "displaced?.cancel()", "if stopped { monitor?.cancel() }"]),
              "🚨 swapPathMonitor: lock → read the slot → read the stop flag → store (nothing after the stop) → unlock → cancel the displaced monitor → cancel the refused one, in that order")
    } else {
        check(false, "could not find swapPathMonitor in the provider")
    }
    if let start = provider.range(of: "private func startPathMonitoring()") {
        let body = String(provider[start.upperBound...].prefix(9000))
        check(inOrder(body, ["monitor.start(queue: pathMonitorQueue)", "swapPathMonitor(monitor)"]),
              "startPathMonitoring starts the monitor, then installs it through swapPathMonitor")
    } else {
        check(false, "could not find startPathMonitoring in the provider")
    }
    // …and every such branch DOES end there: the only turnOff calls in the
    // provider are failStart's and stopTunnel's, the nine branches call it,
    // and nothing between the backend's install and the end of startTunnel
    // completes with an error on its own.
    let turnOffs = provider.components(separatedBy: "backend.turnOff()").count - 1
    check(turnOffs == 2,
          "🚨 a failure branch tears down on its own (\(turnOffs) backend.turnOff() calls, want failStart's and stopTunnel's)")
    let failStarts = provider.components(separatedBy: "self.failStart(backend, at: ").count - 1
    check(failStarts == 9,
          "every failure branch after the backend exists goes through failStart (\(failStarts) call sites, want 9: the waitReady timeout and failure, WRAP-A ×3, the csqtt provision, setTunnelNetworkSettings, the TUN fd, the attach)")
    if let install = provider.range(of: "self.backend = backend"),
       let end = provider.range(of: "override func handleAppMessage(") , install.upperBound < end.lowerBound {
        let rest = String(provider[install.upperBound..<end.lowerBound])
        check(!rest.contains("completionHandler(VPNError.") && !rest.contains("completionHandler(Self.csqttStopError")
              && !rest.contains("completionHandler(error)") && rest.contains("completionHandler(nil)"),
              "🚨 a failure branch after the backend's install completes on its own — it must go through failStart, which knows whether the stop ran")
    } else {
        check(false, "could not find the backend install and the end of startTunnel in the provider")
    }
    if let err = provider.range(of: "static func stoppedDuringStartError() -> NSError") {
        let body = String(provider[err.upperBound...].prefix(300))
        check(body.contains("NSLocalizedDescriptionKey") && body.contains("domain: \"VKTurnProxy\""),
              "stoppedDuringStartError carries its text in NSLocalizedDescriptionKey under the VKTurnProxy domain — a Swift LocalizedError's text does not cross to the app")
    } else {
        check(false, "🚨 the stop-during-start outcome must be an NSError (stoppedDuringStartError) — the text crosses to the app in userInfo, like the watchdog reasons")
    }
}

print("The proxy-config log line — secrets leave it STRUCTURALLY, never by a pattern over the text")

// 🚨 THE csqtt PASSWORD IS THE TUNNEL'S ONLY KEY, AND THE LOG LINE IS WHAT
//    USERS SEND US. Build 355 masked it with a regular expression over the
//    serialized JSON; JSON writes a quote inside a string as \" and the
//    pattern stopped there, so a password containing a quote leaked its tail
//    (user, 2026-09-07: `"SECRET_AFTER_QUOTE` → `"…"SECRET_AFTER_QUOTE"`).
//    These checks RUN the real redaction (compiled in by run.sh) on real
//    encodings — the same JSONSerialization the app builds the config with —
//    and on hand-written JSON the app never writes but a future producer
//    might. A text scan of the provider cannot see any of this.
do {
    func encode(_ dict: [String: Any]) -> String {
        let data = try! JSONSerialization.data(withJSONObject: dict)
        return String(data: data, encoding: .utf8)!
    }
    let marker = "SECRET_AFTER_QUOTE"
    let base: [String: Any] = ["use_csqtt": true, "peer_addr": "203.0.113.16:46000",
                               "csqtt_device_id": "iphoneSE3", "num_conns": 30]

    // The user's case: a password that starts with a double quote.
    var cfg = base
    cfg["csqtt_password"] = "\"" + marker
    let encoded = encode(cfg)
    check(encoded.contains("\\\"" + marker),
          "fixture: the encoding carries \\\" right before the secret — where the regex stopped")
    let line = ProxyConfigRedaction.redacted(encoded)
    check(!line.contains(marker), "🚨 a csqtt password containing a quote leaks past the redaction")
    check(line.contains("\"csqtt_password\":\"…\""), "the password field stays on the line, masked")
    check(line.contains("\"peer_addr\":\"203.0.113.16:46000\"") && line.contains("\"num_conns\":30")
              && line.contains("\"csqtt_device_id\":\"iphoneSE3\"") && line.contains("\"use_csqtt\":true"),
          "the non-secret fields keep their values — the line stays a diagnostic")

    // Every shape a string value can take: escapes, unicode, JSON punctuation, NUL.
    for pw in ["a\\\"b", "back\\slash", "line\nbreak", "tab\there", "юникод", "}\",\"x\":\"",
               "\u{1F511}", "\"\"", "\u{0000}"] {
        cfg["csqtt_password"] = pw + marker
        let out = ProxyConfigRedaction.redacted(encode(cfg))
        check(!out.contains(marker) && out.contains("\"csqtt_password\":\"…\""),
              "a password of the shape \(pw.debugDescription) is masked whole")
    }
    // An EMPTY password is not a secret, and is the diagnostic the line is for.
    cfg["csqtt_password"] = ""
    check(ProxyConfigRedaction.redacted(encode(cfg)).contains("\"csqtt_password\":\"\""),
          "an empty password reads as empty, not as masked")

    // The other secrets that ride the same config, the nested one included.
    let native: [String: Any] = [
        "use_srtp": true, "use_wrap_a": true, "peer_addr": "203.0.113.19:443",
        "wrap_a_password": "A" + marker, "wrap_key_hex": "B" + marker,
        "seeded_turn": ["address": "9.9.9.9:3478", "username": "1700000000:u1", "password": "C" + marker],
        "vk_host_ips": ["login.vk.ru": ["1.1.1.1"]]]
    let nat = ProxyConfigRedaction.redacted(encode(native))
    check(!nat.contains(marker), "🚨 wrap_a_password / wrap_key_hex / seeded_turn.password leak past the redaction")
    check(nat.contains("\"wrap_a_password\":\"…\"") && nat.contains("\"wrap_key_hex\":\"…\"")
              && nat.contains("\"password\":\"…\""),
          "every secret key stays on the line, masked")
    check(nat.contains("\"username\":\"1700000000:u1\"") && nat.contains("\"address\":\"9.9.9.9:3478\"")
              && nat.contains("\"login.vk.ru\":[\"1.1.1.1\"]"),
          "the seeded credential's identity and the host map survive")

    // Hand-written JSON the app never writes: \u0022 for the quote, whitespace
    // and newlines between tokens, another key order.
    let hand = "{ \"seeded_turn\" : { \"password\" : \"\(marker)2\", \"username\" : \"u\" },\n"
        + " \"csqtt_password\" : \"\\u0022\(marker)\" , \"peer_addr\":\"h:1\" }"
    let handOut = ProxyConfigRedaction.redacted(hand)
    check(!handOut.contains(marker) && handOut.contains("\"csqtt_password\":\"…\"")
              && handOut.contains("\"peer_addr\":\"h:1\""),
          "a \\u0022 escape and free-form whitespace are still just a value under a key")

    // Not a JSON object → nothing of the input reaches the line.
    for bad in ["{\"csqtt_password\":\"\(marker)", "[\"\(marker)\"]", "\"\(marker)\"", "",
                "csqtt_password=\(marker)"] {
        let out = ProxyConfigRedaction.redacted(bad)
        check(!out.contains(marker) && out.hasPrefix("<proxy config not logged"),
              "🚨 unparseable input \(String(bad.prefix(12)).debugDescription)… is replaced whole, never echoed")
    }

    // The same input gives the same line, keys sorted — greppable across logs.
    check(ProxyConfigRedaction.redacted(encoded) == line, "the redaction is deterministic")
    if let a = line.range(of: "\"csqtt_device_id\""), let b = line.range(of: "\"csqtt_password\""),
       let c = line.range(of: "\"num_conns\"") {
        check(a.lowerBound < b.lowerBound && b.lowerBound < c.lowerBound, "keys are sorted")
    } else {
        check(false, "could not find the three keys on the redacted line")
    }
}

// csqtt's bounded relay write (build 438): a per-server Bool, ON by default,
// wired through every boundary a per-server Bool crosses — the profile (persisted
// and decoded), the backup, the flat settings, the tunnel config, proxy_config
// under the csqtt block, and the editor's csqtt section. A missing link is a
// switch that shows but does nothing, or one that is not saved.
do {
    let profile = source("VKTurnProxy/VKTurnProxy/ServerProfile.swift")
    let store = source("VKTurnProxy/VKTurnProxy/ServerStore.swift")
    let manager = source("VKTurnProxy/VKTurnProxy/TunnelManager.swift")
    let editor = source("VKTurnProxy/VKTurnProxy/ServerEditView.swift")
    check(profile.contains("var csqttBoundedWrites: Bool = true"), "csqttBoundedWrites defaults to ON")
    check(profile.contains("case csqttBoundedWrites")
          && profile.contains("if let v = try c.decodeIfPresent(Bool.self, forKey: .csqttBoundedWrites) { csqttBoundedWrites = v }"),
          "csqttBoundedWrites is in CodingKeys AND the hand-written init(from:) (the Codable trap)")
    check(profile.contains("var csqttBoundedWrites: Bool? = nil") && profile.contains("csqttBoundedWrites = p.csqttBoundedWrites")
          && profile.contains("if let v = csqttBoundedWrites { p.csqttBoundedWrites = v }"),
          "csqttBoundedWrites survives a backup and a restore")
    check(store.contains("(\"csqttBoundedWrites\", \\.csqttBoundedWrites, true)"),
          "csqttBoundedWrites projects to the flat settings with the same default")
    check(manager.contains("csqttBoundedWrites: s.csqttBoundedWrites,"), "TunnelConfig takes csqttBoundedWrites from the profile")
    if let a = manager.range(of: "dict[\"use_csqtt\"] = true"), let b = manager.range(of: "dict[\"csqtt_bounded_writes\"] = config.csqttBoundedWrites"),
       let c = manager.range(of: "if config.useWrapS {") {
        check(a.lowerBound < b.lowerBound && b.lowerBound < c.lowerBound, "csqtt_bounded_writes rides proxy_config inside the csqtt block only")
    } else {
        check(false, "csqtt_bounded_writes is not written into proxy_config")
    }
    if let a = editor.range(of: "if mode.wrappedValue == .csqtt {"), let b = editor.range(of: "isOn: $draft.csqttBoundedWrites"),
       let c = editor.range(of: "if mode.wrappedValue == .srtpWrapS {") {
        check(a.lowerBound < b.lowerBound && b.lowerBound < c.lowerBound, "the write-bound switch sits inside the editor's csqtt section")
    } else {
        check(false, "the write-bound switch is not in the editor's csqtt section")
    }
    check(!source("VKTurnProxy/VKTurnProxy/ContentView.swift").contains("csqttBoundedWrites"),
          "ContentView does not read csqttBoundedWrites (the NavigationView host must not re-render on it)")
}

// csqtt's protocol generation (2026-11-10): 2.1.9 and 2.5 are two protocols
// under one name and a server answers the wrong one with silence, so the
// profile has to SAY which one — a per-server String wired through every
// boundary: the profile (persisted, decoded with 2.1.9 for a server stored
// before the field), a link and a backup (2.1.9 when they name none), the
// legacy flat keys, the tunnel config, proxy_config under the csqtt block, the
// editor's choice and the Connect gate. A server made by hand starts with NO
// generation and is asked; a 2.5 server is not asked for a Device ID.
do {
    let profile = source("VKTurnProxy/VKTurnProxy/ServerProfile.swift")
    let store = source("VKTurnProxy/VKTurnProxy/ServerStore.swift")
    let manager = source("VKTurnProxy/VKTurnProxy/TunnelManager.swift")
    let editor = source("VKTurnProxy/VKTurnProxy/ServerEditView.swift")
    let content = source("VKTurnProxy/VKTurnProxy/ContentView.swift")
    let validation = source("VKTurnProxy/VKTurnProxy/ConfigValidation.swift")
    let appConfig = source("VKTurnProxy/VKTurnProxy/AppConfig.swift")
    check(profile.contains("var csqttGeneration: String = \"\""), "a csqtt server made by hand starts with NO generation — it is asked, never defaulted")
    check(profile.contains("static let v219 = \"2.1.9\"") && profile.contains("static let v25 = \"2.5\""),
          "the two generations go by the names the bridge reads (csqtt25_bridge.go)")
    check(profile.contains("case csqttGeneration"), "csqttGeneration is in CodingKeys (the Codable trap)")
    if let a = profile.range(of: "if let v = try c.decodeIfPresent(Bool.self, forKey: .useCsqtt) { useCsqtt = v }"),
       let b = profile.range(of: "if let v = try c.decodeIfPresent(String.self, forKey: .csqttGeneration) { csqttGeneration = v }\n        else if useCsqtt { csqttGeneration = CsqttGeneration.v219 }") {
        check(a.lowerBound < b.lowerBound, "a csqtt server stored before the field decodes as 2.1.9 — decided BEHIND useCsqtt's own decode")
    } else {
        check(false, "init(from:) does not give a stored csqtt server its generation")
    }
    check(appConfig.contains("var csqttGeneration: String? = nil"), "a link can carry the generation")
    if let a = profile.range(of: "init(link s: ConnectionSettings) {"),
       let b = profile.range(of: "if let v = s.csqttGeneration?.trimmingCharacters(in: .whitespacesAndNewlines), !v.isEmpty { csqttGeneration = v }\n        if useCsqtt && csqttGeneration.isEmpty { csqttGeneration = CsqttGeneration.v219 }") {
        check(a.lowerBound < b.lowerBound, "a link's generation is taken, and a csqtt link that names none is a 2.1.9 link")
    } else {
        check(false, "a link import does not settle the csqtt generation")
    }
    check(profile.contains("var csqttGeneration: String? = nil") && profile.contains("csqttGeneration = p.csqttGeneration.isEmpty ? nil : p.csqttGeneration")
          && profile.contains("if let v = csqttGeneration { p.csqttGeneration = v }\n        // A backup made before the field existed holds 2.1.9 servers.\n        if p.useCsqtt && p.csqttGeneration.isEmpty { p.csqttGeneration = CsqttGeneration.v219 }"),
          "csqttGeneration survives a backup and a restore, and a backup without it restores as 2.1.9")
    check(store.contains("if p.useCsqtt && p.csqttGeneration.isEmpty { p.csqttGeneration = CsqttGeneration.v219 }"),
          "a csqtt config read from the legacy flat keys is 2.1.9")
    check(manager.contains("csqttGeneration: s.csqttGeneration,"), "TunnelConfig takes csqttGeneration from the profile")
    if let a = manager.range(of: "dict[\"use_csqtt\"] = true"), let b = manager.range(of: "dict[\"csqtt_generation\"] = config.csqttGeneration"),
       let c = manager.range(of: "if config.useWrapS {") {
        check(a.lowerBound < b.lowerBound && b.lowerBound < c.lowerBound, "csqtt_generation rides proxy_config inside the csqtt block only")
    } else {
        check(false, "csqtt_generation is not written into proxy_config")
    }
    if let a = editor.range(of: "if mode.wrappedValue == .csqtt {"), let b = editor.range(of: "Picker(\"Server version\", selection: $draft.csqttGeneration) {"),
       let c = editor.range(of: "if mode.wrappedValue == .srtpWrapS {") {
        check(a.lowerBound < b.lowerBound && b.lowerBound < c.lowerBound, "the generation's choice sits inside the editor's csqtt section")
    } else {
        check(false, "the editor does not offer the csqtt generation")
    }
    check(editor.contains("Text(\"csqtt 2.1.9\").tag(CsqttGeneration.v219)") && editor.contains("Text(\"csqtt 2.5\").tag(CsqttGeneration.v25)"),
          "the editor offers both generations under the profile's names")
    check(editor.contains("hint(ConfigValidation.csqttGeneration(draft.csqttGeneration))"), "the editor says so while no generation is chosen")
    if let a = editor.range(of: "if draft.csqttGeneration != CsqttGeneration.v25 {"), let b = editor.range(of: "TextField(\"Device ID\", text: $draft.csqttDeviceID)"),
       let c = editor.range(of: "isOn: $draft.csqttBoundedWrites"), let d = editor.range(of: "// 2.5 has no device identity and, for now, no write bound of its own.") {
        check(a.lowerBound < b.lowerBound && b.lowerBound < c.lowerBound && c.lowerBound < d.lowerBound,
              "the Device ID and the write bound are shown for 2.1.9 alone")
    } else {
        check(false, "the editor's 2.1.9-only fields are not gated on the generation")
    }
    check(validation.contains("static func csqttGeneration(_ s: String) -> Issue? {\n        if s.isEmpty {") && validation.contains("if !CsqttGeneration.isKnown(s) {"),
          "a missing generation and one this build does not know are both errors")
    if let a = content.range(of: "issues.append(ConfigValidation.csqttGeneration(s.csqttGeneration))"),
       let b = content.range(of: "if s.csqttGeneration != CsqttGeneration.v25 {\n                issues.append(ConfigValidation.csqttDeviceID(s.csqttDeviceID))\n            }") {
        check(a.lowerBound < b.lowerBound, "Connect is blocked until a csqtt server's generation is said; a 2.5 server is not asked for a Device ID")
    } else {
        check(false, "the Connect gate does not ask for the csqtt generation, or asks a 2.5 server for a Device ID")
    }
    // The transport's label — the app's log lines and an import's confirmation
    // — names the generation: «csqtt» alone does not say which engine ran.
    if let a = profile.range(of: "var modeLabel: String {"), let b = profile.range(of: "if useWrapS", range: a.upperBound..<profile.endIndex) {
        let body = String(profile[a.upperBound..<b.lowerBound])
        check(body.contains("csqtt \\(csqttGeneration)") && !body.contains("if useCsqtt { return \"csqtt\" }"),
              "a csqtt server's label names its generation (2.1.9 and 2.5 are told apart in the log)")
        check(body.contains("csqttGeneration.isEmpty ? \"csqtt\""), "a csqtt server not asked its generation yet is labelled without one")
    } else {
        check(false, "the transport's label (modeLabel) was not found")
    }
}

// csqtt 2.5's connection link (2026-11-10): the 2.1.9 connect query, encrypted
// (AES-256-GCM under a key every csqtt app carries). The Swift decoder is RUN
// here on links made by the Go implementation — which is itself pinned to the
// reference app's published vector — and on that vector: two decoders of one
// format, compared on the format. And the importer's use of it is scanned: a
// link that decrypts makes the server a 2.5 one, by its FORMAT.
do {
    typealias F = Csqtt25Link.Fields
    let v1 = "csqtt://2JYR972365VL6TcRwLEHATFPb35eKBDvy5J4si-x3sebUtr1iypilGdIEEjlqUJ83nZCsuKJqJsSxYPHCx2F8AKORj04gnkAXGa6SQRU-et52RM8fboRvJ4Jm0axDgJbFCxZn526Nlns-daMDqwmoOUe"
    let v2 = "csqtt://NkkHyOlq9t-U5_gaaE_hZWZI55-AmCNWC7Lus5XTNjXPy4RXtckxdjTCJ-Tto_x1I0YqhjN_uFVVxL9L8k46uasXLzZw3ETNZItuIGZnz1KyPLaGaIwcpqAn-buBzeyZP3hv1rEEuDkXnsPtLK4PPA"
    let published = "csqtt://GNANVH0fhD6MisDFiWP_P0Bm_FHr-frawgfwur3Zx4ipjJx8gk-M6ZZbnDr_2clwPmzO-QS8AkiHLaMXyYO1RHyPeehXPqTc6jJi_iw72fRQJ9AR918ne5XsBRg"
    check(Csqtt25Link.decode(v1) == F(host: "192.0.2.10", port: 46000, password: "pw-25", hashes: ["hashAAAA1111", "hashBBBB2222"]),
          "🚨 a 2.5 link made by the Go side decodes to its host, port, password and both hashes")
    check(Csqtt25Link.decode(v2) == F(host: "vps.example", port: 46001, password: "p w%&+x=y", hashes: []),
          "🚨 a password with a space, % & + and = comes out as it went in; a token in place of the hashes brings none")
    if let p = Csqtt25Link.decode(published) {
        check(p.port == 46000 && !p.host.isEmpty && !p.password.isEmpty, "the reference app's own published link decodes")
    } else {
        check(false, "the reference app's own published link decodes")
    }
    // The other alphabet, padding, a wrapped line, the scheme in capitals.
    let body2 = String(v2.dropFirst("csqtt://".count))
    var std = body2.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    std += String(repeating: "=", count: (4 - std.count % 4) % 4)
    check(Csqtt25Link.decode("csqtt://" + std) == Csqtt25Link.decode(v2) && Csqtt25Link.decode(v2) != nil,
          "a link in the standard base64 alphabet, padded, is the same link")
    let half = body2.index(body2.startIndex, offsetBy: body2.count / 2)
    check(Csqtt25Link.decode("  CSQTT://" + body2[..<half] + "\n " + body2[half...] + "\n") == Csqtt25Link.decode(v2),
          "a link wrapped over two lines, with the scheme in capitals, is the same link")
    // What decrypts but is not the connect query is refused, as the Go side refuses it.
    for (name, raw) in [("another version", "csqtt://QxnK7ieyYxLX16jqKII9BDiJrK2CBv32-31plXk3jzgkZH1Ba24n99gVl5YQclxbUP2DvAljT3I12PDkifMD_skuHf5zOIj0SZJ0SIQG"), ("no host", "csqtt://Rld1Mj_VzkIJiWS9rNWmbXsKoNV8M7cHds0kruNEPdQdrxqf6VaSXE3SmWW560Fg7OXSeUIMnw8maLsSZQ"),
                        ("a port out of range", "csqtt://jKOCoCXO6PRePBYw57i10dSLKYqvjtd9-13Lr7jSwb0K7bZFJut-mTKRG-xRiHTPmisNtRRycMbugInWA1SNoJYB7s7rRug7pzkK8XfR"), ("a broken percent escape", "csqtt://-XKVjMbj9TMZWbYhSfTE-bxVap9N0JMj2gfG_G8-VWO7Uv4vYShl-CWA3frQ0YmcXfJvfMc82ORQ9xg4hQPGY1XVKWpjKJdNTppLLLOz14w")] {
        check(Csqtt25Link.decode(raw) == nil, "🚨 a link that decrypts to \(name) is refused")
    }
    check(Csqtt25Link.decode("csqtt://xTS74zTPSQp1dWYLzzRGDC2RuwmBppMZw93BSrT-qKdVLvR3QBvi5SRIhr9T8KBziL8OZ-faBzjPxFVv4fIFayZlMw") == nil,
          "a link that decrypts to an EMPTY host is refused too, as the Go side refuses it")
    check(Csqtt25Link.decode("csqtt://IJ1xhfcvsjYuQWsl2NzvEZz9abL2rJO95sbjRXNIPT7HNnEWN6L2eTsSmMAQvW662_zp9Uy8aqVwL4akxW396pFi29F5eVWMw1Nioik") == F(host: "vps.example", port: 46000, password: "", hashes: []),
          "an empty password decodes as empty (the importer refuses it, with its own words)")
    check(Csqtt25Link.decode("csqtt://B3ndQg97uU9BnNuX30Stmh2LmdGmB-16qfWsYOBe6YtVImkrvPJfvCzzIH4OWeLLe3IRdmTigoV15iPkTxPQLreboe159g3ACg") == F(host: "vps.example", port: 46002, password: "bare", hashes: []),
          "a query without the `connect?` in front is read")
    check(Csqtt25Link.decode("csqtt://9bhwz_bpP0BEMx4UAfrF2-2oKZzmPcI4BH1GCKOqJAMQ_aicz3Fmp_K8vRoINqCbQvYxfCmnq6s6oykwiYWnzvMb0af6ufsFyB97pPViOIY-bAwOBTFzM_YJ2z9v4cPs") == F(host: "vps.example", port: 46000, password: "a+b", hashes: ["h1", "h2", "h3"]),
          "🚨 a `+` separates the hashes and is never a space — in a password it stays a `+`")
    // The Go side's verdicts on two more links: a password's ends, a short body.
    let padpw = "csqtt://QLcKU8RqVf-BhfZ_MiX_rtJkMfdmvksIQVFfjUkR0Yj9Tpllwj0x82PsP264P_P5jaKX7JGGrLRjwKAY9nhV5J0xp8X2HqU4ynIUpbxP5GVoK227sqx0ShtDFKswQoxC_72B"
    check(Csqtt25Link.decode(padpw) == F(host: "vps.example", port: 46003, password: "pw x", hashes: ["h1"]),
          "a password is trimmed at its ends and nowhere else, as the Go side trims it")
    check(Csqtt25Link.decode("csqtt://QUJD") == nil, "a body too short for an IV and a tag is refused")
    // A `#name` behind the link names the server: BackupManager cuts it off
    // with this very split before the decoder sees the body.
    let (bare, frag) = ConnectionLinkFragment.split(v1 + "#My server")
    check(Csqtt25Link.decode(bare) != nil && Csqtt25Link.decode(bare) == Csqtt25Link.decode(v1)
          && ConnectionLinkFragment.serverName(from: frag) == "My server"
          && Csqtt25Link.decode(v1 + "#My server") == nil,
          "🚨 a 2.5 link with a #name decodes once the name is cut off — and not before")
    // What does not decrypt is not a 2.5 link.
    var damaged = Array(v1)
    damaged[70] = damaged[70] == "A" ? "B" : "A"
    for (name, raw) in [("the plain connect form", "csqtt://connect?v=2&host=vps.example&peer=46000&password=p"),
                        ("the plain legacy form", "csqtt://secret@vps.example:46000"),
                        ("a link with one character changed", String(damaged)),
                        ("a link cut short", String(v1.dropLast(8))),
                        ("the bare scheme", "csqtt://"),
                        ("another scheme's link", "wdtt://" + v1.dropFirst("csqtt://".count)),
                        ("the same body behind another scheme of the same length", "https://" + v1.dropFirst("csqtt://".count))] {
        check(Csqtt25Link.decode(raw) == nil, "🚨 \(name) is not a 2.5 link")
    }

    let linkSrc = source("VKTurnProxy/VKTurnProxy/Csqtt25Link.swift")
    check(!linkSrc.contains("\"token\"") && !linkSrc.contains("hasToken"),
          "🚨 the decoder never reads a link's VK token — nothing of it is kept, not even the fact")
    let backup = source("VKTurnProxy/VKTurnProxy/BackupManager.swift")
    if let a = backup.range(of: "if trimmed.lowercased().hasPrefix(\"csqtt://connect?\") {"),
       let b = backup.range(of: "} else if let enc = Csqtt25Link.decode(ConnectionLinkFragment.split(trimmed).0) {"),
       let c = backup.range(of: "guard let at = body.lastIndex(of: \"@\") else {") {
        check(a.lowerBound < b.lowerBound && b.lowerBound < c.lowerBound,
              "🚨 the importer tries the encrypted form behind the plain connect form and BEFORE the legacy split")
    } else {
        check(false, "the importer does not try the encrypted csqtt form")
    }
    if let f0 = backup.range(of: "static func parseCsqttLink("), let f1 = backup.range(of: "// MARK: - samosvalishe"),
       let b = backup.range(of: "} else if let enc = Csqtt25Link.decode("), let g = backup.range(of: "generation = CsqttGeneration.v25"),
       let c = backup.range(of: "guard let at = body.lastIndex(of: \"@\") else {") {
        // The function's own text: the generation starts unsaid and is said in ONE place.
        let fn = String(backup[f0.lowerBound..<f1.lowerBound])
        check(b.lowerBound < g.lowerBound && g.lowerBound < c.lowerBound
              && fn.contains("var generation: String? = nil")
              && fn.components(separatedBy: "generation = ").count == 2
              && fn.contains("if let generation { settings.csqttGeneration = generation }"),
              "🚨 a link that decrypts makes the server a 2.5 one — and only such a link does")
    } else {
        check(false, "an encrypted csqtt link does not set the server's generation")
    }
    let importer = source("VKTurnProxy/VKTurnProxy/ConnectionLinkImport.swift")
    if let a = importer.range(of: "if created.useCsqtt && created.csqttGeneration == CsqttGeneration.v25 {"),
       let b = importer.range(of: "let dev = (s.csqttDeviceID ?? \"\").isEmpty") {
        check(a.lowerBound < b.lowerBound, "a 2.5 link's confirmation is its own — it does not talk about a Device ID")
    } else {
        check(false, "the import confirmation has no wording for a 2.5 link")
    }
}

// The credential cache's mode (build 441 in Go, 442 here): the pool stamps
// creds-pool.json with "anon" / "cookie" and refuses the other mode's file. The
// app's mirror of the file has to CARRY the field — BackupManager encodes it into
// the backup and back to disk on a restore, and a mirror without it dropped the
// mode on the way (the user's export of 09-30 had none) — and the app's own seed
// read has to apply the same rule: a restored backup never changed the mode, so
// the guard in connect does not clear it. RUN on fixtures, not scanned.
do {
    func file(_ mode: String?, _ user: String = "\(Int(Date().timeIntervalSince1970) + 8 * 3600):u") -> CredCacheFile {
        CredCacheFile(version: CredCache.supportedVersion, saved_at: Int64(Date().timeIntervalSince1970), mode: mode,
                      creds: [CredCacheEntry(slot: 0, address: "203.0.113.11:19302", addresses: nil, username: user, password: "pw", last_used_at: 0, used_on: nil)], relay_used_at: nil, relay_leg: nil, relay_refused_at: nil)
    }
    // 2026-10-19: every relay VK returned with the credential rides in `addresses`
    // (Go's cache field); the mirror has to carry it through a backup round trip,
    // or a restore leaves the credential with one relay and no failover.
    do {
        let json = Data("""
        {"version": \(CredCache.supportedVersion), "saved_at": 1, "mode": "anon", "creds": [{"slot": 0, "address": "203.0.113.11:19302", "addresses": ["203.0.113.11:19302", "203.0.113.12:19302"], "username": "1:u", "password": "pw"}]}
        """.utf8)
        if let f = try? JSONDecoder().decode(CredCacheFile.self, from: json) {
            check(f.creds.first?.addresses == ["203.0.113.11:19302", "203.0.113.12:19302"], "the cache mirror reads every relay of a credential (`addresses`)")
            if let back = try? JSONEncoder().encode(f), let text = String(data: back, encoding: .utf8) {
                check(text.contains("203.0.113.12:19302"), "the cache mirror writes the other relays back (a backup round trip keeps them)")
            } else { check(false, "the cache mirror re-encodes") }
        } else { check(false, "the cache mirror decodes a file with `addresses`") }
    }
    // 2026-10-20: cookie mode's quota clock is the RELAY's — Go's `relay_used_at`
    // (relay → Unix seconds) at the file's top level, beside the entries; the
    // mirror has to carry it through a backup round trip, or a restore drops the
    // clocks of the relays whose slots were dropped (the user's review of 451).
    do {
        let json = Data("""
        {"version": \(CredCache.supportedVersion), "saved_at": 1, "mode": "cookie", "creds": [], "relay_used_at": {"203.0.113.11:19302": 1760000000}}
        """.utf8)
        if let f = try? JSONDecoder().decode(CredCacheFile.self, from: json) {
            check(f.relay_used_at?["203.0.113.11:19302"] == 1760000000, "the cache mirror reads the relays' quota clocks (`relay_used_at`)")
            if let back = try? JSONEncoder().encode(f), let text = String(data: back, encoding: .utf8) {
                check(text.contains("relay_used_at") && text.contains("1760000000"), "🚨 the cache mirror writes the relays' quota clocks back (a backup round trip keeps them)")
            } else { check(false, "the cache mirror re-encodes a file with `relay_used_at`") }
        } else { check(false, "the cache mirror decodes a file with `relay_used_at`") }
    }
    // 2026-10-31: the last use BY RELAY — Go's `used_on` (relay → Unix seconds)
    // on every entry: VK's quota is per (identity, relay), the pool keeps the
    // history per relay and asks the clock of the relay a slot dials; the
    // mirror has to carry it through a backup round trip, or a restore reads
    // the one `last_used_at` as every relay's (the user's review of 460).
    do {
        let json = Data("""
        {"version": \(CredCache.supportedVersion), "saved_at": 1, "mode": "anon", "creds": [{"slot": 0, "address": "203.0.113.11:19302", "username": "1:u", "password": "pw", "last_used_at": 1760000000, "used_on": {"203.0.113.12:19302": 1760000000}}]}
        """.utf8)
        if let f = try? JSONDecoder().decode(CredCacheFile.self, from: json) {
            check(f.creds.first?.used_on?["203.0.113.12:19302"] == 1760000000, "the cache mirror reads a credential's last use by relay (`used_on`)")
            if let back = try? JSONEncoder().encode(f), let text = String(data: back, encoding: .utf8) {
                check(text.contains("used_on") && text.contains("203.0.113.12:19302"), "🚨 the cache mirror writes the last use by relay back (a backup round trip keeps it)")
            } else { check(false, "the cache mirror re-encodes a file with `used_on`") }
        } else { check(false, "the cache mirror decodes a file with `used_on`") }
    }
    let now = Date().timeIntervalSince1970
    let native = "creds-pool.json", csqttFile = "creds-pool-csqtt.json"
    let cookie = file(CredCache.modeCookie), anon = file(CredCache.modeAnon), old = file(nil)
    check(CredCache.validCred(in: cookie, now: now, useCookieAuth: true, relayLegTCP: true) != nil, "a cookie file seeds a cookie connect")
    check(CredCache.validCred(in: cookie, now: now, useCookieAuth: false, relayLegTCP: true) == nil, "🚨 a cookie file gives NO seed to an anonymous connect (the account's cred would deanonymise it)")
    check(CredCache.validCred(in: anon, now: now, useCookieAuth: false, relayLegTCP: true) != nil, "an anonymous file seeds an anonymous connect")
    check(CredCache.validCred(in: anon, now: now, useCookieAuth: true, relayLegTCP: true) == nil, "an anonymous file gives no seed to a cookie connect")
    check(CredCache.validCred(in: old, now: now, useCookieAuth: false, relayLegTCP: true) != nil, "a file from before the field is an anonymous one: it seeds an anonymous connect")
    check(CredCache.validCred(in: old, now: now, useCookieAuth: true, relayLegTCP: true) == nil, "…and not a cookie one")
    // The round trip BackupManager makes: encode the struct, decode it — the mode survives both ways,
    // and a file without it stays without it (the Go pool reads absent as anonymous).
    let enc = JSONEncoder(); enc.outputFormatting = [.sortedKeys]
    if let data = try? enc.encode(cookie), let text = String(data: data, encoding: .utf8),
       let back = try? JSONDecoder().decode(CredCacheFile.self, from: data) {
        check(text.contains("\"mode\":\"cookie\"") && back.mode == CredCache.modeCookie, "🚨 the mode survives the backup's encode and decode")
    } else {
        check(false, "the cache file did not round-trip through Codable")
    }
    if let data = try? enc.encode(old), let text = String(data: data, encoding: .utf8) {
        check(!text.contains("\"mode\""), "a file without a mode is written without one, not as an empty string")
        check(!text.contains("relay_used_at"), "a file without the relays' clocks is written without the key (the Go pool reads absent as the old format and migrates the entries' history)")
    } else {
        check(false, "the old-style cache file did not encode")
    }
    // 2026-12-14 (stage 3 of the TCP hold, issue #118): a stamp of use written over
    // a TCP relay leg, for a connect over TCP, holds 190 s — every other
    // combination the ten minutes. The pool applies the same rule to the same
    // file (tcphold.go); here it decides whether the cache gives a seed or the
    // app goes to VK for a fresh credential. RUN on fixtures.
    do {
        func used(_ ago: TimeInterval, leg: String?) -> CredCacheFile {
            CredCacheFile(version: CredCache.supportedVersion, saved_at: Int64(now), mode: CredCache.modeCookie,
                          creds: [CredCacheEntry(slot: 0, address: "203.0.113.11:19302", addresses: nil, username: "\(Int(now) + 8 * 3600):u", password: "pw",
                                                 last_used_at: Int64(now - ago), used_on: nil)],
                          relay_used_at: nil, relay_leg: leg, relay_refused_at: nil)
        }
        func seed(_ f: CredCacheFile, tcp: Bool) -> Bool { CredCache.validCred(in: f, now: now, useCookieAuth: true, relayLegTCP: tcp) != nil }
        check(!seed(used(185, leg: "tcp"), tcp: true), "a cred used 185 s ago gives no seed yet, written and read over TCP")
        check(seed(used(195, leg: "tcp"), tcp: true), "🚨 a cred used 195 s ago seeds a connect over TCP when its file was written over TCP (190 s, not the ten minutes)")
        check(!seed(used(300, leg: "tcp"), tcp: false), "🚨 a file written over TCP keeps the ten minutes for a connect over UDP")
        check(!seed(used(300, leg: "udp"), tcp: true), "🚨 a file written over UDP keeps the ten minutes for a connect over TCP (its allocations run out their lifetime)")
        check(!seed(used(300, leg: nil), tcp: true), "🚨 a file that names no relay leg keeps the ten minutes")
        check(seed(used(601, leg: nil), tcp: false), "…and past them it seeds, as ever")
        check(CredCache.cooldown(for: used(1, leg: "tcp"), relayLegTCP: true) == 190 && CredCache.saturationCooldown == 600, "the two cooldowns are 190 s and 600 s")
        // The number is the POOL's: tcpFileStampHold = the hold behind a lost path + a save interval.
        let hold = codeWithoutComments("pkg/proxy/tcphold.go"), creds = codeWithoutComments("pkg/proxy/creds.go")
        check(hold.contains("const tcpFileStampHold = tcpLostPathHold + credPeriodicSaveInterval") && hold.contains("const tcpLostPathHold = 130 * time.Second")
              && creds.contains("const credPeriodicSaveInterval = 60 * time.Second") && hold.contains("credCacheLegTCP = \"tcp\""),
              "🚨 the app's 190 s and \"tcp\" are the pool's own (tcpFileStampHold = 130 s + 60 s; credCacheLegTCP)")
        // The mirror carries both new fields through the backup's encode and decode.
        let json = Data("""
        {"version": \(CredCache.supportedVersion), "saved_at": 1, "mode": "cookie", "relay_leg": "tcp", "creds": [], "relay_used_at": {"203.0.113.11:19302": 1760000000}, "relay_refused_at": {"203.0.113.11:19302": 1760000001}}
        """.utf8)
        if let f = try? JSONDecoder().decode(CredCacheFile.self, from: json), let back = try? JSONEncoder().encode(f), let text = String(data: back, encoding: .utf8) {
            check(f.relay_leg == "tcp" && f.relay_refused_at?["203.0.113.11:19302"] == 1760000001, "the cache mirror reads the file's relay leg and its refusals")
            check(text.contains("relay_leg") && text.contains("relay_refused_at") && text.contains("1760000001"), "🚨 the cache mirror writes the relay leg and the refusals back (a backup round trip keeps them)")
        } else { check(false, "the cache mirror decodes and re-encodes a file with `relay_leg` and `relay_refused_at`") }
        if let data = try? enc.encode(old), let text = String(data: data, encoding: .utf8) {
            check(!text.contains("relay_leg") && !text.contains("relay_refused_at"), "a file without a relay leg is written without one (the pool reads absent as the ten minutes)")
        } else { check(false, "the old-style cache file did not encode") }
    }
    // 2026-12-15 (the user's two findings on stage 3). (1) A pool with no credential left
    // still writes a file — the relays' clocks and refusals — and Go wrote its empty list as
    // `null`: the mirror threw on it and the backup left the whole cache out. Null is an
    // empty list here, and the pool writes [] now. (2) The seed is read from the file of the
    // pool that will run — the native transports' or csqtt's.
    do {
        let json = Data("""
        {"version": \(CredCache.supportedVersion), "saved_at": 1, "mode": "cookie", "relay_leg": "tcp", "creds": null, "relay_used_at": {"203.0.113.11:19302": 1797310966}, "relay_refused_at": {"203.0.113.11:19302": 1797310966}}
        """.utf8)
        if let f = try? JSONDecoder().decode(CredCacheFile.self, from: json) {
            check(f.creds.isEmpty && f.relay_refused_at?["203.0.113.11:19302"] == 1797310966 && f.relay_leg == "tcp",
                  "🚨 a cache file whose creds is null decodes: an empty list, its relays' clocks and refusals kept")
            if let back = try? JSONEncoder().encode(f), let text = String(data: back, encoding: .utf8) {
                check(text.contains("relay_refused_at") && text.contains("1797310966") && text.contains("\"creds\":[]"),
                      "🚨 …and goes into a backup and back with its refusals (the list written as [])")
            } else { check(false, "a cache file with no credential re-encodes") }
        } else { check(false, "🚨 a cache file whose creds is null decodes (the backup left the whole cache out)") }
        let noKey = Data("{\"version\": \(CredCache.supportedVersion), \"saved_at\": 1}".utf8)
        check((try? JSONDecoder().decode(CredCacheFile.self, from: noKey))?.creds.isEmpty == true, "a cache file with no creds key at all is an empty list too")
        let goSave = codeWithoutComments("pkg/proxy/creds.go")
        check(goSave.contains("Creds: []credCacheEntry{},"), "🚨 the pool writes an empty list of credentials as [], never null")
        check(TurnCacheFiles.name(csqtt: false) == native && TurnCacheFiles.name(csqtt: true) == csqttFile && native != csqttFile,
              "the pool of a native connect reads creds-pool.json, csqtt's reads creds-pool-csqtt.json")
        let cc = codeWithoutComments("VKTurnProxy/VKTurnProxy/CredCache.swift")
        check(cc.contains("appendingPathComponent(TurnCacheFiles.name(csqtt: csqtt))") && cc.contains("guard let url = cacheURL(csqtt: csqtt) else { return nil }")
              && cc.components(separatedBy: "creds-pool").count == 1,
              "🚨 the seed is read from the file of the pool the connect will run — no file name of CredCache's own")
    }
    let bm = codeWithoutComments("VKTurnProxy/VKTurnProxy/BackupManager.swift")
    check(bm.contains("JSONDecoder().decode(CredCacheFile.self, from: data)") && bm.contains("try encoder.encode(pool)"),
          "the backup carries the cache as the CredCacheFile struct both ways (so the field above is what carries the mode)")
    let tm = codeWithoutComments("VKTurnProxy/VKTurnProxy/TunnelManager.swift")
    check(tm.components(separatedBy: "CredCache.loadValidCred(useCookieAuth: config.useCookieAuth, relayLegTCP: !config.useUDP, csqtt: config.useCsqtt)").count == 3
          && !tm.contains("loadValidCred()"),
          "both seed reads (connect, the switch) tell the loader the connect's mode")
}

// Issue #105 (1), 2026-10-29: a DNS name in the TURN override list. The app
// pre-resolves the list's hostnames on the physical path beside the VK hosts
// (the extension's own resolver lost 5 s to a timeout on the first dial, and
// iOS refuses a name as the tunnel's remote address — Go publishes an IP or
// nothing), and the field's texts say host:port, which is what the validator
// accepts.
print("TURN override: a DNS name in the list (GitHub #105)")
do {
    let tm = codeWithoutComments("VKTurnProxy/VKTurnProxy/TunnelManager.swift")
    check(tm.contains("static func turnOverrideHosts(_ servers: [String]) -> [String] {"),
          "TunnelConfig names the override's hostnames (not its IP literals) in one helper")
    check(tm.contains("overrideHosts: TunnelConfig.turnOverrideHosts(config.turnServerOverrides))")
          && CallListRules.hostsResolvedBeforeStart(useCookieAuth: true, link: "", overrideHosts: ["turn.example.org", "turn2.example.org"]).suffix(2) == ["turn.example.org", "turn2.example.org"],
          "🚨 a start pre-resolves the override's hostnames beside the VK hosts — the map reaches Go as vk_host_ips")
    for f in ["VKTurnProxy/VKTurnProxy/ConfigValidation.swift", "VKTurnProxy/VKTurnProxy/ServerEditView.swift", "VKTurnProxy/VKTurnProxy/AppConfig.swift"] {
        check(!source(f).contains("IP:port"), "\(f) says host:port, not IP:port — a name is accepted")
    }
}

// Issue #105 (2), 2026-10-29: `$vkurls` in the TURN override list stands for
// VK's own relays in its place (Go's proxy.TURNServersVK). The validator and
// the parser accept the word (any case); the field says so.
print("TURN override: $vkurls for VK's own relays (GitHub #105 (2))")
do {
    let cv = codeWithoutComments("VKTurnProxy/VKTurnProxy/ConfigValidation.swift")
    check(cv.contains("static let turnServersVK = \"$vkurls\""), "ConfigValidation names the word once — the same as Go's TURNServersVK")
    check(cv.contains("static func isTurnOverrideEntry(_ s: String) -> Bool {") && cv.contains("TurnOverrideEntry.parse(s) != nil || s.lowercased() == turnServersVK"),
          "an override entry is host:port, host:port:quota, host:port:quota:pace (the one strict parser) OR the word, any case")
    check(cv.contains("let bad = parts.filter { !isTurnOverrideEntry($0) }"), "🚨 the validator judges the list's entries by isTurnOverrideEntry — $vkurls is not 'ignored'")
    let tm = codeWithoutComments("VKTurnProxy/VKTurnProxy/TunnelManager.swift")
    check(tm.contains("if t.lowercased() == ConfigValidation.turnServersVK { t = ConfigValidation.turnServersVK }") && tm.contains("guard ConfigValidation.isTurnOverrideEntry(t), !out.contains(t) else { continue }"),
          "🚨 parseTurnServers keeps $vkurls (folded to the word) — the extension receives it in turn_servers")
    check(source("VKTurnProxy/VKTurnProxy/ServerEditView.swift").contains("TURN servers (host:port[:quota[:pace]] or $vkurls, comma-separated, optional)"), "the field names the word, the quota field and the pace field")
}

// 2026-10-30, the user's design: a third field, host:port:quota — the relay's
// limit, 0 = no quota (the user's own relay takes every connection while it
// answers). The validator accepts it, the parser passes it to Go as typed, and
// the pre-resolution strips it before reading the host.
print("TURN override: the quota field host:port:quota")
do {
    let cv = codeWithoutComments("VKTurnProxy/VKTurnProxy/ConfigValidation.swift")
    check(cv.contains("static func turnOverrideQuota(_ s: String) -> (hostPort: String, quota: Int)? {") && cv.contains("guard let e = TurnOverrideEntry.parse(s), let q = e.quota else { return nil }"),
          "turnOverrideQuota reads host:port:digits through the ONE strict parser (TurnOverrideEntry) — never isHostPort on the remainder, which splits on the LAST colon and took host:port:10 for a host")
    check(cv.contains("TurnOverrideEntry.parse(s) != nil || s.lowercased() == turnServersVK"), "🚨 an override entry is judged by the ONE strict parser or the word — no alternative readings (the user's review of 7271aef: a pace above the bound fell through to the quota reading)")
    let tm = codeWithoutComments("VKTurnProxy/VKTurnProxy/TunnelManager.swift")
    check(tm.contains("let s = TurnOverrideEntry.parse(entry)?.hostPort ?? entry"), "🚨 the pre-resolution strips the quota and pace fields before it reads the host (else the host would be host:port)")
    // 2026-11-07, the user's design: a fourth field, host:port:quota:pace —
    // the relay's pace in KiB/s in both directions, 0 = no pacer; it rides on
    // the quota field (turnOverridePace reads the pace and hands the rest to
    // turnOverrideQuota). The validator accepts it, the parser passes it to Go
    // as typed (Go's parseTURNEntry reads it), the editor's field names it.
    check(cv.contains("static func turnOverridePace(_ s: String) -> (hostPort: String, quota: Int, pace: Int)? {") && cv.contains("guard let e = TurnOverrideEntry.parse(s), let q = e.quota, let p = e.pace else { return nil }"),
          "turnOverridePace reads host:port:digits:digits through the one strict parser — the pace behind the quota, never without it")
    // The parser itself, RUN (it is a value type compiled into this harness):
    // the three forms, the bounds, and the review's string.
    for good in ["relay.example:19302", "relay.example:19302:0", "relay.example:19302:10:500", "relay.example:19302:0:65535", "[2001:db8::1]:19302:3:247", "203.0.113.5:3478:25"] {
        check(TurnOverrideEntry.parse(good) != nil, "the strict parser accepts \(good)")
    }
    if let e = TurnOverrideEntry.parse("[2001:db8::1]:19302:3:247") {
        check(e.hostPort == "[2001:db8::1]:19302" && e.quota == 3 && e.pace == 247, "the bracketed IPv6 entry's fields are read right")
    }
    if let e = TurnOverrideEntry.parse("relay.example:19302:0") {
        check(e.hostPort == "relay.example:19302" && e.quota == 0 && e.pace == nil, "host:port:quota: the quota alone")
    }
    // The quota and the pace are CANONICAL numbers, as Go reads them (f ==
    // strconv.Itoa(n)): `0:00` and `10:0247` passed here and Go dropped the
    // relay from the list (the user's review of 15c8e98).
    for bad in ["relay.example:19302:10:65536", "relay.example:19302:0:65536", "relay.example:19302:1:2:3", "relay.example:19302:x", "relay.example:19302::500", "relay.example:0", "relay.example", "relay.example:19302:-1", "[2001:db8::1]", "2001:db8::1:19302", "198.51.100.7:19302:0:00", "198.51.100.7:19302:10:0247", "198.51.100.7:19302:00", "198.51.100.7:19302:010:5"] {
        check(TurnOverrideEntry.parse(bad) == nil, "🚨 the strict parser refuses \(bad)")
    }
    check(cv.contains("host:port[:quota[:pace]] entries (or \\(turnServersVK))"), "the validator's warning names the pace field")
    // A list typed without its quota field read as a quota defect: the parsed
    // list and the resolved one both hide what the field held. The log says the
    // field's own text, entries the parser dropped included.
    check(tm.contains("turnServerOverrideText: s.turnServerOverride,"), "the config carries the override field's own text, unparsed")
    let written = tm.range(of: "TURN relay override as written in the settings:")
    let resolve = tm.range(of: "let vkHostIPs = await preResolveHosts(config: config, within: nil)")
    check(written != nil && resolve != nil && written!.lowerBound < resolve!.lowerBound, "🚨 the connect logs the override as written before anything acts on the list")
    check(tm.contains("as written in the settings: \\(config.turnServerOverrideText"), "🚨 the line says the field's text, not the parsed list")
}

// ─────────────────────────────────────────────────────────────────────────────
// THE INNER TRAFFIC LINE'S SWITCH (Settings › Advanced › Logging): one key from
// the toggle to Go on both paths — the config of the next start and the message
// to a running tunnel — and through a backup. The counter itself is Go's
// (pkg/proxy/innertraffic.go) and is tested there; what can go wrong HERE is a
// key spelled two ways, a path that forgets it, or the toggle declared where it
// would pop the pushed screen.
print("")
print("inner traffic line: the switch from the Advanced screen to Go")
do {
    let advanced = codeWithoutComments("VKTurnProxy/VKTurnProxy/AdvancedView.swift")
    check(advanced.contains("@AppStorage(\"innerTrafficLog\") private var innerTrafficLog = false"),
          "the switch is stored under innerTrafficLog and is OFF by default")
    check(inOrder(advanced, ["Toggle(\"Detailed log every second\", isOn: $memstatsFastTicks)",
                             "Toggle(\"Inner traffic summary every minute\", isOn: $innerTrafficLog)",
                             ".onChange(of: innerTrafficLog)", "TunnelManager.shared.applyInnerTrafficLog()",
                             "Text(\"Logging\")"]),
          "the toggle sits in the Logging section right under «Detailed log every second» and is pushed to a running tunnel")
    check(!source("VKTurnProxy/VKTurnProxy/ContentView.swift").contains("innerTrafficLog"),
          "🚨 the key is not declared in ContentView — an @AppStorage there re-renders the NavigationView's host and pops the pushed screen")

    let manager = codeWithoutComments("VKTurnProxy/VKTurnProxy/TunnelManager.swift")
    check(manager.contains("innerTrafficLog: d.bool(forKey: \"innerTrafficLog\")")
          && manager.contains("\"inner_traffic_log\": config.innerTrafficLog")
          && manager.contains("var innerTrafficLog: Bool = false"),
          "the tunnel's config reads the stored switch and hands it to Go as inner_traffic_log")
    if let f = manager.range(of: "func applyInnerTrafficLog()"), let e = manager.range(of: "\n    }\n", range: f.upperBound..<manager.endIndex) {
        let body = String(manager[f.upperBound..<e.lowerBound])
        check(body.contains("UserDefaults.standard.bool(forKey: \"innerTrafficLog\")") && body.contains("\"set_inner_traffic:\\(on ? 1 : 0)\"") && body.contains("sendProviderMessage"),
              "the live path sends the stored value to the extension as set_inner_traffic:")
    } else {
        check(false, "TunnelManager has no applyInnerTrafficLog()")
    }
    let tunnel = codeWithoutComments("VKTurnProxy/PacketTunnel/PacketTunnelProvider.swift")
    if let f = tunnel.range(of: "msg.hasPrefix(\"set_inner_traffic:\")"), let e = tunnel.range(of: "} else if", range: f.upperBound..<tunnel.endIndex) {
        check(String(tunnel[f.upperBound..<e.lowerBound]).contains("wgSetInnerTrafficLog(on ? 1 : 0)"),
              "the extension passes the message on to Go")
    } else {
        check(false, "the extension does not handle set_inner_traffic:")
    }
    // One key, both languages, both start paths.
    for go in ["WireGuardBridge/bridge.go", "WireGuardBridge/csqtt_bridge.go"] {
        check(source(go).contains("`json:\"inner_traffic_log"), "\(go) reads the key the app writes — inner_traffic_log")
    }
    check(source("WireGuardBridge/bridge.go").contains("//export wgSetInnerTrafficLog\nfunc wgSetInnerTrafficLog(")
          && source("WireGuardBridge/include/wireguard_turn.h").contains("void wgSetInnerTrafficLog(int32_t enabled);"),
          "Go exports the call the extension makes, and the bridge's header declares it to Swift")
    // A backup carries it both ways; Optional, so an older backup changes nothing.
    let backup = codeWithoutComments("VKTurnProxy/VKTurnProxy/BackupManager.swift")
    check(source("VKTurnProxy/VKTurnProxy/AppConfig.swift").contains("var innerTrafficLog: Bool? = nil")
          && backup.contains("d.object(forKey: \"innerTrafficLog\") as? Bool")
          && backup.contains("innerTrafficLog: innerTraffic,")
          && backup.contains("if let v = s.innerTrafficLog { d.set(v, forKey: \"innerTrafficLog\") }"),
          "a backup exports the switch and a restore sets it only when the backup has it")
}

// ───────────────────────────────────────────────────────────────────────────
// The seed carries every relay VK named (2026-11-18): a cold cache had ONE
// relay — the probe's answer and seeded_turn named the first alone — and a
// relay that answers TURN and does not forward left the bootstrap nowhere to go.
print("\nseed: every relay VK named travels with it")
do {
    let a = "203.0.113.11:19302", b = "203.0.113.12:19302"
    check(SeededTURNConfig.probeAddresses([a, b]) == [a, b], "a probe's list is taken in VK's order")
    check(SeededTURNConfig.probeAddresses([a, "", b, a, 7, NSNull()] as [Any]) == [a, b],
          "an empty entry, a repeat and a value that is no string are dropped")
    check(SeededTURNConfig.probeAddresses(nil).isEmpty && SeededTURNConfig.probeAddresses("x").isEmpty
          && SeededTURNConfig.probeAddresses([String]()).isEmpty,
          "a missing key, a value that is no list and an empty list are no list")

    let plain = SeededTURNConfig.object(address: a, username: "u", password: "p", addresses: [])
    check(plain.count == 3 && plain["address"] as? String == a && plain["username"] as? String == "u"
          && plain["password"] as? String == "p" && plain["addresses"] == nil,
          "without a list the seed object is the three fields it always was (a cached seed)")
    let full = SeededTURNConfig.object(address: a, username: "u", password: "p", addresses: [b, a, "", b])
    check(full["addresses"] as? [String] == [a, b] && full["address"] as? String == a,
          "with a list the seed's own relay stands first, each relay once, no empty entry")
    if let data = try? JSONSerialization.data(withJSONObject: ["seeded_turn": full]),
       let text = String(data: data, encoding: .utf8) {
        let red = ProxyConfigRedaction.redacted(text)
        check(red.contains("203.0.113.12") && !red.contains("\"p\""),
              "the config's log redaction keeps the relay list and still masks the password")
    } else {
        check(false, "the seed object does not serialise")
    }

    let tm = codeWithoutComments("VKTurnProxy/VKTurnProxy/TunnelManager.swift")
    check(tm.contains("addresses: SeededTURNConfig.probeAddresses(dict[\"turn_addresses\"])"),
          "the probe's answer is read for its relay list")
    check(tm.components(separatedBy: "seedAddresses = addrs").count - 1 == 2,
          "both pre-bootstrap paths (cookie and anonymous) keep the list a fresh probe named")
    check(tm.contains("return .seed(address: addr, username: user, password: pass, addresses: addrs)")
          && tm.contains("seedAddresses = addresses")
          && tm.contains("applyConfigurationAndStart(config: config, vkHostIPs: vkHostIPs, seededTURN: seed, seedAddresses: seedAddresses)"),
          "the start without UI (the card, a repair) carries a fresh probe's list too")
    check(tm.contains("seededTURN: seeded,\n                                                 seedAddresses: seedAddresses)")
          && tm.contains("buildProxyConfig(config: config, vkHostIPs: vkHostIPs, seededTURN: seededTURN, seedAddresses: seedAddresses)"),
          "the list reaches the proxy config through applyConfigurationAndStart")
    check(tm.contains("dict[\"seeded_turn\"] = SeededTURNConfig.object(address: s.address, username: s.username,")
          && tm.contains("password: s.password, addresses: seedAddresses)")
          && !tm.contains("\"address\": s.address"),
          "seeded_turn is built by SeededTURNConfig.object — never as a bare three-field literal")
    for go in ["WireGuardBridge/bridge.go", "WireGuardBridge/csqtt_bridge.go"] {
        check(source(go).contains("Addresses []string `json:\"addresses,omitempty\"`") && source(go).contains("proxy.SeedCreds("),
              "\(go) reads seeded_turn.addresses and builds the seed from it")
    }
    check(source("WireGuardBridge/bridge.go").contains("resp[\"turn_addresses\"] = creds.Addresses"),
          "Go's probe names every relay in turn_addresses — the key the app reads")
}

// The calls-only link (anton48/vk-turn-proxy-ios#119): `vkturnproxy://` with
// "type":"calls" replaces the GLOBAL call list and touches no server.
//
// 🚫 The kind is the envelope's `type` and nothing else — a connection payload
// without its server is refused, never read as a call list. The dispatch, the
// line rules, the wording and the write are in CallListLink.swift and are RUN
// here; the scans below pin only where they are plugged in.
do {
    func payload(_ json: String) -> Data { Data(json.utf8) }
    func kindOrError(_ json: String, version: Int = 1) -> Result<LinkPayloadKind, LinkPayloadError> {
        do { return .success(try LinkPayload.kind(of: payload(json), supportedVersion: version)) }
        catch let e as LinkPayloadError { return .failure(e) }
        catch { return .failure(.notJSON("other")) }
    }
    func isNotJSON(_ r: Result<LinkPayloadKind, LinkPayloadError>) -> Bool {
        if case .failure(.notJSON) = r { return true }
        return false
    }

    // — the dispatch —
    check(kindOrError(#"{"version":1,"type":"connection","settings":{}}"#) == .success(.connection),
          "type=connection is a connection link, whatever its settings hold")
    check(kindOrError(#"{"version":1,"type":"calls","settings":{}}"#) == .success(.calls),
          "type=calls is a call-list link")
    check(kindOrError(#"{"version":1,"type":"full","settings":{}}"#) == .failure(.unknownType("full")),
          "a backup's type is refused by name")
    check(kindOrError(#"{"version":1,"type":"Calls","settings":{}}"#) == .failure(.unknownType("Calls")),
          "the type is matched exactly")
    check(kindOrError(#"{"version":2,"type":"calls","settings":{}}"#) == .failure(.version(2)),
          "another schema version is refused before the type is looked at")
    check(kindOrError(#"{"version":2,"type":"nonsense"}"#) == .failure(.version(2)),
          "the version is judged first")
    check(isNotJSON(kindOrError(#"{"version":1,"settings":{}}"#)) && isNotJSON(kindOrError("not json")),
          "an envelope without a type, or no JSON at all, is a decode error")
    check(LinkPayloadError.unknownType("ab cd\n<x>!").errorDescription?.contains("'abcdx'") == true
          && LinkPayloadError.unknownType(String(repeating: "z", count: 90)).errorDescription?.contains(String(repeating: "z", count: 25)) == false,
          "the sender's type goes into the alert as letters and digits, and not much of it")

    // — one line: a VK call link or not —
    let tok = "TESTtoken000000000000000000000000000000000A"
    for good in ["https://vk.com/call/join/\(tok)", "https://vk.ru/call/join/\(tok)", "https://vk.me/join/\(tok)",
                 "https://m.vk.com/call/join/\(tok)", "https://www.vk.ru/call/join/\(tok)",
                 "HTTPS://VK.RU/call/join/\(tok)", "  https://vk.ru/call/join/\(tok)  ",
                 "https://vk.ru/call/join/" + String(repeating: "a", count: 16),
                 "https://vk.ru/call/join/" + String(repeating: "a", count: 128)] {
        check(CallListRules.callToken(good) != nil, "a VK call link is accepted: \(good.prefix(34))…")
    }
    check(CallListRules.callToken("https://vk.ru/call/join/\(tok)") == tok
          && CallListRules.callToken("https://vk.me/join/\(tok)") == tok,
          "the call's token is what comes back, whichever host named it")
    let bad: [(String, String)] = [
        ("http://vk.ru/call/join/\(tok)", "http"),
        ("vkturnproxy://vk.ru/call/join/\(tok)", "another scheme"),
        ("https://vk.ru.example/call/join/\(tok)", "a host that only begins like VK's"),
        ("https://evilvk.ru/call/join/\(tok)", "a host that only ends like VK's"),
        ("https://vk.ru@example.org/call/join/\(tok)", "VK's name as the user of another host"),
        ("https://user@vk.ru/call/join/\(tok)", "a user"),
        ("https://vk.ru:8443/call/join/\(tok)", "a port"),
        ("https://vk.ru/call/join/\(tok)?x=1", "a query"),
        ("https://vk.ru/call/join/\(tok)#frag", "a fragment"),
        ("https://vk.ru/call/join/\(tok)/more", "a longer path"),
        ("https://vk.ru/join/\(tok)", "vk.me's path on vk.ru"),
        ("https://vk.me/call/join/\(tok)", "vk.ru's path on vk.me"),
        ("https://www.m.vk.ru/call/join/\(tok)", "two prefixes"),
        ("https://vk.ru/call/join/" + String(repeating: "a", count: 15), "a token of 15"),
        ("https://vk.ru/call/join/" + String(repeating: "a", count: 129), "a token of 129"),
        ("https://vk.ru/call/join/TESTtoken.0000000000000000", "a dot in the token"),
        ("https://vk.ru/call/join/TESTtoken%410000000000000000", "an escape in the token"),
        ("https://vk.ru/call/join/TESTtoken0000000000000000é", "a letter outside ASCII"),
        (tok, "a bare token"),
        ("", "an empty line"),
        ("https://vk.ru/call/join/\(tok)\u{07}", "a control character behind the token"),
        ("https://vk.ru/call/join/TESTtoken 0000000000000000", "a space inside the token"),
        ("https://vk.ru/call/join/\(tok)\nhttps://vk.ru/call/join/\(tok)", "two links in one line's place"),
    ]
    for (line, what) in bad {
        check(CallListRules.callToken(line) == nil, "not a call link: \(what)")
    }

    // — the list —
    func accepted(_ list: String, vkAuth: Bool? = nil) -> Result<CallListImport, LinkPayloadError> {
        do { return .success(try CallListRules.accept(CallListSettings(vkLink: list, vkAuth: vkAuth))) }
        catch let e as LinkPayloadError { return .failure(e) }
        catch { return .failure(.notJSON("other")) }
    }
    func link(_ n: Int, host: String = "vk.ru") -> String {
        "https://\(host)/call/join/TESTtoken" + String(repeating: "0", count: 30) + String(format: "%04d", n)
    }
    check(accepted("  \(link(1)) \r\njunk line\n\n\(link(2))\n") == .success(CallListImport(links: [link(1), link(2)], skipped: 1, vkAuth: nil)),
          "the lines are trimmed, kept in order, a blank one is nothing and one that is no call link is counted and left out")
    check(accepted("\(link(1))\n\(link(1, host: "vk.com"))\n\(link(1))") == .success(CallListImport(links: [link(1)], skipped: 0, vkAuth: nil)),
          "a call named twice — by either host — is taken once, as first written, and is not a skipped line")
    check(accepted(link(1), vkAuth: true) == .success(CallListImport(links: [link(1)], skipped: 0, vkAuth: true))
          && accepted(link(1), vkAuth: false) == .success(CallListImport(links: [link(1)], skipped: 0, vkAuth: false)),
          "the cookie switch travels with the list")
    check(accepted("") == .failure(.noCallLinks(skipped: 0)) && accepted("junk\nmore junk") == .failure(.noCallLinks(skipped: 2)),
          "a payload with no call link is refused — and says how many lines it looked at")
    let twenty = (1...20).map { link($0) }.joined(separator: "\n")
    check((try? accepted(twenty).get())?.links.count == 20, "twenty call links are accepted")
    check(accepted(twenty + "\n" + link(21)) == .failure(.tooManyCallLinks(21)),
          "twenty-one are refused whole — a list cut short would look complete")
    check((try? accepted(twenty + "\n" + link(7, host: "vk.com")).get())?.links.count == 20,
          "the limit counts calls, not lines: a repeat does not push a list over it")
    check(CallListRules.maxLinks == 20, "the limit is twenty")

    // — a whole payload —
    func decoded(_ json: String) -> Result<CallListImport, LinkPayloadError> {
        do { return .success(try CallListRules.decode(payload(json))) }
        catch let e as LinkPayloadError { return .failure(e) }
        catch { return .failure(.notJSON("other")) }
    }
    check(decoded(#"{"version":1,"type":"calls","settings":{"vkLink":"\#(link(1))\n\#(link(2))","vkAuth":true}}"#)
            == .success(CallListImport(links: [link(1), link(2)], skipped: 0, vkAuth: true)),
          "a calls payload decodes into the list and the switch")
    check(decoded(#"{"version":1,"type":"calls","settings":{"vkLink":"\#(link(1))","peerAddress":"relay.example:1","privateKey":"k","serverName":"x"}}"#)
            == .success(CallListImport(links: [link(1)], skipped: 0, vkAuth: nil)),
          "🚫 whatever else a calls payload carries is not read — it cannot bring a server with it")
    if case .failure(.notJSON) = decoded(#"{"version":1,"type":"calls","settings":{"vkAuth":true}}"#) {} else {
        check(false, "a calls payload without vkLink is a decode error")
    }
    // The generator's own output (quick_link.py -calls, made-up tokens).
    let generated = "eyJzZXR0aW5ncyI6eyJ2a0xpbmsiOiJodHRwczovL3ZrLnJ1L2NhbGwvam9pbi9URVNUdG9rZW4wMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDBBXG5odHRwczovL3ZrLmNvbS9jYWxsL2pvaW4vVEVTVHRva2VuMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwQiJ9LCJ0eXBlIjoiY2FsbHMiLCJ2ZXJzaW9uIjoxfQ"
    if let data = Data(base64Encoded: generated + String(repeating: "=", count: (4 - generated.count % 4) % 4)) {
        check((try? LinkPayload.kind(of: data, supportedVersion: 1)) == .calls
              && (try? CallListRules.decode(data))?.links == ["https://vk.ru/call/join/TESTtoken000000000000000000000000000000000A",
                                                               "https://vk.com/call/join/TESTtoken000000000000000000000000000000000B"],
              "a link made by quick_link.py -calls is read as the generator wrote it")
    } else {
        check(false, "the generator's fixture is base64")
    }
    let py = source("quick_link.py")
    check(py.contains("CALLS_TYPE = \"calls\"") && py.contains("\"type\": CALLS_TYPE,") && py.contains("CALLS_MAX = 20")
          && py.contains("r\"https://(?:(?:www\\.|m\\.)?(?:vk\\.(?:com|ru)/call/join/|vk\\.me/join/)|(calls\\.myteam\\.mail\\.ru)/join/)([A-Za-z0-9_-]{16,128})\""),
          "quick_link.py writes the app's type, the app's limit and the app's line rule")

    // — the wording —
    let one = CallListImport(links: [link(1)], skipped: 0, vkAuth: nil)
    let m0 = CallListRules.message(for: one, currentList: "", currentVKAuth: false)
    check(m0 == "Replace the VK call links with the 1 from this link? This device has none now. No server is added or changed.",
          "the confirmation says what replaces what and that no server is touched")
    let m3 = CallListRules.message(for: CallListImport(links: [link(1), link(2)], skipped: 0, vkAuth: nil),
                                   currentList: "\(link(5))\n \n\(link(6))\n\(link(7))", currentVKAuth: false)
    check(m3.contains("with the 2 from this link") && m3.contains("The 3 on this device will be removed."),
          "it counts the links on the device as the app reads them — blank lines are none")
    check(CallListRules.message(for: CallListImport(links: [link(1)], skipped: 1, vkAuth: nil), currentList: "", currentVKAuth: false)
            .contains(" 1 line of the link is not a VK call link and will be skipped.")
          && CallListRules.message(for: CallListImport(links: [link(1)], skipped: 2, vkAuth: nil), currentList: "", currentVKAuth: false)
            .contains(" 2 lines of the link are not VK call links and will be skipped.")
          && !m0.contains("skipped"),
          "skipped lines are said, with their number, and only when there are any")
    let trust = "your signed-in VK account joins these calls"
    func msg(_ link: Bool?, _ current: Bool) -> String {
        CallListRules.message(for: CallListImport(links: ["x"], skipped: 0, vkAuth: link), currentList: "", currentVKAuth: current)
    }
    check(msg(true, false).contains("Turns \"Use VK account (cookie) auth\" ON.") && msg(true, false).contains(trust),
          "a link that switches cookie auth on says so, and says whose account will join")
    check(msg(false, true).contains("Turns \"Use VK account (cookie) auth\" OFF.") && !msg(false, true).contains(trust),
          "a link that switches it off says so — and the account sentence is not for a mode being left")
    check(!msg(nil, true).contains("Turns") && msg(nil, true).contains(trust)
          && !msg(true, true).contains("Turns") && msg(true, true).contains(trust),
          "with cookie auth staying on nothing is said to turn, and the account sentence stands")
    check(!msg(nil, false).contains("Turns") && !msg(nil, false).contains(trust)
          && !msg(false, false).contains("Turns") && !msg(false, false).contains(trust),
          "with cookie auth staying off neither is said")
    // «that switch» needs the sentence that names the switch right in front of
    // it — and that sentence is said only when the link CHANGES the switch.
    let that = "With that switch on, " + trust
    let named = "\"Use VK account (cookie) auth\" is on: " + trust
    check(msg(true, false).contains("Turns \"Use VK account (cookie) auth\" ON. " + that) && !msg(true, false).contains(" is on:"),
          "behind the sentence that turns the switch on, «that switch» is the one just named")
    check(msg(nil, true).contains(named) && msg(true, true).contains(named)
          && !msg(nil, true).contains("that switch") && !msg(true, true).contains("that switch"),
          "🚨 with the switch already on nothing above has named it — the account sentence names it itself")
    check(source("VKTurnProxy/VKTurnProxy/ContentView.swift").contains("Toggle(\"Use VK account (cookie) auth\", isOn:"),
          "…by the very label the switch carries in Settings")
    check(CallListRules.receipt(new: 2, old: 5) == "VK call links replaced: 2 now (5 before). No server was added or changed. Reconnect to use them.",
          "the receipt gives both counts and says a reconnect is needed")

    // — the write —
    let d = freshDefaults("calllist-apply")
    d.set("\(link(5))\n\(link(6))\n\(link(7))", forKey: "vkLink")
    d.set("kept", forKey: "peerAddress")
    let old = CallListRules.apply(CallListImport(links: [link(1), link(2)], skipped: 3, vkAuth: nil), to: d)
    check(old == 3 && d.string(forKey: "vkLink") == "\(link(1))\n\(link(2))",
          "the list is REPLACED — one link a line, nothing of the old one left — and the old count comes back")
    check(d.object(forKey: "VKAuth") == nil && d.string(forKey: "peerAddress") == "kept",
          "a link without the switch leaves it as it was, and nothing else is written")
    CallListRules.apply(CallListImport(links: [link(3)], skipped: 0, vkAuth: true), to: d)
    check(d.object(forKey: "VKAuth") as? Bool == true && d.string(forKey: "vkLink") == link(3), "a link with the switch on sets it")
    CallListRules.apply(CallListImport(links: [link(3)], skipped: 0, vkAuth: false), to: d)
    check(d.object(forKey: "VKAuth") as? Bool == false, "and with it off clears it")
    check(CallListRules.vkLinkKey == "vkLink" && CallListRules.vkAuthKey == "VKAuth"
          && source("VKTurnProxy/VKTurnProxy/TunnelManager.swift").contains("d.string(forKey: \"vkLink\")")
          && source("VKTurnProxy/VKTurnProxy/TunnelManager.swift").contains("useCookieAuth: d.bool(forKey: \"VKAuth\")"),
          "the keys written are the ones the tunnel's config is built from")

    // — where it is plugged in (scans) —
    let backup = source("VKTurnProxy/VKTurnProxy/BackupManager.swift")
    let b64Body: String = {
        guard let a = backup.range(of: "private static func parseConnectionLinkBase64("),
              let z = backup.range(of: "// MARK: - amurcanov wdtt:// compat link", range: a.upperBound..<backup.endIndex) else { return "" }
        return String(backup[a.lowerBound..<z.lowerBound])
    }()
    check(!b64Body.isEmpty && inOrder(b64Body, ["switch try LinkPayload.kind(of: data, supportedVersion: supportedConfigVersion) {",
                                                "case .calls:",
                                                "return .calls(try CallListRules.decode(data))",
                                                "return .connection(try JSONDecoder().decode(ConnectionLink.self, from: data))"]),
          "the parser asks the envelope's type first and decodes the settings of that kind alone")
    check(b64Body.contains("if case .version(let v) = e { throw BackupError.versionMismatch(v) }"),
          "another schema version keeps its own error")
    check(backup.contains("static func parseConnectionLink(from url: URL) throws -> ImportedLink {")
          && backup.contains("static func parseConnectionLinkString(_ raw: String) throws -> ImportedLink {")
          && backup.contains("enum ImportedLink {\n    case connection(ConnectionLink)\n    case calls(CallListImport)\n}"),
          "a tapped link and a pasted one both come back as one of the two kinds")
    let appConfig = source("VKTurnProxy/VKTurnProxy/AppConfig.swift")
    check(appConfig.contains("    let vkLink: String\n    let peerAddress: String\n"),
          "🚫 a connection link's vkLink and peerAddress stay required — a link without its server is an error, not a call list")
    let applyBody: String = {
        guard let a = backup.range(of: "static func applyCallListLink("),
              let z = backup.range(of: "/// Strip ASCII control characters", range: a.upperBound..<backup.endIndex) else { return "" }
        return String(backup[a.lowerBound..<z.lowerBound])
    }()
    check(applyBody.contains("let old = CallListRules.apply(imp, to: UserDefaults.standard)")
          && !applyBody.contains("ServerStore") && !applyBody.contains("ServerProfile"),
          "applying a call list writes the globals through the one rule and touches no server")
    check(applyBody.contains("SharedLogger.shared.log(") && !applyBody.contains("imp.links.joined") && !applyBody.contains("\\(imp.links)"),
          "its log line carries the counts and never a call link")
    let prompt = source("VKTurnProxy/VKTurnProxy/ConnectionLinkImport.swift")
    check(prompt.contains("static func message(for imported: ImportedLink) -> String {")
          && prompt.contains("return CallListRules.message(for: imp,")
          && prompt.contains("currentList: d.string(forKey: CallListRules.vkLinkKey) ?? \"\",")
          && prompt.contains("currentVKAuth: d.bool(forKey: CallListRules.vkAuthKey))"),
          "the confirmation for a call list is the rule's, fed with what the device holds now")
    check(prompt.contains("static func apply(_ imported: ImportedLink) -> String {")
          && inOrder(prompt, ["case .calls(let imp):\n            let old = BackupManager.applyCallListLink(imp)",
                              "return CallListRules.receipt(new: imp.links.count, old: old)"]),
          "Import applies a call list through the one path and shows its receipt")
    check(prompt.contains("@State private var pending: ImportedLink?")
          && source("VKTurnProxy/VKTurnProxy/ContentView.swift").contains("@State private var pendingConnectionLink: ImportedLink? = nil"),
          "both presenters — the tapped link's and the pasted one's — hold either kind")
}

// ---------------------------------------------------------------------------
// VK WorkSpace call links (2026-12-06).
//
// A second KIND of call link: `https://calls.myteam.mail.ru/join/<code>`,
// joined as a guest with no VK account. Go mints for it by its own front
// (pkg/proxy/creds_workspace.go) and tells the kind by the link's HOST, so
// the app must hand Go the LINK — its code alone would be read as a VK call
// id — and must keep such lines out of cookie mode. The rules are in
// CallListLink.swift and are RUN here; the scans pin where they are plugged in.
do {
    let code = "WScode" + String(repeating: "0", count: 49) + "Z"      // 56 characters
    let ws = "https://calls.myteam.mail.ru/join/\(code)"
    let vk = "https://vk.ru/call/join/\(code)"

    // — one line, strictly (what a calls-only link may carry) —
    check(CallListRules.callLink(ws)?.kind == .workspace && CallListRules.callLink(ws)?.token == code
          && CallListRules.callToken(ws) == code,
          "a WorkSpace call link is a call link of its own kind, its code the token")
    check(CallListRules.callLink(vk)?.kind == .vk && CallListRules.callLink("https://vk.me/join/\(code)")?.kind == .vk,
          "a VK call link stays VK's kind")
    check(CallListRules.callLink("HTTPS://CALLS.MyTeam.Mail.RU/join/\(code)")?.kind == .workspace,
          "the WorkSpace host is matched without case")
    let notWS: [(String, String)] = [
        ("https://www.calls.myteam.mail.ru/join/\(code)", "a www. in front of the WorkSpace host"),
        ("https://m.calls.myteam.mail.ru/join/\(code)", "an m. in front of the WorkSpace host"),
        ("https://calls.myteam.mail.ru/call/join/\(code)", "VK's long path on the WorkSpace host"),
        ("http://calls.myteam.mail.ru/join/\(code)", "http"),
        ("https://calls.myteam.mail.ru:8443/join/\(code)", "a port"),
        ("https://calls.myteam.mail.ru/join/\(code)?x=1", "a query"),
        ("https://user@calls.myteam.mail.ru/join/\(code)", "a user"),
        ("https://calls.myteam.mail.ru@example.org/join/\(code)", "the host as the user of another"),
        ("https://calls.myteam.mail.ru.example.org/join/\(code)", "a host that only begins like it"),
        ("https://xcalls.myteam.mail.ru/join/\(code)", "a host that only ends like it"),
        ("https://myteam.mail.ru/join/\(code)", "the WorkSpace site's own host"),
        ("https://calls.myteam.mail.ru/join/" + String(repeating: "a", count: 15), "a code of 15"),
        ("https://calls.myteam.mail.ru/join/\(code)/more", "a longer path"),
    ]
    for (line, what) in notWS {
        check(CallListRules.callLink(line) == nil, "not a WorkSpace call link: \(what)")
    }

    // — the list: the kind is part of a call's name, and WorkSpace lines are counted —
    let both = try? CallListRules.accept(CallListSettings(vkLink: "\(vk)\n\(ws)\n\(ws)\njunk\n"))
    check(both == CallListImport(links: [vk, ws], skipped: 1, vkAuth: nil, workspace: 1),
          "a VK token and a WorkSpace code spelled alike are two calls; a WorkSpace link named twice is taken once and counted once")
    check((try? CallListRules.accept(CallListSettings(vkLink: vk)))?.workspace == 0,
          "a list of VK links counts no WorkSpace link")

    // — the wording —
    let note = ": joined as a guest, with no VK account — used when first in the list with the cookie switch OFF, and not used with it ON."
    check(CallListRules.message(for: CallListImport(links: [ws], skipped: 0, vkAuth: nil, workspace: 1), currentList: "", currentVKAuth: false)
          == "Replace the VK call links with the 1 from this link? This device has none now. No server is added or changed. It is a VK WorkSpace link" + note,
          "the confirmation says what a lone WorkSpace link is")
    check(CallListRules.workspaceNote(2, of: 2) == "They are VK WorkSpace links" + note
          && CallListRules.workspaceNote(1, of: 3) == "1 of them is a VK WorkSpace link" + note
          && CallListRules.workspaceNote(2, of: 3) == "2 of them are VK WorkSpace links" + note,
          "the note counts the WorkSpace links among the rest")
    check(!CallListRules.message(for: CallListImport(links: [vk], skipped: 0, vkAuth: nil), currentList: "", currentVKAuth: false).contains("WorkSpace")
          && CallListRules.message(for: CallListImport(links: [vk, ws], skipped: 0, vkAuth: true, workspace: 1), currentList: "", currentVKAuth: false)
              .hasSuffix("import call links only from someone you trust. 1 of them is a VK WorkSpace link" + note),
          "no WorkSpace link, no note; with one, the note closes the confirmation")

    // — the kind by the HOST alone, leniently: what Go's parseCallLink decides
    //   for the same strings (pkg/proxy TestParseCallLink) —
    let lenient: [(String, Bool)] = [
        (ws, true), (ws + "/", true), (ws + "?utm=1#frag", true), ("  " + ws + "\n", true),
        ("http://calls.myteam.mail.ru/join/\(code)", true), ("calls.myteam.mail.ru/join/\(code)", true),
        ("https://CALLS.MyTeam.Mail.RU/join/\(code)", true), ("https://calls.myteam.mail.ru:443/join/\(code)", true),
        ("https://calls.myteam.mail.ru/join/", true), ("https://calls.myteam.mail.ru/", true),
        ("https://calls.myteam.mail.ru/call/join/\(code)", true), ("https://calls.myteam.mail.ru/join/a%2Fb", true),
        ("https://calls.myteam.mail.ru/join/a.b", true),
        ("https://vk.ru/call/join/hO-B7Xq?x=1", false), ("https://vk.com/call/join/abc/", false), ("https://vk.me/join/abc#f", false),
        ("vk.com/call/join/abc", false), ("hO-B7Xq", false), ("", false),
        ("https://example.net/join/\(code)", false), ("https://notcalls.myteam.mail.ru/join/\(code)", false),
        ("https://calls.myteam.mail.ru.example.net/join/\(code)", false),
        ("https://calls.myteam.mail.ru@example.net/join/\(code)", false), ("https://user@calls.myteam.mail.ru/join/\(code)", false),
    ]
    for (link, want) in lenient {
        check(CallListRules.isWorkspaceLink(link) == want,
              "the kind by the host — \(want ? "WorkSpace's" : "not WorkSpace's"): \(link.replacingOccurrences(of: code, with: "<code>").prefix(60))")
    }

    // — what the probe is handed —
    check(CallListRules.probeLinkID(ws) == ws && CallListRules.probeLinkID("  \(ws)?x=1 \n") == "\(ws)?x=1"
          && CallListRules.probeLinkID("calls.myteam.mail.ru/join/\(code)") == "calls.myteam.mail.ru/join/\(code)",
          "a WorkSpace link goes to the probe WHOLE (trimmed) — its code alone would be read as a VK call id")
    check(CallListRules.probeLinkID("https://vk.ru/call/join/abcDEF") == "abcDEF" && CallListRules.probeLinkID("https://vk.me/join/abcDEF") == "abcDEF"
          && CallListRules.probeLinkID("") == "" && CallListRules.probeLinkID("https://user@calls.myteam.mail.ru/join/\(code)") == code,
          "a VK link goes as its last path component, as it always did — and so does whatever is not WorkSpace's")

    // — cookie mode's lines and the field's caption —
    check(CallListRules.cookieModeLines([vk, ws, "https://vk.me/join/abc", "calls.myteam.mail.ru/join/x"]) == [vk, "https://vk.me/join/abc"]
          && CallListRules.cookieModeLines([ws]).isEmpty,
          "cookie mode's lines are VK's: a WorkSpace line is not one")
    check(CallListRules.fieldNote(lines: [vk, ws], cookieAuth: true) == "1 VK WorkSpace link in the list is not used in cookie mode."
          && CallListRules.fieldNote(lines: [ws, ws + "x", vk], cookieAuth: true) == "2 VK WorkSpace links in the list are not used in cookie mode."
          && CallListRules.fieldNote(lines: [vk], cookieAuth: true) == nil,
          "with the cookie switch on, the caption counts the WorkSpace lines that are not used")
    check(CallListRules.fieldNote(lines: [ws, vk], cookieAuth: false) == "VK WorkSpace link: joined as a guest, with no VK account."
          && CallListRules.fieldNote(lines: [vk, ws], cookieAuth: false) == nil
          && CallListRules.fieldNote(lines: [], cookieAuth: false) == nil,
          "with the switch off the FIRST line is the one used: the caption speaks only of a WorkSpace link there")

    // — the same hosts as Go's —
    let goWS = source("pkg/proxy/creds_workspace.go")
    check(goWS.contains("workspaceCallsHost = \"\(CallListRules.workspaceCallsHost)\"")
          && goWS.contains("workspaceAPIBase = \"https://\(CallListRules.workspaceAPIHost)/"),
          "🚨 the WorkSpace calls host and API host are the ones Go's front names (creds_workspace.go)")
    check(goWS.contains("workspaceOKAPIServer = \"https://\(CallListRules.callAPIHost)\"\n"),
          "🚨 the call API host the app resolves before a connect is the one Go's fronts ask (creds_workspace.go's workspaceOKAPIServer)")
    check(source("pkg/proxy/creds_vkcalls.go").contains("\tvkCallsAPIHost = \"\(CallListRules.vkCallsAPIHost)\"\n"),
          "🚨 the VK Calls API host the app resolves is the one Go's anonymous path asks first (creds_vkcalls.go's vkCallsAPIHost)")

    // — where it is plugged in —
    let tm = source("VKTurnProxy/VKTurnProxy/TunnelManager.swift")
    check(tm.components(separatedBy: "let linkID = CallListRules.probeLinkID(config.vkLink)").count - 1 == 2
          && !tm.contains("URL(string: config.vkLink)?.lastPathComponent"),
          "both probes — the connect's and the UI-less one — take the link id from the one rule, never from the last path component")
    check(tm.contains("cookieLinks: CallListRules.cookieModeLines(lines),"),
          "the lines handed to cookie mode, and counted for its connection cap, are VK's")
    // — the names resolved before a start: the rule, run —
    do {
        let ws = "https://\(CallListRules.workspaceCallsHost)/join/0123456789abcdefghij"
        let vk = "https://vk.ru/call/join/0123456789abcdefghij"
        let always = ["login.vk.ru", "api.vk.ru", "id.vk.ru", CallListRules.callAPIHost]
        check(CallListRules.isWorkspaceLink(ws) && !CallListRules.isWorkspaceLink(vk), "(the two fixtures are a WorkSpace link and a VK one)")
        check(CallListRules.hostsResolvedBeforeStart(useCookieAuth: true, link: vk, overrideHosts: []) == always
              && CallListRules.hostsResolvedBeforeStart(useCookieAuth: true, link: ws, overrideHosts: []) == always,
              "in cookie mode a start resolves VK's own three hosts and the call API — every mint path ends at it (issue #133) — and no front's host, whatever the first line")
        check(CallListRules.hostsResolvedBeforeStart(useCookieAuth: false, link: ws, overrideHosts: []) == always + [CallListRules.workspaceAPIHost],
              "with the cookie switch off and a WorkSpace link first, the WorkSpace API host is resolved too — and not the VK Calls one")
        check(CallListRules.hostsResolvedBeforeStart(useCookieAuth: false, link: vk, overrideHosts: []) == always + [CallListRules.vkCallsAPIHost]
              && CallListRules.hostsResolvedBeforeStart(useCookieAuth: false, link: "", overrideHosts: []) == always + [CallListRules.vkCallsAPIHost],
              "with the cookie switch off and any other first line, the VK Calls API host is — the anonymous path's first three requests go to it")
        check(CallListRules.hostsResolvedBeforeStart(useCookieAuth: false, link: vk, overrideHosts: ["relay.example.org", "api.vk.ru", "relay.example.org"])
              == always + [CallListRules.vkCallsAPIHost, "relay.example.org"],
              "the override's names come last, each once, and a name already in the list is not asked twice")
    }
    // — and where the rule is plugged in: ONE pre-resolution for both ways a start begins —
    check(tm.components(separatedBy: "CallListRules.hostsResolvedBeforeStart(").count - 1 == 1
          && tm.components(separatedBy: "self.resolveVKHosts(").count - 1 == 1
          && tm.components(separatedBy: "self.resolveHost(").count - 1 == 1,
          "the names are chosen and resolved in one place of TunnelManager (preResolveHosts)")
    check(tm.components(separatedBy: "await preResolveHosts(config: config, within: ").count - 1 == 2
          && tm.contains("let vkHostIPs = await preResolveHosts(config: config, within: nil)\n")
          && tm.contains("let vkHostIPs = await preResolveHosts(config: config, within: Self.uiLessPreResolveBudget)\n"),
          "🚨 both ways a start begins make it — the Connect button's unbounded, the one without UI (the card's switch, a DIRECT repair) inside a bound")
    do {
        var uiLess = false
        if let sw = tm.range(of: "func switchAndReconnect(") {
            let body = String(tm[sw.upperBound...]).prefix(7000)
            if let stop = body.range(of: "await awaitTerminal()"),
               let pre = body.range(of: "await preResolveHosts(config: config, within: Self.uiLessPreResolveBudget)"),
               let probe = body.range(of: "await probeFreshCredWithoutUI(config: config, vkHostIPs: vkHostIPs)"),
               let start = body.range(of: "try await applyConfigurationAndStart(config: config, vkHostIPs: vkHostIPs, seededTURN: seed") {
                uiLess = stop.lowerBound < pre.lowerBound && pre.lowerBound < probe.lowerBound && probe.lowerBound < start.lowerBound
            }
        }
        check(uiLess, "🚨 the start without UI resolves behind the stop of the old tunnel and hands the addresses to its probe AND to the extension")
    }
    check(tm.contains("switch await probeVKCreds(linkID: linkID, vkHostIPsJSON: Self.hostIPsJSON(vkHostIPs)) {")
          && !tm.contains("vkHostIPsJSON: \"\""),
          "the UI-less probe is handed the addresses — no probe is called with an empty list spelled out")
    check(!tm.contains("vkHostIPs: [String: [String]] = [:]")
          && tm.components(separatedBy: "vkHostIPs: [String: [String]],\n").count - 1 == 2,
          "🚨 neither the start nor the config builder has a default for the addresses: a caller cannot leave them out")
    // — the bounded lookups, run —
    do {
        let t0 = Date()
        let fast = BoundedLookups.gather(["a.example", "b.example", "none.example"], within: 5) { $0 == "none.example" ? [] : ["192.0.2.1", $0] }
        let quick = Date().timeIntervalSince(t0)
        check(fast == ["a.example": ["192.0.2.1", "a.example"], "b.example": ["192.0.2.1", "b.example"]],
              "bounded lookups return every name's answer, and no entry for a name with none")
        check(quick < 2, "…as soon as the last lookup is back — not at the bound (took \(quick) s of 5)")
        let t1 = Date()
        let partial = BoundedLookups.gather(["slow.example", "a.example", "slow2.example", "b.example"], within: 0.4) { name in
            if name.hasPrefix("slow") { Thread.sleep(forTimeInterval: 3) }
            return ["192.0.2.2"]
        }
        let bounded = Date().timeIntervalSince(t1)
        check(partial == ["a.example": ["192.0.2.2"], "b.example": ["192.0.2.2"]],
              "🚨 a lookup that is still out at the bound is left out — the names that answered are returned (got \(partial.keys.sorted()))")
        check(bounded >= 0.35 && bounded < 2, "🚨 …at the bound, not when the slow lookup comes back (took \(bounded) s; the bound 0.4, the slow lookup 3)")
        let t2 = Date()
        // Four lookups of half a second: about 0.5 s side by side, 2 s one
        // after another — the line between them a second from either.
        let serial = BoundedLookups.gather(["a.example", "b.example", "c.example", "d.example"], within: 10) { _ in
            Thread.sleep(forTimeInterval: 0.5)
            return ["192.0.2.3"]
        }
        let together = Date().timeIntervalSince(t2)
        check(serial.count == 4 && together < 1.5, "the lookups run at once, not one after another (four of 0.5 s took \(together) s)")
    }
    let settingsView = source("VKTurnProxy/VKTurnProxy/ContentView.swift")
    let editView = source("VKTurnProxy/VKTurnProxy/ServerEditView.swift")
    let cap = "TunnelConfig.cookieConnCap(callLinks: CallListRules.cookieModeLines(vkLinkLines).count)"
    check(settingsView.contains(cap) && editView.contains(cap)
          && !settingsView.contains("cookieConnCap(callLinks: vkLinkLines.count)") && !editView.contains("cookieConnCap(callLinks: vkLinkLines.count)")
          && settingsView.contains("let n = CallListRules.cookieModeLines(vkLinkLines).count"),
          "the cookie-mode cap and the count under the field are of VK lines on both screens")
    check(settingsView.contains("if let note = CallListRules.fieldNote(lines: vkLinkLines, cookieAuth: vkAuthEnabled) {\n                    Text(note)"),
          "the field shows the WorkSpace caption from the one rule")
    let pyWS = source("quick_link.py")
    check(pyWS.contains("(calls\\.myteam\\.mail\\.ru)/join/)([A-Za-z0-9_-]{16,128})\"")
          && pyWS.contains("elif (bool(m.group(1)), m.group(2)) not in seen:") && pyWS.contains("seen.add((bool(m.group(1)), m.group(2)))"),
          "quick_link.py -calls takes a WorkSpace link by the app's line rule and names a call by its kind and token")
}

// MARK: - "Get WorkSpace call URL": a guest-made call's link put first in the list (2026-12-06)
//
// A press asks the app's Go library to create a VK WorkSpace call as a guest
// (wgCreateWorkspaceCall) and puts the link it answers with FIRST in the call
// list. What the answer means, what becomes of the list and what the line
// under the control says are one value type, RUN here; the scans pin where it
// is plugged in — the control, the bridge call, the export and the words the
// two sides exchange.
do {
    print("\n— the WorkSpace call control: the answer, the list, the words")
    let code = "AbCdEf0123456789_xyz-XYZ"
    let ws = "https://calls.myteam.mail.ru/join/\(code)"
    let vk = "https://vk.ru/call/join/abcDEFabcDEFabcDEF"
    func answer(_ fields: [String: Any]) -> String {
        String(data: try! JSONSerialization.data(withJSONObject: fields), encoding: .utf8)!
    }
    let notReadWhy = "VK answered with a link this app does not read as a VK WorkSpace call link"
    let noAnswerWhy = "the app's network library gave no readable answer"
    // A failure of this side's own making is said in the log in its own words.
    let notRead = WorkspaceCallCreation.Outcome.failed(notReadWhy, log: notReadWhy)
    let noAnswer = WorkspaceCallCreation.Outcome.failed(noAnswerWhy, log: noAnswerWhy)

    // — the answer's reading —
    check(WorkspaceCallCreation.outcome(bridgeAnswer: answer(["status": "ok", "link": ws])) == .created(link: ws)
          && WorkspaceCallCreation.outcome(bridgeAnswer: answer(["status": "ok", "link": "  \(ws)\n"])) == .created(link: ws),
          "an ok answer with a WorkSpace call link is a created call, the link trimmed")
    for (what, link) in [
        ("a VK call link", vk),
        ("the calls host over http", "http://calls.myteam.mail.ru/join/\(code)"),
        ("a link with a query", ws + "?x=1"),
        ("a code too short for a call link", "https://calls.myteam.mail.ru/join/abc"),
        ("another host", "https://example.org/join/\(code)"),
        ("a bare code", code),
        ("nothing", ""),
    ] {
        check(WorkspaceCallCreation.outcome(bridgeAnswer: answer(["status": "ok", "link": link])) == notRead,
              "🚨 an ok answer is refused when the list's own rule does not read its link as WorkSpace's: \(what)")
    }
    check(WorkspaceCallCreation.outcome(bridgeAnswer: answer(["status": "ok"])) == notRead,
          "an ok answer with no link is refused")
    check(WorkspaceCallCreation.outcome(bridgeAnswer: answer(["status": "captcha", "message": "workspace create: a captcha is asked"])) == .captcha,
          "a captcha answer is a captcha, whatever its words")
    let raw = "workspace step1 (auth/guest): Post \"https://api.example.invalid/x\": dial tcp: lookup api.example.invalid: no such host"
    let rawSaid = "step1 (auth/guest): network error (no such host)"
    check(WorkspaceCallCreation.outcome(bridgeAnswer: answer(["status": "network", "kind": " no such host ", "message": " \(raw)\n", "log": " \(rawSaid)\n"]))
            == .network(kind: "no such host", detail: raw, log: rawSaid)
          && WorkspaceCallCreation.outcome(bridgeAnswer: answer(["status": "network"])) == .network(kind: "", detail: "", log: ""),
          "🚨 the network's own failure is read as that — its kind, the library's text and the library's words for the log, each trimmed")
    // The service's own text inside a refusal — it has quoted the session key.
    let quoted = "SECRET-QUOTED-BY-THE-SERVICE"
    let refusal = "workspace step4 (auth.anonymLogin): okcdn error 102: PARAM_SESSION_KEY : session_key \(quoted) is not valid"
    let refusalSaid = "step4 (auth.anonymLogin): okcdn error 102"
    check(WorkspaceCallCreation.outcome(bridgeAnswer: answer(["status": "error", "message": refusal, "log": " \(refusalSaid) "])) == .failed(refusal, log: refusalSaid)
          && WorkspaceCallCreation.outcome(bridgeAnswer: answer(["status": "error", "message": refusal])) == .failed(refusal, log: ""),
          "🚨 an error carries its text for the screen and, apart from it, the library's words for the log — none when the library sent none")
    check(WorkspaceCallCreation.outcome(bridgeAnswer: answer(["status": "error", "message": raw])) == .failed(raw),
          "an error whose WORDS speak of the network is an error: the status says whose failure it is")
    check(WorkspaceCallCreation.outcome(bridgeAnswer: answer(["status": "error", "message": " workspace step1 (auth/guest): status 40000 \n"]))
            == .failed("workspace step1 (auth/guest): status 40000")
          && WorkspaceCallCreation.outcome(bridgeAnswer: answer(["status": "error"])) == .failed("no reason was given")
          && WorkspaceCallCreation.outcome(bridgeAnswer: answer(["status": "something new", "link": ws])) == .failed("no reason was given"),
          "an error is said in its own words; a status this side does not know is an error and creates nothing")
    check(WorkspaceCallCreation.outcome(bridgeAnswer: nil) == noAnswer
          && WorkspaceCallCreation.outcome(bridgeAnswer: "not json") == noAnswer
          && WorkspaceCallCreation.outcome(bridgeAnswer: "[1]") == noAnswer,
          "no answer, or one that is no JSON object, is said as that")

    // — the one insert-first rule —
    check(CallListRules.insertingFirst(ws, into: [vk]) == ws + "\n" + vk
          && CallListRules.insertingFirst("  \(ws)\n", into: []) == ws
          && CallListRules.insertingFirst(vk, into: [ws, "x"]) == vk + "\n" + ws + "\nx",
          "a made link goes first, trimmed, and the other lines are kept in their order")
    check(CallListRules.insertingFirst(ws, into: [vk, ws]) == nil && CallListRules.insertingFirst(" \(ws) ", into: [ws]) == nil,
          "a link that is a line of the list already changes nothing")

    // — what a press does —
    let created = WorkspaceCallCreation.Outcome.created(link: ws)
    check(WorkspaceCallCreation.apply(created, to: [vk], cookieAuth: false)
            == WorkspaceCallCreation.Applied(list: ws + "\n" + vk, status: "Call created and added as the first link. The next connect joins it as a guest."),
          "a created call: its link first, and with the cookie switch off the line says the next connect joins it")
    check(WorkspaceCallCreation.apply(created, to: [vk], cookieAuth: true)
            == WorkspaceCallCreation.Applied(list: ws + "\n" + vk, status: "Call created and added as the first link. It is not used while “Use VK account (cookie) auth” is on."),
          "with the cookie switch on the link is stored all the same and the line says it is not used")
    check(WorkspaceCallCreation.apply(created, to: [ws], cookieAuth: false)
            == WorkspaceCallCreation.Applied(list: nil, status: "VK returned a link that is already in the list."),
          "a link already in the list leaves the list alone and says so")
    check(WorkspaceCallCreation.apply(.captcha, to: [vk], cookieAuth: false)
            == WorkspaceCallCreation.Applied(list: nil, status: "VK asked for a captcha. No call link was obtained. Try again later or from another network.")
          && WorkspaceCallCreation.apply(.failed("why"), to: [vk], cookieAuth: false)
            == WorkspaceCallCreation.Applied(list: nil, status: "No call link was obtained: why"),
          "a captcha and a failure change no list and say what happened — each as a link not obtained, never as a call not created: a captcha may answer the repeat of a creation that was taken")
    let noNetwork = WorkspaceCallCreation.apply(.network(kind: "no such host", detail: raw), to: [vk], cookieAuth: false)
    check(noNetwork == WorkspaceCallCreation.Applied(list: nil, status: "No call link was obtained: a network error (no such host). Check the connection and try again.\n" + raw)
          && WorkspaceCallCreation.apply(.network(kind: "", detail: ""), to: [vk], cookieAuth: true)
            == WorkspaceCallCreation.Applied(list: nil, status: "No call link was obtained: a network error. Check the connection and try again."),
          "🚨 the network's failure is said in words first — the kind in them, the library's text on a line behind — and changes no list")
    check(WorkspaceCallCreation.creatingStatus == "Creating a VK WorkSpace call…", "the line while a creation is under way")

    // — a press that added no link does not look like one that did —
    check(!WorkspaceCallCreation.apply(created, to: [vk], cookieAuth: false).isWarning
          && !WorkspaceCallCreation.apply(created, to: [vk], cookieAuth: true).isWarning,
          "the line of a created call is no warning, with the cookie switch off or on")
    for (what, outcome) in [("a captcha", WorkspaceCallCreation.Outcome.captcha), ("a failure", .failed("why")),
                            ("the network's failure", .network(kind: "no such host", detail: raw)),
                            ("a link that is in the list already", .created(link: vk))] {
        check(WorkspaceCallCreation.apply(outcome, to: [vk], cookieAuth: false).isWarning,
              "🚨 a press that added no link is a WARNING, not the quiet line of a created call: \(what)")
    }

    // — the press and its outcome are lines of the log —
    let made = WorkspaceCallCreation.apply(created, to: [vk], cookieAuth: false)
    check(WorkspaceCallCreation.pressLogLine == "[UI] user pressed Get WorkSpace call URL", "a press that begins a creation has its line of the log")
    let madeLine = WorkspaceCallCreation.logLine(created, made)
    check(madeLine == "[UI] Get WorkSpace call URL: Call created and added as the first link. The next connect joins it as a guest."
          && !madeLine.contains(code) && !madeLine.contains("calls.myteam"),
          "🚨 a created call is a line of the log that carries nothing of its link")
    let captchaLine = WorkspaceCallCreation.logLine(.captcha, WorkspaceCallCreation.apply(.captcha, to: [vk], cookieAuth: false))
    check(captchaLine == "[UI] Get WorkSpace call URL: VK asked for a captcha. No call link was obtained. Try again later or from another network.",
          "a captcha is a line of the log in the screen's words — they are this side's own")
    // 🚨 The library's TEXT of a failure never reaches the log: it may be the
    // service's own, and the log is what a user exports and sends.
    let refused = WorkspaceCallCreation.Outcome.failed(refusal, log: refusalSaid)
    let refusedApplied = WorkspaceCallCreation.apply(refused, to: [vk], cookieAuth: false)
    let refusedLine = WorkspaceCallCreation.logLine(refused, refusedApplied)
    check(refusedApplied.status.contains(quoted), "the fixture does what it is for: the screen's line of a refusal carries the service's text")
    check(refusedLine == "[UI] Get WorkSpace call URL: No call link was obtained: " + refusalSaid && !refusedLine.contains(quoted),
          "🚨 a refusal is a line of the log by its step and code — the library's words for the log — and NOT by the text the screen shows")
    let unsaid = WorkspaceCallCreation.Outcome.failed(refusal)
    let unsaidLine = WorkspaceCallCreation.logLine(unsaid, WorkspaceCallCreation.apply(unsaid, to: [vk], cookieAuth: false))
    check(unsaidLine == "[UI] Get WorkSpace call URL: No call link was obtained: the reason is on the screen and is kept out of the log"
          && !unsaidLine.contains(quoted),
          "🚨 a failure the library sent no words for is said in the log as that — its text is still kept out")
    let lost = WorkspaceCallCreation.Outcome.network(kind: "no such host", detail: raw + " " + quoted, log: rawSaid)
    let lostLine = WorkspaceCallCreation.logLine(lost, WorkspaceCallCreation.apply(lost, to: [vk], cookieAuth: false))
    check(lostLine == "[UI] Get WorkSpace call URL: No call link was obtained: a network error (no such host). Check the connection and try again. — " + rawSaid
          && !lostLine.contains(quoted) && !lostLine.contains("api.example.invalid") && !lostLine.contains("\n"),
          "🚨 the network's failure is a line of the log in this side's words and the library's words for the log — not the library's text; ONE line")
    check(WorkspaceCallCreation.logLine(notRead, WorkspaceCallCreation.apply(notRead, to: [vk], cookieAuth: false))
            == "[UI] Get WorkSpace call URL: No call link was obtained: " + notReadWhy,
          "a failure of this side's own making is said in the log in its own words")
    check(WorkspaceCallCreation.logLine(.failed("x", log: "a\r\nb\n\nc"), made) == "[UI] Get WorkSpace call URL: No call link was obtained: a — b — c"
          && WorkspaceCallCreation.logLine(.captcha, WorkspaceCallCreation.Applied(list: nil, status: "a\r\nb\n\nc")) == "[UI] Get WorkSpace call URL: a — b — c",
          "a line of the log is ONE line, whatever line breaks its words carry")

    // — where it is plugged in —
    // — one creation at a time, and its outcome against the STORED list —
    var op = WorkspaceCallCreation.Operation()
    check(op.begin() && !op.begin() && !op.begin(),
          "🚨 the first press owns the creation; a press while it runs is refused, however many")
    op.end()
    check(op.begin(), "when the creation has ended a press owns the next one")
    let d = freshDefaults("swiftcheck.workspace.call")
    d.set(vk, forKey: CallListRules.vkLinkKey)
    let ws2 = "https://calls.myteam.mail.ru/join/\(code)-second"
    let stored = WorkspaceCallCreation.store(created, in: d)
    check(stored.status == "Call created and added as the first link. The next connect joins it as a guest." && !stored.isWarning
          && d.string(forKey: CallListRules.vkLinkKey) == ws + "\n" + vk,
          "an outcome is carried out against the stored list: the made link first, with the switch off")
    check(WorkspaceCallCreation.store(.created(link: ws2), in: d).status == "Call created and added as the first link. The next connect joins it as a guest."
          && d.string(forKey: CallListRules.vkLinkKey) == ws2 + "\n" + ws + "\n" + vk,
          "🚨 a second outcome reads the list as it is THEN: the link stored meanwhile stays, under the new one")
    d.set(true, forKey: CallListRules.vkAuthKey)
    check(WorkspaceCallCreation.store(.created(link: ws2 + "x"), in: d).status == "Call created and added as the first link. It is not used while “Use VK account (cookie) auth” is on.",
          "the cookie switch is read from the store at that moment too")
    let before = d.string(forKey: CallListRules.vkLinkKey)
    let failedStored = WorkspaceCallCreation.store(.failed("why"), in: d)
    let networkStored = WorkspaceCallCreation.store(.network(kind: "no such host", detail: raw), in: d)
    check(failedStored.status == "No call link was obtained: why" && failedStored.isWarning
          && WorkspaceCallCreation.store(.captcha, in: d).status == "VK asked for a captcha. No call link was obtained. Try again later or from another network."
          && networkStored == noNetwork && networkStored.isWarning
          && d.string(forKey: CallListRules.vkLinkKey) == before,
          "a failure, the network's failure and a captcha leave the stored list as it was, and what comes back says they are warnings")

    // — where it is plugged in —
    let cv = source("VKTurnProxy/VKTurnProxy/ContentView.swift")
    let creator = source("VKTurnProxy/VKTurnProxy/WorkspaceCallCreator.swift")
    check(inOrder(creator, ["func press() {",
                            "guard operation.begin() else { return }",
                            "creating = true",
                            "status = WorkspaceCallCreation.creatingStatus",
                            "statusIsWarning = false",
                            "say(WorkspaceCallCreation.pressLogLine)",
                            "Task { @MainActor in",
                            "let outcome = await WorkspaceCallsAPI.createCall()",
                            "let applied = WorkspaceCallCreation.store(outcome, in: .standard)",
                            "status = applied.status",
                            "statusIsWarning = applied.isWarning",
                            "say(WorkspaceCallCreation.logLine(outcome, applied))",
                            "operation.end()",
                            "creating = false"])
          && creator.components(separatedBy: "operation.begin()").count - 1 == 1
          && creator.components(separatedBy: "WorkspaceCallsAPI.createCall()").count - 1 == 1
          && creator.contains("static let shared = WorkspaceCallCreator()") && creator.contains("private init() {}"),
          "🚨 the lock is taken at the press, before anything is awaited, in the app's one creator; the outcome is stored and the lock let go at the end")
    check(creator.contains("@Published private(set) var statusIsWarning = false")
          && creator.contains("    private func say(_ line: String) {\n        NSLog(\"%@\", line)\n        SharedLogger.shared.log(line)\n    }")
          && creator.components(separatedBy: "say(").count - 1 == 3
          && creator.components(separatedBy: "statusIsWarning = ").count - 1 == 3,
          "🚨 the creator publishes whether its line is a warning — cleared at a press, set from the outcome — and writes the press and the outcome to the log file")
    check(!cv.contains("WorkspaceCallsAPI.createCall()") && !cv.contains("WorkspaceCallCreation.Operation")
          && !cv.contains("wsCallCreating") && !cv.contains("@State private var wsCall")
          && cv.contains("@ObservedObject private var wsCreator = WorkspaceCallCreator.shared"),
          "🚨 the settings screen holds no state of the creation — a screen opened again is a new view; it observes the app's one creator")
    if let label = cv.range(of: "Label(\"Get WorkSpace call URL\", systemImage: \"person.badge.plus\")"),
       let button = cv.range(of: "Button {\n                    wsCreator.press()\n                } label: {\n                    ", options: .backwards, range: cv.startIndex..<label.lowerBound),
       let end = cv.range(of: "            Section {", range: label.upperBound..<cv.endIndex) {
        let control = String(cv[label.upperBound..<end.lowerBound])
        check(button.upperBound == label.lowerBound
              && control.hasPrefix("\n                }\n                .disabled(wsCreator.creating)\n")
              && control.contains("if !wsCreator.status.isEmpty {\n                    Text(wsCreator.status)")
              && control.contains("Text(wsCreator.status)\n                        .font(.caption2)\n                        .foregroundColor(wsCreator.statusIsWarning ? .orange : .secondary)\n")
              && !control.contains("VKCallCreationGate") && !control.contains("vkCookieInfo"),
              "the control presses the creator, is off only while a creation is under way — no login gates it — and shows the creator's line, orange when it is a warning")
    } else {
        check(false, "the \"Get WorkSpace call URL\" control is on the settings screen and presses the creator")
    }
    check(cv.contains("guard let list = CallListRules.insertingFirst(created.joinLink, into: vkLinkLines) else {")
          && !cv.contains("([link] + vkLinkLines)"),
          "\"Get VK call URL\" puts its link first by the same rule, not by a copy of it")
    let api = source("VKTurnProxy/VKTurnProxy/WorkspaceCallsAPI.swift")
    check(api.components(separatedBy: "wgCreateWorkspaceCall()").count - 1 == 1
          && inOrder(api, ["guard let answer = wgCreateWorkspaceCall() else {",
                           "return WorkspaceCallCreation.outcome(bridgeAnswer: nil)",
                           "let text = String(cString: answer)",
                           "free(UnsafeMutableRawPointer(mutating: answer))",
                           "return WorkspaceCallCreation.outcome(bridgeAnswer: text)"])
          && api.contains("await Task.detached(priority: .userInitiated) {"),
          "the bridge call runs off the main thread, its C string is copied and freed, and the one rule reads it")
    // — Go's log is set up before the creation, by the one rule a connect uses —
    let goLog = source("VKTurnProxy/VKTurnProxy/GoRuntimeLog.swift")
    let tmLog = source("VKTurnProxy/VKTurnProxy/TunnelManager.swift")
    check(inOrder(goLog, ["static func prepare() {",
                          "wgSetTimezoneOffset(Int32(TimeZone.current.secondsFromGMT()))",
                          "if let path = SharedLogger.shared.logFilePath {",
                          "wgSetLogFilePath(UnsafeMutablePointer(mutating: ptr))"])
          && goLog.components(separatedBy: "wgSetTimezoneOffset(").count - 1 == 1
          && goLog.components(separatedBy: "wgSetLogFilePath(").count - 1 == 1,
          "the app's Go log setup sets the time zone, then the log file — once each, in one rule")
    check(inOrder(api, ["await Task.detached(priority: .userInitiated) {",
                        "GoRuntimeLog.prepare()",
                        "guard let answer = wgCreateWorkspaceCall() else {"])
          && api.components(separatedBy: "GoRuntimeLog.prepare()").count - 1 == 1,
          "🚨 a creation sets Go's time zone and log file BEFORE it asks Go for anything — no connect may have run in this launch")
    check(inOrder(tmLog, ["private func runConnectAttempt(config: TunnelConfig) async {",
                          "GoRuntimeLog.prepare()",
                          "let manager = try await getOrCreateManager()"])
          && !tmLog.contains("wgSetTimezoneOffset(") && !tmLog.contains("wgSetLogFilePath(")
          && !api.contains("wgSetTimezoneOffset(") && !api.contains("wgSetLogFilePath("),
          "a connect goes through the same rule first, and neither caller keeps a copy of its two calls")

    let header = source("WireGuardBridge/include/wireguard_turn.h")
    let bridge = source("WireGuardBridge/bridge.go")
    check(header.contains("const char *wgCreateWorkspaceCall(void);")
          && bridge.contains("//export wgCreateWorkspaceCall\nfunc wgCreateWorkspaceCall() *C.char {\n\treturn C.CString(workspaceCallAnswer(proxy.CreateWorkspaceCall))\n}"),
          "the export is declared in the header and answers with Go's creation of a WorkSpace call")
    let rule = source("VKTurnProxy/VKTurnProxy/WorkspaceCallCreation.swift")
    check(bridge.contains("resp[\"status\"] = \"ok\"\n\t\tresp[\"link\"] = link") && bridge.contains("case errors.Is(err, proxy.ErrWorkspaceCaptcha):\n\t\tresp[\"status\"] = \"captcha\"")
          && rule.contains("switch dict[\"status\"] as? String {\n        case \"ok\":") && rule.contains("dict[\"link\"] as? String")
          && rule.contains("case \"captcha\":") && rule.contains("dict[\"message\"] as? String")
          && bridge.contains("case errors.As(err, &network):")
          && bridge.contains("resp[\"status\"] = \"network\"\n\t\tresp[\"kind\"] = network.Kind\n\t\tresp[\"message\"] = proxy.WorkspaceFailureDetail(err)")
          && bridge.components(separatedBy: "resp[\"message\"] = proxy.WorkspaceFailureDetail(err)\n\t\tresp[\"log\"] = proxy.WorkspaceFailureForLog(err)").count - 1 == 3
          && bridge.contains("var network *proxy.WorkspaceNetworkError")
          && rule.contains("case \"network\":") && rule.contains("dict[\"kind\"] as? String")
          && bridge.components(separatedBy: "resp[\"log\"] = proxy.WorkspaceFailureForLog(err)").count - 1 == 3
          && rule.contains("(dict[\"log\"] as? String ?? \"\")"),
          "🚨 the two sides exchange the same words: status ok / captcha / network, link, kind, message, log — the network's failure told by its TYPE, every failure with the library's words for the log")
    if let from = rule.range(of: "static func logLine(_ outcome: Outcome, _ applied: Applied) -> String {"),
       let to = rule.range(of: "\n    }\n", range: from.upperBound..<rule.endIndex) {
        let body = String(rule[from.upperBound..<to.lowerBound])
        check(body.contains("case let .network(kind, _, log):") && body.contains("case let .failed(_, log):")
              && body.contains("case .created, .captcha:\n            said = applied.status"),
              "🚨 the log's line takes a failure's words for the log and never binds its text — the screen's line is used only where every word is this side's")
    } else {
        check(false, "the rule has its one logLine(_:_:)")
    }

    // — the probe before a connect: its failure's message is for the screen, its "log" for the log —
    // A mint through a WorkSpace link fails with the service's own words behind
    // ours in the message; the log file gets the bridge's "log", never the message.
    let tm = source("VKTurnProxy/VKTurnProxy/TunnelManager.swift")
    check(bridge.contains("func probeFailure(resp map[string]interface{}, err error) {\n\tresp[\"status\"] = \"error\"\n\tresp[\"message\"] = proxy.WorkspaceFailureDetail(err)\n\tresp[\"log\"] = err.Error()\n")
          && bridge.contains("\t\t} else {\n\t\t\tprobeFailure(resp, err)\n\t\t}"),
          "🚨 the probe answers a failed mint with a message for the screen and, apart from it, the error's own text for the log")
    check(tm.contains("case error(message: String, log: String)")
          && tm.contains("return .error(message: msg, log: dict[\"log\"] as? String ?? \"a probe error with no words for the log\")")
          && tm.components(separatedBy: ".error(message: msg").count - 1 == 1,
          "🚨 the app reads the probe's words for the log from \"log\" — and writes nothing of the message when there are none")
    check(tm.contains("case .error(let msg, let logged):\n                    SharedLogger.shared.log(\"[AppDebug] VKAuth: probe error: \\(logged)\")\n                    errorMessage = \"Не удалось подключиться: \\(msg)\"")
          && tm.contains("case .error(let msg, let logged):\n                    SharedLogger.shared.log(\"[AppDebug] pre-bootstrap: error: \\(logged)\")\n                    errorMessage = \"Не удалось подключиться: \\(msg)\"")
          && tm.components(separatedBy: "case .error(let msg").count - 1 == 2
          && !tm.contains("probe error: \\(msg)") && !tm.contains("pre-bootstrap: error: \\(msg)"),
          "🚨 both places that meet a failed probe SHOW the message and LOG the words for the log — never the message")
    check(tm.contains("log: \"wgProbeVKCreds invalid JSON (\\(jsonStr.count) characters)\")")
          && tm.contains("ProbeResult.error(message: \"wgProbeVKCreds returned NULL\", log: \"wgProbeVKCreds returned NULL\")"),
          "an answer of the bridge that is no JSON is said in the log by its length, not by its text")
}

print("")
if failures == 0 {
    print("swiftcheck: all checks passed")
    exit(0)
}
print("swiftcheck: \(failures) FAILED")
exit(1)
