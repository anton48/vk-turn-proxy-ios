#!/usr/bin/env bash
# Run the swiftcheck harness.
#
#   ./tools/swiftcheck/run.sh
#
# 🚨 THE FILE LIST LIVES HERE AND NOWHERE ELSE. It used to live in a comment at
# the top of main.swift, and a section that added one source silently broke the
# documented command while the harness itself was fine. A recorded way to run
# something that does not run is the same family of defect as a harness that is
# green, sabotage-validated, and not in the repo.
#
# Run from anywhere; exits non-zero on any failed check.
set -euo pipefail
cd "$(dirname "$0")/../.."
S=VKTurnProxy/VKTurnProxy

# 🚨 EVERY INPUT — AND THIS SCRIPT — MUST BE TRACKED BY GIT. On this branch the
# whole `tools/` tree was untracked, so a fresh clone would have had the
# instructions and not the harness, and no local run could notice: the files are
# right there in the working copy. Checking here means the NEXT file added to this
# directory is caught the first time anyone runs the harness.
# *(The same trap cost this project three separate files on flow-local-path.)*
require_tracked() {
    local missing=()
    for f in "$@"; do
        git ls-files --error-unmatch "$f" >/dev/null 2>&1 || missing+=("$f")
    done
    if [ ${#missing[@]} -ne 0 ]; then
        echo "FAIL: not tracked by git, so a fresh clone cannot run this:" >&2
        printf '  %s\n' "${missing[@]}" >&2
        echo "git add them and commit." >&2
        exit 1
    fi
}

SOURCES=(
    tools/swiftcheck/main.swift
    # The extension's proxy-config redaction (Foundation only): the harness
    # RUNS it on real encodings — a text scan cannot see a regex stop at \".
    VKTurnProxy/PacketTunnel/ProxyConfigRedaction.swift
    # The link-fragment name and the freeturn `wg` conf parser (Foundation only):
    # RUN against fixtures — a text scan cannot see a key that decodes to 31 bytes.
    VKTurnProxy/VKTurnProxy/ConnectionLinkFragment.swift
    VKTurnProxy/VKTurnProxy/WireGuardConfText.swift
    "$S/UplinkPace.swift"
    "$S/TurnOverrideEntry.swift"
    "$S/UplinkPaceSync.swift"
    "$S/UplinkSynth.swift"
    # The seed's config object and a probe's relay list (Foundation only): RUN.
    "$S/SeededTURNConfig.swift"
    "$S/DirectRouteSync.swift"
    "$S/SpeedTestPath.swift"
    "$S/SpeedTestRunConfig.swift"
    "$S/SpeedTestServerList.swift"
    "$S/SpeedTestWire.swift"
    "$S/SpeedTestLog.swift"
    "$S/SpeedTestResultView.swift"
    "$S/SharedLogger.swift"
    "$S/AppEntitlements.swift"
    "$S/VPNConfigFailure.swift"
    "$S/DisconnectReason.swift"
    "$S/ConnectButtonAction.swift"
    "$S/VKCallCreationGate.swift"
    "$S/InternetRTTReading.swift"
    "$S/UnseededStartPolicy.swift"
    "$S/PublishChain.swift"
    "$S/TurnCacheFiles.swift"
    # The cache file's mirror and the seed's mode rule: RUN on fixtures.
    "$S/CredCache.swift"
    "$S/SessionServer.swift"
    "$S/ConnectionLinkInbox.swift"
    "$S/DirectOutcome.swift"
    "$S/ConnectionReport.swift"
    # The csqtt 2.5 link decoder (Foundation + CryptoKit): RUN on vectors.
    "$S/Csqtt25Link.swift"
    # The calls-only link (Foundation only): the dispatch by type, the line
    # rules, the wording and the write into UserDefaults are all RUN.
    "$S/CallListLink.swift"
    # The "Get WorkSpace call URL" control's rule (Foundation only): the
    # answer's reading, what a press does to the list and its words are RUN.
    "$S/WorkspaceCallCreation.swift"
)

require_tracked "$0" "${SOURCES[@]}"

OUT="$(mktemp -d)/swiftcheck"
swiftc -o "$OUT" "${SOURCES[@]}"
exec "$OUT"
