#!/usr/bin/env bash
# Run EVERY test suite in this repository.
#
#   ./tools/test.sh
#
# 🚨 WHY THIS FILE EXISTS. The suites live in three places that no single command
# reaches:
#
#   1. pkg/... and the rest of the root module   — `go test ./...`
#   2. third_party/speedtest-go                  — a SEPARATE module behind a
#      `replace`, so the root `./...` does not see it. Its fork guards had never
#      been run by anything except a human typing the command.
#   3. tools/swiftcheck                          — a compiled Swift harness.
#
# Recording three commands in three files is the same defect as a harness that is
# green, sabotage-validated and not in the repo: a recorded way to run something
# that does not run. One entry point, and it is the one release.sh calls.
set -uo pipefail
cd "$(dirname "$0")/.."

RACE=${RACE:-1}
fail=0
run() {
    echo
    echo "══ $1"
    shift
    if "$@"; then
        echo "   PASS"
    else
        echo "   FAIL"
        fail=1
    fi
}

# 🚨 THE GATE JUDGES go.mod AND go.sum, IT DOES NOT WRITE THEM. Every go command
# below that loads a module graph carries -mod=readonly ON ITS COMMAND LINE. It
# is the go command's default — and so is a GOFLAGS=-mod=mod in the caller's
# environment, which wins over the built-in one: a `go test` then updates the
# files it was asked to test against and passes. A flag given here wins over
# GOFLAGS. (`go mod tidy -diff` writes nothing by itself.)
readonly_mod=-mod=readonly

goflags=(-count=1 "$readonly_mod")
[ "$RACE" = "1" ] && goflags+=(-race)

# 🚨 A PACKAGE'S TIME LIMIT IS SAID HERE, NOT LEFT TO THE go COMMAND. Left alone,
# `go test` ends a package's test binary after ten minutes, and pkg/proxy under
# the race detector with the slow tests on runs for almost nine: a few more
# tests and the gate would go red on a panic that names no failing test. The
# flag is a limit for a HANG, not time to grow into — a package that nears it
# wants its tests looked at, not the number raised.
goflags+=(-timeout=15m)

# 🚨 THE GATE RUNS THE SLOW TESTS TOO. A test that waits for a library's own
# timer (pion refreshes a permission every 120 s) skips itself unless VKTP_SLOW is
# set, so that a bare `go test` stays quick -- and a test that only a human or a
# sabotage runner ever switches on is a test the gate cannot see. It costs this
# script about two minutes. VKTP_SLOW= ./tools/test.sh leaves them out.
export VKTP_SLOW=${VKTP_SLOW-1}

# 🚨 MAKE THE MACHINE READY, DO NOT ASSUME IT IS. The fork's
# TestForkDivergesFromUpstreamExactlyHere diffs the vendored tree against
# PRISTINE upstream, which it reads from the module cache. On a clean checkout
# that cache is cold and the test t.Fatals -- correctly, because a guard that
# SKIPS itself when its input is missing is green on every machine nobody set
# up. Fetching it here is what makes this script self-sufficient.
#
# The `@version` form fetches real upstream despite the `replace` in go.mod that
# points the module at ./third_party/speedtest-go -- which is exactly the point:
# the guard needs the original to compare against. Checksum-verified against the
# public sumdb (this repo's go.sum has no showwin entry, again because of the
# replace).
#
# 🚨 FETCHED FROM A MODULE OF ITS OWN. Run in the repository root, `go mod
# download` loads the root go.mod first and writes it back cleaned up — a
# requirement listed twice loses its second line — BEFORE the tidy step below
# reads the file: the gate then repairs what it is about to judge, and passes.
#
# So the download runs in a temporary directory that holds a go.mod of its own
# (GOWORK=off): the nearest go.mod above a go command is the module it works
# in, and here that is the two-line file written a moment ago — whatever the
# command loads or rewrites is that file. WHERE the directory lies does not
# matter, and nothing is asked of it: with TMPDIR inside the checkout it is
# still a module of its own (to refuse it there would fail a check that can
# run). The fetched module lands in the one module cache.
UPSTREAM=github.com/showwin/speedtest-go@v1.7.11
fetch_upstream() {
    local d rc
    d=$(mktemp -d) || { echo "   no temporary directory" >&2; return 1; }
    # (an empty answer would make the `cd` below stay in the repository)
    [ -n "$d" ] && [ -d "$d" ] || { echo "   no temporary directory" >&2; return 1; }
    if printf 'module gate.invalid/fetch\n' > "$d/go.mod"; then
        (cd "$d" && GOWORK=off go mod download "$UPSTREAM"); rc=$?
    else
        echo "   could not write $d/go.mod" >&2; rc=1
    fi
    rm -f "$d/go.mod" "$d/go.sum"
    rmdir "$d" 2>/dev/null
    return $rc
}
echo "== fetching pristine $UPSTREAM for the fork's upstream-diff guard"
if fetch_upstream; then
    echo "   ready"
else
    echo "   FAIL: could not fetch $UPSTREAM -- the fork's divergence guard cannot run" >&2
    fail=1
fi

# 🚨 go.mod AND go.sum OF BOTH MODULES ARE TIDY, AND THIS IS WHERE IT IS ASKED.
# `go mod tidy -diff` writes nothing and fails where a tidy would change a
# line. The bridge's files had drifted for months and nobody could have known:
# its tidy did not even run (the patched GOROOT under build/ lies inside that
# module), and nothing asked. The bridge's Makefile builds read-only, so an
# untidy go.mod there is also a library that will not build — said here, before
# an archive says it.
#
# The bridge's check has a PRECONDITION, and names it when it fails: with a
# patched GOROOT under build/ and no go.mod beside it — a checkout whose last
# `make` is older than the boundary file the Makefile writes — tidy fails on
# the Go tree's own tests, which is no fault of the module's files.
#
# The precondition is the Go TREE, not the directory: an empty build/, or one
# that holds only a finished XCFramework, has nothing tidy can trip over and
# goes through the ordinary check — to refuse it here would send its owner to
# build a whole GOROOT for a check that already passes.
modules_tidy() {
    local ok=0 m
    if [ -d WireGuardBridge/build/goroot/src ] && [ ! -f WireGuardBridge/build/go.mod ]; then
        echo "   WireGuardBridge/build holds a patched GOROOT and no go.mod — run 'make -C WireGuardBridge goroot' once: it writes the module boundary"
        return 1
    fi
    for m in . WireGuardBridge; do
        env -C "$m" go mod tidy -diff \
            || { echo "   $m: go.mod / go.sum are not tidy — run 'go mod tidy' there"; ok=1; }
    done
    return $ok
}
run "go.mod and go.sum — tidy in the root module and in WireGuardBridge" \
    modules_tidy

run "root module — go test ${goflags[*]} ./..." \
    go test "${goflags[@]}" ./...

# 🚨 The fork's guards include TestForkDivergesFromUpstreamExactlyHere, which
# needs pristine upstream in the module cache. It FATALS rather than skipping if
# it is cold — a guard that skips itself is a guard that is green everywhere it
# has not been set up.
run "vendored fork — separate module, not reached by the root ./..." \
    env -C third_party/speedtest-go go test "${goflags[@]}" ./speedtest/

# (The vendored fork of pion/turn and tools/turn-relay — the user's own relay
# for the override list — lived here from 2026-10-30 to 2026-11-07 and moved
# to the SERVER repo, vk-turn-proxy, with its own tools/test.sh and release
# build; the client never imports either.)

# 🚨 A FOURTH place since stage 5: the Go bridge is its own module (its go.mod
# replaces the root module with `..`), so the root ./... never sees
# csqtt_bridge_test.go — the descriptor-ownership, pump and cleanup checks. Built
# with the same tag the xcframework is.
# GODEBUG pinned in the ENVIRONMENT: the bridge's C constructor sets
# asyncpreemptoff=1 for the iOS runtime, and on the macOS host that setenv can
# lose the race with the Go runtime's own startup — "signal 16 received on
# thread with no signal stack / non-Go code disabled sigaltstack" before the
# first test runs (seen twice on 2026-09-06 under -race). The variable set
# here is read before either.
run "WireGuardBridge — separate module, the csqtt bridge lifecycle" \
    env -C WireGuardBridge GODEBUG=asyncpreemptoff=1 go test "${goflags[@]}" -tags ios .

# The console client ships as five binaries that GitHub builds for the release
# (.github/workflows/vk-turn-proxy-console.yml). A build or vet failure on one
# of them would first show there — after the tag is pushed. The gate builds and
# vets every target here; its tests ran with the root module above.
console_targets() {
    local ok=0 t
    for t in darwin/amd64 darwin/arm64 freebsd/amd64 linux/amd64 linux/arm64; do
        CGO_ENABLED=0 GOOS=${t%/*} GOARCH=${t#*/} go build "$readonly_mod" -trimpath -o /dev/null ./tools/vk-turn-proxy-console \
            || { echo "   build $t failed"; ok=1; }
        CGO_ENABLED=0 GOOS=${t%/*} GOARCH=${t#*/} go vet "$readonly_mod" ./tools/vk-turn-proxy-console \
            || { echo "   vet $t failed"; ok=1; }
    done
    return $ok
}
run "vk-turn-proxy-console — built and vetted for the five release targets" \
    console_targets

run "swiftcheck — Swift value types and source scans" \
    ./tools/swiftcheck/run.sh

echo
if [ "$fail" = 0 ]; then
    echo "all suites passed"
    exit 0
fi
echo "SUITES FAILED"
exit 1
