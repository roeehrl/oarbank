#!/usr/bin/env bash
# Build the macOS guest program and the agent it puts into its guests (docs/design/macos-guests.md), unsigned, or run
# the tests of what needs no virtual machine:
#
#   scripts/build-macos-guest.sh build DIR     # DIR/oarbank-macos-guest and DIR/oarbank-guest-agent (Apple silicon)
#   scripts/build-macos-guest.sh test          # compile both, then compile and run the tests on this Mac
#
# Building an image takes an API of the macOS 27 SDK. With an older one the program still compiles and runs guests, and
# says so when asked for an image; package-macos.sh refuses to sign such a build for release.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$REPO/deploy/macos/guest"
SHARED=("$SRC/Wire.swift" "$SRC/Bridge.swift")
HOST=("$SRC/Arguments.swift" "$SRC/Client.swift" "$SRC/Control.swift" "$SRC/OutFiles.swift" "$SRC/Setup.swift" "$SRC/WorkSource.swift")
SDK=()
[[ "$(xcrun --sdk macosx --show-sdk-version | cut -d. -f1)" -lt 27 ]] || SDK=(-D OARBANK_SDK_27)

compile() { # OUT ARCH FILE...
    local out="$1" arch="$2"
    shift 2
    xcrun swiftc -O -parse-as-library -swift-version 5 -target "$arch-apple-macos15.0" ${SDK[@]+"${SDK[@]}"} "$@" -o "$out"
}

both() {
    compile "$1/oarbank-macos-guest" arm64 -framework Virtualization "${SHARED[@]}" "${HOST[@]}" "$SRC/Machine.swift" \
        "$SRC/Serve.swift" "$SRC/Build.swift" "$SRC/Main.swift"
    compile "$1/oarbank-guest-agent" arm64 "${SHARED[@]}" "$SRC/Command.swift" "$SRC/WorkCopy.swift" "$SRC/Agent.swift"
}

case "${1:-}" in
    build)
        [[ -d "${2:-}" ]] || { echo "usage: scripts/build-macos-guest.sh build DIR" >&2; exit 2; }
        both "$2"
        ;;
    test)
        T="$(mktemp -d /tmp/oarbank-guest.XXXXXX)"      # short: a socket's path has at most 103 bytes
        trap 'rm -rf "$T"' EXIT
        mkdir "$T/tmp"
        export TMPDIR="$T/tmp"          # swiftc's driver leaves a TemporaryDirectory.* behind
        both "$T"
        compile "$T/tests" "$(uname -m)" "${SHARED[@]}" "${HOST[@]}" "$SRC/Command.swift" "$SRC/WorkCopy.swift" \
            "$SRC/Tests.swift"
        "$T/tests"
        # the real program, whose guest cannot start: exec starts the owner, is told why and says 125
        if [[ "$(uname -m)" == arm64 ]]; then
            mkdir "$T/home" "$T/work"
            code=0
            err="$(HOME="$T/home" "$T/oarbank-macos-guest" exec --image-dir "$T/none" --memory-gb 4 --cpus 2 --network none \
                --work "$T/work" -- true 2>&1 </dev/null)" || code=$?
            [[ $code == 125 && ( "$err" == *"no image at"* || "$err" == *"need macOS 27"* ) ]] \
                || { echo "exec without an image: $code: $err" >&2; exit 1; }
            echo "ok   the program without an image: $err"
        fi
        ;;
    *) echo "usage: scripts/build-macos-guest.sh build DIR | test" >&2; exit 2 ;;
esac
