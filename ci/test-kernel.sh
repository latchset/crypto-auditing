#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 The crypto-auditing developers.

# Run the agent integration tests in a virtme-ng guest with the given
# kernel, for example:
#
#   ci/test-kernel.sh v6.6
#   ci/test-kernel.sh v6.6.164 --no-default-features
#
# KERNEL is an upstream version, which virtme-ng downloads (vX.Y means
# the latest vX.Y.Z), or "host" for the running kernel.
#
# The test binaries are built on the host and run as root in the
# guest.  The agent drops CAP_DAC_OVERRIDE, so the build directory
# (CARGO_TARGET_DIR) must be readable by everyone.

set -euo pipefail

kernel=${1:?usage: $0 KERNEL [CARGO_TEST_ARGS...]}
shift

topdir=$(cd "$(dirname "$0")/.." && pwd)

tests=$(cd "$topdir/agent" &&
  cargo test --no-run --message-format=json "$@" |
  python3 -c '
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("reason") == "compiler-artifact" and msg.get("executable") \
            and msg["target"]["kind"] == ["test"]:
        print(msg["executable"])
')

if [ -z "$tests" ]; then
    echo "no test binaries found"
    exit 1
fi

guest_script=$(mktemp)
vng_log=$(mktemp)
trap 'rm -f "$guest_script" "$vng_log"' EXIT
cat > "$guest_script" <<'EOF'
echo "Kernel: $(uname -r)"
status=0
for test in "$@"; do
    log=$(mktemp)
    # Write the output to a file: if a test fails, its agent may
    # still run and keep a pipe open
    if timeout -k 5 120 "$test" > "$log" 2>&1 < /dev/null; then
        echo "PASS: $(basename "$test")"
    else
        echo "FAIL: $(basename "$test")"
        cat "$log"
        status=1
    fi
    pkill -9 -x crau-agent || true
    rm -f "$log"
done
exit $status
EOF

# Print the latest vX.Y.Z for vX.Y that has an amd64 build in the
# Ubuntu mainline archive, which virtme-ng downloads kernels from
latest_mainline() {
    local base=https://kernel.ubuntu.com/mainline
    local version
    for version in $(curl -sfL "$base/" |
                     grep -oE "\"${1//./\\.}\.[0-9]+/\"" | tr -d '"/' | sort -urV); do
        if curl -sfL "$base/$version/amd64/" |
                grep 'linux-image-.*-generic_.*_amd64\.deb' > /dev/null; then
            echo "$version"
            return
        fi
    done
    echo "$1"
}

# Test the latest stable release of a series, not its first release
if [[ $kernel =~ ^v[0-9]+\.[0-9]+$ ]]; then
    kernel=$(latest_mainline "$kernel")
fi

if [ "$kernel" = host ]; then
    # Without an argument, --run boots the running kernel
    run=(--run)
else
    run=(--run "$kernel")
fi

echo "Testing kernel: $kernel"
if [ -e /dev/kvm ]; then
    echo "KVM: available"
else
    echo "KVM: missing"
fi

# vng does not propagate the guest exit status here (console
# fallback), so the verdict lines decide, not its exit code.
expected=$(printf '%s\n' "$tests" | grep -c .)
set +e
# shellcheck disable=SC2086
vng -v "${run[@]}" --user root --memory 3G --cpus 2 -- bash "$guest_script" $tests 2>&1 | tee "$vng_log"
status=${PIPESTATUS[0]}
set -e
echo "vng exited with $status"
fail=0
if grep -q '^FAIL: ' "$vng_log"; then
    fail=1
fi
if [ "$(grep -c '^PASS: ' "$vng_log")" -ne "$expected" ]; then
    echo "expected $expected PASS lines"
    fail=1
fi
exit $fail
