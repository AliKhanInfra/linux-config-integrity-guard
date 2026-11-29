#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
GUARD="$ROOT/bin/integrity-guard"

WORKDIR=$(mktemp -d)
trap 'rm -rf -- "$WORKDIR"' EXIT

export INTEGRITY_STATE_DIR="$WORKDIR/baselines"

TARGET="$WORKDIR/app.conf"

cp "$ROOT/examples/app.conf" "$TARGET"
chmod 640 "$TARGET"

passed=0

expect_status() {
    local expected="$1"
    local description="$2"
    local actual=0
    shift 2

    "$@" > "$WORKDIR/result.log" 2>&1 || actual=$?

    if [[ "$actual" -ne "$expected" ]]; then
        printf 'FAIL: %s (expected %s, received %s)\n' \
            "$description" "$expected" "$actual"
        cat "$WORKDIR/result.log"
        exit 1
    fi

    printf 'PASS: %s\n' "$description"
    passed=$((passed + 1))
}

expect_status 2 "Missing baseline" "$GUARD" verify "$TARGET"

expect_status 0 "Create baseline" "$GUARD" snapshot "$TARGET"

expect_status 0 "Verify trusted configuration" "$GUARD" verify "$TARGET"

expect_status 2 "Prevent baseline overwrite" "$GUARD" snapshot "$TARGET"

echo "UNAUTHORIZED=true" >> "$TARGET"

expect_status 1 "Detect content drift" "$GUARD" verify "$TARGET"

cp "$ROOT/examples/app.conf" "$TARGET"
chmod 640 "$TARGET"

expect_status 0 "Verify content recovery" "$GUARD" verify "$TARGET"

chmod 777 "$TARGET"

expect_status 1 "Detect permission drift" "$GUARD" verify "$TARGET"

chmod 640 "$TARGET"

expect_status 0 "Verify permission recovery" "$GUARD" verify "$TARGET"

ln -s "$TARGET" "$WORKDIR/symlink.conf"

expect_status 2 "Reject symbolic link" "$GUARD" inspect "$WORKDIR/symlink.conf"

expect_status 2 "Reject nonexistent file" "$GUARD" inspect "$WORKDIR/missing.conf"

RACE_TARGET="$WORKDIR/concurrent.conf"
cp "$ROOT/examples/app.conf" "$RACE_TARGET"

"$GUARD" snapshot "$RACE_TARGET" > "$WORKDIR/race1.log" 2>&1 &
pid1=$!

"$GUARD" snapshot "$RACE_TARGET" > "$WORKDIR/race2.log" 2>&1 &
pid2=$!

status1=0
status2=0

wait "$pid1" || status1=$?
wait "$pid2" || status2=$?

if [[ "$status1:$status2" == "0:2" || "$status1:$status2" == "2:0" ]]; then
    echo "PASS: Concurrent baseline overwrite prevention"
    passed=$((passed + 1))
else
    echo "FAIL: Unexpected concurrent snapshot results"
    exit 1
fi

expect_status 0 "Verify concurrently created baseline" "$GUARD" verify "$RACE_TARGET"

chmod 755 "$INTEGRITY_STATE_DIR"

expect_status 2 "Reject insecure state directory during verification" "$GUARD" verify "$TARGET"
expect_status 2 "Reject insecure state directory during snapshot" "$GUARD" snapshot "$TARGET"

chmod 700 "$INTEGRITY_STATE_DIR"

expect_status 0 "Verify after state directory permission recovery" "$GUARD" verify "$TARGET"

ln -s "$INTEGRITY_STATE_DIR" "$WORKDIR/linked-state"

expect_status 2 "Reject symbolic link state directory" env INTEGRITY_STATE_DIR="$WORKDIR/linked-state" "$GUARD" verify "$TARGET"

target_id=$(printf '%s' "$(realpath -e -- "$TARGET")" | sha256sum)
target_id="${target_id%% *}"
BASELINE="$INTEGRITY_STATE_DIR/$target_id.baseline"

chmod 644 "$BASELINE"

expect_status 2 "Reject insecure baseline permissions" "$GUARD" verify "$TARGET"

chmod 600 "$BASELINE"

expect_status 0 "Verify after baseline permission recovery" "$GUARD" verify "$TARGET"

mv "$BASELINE" "$BASELINE.saved"
ln -s "$BASELINE.saved" "$BASELINE"

expect_status 2 "Reject symbolic link baseline" "$GUARD" verify "$TARGET"

rm "$BASELINE"
mv "$BASELINE.saved" "$BASELINE"

expect_status 0 "Verify after baseline restoration" "$GUARD" verify "$TARGET"

mkdir "$WORKDIR/mock-bin"

cat > "$WORKDIR/mock-bin/sha256sum" <<'MOCK'
#!/usr/bin/env bash
if [[ $# -eq 0 && -f /proc/self/fd/0 ]]; then
    exit 1
fi
exec /usr/bin/sha256sum "$@"
MOCK

chmod 700 "$WORKDIR/mock-bin/sha256sum"

FAIL_TARGET="$WORKDIR/failure.conf"
cp "$ROOT/examples/app.conf" "$FAIL_TARGET"

expect_status 2 "Reject failed checksum during snapshot" env PATH="$WORKDIR/mock-bin:$PATH" "$GUARD" snapshot "$FAIL_TARGET"

expect_status 2 "Reject failed checksum during verification" env PATH="$WORKDIR/mock-bin:$PATH" "$GUARD" verify "$TARGET"

expect_status 0 "Create baseline after checksum failure" "$GUARD" snapshot "$FAIL_TARGET"

expect_status 0 "Verify after checksum failure recovery" "$GUARD" verify "$FAIL_TARGET"

cat > "$WORKDIR/mock-bin/stat" <<'MOCK'
#!/usr/bin/env bash

if [[ "${4:-}" == "$MOCK_TARGET" ]]; then
    case "${2:-}" in
        %u)
            echo 65534
            exit 0
            ;;
        %g)
            echo 65534
            exit 0
            ;;
    esac
fi

exec /usr/bin/stat "$@"
MOCK

chmod 700 "$WORKDIR/mock-bin/stat"

rm "$WORKDIR/mock-bin/sha256sum"

expect_status 1 "Detect simulated ownership drift" env MOCK_TARGET="$TARGET" PATH="$WORKDIR/mock-bin:$PATH" "$GUARD" verify "$TARGET"

expect_status 0 "Verify unchanged actual ownership" "$GUARD" verify "$TARGET"

printf '\nSUCCESS: %s tests passed.\n' "$passed"
