#!/bin/sh
# Key-ceremony rehearsal on throwaway keys (#20).
# Generates issuer + channel keys in a temp dir, verifies file
# modes/sizes and refuse-overwrite, rehearses rotation with a
# second kid, then deletes everything. Never production: kid is
# forced to rehearsal-* and output stays under ${TMPDIR:-/tmp}.
set -eu
cd "$(dirname "$0")/.."
CARGO="${CARGO:-cargo}"
command -v "$CARGO" >/dev/null || CARGO="$HOME/.cargo/bin/cargo"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT INT TERM

echo "== generate issuer rehearsal-1 =="
"$CARGO" run --quiet --locked -p musecutor-server --bin musecutor-keygen -- \
    "$work/issuer1" rehearsal-1
echo "== generate coordinator + backup channel keys =="
"$CARGO" run --quiet --locked -p musecutor-executor --bin musecutor-channel-keygen -- \
    "$work/coordinator"
"$CARGO" run --quiet --locked -p musecutor-executor --bin musecutor-channel-keygen -- \
    "$work/coordinator-backup"
# Executor Noise keys are per (machine, user) instance, never
# shared between users on a host; rehearse the taipei v1 shape.
echo "== generate executor instance key (taipei, egergo) =="
"$CARGO" run --quiet --locked -p musecutor-executor --bin musecutor-channel-keygen -- \
    "$work/executor-taipei-egergo"

echo "== modes and sizes =="
for f in "$work/issuer1/issuer-ed25519.seed" \
         "$work/issuer1/issuer-ml-dsa-65.seed" \
         "$work/issuer1/master-token" \
         "$work/coordinator/channel-private.key" \
         "$work/executor-taipei-egergo/channel-private.key"; do
    mode="$(stat -c %a "$f")"
    [ "$mode" = "600" ] || { echo "FAIL $f mode $mode"; exit 1; }
done
[ "$(stat -c %s "$work/issuer1/issuer-ed25519.pub")" = "32" ]
[ "$(stat -c %s "$work/issuer1/issuer-ml-dsa-65.pub")" = "1952" ]
echo "modes 600, public key sizes 32/1952 ok"

echo "== refuse overwrite =="
if "$CARGO" run --quiet --locked -p musecutor-server --bin musecutor-keygen -- \
        "$work/issuer1" rehearsal-1 2>/dev/null; then
    echo "FAIL keygen overwrote existing keys"; exit 1
fi
echo "overwrite refused ok"

echo "== rotation rehearsal: second kid, fingerprints differ =="
"$CARGO" run --quiet --locked -p musecutor-server --bin musecutor-keygen -- \
    "$work/issuer2" rehearsal-2 >/dev/null
if cmp -s "$work/issuer1/issuer-ed25519.pub" "$work/issuer2/issuer-ed25519.pub"; then
    echo "FAIL rotation produced identical keys"; exit 1
fi
echo "rotation keys differ ok"
echo "rehearsal passed; deleting throwaway keys"
