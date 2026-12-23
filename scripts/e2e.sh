#!/usr/bin/env bash
# Real-process end-to-end check: relay + sender + receiver as three separate processes,
# a 150 MB folder, SHA-256 compared. Usage: scripts/e2e.sh [extra flags for send/receive]
# e.g. scripts/e2e.sh --relay-only
set -euo pipefail
cd "$(dirname "$0")/.."
W=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$W"' EXIT
go build -o "$W/p2p" ./cmd/p2p
mkdir -p "$W/src/album/sub" "$W/dest"
head -c 150000000 /dev/urandom > "$W/src/album/big.bin"
echo hello > "$W/src/album/sub/note.txt"
: > "$W/src/album/empty"

RELAY=127.0.0.1:4401
"$W/p2p" relay --listen "$RELAY" 2> "$W/relay.log" &
sleep 1
"$W/p2p" send --relay "$RELAY" "$@" "$W/src/album" > "$W/send.log" 2>&1 &
SEND=$!
for _ in $(seq 50); do grep -q '^Code: ' "$W/send.log" && break; sleep 0.1; done
CODE=$(grep -o '^Code: [^ ]*' "$W/send.log" | cut -d' ' -f2)
printf '%s\ny\n' "$CODE" | "$W/p2p" receive --relay "$RELAY" "$@" --dest "$W/dest" | tr '\r' '\n' | grep -E 'Connected|verified'
wait "$SEND"
grep -E 'Connected|Done' "$W/send.log" | tr '\r' '\n' | grep -E 'Connected|Done'
(cd "$W/src" && sha256sum album/big.bin album/sub/note.txt album/empty) > "$W/a.txt"
(cd "$W/dest" && sha256sum album/big.bin album/sub/note.txt album/empty) > "$W/b.txt"
diff "$W/a.txt" "$W/b.txt" && echo "IDENTICAL"
