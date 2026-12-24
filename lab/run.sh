#!/usr/bin/env bash
# Run one transfer through the NAT lab and report which path it used.
#   lab/run.sh <nat_a> <nat_b> [size_mb]      e.g. lab/run.sh cone cone 20
# NETEM="delay 30ms loss 1%" lab/run.sh cone cone   adds latency/loss on the NATs' WAN side.
# Prints one line:  <nat_a> <nat_b> <direct|relayed|FAILED> <seconds>
set -uo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash on Windows must not rewrite /p2p into a Windows path
cd "$(dirname "$0")"
A=${1:-cone}; B=${2:-cone}; MB=${3:-20}
RELAY=10.100.0.2:4001

if [ -z "${LAB_NO_BUILD:-}" ]; then
  (cd .. && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o lab/p2p ./cmd/p2p) || exit 1
  docker build -q -t p2p-lab . >/dev/null || exit 1
fi

export NAT_A=$A NAT_B=$B
docker compose down -v --remove-orphans >/dev/null 2>&1
docker compose up -d >/dev/null 2>&1 || { echo "compose up failed"; docker compose up -d 2>&1 | tail -5; exit 1; }
trap 'docker compose down -v --remove-orphans >/dev/null 2>&1' EXIT
sleep 2

docker exec peera sh -c "head -c ${MB}000000 /dev/urandom > /tmp/file && sha256sum /tmp/file | cut -d' ' -f1 > /tmp/file.sha"
docker exec -d peera sh -c "/p2p send --relay $RELAY /tmp/file > /tmp/send.log 2>&1"
CODE=""
for _ in $(seq 50); do
  CODE=$(docker exec peera sh -c "grep -o '^Code: [^ ]*' /tmp/send.log | cut -d' ' -f2" 2>/dev/null || true)
  [ -n "$CODE" ] && break; sleep 0.2
done
[ -z "$CODE" ] && { echo "$A $B FAILED (no code printed)"; exit 1; }

START=$(date +%s%N)
OUT=$(docker exec peerb sh -c "echo y | P2P_CODE=$CODE /p2p receive --relay $RELAY --dest /tmp/out 2>&1" | tr '\r' '\n')
END=$(date +%s%N)
MS=$(( (END - START) / 1000000 )); SECS="$((MS / 1000)).$((MS % 1000 / 100))"

WANT=$(docker exec peera cat /tmp/file.sha)
GOT=$(docker exec peerb sh -c "sha256sum /tmp/out/file 2>/dev/null | cut -d' ' -f1")
PATHKIND=$(echo "$OUT" | grep -o 'Connected ([a-z]*' | head -1 | cut -d'(' -f2)
if [ "$WANT" = "$GOT" ] && [ -n "$WANT" ]; then
  echo "$A $B ${PATHKIND:-?} ${SECS}s"
else
  echo "$A $B FAILED (${PATHKIND:-no path}) ${SECS}s"; echo "$OUT" | tail -5
fi
