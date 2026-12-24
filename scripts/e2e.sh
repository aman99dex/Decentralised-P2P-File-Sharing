#!/usr/bin/env bash
# End-to-end checks with real processes over loopback: every feature, and the ways a transfer
# goes wrong in real life (kill -9, Ctrl-C, wrong code, lying seeder, full disk).
# Usage: scripts/e2e.sh [size of the big file in MB, default 150]
set -uo pipefail
cd "$(dirname "$0")/.."
MB=${1:-150}
W=$(mktemp -d)
FAILED=0
cleanup() {
  jobs -p | xargs -r kill 2>/dev/null
  mountpoint -q "$W/small" 2>/dev/null && sudo umount "$W/small"
  rm -rf "$W"
}
trap cleanup EXIT
EXE=$(go env GOEXE)
go build -o "$W/p2p$EXE" ./cmd/p2p || exit 1
P2P="$W/p2p$EXE"
export P2P_CODE="" P2P_LINK="" P2P_RELAY="" P2P_BOOTSTRAP=""
R1=127.0.0.1:4411 R2=127.0.0.1:4412 R3=127.0.0.1:4413

pass() { printf 'ok    %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; FAILED=1; tail -n 5 "$W"/*.log 2>/dev/null; }
check() { local what=$1; shift; if "$@"; then pass "$what"; else fail "$what"; fi; }
wait_for() { # file, pattern
  for _ in $(seq 300); do grep -q "$2" "$1" 2>/dev/null && return 0; sleep 0.1; done
  echo "timed out waiting for '$2' in $1"; cat "$1"; return 1
}
field() { sed -n "s/.*\"$2\":\"\\([^\"]*\\)\".*/\\1/p" "$1" | head -1; }
same() { diff -r "$1" "$2" >/dev/null; }
send() { "$P2P" send --json "$@" >"$W/send.log" 2>&1 & SEND=$!; wait_for "$W/send.log" '"code"' && CODE=$(field "$W/send.log" code); }
receive() { P2P_CODE=$CODE "$P2P" receive --json --yes "$@" >"$W/recv.log" 2>&1; local rc=$?; [ $rc = 0 ] || (sleep 5; kill $SEND 2>/dev/null) & return $rc; }
partial() { [ -n "$(find "$1" -name '*.p2ppart' -size +0 2>/dev/null)" ] && grep -q '"done":[1-9][0-9]\{6,\}' "$W/recv.log" && ! grep -q '"event":"done"' "$W/recv.log"; }
until_moving() { for _ in $(seq 600); do partial "$1" && return 0; sleep 0.05; done; echo "never saw it part way"; return 1; }
# A relay allows 5 claims a minute per address, so each group of tests brings its own.
new_relay() { PORT=$((${PORT:-4420} + 1)); R1=127.0.0.1:$PORT; "$P2P" relay --listen $R1 --public $R1 >"$W/relay1.log" 2>&1 & RELAY1=$!; wait_for "$W/relay1.log" listening; }

mkdir -p "$W/src/album/sub"
head -c "${MB}000000" /dev/urandom >"$W/src/album/big.bin"
echo hello >"$W/src/album/sub/note.txt"
: >"$W/src/album/empty"
ALBUM="$W/src/album"

"$P2P" relay --listen $R1 --public $R1 >"$W/relay1.log" 2>&1 & RELAY1=$!
wait_for "$W/relay1.log" listening || exit 1
for n in 2 3; do
  eval "a=\$R$n"
  "$P2P" relay --listen "$a" --public "$a" --bootstrap $R1 >"$W/relay$n.log" 2>&1 &
  wait_for "$W/relay$n.log" "joined the DHT" || exit 1
done

send --relay $R1 "$ALBUM"; receive --relay $R1 --dest "$W/d1"
wait $SEND; check "direct transfer, both sides exit 0" test $? = 0
check "direct: folder identical, path was direct" eval 'same "$ALBUM" "$W/d1/album" && grep -q "\"path\":\"direct\"" "$W/recv.log"'

send --relay $R1 --relay-only "$ALBUM"; receive --relay $R1 --relay-only --dest "$W/d2"; wait $SEND
check "relayed: folder identical, path was relayed" eval 'same "$ALBUM" "$W/d2/album" && grep -q "\"path\":\"relayed\"" "$W/recv.log"'

# The same without --json, printed: this is what a person sees.
"$P2P" send --relay $R1 "$ALBUM" >"$W/send.txt" 2>&1 & SEND=$!
wait_for "$W/send.txt" Code: && P2P_CODE=$(sed -n 's/^Code: //p' "$W/send.txt") "$P2P" receive --yes --relay $R1 --dest "$W/d0" >"$W/recv.txt" 2>&1
wait $SEND
printf '\n$ p2p send --relay %s album\n' $R1; cat "$W/send.txt"
printf '\n$ p2p receive --relay %s\n' $R1; cat "$W/recv.txt"; echo
check "text output: folder identical" same "$ALBUM" "$W/d0/album"
rm -rf "$W/d0" "$W/d1" "$W/d2"

send --bootstrap $R2 "$ALBUM"; receive --bootstrap $R3 --dest "$W/d3"; wait $SEND
check "DHT: sender knows only relay 2, receiver only relay 3" same "$ALBUM" "$W/d3/album"

send "$ALBUM"; receive --dest "$W/d4"; wait $SEND
check "LAN: no relay at all" eval 'same "$ALBUM" "$W/d4/album" && grep -q "\"path\":\"lan\"" "$W/recv.log"'

new_relay
# Wrong words: both sides fail, nothing is written, and the code is spent.
send --relay $R1 "$ALBUM"; GOOD=$CODE
CODE=$(echo "$CODE" | sed 's/-.*//')-aardvark-adroitness-absurd; [ "$CODE" = "$GOOD" ] && CODE=${CODE%absurd}accrue
receive --relay $R1 --dest "$W/d5"; rc=$?; wait $SEND; sc=$?
check "wrong code: receiver exits 1 with a clear message" eval '[ $rc = 1 ] && grep -q "code check failed" "$W/recv.log"'
check "wrong code: sender exits 1, nothing written" eval '[ $sc = 1 ] && [ ! -e "$W/d5" ]'
CODE=$GOOD; receive --relay $R1 --dest "$W/d5"
check "wrong code: the right code no longer works either" grep -q "no such code" "$W/recv.log"

new_relay
# kill -9 the receiver part way, then start again with a new code.
send --relay $R1 --relay-only "$ALBUM"
P2P_CODE=$CODE "$P2P" receive --json --yes --relay $R1 --relay-only --dest "$W/d6" >"$W/recv.log" 2>&1 & RECV=$!
until_moving "$W/d6"; kill -9 $RECV; wait $RECV 2>/dev/null; kill $SEND; wait $SEND 2>/dev/null
check "kill -9 receiver: a partial file was left" eval '[ -e "$W/d6/album/big.bin.p2ppart" ]'
send --relay $R1 --relay-only "$ALBUM"; receive --relay $R1 --relay-only --dest "$W/d6"; wait $SEND
HAD=$(sed -n 's/.*"done":\([0-9]*\).*"event":"progress".*/\1/p' "$W/recv.log" | head -1)
check "kill -9 receiver: resumed from $HAD bytes, folder identical" eval '[ "${HAD:-0}" -gt 1000000 ] && same "$ALBUM" "$W/d6/album"'

# Ctrl-C on the sender: the receiver must hear about it at once, not after an idle timeout.
send --relay $R1 --relay-only "$ALBUM"
P2P_CODE=$CODE "$P2P" receive --json --yes --relay $R1 --relay-only --dest "$W/d7" >"$W/recv.log" 2>&1 & RECV=$!
until_moving "$W/d7"; T=$(date +%s); kill -TERM $SEND; wait $SEND; sc=$?; wait $RECV; rc=$?; T=$(($(date +%s) - T))
if [ -z "$EXE" ]; then # Windows cannot deliver SIGTERM to a process, so there it is a plain kill
  check "interrupted sender: exit 130, receiver exit 1 after $T s" eval '[ $sc = 130 ] && [ $rc = 1 ] && [ $T -le 10 ]'
fi

# The relay dies during a direct transfer: it is no longer involved.
send --relay $R1 "$ALBUM"
P2P_CODE=$CODE "$P2P" receive --json --yes --relay $R1 --dest "$W/d8" >"$W/recv.log" 2>&1 & RECV=$!
until_moving "$W/d8"; kill -9 $RELAY1; wait $RECV; rc=$?; wait $SEND
check "relay killed during a direct transfer: it still completes" eval '[ $rc = 0 ] && same "$ALBUM" "$W/d8/album"'

# Swarm: one sharer, one downloader that seeds, then the seeder's copy is damaged on disk.
"$P2P" share --json --bootstrap $R2 "$ALBUM" >"$W/share.log" 2>&1 & SHARE=$!
wait_for "$W/share.log" '"announced"'; LINK=$(field "$W/share.log" link)
P2P_LINK=$LINK "$P2P" get --yes --bootstrap $R3 --seed --dest "$W/g1" >"$W/get1.log" 2>&1 & GET1=$!
wait_for "$W/get1.log" Announced
check "share/get: folder identical" same "$ALBUM" "$W/g1/album"
P2P_LINK=$LINK "$P2P" get --yes --bootstrap $R2 --dest "$W/g2" >"$W/get2.log" 2>&1
check "swarm of two: identical, both peers contributed" eval 'same "$ALBUM" "$W/g2/album" && [ $(grep -c "chunks from" "$W/get2.log") = 2 ]'
for k in $(seq 0 5 $((MB - 1))); do printf 'damaged' | dd of="$W/g1/album/big.bin" bs=1000000 seek=$k conv=notrunc status=none; done
P2P_LINK=$LINK "$P2P" get --yes --bootstrap $R2 --dest "$W/g3" >"$W/get3.log" 2>&1
check "seeder with a damaged file: download still identical" same "$ALBUM" "$W/g3/album"
kill -9 $SHARE; wait $SHARE 2>/dev/null
P2P_LINK=$LINK "$P2P" get --yes --bootstrap $R2 --dest "$W/g4" >"$W/get4.log" 2>&1; rc=$?
check "only the damaged seeder left: fails, no finished file" eval '[ $rc = 1 ] && [ ! -e "$W/g4/album/big.bin" ]'
kill $GET1

# A full disk: the sender learns the reason, and the partial file stays for a resume.
mkdir -p "$W/small"
if [ "$(uname)" = Linux ] && sudo -n mount -t tmpfs -o "size=20m,mode=777" tmpfs "$W/small" 2>/dev/null; then
  send --relay $R2 "$ALBUM"; receive --relay $R2 --dest "$W/small"; rc=$?; wait $SEND; sc=$?
  check "disk full: both exit 1 and the sender is told why" eval '[ $rc = 1 ] && [ $sc = 1 ] && grep -q "no space left" "$W/send.log" && grep -q "no space left" "$W/recv.log"'
else
  echo "skip  disk full (needs Linux and passwordless sudo)"
fi

[ $FAILED = 0 ] && echo "ALL OK"
exit $FAILED
