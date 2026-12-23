#!/bin/bash
# Runs inside the bench container. Three network namespaces on one bridge:
#   a (10.9.0.1, sender)   b (10.9.0.2, receiver)   r (10.9.0.3, relay for p2p and croc)
# netem sits on the way out of each, so a round trip pays the delay twice.
set -uo pipefail
RUNS=${RUNS:-3}; LINKS=${LINKS:-lan wan lossy}
# Root may exceed net.core.rmem_max, so quic-go gets the 7 MB UDP buffers it asks for here. An
# ordinary user on Linux needs: sysctl -w net.core.rmem_max=7500000 net.core.wmem_max=7500000
ip link add br0 type bridge; ip link set br0 up
i=0
for n in a b r; do
  i=$((i + 1))
  ip netns add $n
  ip link add v$n type veth peer name eth0 netns $n
  ip link set v$n master br0 up
  ip -n $n addr add 10.9.0.$i/24 dev eth0
  ip -n $n link set eth0 up; ip -n $n link set lo up
  ip -n $n route add default dev eth0   # so that multicast has somewhere to go
done
on() { ip netns exec "$@"; }
on r croc relay >/tmp/crocrelay.log 2>&1 &
on a /usr/sbin/sshd
on a iperf3 -s -D >/dev/null
sleep 1

now() { date +%s%N; }
peak() { awk '/Maximum resident/{m = $6/1024} END{printf "%d", m}' "$1"; }
MAX=120 # seconds before a transfer counts as failed
finish() { # start, end, received file: prints the result line, or nothing if the file is wrong
  echo "  run: $((($2 - $1) / 1000000)) ms" >&2
  if cmp -s /data/src/file "$3"; then echo "$1 $2 $(peak /tmp/s.time) $(peak /tmp/r.time)"
  else echo "FAILED:" >&2; tail -c 600 /tmp/s.log /tmp/s.err /tmp/r.log >&2; fi
}

# Each tool prints: start, end, sender peak RSS (MB), receiver peak RSS (MB). The clock runs from
# starting the receiver to its exit, so connection setup counts and the sender's hashing,
# done before it prints a code, does not (for p2p and croc alike).
run_p2p() {
  rm -rf /data/dst; : >/tmp/s.log
  # A relay of its own for each run: one relay allows 5 claims a minute per address.
  # Not through on(): the pid must be the relay's, not that of a subshell around it.
  ip netns exec r /p2p relay --listen 10.9.0.3:4001 >/tmp/relay.log 2>&1 &
  local relay=$!; for _ in $(seq 50); do grep -q listening /tmp/relay.log && break; sleep 0.1; done
  on a /usr/bin/time -v -o /tmp/s.time timeout $MAX /p2p send --relay 10.9.0.3:4001 "$@" /data/src/file >/tmp/s.log 2>/tmp/s.err &
  local pid=$! code=""
  while [ -z "$code" ] && kill -0 $pid 2>/dev/null; do sleep 0.1; code=$(sed -n 's/^Code: //p' /tmp/s.log); done
  local t0; t0=$(now)
  P2P_CODE=$code on b /usr/bin/time -v -o /tmp/r.time timeout $MAX /p2p receive --yes --relay 10.9.0.3:4001 "$@" --dest /data/dst >/tmp/r.log 2>&1 || kill $pid
  local t1; t1=$(now); wait $pid; kill $relay; wait $relay 2>/dev/null
  [ $# = 1 ] || grep -q '(direct' /tmp/r.log || echo "NOT DIRECT" >&2
  finish $t0 $t1 /data/dst/file
}
run_croc() { # options for croc send...
  rm -rf /data/dst; mkdir -p /data/dst; : >/tmp/s.log; : >/tmp/s.err
  export CROC_SECRET="1234-bench-code-$RANDOM"
  on a /usr/bin/time -v -o /tmp/s.time timeout $MAX croc --yes --ignore-stdin --relay 10.9.0.3:9009 send "$@" /data/src/file >/tmp/s.log 2>&1 </dev/null &
  local pid=$!; for _ in $(seq 300); do grep -aq 'Code is' /tmp/s.log && break; sleep 0.1; done; sleep 1
  local t0; t0=$(now)
  (cd /data/dst && on b /usr/bin/time -v -o /tmp/r.time timeout $MAX croc --yes --ignore-stdin --relay 10.9.0.3:9009 >/tmp/r.log 2>&1 </dev/null) || kill $pid
  local t1; t1=$(now); wait $pid
  finish $t0 $t1 /data/dst/file
}
run_scp() {
  rm -rf /data/dst; mkdir -p /data/dst; : >/tmp/s.time; : >/tmp/s.log; : >/tmp/s.err
  local t0; t0=$(now)
  on b /usr/bin/time -v -o /tmp/r.time timeout $MAX scp -q -o BatchMode=yes -o StrictHostKeyChecking=no root@10.9.0.1:/data/src/file /data/dst/file >/tmp/r.log 2>&1
  finish $t0 "$(now)" /data/dst/file
}

relayed() { on r awk '/eth0:/ {print $2}' /proc/net/dev; } # bytes that have arrived at the relay's machine

# The "via relay" column is measured, not taken from what a tool says: bytes that arrived at the
# relay's machine during the runs, as a share of the bytes transferred.
row() { # name, command...
  local name=$1; shift
  local out=() before; before=$(relayed)
  for _ in $(seq "$RUNS"); do out+=("$("$@")"); done
  local via=$((($(relayed) - before) / (MB * 10000 * RUNS)))
  printf '%s\n' "${out[@]}" | grep . | awk -v name="$name" -v mb="$MB" -v via="$via" '
    {s[NR] = mb / (($2 - $1) / 1e9); if ($3 > a) a = $3; if ($4 > b) b = $4}
    END {if (!NR) {print "| " name " | failed | | | | |"; exit}
         n = asort_(s); med = s[int((n + 1) / 2)];
         printf "| %s | %.1f MB/s | %.1f to %.1f | %d%% | %s | %s |\n", name, med, s[1], s[n], via, a ? a " MB" : "n/a", b ? b " MB" : "n/a"}
    function asort_(x,  i, j, t) {for (i = 1; i <= NR; i++) for (j = i + 1; j <= NR; j++) if (x[j] < x[i]) {t = x[i]; x[i] = x[j]; x[j] = t}; return NR}'
}

echo "kernel $(uname -r), $(nproc) CPUs ($(sed -n 's/^model name[^:]*: //p' /proc/cpuinfo | head -1)), $(croc --version), $(/p2p version)"
for link in $LINKS; do
  case $link in
  lan)   MB=1000; NET="";                                     WHAT="no limit, no added delay" ;;
  wan)   MB=200;  NET="delay 20ms rate 200mbit limit 10000";  WHAT="200 Mbit/s, 40 ms round trip" ;;
  lossy) MB=20;   NET="delay 20ms rate 200mbit loss 1% limit 10000"; WHAT="200 Mbit/s, 40 ms round trip, 1% loss each way" ;;
  esac
  for n in a b r; do
    ip netns exec $n tc qdisc del dev eth0 root 2>/dev/null
    [ -n "$NET" ] && { ip netns exec $n tc qdisc add dev eth0 root netem $NET || exit 1; }
  done
  rm -rf /data/dst; mkdir -p /data/src; head -c ${MB}000000 /dev/urandom >/data/src/file
  echo; echo "### $link: $WHAT, ${MB} MB of random data, median of $RUNS"
  echo; echo "| tool | throughput | range | via relay | sender peak memory | receiver peak memory |"; echo "|---|---|---|---|---|---|"
  row "p2p, direct" run_p2p
  row "p2p, relayed" run_p2p --relay-only
  row "croc" run_croc
  row "croc --no-local" run_croc --no-local
  row "scp" run_scp
  tcp=$(on b iperf3 -c 10.9.0.1 -R -t 8 -f M | awk '/receiver/{print $7}')
  echo "| iperf3, one TCP stream (no disk, no encryption) | $tcp MB/s | | | | |"
done
