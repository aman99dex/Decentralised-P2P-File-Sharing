#!/usr/bin/env bash
# Hole-punch result per NAT pairing. A = sender's NAT, B = receiver's NAT. Direction matters:
# the sender dials, the receiver punches (ADR-0010). Prints a markdown table and fails if a
# transfer breaks or takes a path other than the one theory predicts. A symmetric NAT sends from
# a port nobody can guess, so it works only against a NAT that lets anyone in (full cone).
cd "$(dirname "$0")"
export LAB_NO_BUILD=${LAB_NO_BUILD:-}
export NETEM=${NETEM-delay 20ms}   # realistic latency; see docs/research/nat-lab-results.md
echo "| sender NAT | receiver NAT | path | time (20 MB) |"
echo "|---|---|---|---|"
bad=0
for pair in "cone cone" "full cone" "cone full" "full full" "symmetric cone" "cone symmetric" "symmetric full" "full symmetric" "symmetric symmetric" "quirky quirky" "quirky cone" "cone quirky"; do
  want=direct; [[ $pair == *symmetric* && $pair != *full* ]] && want=relayed
  set -- $pair
  out=$(./run.sh "$1" "$2" 20)
  set -- $(grep -m1 "^$1 $2 " <<<"$out")
  note=""
  [ "$3" = "$want" ] || { note=" (expected $want)"; bad=1; echo "$out" >&2; }
  echo "| $1 | $2 | $3$note | $4 |"
  export LAB_NO_BUILD=1
done
exit $bad
