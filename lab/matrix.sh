#!/usr/bin/env bash
# Hole-punch success per NAT pairing. A = sender's NAT, B = receiver's NAT. Direction
# matters: the sender dials, the receiver punches (ADR-0010). Output is a markdown table.
cd "$(dirname "$0")"
export LAB_NO_BUILD=${LAB_NO_BUILD:-}
export NETEM=${NETEM-delay 20ms}   # realistic latency; see docs/research/nat-lab-results.md
echo "| sender NAT | receiver NAT | path | time (20 MB) |"
echo "|---|---|---|---|"
first=1
for pair in "cone cone" "full cone" "cone full" "full full" "symmetric cone" "cone symmetric" "symmetric full" "full symmetric" "symmetric symmetric" "quirky quirky" "quirky cone" "cone quirky"; do
  set -- $pair
  line=$(./run.sh "$1" "$2" 20 | tail -1)
  set -- $line
  echo "| $1 | $2 | $3 | $4 |"
  export LAB_NO_BUILD=1
done
