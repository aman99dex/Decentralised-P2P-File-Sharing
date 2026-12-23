#!/usr/bin/env bash
# Throughput and memory of p2p next to croc, scp and iperf3, on emulated links.
#   bench/run.sh                 all links, 3 runs each
#   RUNS=1 LINKS=lan bench/run.sh
# Needs Docker on a Linux host (or Docker Desktop) whose kernel has sch_netem.
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")"
(cd .. && GOOS=linux GOARCH=$(go env GOARCH) CGO_ENABLED=0 go build -o bench/p2p ./cmd/p2p)
docker build -q -t p2p-bench . >/dev/null
# UDP buffers belong to the host: quic-go wants 7 MB and Linux allows about 200 kB by default.
# The same setting is documented for anyone running a relay.
docker run --rm --privileged --name p2p-bench --tmpfs /data:size=5g \
  -e RUNS="${RUNS:-3}" -e LINKS="${LINKS:-lan wan lossy}" p2p-bench
