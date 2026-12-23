# Benchmarks

Produced by `internal/sim`: many real nodes (real QUIC, real DHT, real swarm) on one machine's
loopback. Reproduce with:

```
P2P_SIM=1 go test -run TestSim -v -count=1 -timeout 9m ./internal/sim
```

Caveat: all nodes share one machine's CPU, and there is no real network latency or loss. The
numbers show protocol behaviour (hops, correctness, scaling shape), not internet throughput.
Measured 2026-10-28 on a Windows laptop that was also busy, so timings are pessimistic.

## DHT lookup (50 nodes, 100 lookups)

| Metric | Result |
|---|---|
| Lookups that found the record | 100 / 100 |
| Rounds per lookup | median 1, p90 2, max 2 |
| RPCs per lookup | median 3 |

50 nodes is too few to show log N growth; the 40-node brute-force check in `internal/dht`
tests covers lookup correctness.

## Swarm speedup (96 MB file, each seeder capped at 6 MB/s)

| Seeders | Time |
|---|---|
| 1 | 27.6 s |
| 4 | 14.2 s |

Speedup 1.94x, well short of 4x. The 1-seeder time is also slower than the cap alone explains
(about 16 s), so the machine, not the protocol, was likely the limit. Rerun on an idle machine
before quoting this number.

## Churn (24 MB file, 10 seeders, 3 killed mid-download, 20 runs)

20 / 20 downloads completed with a byte-identical file, even though 3 of 10 seeders
vanished without a goodbye (stall timeout 2 s).

## Corruption (8 MB file, 1 corrupting + 2 honest seeders, 20 runs)

20 / 20 runs ended with the correct file. 19 bad chunks were detected in total across the
runs (under one per run on average). Likely because the downloader drops the corrupt seeder
after its first bad chunk and takes the rest from honest ones, but that is unconfirmed. Zero
bad bytes reached the output file.
