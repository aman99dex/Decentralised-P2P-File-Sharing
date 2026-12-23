# Benchmarks

Two kinds: real transfers next to other tools, and simulations with many nodes. Both run on GitHub's
shared machines from [`bench.yml`](../.github/workflows/bench.yml), so anyone can rerun them, and
absolute numbers vary with the machine. Compare tools within one run only.

## Against croc, scp and plain TCP

[`bench/run.sh`](../bench/run.sh), 2026-12-24,
[run 51430555495](https://github.com/aman99dex/Decentralised-P2P-File-Sharing/actions/runs/51430555495):
4 CPUs (AMD EPYC 9V74), Linux 7.0, croc v10.2.1.

**Method.** One container, three network namespaces (sender, receiver, relay) on a bridge; `tc netem`
adds delay, loss and a rate limit on the way out of each. Random data on a tmpfs. Median of 3 runs.
The clock runs from starting the receiver to its exit, so it includes connecting, the PAKE and hole
punching. It excludes the sender's hashing, which happens before a code is printed. Every received file
is compared byte for byte. Memory is the peak resident size.

**No limit, no added delay, 1000 MB.** CPU is the limit here.

| Tool | Throughput | Range | Sender memory | Receiver memory |
|---|---|---|---|---|
| scp | **310 MB/s** | 308 to 324 | not measured | 11 MB |
| p2p, direct | 295 MB/s | 295 to 299 | 15 MB | 17 MB |
| p2p, relayed | 205 MB/s | 203 to 206 | 15 MB | 17 MB |
| croc | 109 MB/s | 109 to 112 | 71 MB | 22 MB |
| iperf3, one TCP stream, no encryption or disk | 3224 MB/s | | | |

**200 Mbit/s (25 MB/s), 40 ms round trip, 200 MB.** The link is the limit.

| Tool | Throughput | Range | Sender memory | Receiver memory |
|---|---|---|---|---|
| p2p, direct | **21.8 MB/s** | 21.8 to 21.8 | 22 MB | 14 MB |
| p2p, relayed | **21.8 MB/s** | 21.8 to 21.8 | 21 MB | 14 MB |
| scp | 20.8 MB/s | 20.8 to 20.8 | not measured | 5 MB |
| croc | 19.5 MB/s | 19.5 to 19.5 | 31 MB | 17 MB |
| iperf3, one TCP stream | 22.2 MB/s | | | |

**The same link with 1% loss each way, 20 MB.** Congestion control is the limit.

| Tool | Throughput | Range | Sender memory | Receiver memory |
|---|---|---|---|---|
| p2p, direct | 2.1 MB/s | **0.9 to 3.9** | 16 MB | 19 MB |
| croc | 2.0 MB/s | 1.6 to 2.1 | 27 MB | 18 MB |
| p2p, relayed | 0.8 MB/s | 0.8 to 0.9 | 13 MB | 13 MB |
| scp | 0.7 MB/s | 0.6 to 0.7 | not measured | 6 MB |
| iperf3, one TCP stream | 0.9 MB/s | | | |

**Reading it.**
- On a fast local network, scp is faster than we are, and one plain TCP stream is ten times as
  fast. QUIC runs in user space, and we encrypt twice: QUIC's TLS, and our own layer, which is what
  keeps a relay from reading the data.
- On an ordinary link the tools differ by about 10%. This is the case most transfers are in.
- With loss, everyone falls far below the link. Three runs that spread from 0.9 to 3.9 are too few
  to say that we beat croc. The relayed path is slower because two hops lose packets, and one QUIC
  stream has one congestion window, where croc opens several TCP connections.
- Memory does not grow with the file.
- croc compresses by default, which costs it time on random data. We ran every tool with its
  defaults.

## Simulations

`internal/sim` runs many real nodes (real QUIC, DHT and swarm) in one process over loopback:

```
P2P_SIM=1 go test -run TestSim -v -count=1 -timeout 12m ./internal/sim
```

All nodes share the machine's CPU, and there is no latency or loss. The numbers show how the protocol
behaves, not internet speed. 2026-12-24,
[run 51419015622](https://github.com/aman99dex/Decentralised-P2P-File-Sharing/actions/runs/51419015622):

| Simulation | Result |
|---|---|
| DHT, 50 nodes, 100 lookups | 100 found; median 1 round, maximum 2; median 3 RPCs |
| Swarm, 96 MB, each seeder capped at 6 MB/s | 1 seeder 16.7 s; 4 seeders 4.3 s; **3.90 times as fast** |
| Churn, 10 seeders, 3 killed during the download, 20 runs | 20 of 20 complete and correct |
| Corruption, 1 corrupting and 2 honest seeders, 20 runs | 20 of 20 correct; 14 bad chunks caught, none written |

50 nodes are too few to show logarithmic growth. An earlier run gave a speedup of 1.94, on a busy Windows
laptop and before the upload limiter was fixed
([WHAT_BROKE.md](WHAT_BROKE.md)).
