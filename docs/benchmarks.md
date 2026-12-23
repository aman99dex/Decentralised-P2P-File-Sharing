# Benchmarks

Two kinds: real transfers next to other tools, and simulations with many nodes. Both run on GitHub's
shared machines from [`bench.yml`](../.github/workflows/bench.yml), so anyone can rerun them, and
absolute numbers vary with the machine. Compare tools within one run only.

## Against croc, scp and plain TCP

[`bench/run.sh`](../bench/run.sh), 2026-12-24,
[run 51439821564](https://github.com/aman99dex/Decentralised-P2P-File-Sharing/actions/runs/51439821564):
4 CPUs (Intel Xeon 6975P-C), Linux 7.0, croc v10.2.1.

**Method.** One container, three network namespaces (sender, receiver, relay) on a bridge; `tc netem`
adds delay, loss and a rate limit on the way out of each. Random data on a tmpfs. Median of 3 runs.
The clock runs from starting the receiver to its exit, so it includes connecting, the PAKE and hole
punching. It excludes the sender's hashing, which happens before a code is printed. Every received file
is compared byte for byte. Memory is the peak resident size.

**Which path each tool took is measured**, from the bytes that arrived at the relay's machine: 0% for
both direct rows, for scp and for croc with its defaults (it finds the sender on the local network and
connects straight to it), and 100% to 105% (packet headers and retransmissions included) for the
relayed rows. `croc --no-local` turns that shortcut off and is the one to compare with our relayed path.

**No limit, no added delay, 1000 MB.** CPU is the limit here.

| Tool | Path | Throughput | Range | Sender memory | Receiver memory |
|---|---|---|---|---|---|
| scp | direct | **509 MB/s** | 505 to 518 | not measured | 12 MB |
| p2p | direct | 369 MB/s | 357 to 370 | 15 MB | 16 MB |
| croc | direct | 126 MB/s | 125 to 127 | 68 MB | 21 MB |
| p2p `--relay-only` | relay | 270 MB/s | 270 to 271 | 15 MB | 18 MB |
| croc `--no-local` | relay | 114 MB/s | 113 to 115 | 85 MB | 24 MB |
| iperf3, one TCP stream, no encryption or disk | direct | 7098 MB/s | | | |

**200 Mbit/s (25 MB/s), 40 ms round trip, 200 MB.** The link is the limit.

| Tool | Path | Throughput | Range | Sender memory | Receiver memory |
|---|---|---|---|---|---|
| p2p | direct | **21.8 MB/s** | 21.8 to 21.8 | 22 MB | 14 MB |
| scp | direct | 20.8 MB/s | 20.8 to 20.8 | not measured | 6 MB |
| croc | direct | 19.5 MB/s | 19.5 to 19.5 | 32 MB | 18 MB |
| p2p `--relay-only` | relay | **21.8 MB/s** | 21.8 to 21.8 | 22 MB | 14 MB |
| croc `--no-local` | relay | 18.6 MB/s | 18.6 to 18.6 | 28 MB | 18 MB |
| iperf3, one TCP stream | direct | 22.2 MB/s | | | |

**The same link with 1% loss each way, 20 MB.** Congestion control is the limit.

| Tool | Path | Throughput | Range | Sender memory | Receiver memory |
|---|---|---|---|---|---|
| p2p | direct | 5.5 MB/s | **0.9 to 8.0** | 16 MB | 20 MB |
| croc | direct | 1.7 MB/s | 1.4 to 1.9 | 30 MB | 17 MB |
| scp | direct | 0.6 MB/s | 0.5 to 0.7 | not measured | 5 MB |
| p2p `--relay-only` | relay | 0.8 MB/s | 0.8 to 0.9 | 13 MB | 13 MB |
| croc `--no-local` | relay | 1.4 MB/s | 1.4 to 1.4 | 22 MB | 17 MB |
| iperf3, one TCP stream | direct | 2.4 MB/s | | | |

**Reading it.**
- On a fast local network, scp is faster than we are, and one plain TCP stream is many times as
  fast. QUIC runs in user space, and we encrypt twice: QUIC's TLS, and our own layer, which is what
  keeps a relay from reading the data.
- On an ordinary link the tools differ by 15% or less on the same path. This is the case most
  transfers are in.
- With loss, everyone falls far below the link. Our direct result is not a number to rely on: the three
  runs spread from 0.9 to 8.0, and an earlier run of the same benchmark had a median of 2.1.
- Through a relay with loss, croc is faster than we are. Two hops lose packets, and our one QUIC stream
  has one congestion window, where croc opens several TCP connections.
- Memory does not grow with the file.
- croc compresses by default, which costs it time on random data. Apart from `--no-local`, we ran every
  tool with its defaults.

## Simulations

`internal/sim` runs many real nodes (real QUIC, DHT and swarm) in one process over loopback:

```
P2P_SIM=1 go test -run TestSim -v -count=1 -timeout 12m ./internal/sim
```

All nodes share the machine's CPU, and there is no latency or loss. The numbers show how the protocol
behaves, not internet speed. 2026-12-24,
[run 51439821564](https://github.com/aman99dex/Decentralised-P2P-File-Sharing/actions/runs/51439821564):

| Simulation | Result |
|---|---|
| DHT, 50 nodes, 100 lookups | 100 found; median 1 round, maximum 2; median 3 RPCs |
| Swarm, 96 MB, each seeder capped at 6 MB/s | 1 seeder 16.7 s; 4 seeders 4.3 s; **3.90 times as fast** |
| Churn, 10 seeders, 3 killed during the download, 20 runs | 20 of 20 complete and correct |
| Corruption, 1 corrupting and 2 honest seeders, 20 runs | 20 of 20 correct; 20 bad chunks caught, none written |

50 nodes are too few to show logarithmic growth. The DHT simulation itself takes 6 s; it took 60 s until idle nodes
stopped pinging each other and the test stopped building a second client for each lookup. An earlier run gave a speedup of 1.94, on a busy Windows
laptop and before the upload limiter was fixed
([WHAT_BROKE.md](WHAT_BROKE.md)).
