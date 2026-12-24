# p2p: encrypted file transfer between two computers, in Go

[![ci](https://github.com/aman99dex/Decentralised-P2P-File-Sharing/actions/workflows/ci.yml/badge.svg)](https://github.com/aman99dex/Decentralised-P2P-File-Sharing/actions/workflows/ci.yml)

Send a file or folder to someone by reading them a short code. The two machines connect directly
when their NATs allow it and through a relay when they do not. The relay, and anyone else on
the path, sees only ciphertext.

Recorded by CI ([`scripts/e2e.sh`](scripts/e2e.sh)), sender and receiver on one Linux machine:

```
$ p2p send --relay 127.0.0.1:4411 album
Sending album (600.0 MB, 3 files)
Code: 74-christmas-passenger-sterling
Waiting for receiver…
Connected (direct, 0 ms, end-to-end encrypted).
600.0 MB in 3.0 s (201.1 MB/s)
Done ✓

$ p2p receive --relay 127.0.0.1:4411
Connected (direct, 1 ms, end-to-end encrypted).
Receive album (600.0 MB, 3 files)? [y/N] y (--yes)
600.0 MB in 3.0 s (201.1 MB/s)
verified ✓  saved to /tmp/tmp.h7yUXBeBBt/d0/album
```

The receiver had the code in `P2P_CODE`; otherwise `receive` asks for it. In a terminal both sides
also show a progress bar with speed and time left.

**Status.** It works and is tested on Linux, macOS and Windows. There is no release and **no public
relay**: on one network you need nothing else, and across networks you run `p2p relay` on a
machine both sides can reach. The cryptography has not been audited; do not bet your safety on it.

## Try it in 60 seconds

Needs Go 1.26 or newer.

```
git clone https://github.com/aman99dex/Decentralised-P2P-File-Sharing p2p && cd p2p
go build ./cmd/p2p

./p2p send README.md                # terminal 1: prints a code
./p2p receive --dest /tmp/in        # terminal 2, or another machine on the same network
```

Across networks, with your own relay on a server that has UDP port 4001 open:

```
server$  ./p2p relay --listen :4001
you$     ./p2p send --relay server:4001 photos/
them$    ./p2p receive --relay server:4001
```

A link that many people can download from, each of whom can help to serve it:

```
server$  ./p2p relay --listen :4001 --public server:4001     # also a DHT node
you$     ./p2p share --bootstrap server:4001 video.mkv       # prints a link
them$    ./p2p get --bootstrap server:4001 --seed
```

`--json` prints one event per line for scripts. `p2p help` lists every option.

## How it works

```mermaid
flowchart LR
  subgraph S[Sender]
    s1[Merkle tree<br/>256 KiB chunks]
  end
  subgraph R[Receiver]
    r1[verify, then write<br/>resume]
  end
  relay[(Relay<br/>pairs two streams,<br/>copies ciphertext)]
  S -- "1. allocate code number" --> relay
  R -- "2. claim code number" --> relay
  S <-. "3. SPAKE2 from the words → keys<br/>4. swap addresses, encrypted" .-> R
  S == "5. hole punched: direct QUIC" ==> R
  S -- "or: stay on the relay" --> relay --> R
```

1. **A short code becomes a strong key.** `74-christmas-passenger-sterling` is a number that finds the other
   side, and three words (24 bits) that go into SPAKE2 (RFC 9382). An attacker gets
   nothing to try offline, only a few online guesses at 1 in 16.7 million each: one against each
   side from the middle of a relayed or LAN transfer; through the DHT, up to three against each
   `receive` you start and one against the sender.
2. **Then the peers look for a direct path.** One UDP socket carries everything, so the address
   the relay saw is the address the peer can reach. Both sides start at the same instant. A path
   is used only after both prove, on that path, that they hold the key.
3. **Every chunk is checked before it is written.** An RFC 6962 Merkle tree covers each file.
   Kill either side, start again with a new code, and the transfer continues.
4. **No relay has to be special.** Relays with a public address form a Kademlia DHT. The
   sender and the receiver may each know a different one.
5. **`share` and `get` are a swarm.** Chunks are encrypted under a key that is only in the link,
   and the Merkle root covers the ciphertext, so seeders and the DHT never see names or content.

| Package | What to read it for |
|---|---|
| [`internal/spake2`](internal/spake2), [`internal/session`](internal/session) | the PAKE, checked against the RFC's vectors; key confirmation |
| [`internal/secure`](internal/secure) | the record layer: per-direction keys, counter nonces, explicit end |
| [`internal/transfer`](internal/transfer), [`internal/safepath`](internal/safepath) | the protocol, and a receiver that trusts no name |
| [`internal/relay`](internal/relay), [`internal/direct`](internal/direct) | rendezvous, abuse limits, hole punching |
| [`internal/dht`](internal/dht), [`internal/swarm`](internal/swarm) | Kademlia over QUIC; multi-source download |
| [`docs/adr`](docs/adr) | 13 decisions, each with the options that lost |
| [`docs/WHAT_BROKE.md`](docs/WHAT_BROKE.md) | the bugs, and how each was found |

There are five direct dependencies: quic-go, `x/crypto` (ChaCha20-Poly1305), `x/net` (multicast), `x/sys`
(file locks on Windows) and `filippo.io/nistec` (P-256 point arithmetic for SPAKE2, which the standard library does not expose).

## What has been measured

**Speed**, against other tools with default settings except for the choice of path, median of 3 runs on one GitHub machine.
Method, ranges and memory are in [docs/benchmarks.md](docs/benchmarks.md):

| | fast LAN (1000 MB) | 200 Mbit/s, 40 ms (200 MB) | the same with 1% loss (20 MB) |
|---|---|---|---|
| **p2p, direct** | 369 MB/s | 21.8 MB/s | 5.5 MB/s (0.9 to 8.0) |
| croc 10.2.1, direct | 126 MB/s | 19.5 MB/s | 1.7 MB/s |
| scp | 509 MB/s | 20.8 MB/s | 0.6 MB/s |
| **p2p, through a relay** | 270 MB/s | 21.8 MB/s | 0.8 MB/s |
| croc 10.2.1, through its relay | 114 MB/s | 18.6 MB/s | 1.4 MB/s |

The path of each tool was checked by counting bytes at the relay. scp wins on a fast LAN, and croc wins
through a relay with loss. Peak memory stayed at or below 22 MB on both sides, for a 1 GB file too.

**NAT traversal**, two containers behind emulated NATs with 20 ms of added delay, 20 MB each, all
content verified. Run by CI on every push ([`lab/matrix.sh`](lab/matrix.sh)):

| | port-restricted cone | full cone | symmetric | stock Linux |
|---|---|---|---|---|
| **port-restricted cone** | direct | direct | relay | direct |
| **full cone** | direct | direct | direct | not run |
| **symmetric** | relay | direct | relay | not run |
| **stock Linux** | direct | not run | not run | direct |

The relayed cases take about 6 s longer, which is how long we try before giving up.

**Swarm:** four seeders capped at 6 MB/s each delivered 96 MB 3.9 times as fast as one. With 3
of 10 seeders killed during the download, 20 of 20 downloads finished with the right content. With
one of three seeders sending corrupt data, 20 of 20 did.

**Failure tests with real processes** ([`scripts/e2e.sh`](scripts/e2e.sh), in CI): `kill -9` and
resume, Ctrl-C, a wrong code, the relay dying during a direct transfer, a seeder whose file is damaged
on disk, and a full disk.

## Threat model

| Who | What they can do | What they cannot do |
|---|---|---|
| **The relay** or anyone on the path | See both IP addresses, sizes and timing. Refuse service. Guess at the words, once against each side; with the DHT, up to three times against each `receive` ([ADR-0008](docs/adr/0008-code-phrase.md)). Wrong guesses end the attempt, and the users see it | Read or change content or names |
| **A malicious sender** who has the code | Offer you a file you do not want. You see the name and size first | Write outside the folder you chose, overwrite a file, follow a symlink, use a Windows device name, or show one name and deliver another |
| **A malicious seeder** | Send junk (found by hash, and the seeder is dropped). Learn your IP and which chunks you ask for | See names or content; make you save a wrong byte |
| **DHT nodes** | Hide or flood records for a key they know, which blocks a rendezvous | Forge a record that leads to a successful transfer |
| **Someone who gets a share link** | Read those files, for ever. A link cannot be revoked | |

Not covered: hiding *that* two addresses talk, a compromised computer, and post-quantum attackers
(P-256 and X25519 are not).

## Limits

- No public relay, no packages, no release yet.
- The path is chosen before the transfer. A transfer that starts on the relay stays there
  ([ADR-0010](docs/adr/0010-direct-upgrade-before-transfer.md)).
- Swarm seeders need an address the downloader can reach. `get` does not punch holes.
- LAN discovery is IPv4 multicast, which some corporate and guest networks block.
- A lookup in the DHT stops at the first node that answers with records, so a flood of false records
  can hide a real one, and `receive` gives up after three wrong senders. Lookups over disjoint paths are not built.
- Do not run two receives at once where one writes into a folder the other is receiving
  ([ADR-0009](docs/adr/0009-receiver-path-safety.md)). Two receives of the same name are refused.
- The relay has limits (connections, claims per minute, bytes per session and per day) but no
  metrics and no graceful drain.
- Linux gives a program small UDP buffers, which costs speed on fast links. On a relay or a fast
  machine: `sysctl -w net.core.rmem_max=7500000 net.core.wmem_max=7500000`.
- Not tested: real carrier-grade NAT, IPv6 between networks, and more than about 50 DHT nodes.

## Development

```
go test ./...                 # unit and in-process integration tests
scripts/e2e.sh                # real processes; Linux with sudo adds the full-disk case
scripts/fuzz.sh 30s           # every fuzz target
lab/matrix.sh                 # NAT lab, needs Docker
bench/run.sh                  # against croc, scp and iperf3, needs Docker
```

A tag such as `v0.3.0` builds archives and their checksums into a draft release
([`release.yml`](.github/workflows/release.yml)); CI rehearses that without publishing.

The first version of this repository was a Python LAN file share with a central tracker. It is kept at
[`v0-tracker`](https://github.com/aman99dex/Decentralised-P2P-File-Sharing/tree/v0-tracker).

MIT licence. Related: [relaymesh](https://github.com/aman99dex/relaymesh), an encrypted Android
messenger over a Bluetooth mesh.
