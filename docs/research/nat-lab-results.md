# NAT lab results (measured 2026-10-27)

Run with `NETEM="delay 20ms" lab/matrix.sh` (20 MB, one transfer per cell, real Linux NAT
containers, Docker Desktop on Windows; `lab/` has everything). Sender's NAT is the row, the
receiver's NAT is the column. "direct" means hole punching worked; "relayed" means the 6 s
attempt timed out and the transfer used the relay. **Every cell transferred correctly
(SHA-256 verified); the path only changes speed and relay load.**

| sender NAT | receiver NAT | path | time |
|---|---|---|---|
| cone | cone | direct | 1.2 s |
| full | cone | direct | 1.4 s |
| cone | full | direct | 1.4 s |
| full | full | direct | 1.7 s |
| quirky | quirky | direct | 1.2 s |
| quirky | cone | direct | 1.2 s |
| cone | quirky | direct | 1.3 s |
| symmetric | cone | relayed | 7.4 s |
| cone | symmetric | relayed | 7.0 s |
| symmetric | full | relayed | 7.0 s |
| full | symmetric | relayed | 7.1 s |
| symmetric | symmetric | relayed | 7.1 s |

**Reading it.** Punching works whenever neither side is symmetric (7 of 7 such cells). Any
symmetric NAT forces the relay (5 of 5), as theory predicts: its external port changes per
destination, so the port the relay observed is not the one the peer would reach. The ~6 s
extra is the attempt timeout (ADR-0010). Not tested: real carrier-grade NAT, IPv6, loss.

**NAT types** (see `lab/nat.sh`): `cone` is RFC 4787 port-restricted cone (same mapping for
every destination, unsolicited packets dropped without leaving state); `full` forwards any
inbound UDP; `symmetric` uses a new port per destination; `quirky` is stock Linux conntrack.

**Update, 2026-12-24 (GitHub runner, Ubuntu, `NETEM="delay 20ms"`, now a CI job).** The seven
pairs without a symmetric NAT are direct (0.9 s for 20 MB). `symmetric`/`full` was direct too:
the sender's packets reach a NAT that lets anyone in, from whatever port. The October run recorded
it as relayed; we do not know why, and the environment was different (Docker Desktop).
`full`/`symmetric` was relayed (6.7 s) until the sender learned to dial the address the punch
packets come from, and is direct since (0.9 s). `symmetric` with `cone` or `symmetric` needs the
relay (6.7 s). `lab/matrix.sh` now fails if any pair takes another path.

## What building the lab taught us (each of these cost an hour)
1. **Our first "all direct" matrix was a lie.** Docker's host happily routed
   `192.168.1.x` to `192.168.2.x`, so the peers reached each other's *private* addresses and
   every cell passed without any NAT traversal. Fix: the NAT containers drop RFC 1918
   forwarding, as an ISP would. **A test that cannot fail proves nothing.**
2. **Docker's `internal: true` networks** drop frames addressed outside their subnet (since
   Docker 28), which breaks routing through a NAT container. We use plain networks and
   override the default routes inside the containers.
3. **Latency matters to the test.** On a docker bridge the one-way latency is ~0.1 ms, below
   scheduling jitter. Each NAT then often saw the *peer's* first packet before its own
   outbound, and stock Linux conntrack punishes that (it creates an "unreplied" entry, then
   remaps our source port when we answer, so the hole is at the wrong port). With a realistic
   20 ms the race disappears and `quirky` and `full` pairs punch fine. Hence the protocol
   starts both sides together (`syncStart`, DCUtR-style) and the lab defaults to adding delay.
4. **Known limitation.** A NAT that creates state from unsolicited inbound packets can still
   break a punch if the peer's packet wins the race by more than our start skew. Retrying from a
   fresh socket (new port, new address echo) would fix it; not built.
