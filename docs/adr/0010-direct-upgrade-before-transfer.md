# ADR-0010: Try the direct path before the transfer starts, not mid-transfer

- **Status:** Accepted, 2026-10-26. Revises ADR-0004 §6 (migration) and SPEC §3 step 5.
- **Evidence:** `internal/direct`, tests in `internal/direct/direct_test.go`

## Context
ADR-0004 planned to start the transfer over the relay at once and then **migrate** to a
direct path in the middle (`MIGRATE(path_id, next_chunk)`, drain the old path to `END`, resume
on the new one). That is the most responsive design, and also the one with the most moving
parts: two live paths, a chunk-index handoff, and a window in which both peers must agree
exactly where the old path stopped.

## Options
| Option | For | Against |
|---|---|---|
| Migrate mid-transfer (ADR-0004) | Transfer starts instantly; the relay carries bytes only while punching | Complex; a bug here corrupts or stalls a transfer, which is the worst failure the product has |
| **Upgrade before the transfer** | One path per transfer, so one key, one counter, no handoff; the relay never carries bulk data when a direct path exists | Up to `Timeout` (6 s) of waiting before the offer when no direct path exists |
| Direct only | Simplest | Fails behind symmetric NAT and CGNAT |

## Decision
After the PAKE, both peers:
1. send their address candidates (interface addresses with our one UDP port, plus the public
   address the relay observed) to each other, **encrypted** over the relayed path;
2. the receiver sends small UDP "punch" packets at the sender's candidates every 200 ms, to
   open a hole in its NAT; the sender dials every receiver candidate at once with QUIC;
3. a new path is trusted only after **path confirmation**: each side sends
   `HMAC(k_path, "path-ok" ‖ role ‖ path_id ‖ TT)` on that path and verifies the other's. A
   stranger (or a hostile relay that knows both addresses) can complete QUIC but cannot
   produce the MAC, and is dropped;
4. both peers send `RESULT(ok)` over the relayed path and use the direct path only if **both**
   succeeded. If either failed, both stay on the relay. They can never end up on different
   paths;
5. the transfer then runs on exactly one path, with fresh keys for path 1 (`path_id = 1`,
   ADR-0004 §2-3). The relayed stream is closed when the direct path wins.

## Consequences
- Worst case adds `Timeout` (6 s) before the offer prompt when punching fails. Best case
  (LAN, open NAT) adds a few round trips.
- The `MIGRATE` message and the drain-to-`END` logic are not needed. If we later want
  mid-transfer upgrade (for example to start a huge transfer immediately), the path-confirmation
  and `RESULT` machinery here is reused as is.
- A second direct path (for example an IPv6 one after an IPv4 one) is out of scope.

## Update, 2026-12-24: learn the address from the punch packets
A receiver behind a symmetric NAT sends from a port that no candidate list can contain. If the
sender's NAT lets anyone in (full cone), its punch packets do arrive, and the address they came
from is the way back. The sender now dials it (ICE calls this a peer-reflexive candidate, RFC
8445). Each punch packet carries a 16-byte value derived from the PAKE key, so a stranger cannot
make the sender dial an address of its choice, and at most 4 addresses are learned. In the NAT lab
this moved the full cone / symmetric pair from the relay to a direct path.

## What an interviewer might ask
- *Why not just trust the QUIC handshake?* It authenticates nobody: both certificates are
  throwaway. The relay knows both addresses and could dial in first. Only a MAC keyed by the
  PAKE secret proves it is the same peer.
- *Why does one side send punch packets and the other dial?* QUIC needs a client and a server.
  The punch packets create the receiver's NAT mapping for the sender's address, so the
  sender's first handshake packets are let in instead of dropped. Both NATs then have a
  mapping for the other side.
- *Why agree on the outcome over the relay?* Success is not symmetric: one side can confirm
  its MAC check while the other's times out. Without an agreed outcome the two could pick
  different paths and the transfer would hang.
- *What happens behind a symmetric NAT?* The mapping the relay observed is not the one the
  peer would get, so the candidates are wrong, dialing times out, and we stay on the relay.
