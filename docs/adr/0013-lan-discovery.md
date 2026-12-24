# ADR-0013: On a LAN, find the sender by multicast, with no relay

- **Status:** Accepted, 2026-12-24.
- **Evidence:** `internal/lan`, `cmd/p2p` `TestLANWithoutRelay`, the LAN check in `scripts/e2e.sh`

## Context
No public relay exists, so a first-time user had to run a relay before sending one file to the
laptop next to them. Two machines on one network do not need a third.

## Options
| Option | For | Against |
|---|---|---|
| mDNS / DNS-SD | A standard; visible to other tools | A DNS encoder and an mDNS responder, or a dependency that has one; port 5353 is shared with the system's own responder, which behaves differently on every OS |
| **Our own multicast question and answer** (as Syncthing does) | One packet each way, about 150 lines, no name to register | Only our tool understands it; needs a firewall opening like any LAN tool |
| UDP broadcast | Works without joining a group | Reaches every device on the network; IPv4 only |

## Decision
- With neither `--relay` nor `--bootstrap`, the sender listens on multicast group
  `239.255.77.80`, UDP port `27180`. The receiver asks for a hash of the nameplate (the number at the
  start of the code) on every interface; the sender answers with its QUIC port. The receiver
  dials it and runs the ordinary PAKE.
- Discovery is **not trusted**. Anyone on the network can see the nameplate and can answer; they
  then fail the PAKE, which costs them one guess at 24 bits, as on a relay. The secret words
  are never sent. The hash hides nothing (there are few numbers); it only gives a fixed length.
- The first connection that claims the nameplate gets the one attempt at the sender, and the code is
  then spent. Someone in the middle gets one more, at the receiver (ADR-0008).
- `golang.org/x/net/ipv4` becomes a direct dependency. It was already in the build through
  quic-go. The standard library can join a group on one interface only, and a laptop usually has
  several (Wi-Fi, Ethernet, Docker, a VPN).

## Consequences
- IPv4 only. Guest Wi-Fi that isolates clients, and some corporate networks, drop multicast; the
  user is then told to use a relay.
- Someone on the LAN can burn a code by claiming it first (denial of service, not disclosure).

## What an interviewer might ask
- *Why does the receiver ask, and not the sender announce?* Then a sender that nobody is looking
  for is silent, and the nameplate is on the network only while someone looks for it.
- *What broke?* Windows reads the "loop multicast back to this machine" option on the receiving
  socket, and POSIX systems on the sending one; Go turns it off on listeners. Two
  terminals on one Windows laptop therefore could not find each other. See
  [WHAT_BROKE.md](../WHAT_BROKE.md).
