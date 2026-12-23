# ADR-0011: Our own Kademlia on QUIC streams, server-mode relays only

- **Status:** Accepted, 2026-10-27. Implements SPEC phase 5; follows ADR-0002 and ADR-0008.
- **Evidence:** `docs/research/dht.md`; `internal/dht` tests (brute-force lookup check, churn,
  forgery); `cmd/p2p` `TestDHTRendezvousAcrossRelays`

## Context
With one relay, everyone must know that relay, and it sees every rendezvous. We want a receiver
to find the sender's relay from the code alone, so any relay can serve and none is special.

## Decision
- **Kademlia**, k = 20, α = 3, XOR metric, 256 buckets, least-recently-seen first; a full
  bucket admits a newcomer only if its oldest entry stops answering a ping.
- **Identity:** node ID = SHA-256(ed25519 public key). Every response carries a signature over
  the request nonce, so a node cannot claim an ID it does not hold the key for. *(S/Kademlia's
  proof-of-work puzzle on top of this is not implemented; it raises Sybil cost but does not
  stop it.)*
- **Client/server mode (as IPFS):** only relays with a public address (`p2p relay --public`)
  serve and enter routing tables. `send`/`receive` are clients: they look up and publish but are
  never contacted, so NATed laptops do not pollute tables.
- **Only answered contacts enter the table.** Nodes learned from a response are queried before
  they are inserted; an inbound requester is admitted only after we call it back at its claimed
  address and it proves its key (bounded, so requests cannot make us a ping cannon). Per-bucket
  cap of 2 contacts per /24 against eclipse floods.
- **Records** are signed by the publisher: `{key, value ≤ 512 B, pub, seq, expiry}`. A node
  verifies the signature, refuses lifetimes over 10 minutes (= the sender's unpaired timeout),
  keeps the highest `seq` per publisher, at most 8 publishers per key. Stored on the 8 closest
  nodes.
- **Key = SHA-256("p2p/1 rendezvous" ‖ nameplate)**, never derived from the secret words.
- **Rendezvous flow:** sender picks a random 6-digit nameplate, asks a relay from its bootstrap
  list for exactly that nameplate (retrying if taken), and publishes `{relay: addr}`. The
  receiver looks up the key and tries every record in turn. The sender's ephemeral public key
  is bound into SPAKE2 identity A, so a forged record leads to a relay where confirmation fails.
- **Transport:** RPC is one QUIC stream per request on the node's one UDP socket, sharing the
  relay's listener (negotiated by ALPN `p2p/1-dht`).

## Update, 2026-12-24
- **The identity proof is bound to the connection.** A signature over the nonce alone could be
  forwarded: Mallory passes Alice's nonce to Bob, returns Bob's signature, and Alice files
  Mallory's address under Bob's ID. The signature now also covers a value exported from the TLS
  session (RFC 5705), which differs on the two connections.
- **An answer is bounded** (contacts, records, rounds), and a returned record must be for the key
  that was asked for.
- A full store first drops expired records before it refuses a new one.
- **Open:** a lookup stops at the first node that returns records, and a node keeps at most 8
  publishers for a key. Someone who learns a nameplate or a share root can fill those places with
  their own records. That blocks a rendezvous; it does not expose data.

## Update after an independent review, 2026-12-24
- **A ping never carries `From`.** `From` asks the other side to check us, and the check is a ping. When
  that ping carried `From` too, two idle nodes checked each other as fast as the CPU allowed.
- **The cap per /24 counts the address a node answered from**, not the one it claims. A hostname
  has no /24, so nodes that called themselves by name were not capped.
- **Our own public address is decided by vote**, one per server, a tie going to the server that
  answered first. Before, the last answer won, and one liar could make a sharer announce an address of the
  liar's choice. Many liars can still outvote the rest.

## Not built (known gaps)
Bucket refresh and republish (records live 10 min, so republish is unnecessary; refresh would
matter for long-lived nodes), disjoint-path lookups, the S/Kademlia puzzle, persistence of the
routing table, per-record write tokens. A long-lived public deployment should add them.

## What an interviewer might ask
- *Why does Kademlia use XOR?* It is a symmetric, unidirectional metric: for any point and
  distance there is exactly one node at that distance, so lookups converge and a node learns
  about the nodes that query it.
- *How many hops?* O(log N): each round gets at least one bit closer. Measured: 7 rounds /
  20 RPCs on 40 nodes (α = 3), and 1 round when the record sits near the first node asked.
- *What stops someone planting a record for my code?* They can publish one (anyone can), but it
  fails the PAKE: it costs them one guess at 24 bits, and the receiver moves on to the next
  record, three failures at most (ADR-0008). A flood of records is capped at 8 publishers per key per node.
- *Eclipse attack?* Prefer long-lived contacts, cap per /24, only admit answered contacts.
  Not fully solved without disjoint lookups and the puzzle (listed above).
