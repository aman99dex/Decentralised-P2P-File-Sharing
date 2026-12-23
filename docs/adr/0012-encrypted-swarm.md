# ADR-0012: Share links, encrypted chunks under a ciphertext Merkle root, simple swarm

- **Status:** Accepted, 2026-10-27. Implements SPEC phase 6 (§4 "Share links").
- **Evidence:** `internal/swarm` tests (4 seeders, corrupting seeder, resume, partial seeding,
  hostile index); `cmd/p2p` `TestShareGetAndReseed`; `docs/research/dht.md` (BEP 3/52, Cohen)

## Context
`send`/`receive` is one sender to one receiver. We also want "here is a link, anyone who has it
can download from everyone who has the file". Seeders are strangers' machines, and the
rendezvous (DHT) is public, so the content must stay secret from them.

## Decision
- **Link = `p2p:<root>.<key>`**, both 256 bits (base32). `key` is random per share, so equal
  files do not give equal links (no "is this file shared?" oracle). The link is a bearer token:
  anyone who has it can read the files, and it cannot be revoked. The CLI says so.
- **Content = one stream of chunks:** the encrypted index (names, sizes), then every file's
  chunks. Chunk g is sealed with ChaCha20-Poly1305, nonce = g. The **Merkle root covers the
  ciphertext** (RFC 6962, as ADR-0006), so a chunk is verified without the key.
  Encryption is deterministic, so any peer holding the plaintext can re-encrypt and serve any
  chunk it has: a partial downloader is a seeder.
- **Providers** are listed in the DHT under `H("p2p/1 providers" ‖ root)` as signed records
  `{addrs}` (ADR-0011), refreshed every 8 of their 10 minutes.
- **Peer protocol:** one QUIC stream per peer (ALPN `p2p/1-swarm`), operations HELLO, LEAVES,
  BITMAP, REQUEST. Peers do not authenticate each other: everything served is ciphertext that
  the requester verifies, and the key never travels.
- **Downloader:** leaves from the first peer whose list hashes to the root in the link; index
  chunks next (decrypt, validate with the same checks as ADR-0009 before anything is written);
  then the swarm.
  - *Piece picking:* approximate rarest-first (sample 64 eligible chunks from a random start,
    take the one the fewest peers have), so the first picks are random too.
  - *Pipelining:* 16 outstanding requests per peer.
  - *Endgame:* when every missing chunk has been requested from someone, a peer with nothing else to
    do repeats the requests that have waited longest, two at a time; the first copy wins.
  - *Bad chunk:* hash mismatch drops that peer and returns its chunks to the pool.
  - *Resume:* existing `.p2ppart` data is re-sealed and re-hashed against the leaves.
- **Skipped on purpose:** choking and tit-for-tat (peers are not scarce-bandwidth strangers
  here), bitmap refresh while connected (availability is sampled at connect time).

## Update, 2026-12-24
Every wait on a peer has a deadline, the download ends when the last chunk is written and does not
wait for slow duplicates of it, and `share` says "announced" only when a DHT node has stored the
record.

After an independent review, the same day:
- **The root in the link covers the number of chunks:** `SHA-256(label ‖ count ‖ MTH)`. A Merkle root
  alone does not. The nodes one level above the leaves hash to the same root, so a hostile peer
  could pass those off as the leaves, and then no honest chunk matched. RFC 6962 has the same property and
  signs the tree size next to the root. Links made before this change do not work.
- **A seeder checks each sealed chunk against its leaf before it sends a byte.** If the shared
  file has changed, sealing it again would encrypt a second plaintext under the same key and
  nonce, and anyone with both ciphertexts could compute the XOR of the two versions. A damaged
  seeder therefore refuses now, where it used to send a chunk that the downloader rejected.
- **The endgame starts by need, not at "8 chunks left".** A slow peer could hold 16 chunks while
  the fast ones sat idle.

## Known gaps
- **Providers must be reachable** (public address, your LAN, or a forwarded port). A provider
  behind a NAT is not found by hole punching in this build; adding DCUtR-style punching to the
  swarm dial (reusing `internal/direct`) is the next step.
- No per-peer rate limiting beyond QUIC flow control.

## What an interviewer might ask
- *Why root over the ciphertext?* So seeders and the DHT never need the key, and a downloader can
  check a chunk from an untrusted peer before decrypting. With a plaintext root, verification
  would need the key or would leak a content hash (a confirmation oracle).
- *Why is the nonce the chunk number safe?* The key is unique per share and each (key, nonce)
  pair always seals the same plaintext, so a nonce is never reused with different data. The
  seeder enforces that: a chunk whose hash has changed is not sent.
- *Why rarest-first?* To keep rare chunks alive: if the only holder of a chunk leaves, nobody can
  finish. BitTorrent's measured finding (Cohen, Legout et al.) is that it keeps availability high.
- *What does a seeder learn?* The root, the downloader's IP and which chunks it asks for; never
  names, sizes or content.
