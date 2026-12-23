# Learning log

Raw material for the teaching pass. The owner chose (2026-10-26) to **build first, teach at
the end**, so after every working turn we append what was built, the concepts behind it, the
Go it used, and what to ask in the quiz. When the build is complete, each entry becomes a
lesson that goes from an analogy down to the wire format. Nothing here is the lesson itself.

Format per entry: **Built** · **Concepts** · **Go features** · **Bugs we hit (great stories)** ·
**Quiz seeds** · **Where in code**.

---

## 2026-10-26 (turn 1): the whole relayed path, end to end

**Built.** A working `p2p send` / `p2p receive` / `p2p relay`. Verified with real processes:
150 MB folder sent through a relay on loopback at about 117 MB/s, SHA-256 identical, empty
file and nested folder included.

Packages (bottom up):

| Package | Job |
|---|---|
| `internal/spake2` | RFC 9382 SPAKE2 on P-256 (asymmetric). Passes all 4 RFC Appendix B vectors byte for byte, including confirmation MACs |
| `internal/wordcode` | `4-tiger-orbit-quantum`: nameplate + 3 PGP words (24 bits), even/odd lists detect swapped or dropped words |
| `internal/safepath` | the only way a sender-chosen name becomes a path (ADR-0009); fuzzed |
| `internal/manifest` | 256 KiB chunks, RFC 6962 Merkle tree, content root covering names and sizes |
| `internal/secure` | length-prefixed frames, ChaCha20-Poly1305 records, per-direction keys, counter nonces, explicit END |
| `internal/transfer` | OFFER → ACCEPT → LEAVES → HAVE → CHUNK → DONE; verify-before-write; resume by re-hashing |
| `internal/session` | SPAKE2 handshake + key confirmation over any stream, then the record layer |
| `internal/relay` | QUIC server: allocate nameplate, claim, blind splice, abuse limits; QUIC client |
| `cmd/p2p` | the CLI |

**Concepts to teach (in this order, each from zero).**
1. What a program is; `go run`; one static binary (lesson 1 chunk 1 was already taught once).
2. Bytes and framing: why a stream needs length prefixes (TCP/QUIC have no message boundaries).
3. Hashing and Merkle trees: why chunk-level verification; why 0x00/0x01 prefixes; CVE-2012-2459.
4. Symmetric encryption (AEAD), nonces, why per-direction keys, why a nonce must never repeat.
5. Why a short code is weak, offline vs online guessing, and what a PAKE changes.
6. SPAKE2 itself: M and N, the blinded public messages, the transcript, key confirmation.
7. Rendezvous and relays: why two strangers need a meeting point; why the relay is untrusted.
8. Path traversal and hostile input (croc's audit; `safepath`); verify-before-write.
9. Resume by re-hashing vs a progress file.
10. Graceful close: why closing a connection can lose the last bytes.

**Go features used (name each the first time it is taught).** packages and `internal/`;
`error` values, `errors.Is`, `%w` wrapping; `io.Reader`/`io.Writer`/`io.ReadWriter`
(interfaces satisfied implicitly); slices and `append`; maps; structs and methods; pointer vs
value receivers; `defer`; goroutines, channels, `select`, `sync.Mutex`, `sync.WaitGroup`;
`context.Context` and cancellation; generics (`readJSON[T any]`); table-driven tests,
`t.Helper`, `t.Cleanup`, `t.TempDir`, `t.Setenv`; fuzz tests; the race detector; `flag`;
`encoding/json`, `encoding/binary`; build tags none; `go vet`, `gofmt`.

**Bugs we hit (tell these as stories; each teaches a real lesson).**
- *Truncated test vectors.* Our copy of the RFC vectors ended two lines early, so the last
  confirmation MAC "didn't match". Lesson: when a crypto test fails, suspect the test data
  before the crypto. The TT and Ke matched while the MAC didn't, which pointed at the data.
- *The relay swallowed its own error replies.* It wrote "too many attempts" and immediately
  closed the QUIC connection, which discards bytes still in flight. The client saw only
  "application error 0x0". Fix: FIN the stream, then give the client a moment to hang up.
- *The final END record was sometimes lost.* Same cause on the client: `Close()` raced the
  last write. Fix: after our FIN, read until the peer's FIN (proof it read everything).
  Lesson: **closing is part of the protocol**, not an afterthought.
- *Symlink check was too strict.* Our first `mkdirAll` refused any symlink on the way to the
  root, which would break a user whose Downloads folder is a link. We now check only the
  components *below* the destination.

**Quiz seeds.**
- Why can't we hash the code into a key? (24 bits, offline brute force in seconds.)
- Why does a failed confirmation not tell the guesser anything? (receiver aborts silently.)
- Why encrypt the frame *type*? (relay shouldn't learn which records are control vs data.)
- What stops a malicious sender writing `../../.ssh/authorized_keys`? (`safepath.Join`.)
- Why verify a chunk *before* writing it? Why re-hash on resume instead of saving progress?
- What does the relay see? (IPs, timing, record lengths. Not names, sizes or content.)
- Why is QUIC's TLS certificate ignored (`InsecureSkipVerify`) and is that safe? (yes: trust
  comes from the PAKE; TLS there only makes the transport work.)

**Where.** `internal/*` as above; tests sit next to each package; the end-to-end test is
`internal/session/e2e_test.go` and the CLI one is `cmd/p2p/main_test.go`.

**Known gaps, on purpose, for later phases.** No direct (hole-punched) path yet, no LAN mode,
no DHT, no share/get, no release pipeline, no free-disk-space check before accepting, receiver
aborts (rather than refetches) on a bad chunk because there is only one source until the swarm.

---

## 2026-10-26 (turn 1, part 2): direct paths (Phase 4a)

**Built.** `internal/direct` + `internal/qtls`; relay address echo; CLI tries a direct path by
default and falls back to the relay (`--relay-only` skips the attempt). Verified with real
processes: `scripts/e2e.sh` (150 MB, identical hashes) in both modes. On one machine the
direct path is found through the LAN address, so this proves the machinery, not NAT punching;
the docker NAT lab (next) is what tests real NATs.

**Concepts.** NAT (why your laptop has no public address); NAT mapping and filtering types
(full-cone, restricted, port-restricted, symmetric); hole punching; why one UDP socket must be
shared by the relay connection and the peer connection; address echo (STUN idea); QUIC
client/server roles on one socket; path confirmation (a handshake is not authentication); why
the outcome is agreed over the relay; the trade-off in ADR-0010 (pre-transfer upgrade vs
mid-transfer migration).

**Go features.** `net/netip` (`AddrPort`, `Unmap`, `IsLoopback`...); `context.AfterFunc`;
`sync.Once` for idempotent close; a goroutine per candidate with a result channel; closures
capturing loop variables (Go 1.22 per-iteration semantics); embedding (`relay.Stream` embeds
`*quic.Stream`); returning a `func()` cleanup.

**Bugs/decisions worth telling.**
- The first fallback test was flaky *because the dev machine really has a LAN address*, so
  the "no direct path" case found one. Fix: tests inject the candidate list (`Options.Local`)
  instead of depending on the host's interfaces. Lesson: a test that depends on the machine's
  network is not a unit test.
- Candidates from the peer are authenticated but not trusted: capped at 16, loopback and
  link-local and multicast refused, so a hostile peer cannot make us spray packets.

**Quiz seeds.** Why can't two NATed peers just connect? What is a NAT mapping and why does a
symmetric NAT break the trick? Why does the receiver send punch packets? Why must the
sender's MAC come first? Why agree on the result over the relay? What does the relay learn
(your public IP and port, which it needs anyway)?

---

## 2026-10-27: the NAT lab (Phase 4b)

**Built.** `lab/`: docker compose with two Linux NAT routers (cone, full, symmetric, quirky),
two peers, a relay; `lab/run.sh` (one transfer) and `lab/matrix.sh` (all pairings). Added
`syncStart` (RTT-measured simultaneous start) and symmetric punching to `internal/direct`.
Results and lessons: `docs/research/nat-lab-results.md`. Headline: direct whenever neither NAT
is symmetric (7/7), relay otherwise (5/5), every transfer verified.

**Concepts.** NAT mapping vs filtering (RFC 4787); full-cone, port-restricted, symmetric;
why unsolicited packets must be dropped statelessly; conntrack and its port-remap quirk;
RFC 1918 and why ISPs don't route it; netem and why latency matters in a test.

**The story to tell.** The first matrix showed 9/9 "direct", which looked great and was wrong:
Docker was routing the private subnets to each other. Making the lab *able to fail* is what
made the numbers mean something.

**Quiz seeds.** Why did symmetric NAT always fall back? Why start both sides at the same time?
What does "unreplied conntrack entry" mean and how did it break the hole? Why add delay in a
lab? How would you detect that a test "passes for the wrong reason"?

---

## 2026-10-27: Kademlia DHT rendezvous (Phase 5)

**Built.** `internal/dht` (routing table, signed records, iterative lookup, publish, client/server
mode, QUIC RPC), relay serves DHT on its port, `--bootstrap` / `--public` flags,
`session.Handshake` binds the sender's key into the PAKE. Tests: lookup equals a brute-force
"true K closest" on 40 real nodes; record survives 30% of nodes dying; forged, expired, over-long
records and impersonating responders rejected; CLI test where sender and receiver use different
relays and an attacker's decoy record is skipped. ADR-0011.

**Concepts.** Why a distributed hash table; XOR distance and why it works; buckets and prefix
length; iterative lookup (α, k); client vs server mode; Sybil and eclipse attacks; signed
records and expiry; why the DHT key must not contain the secret words; why bind the sender's
key into the PAKE.

**Go features.** generics-free but `[32]byte` arrays as map keys and conversions (`ID(slice)`);
`sort.Slice`; goroutine fan-out with a results channel; `sync.Mutex` around maps; interface
satisfied implicitly (`relay.Config.DHT`); `context.AfterFunc`.

**Quiz seeds.** Draw the bucket a node falls in for a given XOR distance. Why is the table
ordered least-recently-seen? What does a lookup do each round? How many RPCs for 1,000,000
nodes (about log2 N rounds)? Why can a malicious relay not read the code? What does an attacker
gain from publishing a record under your nameplate?

---

## 2026-10-27: swarm (Phase 6)

**Built.** `internal/swarm` (encrypted share, peer protocol, downloader with rarest-first,
pipelining, endgame, resume, partial seeding), `p2p share` / `p2p get`, provider records in the
DHT. Tests: 4 seeders all contribute (16/14/16/16 chunks), a corrupting seeder is dropped and the
download still finishes with zero bad bytes on disk, wrong key/root rejected, hostile index
rejected before any write, a downloader becomes a seeder after the origin disappears. ADR-0012.

**Concepts.** Why a swarm is faster; content-addressing; why the root covers the ciphertext;
deterministic encryption and nonce = chunk number; piece selection (rarest-first); pipelining;
endgame mode; why peers can be untrusted when every chunk is verified; bearer tokens.

**Quiz seeds.** Why does a seeder not need the key? Why is the nonce reuse safe here when it
would be fatal elsewhere? What happens if the only holder of a chunk leaves? What is endgame
mode and what does it cost? Why is a share link a secret while the root alone is not?

---

## 2026-10-29: simulation and benchmarks (Phase 7)

**Built.** `internal/sim`: gated tests (`P2P_SIM=1`) that run many real nodes on loopback and
print `RESULT` lines: DHT lookup rounds/RPCs on 50 nodes, swarm speedup with rate-limited
seeders, 30% seeder churn, a corrupting seeder. Numbers go in `docs/benchmarks.md`.

**Concepts.** Why simulate instead of unit test; what loopback can and cannot show (no latency,
shared CPU); why a rate-limited seeder models a home upload link; reading a benchmark honestly
(1.94x, not 4x, and why).

**Go features.** `testing.Short()` and env-var gating; `t.Cleanup`; `math/rand/v2`;
`sync.WaitGroup`; closures capturing loop variables (Go 1.22+ per-iteration semantics).

**Quiz seeds.** Why is 1.94x not 4x and how would you find out? Why does the DHT need only ~2
rounds at 50 nodes but more at 1,000,000? What does the corruption test prove that the unit test
does not?

---

## 2026-12-24: hardening, LAN mode, honest benchmarks (Phase 8)

**Built.** Fixes for everything in [WHAT_BROKE.md](WHAT_BROKE.md); `internal/lan` (ADR-0013);
`internal/safepath/dest.go`; Ctrl-C, ETA, `--json`, `--yes`; `bench/` against croc, scp and iperf3;
CI jobs for the NAT lab, real processes, fuzzing and a release rehearsal.

**Concepts.**
- *Channel binding*: a signature proves who made it, not who it was meant for. Tie it to the
  connection (TLS exporter) or it can be forwarded.
- *Time of check, time of use*: a path that was safe when you looked may not be when you open it.
  `os.Root` makes the check and the open one operation.
- *Every wait needs a deadline*, and a QUIC keep-alive is not one.
- *Bound everything a peer can make you do*: bytes, names, contacts, open files, dials, CPU.
- *Peer-reflexive candidates*: a packet that arrives tells you an address nobody could list.
- *A QUIC stream is lazy*: the other side sees it when the first byte arrives.
- *Multicast loopback* is applied on the sending socket by POSIX and on the receiving one by Windows.
- *Token bucket*: carry the overshoot forward, or the cap is lower than it says.

**Go features.** `os.Root`; `errors.As` with a typed error; `context.AfterFunc` to turn a
cancelled context into a socket deadline; `tls.ConnectionState.ExportKeyingMaterial`;
`crypto/hkdf` in the standard library; native fuzzing of a whole protocol by scripting the peer.

**Quiz seeds.** Why is signing a fresh nonce not enough to prove who you are talking to? Why does a
finished file get a hard link instead of a rename? Why is a relay limit per IPv6 address no
limit? Why can a symmetric NAT connect to a full-cone NAT but not to a port-restricted one? What is wrong with
comparing two benchmark runs when both the code and the machine changed?

---

## 2026-12-24: fixes after an independent review

**Built.** The entries under "Found by an independent review" in [WHAT_BROKE.md](WHAT_BROKE.md).

**Concepts.**
- *A check that triggers a check* never ends. Ask what each message causes the other side to send.
- *A Merkle root commits to the leaves, not to their number.* Sign or hash the count with it.
- *Deterministic encryption is safe only while the plaintext is fixed.* Enforce it where bytes leave.
- *An OS lock belongs to a process and dies with it; a lock file does not.*
- *Count a security bound over the whole flow*, not over one run of the protocol.
- *A failure test needs an attacker who lies about structure*, not only about data.

**Go features.** `syscall.Flock`, `windows.LockFileEx`, build tags; a test that starts its own binary as
a second process; hiding a concrete type in an interface to count packets.

**Quiz seeds.** Why must the lock file be removed before it is unlocked? Why does the limit on
guesses not count failed connections? What can someone compute from two ciphertexts under one key
and nonce? Why did a green test for a damaged seeder hide a leak?
