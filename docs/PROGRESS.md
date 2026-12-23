# Progress

## Mode
**Build first, teach at the end** (owner's instruction, 2026-10-26). No lessons, exercises or
quizzes until the build is complete. After every turn: append to `docs/LEARNING-LOG.md` and
update the table below.

## Where the build stands

| # | Phase | Status | Evidence |
|---|---|---|---|
| 0 | Go + groundwork | done | CI, skeleton (PR #1 merged) |
| 1 | Bytes on the wire: framing, manifest + Merkle, resume | **done, verified** | `internal/{manifest,secure,transfer}` tests; resume test |
| 2 | Crypto: SPAKE2, wordcode, record layer | **done, verified** | all 4 RFC 9382 vectors pass; fuzz targets for spake2, secure, safepath |
| 3 | Relay + QUIC, rendezvous, abuse limits | **done, verified**; release/deploy not done | real-process E2E: 150 MB, hashes identical. Not yet: GoReleaser/cosign/brew/scoop, deploying a public relay |
| 4 | Direct paths: address echo, candidates, hole punch + relay race, path confirmation, NAT lab | **done, verified**; mDNS LAN-only mode and mid-transfer migration not built (ADR-0010) | docker NAT lab: direct 7/7 non-symmetric pairings, relay 5/5 symmetric (docs/research/nat-lab-results.md) |
| 5 | Kademlia DHT rendezvous | **done, verified** (ADR-0011) | 40-node brute-force lookup check, churn, forgery tests; CLI test across 3 relays |
| 6 | Swarm: share / get | **done, verified** (ADR-0012); providers must be directly reachable | 4-seeder, corrupt-seeder, resume, reseed tests; CLI test share → get → reseed → get |
| 7 | Proof: simulation, benchmarks, README numbers | **in progress**: `internal/sim` written; all four simulations run and passing (docs/benchmarks.md); speedup number needs an idle-machine rerun | DHT 100/100 lookups on 50 nodes; churn 20/20, corruption 20/20, swarm speedup 1.94x (noisy) |

## Next step
Finish Phase 7: rerun the speedup test on an idle machine, then the build is complete and the
teaching pass starts from LEARNING-LOG.md. After that: release/deploy (GoReleaser, public relay).

## Open questions
- Public relay hosting needs an account (Oracle free tier per ADR-0007) and a domain. Owner
  action, later. The binary already works with `--relay`/`P2P_RELAY` against any relay.

## Log
- 2026-10-16: Read the old Python codebase. Interviewed the owner; confirmed the intent
  (`docs/intent/p2p-share.md`). Researched crypto, NAT, DHTs and tooling (`docs/research/`).
  Wrote SPEC.md and ADRs 0001–0009 after an adversarial review. Phase 0: Go module, CI, tag
  `v0-tracker`, PR #1 merged.
- 2026-10-26: Owner switched to build-first. Built phases 1–3 end to end (see
  LEARNING-LOG.md): SPAKE2, wordcode, safepath, Merkle manifest, secure records, transfer
  protocol, QUIC relay, session, CLI. `go test -race ./...` green; real-process transfer of
  150 MB verified byte-identical.
- Note: main has a ruleset that restricts updates. Merges need `gh pr merge --admin` (the
  owner approved this).
