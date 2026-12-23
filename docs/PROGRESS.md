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
| 3 | Relay + QUIC, rendezvous, abuse limits | **done, verified**; release/deploy not done | real-process E2E in CI (`scripts/e2e.sh`). GoReleaser config and a tag-triggered draft release, rehearsed in CI. Not yet: a tag, signing, brew/scoop, a public relay |
| 4 | Direct paths: address echo, candidates, hole punch + relay race, path confirmation, NAT lab | **done, verified**; LAN mode without a relay (ADR-0013); mid-transfer migration not built (ADR-0010) | NAT lab in CI: 9 of 12 pairings direct, the 3 that cannot be go through the relay (docs/research/nat-lab-results.md) |
| 5 | Kademlia DHT rendezvous | **done, verified** (ADR-0011) | 40-node brute-force lookup check, churn, forgery tests; CLI test across 3 relays |
| 6 | Swarm: share / get | **done, verified** (ADR-0012); providers must be directly reachable | 4-seeder, corrupt-seeder, resume, reseed tests; CLI test share → get → reseed → get |
| 7 | Proof: simulation, benchmarks, README numbers | **done, verified** | docs/benchmarks.md: DHT 100/100 lookups on 50 nodes, swarm speedup 3.90x with 4 seeders, churn 20/20, corruption 20/20, comparison with croc and scp |
| 8 | Hardening pass | **done, verified** | docs/WHAT_BROKE.md; regression tests next to the code; NAT lab, real-process, fuzz and release rehearsal jobs in CI |

## Next step
The build is complete on branch `engine`. The owner reviews and merges it, then the teaching pass
starts from LEARNING-LOG.md. For release: push a tag (this drafts a release), and host a relay.

Worth building next, in this order: hole punching for `get` (reuse `internal/direct`), disjoint
DHT lookups, relay metrics and graceful drain, upgrading to a direct path during a transfer.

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
- 2026-12-24: Hardening pass on branch `engine`: read every package as an attacker, ran it as real
  processes, fixed what broke (docs/WHAT_BROKE.md). Added LAN mode, `--json`, Ctrl-C handling, a
  comparison benchmark, and CI jobs for the NAT lab, real processes, fuzzing and the release.
- 2026-12-24: An independent review of `engine` reproduced twelve more defects, among them an endless
  ping loop, a wrong file reported as verified, and nonce reuse after an edit. All fixed with
  regression tests (docs/WHAT_BROKE.md). The share link format changed.
