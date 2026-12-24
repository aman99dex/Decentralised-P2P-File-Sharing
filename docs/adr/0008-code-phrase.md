# ADR-0008: Code phrase: nameplate + 3 PGP words, single use, never in argv

- **Status:** Accepted, 2026-10-16
- **Evidence:** `docs/research/crypto.md`, `docs/research/dht.md`

## Context
The code has to be short enough to read aloud and strong enough against online guessing. It
also has to work as a lookup key for rendezvous without leaking the secret part.

## Decision
- **Format:** `<nameplate>-<w1>-<w2>-<w3>`, for example `4-tiger-orbit-quantum`.
  - The **nameplate** is a short public number, used only to find the other peer.
  - The **3 words** come from the PGP wordlist, alternating its even and odd lists so that a
    dropped or swapped word is detected. That gives 3 × 8 = **24 bits**, a 1-in-16.7M chance
    per online guess.
- **Only the words go into SPAKE2.** Rendezvous keys (the relay mailbox, the DHT key
  `H("p2p/1" ‖ nameplate)`) use the nameplate alone. **Nothing derived from the words is ever
  stored or published.** If it were, an attacker could enumerate 2^24 candidates offline.
- **Single use.** A failed key confirmation burns the nameplate on both sides. The relay
  refuses a third party on a nameplate ("crowded", as in wormhole).
- **Never in argv.** `p2p receive` prompts for the code, or reads `P2P_CODE`. Command-line
  arguments are visible to other local users through the process list (croc CVE-2023-43621).
- **Nameplate allocation (revised after the adversarial review):**
  - **Relay mode (Phases 3–4).** The relay picks a *random* free number from
    `[1, max(100, 10 × active sessions)]`. Codes stay short, but they can't be predicted the
    way "the smallest free number" can.
  - **Claims are rate-limited per IP** (for example 5 a minute). An attacker can't race to
    claim every live nameplate the moment it appears.
  - **Unpaired timeout: 10 minutes.** The sender has to wait while the code is read out, and
    the claim rate limit, not the timeout, is what stops squatting.
  - **DHT mode (Phase 5):**
    - nameplates are random 6-digit numbers. Collisions reach 50% only at about 1,200
      simultaneous sends, and even then they cost one retry.
    - **A DHT key can hold several records.** Each record is `{sender ephemeral public key,
      relay address, seq, expiry ≤ 10 min}`, signed by that key.
    - **That public key is bound into SPAKE2 identity A.** A receiver that follows a forged
      or replayed record runs the PAKE against the wrong identity, and confirmation fails.
- **Accepted residual risk:** an attacker can still burn individual codes (a DoS). Each
  attempt gives them the guesses counted below, and the sender simply retries with a new code.

## Consequences
- An attacker who squats a nameplate or impersonates a sender gets one online guess per
  run of the PAKE. How many runs that makes is counted in the update below.
- Typing the code at a prompt adds a small amount of friction compared with croc. We accept
  that.
- DHT records reveal the sender's relay address, not the sender's own IP. The IP is
  exchanged only inside the encrypted channel (ADR-0005).

## Update, 2026-12-24: how many guesses, really
Earlier versions of this file said "one guess per code". That holds for one run of the PAKE, not for
one code. An independent review counted eight against a single `receive`.

| Attacker | Guesses at 1 in 16.7M each |
|---|---|
| In the middle, relay or LAN mode | 2: one posing as the sender, one posing as the receiver |
| Forged DHT records | at most 3 for each `receive` that is started, plus 1 against the sender |

Before, a DHT receiver tried every record under the nameplate, up to 24 (three nodes, eight records
each). It now stops after **three** failed code checks and tells the user to get a new code.

| Limit | Cost |
|---|---|
| 1 | One forged record blocks an honest sender half of the time |
| **3 (chosen)** | Two forged records cannot keep a receiver from the honest sender. With `n` ≥ 2 forged records the honest sender is still reached with probability 3/(n+1) |
| none | Wrong guesses never block anyone, but every record is a guess |

Records are tried in random order. They used to be sorted by a sequence number that their author
picks, so forgers could always go first. A failed connection does not count, because it
gives away nothing about the words. It costs time instead: a relay that does not answer is given up after
10 seconds, and a sender who goes silent during the handshake after 15, so two forged records delay a
receiver by at most 50 seconds. The attacker can still block a rendezvous by flooding the key,
which was true before (ADR-0011), or by claiming the code at the
honest relay first, which spends it. Running `receive` again with the same code gives three more guesses,
which is why the message asks for a new code.

## What an interviewer might ask
- *Is 24 bits enough?* Yes, because guessing is online-only and every failure aborts the
  transfer. An attacker gets a handful of attempts, and the legitimate pair
  notices them.
- *Why not put the code in the DHT key?* It would make offline enumeration possible, which
  turns a 1-in-16.7M online guess into a certain offline match.
