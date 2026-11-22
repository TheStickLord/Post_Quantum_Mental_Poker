> **Historical document.** This is the original design plan. Paths in it refer to the working folders
> it was written in (`ilmx/`, `PQ_Mental_Poker/`), not this repository. See README.md for the current layout.

# Plan: card games on the ilmx mix-net with shared-secret group decryption

Status as of 2026-11-19: **steps 1–7 of the work breakdown are implemented** as a new project inside `ilmx/` (see `ilmx/MIXCARDS.md`).
- Also done since then:
  - a standalone transcript verifier (`mixcards/verifier.py`, `python -m mixcards verify`);
  - an end-of-game reveal with an exact partial audit;
  - automatic key-generation restart after a disqualification;
  - evidence events for rejected shuffles and partials.
- Fast tests: 150 pass in about 35 s.
- Slow tests: 2 pass in about 100 s, including verifier rechecks of every shuffle proof.
- Not done yet:
  - the network layer (step 8);
  - revealing contributions when a player leaves, so the exact audit still works after dropouts.

## Setup (done)

- `ilmx/` is a fresh clone of https://github.com/Valeh2012/ilmx (upstream `3245b59`, "journal version").
- Branch `windows-port` has the patch from `PQ_Mental_Poker/native/ilmx_patches.diff` plus `compat.h`, **uncommitted**:
  - 32-bit `long` fixes: `1L<<43` becomes `1LL<<43`, and `labs` becomes `llabs`.
  - `PQMX_NV` can be set with `-D`.
  - The rejection-sampling check is fixed: all response vectors must be in bound, not just any one.
  - A dangling shortness-proof pointer is fixed.
  - Upstream does not work correctly on Windows without this patch.
- Builds with MSYS2 gcc 14 (there is no `make`, so the build calls gcc directly. The commands are below).
  - `test_rlwe`: 0 failures.
  - `test_mx` (10 ciphertexts, full proof with shortness): prove 10.9 s, verify 10.5 s, tally correct.

```bash
cd ilmx; F="-O3 -w -include compat.h -I."; S="polyvec.c poly.c ntt.c reduce.c util.c fips202.c symmetric-shake.c randombytes.c rlwe.c"
gcc $F $S test_rlwe.c -o build/test_rlwe.exe -lm
gcc $F -DSHORT=1 -c comm.c -o build/comm_short.o; gcc $F -DSHORT=1 -c shortness_proof.c -o build/sp_short.o
gcc $F -c comm.c -o build/comm_shuffle.o
gcc $F $S mxproof.c test_shuffle.c build/*.o -o build/test_mx.exe -lm
```

## What ilmx gives us, and what it lacks

| ilmx has | Card-game role |
|---|---|
| RLWE encryption over `Z_q[X]/(X^4096+1)`, q ≈ 2^62, 512-byte messages | one ciphertext per card |
| Re-encryption (add `Enc(0)`) | re-randomizing cards while shuffling |
| `mx_proof` / `mx_proof_verify`: a ZK proof that output = permutation of re-encrypted input | each player shuffles and proves it ("mix server" becomes "player") |

| ilmx lacks | Needed for |
|---|---|
| Distributed key generation. `rlwe_genkey` has one holder, and `a` comes from a private seed | no single player can decrypt alone |
| Partial decryption and combining partials | group reveal of a card |
| Proofs that a partial decryption is correct | catching a player who lies to change a revealed card |
| Fiat–Shamir binding of the proof to its ciphertexts and context | stopping proof replay across turns and games |

## Existing work next door: `PQ_Mental_Poker/`

`PQ_Mental_Poker/` already wraps ilmx for poker with **n-of-n** (additive) sharing:

- **Keys:** each player i publishes `b_i = a·s_i + e_i` with a short-key proof. The joint key is `(a, Σ b_i)`.
- **Partial decryption:** `d_i = u·s_i + f_i` (flooding noise below 2^32), with a proof tied to `b_i`.
- **Rest of the stack:** Python bindings, a hash-chained transcript, an independent verifier, and cheating tests.

What n-of-n can't do is let the game **survive a missing player**. If anyone drops out or refuses to send a partial, no card can be opened again. The main new feature in this plan is **t-of-n threshold** group decryption: any t players can open a card, and t−1 cannot.

> **Trade-off to accept up front.** With t < n, **any t colluding players can read every card**, including other players' hole cards. That's the price of drop-out tolerance. n-of-n is the privacy-maximal choice; t = n−1 is the usual compromise (tolerates one dropout).

## Design choice: how to share the secret

Two ways to get t-of-n:

**A. Shamir sharing of `S` over R_q.** Shares `S(i)` are uniform mod q, and reconstruction uses Lagrange coefficients λ_i.
- Partials are `d_i = u·(λ_i·S(i)) + f_i`.
- **Problem:** the shares aren't short. The existing short-key and partial-decryption proofs (Lyubashevsky Fiat–Shamir with aborts) don't apply.
- Proving correctness would need BDLOP commitments to each share plus linear-relation proofs. That's much more new crypto.

**B. Replicated secret sharing with short pieces (recommended).**
- For every set `T` of t−1 players, there's one short piece `s_T`. All players **not** in T hold it.
  - Any t players hold every piece, since for each T at least one of them is outside it.
  - The t−1 players in T are missing exactly `s_T`.
- Joint secret: `S = Σ_T s_T`. Joint key: `B = Σ_T b_T` with `b_T = a·s_T + e_T`.
- **Every piece is short**, so the existing key proof and partial-decryption proof work per piece with only bound changes.
- Cost: C(n, t−1) pieces.

| n | t | pieces |
|---|---|---|
| 4 | 3 | 6 |
| 5 | 3 | 10 |
| 6 | 4 | 20 |
| 6 | 5 | 15 |

  This is fine for table sizes. Partials are milliseconds each.

**Decision: B.** It reuses the proven building blocks and needs no trusted dealer.

### Distributed key generation for B

So that nobody knows `s_T` alone, each piece is itself a sum of contributions from every player.

1. **Seed for `a`.** Commit-and-reveal `r_i`; `seed = SHAKE(r_1…r_n)`; `a = expand(seed)`. This already exists.
2. **Contribute.** For every T, player i samples ternary `s_{i,T}, e_{i,T}` and publishes `b_{i,T} = a·s_{i,T} + e_{i,T}` with a short-key proof.
3. **Deliver.** Player i sends `(s_{i,T}, e_{i,T})` privately to each holder of T (everyone not in T).
   - In-process simulation first.
   - Networked version: ML-KEM encryption plus an ML-DSA signature.
4. **Check and complain.**
   - Each holder checks `b_{i,T} == a·s_{i,T} + e_{i,T}` exactly.
   - On a mismatch, the holder broadcasts a complaint. Player i must then publish that contribution openly, or be disqualified and setup restarts without them.
   - Publishing is safe here: it only reveals one contribution of a piece that other players also contributed to.
5. **Combine.**
   - Holders compute `s_T = Σ_i s_{i,T}` (coefficients ≤ n).
   - Everyone computes `b_T = Σ_i b_{i,T}` and the joint key `B = Σ_T b_T`.

### Group decryption (reveal)

Given ciphertext `(u, v)` and an active set `A` with |A| ≥ t:

1. **Assign pieces.** For each piece T, the *responsible holder* is the lowest-index player in `A \ T`. This is deterministic, so everyone agrees on it.
2. **Send partials.** Each responsible holder sends `d_T = u·s_T + f_T` and the existing partial-decryption proof against `b_T`. The proof is bound to the context (game, step, card position, T, player).
3. **Combine.** `v − Σ_T d_T = encode(card) + noise`, then round.

Two reveal modes:

- **Public show:** all `d_T` are broadcast.
- **Private deal to player P:**
  - P computes the pieces it holds itself.
  - The other players send only the remaining `d_T` to P, and the transcript gets hash commitments.
  - Under threshold sharing this still hides the card from any coalition smaller than t that excludes P.
  - A coalition of t players could already decrypt the card on its own (see the trade-off above).

**Dropout:** if a player leaves, the game continues while |A| ≥ t. The pieces they would have answered for get reassigned by the same rule.

### Noise budget (q/4 ≈ 2^60 decryption margin)

| Source | Size |
|---|---|
| Each `s_T` | coefficients ≤ n, sum of n ternaries |
| `S` | coefficients ≲ n·C(n,t−1), e.g. ≤ 120 for n=6, t=4 |
| Decryption noise after k shuffles | about `‖E·R − S·E1‖ ≲ 4096 · 120 · (k·n)` ≈ 2^22 |
| Flooding | C(n,t−1) partials × 2^32 ≈ 2^37 |

The total is far below 2^60, so there's room to raise flooding to about 2^45 for better simulation security. Every bound gets an assertion in the C API.

## Work breakdown

1. **Pick the home for the code** (open question for you).
   - Extend `PQ_Mental_Poker`: it already has the transcript, verifier, tests and n-of-n flow.
   - Or start a clean project on the fresh `ilmx/` clone.
2. **C API (`pqmp_api.c` or a new `threshold.c`).**
   - Generalize the key and partial proofs to take a piece-norm bound (n instead of 1).
   - Add `combine_piece_pk`.
   - Add `combine_partials(ct, d_T[], count)`.
   - Add exact audit functions per piece.
   - Rebuild the DLLs for the deck sizes in use.
3. **Python sharing scheme.**
   - `ReplicatedScheme(n, t)`: enumerate T, compute holders, compute the responsible holder for an active set.
   - Unit-test the access structure: every t-set covers all pieces, and every (t−1)-set misses exactly one.
4. **DKG round** in `Table.setup()`: contributions, private delivery, complaint/disqualify path, and transcript events.
5. **Reveal protocols:** threshold `show()` and `deal()` with active-set handling, plus a `leave(player)` event.
6. **Verifier updates.**
   - Check piece proofs and reassignment after dropouts.
   - Reject partials from non-holders.
   - Check that |A| ≥ t at every reveal.
7. **Tests.**
   - Any t can open a card, and t−1 can't.
   - A dropout mid-hand is handled.
   - A bad contribution triggers a complaint.
   - A forged or replayed partial is caught.
   - Noise stays within bounds after all shuffles.
   - The existing n-of-n tests still pass when t = n (then C(n, n−1) = n pieces, which matches today's scheme up to grouping).
8. **Later:** a network layer (signed broadcast, ML-KEM private channels), deck sizes other than compile-time `PQMX_NV`, and a game front end.

## Risks / open questions

- **Collusion threshold.** t < n weakens card privacy (see above). Pick t per game, and default to t = n or n−1.
- **Relaxed soundness.** The key and partial proofs are approximate. Exact end-of-game audits stay as the backstop.
- **Shuffle soundness.** ilmx's shuffle soundness hasn't been formally re-checked against the 2025 slot-splicing attack (ePrint 2025/658). The analysis in `PQ_Mental_Poker/README.md` argues the degree-<4 permutation check blocks it.
- **License.** ilmx has no license file. Ask the authors before publishing a derived repo.
