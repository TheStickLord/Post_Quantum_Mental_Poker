# Changes to upstream ilmx

This file records every change we made to the ilmx reference implementation, and every
upstream issue we handled in our own wrapper instead. It's meant for reporting back to
the authors and for citing in our write-up.

- **Upstream:** https://github.com/Valeh2012/ilmx, commit `3245b59` ("journal version")
- **Paper:** Farzaliyev, Willemson, Kaasik, *Improved lattice-based mix-nets for electronic voting*, IET Information Security ([ePrint 2021/1499](https://eprint.iacr.org/2021/1499))
- **Our changes:** the exact diff is in [`patches/ilmx-fixes.patch`](patches/ilmx-fixes.patch). `native/build.py` applies it to a fresh clone of upstream at the pinned commit.
- **Origin:** fixes 1–6 were first found and written in our earlier prototype `PQ_Mental_Poker`. Item 7 (the patch stamp) was added for this repository.

## Summary

| # | Type | File | Issue | Effect upstream |
|---|---|---|---|---|
| 1 | **Correctness bug** | `mxproof.c`, `shortness_proof.c` | Rejection sampling accepts a response when *any one* vector is in bound, instead of *all* of them | Honest proofs are sometimes rejected by the verifier, and proofs that should be thrown away are output, which can leak information about the secret (breaks zero-knowledge) |
| 2 | **Memory-safety bug** | `mxproof.c` | The shortness sub-proof is a stack variable, and the returned proof keeps a pointer to it | Dangling pointer once `mx_proof` returns. It works only by luck in `test_shuffle.c` |
| 3 | Portability bug | `params.h`, `poly.c` | `1L<<43`, `1L<<47`, `(1L<<62)-1` assume `long` is 64-bit | On Windows (`long` = 32 bits) the shifts overflow (undefined behavior), so the proof bound and the uniform sampler break |
| 4 | Portability bug | `rlwe.c` | `labs()` on a 64-bit value | On Windows the value is truncated to 32 bits, so decryption gives wrong bits |
| 5 | Portability | new `compat.h` | C11 `aligned_alloc` is used, which MinGW/MSVC don't provide | Doesn't build on Windows |
| 6 | Feature | `params.h` | Deck size `PQMX_NV` is hard-coded to 10 | Can't build other sizes without editing the source |
| 7 | Build safety | `params.h` | (ours) a `MIXCARDS_ILMX_PATCH` marker | Lets our code refuse to build or load against unpatched ilmx |

Two more upstream problems are handled in our wrapper (`native/mixcards_api.c`) instead of
being patched. They're described in the last section:

- **A.** The shuffle proof's Fiat–Shamir hash doesn't bind the input/output ciphertexts, and the caller picks `rho`, which also fixes the commitment key.
- **B.** `shuffle_array` is Sattolo's algorithm with modulo bias, so it only produces cyclic permutations.

---

## 1. Rejection sampling checks "any" instead of "all"

**Where:** `mx_proof` in `mxproof.c` (the response loop, around line 455), and the identical loop in `shortness_prove` in `shortness_proof.c` (around line 285).

**Upstream code:**
```c
if(polyvec_norm(y.s, 0, PQMX_LAMBDA) < PQMX_DELTA - PQMX_BETA){ break; }
if(polyvec_norm(y.e, 0, PQMX_MU)     < PQMX_DELTA - PQMX_BETA){ break; }
if(polyvec_norm(y.em, 0, PQMX_M)     < PQMX_DELTA - PQMX_BETA){ break; }
```
The loop stops and outputs the response as soon as **one** of the three response vectors
`z.s`, `z.e`, `z.em` is in bound.

**Why it's wrong:** these are Fiat–Shamir-with-aborts proofs (Lyubashevsky). A response
`z = y + c·r` may only be output if **every** component is in the range where its
distribution doesn't depend on the secret `r`. Otherwise the prover must restart.
Upstream fails this in two ways:

- **Zero-knowledge:** a response with some vector out of bound is output anyway. Its distribution depends on `c·r`, so it leaks information about the committed randomness, and through it the permutation and re-encryption randomness.
- **Completeness:** `mx_proof_verify` (line 513 on) and `shortness_verify` (line 328 on) check **all three** norms and reject if any is out of bound. So an honest prover sometimes produces a proof that its own verifier rejects.

**Fix:** stop only when all three are in bound.
```c
if(polyvec_norm(y.s, 0, PQMX_LAMBDA) < PQMX_DELTA - PQMX_BETA &&
   polyvec_norm(y.e, 0, PQMX_MU)     < PQMX_DELTA - PQMX_BETA &&
   polyvec_norm(y.em, 0, PQMX_M)     < PQMX_DELTA - PQMX_BETA){
    break;
}
```
This now matches the verifier's acceptance condition.

## 2. Dangling pointer to the shortness sub-proof

**Where:** `mx_proof` in `mxproof.c`.

**Upstream code:**
```c
shortness_proof shortness_p;                  /* local, on the stack */
...
shortness_prove(&shortness_p, ...);
...
p->sp = (void *) &shortness_p;                /* pointer escapes the function */
```

**Why it's wrong:** `shortness_p` stops existing when `mx_proof` returns, but `p->sp`
still points at it, and `mx_proof_verify` later reads it. Upstream's `test_shuffle.c`
happens to work because nothing reuses that stack area between proving and verifying.
Any caller that does more work in between (serializing the proof, or a different
compiler or optimization level) reads garbage.

**Fix:** allocate the sub-proof on the heap, and use `shortness_pp->` instead of
`shortness_p.` everywhere. The caller now owns it and frees it with the rest of the proof
(see `free_proof` in `native/mixcards_api.c`).

## 3. `1L` shifts assume 64-bit `long`

**Where:** `params.h` (`PQMX_DELTA`, both variants), `poly.c` (`rej_uniform` mask, and the `#if PQMX_DELTA == ...` branches in `poly_uniform_delta`).

**Why it's wrong:** `long` is 32 bits on Windows (LLP64), on both MinGW and MSVC. There,
`1L<<43`, `1L<<47` and `1L<<62` overflow, which is undefined behavior. In practice:

- the masking bound `PQMX_DELTA` used by the prover and verifier is wrong;
- the 62-bit mask in the uniform rejection sampler `rej_uniform` is wrong, so polynomials sampled "uniformly mod q" aren't.

On Linux/macOS (LP64) these expressions happen to be correct.

**Fix:** use `1LL`, which is at least 64 bits everywhere. The `#if` comparisons in
`poly.c` were updated to match, so the same branch is still selected.

## 4. `labs()` on a 64-bit value

**Where:** `rlwe_dec` in `rlwe.c`.

**Why it's wrong:** `labs` takes and returns `long`. On Windows the 62-bit coefficient is
cut down to 32 bits before the `< q/4` comparison, so decrypted bits come out wrong.

**Fix:** `llabs`.

## 5. `aligned_alloc` on Windows

**Where:** used throughout (`comm.c`, `mxproof.c`, `shortness_proof.c`, `test_*.c`).

**Why:** C11 `aligned_alloc` isn't provided by the MinGW or MSVC C runtimes.

**Fix:** a new `compat.h`, passed with `-include compat.h`. On `_WIN32` only, it maps
`aligned_alloc(a, n)` to `malloc(n)`. The code only needs 8-byte alignment for `int64_t`,
which `malloc` already guarantees. No upstream source file was edited for this.

## 6. Configurable deck size

**Where:** `params.h`.

**Change:** `#define PQMX_NV 10` is now wrapped in `#ifndef PQMX_NV`, so the number of
ciphertexts can be set with `-DPQMX_NV=<n>`. The default is unchanged. We build one
library per deck size (4, 8, 52).

## 7. Patch stamp

**Where:** `params.h`.

**Change:** adds `#define MIXCARDS_ILMX_PATCH 1`. It changes no behavior. It marks a tree that has the patch:
- `native/mixcards_api.c` stops with `#error` if the marker is missing;
- the built library reports the stamp through `mc_info`, and `mixcards/native.py` refuses to load a library without it.

So an unpatched ilmx can't be built into, or loaded by, mixcards by accident. `tests/test_ilmx_fixes.py` also checks the source of fixes 1–6 in the fetched tree.

---

## How we checked the fixes

All on Windows 11 with MSYS2 MinGW-w64 gcc 14.2:

- **`test_rlwe`:** 0 decryption failures (this needs fixes 3 and 4).
- **`test_mx`** (upstream `test_shuffle.c` with the shortness proof, 10 ciphertexts): proof generated in 10.9 s and verified in 10.5 s, and the tally matches.
- **mixcards test suite** (`python -m pytest tests`), 152 tests. It includes full games whose shuffle proofs are serialized, sent through a saved transcript, deserialized and verified again. That only works with fix 2. It also checks that a shuffle duplicating a card is rejected.

---

## Upstream issues handled in our wrapper (not patched)

These are design-level points about how the proof is used, not crashes. We left ilmx
unchanged here and handled them in `native/mixcards_api.c`, but they're worth reporting.

### A. The Fiat–Shamir hash doesn't bind the statement, and `rho` fixes the commitment key

In `mx_proof`, the challenge hash covers `rho` and the commitments (line 122 on), but not
the input or output ciphertexts the proof is about. `rho` is supplied by the caller;
`test_shuffle.c` uses fresh random bytes. `rho` is also the seed for the commitment key
(`expand_commkey(&ck, rho)`, line 46).

So:
- nothing ties a proof to one particular input/output pair, or to one particular protocol run (e.g. a replay in another game);
- whoever chooses `rho` chooses the commitment key, and could pick one with a trapdoor.

**Our handling** (`derive_rho` in `native/mixcards_api.c`):
```
rho = SHAKE256("MIXCARDS-shuffle-v1" ‖ NV ‖ len(ctx) ‖ ctx ‖ pk ‖ deck_in ‖ deck_out)
```
The prover and verifier both derive it publicly. The context `ctx` holds the game id,
turn number and player. This binds the proof to the exact statement and context, and
makes the commitment key a public hash output that nobody controls.

**Suggestion for upstream:** derive `rho` inside `mx_proof`/`mx_proof_verify` from
`(pk, in, out)` plus an optional context string. Alternatively, absorb `in` and `out` into
the challenge hash and document that `rho` must be public randomness.

### B. `shuffle_array` produces only cyclic permutations, with bias

`util.c`:
```c
for(i=len-1; i > 0; i--){
    j = secure_random(i);        /* secure_random(i) = r % i, so j is in [0, i-1] */
    swap(arr[i], arr[j]);
}
```
Because `j` never equals `i`, this is **Sattolo's algorithm**, which outputs only the
(n−1)! single-cycle permutations, not all n!. For example, no card ever stays in its
position. On top of that, `% i` on a 32-bit random value has modulo bias. Both are
harmless for ballots in the paper's test, but in a card game a permutation an observer
can partly predict leaks information about where cards are.

**Our handling:** `mc_shuffle_prove` doesn't call `shuffle_array`. It draws an unbiased
Fisher–Yates permutation (`j` uniform in `[0, i]`, rejection-sampled so there's no modulo
bias).

**Suggestion for upstream:** use `j = uniform_in(0, i)` with rejection sampling.

### Minor

- `README.md` says to run `./text_mx`; the binary is `test_mx`.
- The Makefile's `test_mx` target builds `test_shuffle.c` (there is no `test_mx.c`) and isn't part of `all`.

---

## Reproducing the patch

Automatically, from this repository's root:
```bash
python native/build.py          # clones into vendor/ilmx, checks out 3245b59, applies the patch, builds, checks
```

By hand:
```bash
git clone https://github.com/Valeh2012/ilmx.git && cd ilmx
git -c core.autocrlf=false checkout 3245b59
git apply /path/to/mixcards/patches/ilmx-fixes.patch   # fixes 1-4, 6, 7, and adds compat.h (fix 5)
```
