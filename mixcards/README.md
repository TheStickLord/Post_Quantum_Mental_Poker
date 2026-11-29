# mixcards: threshold mental card games on the ilmx mix-net

This project plays card games with no trusted dealer. The deck is shuffled with the lattice
mix-net from *Improved Lattice-Based Mix-Nets for Electronic Voting* (Farzaliyev, Willemson,
Kaasik; [ePrint 2021/1499](https://eprint.iacr.org/2021/1499)), using the authors'
implementation [ilmx](https://github.com/Valeh2012/ilmx): ballots become cards and mix
servers become players. Cards are opened by **group decryption** with a **t-of-n shared
secret**:

- any t players can open a card (by default t = n: every player is needed);
- t−1 players learn nothing about it.

This is the **simplified** version: games are built from just three primitives,
`shuffle`, `draw` and `reveal`, each with its zero-knowledge proofs.

Research prototype. Neither ilmx nor this code has been audited. We found and fixed several
bugs in ilmx; see [CHANGES_TO_ILMX.md](CHANGES_TO_ILMX.md).

## Licensing: ilmx is not included

ilmx has no license file, so this repository **does not contain or redistribute its source
code**. `native/build.py` downloads ilmx from the authors' GitHub repository at a pinned
commit and applies our fixes (`patches/ilmx-fixes.patch`) on your machine.

Everything else here is our own work. Until the ilmx authors add a license:

- `pyproject.toml` carries the `Private :: Do Not Upload` classifier, so PyPI rejects any upload;
- don't commit `vendor/` (it's in `.gitignore`);
- don't share built libraries (`mixcards/_lib/`), because they contain compiled ilmx code.

## Layout

```
mixcards/                   this repository (our code only)
├─ README.md
├─ CHANGES_TO_ILMX.md       every change to upstream ilmx, with reasons (for reporting)
├─ pyproject.toml           pip install -e .
├─ patches/
│  └─ ilmx-fixes.patch      exact diff against upstream ilmx 3245b59 (+ compat.h)
├─ native/
│  ├─ build.py              fetch ilmx at the pinned commit, patch, build, check
│  └─ mixcards_api.c        C API: contributions, key proofs, shuffle+proof, partials+proofs, combine
├─ mixcards/                the Python package
│  ├─ native.py             ctypes bindings (bytes in, bytes out); refuses unpatched builds
│  ├─ sharing.py            ReplicatedScheme(n, t): pieces, holders, who answers for each piece
│  ├─ table.py              Player, Table: DKG (with restart), shuffle / draw / reveal, end
│  ├─ testing.py            fast INSECURE fake shuffles for tests and prototyping
│  ├─ transcript.py         hash-chained events + content-addressed blobs; save/load (no pickle)
│  ├─ verifier.py           independent replay of a whole game from its transcript
│  ├─ cards.py              card value <-> 512-byte plaintext
│  ├─ __main__.py           `mixcards verify game.mxt` / `python -m mixcards verify ...`
│  └─ _lib/                 built libraries (created by native/build.py, not committed)
├─ tests/                   pytest: fixes present, access structure, threshold decryption,
│                           cheating, verifier, full games
├─ examples/
│  ├─ high_card.py          the smallest complete game: a template for your own
│  ├─ demo.py               draw / reveal board / reveal hands, with timings
│  └─ library_run.py        Library Run: an interactive terminal game
├─ docs/design_plan.md      original design plan
└─ vendor/ilmx/             fetched + patched by native/build.py (not committed)
```

## Setup

You need:
- git;
- Python 3.9+;
- a 64-bit gcc or clang with `__int128`. On Windows that means MSYS2 MinGW-w64 gcc (MSVC won't work). Any 64-bit gcc or clang works on Linux and macOS.

```bash
python native/build.py            # fetch + patch ilmx, build deck sizes 4, 8, 52, run checks
pip install -e ".[test]"          # installs mixcards (+ pytest, numpy for the tests)
```

`native/build.py 10 20` builds other deck sizes. It **stops with an error** rather than
build anything other than ilmx at the pinned commit with exactly our patch:
- a different commit;
- extra or missing edits in `vendor/ilmx`;
- a patch that doesn't apply cleanly.

There are two more guards:
- `mixcards_api.c` won't compile without the patch's stamp;
- the Python loader refuses a library that doesn't report it.

After building, the script runs ilmx's own `test_rlwe` and each library's self-test.

To start over, delete `vendor/` and `mixcards/_lib/`, then rerun the script.

## Running

```bash
python -m pytest -m "not slow"            # ~30 s, fake shuffles
python -m pytest -m slow                  # ~5 min, real shuffle proofs
python examples/demo.py -n 3 -t 2 --deck 8 --save game.mxt
mixcards verify game.mxt                  # rechecks everything, incl. shuffle proofs
python examples/demo.py --fast --deck 52  # fake shuffles (INSECURE), seconds
python examples/high_card.py --fast       # the smallest complete game
python examples/high_card.py              # the same with real shuffle proofs (~1 min)
python examples/library_run.py --fast     # play Library Run in the terminal
```

```python
from mixcards import Table
tb = Table(players=4, threshold=3, deck_size=8)
tb.setup()            # seed commit/reveal, replicated-sharing DKG, joint key, deck
tb.shuffle()          # each player shuffles; ilmx proofs verified
a, b = tb.draw(0, 2)  # private: only player 0 learns these cards (tb.players[0].hand)
tb.reveal()           # open the top card of the deck for everyone
tb.reveal(a)          # player 0 opens one of their cards for everyone
tb.end()              # publish private draws and key secrets for the audit

from mixcards import verify_transcript
print(verify_transcript(tb.t_log).summary())
```

## Play: Library Run

[examples/library_run.py](examples/library_run.py) is a hot-seat terminal game for 2–4 players. The *library* is the deck, which everyone shuffled together, so nobody knows its order.

- **Your turn:** reveal cards from the top of the library one at a time. Each card scores its rank, from A=1 to K=13.
- **Bust:** revealing a suit that's already in your run means you score nothing that turn. Once per game, you can show your hidden card to cancel the bust, if its suit matches.
- **Stop** any time to bank your run.
- **Game end:** after the set number of rounds, or as soon as the library runs out.

Commands: `r` reveal, `s` stop, `h` look at your hidden card, `q` quit (ends the game), `?` help. The game ends with an independent verification of the whole game.

**Every player is needed to open a card** (n-of-n), so no group of players can peek at a card without the rest.

```bash
python examples/library_run.py --fast              # instant, fake shuffles (INSECURE)
python examples/library_run.py -n 3 --deck 8       # real proofs, ~17 s per player per shuffle
python examples/library_run.py --save run.mxt      # 52 cards, real proofs (~2 min per player per shuffle)
mixcards verify run.mxt
```

## Game primitives

There are three. Every card is a ciphertext with a fixed id (an int) and sits in one zone:
`deck` (face down, top first), `hand:<i>` (only player i knows the values), or `table`
(revealed, face up).

| Primitive | What it does | Who learns the value | Proof used |
|---|---|---|---|
| `shuffle()` | every player, in seat order, re-encrypts and permutes the whole deck. Once per game, before any draw | nobody | ilmx shuffle proof per player |
| `draw(p, count=1)` | move the top card(s) of the deck into p's hand; returns the card ids | p only | partial-decryption proofs, sent privately to p (hashes in the transcript, revealed at `end()`) |
| `reveal(card=None)` | open a card for everyone and put it on the table; returns its value. No argument: the top of the deck. A card id: a card from a player's hand, checked against what that player claims | everyone | public partial-decryption proofs |

Inspect the state with `tb.deck`, `tb.hand(p)`, `tb.table`, `tb.face` (revealed values) and
`tb.players[p].hand` (what player p privately knows). A request that breaks the rules
(drawing before the shuffle, revealing a card that isn't on top of the deck, ...) raises
`RuleError`, and nothing is logged. Cheating raises `CheatDetected`, and the evidence goes
into the transcript.

```python
tb = Table(players=3, deck_size=8)              # threshold defaults to all players
tb.setup()
tb.shuffle()
hands = {p: tb.draw(p)[0] for p in range(3)}   # each player secretly draws one card
shown = {p: tb.reveal(c) for p, c in hands.items()}
print("winner:", max(shown, key=shown.get))
tb.end()
```

There is no reshuffle, discard or dropout handling in this version: one shuffle per game,
and the game is over when the deck is used up (start a new `Table` for the next hand).

**Fast mode for prototyping.** `mixcards.testing.fast_table(...)` sets up a table whose shuffles are fake (re-randomize and reverse, no proof). It's **insecure**, because the card order is predictable. Everything else is real: keys, every decryption proof, the transcript. Verify those games with `verify_transcript(t, check_shuffles=False)`.

## How the shared secret works

**Replicated secret sharing with short pieces.**
- For every set T of t−1 players there is one piece `s_T`, held by every player *not* in T.
- The joint secret is `S = Σ_T s_T` and the joint public key is `B = Σ_T b_T`, where `b_T = a·s_T + e_T`.
- Any t players hold all pieces. Any t−1 players form some T and are missing `s_T`.
- There are C(n, t−1) pieces: n=4, t=3 gives 6, and n=5, t=3 gives 10.
- t = n is plain n-of-n additive sharing.

Pieces are *short* polynomials, with coefficients ≤ n. That's why the same Lyubashevsky-style
proofs used for ordinary RLWE keys also prove that each partial decryption is correct.
Shamir sharing would give shares that are uniform mod q, and those proofs wouldn't apply.

| Step | What happens | Checked by |
|---|---|---|
| Seed | Commit/reveal `r_i`. `seed = SHAKE(game ‖ r_1…r_n)` defines the public `a` | hash commitments |
| Contribute | For every piece T, each player i publishes `b_{i,T} = a·s_{i,T} + e_{i,T}` (ternary) | proof of knowledge of short `s, e`, which blocks rogue keys |
| Deliver | Player i sends `(s_{i,T}, e_{i,T})` privately to every holder of T | holder checks `b_{i,T}` exactly. On a mismatch the holder **complains**; the dealer must publish that contribution or be **disqualified** |
| Combine | Holders compute `s_T = Σ_i s_{i,T}`. Everyone computes `b_T = Σ_i b_{i,T}` and `B = Σ_T b_T` | public |
| Shuffle | Each active player permutes the deck and re-encrypts it | ilmx shuffle proof, Fiat–Shamir bound to (game, turn, player, pk, in, out) |
| Open | For each piece, the lowest-index active holder sends `d_T = u·s_T + f_T` (flooding noise below 2³²). Then `card = round(v − Σ d_T)` | proof that `d_T` uses the same short `s_T` as `b_T`, bound to (game, purpose, position, piece, player) |

- **Private draw by player P:** P answers for every piece it holds itself. The others send their `d_T` only to P, who checks the proofs. Only hashes go into the transcript.
- **Reveal:** all partials are public; for a hand card the opened value must equal what the owner claimed.
- **Disqualification:** the cheater is removed and key generation **restarts** over the remaining seats, with fresh contributions and new proof contexts. Setup only fails if fewer than t seats are left. A cheat during play stops the game, and the evidence goes into the transcript (`shuffle_rejected`, `partial_rejected`).
- **End of game:** each player publishes:
  - what they drew;
  - the private partials they received, which match the hashes committed during the draw;
  - their key contributions.

## Verifying a game

`verify_transcript(t)` (or `python -m mixcards verify file`) trusts nothing the table computed. It replays every event and checks:

- **History:**
  - the hash chain is intact;
  - every blob matches its hash.
- **Setup:**
  - the seed is opened correctly;
  - every contribution proof verifies;
  - complaint answers are checked;
  - each disqualification is *backed by evidence*;
  - the piece keys, joint key and starting deck are recomputed.
- **Shuffle:** each player shuffles once, in seat order, before any draw or reveal, and the ilmx proof is rechecked on the previous deck.
- **Reveals:**
  - draws come from the top of the deck; reveals come from the top of the deck or the revealer's own hand;
  - each piece is answered by the holder the deterministic rule picks;
  - every partial proof verifies;
  - logged values and owners' claims match the decryption.
- **End:**
  - revealed draws match the committed private partials;
  - revealed contributions match their keys exactly;
  - every partial passes the **exact audit**: `d_T − u·s_T` must be below 2³², not just the ~2⁵⁰ the relaxed proof allows.

The report has three lists:
- `errors`: the record is invalid, with the player to blame;
- `cheaters`: players caught and correctly handled (a game with an ejected cheater is still valid);
- `warnings`: checks it couldn't do.

**Noise:** `‖s_T‖ ≤ n`. For n=6 and t=4, `‖S‖ ≤ 120`. Flooding adds C(n,t−1)·2³². The measured total is far below the 2⁶⁰ (q/4) decryption limit.

## Tests

`tests/test_ilmx_fixes.py` checks that every fix in CHANGES_TO_ILMX.md is present in `vendor/ilmx` and in the built library. It also checks, in a slow test, that a shuffle proof is rejected under a different game context.

`tests/test_primitives.py` covers the three primitives:
- honest use, with the full end-of-game verification;
- misuse, which raises `RuleError` (drawing before the shuffle, shuffling twice, revealing a card that isn't on top, ...);
- verifier rules: revealing another player's card, drawing before everyone shuffled.

`tests/test_sharing.py` checks the access structure for every n ≤ 7:
- any t players cover all pieces;
- every (t−1)-set misses exactly its own piece;
- each piece is assigned to an active holder.

`tests/test_threshold.py` checks:
- every t-subset opens every card;
- every (t−1)-subset fails, even when it uses every piece it holds;
- pieces are short, and the piece keys are consistent;
- the transcript hash chain detects tampering.

It also checks that these cheating attempts are caught:
- a forged partial (shifted by q/2);
- a partial replayed at another position;
- a forged partial in a private draw;
- lying about a revealed card;
- a garbled private delivery (complaint resolved);
- an inconsistent contribution (dealer disqualified, key generation restarts without them);
- a key proof reused for a different key (disqualified, restart);
- too many disqualifications to keep t players.

`tests/test_verifier.py` checks that honest games verify, with the full audit, unfinished, and after save/load.

It also checks that each of these is caught and blamed on the right player:
- an edited event;
- a forger who rebuilds the whole hash chain;
- a swapped blob;
- lying about a hand at the reveal;
- revealing secrets that don't match;
- an unjustified disqualification;
- the wrong holder answering for a piece;
- a skipped card.

Separately, it checks that the exact audit catches a 2⁴⁰ deviation.

`tests/test_game.py` (slow) uses real shuffles:
- a full game, verified including all shuffle proofs;
- a shuffle that duplicates a card, which is rejected and confirmed by the verifier.

Fast tests use `FakeShuffler` (re-randomize and reverse, no proof) with `Table(verify_shuffles=False)`, and are verified with `check_shuffles=False`.

## Limitations and next steps

- **Collusion:** with t < n, **any t players together can read every card**, including hands. The default is t = n.
- **Single process.** Broadcast and private channels are simulated. A networked version needs:
  - signed messages (ML-DSA);
  - ML-KEM encryption for piece delivery;
  - a broadcast channel.
- **Simplified instruction set.** No reshuffle, discard, private peeks, passing cards or dropouts. The full version with those primitives is on the `main` branch.
- **Proofs are approximate.** The key and partial proofs have relaxed soundness: a cheater can only deviate by noise around 2⁵⁰, far too little to change a card bit (that takes about 2⁶¹).
- **Shuffle soundness.** ilmx's shuffle soundness has not been formally re-checked against the 2025 NTT-slot-splicing attack (ePrint 2025/658). ilmx proves every committed permutation entry has degree < 4, which forces one permutation across all NTT slots and appears to block the attack, but this hasn't been formally confirmed.
- **Fixed shuffle size.** Each shuffle handles exactly `deck_size` cards, set at compile time (`PQMX_NV`), with one library per size. That's why there's only one shuffle per game in this version.
- **License.** ilmx has no license file (see *Licensing* above). Ask the authors before bundling ilmx or publishing to PyPI.
