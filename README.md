# Post Quantum Mental Poker: mental card games on the ilmx mix-net

This project plays card games with no trusted dealer. The deck is shuffled with the lattice
mix-net from *Improved Lattice-Based Mix-Nets for Electronic Voting* (Farzaliyev, Willemson,
Kaasik; [ePrint 2021/1499](https://eprint.iacr.org/2021/1499)), using the authors'
implementation [ilmx](https://github.com/Valeh2012/ilmx): ballots become cards and mix
servers become players. Cards are opened by **group decryption**: every player holds their own
secret key, and a card can only be opened when **every player** contributes a partial
decryption. No group smaller than the whole table can read a card.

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
│  ├─ state.py              GameState: the rules; applies one event at a time and checks every proof
│  ├─ node.py               Player (one player's secrets) + PlayerNode: makes my messages, checks everyone's
│  ├─ table.py              Table: setup / shuffle / draw / reveal / end, carrying messages between nodes
│  ├─ protocol.py           Msg <-> bytes (JSON header + raw binary data)
│  ├─ net.py                encrypted TCP connection (game code) + NetworkTable for two computers
│  ├─ transcript.py         hash-chained events + content-addressed blobs; save/load (no pickle)
│  ├─ verifier.py           replay a saved transcript through a fresh GameState
│  ├─ cards.py              card value <-> 512-byte plaintext
│  ├─ __main__.py           `mixcards verify game.mxt` / `python -m mixcards verify ...`
│  └─ _lib/                 built libraries (created by native/build.py, not committed)
├─ tests/                   pytest: fixes present, keys and group decryption,
│                           cheating, verifier, full games
├─ examples/
│  ├─ high_card.py          the smallest complete game: a template for your own
│  ├─ demo.py               draw / reveal board / reveal hands, with timings
│  ├─ library_run.py        Library Run: an interactive terminal game
│  └─ net_high_card.py      High Card for two computers over TCP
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
pip install -e ".[test]"          # installs mixcards (+ pytest and numpy for the tests)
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
python -m pytest                          # whole suite, real shuffle proofs (several minutes)
python -m pytest tests/test_keys.py       # just the key and decryption tests (seconds)
python examples/high_card.py              # the smallest complete game (~1-2 min)
python examples/demo.py -n 3 --save game.mxt
mixcards verify game.mxt                  # rechecks everything, incl. shuffle proofs
python examples/library_run.py --deck 8   # play Library Run in the terminal
```

```python
from mixcards import Table
tb = Table(players=4, deck_size=8)
tb.setup()            # seed commit/reveal, everyone's key with a proof, joint key, deck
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
python examples/library_run.py -n 3 --deck 8       # real proofs, ~17 s per player per shuffle
python examples/library_run.py --save run.mxt      # 52 cards, real proofs (~2 min per player per shuffle)
mixcards verify run.mxt
```

## Play over the network

[examples/net_high_card.py](examples/net_high_card.py) plays High Card between two
computers. Both need this repository built (`python native/build.py`).

```bash
python examples/net_high_card.py host               # on the host: prints its IP address and a 4-letter game code
python examples/net_high_card.py join 192.168.1.20  # on the other computer: asks for the game code
```

- **Same Wi-Fi:** use the address the host prints. Windows may ask the host to allow
  Python through the firewall (port 5151, change it with `--port`).
- **Over the internet:** the host needs an address the other computer can reach, e.g. both
  on a VPN like Tailscale, or a forwarded port on the host's router.
- **The game code** (4 letters, e.g. `QFXK`) encrypts and authenticates the whole connection
  (scrypt + SHAKE256 + HMAC-SHA256, all symmetric, so quantum computers don't break them).
  Send it to the other player some other way, e.g. by text message. A wrong code is refused
  straight away. It's short, so someone who records your traffic could try all 456,976
  codes offline; the slow key setup makes that take about 30 hours of one CPU core. That's
  fine for a casual game, not against a determined attacker.
- **Data sent:** a shuffle proof is about 16 MB for 8 cards and 97 MB for 52, so an
  8-card game moves about 17 MB each way.
- Each computer checks every proof as it arrives, then rechecks the whole game and saves
  its transcript (`high_card_player0.mxt` / `high_card_player1.mxt`); the two are identical.

To write your own networked game, see `play()` in that file: both computers run the same
script in lockstep on a `NetworkTable`, which has the same `shuffle` / `draw` / `reveal` API
as `Table`. Only your own cards' values are known locally (`tb.player.hand`); card ids,
zones and revealed values are public on both sides.

```python
from mixcards.net import NetworkTable, make_code
tb = NetworkTable.host(code, deck_size=8)          # or: NetworkTable.join("192.168.1.20", code)
tb.setup(); tb.shuffle()
for p in range(2):
    tb.draw(p)
[mine] = tb.hand(tb.seat)
print("my card:", tb.player.hand[mine])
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
tb = Table(players=3, deck_size=8)              # every player is needed to open a card
tb.setup()
tb.shuffle()
hands = {p: tb.draw(p)[0] for p in range(3)}   # each player secretly draws one card
shown = {p: tb.reveal(c) for p, c in hands.items()}
print("winner:", max(shown, key=shown.get))
tb.end()
```

There is no reshuffle, discard or dropout handling in this version: one shuffle per game,
and the game is over when the deck is used up (start a new `Table` for the next hand).

## How the shared secret works

**n-of-n additive keys.** Each player i picks a short (ternary) secret `s_i` and publishes
`b_i = a·s_i + e_i`. The joint public key is `B = Σ_i b_i`, so the joint secret is
`S = Σ_i s_i`, which nobody knows. Opening a card needs every `s_i`, so it needs every player.

Keys are *short* polynomials. That's why Lyubashevsky-style proofs can show that each
partial decryption really used the same `s_i` as the published `b_i`.

| Step | What happens | Checked by |
|---|---|---|
| Seed | Commit/reveal `r_i`. `seed = SHAKE(game ‖ r_1…r_n)` defines the public `a` | hash commitments |
| Keys | Each player publishes `b_i = a·s_i + e_i`; everyone computes `B = Σ b_i` | proof of knowledge of short `s_i, e_i`, which blocks rogue keys (a player choosing `b_i` to cancel the others') |
| Shuffle | Each player permutes the deck and re-encrypts it | ilmx shuffle proof, Fiat–Shamir bound to (game, player, pk, in, out) |
| Open | Each player sends `d_i = u·s_i + f_i` (flooding noise below 2³²). Then `card = round(v − Σ d_i)` | proof that `d_i` uses the same short `s_i` as `b_i`, bound to (game, purpose, event, card, player) |

- **draw by player P:** every player sends their `d_i` only to P, who checks the proofs. Only hashes go into the transcript.
- **reveal:** all partials are public; for a hand card the opened value must equal what the owner claimed.
- **Cheating** at any step (a bad key, shuffle or partial proof, or a false claim) stops the game, and the evidence goes into the transcript (`key_rejected`, `shuffle_rejected`, `partial_rejected`).
- **End of game:** each player publishes:
  - what they drew;
  - the private partials they received, which match the hashes committed during the draw;
  - their secret key, for the exact audit.

## Verifying a game

`verify_transcript(t)` (or `python -m mixcards verify file`) trusts nothing the table computed. It replays every event and checks:

- **History:**
  - the hash chain is intact;
  - every blob matches its hash.
- **Setup:**
  - the seed is opened correctly;
  - every player's key proof verifies;
  - the joint key and starting deck are recomputed.
- **Shuffle:** each player shuffles once, in seat order, before any draw or reveal, and the ilmx proof is rechecked on the previous deck.
- **Reveals:**
  - draws come from the top of the deck; reveals come from the top of the deck or the revealer's own hand;
  - there is exactly one partial from every player;
  - every partial proof verifies;
  - logged values and owners' claims match the decryption.
- **End:**
  - revealed draws match the committed private partials;
  - revealed secret keys match the public keys exactly;
  - every partial passes the **exact audit**: `d_i − u·s_i` must be below 2³², not just the ~2⁵⁰ the relaxed proof allows.

The report has three lists:
- `errors`: the record is invalid, with the player to blame;
- `cheaters`: players caught and correctly handled (a game stopped because of a caught cheater is still valid);
- `warnings`: checks it couldn't do.

**Noise:** each `s_i` is ternary, so `‖S‖ ≤ n`. Flooding adds n·2³². The measured total is far below the 2⁶⁰ (q/4) decryption limit.

## Tests

`tests/test_ilmx_fixes.py` checks that every fix in CHANGES_TO_ILMX.md is present in `vendor/ilmx` and in the built library. It also checks that a shuffle proof is rejected under a different game context.

Every shuffle in the tests is a real ilmx shuffle with a real proof. Tests that don't need
a shuffled deck don't shuffle, so they finish in seconds.

`tests/test_keys.py` (seconds; cards are real encryptions under the joint key, not shuffled) checks:
- all players together open every card, and leaving out any single player's partial fails;
- keys are short and the joint key is consistent;
- decryption noise is far below the limit, and the exact audit catches a 2⁴⁰ deviation;
- the transcript hash chain detects tampering;
- drawing or revealing before the shuffle is refused.

It also checks that these cheating attempts are caught:
- a forged partial (shifted by q/2), in a draw and in a reveal;
- a partial replayed at another position;
- decrypting with a different secret than the published key;
- a key proof for a different key (setup stops, and the verifier confirms the evidence).

`tests/test_game.py` (real shuffles, a few minutes) plays one honest 2-player game and checks:
- the shuffle, draw and reveal results, and that a drawn card stays private;
- that the whole game verifies, every shuffle proof included, before and after save/load.

On copies of that game's transcript, it checks that each of these is caught and blamed on the right player:
- an edited event;
- a forger who rebuilds the whole hash chain;
- a swapped blob;
- a missing partial;
- drawing a card that isn't on top;
- revealing another player's card;
- lying about a draw, or revealing the wrong secret key, at the end.

It also checks the rules (`RuleError` for shuffling twice, drawing too many, revealing a card that isn't on top, ...), a false claim about a revealed card, and a shuffle that duplicates a card (rejected, and confirmed by the verifier).

`tests/test_library_run.py` plays one scripted game of Library Run with real proofs.

`tests/test_network.py` checks the message encoding, that the encrypted connection refuses a
wrong game code, a tampered frame and a replayed frame, and plays one full game between two
`NetworkTable`s over a localhost TCP connection (identical transcripts, both valid).

## Limitations and next steps

- **Networking: two players only.** Each player is a separate `PlayerNode` with its own
  secrets, transcript and `GameState`; `Table` carries messages in memory and
  `NetworkTable` over one encrypted TCP connection (it overrides `_publish`,
  `_send_private` and `_everyone`). Still missing:
  - more than two players over the network (needs a connection per pair, or a relay);
  - signatures (ML-DSA): today the game code authenticates the connection, so a transcript
    proves what happened to its two players but can't prove to a third party who sent what;
  - recovery: if the connection drops, the game ends (n-of-n: no card can be opened without
    both players); the transcript so far is still saved and can be verified.
- **Simplified instruction set.** No reshuffle, discard, private peeks, passing cards, dropouts or t-of-n thresholds: if a player stops responding, no card can be opened. The full version with those features is on the `main` branch.
- **Proofs are approximate.** The key and partial proofs have relaxed soundness: a cheater can only deviate by noise around 2⁵⁰, far too little to change a card bit (that takes about 2⁶¹).
- **Shuffle soundness.** ilmx's shuffle soundness has not been formally re-checked against the 2025 NTT-slot-splicing attack (ePrint 2025/658). ilmx proves every committed permutation entry has degree < 4, which forces one permutation across all NTT slots and appears to block the attack, but this hasn't been formally confirmed.
- **Fixed shuffle size.** Each shuffle handles exactly `deck_size` cards, set at compile time (`PQMX_NV`), with one library per size. That's why there's only one shuffle per game in this version.
- **License.** ilmx has no license file (see *Licensing* above). Ask the authors before bundling ilmx or publishing to PyPI.
