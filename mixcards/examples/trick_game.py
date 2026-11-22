"""A tiny made-up card game that uses every primitive. 3 players, 8 cards (values 1..8).

    1. Everyone shuffles; each player is dealt 2 cards privately; the top card is burned.
    2. Player 0 secretly shows one card to player 1 (reveal_to).
    3. Player 1 passes a card to player 2 (give).
    4. Everyone plays one card face down; then all are flipped. Highest card wins the trick.
    5. Played cards and the burned card go to the discard pile, which is reshuffled into
       the deck (padded with dummies; drawn dummies are thrown away publicly).
    6. Everyone draws 1 card; everyone shows their hand. Highest total (+3 for the trick) wins.
    7. The game is ended and independently verified.

    python examples/trick_game.py            # real shuffle proofs (~3 min)
    python examples/trick_game.py --fast     # fake shuffles, INSECURE, a few seconds
"""

import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mixcards import Table, verify_transcript  # noqa: E402
from mixcards.testing import fast_table  # noqa: E402


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass
    ap = argparse.ArgumentParser()
    ap.add_argument("--fast", action="store_true", help="fake shuffles without proofs (INSECURE, for demos)")
    args = ap.parse_args()

    values = list(range(1, 9))
    t0 = time.time()
    if args.fast:
        print("FAST MODE: shuffles are fake and unproven; card order is predictable\n")
        tb = fast_table(3, 2, deck_size=8, values=values)
    else:
        tb = Table(players=3, threshold=2, deck_size=8, values=values)
        tb.setup()
        print("everyone shuffles (real ilmx proofs) ...", flush=True)
        tb.shuffle_all()
    say = lambda *a: print(f"[{time.time() - t0:6.1f}s]", *a, flush=True)  # noqa: E731

    # 1. deal and burn
    for p in range(3):
        say(f"player {p} is dealt {tb.deal(p, 2)}  (only they see this)")
    tb.burn(1)
    say("one card burned face down")

    # 2. a private peek
    card = tb.hand(0)[0]
    say(f"player 0 secretly shows a card to player 1: player 1 sees {tb.reveal_to(0, card, [1])}")

    # 3. pass a card
    card = tb.hand(1)[0]
    tb.give(1, card, 2)
    say(f"player 1 passes a card to player 2; player 2 now holds {sorted(tb.players[2].hand.values())}")

    # 4. a trick: play face down, then flip
    played = {}
    for p in range(3):
        best = max(tb.hand(p), key=lambda c: tb.players[p].hand[c])
        tb.play(p, best, face_up=False)
        played[p] = best
    say("everyone plays a card face down")
    flipped = {p: tb.flip(c) for p, c in played.items()}
    winner = max(flipped, key=flipped.get)
    say(f"flipped: {flipped}  -> player {winner} wins the trick")

    # 5. gather the played and burned cards back into the deck
    back = tb.reshuffle("deck", sources=("table", "burned", "discard"), shuffle=False)
    say(f"{len(back)} cards gathered back into the deck "
        f"(+{tb.deck_size - len(back)} dummies); everyone reshuffles ...")
    tb.shuffle_all("deck")

    # 6. draw and showdown
    for p in range(3):
        tb.deal(p, 1)
    voided = len(tb.zone("void"))
    say(f"everyone draws 1 card ({voided} dummy card(s) were drawn and thrown away publicly)")
    scores = {}
    for p in range(3):
        shown = [tb.show(p, c) for c in tb.hand(p)]
        scores[p] = sum(shown) + (3 if p == winner else 0)
        say(f"player {p} shows {shown}  score {scores[p]}")
    top = max(scores.values())
    winners = [p for p, s in scores.items() if s == top]
    say(f"player {winners[0]} wins the game" if len(winners) == 1 else f"tie between players {winners}")

    # 7. audit
    tb.end()
    report = verify_transcript(tb.t_log, check_shuffles=not args.fast)
    say("independent verification:")
    print(report.summary())


if __name__ == "__main__":
    main()
