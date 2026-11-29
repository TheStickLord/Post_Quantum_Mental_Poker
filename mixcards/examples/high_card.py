"""High Card: the smallest complete game, as a template for your own.

Everyone shuffles, everyone draws one card in secret, everyone reveals, highest card wins.
Then the whole game is checked by the independent verifier. Every step uses real proofs.

    python examples/high_card.py            # 3 players, 8-card deck (~1-2 min)
    python examples/high_card.py -n 2       # 2 players
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mixcards import Table, verify_transcript  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-n", "--players", type=int, default=3)
    args = ap.parse_args()

    tb = Table(players=args.players, deck_size=52, values=list(range(1, 53)))
    tb.setup()                                         # joint key: every player is needed to open a card
    tb.shuffle()                                       # 1. shuffle (each player, with a proof)

    drawn = {p: tb.draw(p)[0] for p in range(tb.n)}    # 2. draw (each player sees only their own card)
    for p, card in drawn.items():
        print(f"player {p} secretly holds {tb.players[p].hand[card]}")

    shown = {p: tb.reveal(card) for p, card in drawn.items()}   # 3. reveal (opened for everyone)
    print("revealed:", shown)
    print("winner: player", max(shown, key=shown.get))

    tb.end()
    print(verify_transcript(tb.t_log).summary())       # rechecks every proof, shuffles included


if __name__ == "__main__":
    main()
