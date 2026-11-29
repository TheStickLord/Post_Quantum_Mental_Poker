"""High Card: the smallest complete game, as a template for your own.

Everyone shuffles, everyone draws one card in secret, everyone reveals, highest card wins.
Then the whole game is checked by the independent verifier.

    python examples/high_card.py            # 3 players, 8-card deck, real shuffle proofs (~1 min)
    python examples/high_card.py --fast     # fake shuffles, INSECURE, a few seconds
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mixcards import Player, Table, verify_transcript  # noqa: E402
from mixcards.testing import FakeShuffler  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-n", "--players", type=int, default=3)
    ap.add_argument("--fast", action="store_true", help="fake shuffles without proofs (INSECURE, for demos)")
    args = ap.parse_args()

    tb = Table(players=args.players, deck_size=8, values=list(range(1, 9)),
               player_cls=FakeShuffler if args.fast else Player, verify_shuffles=not args.fast)
    tb.setup()                                         # joint key: every player is needed to open a card
    tb.shuffle()                                       # 1. shuffle (each player, with a proof)

    drawn = {p: tb.draw(p)[0] for p in range(tb.n)}    # 2. draw (each player sees only their own card)
    for p, card in drawn.items():
        print(f"player {p} secretly holds {tb.players[p].hand[card]}")

    shown = {p: tb.reveal(card) for p, card in drawn.items()}   # 3. reveal (opened for everyone)
    print("revealed:", shown)
    print("winner: player", max(shown, key=shown.get))

    tb.end()
    print(verify_transcript(tb.t_log, check_shuffles=not args.fast).summary())


if __name__ == "__main__":
    main()
