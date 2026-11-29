"""High Card: the smallest complete game, as a template for your own.

Everyone shuffles, everyone draws one card in secret, everyone reveals, highest card wins.
Then the whole game is checked by the independent verifier. Every step uses real proofs,
and each step's time is printed, with a summary at the end.

    python examples/high_card.py            # 3 players, 52-card deck (several minutes)
    python examples/high_card.py -n 2       # 2 players
"""

import argparse
import sys
import time
from contextlib import contextmanager
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mixcards import Table, verify_transcript  # noqa: E402

TIMES: list[tuple[str, float]] = []


@contextmanager
def timed(label: str):
    """Time one step, print it, and keep it for the summary."""
    t0 = time.perf_counter()
    yield
    dt = time.perf_counter() - t0
    TIMES.append((label, dt))
    print(f"  [{dt:7.2f} s] {label}", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-n", "--players", type=int, default=3)
    args = ap.parse_args()

    tb = Table(players=args.players, deck_size=52, values=list(range(1, 53)))
    with timed("setup: seeds, every player's key + key proof"):
        tb.setup()                                     # joint key: every player is needed to open a card
    with timed(f"shuffle: {tb.n} players each shuffle + prove, each proof checked"):
        tb.shuffle()                                   # 1. shuffle (each player, with a proof)

    drawn = {}
    for p in range(tb.n):                              # 2. draw (each player sees only their own card)
        with timed(f"draw: player {p} (a share + proof from every player)"):
            drawn[p] = tb.draw(p)[0]
    for p, card in drawn.items():
        print(f"player {p} secretly holds {tb.players[p].hand[card]}")

    shown = {}
    for p, card in drawn.items():                      # 3. reveal (opened for everyone)
        with timed(f"reveal: player {p}'s card"):
            shown[p] = tb.reveal(card)
    print("revealed:", shown)
    print("winner: player", max(shown, key=shown.get))

    with timed("end: publish what was drawn + secret keys"):
        tb.end()
    with timed("verify: recheck every proof, shuffles included"):
        report = verify_transcript(tb.t_log)
    print(report.summary())

    total = sum(dt for _, dt in TIMES)
    print(f"\ntiming ({tb.n} players, {tb.deck_size} cards):")
    for label, dt in TIMES:
        print(f"  {dt:7.2f} s  {100 * dt / total:4.1f}%  {label}")
    print(f"  {total:7.2f} s  total")


if __name__ == "__main__":
    main()
