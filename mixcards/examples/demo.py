"""Play a short threshold game from the command line, using only shuffle, draw and reveal.

    python examples/demo.py                     # 4 players, any 3 can open cards, 8-card deck
    python examples/demo.py -n 5 -t 3 --deck 52
    python examples/demo.py --fast              # fake shuffles without proofs (INSECURE, seconds)
    python examples/demo.py --save game.mxt     # then: python -m mixcards verify game.mxt
"""

import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mixcards import Player, Table, standard_label, verify_transcript  # noqa: E402
from mixcards.testing import FakeShuffler  # noqa: E402


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")   # suit symbols on Windows consoles
    except (AttributeError, ValueError):
        pass
    ap = argparse.ArgumentParser()
    ap.add_argument("-n", "--players", type=int, default=4)
    ap.add_argument("-t", "--threshold", type=int, default=3)
    ap.add_argument("--deck", type=int, default=8, choices=[4, 8, 52])
    ap.add_argument("--fast", action="store_true", help="fake shuffles without proofs (INSECURE, for demos)")
    ap.add_argument("--save", metavar="PATH", help="save the transcript for python -m mixcards verify")
    args = ap.parse_args()

    values = list(range(args.deck)) if args.deck == 52 else list(range(0, 52, 52 // args.deck))[:args.deck]
    tb = Table(players=args.players, threshold=args.threshold, deck_size=args.deck, values=values,
               player_cls=FakeShuffler if args.fast else Player, verify_shuffles=not args.fast)
    print(f"{tb.n} players, any {tb.t} can open a card; {len(tb.scheme)} key pieces "
          f"({', '.join(tb.scheme.label(k) for k in range(len(tb.scheme)))})")

    t0 = time.time()
    tb.setup()
    print(f"key generation: {time.time() - t0:.2f} s")

    if args.fast:
        print("FAST MODE: shuffles are fake and unproven; card order is predictable")
    t0 = time.time()
    tb.shuffle()
    print(f"players {tb.shuffled_by} shuffled{'' if args.fast else ' + proofs verified'}: {time.time() - t0:.1f} s")

    each = min(2, (tb.deck_size - 1) // tb.n)
    if each < 1:
        sys.exit("deck too small for this many players")
    for p in range(tb.n):
        cards = tb.draw(p, each)
        print(f"player {p} draws {[standard_label(tb.players[p].hand[c]) for c in cards]}  (only they see this)")

    board = [tb.reveal() for _ in range(min(3, len(tb.deck)))]
    print("board (top of the deck, revealed):", [standard_label(v) for v in board])
    for p in range(tb.n):
        shown = [standard_label(tb.reveal(card)) for card in tb.hand(p)]
        print(f"player {p} reveals {shown}")
    print(f"transcript: {len(tb.t_log.events)} events, hash chain ok = {tb.t_log.check_chain()}")
    tb.end()
    t0 = time.time()
    report = verify_transcript(tb.t_log, check_shuffles=not args.fast)
    print(f"independent verification ({time.time() - t0:.1f} s):")
    print(report.summary())
    if args.save:
        tb.t_log.save(args.save)
        print(f"saved transcript to {args.save}")


if __name__ == "__main__":
    main()
