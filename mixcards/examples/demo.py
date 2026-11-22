"""Play a short threshold game from the command line.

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
    for i in sorted(tb.active):
        t0 = time.time()
        tb.shuffle_one(i)
        print(f"player {i} shuffled{'' if args.fast else ' + proof verified'}: {time.time() - t0:.1f} s")

    each = min(2, (tb.deck_size - 1) // len(tb.active))
    if each < 1:
        sys.exit("deck too small for this many players")
    for p in sorted(tb.active):
        cards = tb.deal(p, each)
        print(f"player {p} privately sees {[standard_label(v) for v in cards]}")

    gone = max(tb.active)
    if len(tb.active) - 1 >= tb.t:
        tb.leave(gone)
        print(f"player {gone} left the table; {len(tb.active)} remain (threshold {tb.t})")

    board = tb.deal_public(min(3, len(tb.pile()))) if tb.pile() else []
    print("board:", [standard_label(v) for v in board])
    for p in sorted(tb.active):
        shown = [standard_label(tb.show(p, card)) for card in tb.hand(p)]
        print(f"player {p} shows {shown}")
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
