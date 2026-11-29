"""Play a short game from the command line, using only shuffle, draw and reveal, and see
how long each step takes. Each player's shuffle is split into making the proof and
checking it.

    python examples/demo.py -n 3                # 3 players, 8-card deck (a few minutes)
    python examples/demo.py -n 2 --deck 52      # 52 cards (about 2 minutes per shuffle)
    python examples/demo.py --save game.mxt     # then: python -m mixcards verify game.mxt
"""

import argparse
import sys
import time
from contextlib import contextmanager
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mixcards import Player, Table, standard_label, verify_transcript  # noqa: E402

TIMES: list[tuple[str, float]] = []


@contextmanager
def timed(label: str):
    """Time one step, print it, and keep it for the summary."""
    t0 = time.perf_counter()
    yield
    dt = time.perf_counter() - t0
    TIMES.append((label, dt))
    print(f"  [{dt:7.2f} s] {label}", flush=True)


class TimedPlayer(Player):
    """An ordinary player that also records when its shuffle (and proof) starts and ends."""

    shuffle_start = shuffle_end = 0.0

    def shuffle(self, pk, deck, ctx):
        self.shuffle_start = time.perf_counter()
        out = super().shuffle(pk, deck, ctx)
        self.shuffle_end = time.perf_counter()
        return out


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")   # suit symbols on Windows consoles
    except (AttributeError, ValueError):
        pass
    ap = argparse.ArgumentParser()
    ap.add_argument("-n", "--players", type=int, default=4)
    ap.add_argument("--deck", type=int, default=8, choices=[4, 8, 52])
    ap.add_argument("--save", metavar="PATH", help="save the transcript for python -m mixcards verify")
    args = ap.parse_args()

    values = list(range(args.deck)) if args.deck == 52 else list(range(0, 52, 52 // args.deck))[:args.deck]
    tb = Table(players=args.players, deck_size=args.deck, values=values, player_cls=TimedPlayer)
    print(f"{tb.n} players, {tb.deck_size} cards; every player is needed to open a card")

    with timed("setup: seeds, every player's key + key proof"):
        tb.setup()
    with timed(f"shuffle: all {tb.n} players"):
        tb.shuffle()
    shuffle_done = time.perf_counter()
    # the table checks player i's proof right after it is made, before player i+1 starts
    for i, p in enumerate(tb.players):
        checked_by = tb.players[i + 1].shuffle_start if i + 1 < tb.n else shuffle_done
        print(f"      player {p.idx}: shuffle + proof {p.shuffle_end - p.shuffle_start:6.2f} s, "
              f"proof checked {checked_by - p.shuffle_end:6.2f} s")

    each = min(2, (tb.deck_size - 1) // tb.n)
    if each < 1:
        sys.exit("deck too small for this many players")
    for p in range(tb.n):
        with timed(f"draw: {each} card(s) to player {p}"):
            cards = tb.draw(p, each)
        print(f"player {p} draws {[standard_label(tb.players[p].hand[c]) for c in cards]}  (only they see this)")

    n_board = min(3, len(tb.deck))
    with timed(f"reveal: {n_board} board card(s) from the top of the deck"):
        board = [tb.reveal() for _ in range(n_board)]
    print("board (top of the deck, revealed):", [standard_label(v) for v in board])
    for p in range(tb.n):
        with timed(f"reveal: player {p}'s hand"):
            shown = [standard_label(tb.reveal(card)) for card in tb.hand(p)]
        print(f"player {p} reveals {shown}")

    with timed("end: publish what was drawn + secret keys"):
        tb.end()
    print(f"transcript: {len(tb.t_log.events)} events, hash chain ok = {tb.t_log.check_chain()}")
    with timed("verify: recheck every proof, shuffles included"):
        report = verify_transcript(tb.t_log)
    print(report.summary())
    if args.save:
        with timed(f"save transcript to {args.save}"):
            tb.t_log.save(args.save)

    total = sum(dt for _, dt in TIMES)
    print(f"\ntiming ({tb.n} players, {tb.deck_size} cards):")
    for label, dt in TIMES:
        print(f"  {dt:7.2f} s  {100 * dt / total:4.1f}%  {label}")
    print(f"  {total:7.2f} s  total")


if __name__ == "__main__":
    main()
