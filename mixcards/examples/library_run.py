"""Library Run: a small hot-seat terminal game built on shuffle, draw and reveal.

The shared deck is the *library*. Nobody (not even the program) knows its order: every
player shuffled it and proved the shuffle. Opening any card needs a decryption share
from *every* player, so no group of players can peek without the rest.

Rules
-----
* Each player draws one hidden card (only they can look at it).
* On your turn, reveal cards from the top of the library one at a time. Each card scores
  its rank (A=1 ... K=13).
* If you reveal a suit that is already in this turn's run, you BUST and score nothing
  this turn, unless you use your hidden card: reveal it, and if it matches the bust suit,
  the bust is cancelled. Either way the hidden card is used up (once per game).
* Stop at any time to bank your run.
* The game ends after the set number of rounds, or as soon as the library runs out
  (the current run is banked). Highest score wins. Then the whole game is verified.

Commands on your turn:  r = reveal   s = stop   h = look at hidden card   q = quit game   ? = help

    python examples/library_run.py                  # 2 players, 52 cards (about 2 min per shuffle)
    python examples/library_run.py --deck 8         # 8 cards: much quicker shuffles
    python examples/library_run.py -n 3 --rounds 2
    python examples/library_run.py --save run.mxt   # then: python -m mixcards verify run.mxt
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mixcards import CheatDetected, Table, standard_label, verify_transcript  # noqa: E402

SUITS = "♠♥♦♣"


def rank(v: int) -> int:
    return v % 13 + 1


def suit(v: int) -> str:
    return SUITS[v // 13]


class Quit(Exception):
    pass


class LibraryEmpty(Exception):
    pass


class Game:
    def __init__(self, players: int, rounds: int, deck: int, ask=input, out=print, clear=None):
        self.ask, self.out = ask, out
        self.clear = clear or (lambda: os.system("cls" if os.name == "nt" else "clear"))
        self.rounds = rounds
        values = list(range(52)) if deck == 52 else [v * (52 // deck) for v in range(deck)]
        self.tb = Table(players=players, deck_size=deck, values=values)
        self.score = {p: 0 for p in range(players)}
        self.hidden: dict[int, int] = {}          # player -> hidden card id
        self.times: dict[str, list[float]] = {}   # step -> durations, for the summary

    # ------------------------------------------------------------------ io
    def prompt(self, text: str) -> str:
        try:
            return self.ask(text).strip().lower()
        except EOFError:
            raise Quit from None

    def timed(self, step: str, fn, *args):
        """Run one library call, record how long it took, and return (result, seconds)."""
        t0 = time.perf_counter()
        result = fn(*args)
        dt = time.perf_counter() - t0
        self.times.setdefault(step, []).append(dt)
        return result, dt

    # ---------------------------------------------------------------- game
    def setup(self):
        tb = self.tb
        self.out(f"Library Run: {tb.n} players. Every card needs a decryption share from all {tb.n}.")
        self.out("Setting up the shared key ...", end="", flush=True)
        _, dt = self.timed("setup (keys + key proofs)", tb.setup)
        self.out(f" {dt:.2f} s")
        self.out("Everyone shuffles the library and proves it ...", end="", flush=True)
        _, dt = self.timed("shuffle (all players, with proofs)", tb.shuffle)
        self.out(f" {dt:.1f} s")
        for p in range(tb.n):
            [self.hidden[p]], _ = self.timed("draw (hidden card)", tb.draw, p)
        dts = self.times["draw (hidden card)"]
        self.out(f"Everyone has drawn one hidden card ({sum(dts) / len(dts):.2f} s each). "
                 f"{len(tb.deck)} cards left in the library.\n")

    def turn(self, p: int):
        tb = self.tb
        run: list[int] = []
        self.out(f"--- player {p}'s turn (score {self.score[p]}) ---")
        while True:
            cmd = self.prompt(f"player {p} [r]eveal, [s]top, [h]idden card, [q]uit, [?]: ")
            if cmd in ("?", "help"):
                self.out(__doc__.split("Commands")[0].split("-----\n")[1].rstrip())
                continue
            if cmd == "h":
                self.look(p)
                continue
            if cmd == "q":
                raise Quit
            if cmd == "s":
                break
            if cmd != "r":
                self.out("  type r, s, h, q or ?")
                continue
            v, dt = self.timed("reveal (top of the library)", tb.reveal)   # opened for everyone
            left = len(tb.deck)
            label = f"{standard_label(v)} ({dt:.2f} s)"
            if any(suit(x) == suit(v) for x in run):
                self.out(f"  revealed {label}: that suit is already in your run, BUST!")
                if not self.use_hidden(p, v):
                    self.out(f"  player {p} scores nothing this turn")
                    if not left:
                        raise LibraryEmpty
                    return
            else:
                run.append(v)
                self.out(f"  revealed {label}  run: {' '.join(map(standard_label, run))}  "
                         f"= {sum(map(rank, run))} points   ({left} card{'s' if left != 1 else ''} left)")
            if not left:
                self.bank(p, run)
                raise LibraryEmpty
        self.bank(p, run)

    def bank(self, p: int, run: list[int]):
        gained = sum(map(rank, run))
        self.score[p] += gained
        self.out(f"  player {p} banks {gained}, total {self.score[p]}")

    def look(self, p: int):
        card = self.hidden.get(p)
        if card is None:
            self.out("  you already used your hidden card")
            return
        self.prompt(f"  only player {p} should look. Press Enter to see it ... ")
        self.out(f"  your hidden card: {standard_label(self.tb.players[p].hand[card])}")
        self.prompt("  press Enter to hide it ... ")
        self.clear()

    def use_hidden(self, p: int, bust_value: int) -> bool:
        card = self.hidden.get(p)
        if card is None:
            return False
        if self.prompt("  reveal your hidden card to try to cancel the bust? [y/n]: ") != "y":
            return False
        v, _ = self.timed("reveal (hidden card)", self.tb.reveal, card)
        del self.hidden[p]
        if suit(v) == suit(bust_value):
            self.out(f"  hidden card {standard_label(v)} matches the suit: bust cancelled!")
            return True
        self.out(f"  hidden card {standard_label(v)} does not match")
        return False

    def play(self):
        self.setup()
        try:
            for rnd in range(1, self.rounds + 1):
                self.out(f"\n===== round {rnd} of {self.rounds} =====")
                for p in range(self.tb.n):
                    self.turn(p)
        except LibraryEmpty:
            self.out("  the library is empty: the game ends")
        except Quit:
            self.out("a player quit: the game ends")
        except CheatDetected as c:
            self.out(f"CHEATING DETECTED: {c}")
        self.finish()

    def finish(self):
        tb = self.tb
        self.out("\n===== game over =====")
        for p in range(tb.n):
            self.out(f"  player {p}: {self.score[p]} points")
        top = max(self.score.values())
        winners = [p for p, s in self.score.items() if s == top]
        self.out(f"  winner: player {winners[0]}" if len(winners) == 1 else f"  tie: players {winners}")
        if not tb.ended:
            self.timed("end (publish draws + secret keys)", tb.end)
        self.out("\nIndependent verification of the whole game:")
        self.report, _ = self.timed("verify (every proof, shuffles included)", verify_transcript, tb.t_log)
        self.out(self.report.summary())
        self.out(f"\ntiming ({tb.n} players, {tb.deck_size} cards):")
        for step, dts in self.times.items():
            avg = f"   avg {sum(dts) / len(dts):.2f} s" if len(dts) > 1 else ""
            self.out(f"  {sum(dts):7.2f} s  {len(dts):3d} x  {step}{avg}")
        self.out(f"  {sum(map(sum, self.times.values())):7.2f} s  total (not counting time spent typing)")


def main(argv=None, ask=input, out=print, clear=None) -> Game:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass
    ap = argparse.ArgumentParser(description="Library Run: reveal top cards of a jointly shuffled library.")
    ap.add_argument("-n", "--players", type=int, default=2, choices=[2, 3, 4])
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--deck", type=int, default=52, choices=[8, 52])
    ap.add_argument("--save", metavar="PATH", help="save the game transcript (check with: python -m mixcards verify PATH)")
    args = ap.parse_args(argv)
    per = 130 if args.deck == 52 else 17
    out(f"(shuffle proofs take about {per} s per player)")
    game = Game(args.players, args.rounds, args.deck, ask=ask, out=out, clear=clear)
    game.play()
    if args.save:
        game.tb.t_log.save(args.save)
        out(f"saved transcript to {args.save}")
    return game


if __name__ == "__main__":
    main()
