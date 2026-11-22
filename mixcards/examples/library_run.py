"""Library Run: a small hot-seat terminal game built on mixcards.

The shared deck is the *library*. Nobody (not even the program) knows its order: every
player shuffled it and proved the shuffle. By default, opening any card needs a
decryption share from *every* player, so no group of players can peek without the rest.

Rules
-----
* Each player is dealt one hidden card (only they can look at it).
* On your turn, reveal cards from the top of the library one at a time. Each card scores
  its rank (A=1 ... K=13).
* If you reveal a suit that is already in this turn's run, you BUST and score nothing
  this turn, unless you use your hidden card: show it, and if it matches the bust suit,
  the bust is cancelled. Either way the hidden card is then discarded (once per game).
* Stop at any time to bank your run.
* When the library runs out, your turn ends (you bank), and the revealed cards are
  reshuffled into a new library by everyone.
* After the set number of rounds, the highest score wins. Then the whole game is verified.
* If a player leaves, no more cards can be opened, so the game ends (unless it was started
  with --threshold below the number of players).

Commands on your turn:  r = reveal   s = stop   h = look at hidden card   q = quit game   ? = help

    python examples/library_run.py                  # 2 players, 52 cards, real shuffle proofs
    python examples/library_run.py -n 3 --rounds 2
    python examples/library_run.py --fast           # instant fake shuffles (INSECURE), for trying it out
    python examples/library_run.py --save run.mxt   # then: mixcards verify run.mxt
    python examples/library_run.py -n 4 --threshold 3   # any 3 of 4 can open cards (survives a dropout,
                                                        # but any 3 together could read every card)
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mixcards import CheatDetected, NotEnoughPlayers, Player, Table, standard_label, verify_transcript  # noqa: E402
from mixcards.testing import FakeShuffler  # noqa: E402

SUITS = "♠♥♦♣"


def rank(v: int) -> int:
    return v % 13 + 1


def suit(v: int) -> str:
    return SUITS[v // 13]


class Quit(Exception):
    pass


class Game:
    def __init__(self, players: int, rounds: int, fast: bool, deck: int, ask=input, out=print, clear=None,
                 threshold: int | None = None):
        self.ask, self.out = ask, out
        self.clear = clear or (lambda: os.system("cls" if os.name == "nt" else "clear"))
        self.rounds = rounds
        self.fast = fast
        threshold = players if threshold is None else threshold    # default: every player must take part
        values = list(range(52)) if deck == 52 else [v * (52 // deck) for v in range(deck)]
        self.tb = Table(players=players, threshold=threshold, deck_size=deck, values=values,
                        player_cls=FakeShuffler if fast else Player, verify_shuffles=not fast)
        self.score = {p: 0 for p in range(players)}
        self.hidden: dict[int, int] = {}          # player -> hidden card id
        self.real_left = deck                      # real (non-dummy) cards left in the library

    # ------------------------------------------------------------------ io
    def prompt(self, text: str) -> str:
        try:
            return self.ask(text).strip().lower()
        except EOFError:
            raise Quit from None

    def shuffle(self, why: str):
        tb = self.tb
        for p in sorted(tb.active):
            t0 = time.time()
            self.out(f"  player {p} shuffles the library{'' if self.fast else ' and proves it'} ...", end="", flush=True)
            tb.shuffle_one(p)
            self.out(f" {time.time() - t0:.1f} s")
        pad = len(self.tb.pile()) - self.real_left
        self.out(f"  library ready ({why}): {self.real_left} cards"
                 f"{f' + {pad} dummies' if pad else ''}, order unknown to everyone")

    def ensure_library(self):
        """If no real cards are left, reshuffle every revealed card into a new library."""
        if self.real_left:
            return
        self.out("The library is out of cards: reshuffling the revealed cards into a new one ...")
        back = self.tb.reshuffle("deck", sources=("discard",), shuffle=False)
        self.real_left = len(back)
        self.shuffle("reshuffled")

    # ---------------------------------------------------------------- game
    def setup(self):
        tb = self.tb
        if tb.t == tb.n:
            self.out(f"Library Run: {tb.n} players. Every card needs a decryption share from all {tb.n}.")
        else:
            self.out(f"Library Run: {tb.n} players, any {tb.t} can open a card together "
                     f"(survives dropouts, but any {tb.t} together could read every card).")
        if self.fast:
            self.out("FAST MODE: shuffles are fake and unproven; the card order is predictable.\n")
        self.out("Setting up the shared key ...")
        tb.setup()
        self.shuffle("first shuffle")
        for p in range(tb.n):
            tb.deal(p, 1)
            self.hidden[p] = tb.hand(p)[0]
            self.real_left -= 1
        self.out("Everyone has been dealt one hidden card.\n")

    def turn(self, p: int):
        tb = self.tb
        self.ensure_library()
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
            [v] = tb.deal_public(1, to="discard")      # drawn dummies are thrown away automatically
            self.real_left -= 1
            label = standard_label(v)
            if any(suit(x) == suit(v) for x in run):
                self.out(f"  revealed {label}: that suit is already in your run, BUST!")
                if self.use_hidden(p, v):
                    if not self.real_left:
                        self.out("  the library is empty: your turn ends")
                        break
                    continue
                self.out(f"  player {p} scores nothing this turn")
                return
            run.append(v)
            self.out(f"  revealed {label}  run: {' '.join(map(standard_label, run))}  "
                     f"= {sum(map(rank, run))} points   ({self.real_left} card{'s' if self.real_left != 1 else ''} left)")
            if not self.real_left:
                self.out("  the library is empty: your turn ends")
                break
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
        if self.prompt("  show your hidden card to try to cancel the bust? [y/n]: ") != "y":
            return False
        v = self.tb.show(p, card)
        self.tb.discard(p, card, face_up=True)
        del self.hidden[p]
        if suit(v) == suit(bust_value):
            self.out(f"  hidden card {standard_label(v)} matches the suit: bust cancelled!")
            return True
        self.out(f"  hidden card {standard_label(v)} does not match")
        return False

    def quit_player(self, p: int) -> bool:
        """Player p leaves. Returns True if the game can go on."""
        try:
            self.tb.leave(p)
        except NotEnoughPlayers:
            self.out(f"player {p} left; opening a card needs {self.tb.t} players and only "
                     f"{len(self.tb.active)} remain, so the game ends")
            return False
        self.out(f"player {p} left the table; {len(self.tb.active)} remain (cards still open with {self.tb.t})")
        return True

    def play(self):
        self.setup()
        try:
            for rnd in range(1, self.rounds + 1):
                self.out(f"\n===== round {rnd} of {self.rounds} =====")
                for p in sorted(self.tb.active):
                    if p not in self.tb.active:
                        continue
                    try:
                        self.turn(p)
                    except Quit:
                        if not self.quit_player(p):
                            raise
        except Quit:
            pass
        except CheatDetected as c:
            self.out(f"CHEATING DETECTED: {c}")
        self.finish()

    def finish(self):
        tb = self.tb
        self.out("\n===== game over =====")
        for p in range(tb.n):
            left = "" if p in tb.active else "  (left)"
            self.out(f"  player {p}: {self.score[p]} points{left}")
        live = {p: s for p, s in self.score.items() if p in tb.active}
        if live:
            top = max(live.values())
            winners = [p for p, s in live.items() if s == top]
            self.out(f"  winner: player {winners[0]}" if len(winners) == 1 else f"  tie: players {winners}")
        if not tb.ended:
            tb.end()
        self.out("\nIndependent verification of the whole game:")
        self.report = verify_transcript(tb.t_log, check_shuffles=not self.fast)
        self.out(self.report.summary())


def main(argv=None, ask=input, out=print, clear=None) -> Game:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass
    ap = argparse.ArgumentParser(description="Library Run: reveal top cards of a jointly shuffled library.")
    ap.add_argument("-n", "--players", type=int, default=2, choices=[2, 3, 4])
    ap.add_argument("-t", "--threshold", type=int, default=None,
                    help="players needed to open a card (default: all of them)")
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--deck", type=int, default=52, choices=[8, 52])
    ap.add_argument("--fast", action="store_true", help="fake shuffles without proofs (INSECURE, for trying it out)")
    ap.add_argument("--save", metavar="PATH", help="save the game transcript (check with: mixcards verify PATH)")
    args = ap.parse_args(argv)
    if args.threshold is not None and not 1 <= args.threshold <= args.players:
        ap.error(f"--threshold must be between 1 and {args.players}")
    if not args.fast:
        per = 130 if args.deck == 52 else 17
        out(f"(real shuffle proofs: about {per} s per player per shuffle; use --fast to skip)")
    game = Game(args.players, args.rounds, args.fast, args.deck, ask=ask, out=out, clear=clear,
                threshold=args.threshold)
    game.play()
    if args.save:
        game.tb.t_log.save(args.save)
        out(f"saved transcript to {args.save}")
    return game


if __name__ == "__main__":
    main()
