"""The Library Run terminal game (examples/library_run.py), driven with scripted input."""

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("library_run", ROOT / "examples" / "library_run.py")
library_run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(library_run)


def run(argv, commands):
    lines = []
    script = iter(commands)

    def ask(prompt):
        lines.append(prompt)
        try:
            return next(script)
        except StopIteration:
            raise EOFError from None

    game = library_run.main(argv, ask=ask, out=lambda *a, **k: lines.append(" ".join(map(str, a))),
                            clear=lambda: None)
    return game, "\n".join(lines)


def test_game_runs_until_the_library_is_empty():
    # reveal greedily and always try the hidden card: forces busts and empties the 8-card library
    game, text = run(["--fast", "--deck", "8", "-n", "3", "--rounds", "9"], ["r", "r", "y", "r", "s"] * 40)
    assert "the library is empty" in text and "game over" in text and "VALID" in text
    assert game.report.ok, game.report.summary()
    assert game.tb.deck == []
    kinds = [e.kind for e in game.tb.t_log.events]
    assert set(kinds) >= {"shuffle", "draw", "reveal"} and kinds[-1] == "end"


def test_hidden_card_is_private_until_revealed():
    game, text = run(["--fast", "--deck", "8", "-n", "2", "--rounds", "1"], ["h", "", "", "s", "s"])
    [(card, value)] = game.tb.players[0].hand.items()
    assert library_run.standard_label(value) in text            # player 0 looked at it
    revealed = {e.data["value"] for e in game.tb.t_log.events if e.kind == "reveal"}
    assert value not in revealed                                  # but it was never made public
    assert game.report.ok


def test_every_player_is_needed():
    game, text = run(["--fast", "--deck", "8", "-n", "3", "--rounds", "1"], ["r", "s", "r", "s", "r", "s"])
    assert game.tb.t == game.tb.n == 3
    assert "needs a decryption share from all 3" in text
    for e in game.tb.t_log.events:
        if e.kind in ("draw", "reveal"):
            assert sorted({w for _, w, *_ in e.data["partials"]}) == [0, 1, 2]
    assert game.report.ok


def test_quitting_ends_the_game():
    game, text = run(["--fast", "--deck", "8", "-n", "3"], ["q"])
    assert "a player quit" in text and "VALID" in text
    assert game.report.ok


@pytest.mark.parametrize("bad", [["--players", "5"], ["--deck", "4"]])
def test_bad_arguments(bad):
    with pytest.raises(SystemExit):
        library_run.main(bad, ask=lambda p: "q", out=lambda *a, **k: None)
