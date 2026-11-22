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


def test_full_game_with_reshuffles_is_valid():
    # reveal greedily and always try the hidden card: forces busts and reshuffles of an 8-card library
    game, text = run(["--fast", "--deck", "8", "-n", "3", "--rounds", "4"], ["r", "r", "y", "r", "s"] * 40)
    assert "game over" in text and "VALID" in text
    assert game.report.ok, game.report.summary()
    kinds = [e.kind for e in game.tb.t_log.events]
    assert kinds.count("reshuffle") >= 1 and kinds[-1] == "end"
    assert sum(game.score.values()) > 0


def test_hidden_card_is_private_until_shown():
    game, text = run(["--fast", "--deck", "8", "-n", "2", "--rounds", "1"], ["h", "", "", "s", "s"])
    p0_card = game.tb.players[0].hand
    assert len(p0_card) == 1
    [value] = p0_card.values()
    assert library_run.standard_label(value) in text          # player 0 looked at it
    opened = {e.data["value"] for e in game.tb.t_log.events if e.kind == "open"}
    assert value not in opened                                  # but it was never made public
    assert game.report.ok


def test_every_player_is_needed_by_default():
    game, text = run(["--fast", "--deck", "8", "-n", "3", "--rounds", "1"], ["r", "s", "r", "s", "r", "s"])
    assert game.tb.t == game.tb.n == 3
    assert "needs a decryption share from all 3" in text
    # every reveal used a share from every player
    for e in game.tb.t_log.events:
        if e.kind in ("open", "reveal_private"):
            assert sorted({w for _, w, *_ in e.data["partials"]}) == [0, 1, 2]
    assert game.report.ok


def test_leaving_ends_an_all_players_game():
    game, text = run(["--fast", "--deck", "8", "-n", "3"], ["q"])
    assert "needs 3 players and only 2 remain, so the game ends" in text
    assert game.report.ok
    assert sorted(game.tb.active) == [1, 2]


def test_lower_threshold_survives_a_dropout():
    game, text = run(["--fast", "--deck", "8", "-n", "3", "--threshold", "2"], ["q", "q"])
    assert "any 2 can open a card together" in text
    assert "player 0 left the table" in text and "the game ends" in text
    assert game.report.ok
    assert sorted(game.tb.active) == [2]


@pytest.mark.parametrize("bad", [["--players", "5"], ["--deck", "4"], ["-n", "3", "--threshold", "4"],
                                 ["--threshold", "0"]])
def test_bad_arguments(bad):
    with pytest.raises(SystemExit):
        library_run.main(bad, ask=lambda p: "q", out=lambda *a, **k: None)
