"""The Library Run terminal game (examples/library_run.py), driven with scripted input.
One real game (8 cards, real shuffle proofs) takes about a minute."""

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


def test_full_game():
    # player 0 peeks at their hidden card; then everyone reveals greedily and never uses
    # the hidden card, until the 8-card library is empty
    game, text = run(["--deck", "8", "-n", "2", "--rounds", "9"], ["h", "", ""] + ["r", "r", "n", "r", "s"] * 40)
    assert "the library is empty" in text and "game over" in text and "VALID" in text
    assert game.report.ok, game.report.summary()
    assert game.tb.deck == []

    # the hidden cards were seen only by their owners and never made public
    [(card, value)] = game.tb.players[0].hand.items()
    assert library_run.standard_label(value) in text
    revealed = {e.data["value"] for e in game.tb.t_log.events if e.kind == "reveal"}
    assert value not in revealed

    # every draw and reveal needed a share from every player
    assert "needs a decryption share from all 2" in text
    for e in game.tb.t_log.events:
        if e.kind in ("draw", "reveal"):
            assert [w for w, *_ in e.data["partials"]] == [0, 1]


@pytest.mark.parametrize("bad", [["--players", "5"], ["--deck", "4"]])
def test_bad_arguments(bad):
    with pytest.raises(SystemExit):
        library_run.main(bad, ask=lambda p: "q", out=lambda *a, **k: None)
