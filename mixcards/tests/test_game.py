"""Whole games with real shuffle proofs: shuffle, draw, reveal, the rules, and the verifier.

Each shuffled table costs ~35 s (2 players, 4 cards) and each verification ~18 s, so one
honest game is played once and its transcript is reused (as independent copies) for all
the tampering checks.
"""

import pytest

from conftest import bump, copy_log, make_table, rechain
from mixcards import CheatDetected, Player, RuleError, Table, verify_transcript


@pytest.fixture(scope="module")
def game():
    """One honest 2-player game: both draw, the top card is revealed, then player 0's card.
    Player 1's card stays private until the end-of-game reveal."""
    tb = make_table(2)
    c0, c1 = tb.draw(0)[0], tb.draw(1)[0]
    top = tb.reveal()
    v0 = tb.reveal(c0)
    # before the end: does player 0's copy of the game hold any of player 1's private shares?
    draw1 = next(e for e in tb.nodes[0].log.events if e.kind == "draw" and e.player == 1)
    leaked = [hd for _, hd, _ in draw1.data["partials"] if hd in tb.nodes[0].log.blobs]
    tb.end()
    return tb, {"c0": c0, "c1": c1, "top": top, "v0": v0, "leaked": leaked}


def first(t, kind):
    return next(e for e in t.events if e.kind == kind)


# ------------------------------------------------------------- honest game

def test_honest_game(game):
    tb, g = game
    assert tb.shuffled_by == [0, 1]
    assert tb.players[1].hand == {g["c1"]: tb.players[1].hand[g["c1"]]}   # only player 1 knows it
    assert tb.players[0].hand == {}                                         # player 0's card was revealed
    assert tb.table == [2, g["c0"]] and tb.deck == [3]
    v1 = tb.players[1].hand[g["c1"]]
    assert len({g["top"], g["v0"], v1}) == 3 and {g["top"], g["v0"], v1} <= set(tb.values)
    public = {e.data["value"] for e in tb.t_log.events if e.kind == "reveal"}
    assert v1 not in public                                                 # never made public

    r = verify_transcript(tb.t_log)
    assert r.ok and not r.cheaters and not r.warnings, r.summary()
    assert r.checked["shuffle proof"] == 2
    # 4 openings (2 private draws, checked at the end, + 2 reveals) x 2 players
    assert r.checked["exact partial audit"] == r.checked["partial proof"] == 4 * 2
    assert r.checked["revealed secret key"] == 2


def test_every_player_holds_the_same_transcript(game):
    tb, g = game
    a, b = tb.nodes[0].log, tb.nodes[1].log
    assert [e.hash for e in a.events] == [e.hash for e in b.events]
    assert a.blobs.keys() == b.blobs.keys()
    assert g["leaked"] == []          # player 1's draw shares reached only player 1 until the end


def test_save_and_load_roundtrip(game, tmp_path):
    tb, _ = game
    t2 = copy_log(tb.t_log, tmp_path)
    assert [e.hash for e in t2.events] == [e.hash for e in tb.t_log.events]
    r = verify_transcript(t2)
    assert r.ok and not r.warnings, r.summary()


# ----------------------------------------------------------- tampering

def test_edited_event_breaks_chain(game, tmp_path):
    t = copy_log(game[0].t_log, tmp_path)
    first(t, "reveal").data["value"] = 99
    r = verify_transcript(t)
    assert not r.ok and "hash chain" in r.errors[0][1]


def test_rechained_forgery_of_a_revealed_card(game, tmp_path):
    t = copy_log(game[0].t_log, tmp_path)
    first(t, "reveal").data["value"] += 1
    rechain(t)
    r = verify_transcript(t)
    assert not r.ok and any("partials give" in m for _, m in r.errors)


def test_swapped_blob_is_detected(game, tmp_path):
    t = copy_log(game[0].t_log, tmp_path)
    key = first(t, "reveal").data["partials"][0][1]
    t.blobs[key] = bump(t.blobs[key], 0, 1)
    r = verify_transcript(t)
    assert not r.ok and any("does not match its hash" in m for _, m in r.errors)


def test_missing_partial_is_an_error(game, tmp_path):
    t = copy_log(game[0].t_log, tmp_path)
    ev = first(t, "reveal")
    ev.data["partials"] = ev.data["partials"][:-1]          # drop the last player's share
    rechain(t)
    r = verify_transcript(t)
    assert not r.ok and any("one from every player" in m for _, m in r.errors)


def test_drawing_a_card_that_is_not_on_top_is_an_error(game, tmp_path):
    t = copy_log(game[0].t_log, tmp_path)
    first(t, "draw").data["pos"] = 3                         # pretend player 0 drew the bottom card
    rechain(t)
    r = verify_transcript(t)
    assert not r.ok and any("not the top card" in m for _, m in r.errors)


def test_revealing_someone_elses_card_is_an_error(game, tmp_path):
    t = copy_log(game[0].t_log, tmp_path)
    ev = [e for e in t.events if e.kind == "reveal"][1]     # player 0 revealing their own card
    ev.player = 1
    rechain(t)
    r = verify_transcript(t)
    assert not r.ok and any("only the owner" in m for _, m in r.errors)


def test_lies_at_the_end_are_blamed_on_the_liar(game, tmp_path):
    t = copy_log(game[0].t_log, tmp_path)
    seen = next(e for e in t.events if e.kind == "reveal_seen" and e.player == 1)
    seen.data["seen"][0][1] += 100                           # player 1 lies about their draw
    secret = next(e for e in t.events if e.kind == "reveal_secret" and e.player == 0)
    wrong = game[0].native.keygen_contrib(game[0].seed_a)[1]
    secret.data["s"] = t.put(wrong)                          # player 0 reveals the wrong key
    rechain(t)
    r = verify_transcript(t)
    assert not r.ok and r.culprits == {0, 1}, r.summary()


# ------------------------------------------------------ rules during play

def test_rules_and_a_false_claim():
    tb = make_table(2)
    with pytest.raises(RuleError):
        tb.shuffle()                       # only once
    with pytest.raises(RuleError):
        tb.draw(5)                         # no such player
    with pytest.raises(RuleError):
        tb.draw(0, 5)                      # more cards than the deck holds
    with pytest.raises(RuleError):
        tb.reveal(2)                       # in the deck but not on top
    with pytest.raises(RuleError):
        tb.reveal(99)                      # no such card
    [c] = tb.draw(0)
    tb.reveal()
    with pytest.raises(RuleError):
        tb.reveal(1)                       # already on the table
    tb.players[0].hand[c] += 1             # player 0 lies about their card
    with pytest.raises(CheatDetected) as ei:
        tb.reveal(c)
    assert ei.value.player == 0
    r = verify_transcript(tb.t_log)
    assert r.ok and [p for p, _ in r.cheaters] == [0], r.summary()


# ------------------------------------------------------ cheating shuffle

def test_cheating_shuffle_is_caught():
    class DuplicateCard(Player):
        def shuffle(self, pk, deck, ctx):
            out, proof = super().shuffle(pk, deck, ctx)
            ct = len(out) // 4
            return out[:ct] * 2 + out[2 * ct:], proof   # card 0 twice, card 1 gone

    tb = Table(players=2, deck_size=4, player_cls={1: DuplicateCard})
    tb.setup()
    with pytest.raises(CheatDetected) as ei:
        tb.shuffle()
    assert ei.value.player == 1, f"blamed player {ei.value.player}: {ei.value.reason}"
    r = verify_transcript(tb.t_log)
    assert r.ok and [p for p, _ in r.cheaters] == [1], r.summary()
