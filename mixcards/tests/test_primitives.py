"""The three primitives: shuffle, draw, reveal. Each is checked live and by the verifier."""

import pytest

from conftest import card_at, make_table
from mixcards import RuleError, verify_transcript


def finish(tb):
    tb.end()
    r = verify_transcript(tb.t_log, check_shuffles=False)
    assert r.ok and not r.cheaters and not r.warnings, r.summary()
    return r


def public_values(tb) -> set:
    """Every card value that appears in plain text in the transcript."""
    return {e.data["value"] for e in tb.t_log.events if e.kind == "reveal"}


# ------------------------------------------------------------------ shuffle

def test_shuffle_by_every_player_in_order():
    tb = make_table(3, 2, deck=8, shuffle=False)
    tb.shuffle()
    assert tb.shuffled_by == [0, 1, 2]
    assert [e.player for e in tb.t_log.events if e.kind == "shuffle"] == [0, 1, 2]
    finish(tb)


def test_shuffle_only_once():
    tb = make_table(3, 2, deck=8)
    with pytest.raises(RuleError):
        tb.shuffle()


def test_nothing_before_shuffle():
    tb = make_table(3, 2, deck=8, shuffle=False)
    with pytest.raises(RuleError):
        tb.draw(0)
    with pytest.raises(RuleError):
        tb.reveal()


# --------------------------------------------------------------------- draw

def test_draw_is_private():
    tb = make_table(3, 2, deck=8)
    ids = tb.draw(1, 2)
    assert ids == [0, 1] and tb.hand(1) == ids and tb.deck == list(range(2, 8))
    assert tb.players[1].hand == {0: card_at(tb, 0), 1: card_at(tb, 1)}
    assert all(not p.hand and not p.seen for p in tb.players if p.idx != 1)   # nobody else learned it
    assert not public_values(tb)                                               # nothing public
    r = finish(tb)
    assert r.checked["partial proof"] == 2 * len(tb.scheme)


def test_draw_rules():
    tb = make_table(3, 2, deck=8)
    with pytest.raises(RuleError):
        tb.draw(5)                     # no such player
    with pytest.raises(RuleError):
        tb.draw(0, 9)                  # more cards than the deck holds
    tb.draw(0, 8)
    with pytest.raises(RuleError):
        tb.draw(1)                     # deck is empty


# ------------------------------------------------------------------- reveal

def test_reveal_top_of_deck():
    tb = make_table(3, 2, deck=8)
    assert tb.reveal() == card_at(tb, 0)
    assert tb.reveal() == card_at(tb, 1)
    assert tb.table == [0, 1] and tb.face == {0: card_at(tb, 0), 1: card_at(tb, 1)}
    assert tb.deck == list(range(2, 8))
    finish(tb)


def test_reveal_a_drawn_card():
    tb = make_table(3, 2, deck=8)
    [c] = tb.draw(2)
    v = tb.players[2].hand[c]
    assert tb.reveal(c) == v
    assert tb.hand(2) == [] and tb.players[2].hand == {} and tb.table == [c]
    assert v in public_values(tb)
    finish(tb)


def test_reveal_rules():
    tb = make_table(3, 2, deck=8)
    tb.reveal()
    with pytest.raises(RuleError):
        tb.reveal(0)                   # already on the table
    with pytest.raises(RuleError):
        tb.reveal(3)                   # in the deck but not on top
    with pytest.raises(RuleError):
        tb.reveal(99)                  # no such card
    tb.draw(0, 7)
    with pytest.raises(RuleError):
        tb.reveal()                    # deck is empty


def test_no_moves_after_end():
    tb = make_table(3, 2, deck=8)
    tb.end()
    with pytest.raises(RuleError):
        tb.reveal()


def test_whole_deck_round_trip():
    """Draw half, reveal the rest from the deck, then reveal every hand: every card exactly once."""
    tb = make_table(4, 3, deck=8)
    for p in range(4):
        tb.draw(p)
    seen = [tb.reveal() for _ in range(4)]
    seen += [tb.reveal(c) for p in range(4) for c in tb.hand(p)]
    assert sorted(seen) == sorted(tb.values)
    finish(tb)


# ------------------------------------------------- verifier enforces the rules

def test_verifier_rejects_revealing_someone_elses_card():
    tb = make_table(3, 2, deck=8)
    [c] = tb.draw(0)
    tb.reveal(c)
    ev = next(e for e in tb.t_log.events if e.kind == "reveal")
    ev.player = 1                                   # pretend player 1 revealed player 0's card
    from test_verifier import rechain
    rechain(tb.t_log)
    r = verify_transcript(tb.t_log, check_shuffles=False)
    assert not r.ok and any("only the owner" in m for _, m in r.errors)


def test_verifier_rejects_drawing_before_everyone_shuffled():
    tb = make_table(3, 2, deck=8)
    tb.draw(0)
    log = tb.t_log
    log.events = [e for e in log.events if not (e.kind == "shuffle" and e.player == 2)]
    from test_verifier import rechain
    rechain(log)
    r = verify_transcript(log, check_shuffles=False)
    assert not r.ok and any("before every player shuffled" in m for _, m in r.errors)
