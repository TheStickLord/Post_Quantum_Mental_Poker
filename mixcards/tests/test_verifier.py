"""The standalone verifier: it must accept honest games and pin down every cheat."""

import pytest

from conftest import bump, make_table
from mixcards import CheatDetected, Table, Transcript, verify_transcript
from mixcards.transcript import ZERO
from test_keys import KeyThief


def verify(tb):
    return verify_transcript(tb.t_log, check_shuffles=False)


def play(tb):
    """A short honest hand: everyone draws a card, one board card is revealed, then
    everyone but the last player reveals their card."""
    for p in range(tb.n):
        tb.draw(p)
    tb.reveal()
    for p in range(tb.n - 1):
        for card in tb.hand(p):
            tb.reveal(card)
    return tb


def rechain(t: Transcript):
    """What a forger would do after editing an event: recompute every hash."""
    prev = ZERO
    for ev in t.events:
        ev.prev = prev
        ev.hash = ev.digest()
        prev = ev.hash


# ------------------------------------------------------------- honest games

def test_honest_game_with_full_audit():
    tb = play(make_table(4, deck=8))
    tb.end()
    r = verify(tb)
    assert r.ok and not r.cheaters and not r.warnings, r.summary()
    assert r.checked["exact partial audit"] == r.checked["partial proof"] > 0
    assert r.checked["revealed secret key"] == 4


def test_unfinished_game_is_valid_but_warns():
    tb = play(make_table(3))
    r = verify(tb)
    assert r.ok and any("no end event" in w for w in r.warnings)


def test_save_and_load_roundtrip(tmp_path):
    tb = play(make_table(3))
    tb.end()
    tb.t_log.save(tmp_path / "game.mxt")
    t2 = Transcript.load(tmp_path / "game.mxt")
    assert [e.hash for e in t2.events] == [e.hash for e in tb.t_log.events]
    r = verify_transcript(t2, check_shuffles=False)
    assert r.ok and not r.warnings, r.summary()


# ----------------------------------------------------------- tampering

def test_edited_event_breaks_chain():
    tb = play(make_table(3))
    next(e for e in tb.t_log.events if e.kind == "reveal").data["value"] = 99
    r = verify(tb)
    assert not r.ok and "hash chain" in r.errors[0][1]


def test_rechained_forgery_of_a_revealed_card():
    tb = play(make_table(3))
    ev = next(e for e in tb.t_log.events if e.kind == "reveal")
    ev.data["value"] += 1
    rechain(tb.t_log)
    r = verify(tb)
    assert not r.ok and any("partials give" in m for _, m in r.errors)


def test_swapped_blob_is_detected():
    tb = play(make_table(3))
    ev = next(e for e in tb.t_log.events if e.kind == "reveal")
    key = ev.data["partials"][0][1]
    tb.t_log.blobs[key] = bump(tb.t_log.blobs[key], 0, 1)
    r = verify(tb)
    assert not r.ok and any("does not match its hash" in m for _, m in r.errors)


def test_missing_partial_is_an_error():
    tb = play(make_table(3))
    ev = next(e for e in tb.t_log.events if e.kind == "reveal")
    ev.data["partials"] = ev.data["partials"][:-1]          # drop the last player's share
    rechain(tb.t_log)
    r = verify(tb)
    assert not r.ok and any("one from every player" in m for _, m in r.errors)


def test_skipping_a_card_is_an_error(table3):
    tb = table3
    tb.draw(0)
    tb.zones["deck"].append(tb.zones["deck"].pop(0))   # the table quietly skips a card
    tb.draw(1)
    r = verify(tb)
    assert not r.ok and any("not the top card" in m for _, m in r.errors)


# ------------------------------------------------------ cheaters at the end

def test_lying_about_a_draw_at_the_end():
    tb = make_table(3)
    [c] = tb.draw(1)
    seq, card, v = tb.players[1].seen[0]
    tb.players[1].seen[0] = (seq, card, v + 100)       # lies about what they drew
    tb.end()
    r = verify(tb)
    assert not r.ok and r.culprits == {1}


def test_revealing_the_wrong_secret_key():
    tb = play(make_table(3))
    p = tb.players[0]
    _, s2, e2 = tb.native.keygen_contrib(tb.seed_a)
    p.key = (p.key[0], s2, e2)
    tb.end()
    r = verify(tb)
    assert not r.ok and r.culprits == {0}


def test_exact_audit_catches_what_relaxed_proof_bounds_allow(table3):
    """The audit is exact: a partial off by 2^40 fails it even though rounding still works."""
    tb = table3
    who, d, _ = tb._partials(0, "reveal")[0]
    s = tb.players[who].key[1]
    assert tb.native.audit_partial(tb.cts[0], d, s)
    assert not tb.native.audit_partial(tb.cts[0], bump(d, 7, 2 ** 40), s)


# ---------------------------------------------------- evidence of cheating

def test_rejected_key_is_evidence():
    tb = Table(players=3, deck_size=4, player_cls={2: KeyThief})
    with pytest.raises(CheatDetected):
        tb.setup()
    r = verify(tb)
    assert r.ok and [p for p, _ in r.cheaters] == [2], r.summary()
