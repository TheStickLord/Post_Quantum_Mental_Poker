"""The standalone verifier: it must accept honest games and pin down every cheat."""

import pytest

from conftest import FakeShuffler, bump, card_at, make_table
from mixcards import CheatDetected, Player, Transcript, verify_transcript
from mixcards.transcript import ZERO
from test_threshold import Liar


def verify(tb):
    return verify_transcript(tb.t_log, check_shuffles=False)


def play(tb):
    """A short honest hand: everyone gets a card, one leaves, a board card, shows."""
    for p in sorted(tb.active):
        tb.deal(p, 1)
    tb.leave(max(tb.active))
    tb.deal_public(1)
    for p in sorted(tb.active):
        for pos in tb.players[p].hand:
            tb.show(p, pos)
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
    tb = play(make_table(4, 3, deck=8))
    tb.end(departed_reveal=True)
    r = verify(tb)
    assert r.ok and not r.cheaters and not r.warnings, r.summary()
    assert r.checked["exact partial audit"] == r.checked["partial proof"] > 0
    assert r.checked["revealed contribution"] == 4 * len(tb.scheme)


def test_departed_player_leaves_gaps_as_warnings():
    tb = play(make_table(4, 3, deck=8))
    tb.end()
    r = verify(tb)
    assert r.ok, r.summary()
    assert any("did not reveal secrets" in w for w in r.warnings)
    assert any("were not revealed" in w for w in r.warnings)   # the departed player's hand


def test_unfinished_game_is_valid_but_warns():
    tb = play(make_table(3, 2))
    r = verify(tb)
    assert r.ok and any("no end event" in w for w in r.warnings)


def test_save_and_load_roundtrip(tmp_path):
    tb = play(make_table(3, 2))
    tb.end(departed_reveal=True)
    tb.t_log.save(tmp_path / "game.mxt")
    t2 = Transcript.load(tmp_path / "game.mxt")
    assert [e.hash for e in t2.events] == [e.hash for e in tb.t_log.events]
    r = verify_transcript(t2, check_shuffles=False)
    assert r.ok and not r.warnings, r.summary()


def test_n_of_n_game():
    tb = make_table(3, 3)
    tb.deal(0, 1)
    tb.show(0, 0)
    tb.end()
    assert verify(tb).ok


# ----------------------------------------------------------- tampering

def test_edited_event_breaks_chain():
    tb = play(make_table(3, 2))
    next(e for e in tb.t_log.events if e.kind == "open").data["value"] = 99
    r = verify(tb)
    assert not r.ok and "hash chain" in r.errors[0][1]


def test_rechained_forgery_of_an_opened_card():
    tb = play(make_table(3, 2))
    ev = next(e for e in tb.t_log.events if e.kind == "open")
    ev.data["value"] += 1
    rechain(tb.t_log)
    r = verify(tb)
    assert not r.ok and any("partials give" in m for _, m in r.errors)


def test_swapped_blob_is_detected():
    tb = play(make_table(3, 2))
    ev = next(e for e in tb.t_log.events if e.kind == "open")
    key = ev.data["partials"][0][2]
    tb.t_log.blobs[key] = bump(tb.t_log.blobs[key], 0, 1)
    r = verify(tb)
    assert not r.ok and any("does not match its hash" in m for _, m in r.errors)


# ------------------------------------------------------ cheaters at the end

def test_lying_about_hand_at_reveal():
    tb2 = make_table(3, 2)
    [v] = tb2.deal(1, 1)
    seq, card, _ = tb2.players[1].seen[0]
    tb2.players[1].seen[0] = (seq, card, v + 100)      # lies about what they were dealt
    tb2.end()
    r = verify(tb2)
    assert not r.ok and r.culprits == {1}


def test_revealing_wrong_secrets():
    tb = play(make_table(3, 2))
    p = tb.players[0]
    b, s, e = p.contribs[0]
    _, s2, e2 = tb.native.keygen_contrib(tb.seed_a)
    p.contribs[0] = (b, s2, e2)
    tb.end()
    r = verify(tb)
    assert not r.ok and r.culprits == {0}


def test_exact_audit_catches_what_relaxed_proof_bounds_allow(table43):
    """The audit is exact: a partial off by 2^40 fails it even though rounding still works."""
    tb = table43
    k, who, d, _ = tb._partials(0, "show", prefer=None)[0]
    s_T = tb.players[who].pieces[k][0]
    assert tb.native.audit_partial(tb.cts[0], d, s_T)
    assert not tb.native.audit_partial(tb.cts[0], bump(d, 7, 2 ** 40), s_T)


# ---------------------------------------------------- cheaters during play

def test_disqualified_cheater_game_is_still_valid():
    tb = make_table(4, 3, player_cls={2: Liar})
    tb.deal(0, 1)
    tb.end()
    r = verify(tb)
    assert r.ok, r.summary()
    assert [p for p, _ in r.cheaters] == [2]


def test_unjustified_disqualification_is_an_error(monkeypatch):
    from mixcards import load
    nat = load(4)
    real = nat.verify_key
    monkeypatch.setattr(nat, "verify_key",
                        lambda seed, b, ctx, proof, bits=0: False if b"|contrib|0|1|0" in ctx else real(seed, b, ctx, proof, bits))
    tb = make_table(3, 2)
    monkeypatch.undo()
    assert tb.disqualified == [1]
    r = verify(tb)
    assert not r.ok and any("without valid evidence" in m for _, m in r.errors)


def test_rejected_partial_is_evidence(table43):
    tb = table43

    class Forger(FakeShuffler):
        def partial(self, *a, **k):
            d, proof = super().partial(*a, **k)
            return bump(d, 3, 1 << 61), proof

    tb.players[0].__class__ = Forger
    with pytest.raises(CheatDetected):
        tb.deal_public(1)
    r = verify(tb)
    assert r.ok and [p for p, _ in r.cheaters] == [0], r.summary()


def test_false_show_claim_is_evidence():
    tb = make_table(3, 2)
    [v] = tb.deal(2, 1)
    tb.players[2].hand[0] = v + 1
    with pytest.raises(CheatDetected):
        tb.show(2, 0)
    r = verify(tb)
    assert r.ok and [p for p, _ in r.cheaters] == [2]


def test_wrong_holder_answering_is_an_error(table43):
    tb = table43
    real = tb.scheme.assignment
    tb.scheme.assignment = lambda active, prefer=None: {
        k: max(set(active) - tb.scheme.pieces[k]) for k in real(active, prefer)}
    tb.deal_public(1)
    r = verify(tb)
    assert not r.ok and any("responsible holders" in m for _, m in r.errors)


def test_skipping_a_card_is_an_error(table43):
    tb = table43
    tb.deal(0, 1)
    tb.zones["pile:deck"].append(tb.zones["pile:deck"].pop(0))   # the table quietly skips a card
    tb.deal(1, 1)
    r = verify(tb)
    assert not r.ok and any("not a deal of the top card" in m for _, m in r.errors)
