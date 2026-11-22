"""Key generation and t-of-n group decryption (no shuffle, so these run in seconds)."""

from itertools import combinations

import pytest

from conftest import FakeShuffler, bump, card_at, make_table
from mixcards import BadCard, CheatDetected, NotEnoughPlayers, Player, Table, encode_card
from mixcards.native import Q


# ------------------------------------------------------------- correctness

@pytest.mark.parametrize("n,t", [(2, 2), (3, 2), (4, 3), (4, 4), (3, 1), (5, 3)])
def test_every_t_subset_opens_every_card(n, t):
    tb = make_table(n, t)
    for group in combinations(range(n), t):
        tb.active = set(group)
        for pos in range(tb.deck_size):
            ds = tb._partials(pos, "show", prefer=None)
            assert tb._open(pos, ds) == card_at(tb, pos)


@pytest.mark.parametrize("n,t", [(3, 2), (4, 3), (4, 4), (5, 3)])
def test_t_minus_1_players_cannot_open(n, t):
    """A coalition of t-1 is missing one piece; without its partial the card stays hidden."""
    tb = make_table(n, t)
    for group in combinations(range(n), t - 1):
        tb.active = set(group)
        with pytest.raises(NotEnoughPlayers):
            tb._partials(0, "show", prefer=None)
        # Do the best the coalition can: use every piece it holds.
        ct = tb.cts[0]
        ds = []
        for k in range(len(tb.scheme)):
            holders = [p for p in group if p in tb.scheme.holders(k)]
            if holders:
                d, _ = tb.players[holders[0]].partial(k, tb.piece_keys[k], tb.seed_a, ct, b"x")
                ds.append(d)
        assert len(ds) == len(tb.scheme) - 1
        with pytest.raises(BadCard):
            tb._open(0, [(None, None, d, None) for d in ds])


def test_private_deal_dropout_and_show(table43):
    tb = table43
    hand = tb.deal(1, 2)
    assert hand == [card_at(tb, 0), card_at(tb, 1)]
    assert tb.players[1].hand == {0: hand[0], 1: hand[1]}
    assert all(not p.hand for p in tb.players if p.idx != 1)
    tb.leave(3)                      # 3 of 4 remain, threshold 3: still playable
    assert tb.show(1, 0) == hand[0]
    assert tb.deal_public(1) == [card_at(tb, 2)]
    with pytest.raises(NotEnoughPlayers):
        tb.leave(2)                  # 2 < 3: no more cards can be opened
    with pytest.raises(NotEnoughPlayers):
        tb.deal_public(1)


def test_departed_player_is_never_asked(table43):
    tb = table43
    tb.leave(0)

    class Gone(Exception):
        pass

    def refuse(*a, **k):
        raise Gone

    tb.players[0].partial = refuse
    tb.deal(2, 1)
    tb.show(2, 0)


def test_pieces_are_short_and_keys_consistent(table43):
    import numpy as np
    tb = table43
    for p in tb.players:
        assert sorted(p.pieces) == tb.scheme.held_by(p.idx)
        for k, (s, e) in p.pieces.items():
            assert np.abs(np.frombuffer(s, dtype=np.int64)).max() <= tb.n
            assert tb.native.check_key(tb.seed_a, tb.piece_keys[k], s, e, tb.bits)


def test_noise_far_below_limit(table43):
    tb = table43
    parts = tb._partials(0, "show", prefer=None)
    _, noise = tb.native.combine(tb.cts[0], [p[2] for p in parts])
    assert noise < 2 ** 40 < Q // 4


def test_transcript_chain(table43):
    tb = table43
    tb.deal(0, 1)
    assert tb.t_log.check_chain()
    tb.t_log.events[2].data["commit"] = "0" * 64
    assert not tb.t_log.check_chain()


# ------------------------------------------------------------------ cheating

def test_forged_partial_is_caught(table43):
    """Shifting a partial by q/2 in one slot would flip a plaintext bit; the proof catches it."""
    tb = table43

    class Forger(Player):
        def partial(self, *a, **k):
            d, proof = super().partial(*a, **k)
            return bump(d, 5, Q // 2), proof

    tb.players[2].__class__ = Forger
    with pytest.raises(CheatDetected) as ei:
        tb.deal_public(1)
    assert ei.value.player == 2


def test_partial_replayed_at_another_position_is_caught(table43):
    tb = table43
    honest = Player.partial
    cache = {}

    def replay(self, k, b, seed_a, ct, ctx):
        if k not in cache:
            cache[k] = honest(self, k, b, seed_a, ct, ctx)
        return cache[k]

    tb.players[1].partial = replay.__get__(tb.players[1])
    tb.deal_public(1)            # position 0: fine, fills the cache
    with pytest.raises(CheatDetected) as ei:
        tb.deal_public(1)        # position 1: replayed partials rejected
    assert ei.value.player == 1


def test_private_deal_cheat_caught_by_recipient(table43):
    tb = table43

    class Forger(Player):
        def partial(self, *a, **k):
            d, proof = super().partial(*a, **k)
            return bump(d, 0, 12345), proof

    # Pick a player who actually answers for some piece when dealing to player 0.
    culprit = max(w for w in tb.scheme.assignment(tb.active, prefer=0).values() if w != 0)
    tb.players[culprit].__class__ = Forger
    with pytest.raises(CheatDetected) as ei:
        tb.deal(0, 1)
    assert ei.value.player == culprit


def test_lying_about_a_shown_card(table43):
    tb = table43
    [v] = tb.deal(0, 1)
    tb.players[0].hand[0] = v + 1
    with pytest.raises(CheatDetected):
        tb.show(0, 0)


def test_showing_someone_elses_card(table43):
    tb = table43
    tb.deal(0, 1)
    with pytest.raises(CheatDetected):
        tb.show(1, 0)


class GarbledCourier(FakeShuffler):
    """Sends a wrong value privately but answers the complaint honestly."""

    def deliver(self, k, to):
        s, e = super().deliver(k, to)
        return (e, s) if k == 0 and to != self.idx else (s, e)


class Liar(FakeShuffler):
    """Publishes one key but holds a different secret for piece 0."""

    def contribute(self, seed_a, ctx_for):
        out = super().contribute(seed_a, ctx_for)
        b, s, e = self.native.keygen_contrib(seed_a)       # fresh secret, not matching out[0]
        self.contribs[0] = (out[0][0], s, e)
        return out


def test_complaint_resolved_by_public_answer():
    tb = make_table(4, 3, player_cls={1: GarbledCourier})
    complaints = [e for e in tb.t_log.events if e.kind == "complaint"]
    garbled_to = [h for h in tb.scheme.holders(0) if h != 1]
    assert sorted(e.player for e in complaints) == garbled_to
    assert all(e.data == {"attempt": 0, "dealer": 1, "piece": 0} for e in complaints)
    assert sum(e.kind == "complaint_answer" for e in tb.t_log.events) == len(garbled_to)
    assert tb.disqualified == []
    assert tb.deal_public(1) == [card_at(tb, 0)]


def test_inconsistent_contribution_disqualifies_and_restarts():
    tb = make_table(4, 3, player_cls={2: Liar})
    assert tb.disqualified == [2] and tb.members == [0, 1, 3]
    assert [e.data["attempt"] for e in tb.t_log.events if e.kind == "dkg_start"] == [0, 1]
    assert 2 not in tb.shuffled_by
    assert tb.deal(3, 1) == [card_at(tb, 0)]
    assert tb.players[2].hand == {}


def test_key_proof_for_a_different_key_disqualifies():
    class Thief(FakeShuffler):
        def contribute(self, seed_a, ctx_for):
            out = super().contribute(seed_a, ctx_for)
            out[0] = (out[1][0], out[0][1])   # key of piece 1, proof of piece 0
            return out

    tb = make_table(3, 2, player_cls={0: Thief})
    assert tb.disqualified == [0] and tb.members == [1, 2]
    assert tb.deal_public(1) == [card_at(tb, 0)]


def test_too_many_disqualifications():
    with pytest.raises(NotEnoughPlayers):
        make_table(3, 3, player_cls={1: Liar})
