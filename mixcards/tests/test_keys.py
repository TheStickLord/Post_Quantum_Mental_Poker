"""Joint keys and n-of-n group decryption (fake shuffles, so these run in seconds)."""

import numpy as np
import pytest

from conftest import FakeShuffler, bump, card_at, make_table
from mixcards import BadCard, CheatDetected, Player, verify_transcript
from mixcards.native import Q


def verify(tb):
    return verify_transcript(tb.t_log, check_shuffles=False)


# ------------------------------------------------------------- correctness

@pytest.mark.parametrize("n", [2, 3, 4, 5])
def test_all_players_open_every_card(n):
    tb = make_table(n)
    for pos in range(tb.deck_size):
        assert tb._open(pos, tb._partials(pos, "reveal")) == card_at(tb, pos)


@pytest.mark.parametrize("n", [2, 3, 4])
def test_any_player_missing_means_no_card(n):
    """Without even one player's partial decryption, the card stays hidden."""
    tb = make_table(n)
    parts = tb._partials(0, "reveal")
    for missing in range(n):
        with pytest.raises(BadCard):
            tb._open(0, [x for x in parts if x[0] != missing])


def test_keys_are_short_and_consistent(table3):
    tb = table3
    for p in tb.players:
        b, s, e = p.key
        assert b == tb.keys[p.idx]
        assert np.abs(np.frombuffer(s, dtype=np.int64)).max() <= 1      # ternary
        assert tb.native.check_key(tb.seed_a, b, s, e, 0)
    assert tb.pk == tb.native.combine_pk(tb.seed_a, tb.keys)


def test_noise_far_below_limit(table3):
    tb = table3
    parts = tb._partials(0, "reveal")
    _, noise = tb.native.combine(tb.cts[0], [d for _, d, _ in parts])
    assert noise < 2 ** 40 < Q // 4


def test_transcript_chain(table3):
    tb = table3
    tb.draw(0)
    assert tb.t_log.check_chain()
    tb.t_log.events[2].data["commit"] = "0" * 64
    assert not tb.t_log.check_chain()


# ------------------------------------------------------------------ cheating

class Forger(FakeShuffler):
    """Shifts its partial decryption by q/2 in one slot, which would flip a card bit."""

    def partial(self, *a, **k):
        d, proof = super().partial(*a, **k)
        return bump(d, 5, Q // 2), proof


def test_forged_partial_in_reveal_is_caught():
    tb = make_table(3, player_cls={2: Forger})
    with pytest.raises(CheatDetected) as ei:
        tb.reveal()
    assert ei.value.player == 2
    r = verify(tb)
    assert r.ok and [p for p, _ in r.cheaters] == [2], r.summary()


def test_forged_partial_in_draw_is_caught():
    tb = make_table(3, player_cls={1: Forger})
    with pytest.raises(CheatDetected) as ei:
        tb.draw(0)
    assert ei.value.player == 1


def test_partial_replayed_at_another_position_is_caught(table3):
    tb = table3
    honest = Player.partial
    cache = []

    def replay(self, seed_a, ct, ctx):
        if not cache:
            cache.append(honest(self, seed_a, ct, ctx))
        return cache[0]

    tb.players[1].partial = replay.__get__(tb.players[1])
    tb.reveal()                  # position 0: fine, fills the cache
    with pytest.raises(CheatDetected) as ei:
        tb.reveal()              # position 1: replayed partial rejected
    assert ei.value.player == 1


def test_lying_about_a_revealed_card(table3):
    tb = table3
    [c] = tb.draw(0)
    tb.players[0].hand[c] += 1
    with pytest.raises(CheatDetected) as ei:
        tb.reveal(c)
    assert ei.value.player == 0
    r = verify(tb)
    assert r.ok and [p for p, _ in r.cheaters] == [0]


class KeyThief(FakeShuffler):
    """Publishes someone else's key with its own proof."""

    def keygen(self, seed_a, ctx):
        b, proof = super().keygen(seed_a, ctx)
        other, _, _ = self.native.keygen_contrib(seed_a)
        return other, proof


def test_bad_key_proof_stops_setup():
    with pytest.raises(CheatDetected) as ei:
        make_table(3, player_cls={1: KeyThief})
    assert ei.value.player == 1


class KeyLiar(FakeShuffler):
    """Publishes a valid key but later decrypts with a different secret."""

    def partial(self, seed_a, ct, ctx):
        b, _, _ = self.key
        _, s, e = self.native.keygen_contrib(seed_a)
        return self.native.partial_decrypt(seed_a, b, s, e, ct, ctx, 0)


def test_decrypting_with_a_different_secret_is_caught():
    tb = make_table(3, player_cls={0: KeyLiar})
    with pytest.raises(CheatDetected) as ei:
        tb.reveal()
    assert ei.value.player == 0
