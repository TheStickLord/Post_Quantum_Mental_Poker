"""Joint keys and n-of-n group decryption. No shuffles here, so these run in seconds:
cards are real encryptions under the joint key (see conftest.encrypt_deck)."""

import numpy as np
import pytest

from conftest import bump, encrypt_deck, make_table
from mixcards import BadCard, CheatDetected, Player, RuleError, Table, verify_transcript
from mixcards.native import Q


@pytest.fixture
def table3():
    tb = make_table(3, shuffle=False)
    encrypt_deck(tb)
    return tb


# ------------------------------------------------------------- correctness

@pytest.mark.parametrize("n", [2, 3, 4])
def test_all_players_open_every_card(n):
    tb = make_table(n, shuffle=False)
    encrypt_deck(tb)
    for pos, value in enumerate(tb.values):
        assert tb._open(pos, tb._partials(pos, "reveal")) == value


@pytest.mark.parametrize("n", [2, 3, 4])
def test_any_player_missing_means_no_card(n):
    """Without even one player's partial decryption, the card stays hidden."""
    tb = make_table(n, shuffle=False)
    encrypt_deck(tb)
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


def test_exact_audit_catches_what_relaxed_proof_bounds_allow(table3):
    """The audit is exact: a partial off by 2^40 fails it even though rounding still works."""
    tb = table3
    who, d, _ = tb._partials(0, "reveal")[0]
    s = tb.players[who].key[1]
    assert tb.native.audit_partial(tb.cts[0], d, s)
    assert not tb.native.audit_partial(tb.cts[0], bump(d, 7, 2 ** 40), s)


def test_transcript_chain(table3):
    tb = table3
    assert tb.t_log.check_chain()
    tb.t_log.events[2].data["commit"] = "0" * 64
    assert not tb.t_log.check_chain()


def test_nothing_before_shuffle(table3):
    with pytest.raises(RuleError):
        table3.draw(0)
    with pytest.raises(RuleError):
        table3.reveal()


# ------------------------------------------------------------------ cheating

class Forger(Player):
    """Shifts its partial decryption by q/2 in one slot, which would flip a card bit."""

    def partial(self, *a, **k):
        d, proof = super().partial(*a, **k)
        return bump(d, 5, Q // 2), proof


@pytest.mark.parametrize("purpose", ["draw", "reveal"])
def test_forged_partial_is_caught(purpose):
    tb = make_table(3, shuffle=False, player_cls={2: Forger})
    encrypt_deck(tb)
    with pytest.raises(CheatDetected) as ei:
        tb._partials(0, purpose)
    assert ei.value.player == 2
    assert tb.t_log.events[-1].kind == "partial_rejected"        # evidence is logged


def test_partial_replayed_at_another_position_is_caught(table3):
    tb = table3
    honest = Player.partial
    cache = []

    def replay(self, seed_a, ct, ctx):
        if not cache:
            cache.append(honest(self, seed_a, ct, ctx))
        return cache[0]

    tb.players[1].partial = replay.__get__(tb.players[1])
    tb._partials(0, "reveal")              # position 0: fine, fills the cache
    with pytest.raises(CheatDetected) as ei:
        tb._partials(1, "reveal")          # position 1: replayed partial rejected
    assert ei.value.player == 1


class KeyLiar(Player):
    """Publishes a valid key but decrypts with a different secret."""

    def partial(self, seed_a, ct, ctx):
        b, _, _ = self.key
        _, s, e = self.native.keygen_contrib(seed_a)
        return self.native.partial_decrypt(seed_a, b, s, e, ct, ctx, 0)


def test_decrypting_with_a_different_secret_is_caught():
    tb = make_table(3, shuffle=False, player_cls={0: KeyLiar})
    encrypt_deck(tb)
    with pytest.raises(CheatDetected) as ei:
        tb._partials(0, "reveal")
    assert ei.value.player == 0


class KeyThief(Player):
    """Publishes someone else's key with its own proof."""

    def keygen(self, seed_a, ctx):
        b, proof = super().keygen(seed_a, ctx)
        other, _, _ = self.native.keygen_contrib(seed_a)
        return other, proof


def test_bad_key_proof_stops_setup_with_evidence():
    tb = Table(players=3, deck_size=4, player_cls={1: KeyThief})
    with pytest.raises(CheatDetected) as ei:
        tb.setup()
    assert ei.value.player == 1
    r = verify_transcript(tb.t_log)
    assert r.ok and [p for p, _ in r.cheaters] == [1], r.summary()
