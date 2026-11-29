"""Full games with real ilmx shuffle proofs. Slow: each shuffle is ~8 s prove + ~9 s verify."""

import pytest

from mixcards import CheatDetected, Player, Table, verify_transcript

pytestmark = pytest.mark.slow


def test_full_game():
    tb = Table(players=3, threshold=2, deck_size=4)
    tb.setup()
    tb.shuffle()
    assert tb.shuffled_by == [0, 1, 2]
    [a] = tb.draw(0)
    [b] = tb.draw(1)
    c = tb.reveal()
    va, vb = tb.reveal(a), tb.reveal(b)
    d = tb.reveal()
    assert sorted([va, vb, c, d]) == sorted(tb.values)   # a permutation of the deck
    tb.end()
    r = verify_transcript(tb.t_log)                       # rechecks all 3 shuffle proofs
    assert r.ok and not r.warnings, r.summary()
    assert r.checked["shuffle proof"] == 3


def test_cheating_shuffle_is_caught():
    class DuplicateCard(Player):
        def shuffle(self, pk, deck, ctx):
            out, proof = super().shuffle(pk, deck, ctx)
            ct = len(out) // 4
            return out[:ct] * 2 + out[2 * ct:], proof   # card 0 twice, card 1 gone

    tb = Table(players=2, threshold=2, deck_size=4, player_cls={1: DuplicateCard})
    tb.setup()
    with pytest.raises(CheatDetected) as ei:
        tb.shuffle()
    assert ei.value.player == 1
    r = verify_transcript(tb.t_log)
    assert r.ok and [p for p, _ in r.cheaters] == [1], r.summary()
