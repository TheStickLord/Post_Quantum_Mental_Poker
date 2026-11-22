"""Access structure of the replicated sharing scheme (pure Python, instant)."""

from itertools import combinations
from math import comb

import pytest

from mixcards import NotEnoughPlayers, ReplicatedScheme

CASES = [(n, t) for n in range(1, 8) for t in range(1, n + 1)]


@pytest.mark.parametrize("n,t", CASES)
def test_piece_count(n, t):
    assert len(ReplicatedScheme(n, t)) == comb(n, t - 1)


@pytest.mark.parametrize("n,t", CASES)
def test_any_t_players_hold_every_piece(n, t):
    sc = ReplicatedScheme(n, t)
    for group in combinations(range(n), t):
        assert sc.covers(group)


@pytest.mark.parametrize("n,t", [c for c in CASES if c[1] > 1])
def test_any_t_minus_1_players_miss_exactly_one_piece(n, t):
    sc = ReplicatedScheme(n, t)
    for group in combinations(range(n), t - 1):
        missing = [k for k in range(len(sc)) if not set(sc.holders(k)) & set(group)]
        assert missing == [sc.pieces.index(frozenset(group))]


@pytest.mark.parametrize("n,t", CASES)
def test_assignment_uses_active_holders_only(n, t):
    sc = ReplicatedScheme(n, t)
    for active in combinations(range(n), t):
        for k, who in sc.assignment(active).items():
            assert who in active and who in sc.holders(k)


def test_assignment_prefers_recipient():
    sc = ReplicatedScheme(5, 3)
    assign = sc.assignment(range(5), prefer=4)
    for k, who in assign.items():
        assert who == 4 if 4 in sc.holders(k) else who != 4


def test_too_few_active_players():
    with pytest.raises(NotEnoughPlayers):
        ReplicatedScheme(5, 3).assignment([0, 1])


def test_n_of_n_is_additive_sharing():
    sc = ReplicatedScheme(4, 4)
    assert sorted(len(sc.holders(k)) for k in range(len(sc))) == [1, 1, 1, 1]


def test_bad_parameters():
    for n, t in [(3, 0), (3, 4), (0, 0)]:
        with pytest.raises(ValueError):
            ReplicatedScheme(n, t)
