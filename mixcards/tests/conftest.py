import sys
from pathlib import Path

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mixcards import Table  # noqa: E402
from mixcards.native import Q  # noqa: E402
from mixcards.testing import FakeShuffler, fast_table, poly_add  # noqa: E402,F401

DECK = 4  # small deck keeps each real shuffle proof to ~8 s
HALF = (Q - 1) // 2


def bump(poly: bytes, index: int, amount: int) -> bytes:
    """Add ``amount`` to one coefficient (mod q)."""
    x = np.frombuffer(poly, dtype=np.int64).copy()
    x[index] = ((int(x[index]) + amount + HALF) % Q) - HALF
    return x.tobytes()


def make_table(n: int, t: int, deck: int = DECK, shuffle: bool = True, **kw) -> Table:
    """A set-up table with fast fake shuffles (see mixcards.testing)."""
    return fast_table(n, t, deck_size=deck, shuffle=shuffle, **kw)


def card_at(tb: Table, pos: int) -> int:
    """Card value at a starting-deck position after fake shuffles (each one reverses)."""
    vals = tb.values[::-1] if len(tb.shuffled_by) % 2 else tb.values
    return vals[pos]


@pytest.fixture
def table43():
    return make_table(4, 3)
