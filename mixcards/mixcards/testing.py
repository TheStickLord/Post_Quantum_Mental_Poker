"""Fast, INSECURE mode for tests and for prototyping game logic.

A real ilmx shuffle proof takes ~17 s per player for an 8-card deck. ``fast_table``
replaces it with ``FakeShuffler``: each player re-randomizes the pile (adds a fresh
encryption of zero to every card) and reverses it, with no proof, and the table
skips shuffle verification. Everything else is real: key generation, every partial
decryption and its proof, private and public reveals, and the transcript.

The order is predictable (each fake shuffle reverses the pile), so this offers no card
privacy at all. Verify such games with ``verify_transcript(t, check_shuffles=False)``.
"""

from __future__ import annotations

import numpy as np

from .native import MSG_BYTES, Q
from .table import Player, Table

_HALF = (Q - 1) // 2


def poly_add(a: bytes, b: bytes) -> bytes:
    """Coefficient-wise a + b mod q in canonical range (works in either domain)."""
    x = np.frombuffer(a, dtype=np.int64) + np.frombuffer(b, dtype=np.int64)  # |x| < q < 2^63
    x = np.where(x > _HALF, x - Q, x)
    x = np.where(x < -_HALF, x + Q, x)
    return x.astype(np.int64).tobytes()


class FakeShuffler(Player):
    """Re-randomizes and reverses the pile, with no proof. INSECURE: tests/demos only."""

    def shuffle(self, pk, deck, ctx):
        ct = self.native.sizes.ct
        cts = [deck[j * ct:(j + 1) * ct] for j in range(len(deck) // ct)]
        zero = bytes(MSG_BYTES)
        return b"".join(poly_add(c, self.native.encrypt(pk, zero)) for c in reversed(cts)), b"fake"


def fast_table(players: int, threshold: int | None = None, deck_size: int = 8, shuffle: bool = True,
               player_cls=None, **kw) -> Table:
    """A set-up table using FakeShuffler. ``player_cls`` may map seats to FakeShuffler
    subclasses (e.g. to simulate a cheater)."""
    if isinstance(player_cls, dict):
        cls = {i: player_cls.get(i, FakeShuffler) for i in range(players)}
    else:
        cls = player_cls or FakeShuffler
    tb = Table(players=players, threshold=threshold, deck_size=deck_size, player_cls=cls,
               verify_shuffles=False, **kw)
    tb.setup()
    if shuffle:
        tb.shuffle_all()
    return tb
