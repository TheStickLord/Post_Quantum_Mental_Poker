"""Shared helpers. Every shuffle in these tests is a real ilmx shuffle with a real proof,
so tests that need a shuffled deck take tens of seconds each; the rest avoid shuffling."""

import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mixcards import Table, Transcript, encode_card  # noqa: E402
from mixcards.native import Q  # noqa: E402
from mixcards.transcript import ZERO  # noqa: E402

DECK = 4  # smallest built deck: a real shuffle proof takes ~8 s to make and ~9 s to check
HALF = (Q - 1) // 2


def bump(poly: bytes, index: int, amount: int) -> bytes:
    """Add ``amount`` to one coefficient (mod q), e.g. to forge a partial decryption."""
    x = np.frombuffer(poly, dtype=np.int64).copy()
    x[index] = ((int(x[index]) + amount + HALF) % Q) - HALF
    return x.tobytes()


def make_table(n: int, deck: int = DECK, shuffle: bool = True, **kw) -> Table:
    """A set-up table; shuffled for real (with proofs) unless ``shuffle=False``."""
    tb = Table(players=n, deck_size=deck, **kw)
    tb.setup()
    if shuffle:
        tb.shuffle()
    return tb


def encrypt_deck(tb: Table) -> None:
    """Replace the (public) starting deck with real encryptions under the joint key, so
    decryption tests exercise every player's key without paying for a shuffle."""
    cts = [tb.native.encrypt(tb.pk, encode_card(v)) for v in tb.values]
    for nd in tb.nodes:                     # every player sees the same deck
        nd.state.cts = list(cts)


def copy_log(t: Transcript, tmp_path) -> Transcript:
    """An independent copy of a transcript (through the saved file format)."""
    path = tmp_path / "copy.mxt"
    t.save(path)
    return Transcript.load(path)


def rechain(t: Transcript):
    """What a forger would do after editing an event: recompute every hash."""
    prev = ZERO
    for ev in t.events:
        ev.prev = prev
        ev.hash = ev.digest()
        prev = ev.hash
