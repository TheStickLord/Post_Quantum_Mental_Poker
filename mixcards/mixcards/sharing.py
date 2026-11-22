"""Replicated (t-of-n) secret sharing with short pieces.

For every set T of t-1 members there is one piece s_T, held by every member *not*
in T. The joint secret is S = sum_T s_T.

* Any t members hold every piece: a t-set cannot fit inside a (t-1)-set T, so at
  least one of them is outside T.
* Any t-1 members form some T and are missing exactly s_T.

t = n gives n pieces, each held by one member (plain n-of-n additive sharing).
t = 1 gives one piece held by everyone.

Members are seat ids. They are 0..n-1 unless some seats were disqualified during
key generation, in which case the scheme is rebuilt over the remaining seats.
"""

from __future__ import annotations

from itertools import combinations
from math import comb


class NotEnoughPlayers(Exception):
    """Fewer than t players are active, so a card cannot be opened."""


class ReplicatedScheme:
    def __init__(self, members, t: int):
        self.members: list[int] = list(range(members)) if isinstance(members, int) else sorted(set(members))
        self.n, self.t = len(self.members), t
        if not 1 <= t <= self.n:
            raise ValueError(f"need 1 <= t <= n, got t={t}, n={self.n}")
        # Pieces are indexed 0..P-1 in lexicographic order of T.
        self.pieces: list[frozenset[int]] = [frozenset(c) for c in combinations(self.members, t - 1)]
        assert len(self.pieces) == comb(self.n, t - 1)

    def __len__(self) -> int:
        return len(self.pieces)

    def holders(self, piece: int) -> list[int]:
        T = self.pieces[piece]
        return [p for p in self.members if p not in T]

    def held_by(self, player: int) -> list[int]:
        if player not in self.members:
            return []
        return [k for k, T in enumerate(self.pieces) if player not in T]

    def assignment(self, active, prefer: int | None = None) -> dict[int, int]:
        """Which active member answers for each piece.

        Rule: ``prefer`` if it holds the piece and is active, otherwise the
        lowest-id active holder. Deterministic, so every player (and the
        verifier) agrees.
        """
        active = set(active) & set(self.members)
        if len(active) < self.t:
            raise NotEnoughPlayers(f"{len(active)} active players, threshold is {self.t}")
        out = {}
        for k, T in enumerate(self.pieces):
            if prefer is not None and prefer in active and prefer not in T:
                out[k] = prefer
                continue
            candidates = sorted(active - T)
            assert candidates, "t active members always cover every piece"
            out[k] = candidates[0]
        return out

    def covers(self, players) -> bool:
        """True if these players together hold every piece."""
        players = set(players)
        return all(players - T for T in self.pieces)

    def label(self, piece: int) -> str:
        return "T{" + ",".join(map(str, sorted(self.pieces[piece]))) + "}"
