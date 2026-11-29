"""A card table run in one process: joint key generation, then three card primitives.

Every player is simulated here, so "broadcast" means appending to the transcript and
"private delivery" means a direct method call. Proof checks are deterministic, so the
table verifies each public proof once on behalf of all players. Everything public goes
into the transcript, so ``verifier.verify_transcript`` can recheck the game alone.

Keys (n-of-n)
-------------
Each player i has their own short secret key s_i and publishes b_i = a*s_i + e_i with a
proof that s_i, e_i are short (so nobody can pick a key that cancels the others'). The
joint public key is B = sum_i b_i. Opening a card needs a partial decryption from
*every* player, so no group smaller than the whole table can read a card.

Primitives (each proof is checked as it happens and logged for the verifier):

    shuffle()              every player in turn re-encrypts and permutes the deck, with an
                           ilmx shuffle proof. Once per game, before any card is drawn.
    draw(p, count=1)       move the top card(s) of the deck into player p's hand. Every
                           player sends p a partial decryption with a proof; nobody else
                           learns the value.
    reveal(card=None)      open a card for everyone and put it face up on the table: a card
                           from a player's hand (their knowledge of it is checked), or, with
                           no argument, the top card of the deck.

Cards and zones
---------------
Every card is a ciphertext with a fixed id (an int) and sits in exactly one zone:

    "deck"        the shuffled, face-down deck, top first
    "hand:<i>"    player i's hand (only player i knows the values)
    "table"       revealed cards, face up, in the order they were revealed

``setup()`` creates the keys and the deck. ``end()`` publishes what everyone drew and
their secret keys, so ``verify_transcript`` can audit the whole game exactly. Any
cheating (a bad key proof, shuffle proof or partial decryption, or a false claim about a
card) logs the evidence and raises ``CheatDetected``; the game stops there.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field

from .cards import BadCard, decode_card, encode_card
from .native import Native, load
from .transcript import Transcript, h

MAX_VALUE = 0xFF00           # card values must be in [0, MAX_VALUE)


class CheatDetected(Exception):
    def __init__(self, player: int, reason: str):
        super().__init__(f"player {player}: {reason}")
        self.player, self.reason = player, reason


class RuleError(Exception):
    """A request that breaks the table's rules (not cheating, nothing was logged)."""


def game_ctx(game_id: str, *parts) -> bytes:
    """Context string every proof is bound to. Shared with the verifier."""
    return ("mixcards|" + game_id + "|" + "|".join(map(str, parts))).encode()


def derive_seed_a(game_id: str, reveals: list[bytes], size: int) -> bytes:
    sh = hashlib.shake_256(b"mixcards-seed|" + game_id.encode())
    for r in reveals:
        sh.update(r)
    return sh.digest(size)


# ---------------------------------------------------------------------- player

@dataclass
class Player:
    """One participant. Subclass and override methods to simulate cheating."""

    idx: int
    native: Native
    key: tuple[bytes, bytes, bytes] = (b"", b"", b"")           # (b, s, e): public b, secret s, e
    hand: dict[int, int] = field(default_factory=dict)       # card id -> value, cards in my hand
    seen: list[tuple[int, int, int]] = field(default_factory=list)      # (event seq, card, value)
    private_parts: dict[int, list] = field(default_factory=dict)        # event seq -> partials

    def seed_commit(self) -> str:
        self._r = os.urandom(64)
        return h(self._r)

    def seed_reveal(self) -> bytes:
        return self._r

    def keygen(self, seed_a: bytes, ctx: bytes) -> tuple[bytes, bytes]:
        """Make my key pair. Returns (public b, proof that its secret is short)."""
        self.key = self.native.keygen_contrib(seed_a)
        b, s, e = self.key
        return b, self.native.prove_key(seed_a, b, s, e, ctx)

    def shuffle(self, pk: bytes, deck: bytes, ctx: bytes) -> tuple[bytes, bytes]:
        out, proof, _perm = self.native.shuffle_prove(pk, deck, ctx)
        return out, proof

    def partial(self, seed_a: bytes, ct: bytes, ctx: bytes) -> tuple[bytes, bytes]:
        """My partial decryption of ``ct`` and its proof."""
        b, s, e = self.key
        return self.native.partial_decrypt(seed_a, b, s, e, ct, ctx, 0)


# ----------------------------------------------------------------------- table

class Table:
    def __init__(self, players: int, deck_size: int = 8, values: list[int] | None = None,
                 player_cls=None, verify_shuffles: bool = True):
        # verify_shuffles=False is for fast tests and demos only (see mixcards.testing); it is insecure.
        if players < 2:
            raise ValueError("need at least 2 players")
        self.verify_shuffles = verify_shuffles
        self.n = players
        self.native = load(deck_size)
        self.deck_size = deck_size
        self.values = list(range(deck_size)) if values is None else list(values)
        if len(self.values) != deck_size or len(set(self.values)) != deck_size:
            raise ValueError("need deck_size distinct card values")
        if any(not 0 <= v < MAX_VALUE for v in self.values):
            raise ValueError(f"card values must be in [0, {MAX_VALUE})")
        cls = player_cls or {}
        self.players = [(cls.get(i, Player) if isinstance(cls, dict) else cls)(i, self.native)
                        for i in range(players)]
        self.game_id = os.urandom(16).hex()
        self.t_log = Transcript()
        self.seed_a = b""
        self.keys: list[bytes] = []                # player -> public key b_i
        self.pk = b""                              # joint public key
        # cards
        self.cts: list[bytes] = []                 # card id -> current ciphertext
        self.zones: dict[str, list[int]] = {}      # zone -> card ids (deck: top first)
        self.zone_of: dict[int, str] = {}          # card id -> zone
        self.face: dict[int, int] = {}             # card id -> value, for revealed cards
        self.shuffled_by: list[int] = []           # players who shuffled the deck, in order
        self.ended = False

    # --------------------------------------------------------------- state
    @property
    def deck(self) -> list[int]:
        """Card ids left in the deck, top first (copy)."""
        return list(self.zones.get("deck", []))

    @property
    def table(self) -> list[int]:
        """Revealed card ids, in the order they were revealed (copy). Values: ``face``."""
        return list(self.zones.get("table", []))

    def hand(self, player: int) -> list[int]:
        """Card ids in a player's hand (copy). Values: ``players[player].hand``."""
        return list(self.zones.get(f"hand:{player}", []))

    # ------------------------------------------------------------- helpers
    def ctx(self, *parts) -> bytes:
        return game_ctx(self.game_id, *parts)

    def _move(self, card: int, to: str):
        self.zones[self.zone_of[card]].remove(card)
        self.zones.setdefault(to, []).append(card)
        self.zone_of[card] = to

    def _reject(self, player: int, reason: str, kind: str, **evidence):
        """Log public evidence of cheating, then stop."""
        self.t_log.add(kind, player, reason=reason, **evidence)
        raise CheatDetected(player, reason)

    def _ready(self):
        if self.ended:
            raise RuleError("game is over")
        if not self.cts:
            raise RuleError("call setup() first")

    def _shuffled(self):
        self._ready()
        if not self.shuffled_by:
            raise RuleError("the deck has not been shuffled yet; call shuffle() first")

    # ---------------------------------------------------------------- setup
    def setup(self):
        """Agree on the public ring element, make everyone's keys, and lay out the deck."""
        log = self.t_log
        log.add("game", None, game_id=self.game_id, seats=self.n, deck=self.deck_size, values=self.values)

        # 1. shared randomness for the public ring element a (commit, then reveal)
        commits = [p.seed_commit() for p in self.players]
        for i, c in enumerate(commits):
            log.add("seed_commit", i, commit=c)
        reveals = []
        for p in self.players:
            r = p.seed_reveal()
            log.add("seed_reveal", p.idx, r=r.hex())
            if h(r) != commits[p.idx]:
                raise CheatDetected(p.idx, "seed reveal does not match commitment")
            reveals.append(r)
        self.seed_a = derive_seed_a(self.game_id, reveals, self.native.sizes.seed)

        # 2. every player's key, with a proof that its secret is short
        for p in self.players:
            ctx = self.ctx("key", p.idx)
            b, proof = p.keygen(self.seed_a, ctx)
            if not self.native.verify_key(self.seed_a, b, ctx, proof, 0):
                self._reject(p.idx, "bad key proof", "key_rejected", b=log.put(b), proof=log.put(proof))
            log.add("key", p.idx, b=log.put(b), proof=log.put(proof))
            self.keys.append(b)
        self.pk = self.native.combine_pk(self.seed_a, self.keys)
        log.add("joint_key", None, pk=log.put(self.pk))

        # 3. publicly recomputable starting deck (0, encode(card)), cards 0..deck_size-1
        self.cts = [self.native.encode_trivial(encode_card(v)) for v in self.values]
        self.zones = {"deck": list(range(self.deck_size))}
        self.zone_of = {c: "deck" for c in range(self.deck_size)}
        log.add("deck", None, deck=log.put(b"".join(self.cts)))

    # ------------------------------------------------------------ decryption
    def _partials(self, card: int, purpose: str) -> list[tuple]:
        """One verified partial decryption from every player: [(who, d, proof)].
        Proofs are bound to the event number at which the draw/reveal is logged."""
        seq = len(self.t_log.events)
        ct = self.cts[card]
        out = []
        for p in self.players:
            ctx = self.ctx(purpose, seq, card, p.idx)
            d, proof = p.partial(self.seed_a, ct, ctx)
            if not self.native.verify_partial(self.seed_a, self.keys[p.idx], ct, d, ctx, proof, 0):
                self._reject(p.idx, f"bad partial decryption on card {card}", "partial_rejected",
                             purpose=purpose, pos=card, d=self.t_log.put(d), proof=self.t_log.put(proof))
            out.append((p.idx, d, proof))
        return out

    def _open(self, card: int, partials: list[tuple]) -> int:
        msg, noise = self.native.combine(self.cts[card], [d for _, d, _ in partials])
        try:
            return decode_card(msg)
        except BadCard:
            raise BadCard(f"card {card} did not decrypt (noise {noise})") from None

    # ------------------------------------------------------------ primitives
    def shuffle(self):
        """Every player, in seat order, re-encrypts and permutes the whole deck and proves
        it with an ilmx shuffle proof. Once per game, before the first draw or reveal.
        Nobody knows the final order unless *every* player colludes."""
        self._ready()
        if self.shuffled_by:
            raise RuleError("the deck has already been shuffled")
        log, ids = self.t_log, self.zones["deck"]
        for p in self.players:
            ctx = self.ctx("shuffle", p.idx)
            deck_in = b"".join(self.cts[c] for c in ids)
            out, proof = p.shuffle(self.pk, deck_in, ctx)
            if self.verify_shuffles and not self.native.shuffle_verify(self.pk, deck_in, out, ctx, proof):
                self._reject(p.idx, "shuffle proof rejected", "shuffle_rejected",
                             deck=log.put(out), proof=log.put(proof))
            ct = self.native.sizes.ct
            for j, c in enumerate(ids):
                self.cts[c] = out[j * ct:(j + 1) * ct]
            self.shuffled_by.append(p.idx)
            log.add("shuffle", p.idx, deck=log.put(out), proof=log.put(proof))

    def draw(self, player: int, count: int = 1) -> list[int]:
        """Move the top ``count`` cards of the deck into ``player``'s hand. Only that player
        learns the values (in ``players[player].hand``). Returns the card ids."""
        self._shuffled()
        if not 0 <= player < self.n:
            raise RuleError(f"no player {player}")
        if count > len(self.zones["deck"]):
            raise RuleError(f"only {len(self.zones['deck'])} cards left in the deck")
        p = self.players[player]
        ids = []
        for _ in range(count):
            card = self.zones["deck"][0]
            seq = len(self.t_log.events)
            parts = self._partials(card, "draw")
            value = self._open(card, parts)
            p.seen.append((seq, card, value))
            p.private_parts[seq] = parts
            p.hand[card] = value
            # only hashes go public; the partials themselves are revealed at end()
            self.t_log.add("draw", player, pos=card, partials=[[w, h(d), h(pr)] for w, d, pr in parts])
            self._move(card, f"hand:{player}")
            ids.append(card)
        return ids

    def reveal(self, card: int | None = None) -> int:
        """Open a card for everyone and put it face up on the table. Returns its value.

        ``card=None`` reveals the top card of the deck. Otherwise ``card`` must be in a
        player's hand; that player's claimed value is checked against the decryption, and
        a false claim raises ``CheatDetected``."""
        self._shuffled()
        if card is None:
            if not self.zones["deck"]:
                raise RuleError("the deck is empty")
            card = self.zones["deck"][0]
        zone = self.zone_of.get(card)
        if zone is None:
            raise RuleError(f"no card {card}")
        if zone == "table":
            raise RuleError(f"card {card} is already revealed")
        if zone == "deck" and card != self.zones["deck"][0]:
            raise RuleError("only the top card of the deck can be revealed")
        owner = int(zone[5:]) if zone.startswith("hand:") else None
        claimed = self.players[owner].hand[card] if owner is not None else None

        parts = self._partials(card, "reveal")
        value = self._open(card, parts)
        log = self.t_log
        log.add("reveal", owner, pos=card, value=value, claimed=claimed,
                partials=[[w, log.put(d), log.put(pr)] for w, d, pr in parts])
        self._move(card, "table")
        self.face[card] = value
        if owner is not None:
            self.players[owner].hand.pop(card, None)
            if claimed != value:
                raise CheatDetected(owner, f"claimed card {card} is {claimed}, but it is {value}")
        return value

    # ------------------------------------------------------------------ end
    def end(self):
        """Publish what each player drew and their secret keys, so anyone can audit the
        game exactly. No more moves are allowed afterwards."""
        log = self.t_log
        for p in self.players:
            for parts in p.private_parts.values():
                for _, d, pr in parts:
                    log.put(d), log.put(pr)
            log.add("reveal_seen", p.idx, seen=[[seq, value] for seq, _, value in p.seen])
        for p in self.players:
            _, s, e = p.key
            log.add("reveal_secret", p.idx, s=log.put(s), e=log.put(e))
        log.add("end", None)
        self.ended = True
