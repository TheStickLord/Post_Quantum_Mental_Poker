"""A card table: the game API (setup, shuffle, draw, reveal, end) on top of player nodes.

Every player is a ``node.PlayerNode`` with its own secrets, transcript and game state.
``Table`` runs all of them in this process and carries their messages between them in
memory. The rules of each step (who sends what, to whom, in which order) live here,
and moving the messages lives in three small methods:

    _publish(seat, make)          seat builds a message; every player receives it
    _send_private(seat, to, make) seat builds a message; only ``to`` receives it
    _everyone(step)               every player does the same local step

A networked table (one local node, the others over TCP) only has to override those
three. Each player checks every message themselves, so nobody has to trust whoever
carries them.

Keys (n-of-n)
-------------
Each player i has their own short secret key s_i and publishes b_i = a*s_i + e_i with a
proof that s_i, e_i are short (so nobody can pick a key that cancels the others'). The
joint public key is B = sum_i b_i. Opening a card needs a partial decryption from
*every* player, so no group smaller than the whole table can read a card.

Primitives
----------
    shuffle()              every player in turn re-encrypts and permutes the deck, with an
                           ilmx shuffle proof. Once per game, before any card is drawn.
    draw(p, count=1)       move the top card(s) of the deck into player p's hand. Every
                           player sends p a partial decryption with a proof, privately;
                           nobody else learns the value.
    reveal(card=None)      open a card for everyone and put it face up on the table: a card
                           from a player's hand (their claim about it is checked), or, with
                           no argument, the top card of the deck.

Cards are ciphertexts with fixed ids (ints), each in one zone: "deck" (face down, top
first), "hand:<i>" (only player i knows the values) or "table" (revealed, face up).
``setup()`` creates the keys and the deck; ``end()`` publishes what everyone drew and
their secret keys, so ``verify_transcript`` can audit the whole game exactly. Any
cheating logs the evidence and raises ``CheatDetected``; the game stops there.
"""

from __future__ import annotations

import os

from .node import CheatDetected, Msg, Player, PlayerNode
from .state import MAX_VALUE, GameState, game_ctx  # noqa: F401  (re-exported)


class RuleError(Exception):
    """A request that breaks the table's rules (not cheating, nothing was sent)."""


class Table:
    def __init__(self, players: int, deck_size: int = 8, values: list[int] | None = None, player_cls=None):
        if players < 2:
            raise ValueError("need at least 2 players")
        self.n = players
        self.deck_size = deck_size
        self.values = list(range(deck_size)) if values is None else list(values)
        if len(self.values) != deck_size or len(set(self.values)) != deck_size:
            raise ValueError("need deck_size distinct card values")
        if any(not 0 <= v < MAX_VALUE for v in self.values):
            raise ValueError(f"card values must be in [0, {MAX_VALUE})")
        cls = player_cls or {}
        self.nodes = [PlayerNode(i, deck_size, (cls.get(i, Player) if isinstance(cls, dict) else cls))
                      for i in range(players)]
        self.native = self.nodes[0].native
        self.game_id = os.urandom(16).hex()

    # ------------------------------------------- moving messages (in memory)
    def _deliver(self, nodes, fn):
        """Run ``fn`` on every node, then raise the first CheatDetected, if any. Every
        node handles the message (and logs any evidence) before the game stops."""
        caught = None
        for nd in nodes:
            try:
                fn(nd)
            except CheatDetected as c:
                caught = caught or c
        if caught:
            raise caught

    def _publish(self, seat: int, make) -> Msg:
        m = make(self.nodes[seat])
        self._deliver(self.nodes, lambda nd: nd.receive(m))
        return m

    def _send_private(self, seat: int, to: int, make) -> None:
        self.nodes[to].receive_private(make(self.nodes[seat]))

    def _everyone(self, step) -> list:
        out = []
        self._deliver(self.nodes, lambda nd: out.append(step(nd)))
        return out

    # ------------------------------------------------------- state (public)
    @property
    def view(self) -> PlayerNode:
        """The node whose copy of the public state this table reports (all copies agree)."""
        return self.nodes[0]

    @property
    def state(self) -> GameState:
        return self.view.state

    @property
    def t_log(self):
        """The game transcript (every node holds an identical copy)."""
        return self.view.log

    @property
    def players(self) -> list[Player]:
        return [nd.player for nd in self.nodes]

    @property
    def deck(self) -> list[int]:
        """Card ids left in the deck, top first (copy)."""
        return self.state.deck

    @property
    def table(self) -> list[int]:
        """Revealed card ids, in the order they were revealed (copy). Values: ``face``."""
        return list(self.state.zones.get("table", [])) if self.state.game_id else []

    def hand(self, player: int) -> list[int]:
        """Card ids in a player's hand (copy). Values: ``players[player].hand``."""
        return list(self.state.zones.get(f"hand:{player}", [])) if self.state.game_id else []

    @property
    def face(self) -> dict[int, int]:
        return dict(self.state.face)

    @property
    def shuffled_by(self) -> list[int]:
        return list(getattr(self.state, "shuffled_by", []))

    @property
    def ended(self) -> bool:
        return self.state.ended

    @property
    def cts(self) -> list[bytes]:
        return self.state.cts

    @property
    def keys(self) -> list[bytes]:
        return self.state.keys

    @property
    def pk(self) -> bytes:
        return self.state.pk

    @property
    def seed_a(self) -> bytes:
        return self.state.seed_a

    # --------------------------------------------------------- rule checks
    def _ready(self):
        if self.ended:
            raise RuleError("game is over")
        if getattr(self.state, "cts", None) is None:
            raise RuleError("call setup() first")

    def _shuffled(self):
        self._ready()
        if not self.shuffled_by:
            raise RuleError("the deck has not been shuffled yet; call shuffle() first")

    # ---------------------------------------------------------------- setup
    def setup(self):
        """Agree on the public ring element, make everyone's keys, and lay out the deck."""
        self._publish(0, lambda nd: nd.make_game(self.game_id, self.n, self.values))
        for i in range(self.n):                       # commit to seeds, then reveal them
            self._publish(i, PlayerNode.make_seed_commit)
        for i in range(self.n):
            self._publish(i, PlayerNode.make_seed_reveal)
        for i in range(self.n):                       # keys, each with a proof
            self._publish(i, PlayerNode.make_key)
        self._everyone(PlayerNode.finish_setup)       # joint key + starting deck

    # ----------------------------------------------------------- primitives
    def shuffle(self):
        """Every player, in seat order, re-encrypts and permutes the whole deck and proves
        it with an ilmx shuffle proof. Once per game, before the first draw or reveal.
        Nobody knows the final order unless *every* player colludes."""
        self._ready()
        if self.shuffled_by:
            raise RuleError("the deck has already been shuffled")
        for i in range(self.n):
            self._publish(i, PlayerNode.make_shuffle)

    def draw(self, player: int, count: int = 1) -> list[int]:
        """Move the top ``count`` cards of the deck into ``player``'s hand. Only that player
        learns the values (in ``players[player].hand``). Returns the card ids."""
        self._shuffled()
        if not 0 <= player < self.n:
            raise RuleError(f"no player {player}")
        if count > len(self.deck):
            raise RuleError(f"only {len(self.deck)} cards left in the deck")
        ids = []
        for _ in range(count):
            card = self.deck[0]
            for i in range(self.n):
                if i != player:
                    self._send_private(i, player, lambda nd: nd.make_share(card, "draw"))
            self._publish(player, lambda nd: nd.make_draw_record(card))
            ids.append(card)
        return ids

    def reveal(self, card: int | None = None) -> int:
        """Open a card for everyone and put it face up on the table. Returns its value.

        ``card=None`` reveals the top card of the deck. Otherwise ``card`` must be in a
        player's hand; that player's claimed value is checked against the decryption, and
        a false claim raises ``CheatDetected``."""
        self._shuffled()
        if card is None:
            if not self.deck:
                raise RuleError("the deck is empty")
            card = self.deck[0]
        zone = self.state.zone_of.get(card)
        if zone is None:
            raise RuleError(f"no card {card}")
        if zone == "table":
            raise RuleError(f"card {card} is already revealed")
        if zone == "deck" and card != self.deck[0]:
            raise RuleError("only the top card of the deck can be revealed")
        if zone.startswith("hand:"):
            self._publish(int(zone[5:]), lambda nd: nd.make_claim(card))
        self._partials(card, "reveal")
        return self._everyone(lambda nd: nd.finish_reveal(card))[0]

    def _partials(self, card: int, purpose: str) -> list[tuple]:
        """Every player publishes a share for ``card``; returns [(who, d, proof)]."""
        for i in range(self.n):
            self._publish(i, lambda nd: nd.make_share(card, purpose))
        got = self.view.shares.get(card, {})
        return [(w, *got[w]) for w in sorted(got)]

    def _open(self, card: int, partials: list[tuple]) -> int:
        """Combine shares [(who, d, proof)] into a card value (raises BadCard)."""
        return self.state.combine(card, [d for _, d, _ in partials])

    # ------------------------------------------------------------------ end
    def end(self):
        """Publish what each player drew and their secret keys, so anyone can audit the
        game exactly. No more moves are allowed afterwards."""
        for i in range(self.n):
            self._publish(i, PlayerNode.make_seen)
        for i in range(self.n):
            self._publish(i, PlayerNode.make_secret)
        self._everyone(PlayerNode.finish_end)
