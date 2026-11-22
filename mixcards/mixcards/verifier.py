"""Independent verifier: recheck a whole game from its transcript alone.

It trusts nothing the table computed. It replays the events, tracking every card's zone
exactly as the table does (see table.py), and checks:

* **History:** the hash chain is intact and every blob matches its hash.
* **Setup:**
  - seed commitments are opened correctly, and the seed is recomputed;
  - every key contribution proof verifies;
  - complaint answers are checked;
  - every disqualification is *justified*;
  - the piece keys, joint key and starting deck are recomputed.
* **Shuffles:**
  - every active player shuffles each pile once per round, in turn order, before anyone draws from it;
  - each ilmx shuffle proof verifies on the previous ciphertexts;
  - a reshuffle gathers exactly the cards it claims, and its dummy padding is recomputed.
* **Card moves and reveals:** each primitive is only used where the rules allow it.
  - Only the owner shows, plays, gives or reveals a hand card.
  - Draws come from the top of a fully shuffled pile.
  - Only face-down cards outside hands are flipped.
  - Dummies are thrown away.
  - Each piece is answered by the holder the deterministic rule picks for the active set at that moment.
  - Every public partial proof verifies, and logged values and claims match the decryption.
* **End:**
  - what each player claims to have seen privately is checked against the partials committed at the time;
  - nobody kept a dummy;
  - revealed contributions match their keys exactly;
  - every partial passes the exact audit (``d_T - u*s_T`` is flooding-sized);
  - all known cards are distinct cards of the deck.

``Report.errors`` lists problems that make the game record invalid (a bad proof the
table accepted, a broken rule, an edited transcript), with the player to blame where
there is one. ``Report.cheaters`` lists players caught *and correctly handled*:
justified disqualifications, rejected shuffles or partials with public evidence, and
false claims about a card. A game can be valid and still have cheaters.
``Report.warnings`` lists checks that could not be done, e.g. because a player left
before the end-of-game reveal.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from .cards import BadCard, decode_card, encode_card
from .native import load, piece_bits
from .sharing import NotEnoughPlayers, ReplicatedScheme
from .table import DUMMY_BASE, DUMMY_CLAIM, PUBLIC_ZONES, derive_seed_a, game_ctx, is_dummy
from .transcript import Transcript, h


@dataclass
class Report:
    errors: list[tuple[int | None, str]] = field(default_factory=list)
    cheaters: list[tuple[int, str]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    checked: Counter = field(default_factory=Counter)

    @property
    def ok(self) -> bool:
        return not self.errors

    @property
    def culprits(self) -> set[int]:
        return {p for p, _ in self.errors if p is not None} | {p for p, _ in self.cheaters}

    def summary(self) -> str:
        lines = ["VALID" if self.ok else "INVALID"]
        lines += [f"  checked {n} x {what}" for what, n in sorted(self.checked.items())]
        lines += [f"  ERROR ({'player ' + str(p) if p is not None else 'game'}): {m}" for p, m in self.errors]
        lines += [f"  caught cheating (player {p}): {m}" for p, m in self.cheaters]
        lines += [f"  warning: {w}" for w in self.warnings]
        return "\n".join(lines)


class _Stop(Exception):
    pass


class Verifier:
    def __init__(self, t: Transcript, check_shuffles: bool = True):
        self.t, self.check_shuffles = t, check_shuffles
        self.r = Report()

    # ------------------------------------------------------------- helpers
    def err(self, player, msg, fatal=False):
        self.r.errors.append((player, msg))
        if fatal:
            raise _Stop

    def cheat(self, player, msg):
        self.r.cheaters.append((player, msg))
        self.aborted = True

    def blob(self, key, what):
        try:
            return self.t.get(key)
        except (KeyError, ValueError) as e:
            self.err(None, f"{what}: {e}", fatal=True)

    def ctx(self, *parts) -> bytes:
        return game_ctx(self.game_id, *parts)

    def split(self, data: bytes) -> list[bytes]:
        ct = self.nat.sizes.ct
        if len(data) != ct * self.deck_size:
            self.err(None, "deck blob has the wrong size", fatal=True)
        return [data[j * ct:(j + 1) * ct] for j in range(self.deck_size)]

    def move(self, card, to):
        self.zones[self.zone_of[card]].remove(card)
        self.zones.setdefault(to, []).append(card)
        self.zone_of[card] = to

    def top(self, pile_zone, where):
        """The top card of a fully shuffled draw pile; marks the round as drawn."""
        pile = pile_zone[5:]
        r = self.rounds.get(pile)
        if r is None or not r["shufflers"] or not self.active <= set(r["shufflers"]):
            self.err(None, f"{where}: pile {pile!r} drawn before every active player shuffled it", fatal=True)
        r["drawn"] = True
        return self.zones[pile_zone][0]

    def check_assignment(self, partials, prefer, where):
        try:
            want = self.scheme.assignment(self.active, prefer=prefer)
        except NotEnoughPlayers:
            self.err(None, f"{where}: fewer than t={self.scheme.t} active players")
            return False
        got = {k: w for k, w, *_ in partials}
        if got != want or len(partials) != len(want):
            self.err(None, f"{where}: partials not from the responsible holders")
            return False
        return True

    def verify_partials(self, ct, purpose, seq, pos, partials, where):
        """Verify proofs for [(k, who, d, proof)] and return the combined card value."""
        for k, who, d, proof in partials:
            self.r.checked["partial proof"] += 1
            if not self.nat.verify_partial(self.seed_a, self.piece_keys[k], ct, d,
                                           self.ctx(purpose, seq, pos, k, who), proof, self.bits):
                self.err(who, f"{where}: invalid partial for piece {self.scheme.label(k)}")
                return None
            self.audit_items.append((k, who, ct, d, where))
        msg, _noise = self.nat.combine(ct, [p[2] for p in partials])
        try:
            return decode_card(msg)
        except BadCard:
            self.err(None, f"{where}: partials do not decrypt to a card")
            return None

    # ---------------------------------------------------------------- main
    def run(self) -> Report:
        if not self.t.check_chain():
            self.r.errors.append((None, "hash chain is broken (transcript was edited)"))
            return self.r
        evs = self.t.events
        if not evs or evs[0].kind != "game":
            self.r.errors.append((None, "transcript does not start with a game event"))
            return self.r
        self.ended = self.aborted = False
        try:
            for i, ev in enumerate(evs):
                self.seq = i
                fn = getattr(self, "on_" + ev.kind, None)
                if fn is None:
                    self.err(ev.player, f"unknown event kind {ev.kind!r}", fatal=True)
                if i > 0 and ev.kind == "game":
                    self.err(None, "second game event", fatal=True)
                if self.ended:
                    self.err(None, f"event {ev.kind!r} after end", fatal=True)
                if self.aborted:
                    self.err(None, f"game continued ({ev.kind!r}) after cheating was caught", fatal=True)
                fn(ev, **ev.data)
        except _Stop:
            return self.r
        except Exception as e:  # malformed transcript
            self.r.errors.append((None, f"malformed transcript: {type(e).__name__}: {e}"))
            return self.r
        if self.aborted:
            self.r.warnings.append("game was stopped after cheating was caught")
        elif not self.ended:
            self.r.warnings.append("game has no end event: private reveals and the secret audit were not checked")
        return self.r

    # ---------------------------------------------------------- setup events
    def on_game(self, ev, game_id, seats, t, deck, values, dummy_base):
        if dummy_base != DUMMY_BASE:
            self.err(None, "unsupported dummy encoding", fatal=True)
        self.game_id, self.seats, self.deck_size, self.values = game_id, seats, deck, list(values)
        if any(is_dummy(v) or v < 0 for v in self.values) or len(set(self.values)) != deck:
            self.err(None, "invalid card values", fatal=True)
        self.nat = load(deck)
        self.scheme = ReplicatedScheme(seats, t)
        self.members = list(range(seats))
        self.active = set(self.members)
        self.commits, self.reveals = {}, {}
        self.seed_a = None
        self.attempt = -1
        self.disqualified_in = None
        self.pk = None
        self.cts = None
        self.zones, self.zone_of, self.face, self.facedown_owner = {}, {}, {}, {}
        self.rounds, self.epoch, self.known = {}, {}, {}
        self.privates, self.private_value = {}, {}
        self.audit_items, self.secrets, self.seen_by = [], {}, {}

    def on_seed_commit(self, ev, commit):
        if self.reveals or ev.player in self.commits or ev.player not in self.members:
            self.err(ev.player, "seed commitment out of order", fatal=True)
        self.commits[ev.player] = commit

    def on_seed_reveal(self, ev, r):
        if len(self.commits) != self.seats or ev.player in self.reveals:
            self.err(ev.player, "seed reveal out of order", fatal=True)
        rb = bytes.fromhex(r)
        if h(rb) != self.commits[ev.player]:
            self.err(ev.player, "seed reveal does not match commitment", fatal=True)
        self.reveals[ev.player] = rb
        if len(self.reveals) == self.seats:
            self.seed_a = derive_seed_a(self.game_id, [self.reveals[i] for i in range(self.seats)],
                                        self.nat.sizes.seed)
            self.r.checked["seed reveal"] += self.seats

    def on_dkg_start(self, ev, attempt, members, pieces):
        if self.seed_a is None or self.pk is not None:
            self.err(None, "key generation out of order", fatal=True)
        if attempt != self.attempt + 1 or (attempt > 0 and self.disqualified_in != self.attempt):
            self.err(None, "unexpected key-generation attempt", fatal=True)
        if attempt > 0:
            self.members = [m for m in self.members if m not in self.dq]
        else:
            self.dq = set()
        if list(members) != self.members:
            self.err(None, "key-generation members do not match", fatal=True)
        self.attempt = attempt
        self.scheme = ReplicatedScheme(self.members, self.scheme.t)
        if pieces != len(self.scheme):
            self.err(None, "wrong piece count", fatal=True)
        self.contribs: dict[tuple[int, int], bytes] = {}
        self.proof_ok: dict[tuple[int, int], bool] = {}
        self.complaints: set[tuple[int, int, int]] = set()
        self.answers: dict[tuple[int, int], bool] = {}

    def _in_dkg(self, ev, attempt):
        if attempt != self.attempt or self.pk is not None or ev.player not in self.members:
            self.err(ev.player, f"{ev.kind} event out of order", fatal=True)

    def on_contrib(self, ev, attempt, piece, b, proof):
        self._in_dkg(ev, attempt)
        key = (ev.player, piece)
        if key in self.contribs or not 0 <= piece < len(self.scheme):
            self.err(ev.player, "duplicate or out-of-range contribution", fatal=True)
        bb, pp = self.blob(b, "contribution"), self.blob(proof, "contribution proof")
        self.contribs[key] = bb
        self.r.checked["key proof"] += 1
        self.proof_ok[key] = self.nat.verify_key(self.seed_a, bb, self.ctx("contrib", attempt, *key), pp, 0)

    def on_complaint(self, ev, attempt, dealer, piece):
        self._in_dkg(ev, attempt)
        if ev.player not in self.scheme.holders(piece):
            self.err(ev.player, "complaint about a piece they do not hold", fatal=True)
        self.complaints.add((ev.player, dealer, piece))

    def on_complaint_answer(self, ev, attempt, piece, s, e):
        self._in_dkg(ev, attempt)
        b = self.contribs.get((ev.player, piece))
        if b is None or not any(d == ev.player and k == piece for _, d, k in self.complaints):
            self.err(ev.player, "answer without a complaint", fatal=True)
        self.r.checked["complaint answer"] += 1
        self.answers[(ev.player, piece)] = self.nat.check_key(
            self.seed_a, b, self.blob(s, "answer"), self.blob(e, "answer"), 0)

    def on_disqualify(self, ev, attempt, piece, reason):
        self._in_dkg(ev, attempt)
        i = ev.player
        if piece == -1:
            have = sorted(k for (p, k) in self.contribs if p == i)
            justified = have != list(range(len(self.scheme)))
        elif (i, piece) in self.answers:
            justified = not self.answers[(i, piece)]
        else:
            justified = self.proof_ok.get((i, piece)) is False
        if justified:
            self.r.cheaters.append((i, f"disqualified during key generation: {reason}"))
        else:
            self.err(None, f"player {i} was disqualified without valid evidence")
        self.dq.add(i)
        self.active.discard(i)
        self.disqualified_in = attempt

    def on_joint_key(self, ev, attempt, piece_keys, pk):
        if attempt != self.attempt or self.pk is not None:
            self.err(None, "joint key out of order", fatal=True)
        sc = self.scheme
        for i in sc.members:
            for k in range(len(sc)):
                if not self.proof_ok.get((i, k)):
                    self.err(i, f"missing or invalid contribution for piece {sc.label(k)} was accepted",
                             fatal=True)
        for (_, d, k) in self.complaints:
            if not self.answers.get((d, k)):
                self.err(d, f"complaint about piece {sc.label(k)} was not resolved", fatal=True)
        keys = [self.nat.poly_sum([self.contribs[(i, k)] for i in sc.members]) for k in range(len(sc))]
        if [h(b) for b in keys] != list(piece_keys):
            self.err(None, "piece keys do not match the contributions", fatal=True)
        self.piece_keys = keys
        self.pk = self.nat.combine_pk(self.seed_a, keys)
        if h(self.pk) != pk:
            self.err(None, "joint public key does not match the piece keys", fatal=True)
        self.bits = piece_bits(sc.n)
        self.r.checked["joint key"] += 1

    def on_deck(self, ev, deck):
        if self.pk is None or self.cts is not None:
            self.err(None, "deck out of order", fatal=True)
        want = b"".join(self.nat.encode_trivial(encode_card(v)) for v in self.values)
        if h(want) != deck:
            self.err(None, "starting deck is not the public encoding of the card values", fatal=True)
        self.cts = self.split(want)
        ids = list(range(self.deck_size))
        self.zones = {"pile:deck": ids}
        self.zone_of = {c: "pile:deck" for c in ids}
        self.epoch = {c: 0 for c in ids}
        self.rounds["deck"] = {"round": 0, "shufflers": [], "drawn": False}

    # --------------------------------------------------------- shuffle events
    def _shuffle_turn(self, ev, pile, round, turn):
        r = self.rounds.get(pile)
        if self.cts is None or r is None or r["round"] != round or r["drawn"] or turn != len(r["shufflers"]) \
                or ev.player not in self.active or ev.player in r["shufflers"]:
            self.err(ev.player, f"shuffle of pile {pile!r} out of turn", fatal=True)
        ids = self.zones[f"pile:{pile}"]
        return r, ids, b"".join(self.cts[c] for c in ids), self.ctx("shuffle", pile, round, turn, ev.player)

    def on_shuffle(self, ev, pile, round, turn, deck, proof):
        r, ids, deck_in, ctx = self._shuffle_turn(ev, pile, round, turn)
        out = self.blob(deck, "shuffled deck")
        pr = self.blob(proof, "shuffle proof")
        if self.check_shuffles:
            self.r.checked["shuffle proof"] += 1
            if not self.nat.shuffle_verify(self.pk, deck_in, out, ctx, pr):
                self.err(ev.player, f"shuffle proof for pile {pile!r} does not verify", fatal=True)
        for c, ct in zip(ids, self.split(out)):
            self.cts[c] = ct
        r["shufflers"].append(ev.player)

    def on_shuffle_rejected(self, ev, pile, round, turn, deck, proof, reason):
        _, _, deck_in, ctx = self._shuffle_turn(ev, pile, round, turn)
        if self.nat.shuffle_verify(self.pk, deck_in, self.blob(deck, "rejected deck"), ctx,
                                   self.blob(proof, "rejected proof")):
            self.err(None, f"player {ev.player}'s shuffle was rejected but its proof is valid")
            self.aborted = True
        else:
            self.cheat(ev.player, f"cheating shuffle: {reason}")

    def on_reshuffle(self, ev, pile, round, sources, cards, dummies):
        if self.cts is None:
            self.err(None, "reshuffle before the deck exists", fatal=True)
        if any(s not in PUBLIC_ZONES for s in sources):
            self.err(None, f"reshuffle from a non-public zone {sources}", fatal=True)
        want = list(self.zones.get(f"pile:{pile}", []))
        for s in sources:
            want += self.zones.get(s, [])
        if list(cards) != want:
            self.err(None, "reshuffle does not gather exactly the pile and source cards", fatal=True)
        n0 = len(self.cts)
        if [c for c, _ in dummies] != list(range(n0, n0 + len(dummies))) \
                or [v for _, v in dummies] != [DUMMY_BASE + j for j in range(len(dummies))] \
                or len(cards) + len(dummies) != self.deck_size:
            self.err(None, "reshuffle padding is not the standard dummy cards", fatal=True)
        want_round = self.rounds[pile]["round"] + 1 if pile in self.rounds else 0
        if round != want_round:
            self.err(None, "reshuffle round out of order", fatal=True)
        for c in cards:
            self.zones[self.zone_of[c]].remove(c)
            self.face.pop(c, None)
            self.facedown_owner.pop(c, None)
            self.known.pop(c, None)
            self.epoch[c] += 1
        for c, v in dummies:
            self.cts.append(self.nat.encode_trivial(encode_card(v)))
            self.epoch[c] = 0
        new = list(cards) + [c for c, _ in dummies]
        self.zones[f"pile:{pile}"] = new
        for c in new:
            self.zone_of[c] = f"pile:{pile}"
        self.rounds[pile] = {"round": round, "shufflers": [], "drawn": False}

    # ------------------------------------------------------------ card events
    def on_reveal_private(self, ev, pos, viewers, to, partials):
        where = f"private reveal of card {pos} (event {self.seq})"
        zone = self.zone_of.get(pos)
        p = ev.player
        if p not in self.active:
            self.err(p, f"{where}: by an inactive player", fatal=True)
        viewers = list(viewers)
        if zone is not None and zone.startswith("pile:"):                       # deal
            if pos != self.top(zone, where) or viewers != [p] or to != f"hand:{p}":
                self.err(p, f"{where}: not a deal of the top card to the drawer", fatal=True)
        elif zone == f"hand:{p}":                                               # reveal_to / give
            if not viewers or viewers != sorted(set(viewers)) or p in viewers \
                    or not set(viewers) <= self.active:
                self.err(p, f"{where}: viewers must be other active players", fatal=True)
            if to is not None and (len(viewers) != 1 or to != f"hand:{viewers[0]}"):
                self.err(p, f"{where}: a card can only be given to its single viewer", fatal=True)
        else:
            self.err(p, f"{where}: card is not theirs to reveal", fatal=True)
        self.check_assignment(partials, viewers[0], where)
        self.privates[self.seq] = {"pos": pos, "ct": self.cts[pos], "epoch": self.epoch[pos],
                                   "viewers": viewers, "partials": [tuple(x) for x in partials],
                                   "deal": zone.startswith("pile:"), "actor": p}
        if to is not None:
            self.move(pos, to)

    def on_open(self, ev, pos, value, claimed, to, partials):
        where = f"open of card {pos} (event {self.seq})"
        zone = self.zone_of.get(pos)
        p = ev.player
        blame = p
        if zone is not None and zone.startswith("pile:"):                       # public draw
            if p is not None or pos != self.top(zone, where) or to not in ("table", "discard", "void"):
                self.err(p, f"{where}: not a public draw of the top card", fatal=True)
        elif zone is not None and zone.startswith("hand:"):                     # show / play / dummy
            if zone != f"hand:{p}" or p not in self.active or claimed is None \
                    or to not in (None, "table", "discard", "void"):
                self.err(p, f"{where}: only the active owner opens a hand card", fatal=True)
        elif zone in PUBLIC_ZONES and pos not in self.face:                     # flip
            blame = self.facedown_owner.get(pos)
            if p is not None or to not in (None, "void"):
                self.err(p, f"{where}: invalid flip", fatal=True)
        else:
            self.err(p, f"{where}: card cannot be opened here", fatal=True)
        self.check_assignment(partials, None, where)
        got = self.verify_partials(self.cts[pos], "open", self.seq, pos,
                                   [(k, w, self.blob(d, where), self.blob(pr, where)) for k, w, d, pr in partials],
                                   where)
        if got is None:
            return
        if got != value:
            self.err(None, f"{where}: logged value {value} but partials give {got}")
        if is_dummy(got) != (to == "void") and claimed != DUMMY_CLAIM:
            self.err(None, f"{where}: dummies (and only dummies) must be thrown away")
        if claimed is not None:
            ok = is_dummy(got) if claimed == DUMMY_CLAIM else claimed == got
            if not ok:
                what = "a dummy" if claimed == DUMMY_CLAIM else str(claimed)
                self.cheat(blame, f"{where}: claimed {what} but the card is {got}")
        if to is not None:
            self.move(pos, to)
        self.facedown_owner.pop(pos, None)
        if to != "void":
            self.face[pos] = got
        self.known[pos] = got

    def on_move(self, ev, pos, to):
        where = f"move of card {pos} (event {self.seq})"
        zone = self.zone_of.get(pos)
        p = ev.player
        if zone is not None and zone.startswith("pile:"):                       # burn
            if p is not None or pos != self.top(zone, where) or to not in ("burned", "table", "discard"):
                self.err(p, f"{where}: not a burn of the top card", fatal=True)
        elif zone == f"hand:{p}" and p in self.active:                          # face-down play
            if to not in ("table", "discard"):
                self.err(p, f"{where}: hand cards go face down to table or discard", fatal=True)
            self.facedown_owner[pos] = p
        else:
            self.err(p, f"{where}: card cannot be moved here", fatal=True)
        self.move(pos, to)

    def on_partial_rejected(self, ev, purpose, pos, piece, d, proof, reason):
        ok = self.nat.verify_partial(self.seed_a, self.piece_keys[piece], self.cts[pos],
                                     self.blob(d, "rejected partial"),
                                     self.ctx(purpose, self.seq, pos, piece, ev.player),
                                     self.blob(proof, "rejected proof"), self.bits)
        if ok:
            self.err(None, f"player {ev.player}'s partial on card {pos} was rejected but its proof is valid")
            self.aborted = True
        else:
            self.cheat(ev.player, f"cheating partial decryption: {reason}")

    def on_leave(self, ev, active):
        if ev.player not in self.active:
            self.err(ev.player, "inactive player left", fatal=True)
        self.active.discard(ev.player)
        if sorted(self.active) != list(active):
            self.err(None, "active set after leave does not match", fatal=True)

    # -------------------------------------------------------------- end events
    def on_reveal_seen(self, ev, seen):
        p = ev.player
        claims = {seq: v for seq, v in seen}
        mine = sorted(seq for seq, rec in self.privates.items() if p in rec["viewers"])
        if sorted(claims) != mine or len(claims) != len(seen):
            self.err(p, "revealed private views do not match the reveals they received")
        for seq in mine:
            if seq not in claims:
                continue
            rec = self.privates[seq]
            where = f"private reveal at event {seq}"
            if seq not in self.private_value:
                parts = []
                for k, w, hd, hp in rec["partials"]:
                    if hd not in self.t.blobs or hp not in self.t.blobs:
                        self.err(p, f"{where}: private partials not revealed")
                        break
                    parts.append((k, w, self.blob(hd, where), self.blob(hp, where)))
                else:
                    self.private_value[seq] = self.verify_partials(rec["ct"], "private", seq, rec["pos"],
                                                                   parts, where)
            got = self.private_value.get(seq)
            if got is None:
                continue
            if claims[seq] != got:
                self.err(p, f"{where}: claims card {rec['pos']} was {claims[seq]} but it is {got}")
            pos = rec["pos"]
            if self.epoch[pos] == rec["epoch"] and self.zone_of[pos] != "void":
                self.known[pos] = got
                if is_dummy(got) and rec["deal"] and self.zone_of[pos].startswith("hand:"):
                    self.err(rec["actor"], f"{where}: kept a dummy card instead of discarding it")
        self.seen_by[p] = True

    def on_reveal_secrets(self, ev, attempt, contribs):
        p = ev.player
        if attempt != self.attempt or p not in self.members:
            self.err(p, "secrets for the wrong key generation", fatal=True)
        if [k for k, *_ in contribs] != list(range(len(self.scheme))):
            self.err(p, "revealed an incomplete set of contributions")
            return
        mine = {}
        for k, hs, he in contribs:
            s, e = self.blob(hs, "secret"), self.blob(he, "secret")
            self.r.checked["revealed contribution"] += 1
            if not self.nat.check_key(self.seed_a, self.contribs[(p, k)], s, e, 0):
                self.err(p, f"revealed contribution to piece {self.scheme.label(k)} does not match its key")
                return
            mine[k] = (s, e)
        self.secrets[p] = mine

    def on_end(self, ev):
        self.ended = True
        sc = self.scheme
        piece_secret = {}
        missing = [i for i in sc.members if i not in self.secrets]
        if not missing:
            for k in range(len(sc)):
                s = self.nat.poly_sum([self.secrets[i][k][0] for i in sc.members])
                e = self.nat.poly_sum([self.secrets[i][k][1] for i in sc.members])
                if not self.nat.check_key(self.seed_a, self.piece_keys[k], s, e, self.bits):
                    self.err(None, f"piece {sc.label(k)} does not match its key")
                piece_secret[k] = s
        else:
            self.r.warnings.append(f"players {missing} did not reveal secrets: exact partial audit skipped")
        for k, who, ct, d, where in self.audit_items:
            if k in piece_secret:
                self.r.checked["exact partial audit"] += 1
                if not self.nat.audit_partial(ct, d, piece_secret[k]):
                    self.err(who, f"{where}: partial for piece {sc.label(k)} fails the exact audit")
        unchecked = sorted(seq for seq in self.privates if seq not in self.private_value)
        if unchecked:
            self.r.warnings.append(f"private reveals at events {unchecked} were not revealed at the end")
        real = [v for c, v in self.known.items() if self.zone_of[c] != "void" and not is_dummy(v)]
        if len(set(real)) != len(real) or not set(real) <= set(self.values):
            self.err(None, "known cards are not distinct cards of the deck")


def verify_transcript(t: Transcript, check_shuffles: bool = True) -> Report:
    return Verifier(t, check_shuffles).run()
