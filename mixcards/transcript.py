"""Hash-chained, content-addressed game transcript.

Events are small: kind, player, a dict of JSON values (ints, strings, lists), and
the hash of the previous event. Large values (keys, ciphertexts, proofs, decks) go in
``blobs``, keyed by their SHA3-256 hex digest, and events refer to them by hash.

The blob store holds only *public* data. Private partial decryptions are committed
to by hash during the game, and their blobs are added only at the end-of-game reveal.

File format (``save``/``load``), no pickle so untrusted transcripts are safe to read:
    b"MXTR1\\n" | u64 header length | JSON header | blob bytes, concatenated
"""

from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import dataclass
from pathlib import Path

ZERO = "0" * 64
MAGIC = b"MXTR1\n"


def h(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest()


def canonical(obj) -> str:
    """Canonical JSON: tuples and lists encode the same, keys sorted."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


@dataclass
class Event:
    kind: str
    player: int | None
    data: dict
    prev: str
    hash: str = ""

    def digest(self) -> str:
        return h(canonical([self.kind, self.player, self.data, self.prev]).encode())


class Transcript:
    def __init__(self):
        self.events: list[Event] = []
        self.blobs: dict[str, bytes] = {}

    @property
    def head(self) -> str:
        return self.events[-1].hash if self.events else ZERO

    def put(self, data: bytes) -> str:
        key = h(data)
        self.blobs[key] = data
        return key

    def get(self, key: str) -> bytes:
        data = self.blobs.get(key)
        if data is None:
            raise KeyError(f"blob {key[:12]}... is missing")
        if h(data) != key:
            raise ValueError(f"blob {key[:12]}... does not match its hash")
        return data

    def add(self, kind: str, player: int | None = None, **data) -> Event:
        # Round-trip through JSON so in-memory events look exactly like loaded ones.
        ev = Event(kind, player, json.loads(canonical(data)), self.head)
        ev.hash = ev.digest()
        self.events.append(ev)
        return ev

    def check_chain(self) -> bool:
        prev = ZERO
        for ev in self.events:
            if ev.prev != prev or ev.hash != ev.digest():
                return False
            prev = ev.hash
        return True

    # -------------------------------------------------------------- storage
    def save(self, path) -> None:
        index, offset = [], 0
        for key, data in self.blobs.items():
            index.append([key, offset, len(data)])
            offset += len(data)
        header = canonical({"events": [[e.kind, e.player, e.data, e.prev, e.hash] for e in self.events],
                            "blobs": index}).encode()
        with open(Path(path), "wb") as f:
            f.write(MAGIC + struct.pack("<Q", len(header)) + header)
            for data in self.blobs.values():
                f.write(data)

    @classmethod
    def load(cls, path) -> "Transcript":
        raw = Path(path).read_bytes()
        if not raw.startswith(MAGIC):
            raise ValueError("not a mixcards transcript")
        (hlen,) = struct.unpack_from("<Q", raw, len(MAGIC))
        start = len(MAGIC) + 8
        header = json.loads(raw[start:start + hlen])
        body = memoryview(raw)[start + hlen:]
        t = cls()
        t.events = [Event(k, p, d, prev, hh) for k, p, d, prev, hh in header["events"]]
        for key, off, n in header["blobs"]:
            t.blobs[key] = bytes(body[off:off + n])
        return t
