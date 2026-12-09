"""Turning a ``node.Msg`` into bytes and back, for sending over a connection.

Layout of one encoded message:

    4 bytes   big-endian length of the JSON header
    header    UTF-8 JSON: {"kind": str, "sender": int, "data": ..., "blobs": [len, ...]}
    blobs     the raw bytes values, one after another

Inside ``data``, every ``bytes`` value is replaced by ``{"$b": i}`` (the i-th blob), so
keys, proofs and ciphertexts travel as raw bytes rather than as text. Decoding checks
the structure strictly and raises ``ProtocolError`` on anything malformed.
"""

from __future__ import annotations

import json
import struct

from .node import Msg

MAX_HEADER = 16 << 20


class ProtocolError(ValueError):
    """A message that cannot be decoded (corrupt, truncated, or not ours)."""


def encode(m: Msg) -> bytes:
    blobs: list[bytes] = []

    def enc(x):
        if isinstance(x, (bytes, bytearray)):
            blobs.append(bytes(x))
            return {"$b": len(blobs) - 1}
        if isinstance(x, (list, tuple)):
            return [enc(v) for v in x]
        if isinstance(x, dict):
            if "$b" in x:
                raise ProtocolError("'$b' is reserved")
            return {str(k): enc(v) for k, v in x.items()}
        if x is None or isinstance(x, (bool, int, float, str)):
            return x
        raise ProtocolError(f"cannot encode {type(x).__name__}")

    header = json.dumps({"kind": m.kind, "sender": m.sender, "data": enc(m.data),
                         "blobs": [len(b) for b in blobs]}, separators=(",", ":")).encode()
    return struct.pack(">I", len(header)) + header + b"".join(blobs)


def decode(raw: bytes) -> Msg:
    if len(raw) < 4:
        raise ProtocolError("message too short")
    (hlen,) = struct.unpack(">I", raw[:4])
    if hlen > MAX_HEADER or 4 + hlen > len(raw):
        raise ProtocolError("bad header length")
    try:
        head = json.loads(raw[4:4 + hlen].decode())
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ProtocolError(f"bad header: {e}") from None
    if not isinstance(head, dict) or set(head) != {"kind", "sender", "data", "blobs"}:
        raise ProtocolError("bad header fields")
    kind, sender, data, sizes = head["kind"], head["sender"], head["data"], head["blobs"]
    if not isinstance(kind, str) or not isinstance(sender, int) or isinstance(sender, bool) \
            or not isinstance(data, dict) or not isinstance(sizes, list) \
            or not all(isinstance(n, int) and n >= 0 for n in sizes):
        raise ProtocolError("bad header types")
    if 4 + hlen + sum(sizes) != len(raw):
        raise ProtocolError("blob sizes do not match the message length")
    blobs, pos = [], 4 + hlen
    for n in sizes:
        blobs.append(raw[pos:pos + n])
        pos += n

    def dec(x):
        if isinstance(x, list):
            return [dec(v) for v in x]
        if isinstance(x, dict):
            if set(x) == {"$b"}:
                i = x["$b"]
                if not isinstance(i, int) or not 0 <= i < len(blobs):
                    raise ProtocolError("bad blob reference")
                return blobs[i]
            return {k: dec(v) for k, v in x.items()}
        return x

    return Msg(kind, sender, dec(data))
