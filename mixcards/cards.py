"""Card <-> plaintext encoding.

A card is a 512-byte RLWE plaintext:  MAGIC (6 bytes) | value (2 bytes, big-endian) | zeros.
The magic prefix lets a decryptor tell a clean decryption from garbage.
"""

from .native import MSG_BYTES

MAGIC = b"MXCD\x01\x00"


class BadCard(ValueError):
    pass


def encode_card(value: int) -> bytes:
    if not 0 <= value < 2**16:
        raise ValueError("card value must fit in 16 bits")
    return MAGIC + value.to_bytes(2, "big") + bytes(MSG_BYTES - len(MAGIC) - 2)


def decode_card(msg: bytes) -> int:
    if len(msg) != MSG_BYTES or not msg.startswith(MAGIC) or any(msg[len(MAGIC) + 2:]):
        raise BadCard("decryption did not produce a valid card encoding")
    return int.from_bytes(msg[len(MAGIC):len(MAGIC) + 2], "big")


RANKS = "A 2 3 4 5 6 7 8 9 10 J Q K".split()
SUITS = "♠ ♥ ♦ ♣".split()


def standard_label(value: int) -> str:
    """Label for a 52-card deck numbered 0..51 (other values print as #n)."""
    if 0 <= value < 52:
        return f"{RANKS[value % 13]}{SUITS[value // 13]}"
    return f"#{value}"
