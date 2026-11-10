from .crypto_classes import DeckStack
from .crypto_classes import HandStack
from .crypto_classes import Card
from openfhe import CryptoContext, PrivateKey

# -------------- Game Functions -------------- #

def reconstruct_value(shares_matrix: list[list], max_card_value: int):
    """
    XORs all (unencrypted) shares together and returns the resulting integer value.
    """

    bit_length = max(1, max_card_value.bit_length())

    result = [0] * bit_length

    for share in shares_matrix:
        result = [a ^ b for a, b in zip(result, share)]

    return int("".join(map(str, result)), 2)

def decrypt_share(share, bgv: CryptoContext, secret_key: PrivateKey, bit_length: int):
    plaintext = bgv.Decrypt(share, secret_key)
    plaintext.SetLength(bit_length)

    return [coef % 2 for coef in plaintext.GetCoefPackedValue()]


def shuffle_stack(stack: DeckStack):
    """
    Used to shuffle a deck/stack.

    ...
    """

    ...

    return ...

def prove_shuffle(stack: DeckStack):
    """
    Used to prove a valid shuffle on a deck/stack.
    
    ...
    """
    
    ...


def draw_from_stack(stack: DeckStack):
    ...
    unmask_card(stack.pop())


def unmask_card(card: Card):
    ...