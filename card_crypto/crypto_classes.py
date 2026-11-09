from openfhe import (
    CCParamsBGVRNS,
    GenCryptoContext,
    PKESchemeFeature,
    PublicKey,
    CryptoContext,
)
import pickle
import numpy as np
import secrets


def GenerateBGVScheme():
    params = CCParamsBGVRNS()
    params.SetPlaintextModulus(65537)
    params.SetMultiplicativeDepth(2)

    bgv = GenCryptoContext(params)
    bgv.Enable(PKESchemeFeature.PKE)
    bgv.Enable(PKESchemeFeature.LEVELEDSHE)

    return bgv


class DeckStack:
    """
    Deck/Stack used as the basis for shared mental poker operations (like shuffling)
    """

    cards = []

    def __init__(data: list, data_block_size: int):
        pass

    def shuffle():
        pass

    def pop():
        return ...

    def push(card):
        pass


class Hand:
    def __init__():
        pass


class Card:
    """
    The Card class contains the bit shares for each player, stored as a matrix with one row per player.
    Each row holds a single object (the player's share), which is currently a list of bits but may later be
    replaced by an encrypted object (e.g. an openfhe ciphertext).

    XOR-ing every player's share together (bitwise) yields the card's value.

    Parameters:
        value: int                      | This card's value
        max_card_value: int             | The max share length (to obscure bit length)
        players: int                    | The amount of players in the game
        players_pks: list[PublicKey]    | The public key for each player
        shared_context: CryptoContext   | Conext used for encryption
    """

    # Constructor -----------------------------------------------------------------------------------------------------
    def __init__(
        self,
        value: int,
        max_card_value: int,
        players: int,
        players_pks: list[PublicKey],
        shared_context: CryptoContext,
    ):
        if value < 0:
            raise ValueError(f"The card value {value} must be >= 0")
        if max_card_value < value:
            raise ValueError(
                f"The max_card_value {max_card_value} (or max card space) must be >= {value}"
            )
        if players < 2:
            raise ValueError(f"The player count {players} must be >= 2")
        if len(players_pks) != players:
            raise ValueError(
                f"The number of public keys {len(players_pks)} must equal the player count {players}"
            )

        self.players = players
        self.players_pks = players_pks
        self.shared_context = shared_context
        self.max_card_value = max_card_value
        self.bit_length = max(1, self.max_card_value.bit_length())

        # One row per player; each row stores a single object (that player's share)
        self.shares_matrix = np.empty(players, dtype=object)

        self.__generate_shares(value)
        self.print_matrix()  # TODO: Remove after debugging

        self.__encrypt_matrix()
        # self.print_matrix() # TODO: Remove after debugging

    # Private Methods -------------------------------------------------------------------------------------------------
    def __generate_shares(self, value: int):
        """
        Creates 'bit shares', lists of 1s and 0s selected at random, for each player. The final player's share
        is computed so that XOR-ing all shares together (bitwise) results in the input value.
        Private function, only used in the Card constructor.

        Parameters:
            value: The initial value.
        """
        value_bits = [int(b) for b in format(value, f"0{self.bit_length}b")]

        # Random shares for every player except the last
        for row in range(self.players - 1):
            self.shares_matrix[row] = [
                secrets.randbits(1) for _ in range(self.bit_length)
            ]

        # Last share = value XOR (all other shares), so the XOR of every row equals the value
        last_share = list(value_bits)
        for row in range(self.players - 1):
            last_share = [a ^ b for a, b in zip(last_share, self.shares_matrix[row])]
        self.shares_matrix[self.players - 1] = last_share

    def __encrypt_matrix(self):
        """
        Encrypts the card data using self.players_pks. Used in initialization of the card.
        """

        bgv = self.shared_context

        # Length checking: one public key per share row
        if len(self.players_pks) != self.shares_matrix.shape[0]:
            raise ValueError(
                f"The number of public keys ({len(self.players_pks)}) must equal the number of "
                f"shares ({self.shares_matrix.shape[0]})"
            )

        # Length checking: every share must be bit_length long and fit in the plaintext ring
        ring_dim = bgv.GetRingDimension()
        for row, share in enumerate(self.shares_matrix):
            if share is None or len(share) != self.bit_length:
                raise ValueError(
                    f"Share for player {row} has length {0 if share is None else len(share)}, "
                    f"expected {self.bit_length}"
                )
            if len(share) > ring_dim:
                raise ValueError(
                    f"Share for player {row} has length {len(share)}, which exceeds the ring dimension {ring_dim}"
                )

        for pk_index in range(len(self.players_pks)):
            plaintext = bgv.MakeCoefPackedPlaintext(self.shares_matrix[pk_index])
            self.shares_matrix[pk_index] = bgv.Encrypt(
                self.players_pks[pk_index], plaintext
            )

    # Public Methods --------------------------------------------------------------------------------------------------
    def mask_card(self):
        """
        Masks the card data. Used in shuffling.
        """
        # TODO: Implement masking
        pass

    def reconstruct_value(self) -> int:
        """
        Used for debugging; XORs all (unencrypted) shares together and returns the resulting integer value.
        """
        result = [0] * self.bit_length
        for share in self.shares_matrix:
            result = [a ^ b for a, b in zip(result, share)]
        return int("".join(map(str, result)), 2)

    def print_matrix(self):
        """
        Used for debugging; Prints current underlying matrix data.
        """
        for player, share in enumerate(self.shares_matrix):
            print(f"Player {player}: {share}")
