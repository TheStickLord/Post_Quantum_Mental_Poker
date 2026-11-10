from openfhe import (
    CCParamsBGVRNS,
    GenCryptoContext,
    PKESchemeFeature,
    PublicKey,
    CryptoContext,
    ScalingTechnique,
    Serialize,
    BINARY,
)
import numpy as np
import secrets
import hashlib
import json


def GenerateBGVScheme():
    params = CCParamsBGVRNS()
    params.SetPlaintextModulus(65537)
    params.SetMultiplicativeDepth(0)  # Only EvalAdd is used, so no depth is needed.
    params.SetScalingTechnique(
        ScalingTechnique.FIXEDMANUAL
    )  # Scaling is not needed for addition.

    bgv = GenCryptoContext(params)
    bgv.Enable(PKESchemeFeature.PKE)
    bgv.Enable(PKESchemeFeature.LEVELEDSHE)

    return bgv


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
        self.__encrypt_matrix()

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
    def mask(self):
        """
        Masks the card data. Used in shuffling.

        Masking works by adding another BGV ciphertext to the prexisting shares, similar to tradition GMS mental poker but less complex!
        Added values will be made with 0s represented by values divisible by 2 (2), and 1s will be values not divisible by 2 (1)
        
        returns a private witness showing:
        - The plaintext mask
        - The encrypted mask
        """

        bgv = self.shared_context
        masking_matrix = np.empty(self.players, dtype=object)

        for row in range(self.players - 1):  # Generate random data
            masking_matrix[row] = [secrets.randbits(1) for _ in range(self.bit_length)]

        last_share = [0] * self.bit_length
        for row in range(self.players - 1):  # Make the last share XOR all to 0
            last_share = [a ^ b for a, b in zip(last_share, masking_matrix[row])]
        masking_matrix[self.players - 1] = last_share

        for row in range(
            self.players
        ):  # Represent 0 bits as 2 (still even, so parity/XOR is preserved)
            masking_matrix[row] = [2 if bit == 0 else 1 for bit in masking_matrix[row]]

        for pk_index in range(len(self.players_pks)):  # Encrypt all masking matrix data
            plaintext = bgv.MakeCoefPackedPlaintext(masking_matrix[pk_index])
            masking_matrix[pk_index] = bgv.Encrypt(
                self.players_pks[pk_index], plaintext
            )

        for row in range(self.players):  # Add all ciphertexts to mask
            ct1 = self.shares_matrix[row]
            ct2 = masking_matrix[row]

            self.shares_matrix[row] = bgv.EvalAdd(ct1, ct2)

    def print_matrix(self):
        """
        Used for debugging; Prints current underlying matrix data.

        If the underlying data is not plaintext, a SHA256 fingerprint is generated using the data to give a unique representation of underlying data.
        """
        for player, share in enumerate(self.shares_matrix):
            if isinstance(share, (list, np.ndarray)):
                display = share
            else:
                fingerprint = hashlib.sha256(Serialize(share, BINARY)).hexdigest()
                display = "(hash) " + fingerprint

            print(f"Player {player}: {display}")


class DeckStack:
    """
    Deck/Stack used as the basis for shared mental poker operations (like shuffling).
    Each operation done in the Deck/Stack must be verified, and each operation is to be completed by one person.
    """

    def __init__(
        self, data: list[int], player_pks: list[PublicKey], bgv_context: CryptoContext
    ):
        self.cards = []
        self.player_count = len(player_pks)
        self.player_pks = player_pks
        self.bgv = bgv_context

        self.max_card_value = int(np.array(data).max())

        for value in data:  # Generate card data
            self.cards.append(
                Card(
                    value, self.max_card_value, self.player_count, self.player_pks, self.bgv
                )
            )

    def shuffle(self):
        """
        Single person shuffle. (Call this method an pass on the Deck object data to the next person).

        Returns a private witness showing the:
        - Permutation of the deck
        - The mask of the cards
        - The encrypted mask of the cards
        """

        for card in self.cards:
            card.mask()

        n = len(self.cards)
        for i in range(
            n - 1, 0, -1
        ):  # Shuffle entire deck using secrets to ensure a non-deterministic shuffle
            j = secrets.randbelow(
                i + 1
            )  # Pick a random index from 0 to i (inclusive) securely
            self.cards[i], self.cards[j] = (
                self.cards[j],
                self.cards[i],
            )  # Swap the elements

        return ...

    def pop(self):
        return self.cards.pop()

    def push(self, card: Card):
        """
        Adds a card to the deck. Call shuffle to modify the order of the cards.
        """
        self.cards.append(card)

    def push_value(self, value: int):
        """
        Adds a value (converted to a Card) to the deck. Call shuffle to modify the order of the cards.
        """
        new_card = Card(
            value, self.max_card_value, self.player_count, self.player_pks, self.bgv
        )

        self.cards.append(new_card)

    def deck_card_fingerprints(self):
        """
        Returns an array of all card SHA256 fingerprints.
        """
        fingerprints = []

        for card in self.cards:
            for player, share in enumerate(card.shares_matrix):
                if isinstance(share, (list, np.ndarray)):
                    display = share
                else:
                    display = hashlib.sha256(Serialize(share, BINARY)).hexdigest()

            fingerprints.append(hashlib.sha256(display.encode()).hexdigest())

        return fingerprints

    def deck_fingerprint(self):
        """
        Creates a deck fingerprint by generating hashes of each card, and producing a hash of the all the combined hashes.
        """
        fingerprints = []

        for card in self.cards:
            for player, share in enumerate(card.shares_matrix):
                if isinstance(share, (list, np.ndarray)):
                    display = share
                else:
                    display = hashlib.sha256(Serialize(share, BINARY)).hexdigest()

            fingerprints.append(hashlib.sha256(display.encode()).hexdigest())

        data = json.dumps(fingerprints, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(data).hexdigest()


class HandStack:
    """
    Class used to represent hands accross all players. This is a tool for the game and not for
    """

    def __init__(self):
        self.cards = []

    def push(self, card: Card):
        self.cards.append(card)

    def pop(self, index: int):
        return self.cards.pop(index)

    def get(self, index: int):
        return self.cards[index]
