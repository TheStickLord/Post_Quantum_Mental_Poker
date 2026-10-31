import pickle
import numpy as np
import secrets

class DeckStack:
    """
    Deck/Stack used as the basis for shared mental poker operations (like shuffling)
    """

    cards = []

    def __init__(data: list, data_block_size: int):
        pass

    def pop():
        return ...

    def push(card):
        pass

class Hand:
    def __init__():
        pass

class Card:
    '''
    The Card class contains the bit shares for each player, represented in a {players * bit_length} matrix.

    Parameters:
        value: int          | This card's value
        max_card_value: int | The max share length (to obscure bit length)
        players: int        | The amount of players in the game
        players_pks: any    | The public key for each player
    '''

    # Constructor -----------------------------------------------------------------------------------------------------
    def __init__(self, value: int, max_card_value: int, players: int, players_pks: any):
        if value < 0:
            raise ValueError("The card {value} must be >= 0")
        if max_card_value < value:
            raise ValueError("The {max_card_value} (or max card space) must be >= {value}")
        if players < 2:
            raise ValueError("The {player} count must be >= 2")
        
        self.shares_matrix = np.zeros((players, len(bin(max_card_value)) - 2), dtype=object) # Initialize the shares matrix
        self.players = players
        self.players_pks = players_pks

        self.__generate_shares(value)
        self.print_matrix() # TODO: Remove after debugging

        for player in range(players):
            self.__encrypt_matrix()
            pass

        #self.print_matrix() # TODO: Remove after debugging


    # Private Methods -------------------------------------------------------------------------------------------------
    def __generate_shares(self, value: int):
        '''
        Creates 'bit shares', list of 1s and 0s selected at random, for each person. Used to represent underlying card data.
        Private function, only used in the Card constructor.

        Parameters:
            value: The initial value.
        '''
        bit_length = self.shares_matrix.shape[1]
        binary_val = format(value, f"0{bit_length}b")

        for row in range(self.players - 1):
            for col in range(bit_length):
                self.shares_matrix[row, col] = secrets.randbits(1)

        for col in range(bit_length):
            result = 0

            for bit in self.shares_matrix[:-1, col]:
                result ^= int(bit)

            self.shares_matrix[-1, col] = int(binary_val[col]) ^ result


    def __encrypt_matrix(self):
        '''
        Encrypts the card data using self.players_pks. Used in initialization of the card.
        '''

        for row in range(self.shares_matrix.shape[0]):
            for col in range(self.shares_matrix.shape[1]):
                self.shares_matrix[row,col] = self.shares_matrix[row,col] #TODO: REPLACE w/ ENCRYPTION!!

    # Public Methods --------------------------------------------------------------------------------------------------
    def mask_card(self):
        '''
        Masks the card data. Used in shuffling.
        '''

        for row in range(self.shares_matrix.shape[0]):
            for col in range(self.shares_matrix.shape[1]):
                self.shares_matrix[row,col] = self.shares_matrix[row,col] #TODO: REPLACE w/ MASKING!!

    def print_matrix(self):
        '''
        Used for debugging; Prints current underlying matrix data.
        '''
        print(self.shares_matrix)