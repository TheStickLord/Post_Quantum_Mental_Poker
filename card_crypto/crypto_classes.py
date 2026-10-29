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
    The Card class contains the bit shares for each player, represented in a {players * bit_length} matrix
    '''

    def __init__(self, value: int, players: int, players_pks: any):
        self.shares_matrix = np.zeros((players, len(bin(value)) - 2)) # Initialize the shares matrix
        self.players = players
        self.players_pks = players_pks

        for player in range(players):
            self.generate_shares(value)
            # Encrypt shares
            # Build matrix

    def generate_shares(self, value: int):
        '''
        Creates 'bit shares', list of 1s and 0s selected at random, for each person. Used to represent underlying card data.
        '''
        binary_val = bin(value)[2:]
        binary_length = len(binary_val) - 2

        for row in range(self.players - 1):
            for col in range(binary_length):
                self.shares_matrix[row,col] = secrets.choice([0, 1]) # Randomly assign bit shares

        # For the last player, find the correct XOR bits
        for cols in range(binary_length):
            shares = self.shares_matrix[:, cols]
            result = 0

            for share in shares:
                result = result ^ share

            if result != int(binary_val[cols]): # If the last XOR != the real value, set the last players column value to 1
                self.shares_matrix[self.players - 1, cols] = 1

    def print_matrix(self):
        '''
        Used for debugging; Prints underlying data.
        '''
        print(self.shares_matrix)







