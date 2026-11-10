import sys
from pathlib import Path
import numpy as np
from openfhe import BINARY, Serialize

project_root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(project_root))
from card_crypto.crypto_classes import Card, DeckStack, GenerateBGVScheme
from card_crypto.crypto_tools import decrypt_share, reconstruct_value

# Change this data! ----------
deck_size = 52
player_count = 6
# ----------------------------

# Create key data
bgv = GenerateBGVScheme()
player_pks = []
player_sks = []

for _ in range(player_count):
    keys = bgv.KeyGen()

    player_pks.append(keys.publicKey)
    player_sks.append(keys.secretKey)


# Create a deck
card_values = list(range(52))

deck = DeckStack(
    data=card_values,
    player_pks=player_pks,
    bgv_context=bgv
    )

print("\nInput Cards/Values:")
print(card_values)

# Pretend Shuffle! ----------

print("\nShuffling Deck for Each Player:")

for player in range(player_count):
    deck.shuffle()
    print(deck.deck_fingerprint())


# Decrypting Cards ----------

print("\nDecrypting Cards:")

dec_cards = []

for _ in range(len(deck.cards)):
    next_card = deck.pop()
    dec_shares_matrix = np.empty(len(next_card.shares_matrix), dtype=object)

    for index, encrypted_share in enumerate(next_card.shares_matrix):
        dec_shares_matrix[index] = decrypt_share(
            encrypted_share, bgv, player_sks[index], next_card.bit_length
        )

    dec_cards.append(int(reconstruct_value(dec_shares_matrix, deck_size)))

dec_cards.sort()
print(dec_cards)

# Checking Deck Validity

print("\nMaking sure all cards in deck:")
missing_card = False
missing_cards = []
for value in range(deck_size):
    if value not in dec_cards:
        missing_card = True
        missing_card.append(value)

if (missing_card):
    print(f"Cards missing!")
    print(missing_cards)
else:
    print("All cards in deck!")


print("\nMaking sure all cards are valid:")
invalid_card = False
invalid_cards = []
for value in dec_cards:
    if value not in range(deck_size):
        invalid_card = True
        invalid_cards.append(value)

if (missing_card):
    print(f"Invalid cards found!")
    print(invalid_cards)
else:
    print("All cards in deck are valid!")

print("")