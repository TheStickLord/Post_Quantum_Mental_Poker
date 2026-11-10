import sys
from pathlib import Path
import numpy as np
from openfhe import BINARY, Serialize

project_root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(project_root))
from card_crypto.crypto_classes import Card, GenerateBGVScheme
from card_crypto.crypto_tools import decrypt_share, reconstruct_value

# Test 1 -------------------------------------------------------------------------------------------------------------

# Change this data! ----------
original_value = 13
deck_size = 52
player_count = 6
masking_times = 20

print_every_x_masks = masking_times / 5
# ----------------------------

bgv = GenerateBGVScheme()
player_pks = []
player_sks = []

for _ in range(player_count):
    keys = bgv.KeyGen()

    player_pks.append(keys.publicKey)
    player_sks.append(keys.secretKey)

print("\nEncrypted Card Data:")
new_card = Card(original_value, deck_size, len(player_pks), player_pks, bgv) # <- This is our card
new_card.print_matrix()                                                      # This is what it looks like

for i in range(masking_times): # Mask card multiple times to simulate in game masking
    new_card.mask_card()
    if (i+1) % print_every_x_masks == 0 or i == masking_times - 1:
        print("\nMask " + str(i + 1) + ":")
        new_card.print_matrix() # It should look different now!

dec_shares_matrix = np.empty(len(player_pks), dtype=object)

print("\nDecrypting:")
for index in range(len(new_card.shares_matrix)):
    dec_shares_matrix[index] = decrypt_share(new_card.shares_matrix[index], bgv, player_sks[index], new_card.bit_length)
    print(f"share{index} decrypted: {dec_shares_matrix[index]}")

print("\nFinal input and output Data:")
print(f"Original Value: {original_value} \nRecovered Value: {reconstruct_value(dec_shares_matrix, deck_size)}")

size = 0
for share in new_card.shares_matrix:
    payload = Serialize(share, BINARY)
    size += len(payload)

print(f"\nCard Size: {size:,} bytes ({size / 1024:.2f} KiB) ({(size / (1024**2)):.2f} MiB)") 
print(f"This means a deck of {deck_size} cards would be a size {(deck_size * (size / (1024**2))):.2f} MiB")
print("")