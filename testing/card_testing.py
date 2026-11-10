import sys
from pathlib import Path

project_root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(project_root))
from card_crypto.crypto_classes import Card, GenerateBGVScheme

bgv = GenerateBGVScheme()
player_pks = []
player_sks = []

for _ in range(10):
    keys = bgv.KeyGen()

    player_pks.append(keys.publicKey)
    player_sks.append(keys.secretKey)

new_card = Card(10, 52, len(player_pks), player_pks, bgv)
