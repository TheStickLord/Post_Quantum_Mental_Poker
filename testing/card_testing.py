import sys
from pathlib import Path

project_root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(project_root))
from card_crypto.crypto_classes import Card, GenerateBGVScheme

bgv = GenerateBGVScheme()
public_pks = []
private_pks = []

for _ in range(10):
    keys = bgv.KeyGen()

    public_pks.append(keys.public)
    private_pks.append(keys.private)

new_card = Card(10, 52, 10, public_pks, bgv)