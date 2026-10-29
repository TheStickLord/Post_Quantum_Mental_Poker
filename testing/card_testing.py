import sys
from pathlib import Path

project_root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(project_root))

from card_crypto.crypto_classes import Card

new_card = Card(10, 3, ...)
new_card.print_matrix()
