# Research

</hr>

## 10/20

From prexisting libs (libtmcg), there appears to be a basic workflow that exists. 

See: https://github.com/HeikoStamer/libtmcg/blob/main/tests/t-poker.cc

I looks like the idea is:

    1. Create pipestream between players (TCP connections)
    2. Generate the game
    3. Generate the deck
    4. Shuffle Protocol
    5. Draw Protocol

The implmentation in t-poker.cc is redicoulously long. An idea API would involve those simple steps but with minimal work from the user/coder. Here is a potential example:

```python
class ZK_Messages(Enum): # Enums for messaging?
    REQUEST_CARD = '"MSG_Type": "Request", "For": "Card"'
    SHOW_CARD = '"MSG_Type": "Show", "For": "Card"'
    START_SHUFFLE = '"MSG_Type": "Start", "For": "Shuffle"'
    PUSH_SHUFFLE = '"MSG_Type": "Push", "For": "Shuffle"'
    ...

class ZK_Game_Handler:

    # Input Member Vars
    playerConnections = ...
    port = ...
    hasher = ...

    deck = ...
    hand = ... # generated for you!
    

    # Status Member Vars
    active_deck = ...       # Possible way to track current deck status?
    status_blockchain = ... # Possible way of tracking previous actions?

    # Initialize with the deck, and the connections to other players
    def __init__(deck=[], port=8000, playerConnections=[], hasher=SHA256):
        ...
        asyncio.start_server()
        asyncio.open_connection()
        ...
    

    # Message request stack
    def read_game_request_stack():
        ...
        # Complete automatic actions
        ...
        return message if not null


    # Checks for cheating
    def check_cheating():
        ...
        return false

    # Shuffle protocol (maybe?)
    def start_shuffle():
        ...

    def continute_shuffle():
        ...


    # Draw protocol (maybe?)
    def request_draw():
        ...
        return string(card)
    

    # Reveal Card protocol
    def show_card():
        ...
        for player in playerconnections:
            player.send(proof)
        ...
    

    # Prove Lack of Card protocol
    def show_no_card():
        ...
        for player in playerconnections:
            player.send(proof)
        ...

```

For the actual cryptography, we should set up a class or function file that handles cryptographic functions. This way we can keep things consise and separated.

</hr>

## 10/30

After briefly researching the encryption scheme used in Schindelhaur's (Goldwasser-Micali-style, GMS) we found that the encryption scheme requires a homomorphic scheme.

GMS works through the following equation:

    c = (r^2 * y^b) % n

    b | the bit (0, or 1)
    n | p*q, the player's public modulus
    y | a public quadric nonresidue (?)
    r | a fresh randomness

    p,q is kept secret by the player

Other encryption methods seem more difficult in terms of construction, and also are already found in other projects (like the geometryxyz/metnal-poker implementation and the libtmcg implementation). In addition, these schemes have less researched proving methods, which ain't good.

Best project direction for producing a more efficient system might just be building out our user friendly API, a easy to use networked add on, and an independent transcript/game verifier. Simple as. Im not a fan of math anyways!

The verifier breakdown:
- Crypto Verifier: Checks that the shuffle proofs, decryption proofs, and signatures are correct
- Game-rule Verifier: Ensures that each player is correctly doing their turn (let the player add a turn order?)
- History Verifier: Ensures that events have the correct order and refrence the expected previous state