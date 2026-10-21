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
