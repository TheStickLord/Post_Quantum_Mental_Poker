# Research

10/20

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

    class ZK_Game_Handler {
        # Initialize with the deck, and the connections to other players
        ZK_Game_Server(deck=[], playerConnections=[], hasher=SHA256):
            ...
            asyncio.start_server()
            asyncio.open_connection()
            ...
        

        # Message request stack
        def read_game_request_stack():
            ...
            return message if not null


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

    }

    ```
    
