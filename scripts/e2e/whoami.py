"""For full-tunnel.sh: says from which address a connection comes.

    python3 -I whoami.py server PORT       answer every TCP connection with it
    python3 -I whoami.py ask HOST PORT     print it, or "none" after 2 seconds
"""

import socket
import sys

if sys.argv[1] == "server":
    port = int(sys.argv[2])
    if socket.has_dualstack_ipv6():
        server = socket.create_server(
            ("::", port), family=socket.AF_INET6, dualstack_ipv6=True
        )
    else:
        server = socket.create_server(("", port))
    while True:
        connection, address = server.accept()
        with connection:
            connection.sendall(address[0].removeprefix("::ffff:").encode())
else:
    try:
        with socket.create_connection((sys.argv[2], int(sys.argv[3])), timeout=2) as s:
            print(s.recv(100).decode() or "none")
    except OSError:
        print("none")
