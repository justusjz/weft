import socket, sys, threading

# TCP and UDP echo, for the end-to-end tests:
#   python3 echo.py server PORT        echo on every address, both protocols
#   python3 echo.py tcp HOST PORT      send 1 MB in one connection, check it comes back
#   python3 echo.py udp HOST PORT      send datagrams, check they come back
mode = sys.argv[1]


def tcp_conn(c):
    with c:
        while True:
            data = c.recv(65536)
            if not data:
                break
            c.sendall(data)


def tcp_server(port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind(("::", port))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=tcp_conn, args=(c,), daemon=True).start()


def udp_server(port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind(("::", port))
    while True:
        data, addr = s.recvfrom(65536)
        s.sendto(data, addr)


if mode == "server":
    port = int(sys.argv[2])
    threading.Thread(target=udp_server, args=(port,), daemon=True).start()
    tcp_server(port)
elif mode == "tcp":
    host, port = sys.argv[2], int(sys.argv[3])
    data = bytes(range(256)) * 4096
    c = socket.create_connection((host, port), timeout=10)
    sender = threading.Thread(target=lambda: (c.sendall(data), c.shutdown(socket.SHUT_WR)))
    sender.start()
    back = bytearray()
    while True:
        chunk = c.recv(65536)
        if not chunk:
            break
        back += chunk
    sender.join()
    c.close()
    print("tcp echo", "ok" if back == data else f"WRONG ({len(back)} of {len(data)} bytes)")
elif mode == "udp":
    host, port = sys.argv[2], int(sys.argv[3])
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(family, socket.SOCK_DGRAM)
    s.settimeout(2)
    s.connect((host, port))
    got = 0
    for i in range(5):
        msg = f"datagram {i}".encode()
        s.send(msg)
        try:
            if s.recv(65536) == msg:
                got += 1
        except socket.timeout:
            pass
    print("udp echo", "ok" if got == 5 else f"WRONG ({got} of 5)")
