import socket, sys, time
mode = sys.argv[1]
if mode == "server":
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # IPv4 too (FreeBSD's default is IPv6 only)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind(("::", int(sys.argv[2]))); s.listen(8)
    while True:
        c, _ = s.accept()
        total, start = 0, time.time()
        buf = bytearray(1 << 20)
        while True:
            n = c.recv_into(buf)
            if n == 0: break
            total += n
        dt = time.time() - start
        print(f"server: {total*8/dt/1e9:.2f} Gbit/s ({total/1e9:.2f} GB in {dt:.1f}s)", flush=True)
        c.close()
else:
    host, port, secs = sys.argv[2], int(sys.argv[3]), float(sys.argv[4])
    c = socket.create_connection((host, port))
    data = b"\xab" * (1 << 20)
    total, start = 0, time.time()
    while time.time() - start < secs:
        c.sendall(data); total += len(data)
    c.shutdown(socket.SHUT_WR); c.recv(1); c.close()
    dt = time.time() - start
    print(f"client: {total*8/dt/1e9:.2f} Gbit/s", flush=True)
