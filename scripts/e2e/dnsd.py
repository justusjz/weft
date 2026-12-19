"""A tiny DNS server for names.sh: answers A queries from a hosts-format
file, which it reads again for every query (so tests can change answers),
AAAA queries with no addresses, and unknown names with NXDOMAIN. Over UDP,
and over TCP too (one query per connection is enough for the tests). An
A answer for a name starting with "big" carries 100 copies of the record,
too large for UDP without EDNS.

    python3 -I dnsd.py ADDRESS PORT HOSTS_FILE
"""

import socket
import struct
import sys
import threading


def lookup(path, name):
    with open(path) as f:
        for line in f:
            words = line.split("#")[0].split()
            if len(words) >= 2 and name in (w.lower() for w in words[1:]):
                return words[0]
    return None


def answer(query, path):
    (qid,) = struct.unpack("!H", query[:2])
    pos, labels = 12, []
    while query[pos]:
        labels.append(query[pos + 1 : pos + 1 + query[pos]].decode().lower())
        pos += 1 + query[pos]
    qtype, _ = struct.unpack("!HH", query[pos + 1 : pos + 5])
    question = query[12 : pos + 5]
    ip = lookup(path, ".".join(labels))
    if ip is None:
        return struct.pack("!HHHHHH", qid, 0x8183, 1, 0, 0, 0) + question
    if qtype != 1:
        return struct.pack("!HHHHHH", qid, 0x8180, 1, 0, 0, 0) + question
    record = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton(ip)
    count = 100 if labels[0].startswith("big") else 1
    return struct.pack("!HHHHHH", qid, 0x8180, 1, count, 0, 0) + question + record * count


def udp_reply(query, path):
    reply = answer(query, path)
    if len(reply) <= 512:
        return reply
    # too large: the header and question only, with TC
    pos = 12
    while reply[pos]:
        pos += 1 + reply[pos]
    flags = struct.unpack("!H", reply[2:4])[0] | 0x0200
    return reply[:2] + struct.pack("!HHHHH", flags, 1, 0, 0, 0) + reply[12 : pos + 5]


def serve_tcp(family, address, port, path):
    listener = socket.socket(family, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((address, port))
    listener.listen()
    while True:
        conn, _ = listener.accept()
        with conn:
            data = b""
            while len(data) < 2 or len(data) < 2 + struct.unpack("!H", data[:2])[0]:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
            if len(data) >= 2:
                reply = answer(data[2:], path)
                conn.sendall(struct.pack("!H", len(reply)) + reply)


def main():
    address, port, path = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    threading.Thread(
        target=serve_tcp, args=(family, address, port, path), daemon=True
    ).start()
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.bind((address, port))
    while True:
        query, peer = sock.recvfrom(1500)
        sock.sendto(udp_reply(query, path), peer)


main()
