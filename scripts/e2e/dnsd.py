"""A tiny DNS server for names.sh: answers A queries from a hosts-format
file, which it reads again for every query (so tests can change answers),
AAAA queries with no addresses, and unknown names with NXDOMAIN.

    python3 -I dnsd.py ADDRESS PORT HOSTS_FILE
"""

import socket
import struct
import sys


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
    return struct.pack("!HHHHHH", qid, 0x8180, 1, 1, 0, 0) + question + record


def main():
    address, port, path = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((address, port))
    while True:
        query, peer = sock.recvfrom(1500)
        sock.sendto(answer(query, path), peer)


main()
