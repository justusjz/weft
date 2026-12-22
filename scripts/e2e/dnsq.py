"""A tiny DNS client for hostnames.sh: asks SERVER (port 53) for NAME's
addresses, over UDP or with --tcp over TCP, and prints them sorted, or the
rcode's name if there are none. Exits with 1 if nothing came back.

    python3 -I dnsq.py [--tcp] [--aaaa] SERVER NAME
"""

import argparse
import random
import socket
import struct
import sys

RCODES = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}


def read_exact(conn, n):
    data = b""
    while len(data) < n:
        more = conn.recv(n - len(data))
        if not more:
            raise OSError("closed")
        data += more
    return data


def ask(server, name, rtype, tcp):
    qid = random.randrange(65536)
    labels = b"".join(bytes([len(l)]) + l.encode() for l in name.split("."))
    question = labels + b"\0" + struct.pack("!HH", rtype, 1)
    msg = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + question
    if tcp:
        with socket.create_connection((server, 53), timeout=3) as conn:
            conn.sendall(struct.pack("!H", len(msg)) + msg)
            length = struct.unpack("!H", read_exact(conn, 2))[0]
            reply = read_exact(conn, length)
    else:
        family = socket.AF_INET6 if ":" in server else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(3)
            # only takes replies from the address it asked
            sock.connect((server, 53))
            sock.send(msg)
            reply = sock.recv(65535)
    rid, flags, _, answers = struct.unpack("!HHHH", reply[:8])
    if rid != qid:
        raise OSError("wrong ID")
    if answers == 0:
        return RCODES.get(flags & 0xF, str(flags & 0xF))
    # our server's records: a compressed name, then 10 bytes and the address
    pos, size = 12 + len(question), 4 if rtype == 1 else 16
    family = socket.AF_INET if rtype == 1 else socket.AF_INET6
    found = []
    for _ in range(answers):
        found.append(socket.inet_ntop(family, reply[pos + 12 : pos + 12 + size]))
        pos += 12 + size
    return " ".join(sorted(found))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tcp", action="store_true")
    parser.add_argument("--aaaa", action="store_true")
    parser.add_argument("server")
    parser.add_argument("name")
    args = parser.parse_args()
    try:
        print(ask(args.server, args.name, 28 if args.aaaa else 1, args.tcp))
    except OSError as e:
        print(f"no answer: {e}")
        sys.exit(1)


main()
