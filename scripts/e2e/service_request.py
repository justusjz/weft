#!/usr/bin/env python3
"""A request to `weft service run`, as the desktop app sends it.

    service_request.py '{"command": "networks"}' [expression]

Prints the answer, or what the Python expression makes of it (`r` is the
answer, `n` its networks by name). Exits with 1 if the answer isn't ok.
"""

import json
import os
import socket
import sys

UNIX = "/run/weft-service/service.sock"
if sys.platform == "darwin" or "bsd" in sys.platform:
    UNIX = "/var/run/weft-service/service.sock"


def ask(request: dict) -> dict:
    line = json.dumps(request).encode() + b"\n"
    if os.name == "nt":
        # as a file: enough for one line each way
        with open(r"\\.\pipe\weft-service", "r+b", buffering=0) as pipe:
            pipe.write(line)
            answer = b""
            while not answer.endswith(b"\n"):
                part = pipe.read(65536)
                if not part:
                    break
                answer += part
    else:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(60)
            s.connect(UNIX)
            s.sendall(line)
            answer = b""
            while part := s.recv(65536):
                answer += part
    return json.loads(answer)


if __name__ == "__main__":
    r = ask(json.loads(sys.argv[1]))
    n = {x["name"]: x for x in (r.get("networks") or {}).get("networks", [])}
    print(eval(sys.argv[2]) if len(sys.argv) > 2 else json.dumps(r))
    sys.exit(0 if r["ok"] else 1)
