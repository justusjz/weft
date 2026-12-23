"""Test of a default route through the network on macOS and Windows: whether
the system's traffic goes there, and Weft's own doesn't, through the real
interface. There's only this machine, so the gateway is an address where
nobody answers: with the route, the Internet can't be reached, but Weft
still sends to its peer and looks names up. Cuts the machine off for some
seconds: for CI's machines and VMs, as root or Administrator.

    cargo build --release
    sudo python3 -I scripts/e2e/full_tunnel_system.py target/release/weft
"""

import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time

WINDOWS = sys.platform == "win32"
# asked over TCP by us, and over UDP by Weft
DNS_SERVER = "8.8.8.8"
# TEST-NET-1: nobody's
PEER = "192.0.2.1"
PORT = 4242

weft = os.path.abspath(sys.argv[1])
work = tempfile.mkdtemp()
os.chdir(work)
nodes = {}
capture = None


def output(*args, check=False):
    done = subprocess.run(args, capture_output=True, text=True, errors="replace")
    if check and done.returncode != 0:
        fail(f"{args}: {done.stdout}{done.stderr}")
    return done.stdout + done.stderr


def fail(what):
    print(f"FAIL: {what}")
    if WINDOWS:
        print(output("route", "print"))
    else:
        print(output("netstat", "-rn", "-f", "inet"))
    # first of all, the machine's network back
    for node in nodes.values():
        node.kill()
    for name in nodes:
        print(f"--- {name}.log\n{log(name)}")
    print(f"FAIL: {what}")
    sys.exit(1)


def wait_for(what, condition, seconds=20):
    start = time.time()
    while not condition():
        if time.time() - start > seconds:
            fail(what)
        time.sleep(0.2)
    print(f"ok: {what} ({time.time() - start:.1f} s)", flush=True)


def log(name):
    with open(f"{name}.log", errors="replace") as f:
        return f.read()


def internet():
    """Whether a program reaches the Internet."""
    try:
        socket.create_connection((DNS_SERVER, 53), timeout=2).close()
        return True
    except OSError:
        return False


def local_address():
    """Of the interface with the system's own default route."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((DNS_SERVER, 53))
        return s.getsockname()[0]


def default_routes():
    """The system's, which Weft must leave as they were."""
    if WINDOWS:
        return ""
    lines = output("netstat", "-rn").splitlines()
    return "\n".join(" ".join(w[:4]) for w in map(str.split, lines) if w[:1] == ["default"])


def configure(name, default_route, host_name="weft.invalid", sandbox=True):
    number = {"home": 1, "second": 3}[name]
    api = rf"\\.\pipe\weft-{name}" if WINDOWS else f"{work}/{name}.sock"
    text = f"""
listen = "[::]:{PORT + number - 1}"
certificate = '{name}.crt'
key = '{name}.key'
ca = ['ca.crt']
lock_memory = false
sandbox = {str(sandbox).lower()}
local_api = '{api}'
log_level = "debug"
dns_servers = ["{DNS_SERVER}:53"]
lighthouses = ["10.42.0.2"]
"""
    if WINDOWS:
        text += f'tun_name = "weft-{name}"\n'
    text += f'[hosts]\n"10.42.0.2" = ["{PEER}:{PORT}"]\n'
    # always a name: Weft's DNS client only starts with it
    text += f'"10.42.0.9" = ["{host_name}:{PORT}"]\n'
    if default_route:
        for prefix in ("0.0.0.0/0", "::/0"):
            text += f'[[routes]]\nprefix = "{prefix}"\nvia = "10.42.0.2"\n'
    with open(f"{name}.toml", "w") as f:
        f.write(text)


def start(name):
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if WINDOWS else 0
    with open(f"{name}.log", "w") as f:
        nodes[name] = subprocess.Popen(
            [weft, "run", "--config", f"{name}.toml"], stderr=f, creationflags=flags
        )
    wait_for(f"{name} started", lambda: " INFO started" in log(name))


def stop(name):
    nodes[name].send_signal(signal.CTRL_BREAK_EVENT if WINDOWS else signal.SIGTERM)
    if nodes[name].wait(30) != 0:
        fail(f"{name} exited with an error")


def reload(name):
    output(weft, "reload", "--config", f"{name}.toml", check=True)


def start_capture():
    global capture
    if WINDOWS:
        output("pktmon", "stop")
        output("pktmon", "filter", "remove")
        output("pktmon", "filter", "add", "weft", "-i", PEER, check=True)
        output("pktmon", "start", "--capture", "--file-name", "weft.etl", check=True)
    else:
        interface = re.search(r"interface: (\S+)", output("route", "-n", "get", "default"))[1]
        with open("packets.txt", "w") as f:
            capture = subprocess.Popen(
                ["tcpdump", "-n", "-l", "-i", interface, "udp", "and", "host", PEER],
                stdout=f, stderr=subprocess.DEVNULL,
            )  # fmt: skip
        time.sleep(1)


def captured():
    if WINDOWS:
        output("pktmon", "stop", check=True)
        output("pktmon", "etl2txt", "weft.etl", "--out", "packets.txt", check=True)
    else:
        capture.terminate()
        capture.wait()
    with open("packets.txt", "rb") as f:
        packets = f.read()
    # pktmon writes UTF-16
    wide = packets.startswith(b"\xff\xfe")
    return packets.decode("utf-16" if wide else "utf-8", errors="replace")


def check_node(sandbox):
    print(f"- sandbox = {sandbox}", flush=True)
    configure("home", False, sandbox=sandbox)
    start("home")
    if not internet():
        fail("no Internet without a default route")

    configure("home", True, sandbox=sandbox)
    reload("home")
    wait_for("the system's traffic goes into the tunnel", lambda: not internet())
    # everything from here on is Weft's with the route in place
    start_capture()
    configure("home", True, "github.com", sandbox=sandbox)
    reload("home")
    wait_for(
        "Weft looks a name up past the tunnel",
        lambda: "host name resolved name=github.com" in log("home"),
    )
    time.sleep(6)
    packets = captured()
    if f"{address}.{PORT} > {PEER}.{PORT}" not in packets:
        fail(f"Weft's packets don't go through {address}'s interface:\n{packets[:5000]}")
    if f"10.42.0.1.{PORT} > {PEER}.{PORT}" in packets:
        fail(f"Weft's packets go into the tunnel:\n{packets[:5000]}")
    print("ok: Weft's packets to its peer go past the tunnel", flush=True)
    if internet():
        fail("the default route is gone")


output(weft, "ca", "--unencrypted", "--name", "e2e CA", check=True)
for number, name in ((1, "home"), (3, "second")):
    output(weft, "keygen", "--out", name, check=True)
    output(
        weft, "sign", "--ca-key", "ca.key", "--valid-for", "1d", "--public-key", f"{name}.pub",
        "--name", name, "--addresses", f"fd00::{number}/64,10.42.0.{number}/24", check=True,
    )  # fmt: skip
if not internet():
    fail("this test needs the Internet")
address = local_address()
before = default_routes()

check_node(sandbox=True)
print("- a second network", flush=True)
configure("second", True)
start("second")
wait_for("only one can have it", lambda: "only one at a time can have it" in log("second"))
stop("second")
if internet():
    fail("the second network took the first one's route away")

configure("home", False)
reload("home")
wait_for("the Internet is back without the route", internet)
configure("home", True)
reload("home")
wait_for("the route is back", lambda: not internet())
stop("home")
wait_for("the Internet is back after Weft stopped", internet)
if default_routes() != before:
    fail(f"other default routes than before:\n{before}")

check_node(sandbox=False)
nodes["home"].kill()
nodes["home"].wait()
wait_for("the Internet is back after Weft was killed", internet)
for name in nodes:
    if "can't keep a socket" in log(name) or "can't find the underlying" in log(name):
        fail("errors in the log")
print("--- home.log\n" + log("home"))
print("PASS")
