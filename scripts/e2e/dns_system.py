"""End-to-end test of the DNS zones on macOS, Windows and FreeBSD: a node
with the zones `internal` and `example.com`, and the lighthouse that answers
for them, both on this machine. Names are looked up as programs do, through
the system. Changes the machine's DNS settings (and restores them): for CI's
machines and VMs, as root or Administrator, with a network.

    cargo build --release
    sudo python3 -I scripts/e2e/dns_system.py target/release/weft
"""

import os
import signal
import subprocess
import sys
import tempfile
import time

WINDOWS = sys.platform == "win32"
MACOS = sys.platform == "darwin"
FREEBSD = sys.platform.startswith("freebsd")
RESOLV_CONF = "/etc/resolv.conf"
POLICY = r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig"
LOCAL = r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig"
# where the system tells names apart, it asks us only for the zones' names
SPLITS = WINDOWS or MACOS

weft = os.path.abspath(sys.argv[1])
work = tempfile.mkdtemp()
os.chdir(work)
nodes = {}


def output(*args, check=False):
    done = subprocess.run(args, capture_output=True, text=True, errors="replace")
    if check and done.returncode != 0:
        fail(f"{args}: {done.stdout}{done.stderr}")
    return done.stdout + done.stderr


def system_dns():
    """The system's settings, as far as Weft changes them."""
    if WINDOWS:
        return "\n".join(output("reg", "query", key, "/s") for key in (LOCAL, POLICY))
    if MACOS:
        # without those for mDNS, and what Weft asked for
        resolvers = output("scutil", "--dns").split("\n\n")
        shown = subprocess.run(
            ["scutil"],
            input="list State:/Network/Service/dev.nefario.weft.*\n",
            capture_output=True,
            text=True,
        ).stdout
        return "\n\n".join(r for r in resolvers if "mdns" not in r) + shown
    with open(RESOLV_CONF) as f:
        return f.read()


def fail(what):
    print(f"FAIL: {what}")
    print("--- the system's DNS\n" + system_dns())
    for name in nodes:
        print(f"--- {name}.log")
        with open(f"{name}.log", errors="replace") as f:
            print(f.read())
    for node in nodes.values():
        node.kill()
    print(f"FAIL: {what}")
    sys.exit(1)


LOOKUP = """
import socket, sys
family = socket.AF_INET6 if sys.argv[2] == "6" else socket.AF_INET
try:
    found = socket.getaddrinfo(sys.argv[1], None, family, socket.SOCK_STREAM)
    print(" ".join(sorted({a[4][0] for a in found})))
except socket.gaierror as e:
    print("none", e)
"""


def lookup(name, family=4):
    """In a process of its own: the C library may have read the settings."""
    if WINDOWS:
        output("ipconfig", "/flushdns")
    elif MACOS:
        output("dscacheutil", "-flushcache")
        output("killall", "-HUP", "mDNSResponder")
    got = subprocess.run(
        [sys.executable, "-I", "-c", LOOKUP, name, str(family)],
        capture_output=True,
        text=True,
    ).stdout.strip()
    return "" if got.startswith("none") else got


def expect(name, want, why, family=4, seconds=25):
    """`want`: the addresses, or whether there are any."""
    start = time.time()
    while True:
        got = lookup(name, family)
        if got == want or want is True and got:
            print(f"{name}: {got or '(none)'} ({why}, {time.time() - start:.1f} s)", flush=True)
            return
        if time.time() - start > seconds:
            fail(f"{name}: got {got!r}, want {want!r} ({why})")
        time.sleep(0.5)


def wait_for(what, condition, seconds=20):
    start = time.time()
    while not condition():
        if time.time() - start > seconds:
            fail(what)
        time.sleep(0.2)


def log(name):
    with open(f"{name}.log", errors="replace") as f:
        return f.read()


def configure(name, zones=()):
    number = {"lighthouse": 1, "home": 2, "second": 3}[name]
    api = rf"\\.\pipe\weft-{name}" if WINDOWS else f"{work}/{name}.sock"
    # an AppContainer can't reach the lighthouse on the same machine; there's
    # no sandbox on FreeBSD yet
    sandbox = "true" if MACOS else "false"
    text = f"""
listen = "127.0.0.1:{4240 + number}"
certificate = '{name}.crt'
key = '{name}.key'
ca = ['ca.crt']
lock_memory = false
sandbox = {sandbox}
local_api = '{api}'
report_interval = 1
"""
    if WINDOWS:
        text += f'tun_name = "weft-{name}"\n'
    if number == 1:
        text += 'am_lighthouse = true\n[dns.serve]\nzone = "internal"\n'
    else:
        text += 'lighthouses = ["fd00::1"]\n[hosts]\n"fd00::1" = ["127.0.0.1:4241"]\n'
    if zones:
        names = ", ".join(f'"{z}"' for z in zones)
        text += (
            f"[dns]\nresolver = true\n[[dns.forward]]\nzones = [{names}]\n"
            'servers = ["fd00::1"]\n'
        )
    with open(f"{name}.toml", "w") as f:
        f.write(text)


def start(name):
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if WINDOWS else 0
    with open(f"{name}.log", "a") as f:
        nodes[name] = subprocess.Popen(
            [weft, "run", "--config", f"{name}.toml"], stderr=f, creationflags=flags
        )


def stop(name):
    nodes[name].send_signal(signal.CTRL_BREAK_EVENT if WINDOWS else signal.SIGTERM)
    if nodes[name].wait(30) != 0:
        fail(f"{name} exited with an error")


def reload(name):
    output(weft, "reload", "--config", f"{name}.toml", check=True)


def queries():
    for line in output(weft, "status", "dns", "--config", "home.toml", check=True).splitlines():
        if line.split()[:1] == ["queries"]:
            return int(line.split()[1])
    return 0


def is_set():
    text = system_dns()
    return any(mark in text for mark in ("fd98:fb49:5e44::53", "100.100.100.53"))


output(weft, "ca", "--unencrypted", "--name", "e2e CA", check=True)
for number, name in enumerate(("lighthouse", "home", "second"), 1):
    output(weft, "keygen", "--out", name, check=True)
    output(
        weft, "sign", "--ca-key", "ca.key", "--valid-for", "1d", "--public-key", f"{name}.pub",
        "--name", name, "--addresses", f"fd00::{number}/64,10.42.0.{number}/24",
        "--hostnames", name, check=True,
    )  # fmt: skip
before = system_dns()
configure("lighthouse")
configure("home", ["internal", "example.com"])
expect("www.example.com", True, "before")
expect("home.internal", "", "before")
start("lighthouse")
time.sleep(1)
start("home")

expect("home.internal", "10.42.0.2", "from the lighthouse")
if MACOS and "Request AAAA records" not in system_dns():
    # a Mac without an IPv6 connection (as CI's) doesn't ask for them: ours
    # would answer
    answer = output("dig", "+short", "@fd98:fb49:5e44::53", "home.internal", "AAAA").strip()
    if answer != "fd00::2":
        fail(f"home.internal's IPv6 address: {answer}")
else:
    expect("home.internal", "fd00::2", "from the lighthouse", family=6)
expect("lighthouse.internal", "10.42.0.1", "from the lighthouse")
expect("www.example.com", True, "the lighthouse doesn't know it: from the system's servers")
if "fallbacks" not in output(weft, "status", "dns", "--config", "home.toml"):
    fail("www.example.com didn't go through Weft")
if SPLITS:
    asked = queries()
    expect("www.wikipedia.org", True, "not a zone's")
    if queries() != asked:
        fail("Weft was asked for a name outside its zones")
    lookup("example.com")
    if queries() == asked:
        fail("Weft wasn't asked for a zone's own name")
else:
    expect("www.wikipedia.org", True, "not a zone's")

print("- a second network", flush=True)
configure("second", ["other"])
start("second")
wait_for("no message about it", lambda: "Only one network per machine" in log("second"))
expect("home.internal", "10.42.0.2", "with a second network")
stop("second")
expect("home.internal", "10.42.0.2", "after a second network")

print("- reloads", flush=True)
configure("home")
reload("home")
if is_set():
    fail("the settings are left, without zones")
expect("home.internal", "", "without the zone")
expect("www.example.com", True, "without the zone")
configure("home", ["internal"])
reload("home")
expect("home.internal", "10.42.0.2", "the zone is back")

if FREEBSD:
    print("- with resolvconf", flush=True)
    if not before.startswith("# Generated by resolvconf"):
        fail(f"this system's resolv.conf isn't resolvconf's: {before}")
    if "# weft: " not in output("resolvconf", "-l") or os.path.exists(RESOLV_CONF + ".before-weft"):
        fail("resolvconf wasn't told")
    print("- someone else writes resolv.conf", flush=True)
    with open(RESOLV_CONF, "w") as f:
        f.write(before)
    wait_for("not ours again", is_set)
    expect("home.internal", "10.42.0.2", "again")
if WINDOWS:
    print("- rules from a group policy", flush=True)
    theirs = POLICY + r"\{11111111-2222-3333-4444-555555555555}"
    for args in (
        ("Version", "REG_DWORD", "2"),
        ("Name", "REG_MULTI_SZ", ".corp.example"),
        ("GenericDNSServers", "REG_SZ", "192.0.2.1"),
        ("IPSECCARestriction", "REG_SZ", ""),
        ("ConfigOptions", "REG_DWORD", "8"),
    ):
        output("reg", "add", theirs, "/f", "/v", args[0], "/t", args[1], "/d", args[2], check=True)
    wait_for("not in the policy", lambda: "Weft: weft-home" in output("reg", "query", POLICY, "/s"))
    expect("home.internal", "10.42.0.2", "with a policy")
    output("reg", "delete", theirs, "/f", check=True)
    wait_for(
        "still in the policy", lambda: "Weft: weft-home" in output("reg", "query", LOCAL, "/s")
    )
    expect("home.internal", "10.42.0.2", "without the policy")

print("- stopped", flush=True)
stop("home")
if is_set():
    fail("the settings are left")
expect("www.example.com", True, "without Weft")
if FREEBSD and system_dns() != before:
    fail("resolv.conf isn't as before")

print("- killed", flush=True)
start("home")
expect("home.internal", "10.42.0.2", "to be killed")
if "nothing to restore" not in output(weft, "restore-dns", check=True) or not is_set():
    fail("restore-dns changed a running node's settings")
nodes["home"].kill()
nodes["home"].wait()
if MACOS:
    wait_for("the settings outlive Weft", lambda: not is_set())
else:
    if not is_set():
        fail("who restored the settings?")
    # the adapter goes a little after its process
    wait_for("not restored", lambda: output(weft, "restore-dns").startswith("restored"))
    if is_set():
        fail("the settings are left after restore-dns")
expect("www.example.com", True, "after it was killed")
# the next start restores them, too
start("home")
expect("home.internal", "10.42.0.2", "to be killed again")
nodes["home"].kill()
nodes["home"].wait()
time.sleep(2)
configure("home")
start("home")
wait_for("not restored at the start", lambda: not is_set())
expect("www.example.com", True, "restored at the start")
stop("home")
stop("lighthouse")
print("--- home.log\n" + log("home"))
print("PASS")
