"""End-to-end test of the service behind the desktop app on macOS, Windows
and FreeBSD, where the networks are its own processes: a network is
imported, connected, survives a crash of its node and a restart of the
service, and stops with it. For CI's machines and VMs, as root or
Administrator (Linux: see service.sh).

    cargo build --release
    sudo python3 -I scripts/e2e/service_system.py target/release/weft
"""

import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import time

WINDOWS = sys.platform == "win32"
MACOS = sys.platform == "darwin"
STATE = r"C:\ProgramData\weft" if WINDOWS else "/var/lib/weft"

here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("request", os.path.join(here, "service_request.py"))
client = importlib.util.module_from_spec(spec)
spec.loader.exec_module(client)

built = os.path.abspath(sys.argv[1])
work = tempfile.mkdtemp()
os.chdir(work)
service = None


def run(*args, ok=True):
    done = subprocess.run(args, capture_output=True, text=True, errors="replace")
    if ok and done.returncode != 0:
        fail(f"{args}: {done.stdout}{done.stderr}")
    return done.stdout + done.stderr


def fail(what):
    print(f"FAIL: {what}")
    for path in ("service.log", "/var/log/weft-service.log"):
        if os.path.exists(path):
            with open(path, errors="replace") as f:
                print(f"--- {path}\n" + f.read()[-6000:])
    try:
        print(client.ask({"command": "networks"}))
        print(client.ask({"command": "log", "network": "home"}))
    except Exception as e:
        print(e)
    if WINDOWS:
        print(run("sc.exe", "queryex", "WeftService", ok=False))
    if service:
        # and its networks with it; else whoever reads our output waits
        service.terminate()
    print(f"FAIL: {what}")
    sys.exit(1)


def ask(command, ok=True, **arguments):
    answer = client.ask({"command": command, **arguments})
    if answer["ok"] != ok:
        fail(f"{command} {arguments}: {answer}")
    return answer


def home():
    try:
        networks = ask("networks")["networks"]["networks"]
    except OSError:
        return None
    return next((n for n in networks if n["name"] == "home"), None)


def wait_for(what, condition, seconds=30):
    start = time.time()
    while not condition():
        if time.time() - start > seconds:
            fail(what)
        time.sleep(0.3)
    print(f"{what[:-1] if what.endswith('?') else what}: ok ({time.time() - start:.1f} s)", flush=True)


def answers():
    try:
        client.ask({"command": "networks"})
        return True
    except OSError:
        return False


def nodes():
    """The nodes' processes: not the service's own."""
    if WINDOWS:
        script = (
            "Get-CimInstance Win32_Process -Filter \"Name='weft.exe'\" | "
            "Where-Object CommandLine -like '*--network*' | ForEach-Object ProcessId"
        )
        found = run("powershell.exe", "-NoProfile", "-Command", script, ok=False).split()
        return [int(p) for p in found if p.isdigit()]
    # not its sandboxed child, which has other arguments or none
    lines = run("ps", "-axww", "-o", "pid=", "-o", "command=").splitlines()
    return [int(l.split()[0]) for l in lines if " run " in l and " --network home" in l]


def kill(pid):
    if WINDOWS:
        run("taskkill", "/F", "/PID", str(pid))
    else:
        os.kill(pid, 9)


# where only administrators can write
if WINDOWS:
    directory = r"C:\Program Files\Weft"
elif MACOS:
    directory = "/usr/local/libexec/weft-test"
else:
    directory = "/usr/local/sbin"
os.makedirs(directory, exist_ok=True)
weft = os.path.join(directory, os.path.basename(built))
shutil.copy(built, weft)
if MACOS:
    # Homebrew's owner has /usr/local on some of these machines
    print("- refuses to install where others can write")
    refused = subprocess.run([built, "service", "install"], capture_output=True, text=True)
    if refused.returncode == 0 or "who would then control" not in refused.stderr:
        fail(f"it installed from the build directory: {refused}")
    for path in ("/usr/local", "/usr/local/libexec", directory, weft):
        os.chown(path, 0, 0)
        os.chmod(path, 0o755)


def start():
    global service
    if WINDOWS or MACOS:
        print(run(weft, "service", "install"), end="")
    else:
        service = subprocess.Popen([weft, "service", "run"], stderr=open("service.log", "a"))


def stop():
    if WINDOWS or MACOS:
        print(run(weft, "service", "uninstall"), end="")
    else:
        service.terminate()
        service.wait(20)


print("- start")
start()
wait_for("the service answers", answers)
answer = ask("networks")
if not answer["networks"]["manage"] or answer["networks"]["networks"]:
    fail(f"not an administrator, or networks: {answer}")

print("- import")
run(weft, "ca", "--unencrypted", "--name", "e2e CA")
run(weft, "keygen", "--out", "home")
run(weft, "sign", "--ca-key", "ca.key", "--valid-for", "1d", "--public-key", "home.pub", "--name",
    "home", "--addresses", "fd00::2/64,10.42.0.2/24")
inline = {name: open(name).read() for name in ("home.crt", "home.key", "ca.crt")}
sandbox = "true" if MACOS else "false"
text = f"""# made elsewhere
listen = "[::]:4242"
lock_memory = false
sandbox = {sandbox}
certificate = '''
{inline["home.crt"]}'''
key = '''
{inline["home.key"]}'''
ca = ['''
{inline["ca.crt"]}''']
"""
ask("import", ok=False, label="Home", text="listen = 1")
ask("import", label="Home", text=text)
network = home()
if network["state"] != "stopped" or network["label"] != "Home":
    fail(f"imported: {network}")

print("- connect")
ask("connect", network="home")
wait_for("it connects", lambda: (home() or {}).get("state") == "connected")
status = ask("status", network="home")["status"]
if status["node"]["name"] != "home":
    fail(f"its status: {status}")
if " INFO started " not in ask("log", network="home")["log"]:
    fail("its log")
ask("add_rule", network="home", proto="tcp", port="8080")
rules = home()["inbound"]
if [(r["proto"], r["port"]) for r in rules] != [("tcp", "8080")]:
    fail(f"its rules: {rules}")
with open(os.path.join(STATE, "home", "config.toml")) as f:
    if "# made elsewhere" not in f.read():
        fail("the comment is gone")

print("- the node crashes")
before = nodes()
if not before:
    fail("no process of the network's")
for pid in before:
    kill(pid)
wait_for("it runs again", lambda: (n := nodes()) and not set(n) & set(before))
wait_for("it connects again", lambda: (home() or {}).get("state") == "connected")

print("- the service stops, and starts")
stop()
wait_for("the node stops with it", lambda: not nodes())
start()
wait_for("it connects by itself", lambda: (home() or {}).get("state") == "connected")

print("- disconnect, delete")
ask("disconnect", network="home")
if nodes() or home()["state"] != "stopped":
    fail("it still runs")
ask("delete", network="home")
if home() or os.path.exists(os.path.join(STATE, "home")):
    fail("it's still there")
stop()
print("PASS")
