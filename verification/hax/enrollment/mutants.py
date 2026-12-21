#!/usr/bin/env python3
"""Checks that the extracted enrollment model notices broken code: each
mutant removes a check from the server's or the client's decisions, the
model is extracted again, and the main query (no removal without a leaked
key, unless the clock went back) must no longer be proved (see README.md).

Each mutant runs in a temporary git worktree (HEAD, with the working
tree's changes copied in), so the working tree itself is never changed.
Needs the same environment as extract.sh and check.sh (hax and its
engine, ProVerif, HAX_DIR).

Usage: verification/hax/enrollment/mutants.py [MUTANT...]
"""

import os
import pathlib
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent.parent
SERVER = "crates/weft-enroll/src/server.rs"
AGENT = "src/enroll/agent.rs"

# the verdicts of check.sh: the main query, then the two that are unknown
# anyway
ORIGINAL = "true unknown unknown"
BROKEN = "unknown unknown unknown"
# name -> (file, text to remove, replacement, expected verdicts)
MUTANTS = {
    "original": (None, None, None, ORIGINAL),
    # a challenge from before the last renewal counts as fresh: a request
    # held back during a renewal removes the device
    "server_challenge_before_renewal": (
        SERVER,
        "ours && time > after && time <= now",
        "ours && time <= now",
        BROKEN,
    ),
    # no challenge needed: any request kept from before removes the device
    "server_no_challenge": (
        SERVER,
        """    if !challenges.fresh(request.challenge.as_deref(), now, after) {
        return KeyVerdict::Challenge;
    }
""",
        "    let _ = (challenges, now, after);\n",
        BROKEN,
    ),
    # a retry of the Renew that replaced the key (its answer got lost)
    # counts as a conflict
    "server_no_renewal_retry": (
        SERVER,
        """    if renewal_retry(device, request) {
        return KeyVerdict::Retry;
    }
""",
        "",
        BROKEN,
    ),
    # the client polls with its old key while its new one waits for the
    # certificate (e.g. after a `reauth` an interceptor made up)
    "client_polls_while_renewing": (
        AGENT,
        "waiting || (due && !reauth)",
        "due && !reauth",
        BROKEN,
    ),
}


def run(name, path, old, new, expected):
    tree = ROOT / "target" / "hax" / "mutants" / f"enrollment-{name}"
    out = ROOT / "target" / "hax" / "mutants" / f"enrollment-{name}-proverif"
    if tree.exists():
        subprocess.run(["git", "worktree", "remove", "--force", str(tree)], cwd=ROOT)
    subprocess.run(["git", "worktree", "add", "--detach", "-q", str(tree), "HEAD"],
                   cwd=ROOT, check=True)
    try:
        changed = subprocess.run(
            "git diff --name-only HEAD; git ls-files --others --exclude-standard",
            shell=True, cwd=ROOT, check=True, capture_output=True, text=True).stdout.split()
        for changed_path in changed:
            if (ROOT / changed_path).is_file():
                (tree / changed_path).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / changed_path, tree / changed_path)
        if path is not None:
            code = (ROOT / path).read_text()
            if code.count(old) != 1:
                return f"FAIL  {name}: the code to remove isn't found exactly once"
            (tree / path).write_text(code.replace(old, new))
        env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "target" / "hax" / "mutants-target"))
        extract = subprocess.run(
            [str(tree / "verification/hax/enrollment/extract.sh"), str(out)],
            cwd=tree, env=env, capture_output=True, text=True)
        if extract.returncode != 0:
            return f"FAIL  {name}: extraction failed\n{extract.stderr[-2000:]}"
        env = dict(os.environ, EXPECTED=expected)
        check = subprocess.run([str(HERE / "check.sh"), str(out)], cwd=HERE, env=env,
                               capture_output=True, text=True)
        if check.returncode != 0:
            return f"FAIL  {name}\n{check.stdout}{check.stderr}"
        return f"ok    {name} ({expected})"
    finally:
        subprocess.run(["git", "worktree", "remove", "--force", str(tree)], cwd=ROOT)
        shutil.rmtree(out, ignore_errors=True)


def main():
    names = sys.argv[1:] or list(MUTANTS)
    failed = False
    for name in names:
        result = run(name, *MUTANTS[name])
        print(result, flush=True)
        failed |= not result.startswith("ok")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
