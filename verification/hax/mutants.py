#!/usr/bin/env python3
"""Checks that the extracted model notices broken code: each mutant removes
a check from src/controlplane/handshake.rs, the model is extracted again,
and the queries that depend on the check must fail (see README.md).

Each mutant runs in a temporary git worktree (HEAD, with the working tree's
changes copied in), so the working tree itself is never changed. Needs the same
environment as extract.sh and check.sh (hax and its engine, ProVerif,
HAX_DIR).

Usage: verification/hax/mutants.py [MUTANT...]
"""

import os
import pathlib
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
CORE = "src/controlplane/handshake.rs"

# name -> (text to remove, replacement, {analysis: expected verdicts of
# check.sh}). The verdicts are in the order of the analysis's queries (see
# check.sh); core.pv: secrecy (initiator: both keys, responder: both keys),
# agreement (initiator, responder), no AEAD downgrade, agreement on all of
# message 2 (false: malleable signatures), reachability (I, R); psk.pv: PSK
# agreement (I, R), secrecy with the PSK (I: both keys, R: both keys), PSK
# required, PSK downgrade without signatures (false), reachability (I, R).
CORE_VERDICTS = "true true true true true true true false false false"
MUTANTS = {
    "original": (None, None, {"core": CORE_VERDICTS}),
    "initiator_no_signature_check": (
        """        if !peer
            .tbs()
            .public_key
            .verify(responder_context(self.suite), &signed, &outer.signature)
        {
            return Err(HandshakeError::BadSignature);
        }
""",
        "        let _ = (&signed, &outer.signature);\n",
        {"core": "false false true true false true false false false false"},
    ),
    "responder_no_signature_check": (
        """        if !self.peer.tbs().public_key.verify(
            initiator_context(self.suite),
            &transcript,
            &m3.signature,
        ) {
            return Err(HandshakeError::BadSignature);
        }
""",
        "        let _ = &m3.signature;\n",
        {"core": "true true false false true false true false false false"},
    ),
    "initiator_no_address_check": (
        """        if !peer.tbs().has_address(self.peer) {
            return Err(HandshakeError::WrongPeer);
        }
""",
        "",
        {"core": "false false true true false true false false false false"},
    ),
    "initiator_ignores_required_psk": (
        """            (false, _) if self.require_psk => return Err(HandshakeError::PskNotUsed),
""",
        "",
        {"psk": "true true true true true true false false false false"},
    ),
}


def run(name, old, new, expected):
    """expected: {analysis: verdicts}"""
    tree = ROOT / "target" / "hax" / "mutants" / name
    out = ROOT / "target" / "hax" / "mutants" / f"{name}-proverif"
    if tree.exists():
        subprocess.run(["git", "worktree", "remove", "--force", str(tree)], cwd=ROOT)
    subprocess.run(["git", "worktree", "add", "--detach", "-q", str(tree), "HEAD"],
                   cwd=ROOT, check=True)
    try:
        changed = subprocess.run(
            "git diff --name-only HEAD; git ls-files --others --exclude-standard",
            shell=True, cwd=ROOT, check=True, capture_output=True, text=True).stdout.split()
        for path in changed:
            if (ROOT / path).is_file():
                (tree / path).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / path, tree / path)
        code = (ROOT / CORE).read_text()
        if old is not None:
            if code.count(old) != 1:
                return f"FAIL  {name}: the code to remove isn't found exactly once"
            code = code.replace(old, new)
        (tree / CORE).write_text(code)
        env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "target" / "hax" / "mutants-target"))
        extract = subprocess.run([str(tree / "verification/hax/extract.sh"), str(out)],
                                 cwd=tree, env=env, capture_output=True, text=True)
        if extract.returncode != 0:
            return f"FAIL  {name}: extraction failed\n{extract.stderr[-2000:]}"
        env = dict(os.environ, ANALYSES=" ".join(expected))
        for analysis, verdicts in expected.items():
            env[f"EXPECTED_{analysis}"] = verdicts
        check = subprocess.run([str(HERE / "check.sh"), str(out)], cwd=HERE, env=env,
                               capture_output=True, text=True)
        if check.returncode != 0:
            return f"FAIL  {name}\n{check.stdout}{check.stderr}"
        return f"ok    {name} ({'; '.join(f'{a}: {v}' for a, v in expected.items())})"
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
