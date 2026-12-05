#!/usr/bin/env python3
"""Check that the lemmas in weft.spthy can actually fail.

Each mutant weakens the protocol in one place (a missing check, a signature
over too little). The real model must verify all lemmas, and each mutant must
falsify at least the lemmas that depend on what it removed. A lemma that
survives a mutant it should catch is too weak, e.g. vacuously true.

Usage: verification/mutants.py [MUTANT...]
"""

import pathlib
import subprocess
import sys
import tempfile

MODEL = pathlib.Path(__file__).with_name("weft.spthy")

LEMMAS = [
    "secrecy_initiator",
    "secrecy_responder",
    "agreement_initiator",
    "agreement_responder",
    "aead_downgrade",
    "executable",
]

# name -> (replacements, lemmas expected to fail)
MUTANTS = {
    "original": ([], set()),
    "R_no_cert_check": (
        [(
            "  let certA = <<addrsA, pk(skA)>, sign(certificateSigned(addrsA, pk(skA)), ~caA)>",
            "  let certA = <<addrsA, pk(skA)>, caSigA>",
        )],
        # agreement_initiator too: the responder then records a CA it trusts
        # as the issuer, not the one that signed the certificate.
        {"secrecy_responder", "agreement_responder", "agreement_initiator"},
    ),
    "I_no_address_check": (
        [(
            "  let addrsB = $B + othersB",
            "  let addrsB = othersB",
        )],
        {"secrecy_initiator", "agreement_initiator", "aead_downgrade"},
    ),
    # Certificates from any CA, not just the trusted ones.
    "I_no_trust_check": (
        [("  , !Trusts(~signingKey, ~caB)", "  , !CA(~caB)")],
        {"secrecy_initiator", "agreement_initiator", "aead_downgrade"},
    ),
    "R_no_trust_check": (
        [("  , !Trusts(~signingKey, ~caA)", "  , !CA(~caA)")],
        {"secrecy_responder", "agreement_responder"},
    ),
    "I_no_sig_check": (
        [(
            "      m2 = <body, sign(responderSigned(m1, body), skB)>",
            "      m2 = <body, sigB>",
        )],
        {"secrecy_initiator", "agreement_initiator", "aead_downgrade"},
    ),
    # The responder's certificate outside what it signs: an attacker can swap
    # it for another certificate of the same key (e.g. from another CA, or
    # with other addresses).
    "R_cert_unsigned": (
        [
            ("      body = <aead, $tunnelR, ct, certificate(addrsB, ~signingKey, ~issuer), $used>",
             "      body = <aead, $tunnelR, ct, $used>"),
            ("      m2 = <body, sign(responderSigned(m1, body), ~signingKey)>",
             "      m2 = <body, certificate(addrsB, ~signingKey, ~issuer),"
             " sign(responderSigned(m1, body), ~signingKey)>"),
            ("      body = <aead, tunnelR, ct, certB, used>",
             "      body = <aead, tunnelR, ct, used>"),
            ("      m2 = <body, sign(responderSigned(m1, body), skB)>",
             "      m2 = <body, certB, sign(responderSigned(m1, body), skB)>"),
        ],
        {"agreement_initiator"},
    ),
    "R_signs_body_only": (
        [(
            "responderSigned(m1, body) = <'weft handshake v1 responder', h(<m1, body>)>",
            "responderSigned(m1, body) = <'weft handshake v1 responder', h(body)>",
        )],
        {"agreement_initiator", "aead_downgrade"},
    ),
    "I_signs_m1_only": (
        [(
            "initiatorSigned(m1, m2) = <'weft handshake v1 initiator', h(<m1, m2>)>",
            "initiatorSigned(m1, m2) = <'weft handshake v1 initiator', h(m1)>",
        )],
        {"agreement_responder"},
    ),
    # Symbolically harmless: the two signed structures differ anyway.
    "same_context_both": (
        [
            ("<'weft handshake v1 responder', h(<m1, body>)>",
             "<'weft handshake v1', h(<m1, body>)>"),
            ("<'weft handshake v1 initiator', h(<m1, m2>)>",
             "<'weft handshake v1', h(<m1, m2>)>"),
        ],
        set(),
    ),
}


def prove(path, lemma):
    try:
        out = subprocess.run(
            ["tamarin-prover", f"--prove={lemma}", str(path)],
            capture_output=True, text=True, timeout=300,
        ).stdout
    except subprocess.TimeoutExpired:
        return "timeout"
    line = next((l for l in out.splitlines() if l.strip().startswith(lemma + " ")), "")
    if "verified" in line:
        return "verified"
    if "falsified" in line:
        return "falsified"
    return "?"


def main():
    selected = sys.argv[1:] or list(MUTANTS)
    source = MODEL.read_text()
    ok = True
    with tempfile.TemporaryDirectory() as tmp:
        for name in selected:
            replacements, expected = MUTANTS[name]
            text = source
            for old, new in replacements:
                if text.count(old) != 1:
                    sys.exit(f"{name}: pattern not found exactly once: {old}")
                text = text.replace(old, new)
            path = pathlib.Path(tmp) / f"{name}.spthy"
            path.write_text(text)
            results = {l: prove(path, l) for l in LEMMAS}
            falsified = {l for l, r in results.items() if r == "falsified"}
            good = falsified == expected and all(
                r == "verified" for l, r in results.items() if l not in expected)
            ok &= good
            print(f"{'ok  ' if good else 'FAIL'} {name}: "
                  + ", ".join(f"{l}={r}" for l, r in results.items()), flush=True)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
