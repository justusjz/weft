#!/usr/bin/env python3
"""Check that the lemmas in weft.spthy can actually fail.

Each mutant weakens the protocol in one place (a missing check, a signature
over too little). The real model must verify all lemmas, and each mutant must
falsify at least the lemmas that depend on what it removed. A lemma that
survives a mutant it should catch is too weak, e.g. vacuously true.

The mutants apply to the model's default, the direct transcript of suites
10 to 13; symbolically, the hashed one of suites 6 to 9 is the same.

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
    "agreement_initiator_transcript",
    "malleable_transcript",
    "aead_downgrade",
    "secrecy_psk_initiator",
    "secrecy_psk_responder",
    "executable",
]

# name -> (replacements, lemmas expected to fail)
MUTANTS = {
    "original": ([], set()),
    "R_no_cert_check": (
        [(
            "  --[ Eq(verify(caSigA, certificateSigned(addrsA, pkA), pk(~caA)), true)\n"
            "    , RRunning(",
            "  --[ RRunning(",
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
        # agreement_initiator_transcript too: an insider for another address
        # can then sign anything.
        {"secrecy_initiator", "agreement_initiator", "agreement_initiator_transcript",
         "aead_downgrade"},
    ),
    # Certificates from any CA, not just the trusted ones.
    "I_no_trust_check": (
        [("  , !Trusts(~signingKey, ~caB)", "  , !CA(~caB)")],
        {"secrecy_initiator", "agreement_initiator", "agreement_initiator_transcript",
         "aead_downgrade"},
    ),
    "R_no_trust_check": (
        [("  , !Trusts(~signingKey, ~caA)", "  , !CA(~caA)")],
        {"secrecy_responder", "agreement_responder"},
    ),
    "I_no_sig_check": (
        [("    , Eq(verify(sigB, responderSigned(m1, body), pkB), true)\n", "")],
        {"secrecy_initiator", "agreement_initiator", "agreement_initiator_transcript",
         "aead_downgrade"},
    ),
    # The responder's certificate outside what it signs: an attacker can swap
    # it for another certificate of the same key (e.g. from another CA, or
    # with other addresses).
    "R_cert_unsigned": (
        [
            ("      body = <aead, $tunnelR, canonical(ct), certificate(addrsB, ~signingKey, ~issuer),"
             " $used>",
             "      body = <aead, $tunnelR, canonical(ct), $used>"),
            ("      m2 = <body, signature(responderSigned(m1, body), ~signingKey)>",
             "      m2 = <body, certificate(addrsB, ~signingKey, ~issuer),"
             " signature(responderSigned(m1, body), ~signingKey)>"),
            ("      body = <aead, tunnelR, <ct, ctVariant>, certB, used>",
             "      body = <aead, tunnelR, <ct, ctVariant>, used>"),
            ("      m2 = <body, <sigB, variantB>>",
             "      m2 = <body, certB, <sigB, variantB>>"),
        ],
        {"agreement_initiator"},
    ),
    "R_signs_body_only": (
        [(
            "responderSigned(m1, body) = <'weft handshake v3 responder', tr(m1, body)>",
            "responderSigned(m1, body) = <'weft handshake v3 responder', body>",
        )],
        {"agreement_initiator", "agreement_initiator_transcript", "aead_downgrade"},
    ),
    # secrecy_psk_responder takes about ten minutes here (5000 steps).
    "I_signs_m1_only": (
        [(
            "initiatorSigned(m1, m2) = <'weft handshake v3 initiator', tr(m1, m2)>",
            "initiatorSigned(m1, m2) = <'weft handshake v3 initiator', m1>",
        )],
        {"agreement_responder"},
    ),
    # Signatures with only one encoding: then the transcripts can't differ.
    "non_malleable": (
        [("      m2 = <body, <sigB, variantB>>", "      m2 = <body, <sigB, 'canonical'>>")],
        {"malleable_transcript"},
    ),
    # Keys without the transcript (in the HMACs; the v3 labels have none):
    # sessions with different transcripts can then share keys, so revealing
    # one session's keys (identified by th) reveals the other's. secrecy_psk_*: an attacker who can act as
    # responder (here: an insider) encapsulates the same secret to two
    # initiator sessions, which then derive the same keys even with the PSK.
    # secrecy_initiator: the attacker
    # re-encodes message 2, and signs message 3 for the responder's th with
    # the initiator's leaked key; the two partners then have different th,
    # but the same keys.
    "keys_without_transcript": (
        [
            ("xorK(hmac(sharedSecret, <'0x01', t>), hmac(psk, <'0xFF', t>))",
             "xorK(hmac(sharedSecret, '0x01'), hmac(psk, '0xFF'))"),
        ],
        {"secrecy_initiator", "secrecy_psk_initiator", "secrecy_psk_responder"},
    ),
    # Symbolically harmless: the two signed structures differ anyway.
    "same_context_both": (
        [
            ("<'weft handshake v3 responder', tr(m1, body)>",
             "<'weft handshake v3', tr(m1, body)>"),
            ("<'weft handshake v3 initiator', tr(m1, m2)>",
             "<'weft handshake v3', tr(m1, m2)>"),
        ],
        set(),
    ),
}


def prove(path, lemma):
    try:
        out = subprocess.run(
            ["tamarin-prover", "--stop-on-trace=SEQDFS", "--derivcheck-timeout=60",
             f"--prove={lemma}", str(path)],
            capture_output=True, text=True, timeout=1200,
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
