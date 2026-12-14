# CryptoVerif models of the handshake

Computational proofs of the handshake with
[CryptoVerif](https://bblanchet.github.io/CryptoVerif/) 2.13. They complement
the Tamarin model in `../weft.spthy`: Tamarin checks the protocol logic in
more detail (CA, certificates, PSK modes), while these models check the
computational assumptions behind key secrecy.

These models describe the XOR key schedule of suites 6 to 9 (see "Key
Schedule" in `docs/wire-format.md`). Suites 1 to 5, which use
`HKDF-Extract("weft v1" [|| psk], ss_1 || ... || ss_n)`, are not covered.

## The key schedule

```
th = H(m1, m2)
K  = HMAC_H(ss_1, 1 || th) xor ... xor HMAC_H(ss_n, n || th) [xor HMAC_H(psk, 0xFF || th)]
data keys = HKDF-Expand_H(K, label || th)
```

The three HMACs are separate function symbols in the models, since their
keys have different types (KEM shared secret, Diffie-Hellman result, PSK).
CryptoVerif assumes nothing about how such functions relate: the proofs only
use the assumption on the secure component's function, for its own random
key, so they also hold when all three are the same `HMAC_H`, as in the
implementation.

The models stop at `K`. The data keys are one more use of the HMAC PRF, keyed
by `K` (for outputs up to the hash length, HKDF-Expand is a single truncated
HMAC call), so this requires that `K` is used for nothing else.

## What is proved

For each choice of the one component assumed secure (the m4 macro `GOOD`),
with the secrets of all other components given to the adversary:

| `GOOD` | Assumption | CryptoVerif library |
|---|---|---|
| `KEM` | the KEM is IND-CPA, HMAC is a PRF | `pq` (post-quantum sound) |
| `DH`  | nnPRF-ODH for HMAC keyed by `g^xy` | `default` (classical) |
| `PSK` | HMAC is a PRF | `pq` (post-quantum sound) |

the following are proved:

- **Key secrecy** of the initiator's and of the responder's key, as
  real-or-random over all fresh sessions at once, including forward secrecy
  and key-compromise impersonation.
- **Injective agreement** in both directions. If an initiator accepts with
  an uncorrupted peer, that peer ran exactly one session with the same
  message 1 and body (including its parameter choice). If a responder
  accepts with an uncorrupted peer, that peer accepted exactly once with the
  same messages and the same key.

The signatures are assumed EUF-CMA (malleable signatures are allowed), the
transcript hash collision resistant (a keyed family with a public key), and
the usual statistical collision bounds hold for fresh exponents, KEM keys and
ciphertexts. No proof uses a random oracle; the `pq` library contains no
random oracle, ideal cipher or Diffie-Hellman assumptions (Blanchet and
Jacomme, CSF 2024).

A suite with several KEMs is covered by `GOOD=KEM`: the secure KEM is the
modelled one, the others are part of what the adversary knows. A handshake
without a PSK is covered by the runs in which the PSK is given to the
adversary, as it can then compute that term itself.

**IND-CPA.** Each initiator session generates its own KEM key pair and
decapsulates at most once, after verifying the responder's signature; the
implementation guarantees the same (see "One decapsulation per key" in
`docs/wire-format.md`). That is what makes IND-CPA sufficient.

**Freshness.** The adversary may corrupt any principal's signing key at any
time. A session's key must stay secret if its peer was not corrupted when it
accepted, or if it is matched (an honest partner session has the same
message 1 and body). The keys of all other sessions are given to the
adversary.

One kind of responder session is neither tested nor revealed in the main
runs: the initiator's key is corrupted, message 1 comes from an honest
initiator, and the session is not matched when it accepts. For the adversary
to reach it, the honest initiator must also have accepted a message 2 signed
with a responder key the adversary controls. That key must hold the address
in message 1, so in reality this needs an address collision with the honest
responder (see Address Collisions in `docs/wire-format.md`). The initiator
then decapsulates once for the adversary, under the key pair the session
encapsulated to, so IND-CPA no longer suffices. In practice the case matters
little: whoever holds the initiator's signing key can start its own handshake
with the responder and knows that key.

- **Tested (`FULL_KCI`).** In the two-party model these sessions are also
  tested, with the KEM assumed IND-CCA2 (all KEMs in the suites claim it;
  IND-1CCA would suffice, but CryptoVerif's library has no such macro, and a
  hand-written one would be unchecked). Proved for `GOOD=KEM` and
  `GOOD=PSK`; `GOOD=DH` is not proved yet (CryptoVerif needs more guidance
  with nnPRF-ODH, nothing points to an attack). The multi-principal model
  doesn't test them: the same proof gets stuck there on the responder's
  principal index.
- **Not revealed.** Revealing these keys in the main runs would need a partner
  rule that doesn't depend on the order: the initiator may accept the same
  transcript after the responder did, and then has the same key, which the
  main runs test.

**PSK.** With `GOOD=PSK` the proofs show that an adversary without the PSK
learns nothing about fresh keys, even with all KEMs and Diffie-Hellman
broken; these proofs need no signature assumption. The adversary there is an
outsider: a compromised node of the same network knows the network-wide PSK,
and against it only the `KEM` and `DH` results apply.

## The composite signature

`hybrid_signature.m4.ocv` covers the composite signature algorithms (e.g.
algorithm 4, ML-DSA-65 and ECDSA P-384): every component signs the same
message `len(context) || context || algorithm || data`, and a signature is
only valid if all components verify. The composite is EUF-CMA if either
component is (`GOOD=1` or `GOOD=2`, the other component's signing key given
to the adversary), with the secure component's forging probability as the
bound; proved automatically with the `pq` library. This is the assumption the
handshake models make about their one abstract signature scheme. A mutant
that only checks the other component must fail.

## Models

- `handshake.m4.ocv`: any number of honest principals, each running any
  number of initiator and responder sessions (including with itself), and
  any number of adversary-controlled peers.
- `handshake_two_party.m4.ocv`: one honest initiator identity A and one
  honest responder identity B. Same properties, simpler games and tighter
  bounds.

`proofs/` contains the proof scripts that are substituted for `PROOF`. The
PSK secrecy proofs are found automatically. The scripts use the models' own
names where they can (e.g. `eo`, the result of the encapsulation, and `hp_1`,
the responder's principal). Some names can only come from CryptoVerif, such
as the copies `ks_4` that `guess` and `SArename` create, so changes to a model
can still require adjusting the scripts.

## Not modelled

- Certificates and the CA: identities are the signature public keys.
- The address check: the initiator accepts any responder certificate, not
  only one that holds the address in message 1 (`responder`). Several
  certificates can hold the same address (see Address Collisions in
  `docs/wire-format.md`), so this gives the adversary every collision it
  could arrange.
- The composite signature inside the handshake: one abstract EUF-CMA
  scheme there, justified by `hybrid_signature.m4.ocv` (see above).
- Correlated secrets of different components. The tags 1, 2, ..., `0xFF`
  in the implementation guard against them (two equal secrets would
  otherwise give equal terms that cancel); the models' components have
  independent secrets, so they don't need the tags.
- Leakage of ephemeral state, cookies, the data phase and Close.

## Running

Build CryptoVerif 2.13 (it needs OCaml), then:

```
CRYPTOVERIF_DIR=/path/to/cryptoverif2.13 ./run.sh
```

This runs all proofs and checks that some variants of the model can't be
proved:

- with the secrets of every component given to the adversary (`GOOD=NONE`),
  key secrecy must not be provable;
- mutants of the multi-principal model (the `MUT_*` macros) test a key that
  isn't fresh, count a session as matched by message 1 alone, or drop one of
  the signature checks. Each must make the affected query fail, so that no
  proof passes because a branch is unreachable or a check is vacuous. The
  freshness mutants run with the Diffie-Hellman proofs, whose scripts don't
  depend on the shape of the game; the definitions they test are the same
  for every `GOOD`.

A run that ends in an error (e.g. a proof script that no longer matches the
model) counts as a failure either way.
