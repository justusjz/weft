# CryptoVerif models of the handshake

Computational proofs of the handshake with
[CryptoVerif](https://bblanchet.github.io/CryptoVerif/) 2.13. They complement
the Tamarin model in `../weft.spthy`: Tamarin checks the protocol logic in
more detail (CA, certificates, PSK modes), while these models check the
computational assumptions behind key secrecy.

These models describe the XOR key schedule of suites 10 to 13, and with the
m4 macro `HASHED` defined, that of suites 6 to 9 (see "Key Schedule" in
`docs/wire-format.md`). Suites 1 to 5, which use
`HKDF-Extract("weft v1" [|| psk], ss_1 || ... || ss_n)`, are not covered.

## The key schedule

Suites 10 to 13 sign and MAC the messages themselves, as the length-prefixed
pair `(a, b) = len(a) || a || len(b) || b`:

```
t  = (m1, m2)
K  = HMAC_H(ss_1, 1 || t) xor ... xor HMAC_H(ss_n, n || t) [xor HMAC_H(psk, 0xFF || t)]
data keys = HKDF-Expand_H(K, label)
```

The responder signs `(m1, body)`, the initiator `t`. Suites 6 to 9
(`HASHED`) use the hash `th = H(m1, m2)` in place of `t`, also in the
signatures (the responder signs `H(m1, body)`), and Expand over
`label || th`.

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

nnPRF-ODH is the variant without oracles: `HMAC(g^xy, ·)` is a PRF given
`g^x` and `g^y`. DDH together with HMAC being a PRF under a random group
element as its key implies it, without a random oracle.

The following are proved:

- **Key secrecy** of the initiator's and of the responder's key, as
  real-or-random over all fresh sessions at once, including forward secrecy
  and key-compromise impersonation.
- **Injective agreement** in both directions. If an initiator accepts with
  an uncorrupted peer, that peer ran exactly one session with the same
  message 1 and body (including its parameter choice). If a responder
  accepts with an uncorrupted peer, that peer accepted exactly once with the
  same messages and the same key.

The signatures are assumed EUF-CMA (malleable signatures are allowed). For
suites 10 to 13 that is all: the model has no hash function, the signatures
and HMACs take the messages as an injective pair (data constructors). For
suites 6 to 9 (`HASHED`), the hash `H` is also assumed collision resistant
(a keyed family with a public key; the implementation's unkeyed hash can't
be collision resistant in the formal sense, so proofs model it this way). As
in the implementation, their signatures cover hashes: the responder signs
`H(m1, body)`, the initiator `th`, the same value that goes into the keys.
The same proof scripts prove both. The usual statistical
collision bounds hold for fresh exponents, KEM keys and ciphertexts. No proof uses a random oracle; the `pq` library contains no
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
time. A session's key must stay secret (it is tested) if its peer was not
corrupted when it accepted, or if it is matched: an honest partner session
has the same message 1 and body, and the responder got message 1 after the
initiator sent it (otherwise it would have guessed the initiator's fresh
`g^x`). The keys of all other sessions are given to the adversary (they are
revealed), so every session's key is either tested or revealed.

**Partners.** A responder session whose initiator's key is corrupted can
accept first, with message 1 from an honest initiator: the adversary forges
message 3 with the stolen key. The session isn't matched then, so its key is
revealed. But the honest initiator may accept the same transcript later, and
then has the same key. So revealing doesn't depend on the order: the
responder's key is only revealed if no initiator has accepted the transcript
yet, and an initiator whose responder's key was revealed isn't tested. This
is the usual partner rule (a session whose partner's key was revealed isn't
fresh). Mutants that drop either half must fail.

For the Diffie-Hellman proofs, this needs a guess: the initiator of such a
revealed session may later accept a message 2 from the adversary and use its
exponent with the adversary's `g^y`, and nnPRF-ODH can't answer that for an
exponent that is also part of a hidden key. So the scripts guess the tested
session (and its partner) and apply nnPRF-ODH to their exponents only, which
loses a factor of the number of sessions in the bound. The KEM secrecy
scripts guess the tested session too, to apply IND-CPA to its key pair
alone, with the same loss; the PSK proofs need no guess.

**Not claimed.** Those revealed responder sessions (initiator's key
corrupted, message 1 an honest initiator's, not matched) aren't claimed to be
secret. For the adversary to attack one, it holds the initiator's signing key
anyway, so it could just run its own handshake with the responder. Testing
them would be an eCK-style property (a session stays secure as long as the
peer's long-term key and its ephemeral key aren't both compromised), which
Weft doesn't aim for. Leaked ephemeral keys aren't modelled; as only they
enter the key, they would give that session's key away (unless the PSK is
secret). Testing them would also need IND-CCA2 instead of IND-CPA: the
initiator may decapsulate once under a responder key the adversary controls
(with an address collision, see Address Collisions in `docs/wire-format.md`).
Commit b1428f1 has proofs of it for `GOOD=KEM` and `GOOD=PSK` in an earlier
two-party model.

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

## Model

`handshake.m4.ocv` has any number of honest principals, each running any
number of initiator and responder sessions (including with itself), and any
number of adversary-controlled peers. Sessions between different honest
principals, a principal talking to itself, and responder signatures offered
as initiator signatures are all covered.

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
- The PSK's negotiation (`psk_id` in message 1, `psk` in message 2, see
  "Pre-Shared Keys" in `docs/wire-format.md`): the models' PSK term is
  always there. So the `GOOD=PSK` results, which need no signature
  assumption, are those of nodes with `require_psk`. A node without it
  completes a handshake whose message 2 says `psk` false, and that bit is
  only protected by the responder's signature (see "Downgrades" there).
- The order of the components and their tags: the implementation's KEMs
  come first (tags 1, 2, ...) and the elliptic curve last, where the models
  write the Diffie-Hellman term first. Nothing in the proofs depends on it.
- Leakage of ephemeral state, cookies, the data phase and Close.

## Running

Build CryptoVerif 2.13 (it needs OCaml), then:

```
CRYPTOVERIF_DIR=/path/to/cryptoverif2.13 ./run.sh
```

This runs all handshake proofs and mutants for both transcripts (suites 10 to
13 first, then suites 6 to 9, with `hashed_` in front of the names), and all
proofs and checks that some variants of the model can't be
proved:

- with the secrets of every component given to the adversary (`GOOD=NONE`),
  key secrecy must not be provable;
- mutants of the handshake model (the `MUT_*` macros) test a key that
  isn't fresh, count a session as matched by message 1 alone, drop one of
  the signature checks, or drop either half of the partner rule. Each must
  make the affected query fail, so that no proof passes because a branch is
  unreachable or a check is vacuous. One more mutant leaves message 2
  out of the HMACs' input (`MUT_HMAC_M1`): then two responder sessions
  for the same message 1 share a key, and secrecy must fail. The definitions they test are the same
  for every `GOOD`. The partner mutants run with the PSK proofs, which are
  found automatically. The others run with Diffie-Hellman proofs, on a
  variant (`HIDE_EXCLUDED`) where the responder sessions of "Partners" are
  neither tested nor revealed: there the scripts need no guesses and don't
  depend on the shape of the game. `mut_baseline_*` check that the variant
  itself is proved.

A run that ends in an error (e.g. a proof script that no longer matches the
model) counts as a failure either way.
