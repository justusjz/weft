# A ProVerif model extracted from the code

The Tamarin model (`../weft.spthy`) and the CryptoVerif models
(`../cryptoverif`) are written by hand from the specification. This model
is extracted from the code instead: [hax](https://github.com/cryspen/hax)
translates the processing of the handshake messages in
`src/controlplane/handshake.rs` into [ProVerif](https://proverif.inria.fr/),
and ProVerif checks it symbolically. A change to that code changes the model,
so the proofs follow the code, not a description of it.

## How it works

- `extract.sh` runs hax on the handshake core: `Initiator::start`,
  `Initiator::check_message_2` and `accept`, `respond_with` (what `respond`
  does), and `Responder::check_message_3` and `accept`, with the types they use. Every Rust function
  becomes a ProVerif function, every value a `bitstring`. The output goes to
  `target/hax/proverif`.
- `weft.pvl` models by hand what the extraction leaves out (it replaces the
  extracted `missingdecl.pvl`): signatures, the KEM, the key schedule,
  certificates, the CBOR encoding, PSK lookups and the caller's callbacks.
- `roles.pvl` has the roles: processes that call the extracted functions
  and exchange their messages over the public channel. Whether a node
  sends, accepts or requires the PSK are parameters of its roles.
- `core.pv` has the core properties, without a PSK; `psk.pv` the PSK
  properties, with nodes that run every combination of sending, accepting
  and requiring the PSK. They are separate since following the PSK
  branches of the code makes every query slower.
- `check.sh` runs ProVerif on both and compares the verdicts with the
  expected ones.
  `split.py` puts the extracted type declarations first, since `weft.pvl`
  uses them and the extracted functions use `weft.pvl`.
- `mutants.py` removes checks from `handshake.rs`, extracts again, and
  expects the queries that depend on them to fail.

The code avoids what the translation can't handle: the protocol functions
use no closures, and what `weft.pvl` replaces is kept in separate items (see
the module documentation of `handshake.rs`).

## What is proved

With honest nodes that have a signing key and a certificate from one CA, an
attacker that controls the network, has certificates for its own keys, and
can reveal any honest node's signing key at any time:

- **Secrecy with forward secrecy:** a node's keys (both directions) are
  secret unless its peer's signing key was revealed before the node
  accepted. Its own key may be revealed at any time (key-compromise
  impersonation).
- **Agreement:** when the initiator accepts, the responder at the address it
  asked for ran the handshake with it, on everything the responder signed:
  message 1 and the body of message 2.
- **Injective agreement:** when the responder accepts, the initiator in the
  certificate of message 1 accepted the same handshake with the same keys,
  and no other responder session accepted it.
- **No AEAD downgrade:** the initiator accepts the AEAD that the responder
  chooses from the initiator's own offer.
- **Expected attack:** the initiator may accept a message 2 that the
  responder didn't send, with the responder's signature re-encoded (so the
  two sides' `th` differ, and the responder rejects message 3), as in the
  Tamarin model's `malleable_transcript`.
- Both roles can complete.

With the PSK (`psk.pv`, and one PSK the attacker can reveal):

- **PSK agreement:** the initiator's choice of using the PSK is the honest
  responder's, and the responder's injective agreement (with the keys)
  holds for every policy.
- **PSK secrecy:** with the PSK, a node's keys are secret unless the PSK was
  revealed, without any assumption about signatures (every signing key may
  be revealed) or the attacker's certificates.
- **PSK required:** a node that requires the PSK never accepts without it.
- **Expected attack:** an initiator that sends the PSK but doesn't require
  it can be made to go without it by an attacker who can sign as the
  responder, and then loses its keys although the PSK stays secret (the
  Tamarin model's `psk_downgrade_without_signatures`).
- Both roles can complete with the PSK.

These are the properties of the Tamarin model's PSK lemmas; the core
properties above (secrecy under the signatures, agreement on what was
signed) are checked without the PSK.

The mutants each make the affected queries fail: no check of the responder's
signature (the initiator's secrecy and agreement, and the AEAD), no check of
the initiator's signature (the responder's secrecy and agreement), no check
that the responder's certificate holds the requested address (as for the
responder's signature), and an initiator that ignores that it requires the
PSK (PSK required).

## Abstractions

`weft.pvl` follows the Tamarin model where it can:

- One abstract signature scheme and KEM; the key schedule is a one-way
  function of the shared secret, the PSK and the transcript. The roles use
  a v3 suite, whose signatures and keys cover the messages themselves
  (`Suite::transcript`); symbolically, the hash that suites 1 to 9 use
  instead is injective, which gives the same results. Signatures are malleable:
  a signature is the signature proper and an encoding variant that the
  attacker can change (as ECDSA's s and n - s, algorithms 2 to 4).
- One CA, whose certificates bind one address to a public key; the attacker
  gets certificates for its own address only.
- CBOR is an injective encoding: encoding is the identity on the messages,
  which are distinct constructors. Decoding rejects a message 2 body whose
  `psk` isn't `True()` or `False()`, as the code's decoding does: every
  value being a `bitstring`, an attacker's other value would otherwise
  match none of the arms of the code's `match` on it, and skip the check
  of a required PSK.
- Every suite and AEAD is accepted, and the responder's AEAD is a function
  of the offer (as in Tamarin).
- One network PSK, which a node sends, accepts or requires according to
  its role's parameters (the Tamarin model has any number of PSKs, and
  chooses the policy per handshake too). The clock checks are left
  undecided, so they never reject.
- The caller's policy allows every certificate and allocates a fresh tunnel
  ID.

So this model covers less than the Tamarin model: no several CAs or keys
per address, insiders with certificates for honest addresses, several
PSKs, or leaked ephemeral keys. What it adds is the link to the code.

## Limitations

- Every Rust value is a `bitstring`, so ProVerif's type checker doesn't
  catch mistakes in the hand-written parts. A process that unpacks a
  function's result wrongly may leak something, which ProVerif then reports
  as an attack (functions with a `&mut` argument return it along with their
  result, as `respond_with` does with its policy).
- Inherent impls are named by their position in the file (`Impl_1` is
  `Initiator`, `Impl_2` is `Responder`); moving code around can change the
  names `roles.pvl` uses.
- `weft.pvl`, `roles.pvl` and the queries are trusted, as a hand-written
  model is.
- hax's ProVerif backend is experimental, and hax pins an older nightly
  Rust: `src/lib.rs` enables a few since-stabilized library features under
  `cfg(hax)` for it.
- Certificates and signatures live in the `weft-enroll` crate
  (crates/weft-enroll). The backend can't read the fields of another
  crate's structs, so under `cfg(hax)` `src/lib.rs` compiles that crate's
  source as the module `weft::weft_enroll` instead: hence the names
  `weft__weft_enroll__cert__...` in `weft.pvl`.

## Running

Install hax (with its OCaml engine; see hax's README: `opam`, OCaml 5.4.1,
`./setup.sh`, with `~/.cargo/bin` on `PATH` while the engine builds) and
ProVerif (2.05 was used). Then, from anywhere:

```
eval $(opam env --switch=hax)
verification/hax/extract.sh
HAX_DIR=/path/to/hax verification/hax/check.sh
HAX_DIR=/path/to/hax verification/hax/mutants.py
```

The extraction takes about a minute (it builds the crate with hax's
toolchain), ProVerif about a minute and a half for both analyses
(`ANALYSES=core` runs one); the mutants take about seven minutes, as each
one is extracted again in a temporary worktree.
