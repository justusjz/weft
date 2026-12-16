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
  `Initiator::handle_message_2`, `respond_with` (what `respond` does) and
  `Responder::handle_message_3`, with the types they use. Every Rust function
  becomes a ProVerif function, every value a `bitstring`. The output goes to
  `target/hax/proverif`.
- `weft.pvl` models by hand what the extraction leaves out (it replaces the
  extracted `missingdecl.pvl`): signatures, the KEM, the key schedule,
  certificates, the CBOR encoding, PSK lookups and the caller's callbacks.
- `analysis.pv` has the roles (processes that call the extracted functions
  and exchange their messages over the public channel) and the queries.
- `check.sh` runs ProVerif and compares the verdicts with the expected ones.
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

- **Secrecy with forward secrecy:** a node's keys are secret unless its
  peer's signing key was revealed before the node accepted.
- **Agreement:** when the initiator accepts, the responder at the address it
  asked for ran the handshake with it, on the same messages 1 and 2.
- **Injective agreement:** when the responder accepts, the initiator in the
  certificate of message 1 accepted the same handshake with the same keys,
  and no other responder session accepted it.
- Both roles can complete.

The mutants each make the affected queries fail: no check of the responder's
signature (the initiator's secrecy and agreement), no check of the
initiator's signature (the responder's), no check that the responder's
certificate holds the requested address (the initiator's).

## Abstractions

`weft.pvl` follows the Tamarin model where it can:

- One abstract signature scheme (not malleable here) and KEM; the key
  schedule is a one-way function of the shared secret, the PSK and `th`.
- One CA, whose certificates bind one address to a public key; the attacker
  gets certificates for its own address only.
- CBOR is an injective encoding: encoding is the identity on the messages,
  which are distinct constructors.
- Every suite and AEAD is accepted, and the responder's AEAD is a function
  of the offer (as in Tamarin).
- No PSK (`analysis.pv` gives every node an empty PSK configuration), and
  the clock checks are left undecided, so they never reject.
- The caller's policy allows every certificate and allocates a fresh tunnel
  ID.

So this model covers less than the Tamarin model: no PSK modes, several
CAs or keys per address, leaked ephemeral keys, malleable signatures or
downgrade lemmas. What it adds is the link to the code.

## Limitations

- Every Rust value is a `bitstring`, so ProVerif's type checker doesn't
  catch mistakes in the hand-written parts. A process that unpacks a
  function's result wrongly may leak something, which ProVerif then reports
  as an attack (functions with a `&mut` argument return it along with their
  result, as `respond_with` does with its policy).
- Inherent impls are named by their position in the file (`Impl_1` is
  `Initiator`, `Impl_2` is `Responder`); moving code around can change the
  names `analysis.pv` uses.
- `weft.pvl` and `analysis.pv` are trusted, as a hand-written model is.
- hax's ProVerif backend is experimental, and hax pins an older nightly
  Rust: `src/lib.rs` enables a few since-stabilized library features under
  `cfg(hax)` for it.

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
toolchain), ProVerif about ten seconds; the mutants take a few minutes, as
each one is extracted again in a temporary worktree.
