# Vendored code

Weft builds the C code here with `build.rs` (the `cc` crate; no CMake, no
bindgen) and calls it through small safe wrappers. Each build gets its own
symbol prefix, so that no symbol clashes with another library's. Wintun, the
TUN driver for Windows, is the exception: a signed binary, embedded as it is
(see its section).

Each directory has a `SHA256SUMS` with the SHA-256 of every file in it,
which CI checks (`.github/scripts/check-vendor.sh`): a change to this code
shows as a change to that list too. After an update (see each section),
write the lists anew with `.github/scripts/check-vendor.sh --update`. The
lists say what is in this repository, not where it came from: that is
below, and checked by hand when the code is updated.

## eFrodoKEM (`frodokem/`)

eFrodoKEM-976-SHAKE from liboqs (github.com/open-quantum-safe/liboqs, tag
`0.17.0-rc1`, commit `7a3ace82`), which integrates the FrodoKEM team's code
(github.com/microsoft/PQCrypto-LWEKE, commit `a2f9dec8`), with liboqs's
SHA-3: XKCP's Keccak permutations (portable, AVX2, and 4-way for both) and
Intel's AVX-512VL code. Weft builds it like liboqs's default build: on
x86-64 as a "dist" build, which contains the portable, AVX2 and AVX-512
code and picks one at runtime, elsewhere the portable code alone. Unlike
the RustCrypto `frodo-kem` crate Weft used before, its decapsulation
doesn't hand out the decrypted message (an oracle that crate still has);
it is also about 4 times as fast with AVX-512 and twice as fast with AVX2.

Copied unchanged from liboqs, at their paths in liboqs:

- `src/kem/frodokem/external/`: the files eFrodoKEM-976-SHAKE uses (MIT;
  `LICENSE-PQCrypto-LWEKE` is PQCrypto-LWEKE's `LICENSE`)
- `src/kem/frodokem/kem_frodokem.h`, `src/common/common.h`,
  `src/common/rand/rand.h`: liboqs's headers they include (MIT, see
  `LICENSE.txt`)
- `src/common/sha3/`: liboqs's SHA-3 (MIT), `xkcp_low/` with XKCP's
  permutations (CC0; `brg_endian.h` BSD-3-Clause, `KeccakP-1600-AVX2.S`
  under the CRYPTOGAMS license, see the files), `avx512vl_low/` (MIT,
  Intel)

Weft's own (`weft/`):

- `include/oqs/`: what liboqs's build installs as `<oqs/...>`: forwarding
  headers to the files above, a reduced `oqs.h`, an empty `aes.h`, and
  `oqsconfig.h` with the settings of liboqs's default build
- `glue.c`: the parts of liboqs's `common.c` and `rand.c` that the code
  uses: wiping and aligned memory, randomness from Weft
  (`weft_frodo_randombytes` in `src/controlplane/frodo.rs`), and
  `OQS_CPU_has_extension`, answered by Weft (`weft_frodo_cpu_level`),
  which detects AVX2 and AVX-512 like liboqs (also requiring AVX-512VL)
- `namespace.h`: Weft's prefix (`weft_frodo_`) for every global symbol,
  generated from `nm -g --defined-only` of the x86-64 build; the test
  `symbols_are_prefixed` in `src/controlplane/frodo.rs` checks all of
  Weft's C libraries for symbols without the prefix. XKCP's permutations
  are always compiled with liboqs's `ADD_SYMBOL_SUFFIX` (as in its dist
  builds), since only the suffixed names can be prefixed; outside x86-64,
  `namespace.h` maps the plain names liboqs's SHA-3 calls to them.
- `win32/pthread.h`: for Windows, which has no pthreads, `pthread_once`
  (which liboqs's SHA-3 uses to pick its permutation once) on top of
  Windows's `InitOnceExecuteOnce`. On the include path only there.

On Windows (MSVC targets), the C code is compiled with clang-cl, since it
needs GCC's extensions. Like liboqs's own Windows build, it leaves out the
SHA-3 assembly (written for the System V calling convention and ELF), so
SHA-3 is the portable code there, while Frodo's AVX2 code (C) is still
picked at runtime.

The portable, AVX2 and AVX-512 code all pass the 100 official known-answer
tests (`eFrodoKEM/KAT/PQCkemKAT_31296_shake.rsp` of PQCrypto-LWEKE); the
tests in `src/controlplane/frodo.rs` check the first two with each of them
(`WEFT_FRODO_CPU` lowers what Weft reports to the C code).

To update: copy the same files from a newer liboqs (and any new ones its
`CMakeLists.txt` files add for eFrodoKEM-976-SHAKE or SHA-3), check `git
diff` against this copy, regenerate `weft/namespace.h` if symbols changed
(the test says so), and run the tests in `src/controlplane/frodo.rs` and
`scripts/constant-time.sh`.

## HQC (`hqc/`)

HQC-3 (HQC-192) as specified in version 5.1 of the HQC specification
(gitlab.com/pqc-hqc/hqc, tag `v5.1.0`, commit `06567ccb`, 2026-10-26), in
the copy that liboqs integrates (github.com/open-quantum-safe/liboqs, tag
`0.17.0-rc1`, commit `7a3ace82`, `src/kem/hqc/`). liboqs's copy differs from
the upstream code only in hygiene: the AVX2 multiplication keeps its buffers
on the stack and wipes them, instead of in `static` variables (which are
shared between threads and keep secret intermediate values after a call),
internal functions are `static`, a few unaligned casts became copies, and
all symbols get a namespace. The arithmetic is unchanged; both builds pass
all 100 official known-answer tests of HQC 5.1.0 (`kats/ref/hqc-3/`).

Copied unchanged from liboqs:

- `pqc-hqc_hqc_common/`, `pqc-hqc_hqc_ref_common/`, `pqc-hqc_hqc_avx256_common/`,
  `pqc-hqc_hqc-3_ref/`, `pqc-hqc_hqc-3_x86_64/`: the HQC code (public domain)
- `pqc-hqc_hqc_shims/namespace.h`, `hqc-kem.h`, `randombytes_fallible.h`
  (liboqs, MIT, see `pqc-hqc_hqc_shims/LICENSE`)

Copied unchanged from HQC 5.1.0:

- `fips202/fips202.c`, `fips202.h`: SHA-3 and SHAKE (public domain), which
  liboqs replaces with its own

Weft's own, replacing the rest of liboqs's shims (`weft/`):

- `symmetric.c`, `symmetric.h`: liboqs's versions, on `fips202.c` instead of
  liboqs's SHA-3
- `crypto_memset.c`, `crypto_memset.h`: the secure memset of HQC's own code
- `randombytes.c`: randomness from Weft (`weft_hqc_randombytes` in
  `src/controlplane/hqc.rs`)
- `fips202_namespace.h`: the namespace for `fips202.c`

The portable build runs everywhere; on x86-64 an AVX2 build is added, which
Weft uses if the CPU has AVX2, BMI1 and PCLMULQDQ (about 70 times faster).

`scripts/constant-time.sh` checks HQC like sntrup1277 and eFrodoKEM (see
"libntruprime" below), in both builds, with all its randomness secret. Two
things are there for it to pass:

- `vect_generate_random_support1` (`vector.c`, both builds) samples the
  secret key's vectors `x` and `y` by rejection: how often it loops, and
  where it stores, depends on which candidates it turned down (too large, or
  there already). That is HQC's design for these two vectors (what an
  encapsulation samples goes through `vect_generate_random_support2`, which
  doesn't reject): the loop depends on the key's seed alone, never on a
  ciphertext, also when decapsulation derives the key from the seed again,
  and it shows how many candidates were turned down, not which positions
  were taken. So for the check only, `build.rs` compiles a copy of `vector.c`
  with one added line, which tells memcheck that whether a candidate was
  taken is public; the candidates stay secret, so a comparison that
  branched on one would still be reported. Normal builds compile the
  vendored file.
- `pqc-hqc_hqc_avx256_common/reed_muller.c` (the AVX2 build) is compiled
  with `-O2`, the rest of HQC with `-O3`: with `-O3`, GCC 13 compiles the
  masked selection in `find_peaks` (the row with the peak, bits 4 to 6 of
  each decoded byte of the message) into conditional jumps, in
  decapsulation. The source has no branch there, and with `-O2` neither has
  the code, which is what the check is for: another compiler or version may
  decide differently. The check runs with the compiler of the machine it
  runs on, not with each one that builds a release.

To update: copy the same directories from a newer liboqs, check
`git diff` against this copy, and run the known-answer tests in
`src/controlplane/hqc.rs` and `scripts/constant-time.sh`. A new HQC version that changes the wire format
(e.g. the final FIPS 207) needs a new KEM suite ID, never a silent change.

## libntruprime (`ntruprime/`)

sntrup1277 from libntruprime 20260717 (libntruprime.cr.yp.to,
`libntruprime-20260717.tar.gz`, SHA-256
`768350cd57a9395d80545d2091ed27cd7ccf93c09b41671e4e50e053bcb0bff1`), public
domain. libntruprime's own build (a Python `configure` that benchmarks every
implementation with several compilers and dispatches at runtime) needs
valgrind, librandombytes and libcpucycles; Weft instead compiles the same
sources with `cc`, with libntruprime's flags (`-O2 -fwrapv`, and its AVX2
flags) and its namespace macros, in two fixed variants: the portable
implementation of every primitive, and on x86-64 the AVX2 one where there is
one (the list is in `build.rs`). Weft picks the variant at runtime (AVX2
needs SSE4.2, POPCNT, AVX, BMI1/2, AVX2 and FMA).

Copied unchanged from libntruprime:

- `crypto_*/*/<implementation>/`: the implementations sntrup1277 uses
  (`.c`, `.h`, `.inc` files, without the generators and Makefiles)
- `cryptoint/`: its integer helpers, `include-build/crypto_declassify.h`
  (the version without valgrind) and `crypto_asm_hidden.h`, `LICENSE.md`

Generated by libntruprime's `configure`, written into Weft's tree:

- `weft/ops/<operation>_<primitive>/crypto_<operation>.h`: the header each
  implementation includes for its own interface (unchanged)
- `weft/include/crypto_<operation>_<primitive>.h`: the headers through which
  primitives call each other, pointing at `WEFT_NTRU_NS(...)` (the
  implementation of the same variant) instead of libntruprime's dispatcher

Weft's own: `weft/randombytes.h` (randomness from Weft,
`weft_ntru_randombytes` in `src/controlplane/sntrup.rs`).

Both variants reproduce PQClean's published known-answer checksum for
sntrup1277 and give the same 100 NIST vectors as PQClean's independent
implementation (SUPERCOP 20210604); they also agree on random inputs.

Weft doesn't run libntruprime's own test suite, but does its constant-time
check the same way: `scripts/constant-time.sh` builds with
`WEFT_VALGRIND=1`, where libntruprime declassifies values that are public
through valgrind (`include-build-valgrind/crypto_declassify.h`, copied
unchanged) and Weft marks all randomness secret
(`ntruprime/weft/valgrind/ct.c`, `src/controlplane/valgrind.rs`), and runs
key generation, encapsulation and decapsulation, in both variants, under
memcheck, which fails on any branch or memory access that depends on
secret data. Without the declassify hook it fails at once, so the check
does see the C code's secrets. The same script checks eFrodoKEM, with its
portable and its AVX2 code (valgrind doesn't support AVX-512), which needs
no declassification at all; a deliberate branch on its shared secret is
caught. It checks HQC the same way, last (see "HQC" for what it finds). CI
runs the script when the code of any of them, or `build.rs`, changes
(`.github/workflows/constant-time.yml`), on x86-64 and on arm64.

To update: unpack a newer release, rerun its `configure` (no `make` needed)
to get the generated headers, copy the same implementations (or the ones
its `priority/` lists now prefer), and run the tests in
`src/controlplane/sntrup.rs`.

## Wintun (`wintun/`)

The TUN driver for Windows, by WireGuard LLC, version 0.14.1 from
www.wintun.net/builds/wintun-0.14.1.zip (SHA-256
`07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`, as
published there). Unlike the code above, it isn't built: its signed DLLs
are the only supported way to distribute Wintun, and Weft embeds them
unchanged in `weft.exe` (`src/sys/windows/wintun.rs`), so that the binary
is self-contained.

Copied unchanged from the zip file:

- `bin/amd64/wintun.dll` (SHA-256
  `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`) and
  `bin/arm64/wintun.dll` (SHA-256
  `f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80`),
  under the Prebuilt Binaries License in `LICENSE.txt`, which allows
  distributing them unmodified alongside software that uses only the API
  of `wintun.h`
- `include/wintun.h` (GPL-2.0 OR MIT), the API Weft uses, for reference
- `README.md`, Wintun's own

At runtime, Weft writes the DLL for its architecture to
`%ProgramData%\Weft` (a directory only Administrators and SYSTEM can
change), checks its hash through a handle that keeps others from changing
it, and loads it by its full path while holding that handle. A test checks
the embedded DLL's hash against the one above.

To update: download the new zip from wintun.net, check its hash against
the one published there, copy the same files, and update the hashes here
and in `src/sys/windows/wintun.rs`.
