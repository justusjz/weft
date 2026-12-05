# Vendored C code

Weft builds these with `build.rs` (the `cc` crate; no CMake, no bindgen) and
calls them through small safe wrappers. Each build gets its own symbol
prefix, so that no symbol clashes with another library's.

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

To update: copy the same directories from a newer liboqs, check
`git diff` against this copy, and run the known-answer tests in
`src/controlplane/hqc.rs`. A new HQC version that changes the wire format
(e.g. the final FIPS 207) needs a new KEM suite ID, never a silent change.
