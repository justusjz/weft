//! Builds the vendored C code (see `vendor/README.md`).

use std::{env, path::Path};

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=vendor");
    hqc();
}

/// HQC-3: the portable build everywhere, the AVX2 build on x86-64 too.
/// Weft picks one at runtime. Each build has its own symbol prefix.
fn hqc() {
    let ref_sources = [
        "pqc-hqc_hqc_ref_common/gf.c",
        "pqc-hqc_hqc_ref_common/gf2x.c",
        "pqc-hqc_hqc_ref_common/hqc.c",
        "pqc-hqc_hqc_ref_common/parsing.c",
        "pqc-hqc_hqc_ref_common/reed_muller.c",
        "pqc-hqc_hqc_ref_common/reed_solomon.c",
        "pqc-hqc_hqc_ref_common/vector.c",
    ];
    hqc_build(
        "ref",
        &["pqc-hqc_hqc-3_ref", "pqc-hqc_hqc_ref_common"],
        &ref_sources,
        &[],
    );
    if env::var("CARGO_CFG_TARGET_ARCH").unwrap() == "x86_64" {
        let avx2_sources = [
            "pqc-hqc_hqc-3_x86_64/gf2x.c",
            "pqc-hqc_hqc-3_x86_64/reed_solomon.c",
            "pqc-hqc_hqc_avx256_common/gf.c",
            "pqc-hqc_hqc_avx256_common/hqc.c",
            "pqc-hqc_hqc_avx256_common/parsing.c",
            "pqc-hqc_hqc_avx256_common/reed_muller.c",
            "pqc-hqc_hqc_avx256_common/vector.c",
        ];
        hqc_build(
            "avx2",
            &["pqc-hqc_hqc-3_x86_64", "pqc-hqc_hqc_avx256_common"],
            &avx2_sources,
            &["-mavx", "-mavx2", "-mbmi", "-mpclmul"],
        );
    }
}

fn hqc_build(variant: &str, include_dirs: &[&str], sources: &[&str], flags: &[&str]) {
    let dir = Path::new("vendor/hqc");
    let common = [
        "pqc-hqc_hqc_common/code.c",
        "pqc-hqc_hqc_common/hqc-kem.c",
        "weft/symmetric.c",
        "weft/crypto_memset.c",
        "weft/randombytes.c",
        "fips202/fips202.c",
    ];
    let mut build = cc::Build::new();
    build
        .std("c99")
        // always optimized: the portable build is slow even then, and
        // debug builds would make tests crawl
        .opt_level(3)
        .define("HQC_PARAMETER_SET", "3")
        .define(
            "HQC_NAMESPACE_PREFIX",
            format!("weft_hqc3_{variant}").as_str(),
        )
        .flag("-include")
        .flag(dir.join("weft/fips202_namespace.h").to_str().unwrap())
        // Weft's own shims come first, then liboqs's
        .include(dir.join("weft"));
    for include in include_dirs {
        build.include(dir.join(include));
    }
    build
        .include(dir.join("pqc-hqc_hqc_shims"))
        .include(dir.join("pqc-hqc_hqc_common"))
        .include(dir.join("fips202"));
    for flag in flags {
        build.flag(flag);
    }
    for source in sources.iter().chain(&common) {
        build.file(dir.join(source));
    }
    build.compile(&format!("weft_hqc3_{variant}"));
}
