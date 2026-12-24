//! Builds the vendored C code (see `vendor/README.md`), and with the feature
//! `server` the enrollment server's web interface (see `web/`).

use std::{
    env, fs,
    path::{Path, PathBuf},
};

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=vendor");
    println!("cargo::rerun-if-env-changed=WEFT_VALGRIND");
    println!("cargo::rerun-if-env-changed=WEFT_SANITIZE");
    println!("cargo::rustc-check-cfg=cfg(weft_valgrind)");
    if msvc() {
        // DLLs that Windows loads for weft.exe's imports (iphlpapi.dll,
        // cfgmgr32.dll, userenv.dll, ...) only from System32, never from
        // the directory weft.exe is in: else a DLL planted next to it would
        // run as SYSTEM (LOAD_LIBRARY_SEARCH_SYSTEM32)
        println!("cargo::rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    }
    frodo();
    hqc();
    ntruprime();
    // only the server (weft-server) has it: client builds need no Node.js
    if env::var_os("CARGO_FEATURE_SERVER").is_some() {
        web();
    }
}

/// The enrollment server's web interface (`web/`, Solid and Vite): built
/// with npm into OUT_DIR, and listed in `web_assets.rs` for
/// `src/enroll/web.rs` to embed. `WEFT_WEB_DIST` takes a built one instead
/// (e.g. from CI); `WEFT_WEB=none` builds the server without it (e.g. for
/// its tests).
fn web() {
    println!("cargo::rerun-if-env-changed=WEFT_WEB");
    println!("cargo::rerun-if-env-changed=WEFT_WEB_DIST");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let dist = if env::var("WEFT_WEB").is_ok_and(|v| v == "none") {
        None
    } else if let Some(dist) = env::var_os("WEFT_WEB_DIST") {
        let dist = PathBuf::from(dist);
        println!("cargo::rerun-if-changed={}", dist.display());
        Some(dist)
    } else {
        Some(build_web(&out))
    };
    let mut files = Vec::new();
    if let Some(dist) = &dist {
        list_files(dist, dist, &mut files);
        if !files.iter().any(|(name, _)| name == "index.html") {
            panic!("{}: no index.html", dist.display());
        }
    }
    files.sort();
    let mut code = String::from(
        "/// The web interface's files: path below /admin/, and content.\n\
         pub static ASSETS: &[(&str, &[u8])] = &[\n",
    );
    for (name, path) in &files {
        code.push_str(&format!(
            "    ({name:?}, include_bytes!({:?})),\n",
            path.display().to_string()
        ));
    }
    code.push_str("];\n");
    std::fs::write(out.join("web_assets.rs"), code).unwrap();
}

/// `npm ci` (again only when the lockfile changed) and `vite build` in
/// `web/`: the built files.
fn build_web(out: &Path) -> PathBuf {
    let web = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("web");
    for name in [
        "src",
        "index.html",
        "package.json",
        "package-lock.json",
        "vite.config.ts",
        "tsconfig.json",
    ] {
        println!("cargo::rerun-if-changed=web/{name}");
    }
    // npm is a script on Windows (the host's: this runs on the host)
    let npm = if cfg!(windows) { "npm.cmd" } else { "npm" };
    let run = |args: &[&str]| {
        let status = std::process::Command::new(npm)
            .args(args)
            .current_dir(&web)
            .status()
            .unwrap_or_else(|e| {
                panic!(
                    "can't run {npm} for the web interface ({e}): install Node.js, or set \
                     WEFT_WEB_DIST to a built one, or WEFT_WEB=none to build without it"
                )
            });
        if !status.success() {
            panic!("{npm} {} failed in {}", args.join(" "), web.display());
        }
    };
    let lock = std::fs::read(web.join("package-lock.json")).unwrap();
    let stamp = web.join("node_modules").join(".weft-lock");
    if std::fs::read(&stamp).ok().as_ref() != Some(&lock) {
        // exactly the lockfile's packages, and none of their install scripts
        run(&["ci", "--ignore-scripts", "--no-audit", "--no-fund"]);
        std::fs::write(&stamp, &lock).unwrap();
    }
    let dist = out.join("web");
    let dist_arg = dist.display().to_string();
    run(&["run", "build", "--", "--outDir", &dist_arg, "--emptyOutDir"]);
    dist
}

fn list_files(root: &Path, dir: &Path, files: &mut Vec<(String, PathBuf)>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            list_files(root, &path, files);
        } else {
            let name = path.strip_prefix(root).unwrap().to_string_lossy();
            files.push((name.replace('\\', "/"), path));
        }
    }
}

/// Whether we build for Windows with MSVC's toolchain, where the C code is
/// compiled with clang-cl (LLVM's MSVC-compatible driver): the vendored code
/// needs GCC's extensions (inline assembly, attributes), which MSVC's own
/// compiler lacks.
fn msvc() -> bool {
    env::var("CARGO_CFG_TARGET_ENV").unwrap() == "msvc"
}

/// A C build, with clang-cl for MSVC targets unless the environment names a
/// compiler (the variables `cc` reads).
fn c_build() -> cc::Build {
    let mut build = cc::Build::new();
    let target = env::var("TARGET").unwrap();
    let named = [
        "CC".to_string(),
        "TARGET_CC".to_string(),
        format!("CC_{target}"),
        format!("CC_{}", target.replace('-', "_")),
    ]
    .iter()
    .any(|v| env::var_os(v).is_some());
    if msvc() && !named {
        build.compiler("clang-cl");
    }
    // WEFT_SANITIZE (see scripts/sanitize.sh, with clang): AddressSanitizer,
    // whose runtime Rust's -Zsanitizer=address links, and
    // UndefinedBehaviorSanitizer as traps, which need no runtime at all
    if env::var_os("WEFT_SANITIZE").is_some() {
        build
            .flag("-fsanitize=address,undefined")
            .flag("-fsanitize-trap=undefined")
            .flag("-fno-omit-frame-pointer");
    }
    build
}

/// A GCC-style option: clang-cl takes them behind `/clang:`.
fn gnu_flag(build: &mut cc::Build, flag: &str) {
    if msvc() {
        build.flag(format!("/clang:{flag}"));
    } else {
        build.flag(flag);
    }
}

/// Include `header` before each file (`-include`, clang-cl's `/FI`).
fn force_include(build: &mut cc::Build, header: &Path) {
    let header = header.to_str().unwrap();
    if msvc() {
        build.flag(format!("/FI{header}"));
    } else {
        build.flag("-include").flag(header);
    }
}

/// eFrodoKEM-976-SHAKE from liboqs, with liboqs's SHA-3 (XKCP), built like
/// liboqs builds it: on x86-64 like its default "dist" build, with the
/// portable, AVX2 and AVX-512 code, chosen at runtime (`OQS_CPU_has_extension`
/// in `weft/glue.c`); elsewhere portable. All symbols get Weft's prefix
/// (`weft/namespace.h`).
///
/// On Windows like liboqs's Windows build: without the SHA-3 assembly
/// (System V calling convention, ELF), so SHA-3 is portable there, and
/// with `weft/win32/pthread.h` (see `weft/include/oqs/oqsconfig.h`). On
/// macOS without the assembly too (ELF directives).
fn frodo() {
    let dir = Path::new("vendor/frodokem");
    let x86_64 = env::var("CARGO_CFG_TARGET_ARCH").unwrap() == "x86_64";
    let windows = env::var("CARGO_CFG_TARGET_OS").unwrap() == "windows";
    // Mach-O: the assembly is written for ELF too
    let apple = env::var("CARGO_CFG_TARGET_VENDOR").unwrap() == "apple";
    let keccak = "src/common/sha3/xkcp_low/KeccakP-1600";
    let keccak4 = "src/common/sha3/xkcp_low/KeccakP-1600times4";
    let avx512 = "src/common/sha3/avx512vl_low";
    // (sources, extra include directory, XKCP, AVX2)
    let mut groups = vec![
        (
            vec![
                "src/kem/frodokem/external/efrodo/efrodo976shake.c".to_string(),
                "src/common/sha3/sha3.c".to_string(),
                "src/common/sha3/sha3x4.c".to_string(),
                "src/common/sha3/xkcp_sha3.c".to_string(),
                "src/common/sha3/xkcp_sha3x4.c".to_string(),
                "weft/glue.c".to_string(),
            ],
            None,
            false,
            false,
        ),
        (
            vec![
                format!("{keccak}/plain-64bits/KeccakP-1600-opt64.c"),
                format!("{keccak4}/serial/KeccakP-1600-times4-on1.c"),
            ],
            Some(format!("{keccak}/plain-64bits")),
            true,
            false,
        ),
    ];
    if x86_64 {
        groups.push((
            vec!["src/kem/frodokem/external/efrodo/efrodo976shake_avx2.c".to_string()],
            None,
            false,
            true,
        ));
    }
    if x86_64 && !windows && !apple {
        groups[0].0.extend([
            "src/common/sha3/avx512vl_sha3.c".to_string(),
            "src/common/sha3/avx512vl_sha3x4.c".to_string(),
            format!("{avx512}/KeccakP-1600-AVX512VL.S"),
            format!("{avx512}/KeccakP-1600-times4-AVX512VL.S"),
            format!("{avx512}/SHA3-AVX512VL.S"),
            format!("{avx512}/SHA3-times4-AVX512VL.S"),
        ]);
        groups.push((
            vec![
                format!("{keccak}/avx2/KeccakP-1600-AVX2.S"),
                format!("{keccak4}/avx2/KeccakP-1600-times4-SIMD256.c"),
            ],
            Some(format!("{keccak}/avx2")),
            true,
            true,
        ));
    }
    let mut objects = Vec::new();
    for (sources, include, xkcp, avx2) in groups {
        let mut build = c_build();
        build
            .std("c11")
            // like liboqs; also keeps debug builds' tests fast
            .opt_level(3)
            .include(dir.join("weft/include"));
        force_include(&mut build, &dir.join("weft/namespace.h"));
        if windows {
            build.include(dir.join("weft/win32"));
        } else if !apple {
            // like liboqs: the assembly doesn't mark its stack non-executable
            build.flag("-Wa,--noexecstack");
        }
        if let Some(include) = include {
            build.include(dir.join(include));
        }
        if xkcp {
            // XKCP's permutations with the suffixes of liboqs's dist builds
            // (`_plain64`, `_serial`, `_avx2`), which `weft/namespace.h` can
            // prefix; their plain names come from XKCP's own macros
            build.define("ADD_SYMBOL_SUFFIX", None);
        }
        if avx2 {
            // only the AVX2 files, like liboqs
            gnu_flag(&mut build, "-mavx2");
        }
        build.files(sources.iter().map(|s| dir.join(s)));
        objects.extend(build.compile_intermediates());
    }
    c_build().objects(objects).compile("weft_frodo");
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
            // with -O3, GCC 13 turns the masked selection in `find_peaks`
            // (which row has the peak: bits of the secret message) into
            // conditional jumps; with -O2 it stays a selection, which
            // scripts/constant-time.sh checks (see vendor/README.md)
            &["pqc-hqc_hqc_avx256_common/reed_muller.c"],
        );
    }
}

/// `at_o2`: those of `sources` that are compiled with `-O2`, not `-O3`.
fn hqc_build(
    variant: &str,
    include_dirs: &[&str],
    sources: &[&str],
    flags: &[&str],
    at_o2: &[&str],
) {
    let dir = Path::new("vendor/hqc");
    let common = [
        "pqc-hqc_hqc_common/code.c",
        "pqc-hqc_hqc_common/hqc-kem.c",
        "weft/symmetric.c",
        "weft/crypto_memset.c",
        "weft/randombytes.c",
        "fips202/fips202.c",
    ];
    let mut build = c_build();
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
        // Weft's own shims come first, then liboqs's
        .include(dir.join("weft"));
    force_include(&mut build, &dir.join("weft/fips202_namespace.h"));
    for include in include_dirs {
        build.include(dir.join(include));
    }
    build
        .include(dir.join("pqc-hqc_hqc_shims"))
        .include(dir.join("pqc-hqc_hqc_common"))
        .include(dir.join("fips202"));
    for flag in flags {
        gnu_flag(&mut build, flag);
    }
    let valgrind = env::var_os("WEFT_VALGRIND").is_some();
    let mut careful = build.clone();
    careful.opt_level(2);
    for source in sources.iter().chain(&common) {
        let mut path = dir.join(source);
        if valgrind && source.ends_with("/vector.c") {
            path = hqc_declassified(&path, variant);
        }
        if at_o2.contains(source) {
            careful.file(path);
        } else {
            build.file(path);
        }
    }
    if !at_o2.is_empty() {
        build.objects(careful.compile_intermediates());
    }
    build.compile(&format!("weft_hqc3_{variant}"));
}

/// For the constant-time check (`WEFT_VALGRIND=1`, see "HQC" in
/// vendor/README.md): a copy of HQC's `vector.c` in which the rejection
/// sampling of the secret key's vectors says that whether it took a
/// candidate is public. HQC samples them so by design: how often the loop
/// runs depends on the key's seed alone, never on a ciphertext, and says
/// how many candidates were turned down, not which positions were taken
/// (the candidates themselves stay secret to memcheck). The vendored file
/// itself stays as it is, and normal builds compile that.
fn hqc_declassified(source: &Path, variant: &str) -> PathBuf {
    const LOOP_END: &str = "        support[i] = candidate;\n        i += accept;\n";
    let text = fs::read_to_string(source).unwrap();
    assert_eq!(
        text.matches(LOOP_END).count(),
        1,
        "{}: the rejection sampling isn't what it was",
        source.display()
    );
    let text = format!(
        "#include <valgrind/memcheck.h>\n{}",
        text.replace(
            LOOP_END,
            &format!("        VALGRIND_MAKE_MEM_DEFINED(&accept, sizeof accept);\n{LOOP_END}"),
        )
    );
    let path = PathBuf::from(env::var_os("OUT_DIR").unwrap())
        .join(format!("hqc_{variant}_declassified_vector.c"));
    fs::write(&path, text).unwrap();
    path
}

/// sntrup1277 from libntruprime: each primitive in the implementation
/// libntruprime would pick, once portable and once with AVX2 on x86-64.
/// libntruprime's own build benchmarks and dispatches at runtime; Weft
/// fixes the choice at build time and picks the variant at runtime.
fn ntruprime() {
    // (operation, primitive, portable implementation, AVX2 implementation)
    const PRIMITIVES: [(&str, &str, &str, &str); 26] = [
        ("kem", "sntrup1277", "factored", "factored"),
        ("core", "invsntrup1277", "portable", "avx"),
        ("core", "inv3sntrup1277", "bits64", "avx"),
        ("core", "mult3sntrup1277", "compact", "avx"),
        ("core", "multsntrup1277", "compact", "avx"),
        ("core", "scale3sntrup1277", "ref", "avx"),
        ("core", "weightsntrup1277", "ref", "avx"),
        ("core", "wforcesntrup1277", "simpler", "avx"),
        ("encode", "1277x7879", "portable", "avx"),
        ("encode", "1277x2627", "portable", "avx"),
        ("encode", "1277x2627round", "ref", "avx"),
        ("encode", "1277x3", "ref", "avx"),
        ("encode", "1277xfreeze3", "ref", "avx"),
        ("encode", "1277xint16", "ref", "ref"),
        ("encode", "int16", "ref", "ref"),
        ("decode", "1277x7879", "int16", "avx"),
        ("decode", "1277x2627", "int16", "avx"),
        ("decode", "1277x3", "ref", "avx"),
        ("decode", "1277xint16", "ref", "ref"),
        ("decode", "1277xint32", "ref", "ref"),
        ("decode", "int16", "ref", "ref"),
        ("verify", "1847", "ref", "avx"),
        ("sort", "int32", "portable4", "avx2"),
        ("sort", "uint32", "useint32", "useint32"),
        ("hash", "sha512", "ref", "ref"),
        ("hashblocks", "sha512", "compact", "compact"),
    ];
    /// libntruprime's flags for amd64 with AVX2 (its compilers/ list)
    const AVX2_FLAGS: [&str; 11] = [
        "-mmmx", "-msse", "-msse2", "-msse3", "-mssse3", "-msse4.1", "-msse4.2", "-mpopcnt",
        "-mavx", "-mbmi", "-mbmi2",
    ];
    let dir = Path::new("vendor/ntruprime");
    let x86_64 = env::var("CARGO_CFG_TARGET_ARCH").unwrap() == "x86_64";
    let mut variants = vec![("portable", false)];
    if x86_64 {
        variants.push(("avx2", true));
    }
    let mut objects = Vec::new();
    // the constant-time check (vendor/README.md): libntruprime declassifies
    // through valgrind, and Rust marks randomness secret
    let valgrind = env::var_os("WEFT_VALGRIND").is_some();
    if valgrind {
        println!("cargo::rustc-cfg=weft_valgrind");
        let mut build = c_build();
        build.file(dir.join("weft/valgrind/ct.c"));
        objects.extend(build.compile_intermediates());
    }
    for (variant, avx2) in variants {
        for (op, primitive, portable, avx) in PRIMITIVES {
            let implementation = if avx2 { avx } else { portable };
            let source_dir = dir.join(format!("crypto_{op}/{primitive}/{implementation}"));
            let mut build = ntruprime_build(dir, valgrind);
            // a directory of its own: the same files are compiled for both
            // variants, and their objects mustn't overwrite each other
            let out = PathBuf::from(env::var("OUT_DIR").unwrap())
                .join(format!("ntruprime/{variant}/{op}_{primitive}"));
            std::fs::create_dir_all(&out).unwrap();
            build
                .out_dir(out)
                .define(
                    "CRYPTO_NAMESPACE(name)",
                    format!("weft_ntru_{variant}_{op}_{primitive}_##name").as_str(),
                )
                .define(
                    "WEFT_NTRU_NS(name)",
                    format!("weft_ntru_{variant}_##name").as_str(),
                )
                .include(&source_dir)
                .include(dir.join(format!("weft/ops/{op}_{primitive}")));
            if avx2 {
                for flag in AVX2_FLAGS.iter().chain(&["-mavx2", "-mfma"]) {
                    gnu_flag(&mut build, flag);
                }
            }
            let mut sources: Vec<_> = std::fs::read_dir(&source_dir)
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| p.extension().is_some_and(|e| e == "c"))
                .collect();
            sources.sort();
            build.files(sources);
            objects.extend(build.compile_intermediates());
        }
    }
    // cryptoint's optimization blockers, shared by both variants
    let mut build = ntruprime_build(dir, false);
    for name in [
        "int8", "int16", "int32", "int64", "uint8", "uint16", "uint32", "uint64",
    ] {
        build.file(dir.join(format!("cryptoint/{name}_optblocker.c")));
    }
    objects.extend(build.compile_intermediates());
    c_build().objects(objects).compile("weft_ntruprime");
}

/// The settings every libntruprime file is compiled with (its
/// scripts-build/compile and compilers/ lists).
fn ntruprime_build(dir: &Path, valgrind: bool) -> cc::Build {
    let mut build = c_build();
    if valgrind {
        // ahead of include-build, so that its crypto_declassify.h wins
        build.include(dir.join("include-build-valgrind"));
    }
    gnu_flag(&mut build, "-fwrapv");
    gnu_flag(&mut build, "-fvisibility=hidden");
    // its AVX2 code stores through unaligned integer pointers (e.g.
    // crypto_encode/1277x7879/avx/encode.c), undefined in C but meant for
    // x86-64, where it's an unaligned store; not ours to change (see
    // vendor/README.md), so the sanitizers don't check alignment here
    if env::var_os("WEFT_SANITIZE").is_some() {
        build.flag("-fno-sanitize=alignment");
    }
    build
        .opt_level(2)
        // -Wall like libntruprime; not -Wextra, which only finds the unused
        // parameters of its uniform primitive interfaces
        .extra_warnings(false)
        .define("CRYPTO_ALIGN(n)", "__attribute__((aligned(n)))")
        .include(dir.join("weft"))
        .include(dir.join("weft/include"))
        .include(dir.join("include-build"))
        .include(dir.join("cryptoint"));
    // cryptoint names its globals ntruprime_*; give them Weft's prefix
    for name in [
        "int8",
        "int16",
        "int32",
        "int64",
        "uint8_signed",
        "uint16_signed",
        "uint32_signed",
        "uint64_signed",
    ] {
        build.define(
            &format!("ntruprime_{name}_optblocker"),
            format!("weft_ntru_{name}_optblocker").as_str(),
        );
    }
    build
}
