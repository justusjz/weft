//! Entry points for the fuzz targets in `fuzz/`: one function per target,
//! calling into the otherwise private modules. Only compiled with
//! `cfg(fuzzing)`, which cargo-fuzz sets.
