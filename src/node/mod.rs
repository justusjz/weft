//! Running a node: configuration, files, command line, and wiring the data
//! and control planes together.

pub mod cli;
pub mod config;
pub mod files;

use std::{io, path::Path};

/// Run a node with the given configuration file.
pub fn run(config: &Path) -> io::Result<()> {
    let config = config::Config::load(config).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let _ = config;
    Err(io::Error::new(io::ErrorKind::Unsupported, "running a node is not implemented yet"))
}
