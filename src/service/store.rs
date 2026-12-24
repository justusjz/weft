//! What the service keeps beside the networks' directories: the operators
//! (`operators.json`, written by `weft service allow`), which networks are
//! connected where there's no systemd to know (`connected.json`), and the
//! user's names for networks (`labels.json`).

use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    path::PathBuf,
};

use serde::{Serialize, de::DeserializeOwned};

use crate::node::networks;

const OPERATORS: &str = "operators.json";
const CONNECTED: &str = "connected.json";
const LABELS: &str = "labels.json";

fn path(name: &str) -> PathBuf {
    networks::base().join(name)
}

/// The file's value, or the default without a file.
fn read<T: DeserializeOwned + Default>(name: &str) -> io::Result<T> {
    let path = path(name);
    let error = |e: String| io::Error::other(format!("{}: {e}", path.display()));
    // on Windows, not a file that a user put there (see `check_state`)
    match crate::sys::system::read_state(&path) {
        Ok(text) => serde_json::from_slice(&text).map_err(|e| error(e.to_string())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(error(e.to_string())),
    }
}

fn write<T: Serialize>(name: &str, value: &T) -> io::Result<()> {
    let path = path(name);
    let temporary = path.with_extension("tmp");
    let error = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", path.display()));
    crate::sys::system::secure_state(&networks::base(), &[OPERATORS, CONNECTED, LABELS])
        .map_err(error)?;
    let _ = fs::remove_file(&temporary);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    crate::sys::system::restrict(&mut options, true);
    let mut file = options.open(&temporary).map_err(error)?;
    crate::sys::system::protect(&file, true).map_err(error)?;
    let text = serde_json::to_vec_pretty(value).map_err(io::Error::other)?;
    file.write_all(&text).map_err(error)?;
    file.sync_all().map_err(error)?;
    drop(file);
    fs::rename(&temporary, &path).map_err(error)
}

/// The operators' user IDs. Read for every request: they change without
/// the service.
pub fn operators() -> io::Result<Vec<String>> {
    read(OPERATORS)
}

pub fn set_operators(operators: &[String]) -> io::Result<()> {
    write(OPERATORS, &operators)
}

pub fn connected() -> io::Result<Vec<String>> {
    read(CONNECTED)
}

pub fn set_connected(networks: &[String]) -> io::Result<()> {
    write(CONNECTED, &networks)
}

/// The user's names for networks, by the networks' names.
pub fn labels() -> io::Result<BTreeMap<String, String>> {
    read(LABELS)
}

pub fn set_label(network: &str, label: Option<&str>) -> io::Result<()> {
    let mut labels = labels()?;
    let changed = match label {
        Some(label) => labels.insert(network.into(), label.into()).as_deref() != Some(label),
        None => labels.remove(network).is_some(),
    };
    if changed {
        write(LABELS, &labels)?;
    }
    Ok(())
}
