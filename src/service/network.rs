//! A network's files (see `node::networks` and `enroll::state`), as the
//! service reads and changes them.

use std::{fs, io, path::PathBuf};

use toml_edit::{ArrayOfTables, DocumentMut, Item};
use zeroize::Zeroizing;

use super::api::{Enrollment, Network, NoticeStatus, Rule};
use crate::{
    enroll::{embedded, state},
    node::{config::Config, files, inbound, instance, networks},
    sys::system,
};

fn invalid(e: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

/// What `network` is, as far as its files say: whether it's connected,
/// and what the running node knows better, comes on top (see `server`).
pub fn describe(name: &str, label: Option<&String>, no_resolver: Option<String>) -> Network {
    let mut network = Network {
        name: name.to_owned(),
        label: label.cloned().unwrap_or_else(|| name.to_owned()),
        ..Network::default()
    };
    if let Err(e) = fill(&mut network, label.is_some(), no_resolver) {
        network.error = Some(e.to_string());
    }
    network
}

fn fill(network: &mut Network, named: bool, no_resolver: Option<String>) -> io::Result<()> {
    let path = networks::config(&network.name)?;
    network.removable = path.parent() == Some(&networks::dir(&network.name));
    let config = Config::load(&path).map_err(invalid)?;
    fill_from(network, config, named, no_resolver)
}

/// `fill`, with the network's configuration. It only reads: any user asks
/// for this, while the network's node may be running.
pub(crate) fn fill_from(
    network: &mut Network,
    mut config: Config,
    named: bool,
    no_resolver: Option<String>,
) -> io::Result<()> {
    if let Some(dir) = &config.enrollment {
        let bundle = fs::read_to_string(dir.join(state::BUNDLE))
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", dir.display())))?;
        let summary = embedded::summary(&state::decode_bundle(&bundle)?);
        if !named && !summary.network.is_empty() {
            network.label = summary.network;
        }
        network.device = summary.name;
        network.addresses = summary.addresses;
        network.groups = summary.groups;
        network.expires = (!summary.removed).then_some(summary.not_after);
        network.enrollment = Some(Enrollment {
            server: summary.server,
            removed: summary.removed,
            notices: summary
                .notices
                .iter()
                .map(|n| NoticeStatus {
                    id: n.id,
                    time: n.time,
                    text: n.text.clone(),
                })
                .collect(),
            ..Enrollment::default()
        });
        if summary.removed {
            return Ok(());
        }
    }
    let rules = std::mem::take(&mut config.inbound);
    network.inbound = rules.into_iter().map(Rule::from).collect();
    config.set_system_dns(no_resolver);
    config.no_default_route = crate::sys::default_route::check().err();
    // not the keys: any user asks for this, every few seconds, and
    // showing a network takes none. Nor `Config::finish_renewal`: moving
    // the new key is the node's to do, which fails to take a renewal's
    // bundle if the key is gone from under it
    config.read_without_secrets(files::read_secret)?;
    match &mut network.enrollment {
        Some(enrollment) => {
            enrollment.machine = config.machine;
            enrollment.routes = std::mem::take(&mut config.offered_routes);
            enrollment.segments = std::mem::take(&mut config.offered_segments);
            enrollment.zones = std::mem::take(&mut config.offered_zones);
        }
        None => {
            let device = instance::describe(&config)?;
            network.device = device.name;
            network.addresses = device.addresses.iter().map(ToString::to_string).collect();
        }
    }
    Ok(())
}

impl From<crate::node::config::FirewallRule> for Rule {
    fn from(rule: crate::node::config::FirewallRule) -> Rule {
        let rule = inbound::InboundRule::from(rule);
        Rule {
            proto: rule.proto.to_owned(),
            port: rule.port,
            groups: rule.groups,
            cidrs: rule.cidrs,
            local_cidrs: rule.local_cidrs,
        }
    }
}

/// The local API of the network's node.
pub fn local_api(name: &str) -> io::Result<String> {
    Ok(Config::load(&networks::config(name)?)
        .map_err(invalid)?
        .local_api)
}

/// The enrollment's directory and server.
pub fn enrollment(name: &str) -> io::Result<(PathBuf, String)> {
    let config = Config::load(&networks::config(name)?).map_err(invalid)?;
    let dir = config
        .enrollment
        .ok_or_else(|| io::Error::other("this network has no enrollment server"))?;
    let server = state::server(&dir)?;
    Ok((dir, server))
}

/// Store what the user decided on the network's offers.
pub fn decide(name: &str, offers: &[String], accept: bool) -> io::Result<()> {
    let (dir, _) = enrollment(name)?;
    let decisions = state::Decisions::load(&dir)?;
    let decided = embedded::decide(Some(&decisions.text()), offers, accept).map_err(invalid)?;
    state::Decisions::parse(&decided)
        .map_err(invalid)?
        .store(&dir)
}

pub fn add_rule(
    name: &str,
    proto: &str,
    port: Option<&str>,
    groups: Option<&str>,
) -> io::Result<()> {
    edit(name, |text| add_rule_to(text, proto, port, groups))
}

pub fn remove_rule(name: &str, index: usize, rule: &Rule) -> io::Result<()> {
    edit(name, |text| remove_rule_from(text, index, rule))
}

/// Change the network's configuration; comments and everything else stay.
fn edit(name: &str, change: impl FnOnce(&str) -> Result<String, String>) -> io::Result<()> {
    let path = networks::config(name)?;
    let text = files::read_secret(&path)?;
    let changed = Zeroizing::new(change(&text).map_err(invalid)?);
    Config::parse(&changed).map_err(invalid)?;
    replace(&path, changed.as_bytes())
}

/// The configuration may hold keys: as secret as `networks::create_config`
/// makes it.
fn replace(path: &std::path::Path, contents: &[u8]) -> io::Result<()> {
    use io::Write;
    let temporary = path.with_extension("toml.tmp");
    let error = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", temporary.display()));
    let _ = fs::remove_file(&temporary);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    system::restrict(&mut options, true);
    let mut file = options.open(&temporary).map_err(error)?;
    system::protect(&file, true).map_err(error)?;
    file.write_all(contents).map_err(error)?;
    file.sync_all().map_err(error)?;
    drop(file);
    fs::rename(&temporary, path)
}

/// `text` with another inbound rule (see `inbound::add`), at the end.
fn add_rule_to(
    text: &str,
    proto: &str,
    port: Option<&str>,
    groups: Option<&str>,
) -> Result<String, String> {
    // what it becomes, checked as for the phone apps
    let added = inbound::add(text, proto, port, groups)?;
    let rule = inbound::list(&added)?.pop().ok_or("no rule")?;
    let mut table = toml_edit::Table::new();
    table.insert("proto", rule.proto.into_item());
    if let Some(port) = &rule.port {
        table.insert(
            "port",
            match port.parse::<i64>() {
                Ok(port) => port.into_item(),
                Err(_) => port.as_str().into_item(),
            },
        );
    }
    if let Some(groups) = &rule.groups {
        table.insert(
            "groups",
            Item::Value(
                groups
                    .iter()
                    .map(String::as_str)
                    .collect::<toml_edit::Value>(),
            ),
        );
    }
    let mut document: DocumentMut = text.parse().map_err(|e| format!("{e}"))?;
    match document
        .entry("inbound")
        .or_insert(Item::ArrayOfTables(ArrayOfTables::new()))
    {
        Item::ArrayOfTables(rules) => rules.push(table),
        Item::Value(toml_edit::Value::Array(rules)) => {
            rules.push(table.into_inline_table());
        }
        _ => return Err("inbound isn't a list of rules".into()),
    }
    Ok(document.to_string())
}

/// `text` without the inbound rule at `index`, which must be `rule`.
fn remove_rule_from(text: &str, index: usize, rule: &Rule) -> Result<String, String> {
    let config = Config::parse(text)?;
    if config
        .inbound
        .into_iter()
        .nth(index)
        .map(Rule::from)
        .as_ref()
        != Some(rule)
    {
        return Err("the rules changed in the meantime".into());
    }
    let mut document: DocumentMut = text.parse().map_err(|e| format!("{e}"))?;
    match document.get_mut("inbound") {
        Some(Item::ArrayOfTables(rules)) => {
            rules.remove(index);
        }
        Some(Item::Value(toml_edit::Value::Array(rules))) => {
            rules.remove(index);
        }
        _ => return Err("inbound isn't a list of rules".into()),
    }
    Ok(document.to_string())
}

use toml_edit::Value;

/// `toml_edit::value`, as a method.
trait IntoItem {
    fn into_item(self) -> Item;
}

impl<T: Into<Value>> IntoItem for T {
    fn into_item(self) -> Item {
        Item::Value(self.into())
    }
}

/// Store a finished enrollment as a network of its own; its name here.
pub fn create(enrolled: &embedded::State, machine: bool) -> io::Result<String> {
    let label = enrolled.summary().network;
    let name = free_name(&label)?;
    let dir = networks::dir(&name);
    let existed = dir.exists();
    let decisions = machine.then(state::Decisions::machine);
    let stored = enrolled.store(&dir, decisions.as_ref()).and_then(|()| {
        let text = networks::config_text(&name, &label, networks::free_port());
        networks::create_config(&name, &text)
    });
    if let Err(e) = stored {
        take_back(&dir, existed);
        return Err(e);
    }
    Ok(name)
}

/// Remove what `create` wrote of a network that didn't come to be: its
/// directory, if `create` made it. One that `existed` had no network (see
/// `free_name`), but may have something else, which isn't ours to delete:
/// from it, only the files of a network go, and what was left of writing
/// them.
fn take_back(dir: &std::path::Path, existed: bool) {
    if !existed {
        let _ = fs::remove_dir_all(dir);
        return;
    }
    // the key first, should the rest fail
    let files = [state::KEY, state::NEW_KEY, state::BUNDLE, state::DECISIONS];
    for file in files {
        let _ = fs::remove_file(dir.join(file));
        let _ = fs::remove_file(dir.join(format!(".{file}.tmp")));
    }
    let _ = fs::remove_file(dir.join(networks::CONFIG_FILE));
}

/// A configuration made elsewhere, as a network of its own.
pub fn import(label: &str, text: &str) -> io::Result<String> {
    let mut config = Config::parse(text).map_err(invalid)?;
    config.read_files(files::read_secret)?;
    instance::inspect(&config)?;
    let name = free_name(label)?;
    // a port and local API that others have would keep it from starting
    let mut document: DocumentMut = text.parse().map_err(invalid)?;
    if !document.contains_key("local_api") {
        document.insert("local_api", networks::local_api(&name).into_item());
    }
    let text = Zeroizing::new(document.to_string());
    Config::parse(&text).map_err(invalid)?;
    networks::create_config(&name, &text)?;
    Ok(name)
}

fn free_name(label: &str) -> io::Result<String> {
    crate::enroll::cli::free_name(label)
        .ok_or_else(|| io::Error::other("no free name for the network"))
}

/// Delete a network (which must be stopped) with its key.
pub fn delete(name: &str) -> io::Result<()> {
    let path = networks::config(name)?;
    let dir = networks::dir(name);
    if path.parent() != Some(&dir) {
        return Err(io::Error::other(format!(
            "an administrator made this network's configuration, {}: it can only be deleted there",
            path.display()
        )));
    }
    // the key first, should the rest fail
    for file in [state::KEY, state::NEW_KEY] {
        match fs::remove_file(dir.join(file)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    fs::remove_dir_all(&dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "\
# mine
listen = '[::]:4242' # the port
enrollment = '/var/lib/weft/home'

[[inbound]] # SSH
proto = 'tcp'
port = 22
groups = ['admins']
";

    #[test]
    fn rules_leave_the_rest_alone() {
        let added = add_rule_to(TEXT, "udp", Some("8000-8999"), Some("a, b")).unwrap();
        assert_eq!(
            added,
            format!(
                "{TEXT}\n[[inbound]]\nproto = \"udp\"\nport = \"8000-8999\"\n\
                 groups = [\"a\", \"b\"]\n"
            )
        );
        let rules: Vec<Rule> = Config::parse(&added)
            .unwrap()
            .inbound
            .into_iter()
            .map(Rule::from)
            .collect();
        assert_eq!(rules.len(), 2);
        assert!(add_rule_to(&added, "udp", Some("8000-8999"), Some("a,b")).is_err());
        assert!(add_rule_to(TEXT, "tcp", Some("x"), None).is_err());
        assert_eq!(remove_rule_from(&added, 1, &rules[1]).unwrap(), TEXT);
        // not another one than the user saw
        assert!(remove_rule_from(&added, 0, &rules[1]).is_err());
        assert!(remove_rule_from(&added, 2, &rules[1]).is_err());
        let none = remove_rule_from(TEXT, 0, &rules[0]).unwrap();
        assert!(none.starts_with("# mine\nlisten = '[::]:4242' # the port\n"));
        assert!(Config::parse(&none).unwrap().inbound.is_empty());
        // everyone, everything
        let any = add_rule_to(&none, "any", None, None).unwrap();
        assert_eq!(Config::parse(&any).unwrap().inbound.len(), 1);
    }

    #[test]
    fn a_failed_network_takes_only_its_own_files_along() {
        let base = std::env::temp_dir().join(format!("weft-take-back-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let files = [state::KEY, ".key.tmp", state::BUNDLE, networks::CONFIG_FILE];
        // a directory that was there, with something else in it
        let dir = base.join("theirs");
        fs::create_dir_all(&dir).unwrap();
        for file in files.iter().chain(&["notes"]) {
            fs::write(dir.join(file), "x").unwrap();
        }
        take_back(&dir, true);
        let left: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(left, ["notes"]);
        // one we made
        let dir = base.join("ours");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(state::KEY), "x").unwrap();
        take_back(&dir, false);
        assert!(!dir.exists());
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn rules_in_a_line() {
        let text = "listen = '[::]:1'\nenrollment = '/x'\ninbound = [{ proto = 'icmp' }]\n";
        let added = add_rule_to(text, "tcp", Some("80"), None).unwrap();
        assert_eq!(Config::parse(&added).unwrap().inbound.len(), 2);
    }
}
