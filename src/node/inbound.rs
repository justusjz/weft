//! Editing a profile's inbound firewall rules, for the Android and iOS apps:
//! an enrolled profile starts without any. The apps list the rules, add
//! simple ones, and remove any; everything else in the profile stays as it
//! is (but comments and formatting are lost).

use serde::{Deserialize, Serialize};
use toml::{Table, Value};

use super::config::{Config, FirewallRule, Protocol};

/// An inbound rule, as the apps show it.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct InboundRule {
    /// `tcp`, `udp`, `icmp` or `any`.
    pub proto: &'static str,
    /// `53317` or `8000-8999`; absent: every port.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<String>,
    /// Who may: peers with one of these groups, or addresses in one of the
    /// `cidrs`. Both absent: everyone in the network.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub groups: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cidrs: Option<Vec<String>>,
    /// To what, unless it's the device itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_cidrs: Option<Vec<String>>,
}

impl From<FirewallRule> for InboundRule {
    fn from(rule: FirewallRule) -> InboundRule {
        InboundRule {
            proto: match rule.proto {
                Protocol::Any => "any",
                Protocol::Icmp => "icmp",
                Protocol::Tcp => "tcp",
                Protocol::Udp => "udp",
            },
            port: rule.port.map(|p| p.to_string()),
            groups: rule.groups,
            cidrs: rule.cidrs,
            local_cidrs: rule.local_cidrs,
        }
    }
}

/// The inbound rules of `profile` itself: not those the enrollment server
/// has for a machine.
pub fn list(profile: &str) -> Result<Vec<InboundRule>, String> {
    let config = Config::parse(profile)?;
    Ok(config.inbound.into_iter().map(InboundRule::from).collect())
}

/// `profile` with another inbound rule: `port` as in the configuration
/// (`None` or blank: every port); `groups` separated by commas (`None`:
/// everyone in the network, but no group at all is an error).
pub fn add(
    profile: &str,
    proto: &str,
    port: Option<&str>,
    groups: Option<&str>,
) -> Result<String, String> {
    let mut rule = Table::new();
    rule.insert("proto".into(), proto.into());
    if let Some(port) = port.map(str::trim).filter(|p| !p.is_empty()) {
        rule.insert("port".into(), port.into());
    }
    if let Some(groups) = groups {
        let groups: Vec<&str> = groups
            .split(',')
            .map(str::trim)
            .filter(|g| !g.is_empty())
            .collect();
        if groups.is_empty() {
            return Err("no group given".into());
        }
        rule.insert("groups".into(), groups.into());
    }
    // by itself first: its errors then don't say where in the profile
    let new = FirewallRule::deserialize(rule.clone()).map_err(|e| e.message().to_string())?;
    if list(profile)?.contains(&new.into()) {
        return Err("there is such a rule already".into());
    }
    edit(profile, |rules| {
        rules.push(rule.into());
        Ok(())
    })
}

/// `profile` without the inbound rule at `index` in `list`.
pub fn remove(profile: &str, index: usize) -> Result<String, String> {
    edit(profile, |rules| {
        if index >= rules.len() {
            return Err("there is no such rule anymore".into());
        }
        rules.remove(index);
        Ok(())
    })
}

/// `profile` with its inbound rules changed by `change`, if it's still valid.
fn edit(
    profile: &str,
    change: impl FnOnce(&mut Vec<Value>) -> Result<(), String>,
) -> Result<String, String> {
    let mut table: Table = profile.parse().map_err(|e| format!("{e}"))?;
    let rules = table
        .entry("inbound")
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or("inbound isn't a list of rules")?;
    change(rules)?;
    if rules.is_empty() {
        table.remove("inbound");
    }
    let edited = toml::to_string(&table).map_err(|e| e.to_string())?;
    Config::parse(&edited)?;
    Ok(edited)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enroll::embedded::default_profile;

    #[test]
    fn rules_are_added_and_removed() {
        let empty = default_profile();
        assert_eq!(list(&empty), Ok(vec![]));
        let one = add(&empty, "tcp", Some(" 53317 "), None).unwrap();
        let two = add(&one, "udp", Some("8000-8999"), Some("friends, family,")).unwrap();
        let three = add(&two, "icmp", Some(""), None).unwrap();
        let rule = |proto, port: Option<&str>, groups: Option<&[&str]>| InboundRule {
            proto,
            port: port.map(String::from),
            groups: groups.map(|g| g.iter().map(|g| g.to_string()).collect()),
            cidrs: None,
            local_cidrs: None,
        };
        let localsend = rule("tcp", Some("53317"), None);
        let range = rule("udp", Some("8000-8999"), Some(&["friends", "family"]));
        let icmp = rule("icmp", None, None);
        assert_eq!(list(&three), Ok(vec![localsend, range, icmp]));
        assert_eq!(
            serde_json::to_string(&list(&two).unwrap()).unwrap(),
            r#"[{"proto":"tcp","port":"53317"},{"proto":"udp","port":"8000-8999","groups":["friends","family"]}]"#
        );

        let first = remove(&three, 1).and_then(|p| remove(&p, 1)).unwrap();
        assert_eq!(first, one);
        // and nothing but the rules changed
        let config = |p: &str| p.parse::<Table>().unwrap();
        assert_eq!(config(&remove(&first, 0).unwrap()), config(&empty));
        assert!(remove(&empty, 0).is_err());
    }

    #[test]
    fn wrong_rules_are_refused() {
        assert_eq!(
            add(&default_profile(), "tcp", Some("99999"), None).unwrap_err(),
            "\"99999\" is neither a port (\"22\") nor a range of ports (\"8000-8999\")"
        );
        let profile = add(&default_profile(), "tcp", Some("22"), None).unwrap();
        for (proto, port, groups) in [
            ("sctp", None, None),
            ("tcp", Some("65536"), None),
            ("tcp", Some("9-8"), None),
            ("tcp", Some("ssh"), None),
            ("icmp", Some("1"), None),
            // would mean everyone
            ("tcp", Some("80"), Some("")),
            ("tcp", Some("80"), Some(" , ")),
            // there already
            ("tcp", Some("22"), None),
        ] {
            assert!(
                add(&profile, proto, port, groups).is_err(),
                "{proto} {port:?} {groups:?}"
            );
        }
    }

    /// Rules the apps can't make are shown, and stay.
    #[test]
    fn imported_profiles_keep_the_rest() {
        let profile = "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
             ca = [\"ca.crt\"]\n[[inbound]]\nproto = \"any\"\ncidrs = [\"fd00::/120\"]\n\
             local_cidrs = [\"192.168.1.0/24\"]\n[[outbound]]\nproto = \"tcp\"\nport = 22\n\
             [hosts]\n\"fd00::1\" = [\"192.0.2.1:4242\"]\n";
        let added = add(profile, "tcp", Some("80"), None).unwrap();
        let rules = list(&added).unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].cidrs, Some(vec!["fd00::/120".to_string()]));
        assert_eq!(
            remove(&added, 1).unwrap().parse::<Table>().unwrap(),
            profile.parse::<Table>().unwrap()
        );
    }
}
