//! What the icon in the panel tells the user about, as notifications: what
//! the networks say, new offers, having to sign in again, and connections
//! that fail. What was told is remembered in a file, so that it isn't told
//! again after a restart.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::PathBuf,
};

use serde::{Deserialize, Serialize};
use weft::desktop::{Network, Networks, RouteState, State};

use crate::format;

#[derive(Debug, PartialEq, Eq)]
pub struct News {
    pub title: String,
    pub text: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct Told {
    /// The last notice's ID.
    notice: u64,
    offers: BTreeSet<String>,
    sign_in: bool,
    removed: bool,
    #[serde(skip)]
    failed: bool,
}

#[derive(Default)]
pub struct Memory {
    file: Option<PathBuf>,
    told: BTreeMap<String, Told>,
}

impl Memory {
    pub fn load() -> Memory {
        let Some(file) = file() else {
            return Memory::default();
        };
        let told = fs::read_to_string(&file)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        Memory {
            file: Some(file),
            told,
        }
    }

    fn save(&self) -> io::Result<()> {
        let Some(file) = &self.file else {
            return Ok(());
        };
        if let Some(dir) = file.parent() {
            fs::create_dir_all(dir)?;
        }
        let new = file.with_extension("new");
        fs::write(&new, serde_json::to_vec(&self.told)?)?;
        fs::rename(new, file)
    }

    /// What's new since the last time.
    pub fn news(&mut self, networks: &Networks) -> Vec<News> {
        let mut all = Vec::new();
        let mut now = BTreeMap::new();
        for network in &networks.networks {
            let before = self.told.get(&network.name);
            let (told, news) = compare(network, before);
            now.insert(network.name.clone(), told);
            all.extend(news);
        }
        if now != self.told {
            self.told = now;
            // told again after the next start, then
            let _ = self.save();
        }
        all
    }
}

fn file() -> Option<PathBuf> {
    let set = |name| std::env::var_os(name).map(PathBuf::from);
    let absolute = |dir: &PathBuf| dir.is_absolute();
    let dir = match () {
        _ if cfg!(windows) => set("LOCALAPPDATA").filter(absolute)?.join("Weft"),
        _ if cfg!(target_os = "macos") => {
            std::env::home_dir()?.join("Library/Application Support/Weft")
        }
        _ => set("XDG_STATE_HOME")
            .filter(absolute)
            .or_else(|| Some(std::env::home_dir()?.join(".local/state")))?
            .join("weft"),
    };
    Some(dir.join("told.json"))
}

fn compare(network: &Network, before: Option<&Told>) -> (Told, Vec<News>) {
    let mut news = Vec::new();
    let label = &network.label;
    let mut tell = |title: String, text: String| news.push(News { title, text });
    let mut now = Told {
        failed: network.state == State::Failed,
        ..Told::default()
    };
    if now.failed && !before.is_some_and(|b| b.failed) {
        let why = network.error.as_deref().unwrap_or("it ended");
        tell(format!("Can't connect to {label}"), format::sentence(why));
    }
    let Some(enrollment) = &network.enrollment else {
        return (now, news);
    };
    now.sign_in = enrollment.sign_in;
    if now.sign_in && !before.is_some_and(|b| b.sign_in) {
        tell(
            format!("Sign in again to stay in {label}"),
            "Until you do, this device gets no new certificate.".into(),
        );
    }
    now.removed = enrollment.removed;
    if now.removed && !before.is_some_and(|b| b.removed) {
        tell(
            format!("Removed from {label}"),
            "The enrollment server removed this device from the network.".into(),
        );
    }
    let new = |state: RouteState| state == RouteState::Undecided;
    let routes = enrollment.routes.iter().filter(|r| new(r.state));
    let zones = enrollment.zones.iter().filter(|z| new(z.state));
    let segments = enrollment.segments.iter().filter(|s| new(s.state));
    now.offers = routes
        .map(|r| r.prefix.clone())
        .chain(zones.map(|z| z.zone.clone()))
        .chain(segments.map(|s| format!("{}={}", s.segment, s.destination)))
        .collect();
    // the user just joined it, and was asked already
    if let Some(before) = before
        && !now.offers.is_subset(&before.offers)
    {
        tell(
            format!("New offers in {label}"),
            "The network offers new routes, names or segments. Until you accept them, they \
             aren't used."
                .into(),
        );
    }
    let last = enrollment.notices.iter().map(|n| n.id).max();
    now.notice = last.unwrap_or_default().max(before.map_or(0, |b| b.notice));
    if let Some(before) = before {
        for notice in &enrollment.notices {
            if notice.id > before.notice {
                tell(label.clone(), notice.text.clone());
            }
        }
    }
    (now, news)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Demo;
    use weft::desktop::NoticeStatus;

    #[test]
    fn tells_each_thing_once() {
        let demo = Demo::new(true);
        let mut memory = Memory::default();
        let titles = |news: Vec<News>| news.into_iter().map(|n| n.title).collect::<Vec<_>>();
        let first = memory.news(&demo.networks());
        assert_eq!(titles(first), ["Can't connect to lab"]);
        assert!(memory.news(&demo.networks()).is_empty());

        if let Some(enrollment) = &mut demo.networks().networks[1].enrollment {
            enrollment.sign_in = true;
            enrollment.notices.push(NoticeStatus {
                id: 4,
                time: 0,
                text: "Maintenance tonight".into(),
            });
            let mut route = enrollment.routes[1].clone();
            route.prefix = "192.168.78.0/24".into();
            enrollment.routes.push(route);
        }
        assert_eq!(
            titles(memory.news(&demo.networks())),
            [
                "Sign in again to stay in Home",
                "New offers in Home",
                "Home"
            ]
        );
        assert!(memory.news(&demo.networks()).is_empty());

        // a decision isn't news
        if let Some(enrollment) = &mut demo.networks().networks[1].enrollment {
            enrollment.routes[2].state = RouteState::Accepted;
        }
        assert!(memory.news(&demo.networks()).is_empty());
    }
}
