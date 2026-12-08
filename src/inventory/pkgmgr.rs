//! What the package manager sees, as it is: the versions its lists offer for the installed packages and which list
//! each comes from, the held packages, when the lists were last updated; the package sources and the automatic
//! update settings. The agent compares nothing and judges nothing: that is the control centre's job.
//!
//! apt (Debian, Ubuntu): the downloaded lists are read directly (`/var/lib/apt/lists`, and Ubuntu Pro's own lists of
//! `/var/lib/ubuntu-advantage/apt-esm` when they are there). dnf (RHEL family): dnf itself is asked, offline, on a
//! copy of its cache made in the collector's private temporary folder — dnf wants to write next to its cache, and
//! nothing is ever written to the system's. Both are read again only when the lists or the installed packages
//! changed; in between the last result is kept in the collector's state folder.
//!
//! Never read: apt's `auth.conf` and `auth.conf.d`, Ubuntu Pro's `private` folder (logins and tokens live there).
//! Source files are sent line by line as they are; the control centre drops logins, passwords, tokens and address
//! parameters on receipt.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Paths the agent never opens.
pub fn forbidden(path: &Path) -> bool {
    let p = path.to_string_lossy();
    p.starts_with("/etc/apt/auth.conf") || p.starts_with("/var/lib/ubuntu-advantage/private")
}

pub const LINE_MAX: usize = 500;
pub const FILE_LINES_MAX: usize = 400;
pub const FILES_MAX: usize = 100;

#[derive(Serialize, Deserialize, Debug, Default, PartialEq, Clone)]
pub struct Line {
    pub n: usize,
    pub text: String,
}

#[derive(Serialize, Deserialize, Debug, Default, PartialEq, Clone)]
pub struct FileLines {
    pub path: String,
    pub lines: Vec<Line>,
}

/// Lines of a configuration file as they are, without empty and comment lines, each cut to LINE_MAX characters.
pub fn file_lines(path: &str, text: &str) -> FileLines {
    let lines = text
        .lines()
        .enumerate()
        .filter(|(_, l)| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#') && !t.starts_with(';')
        })
        .take(FILE_LINES_MAX)
        .map(|(i, l)| Line { n: i + 1, text: l.trim_end().chars().take(LINE_MAX).collect() })
        .collect();
    FileLines { path: path.to_string(), lines }
}

fn read_files(paths: &[PathBuf], errors: &mut Vec<String>) -> Vec<FileLines> {
    let mut out = Vec::new();
    for p in paths.iter().take(FILES_MAX) {
        if forbidden(p) {
            continue;
        }
        match fs::read_to_string(p) {
            Ok(t) => out.push(file_lines(&p.to_string_lossy(), &t)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => errors.push(format!("{}: {e}", p.display())),
        }
    }
    out
}

/// Regular files of a folder ending with one of `suffixes`, sorted by name (links are not followed).
fn files_in(dir: &str, suffixes: &[&str]) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
                .map(|e| e.path())
                .filter(|p| suffixes.iter().any(|s| p.to_string_lossy().ends_with(s)))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

fn mtime(path: &Path) -> u64 {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// --- What the package manager sees ---

/// One list (apt) or repository (dnf) the versions come from.
#[derive(Serialize, Deserialize, Debug, Default, PartialEq, Clone)]
pub struct Index {
    /// apt: the list file name; dnf: the repository id.
    pub id: String,
    /// apt: "apt" (the system's lists) or "apt-esm" (Ubuntu Pro's lists, read even when Pro is not attached).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub lists: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub origin: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub suite: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub codename: String,
    /// apt: the Date line of the list's Release file, as it is.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub date: String,
    /// When the list or the repository metadata was last written on the server (seconds).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub updated_at: u64,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

/// A version the package manager offers for an installed package.
#[derive(Serialize, Deserialize, Debug, Default, PartialEq, Clone)]
pub struct Available {
    pub name: String,
    pub arch: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub release: String,
    #[serde(default, skip_serializing_if = "is_zero32")]
    pub epoch: u32,
    /// Position in `indexes`.
    pub index: usize,
    /// apt: Phased-Update-Percentage of this version, when the list gives one (Ubuntu's staged rollout).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phased: Option<u32>,
}

fn is_zero32(v: &u32) -> bool {
    *v == 0
}

#[derive(Serialize, Deserialize, Debug, Default, PartialEq, Clone)]
pub struct Seen {
    /// "apt" or "dnf".
    pub tool: String,
    /// apt: the stamp a successful `apt update` leaves (/var/lib/apt/periodic/update-success-stamp);
    /// dnf: the cache's last_makecache. Seconds, 0 — none.
    pub updated_at: u64,
    /// The newest change among the list files.
    pub lists_changed_at: u64,
    pub indexes: Vec<Index>,
    pub available: Vec<Available>,
    /// apt: packages on hold (dpkg selection «hold»); dnf: the versionlock lines as they are.
    pub held: Vec<String>,
}

// apt

pub const APT_LISTS: [(&str, &str); 2] =
    [("apt", "/var/lib/apt/lists"), ("apt-esm", "/var/lib/ubuntu-advantage/apt-esm/var/lib/apt/lists")];

/// Header fields of a Release / InRelease file (the signature around it is skipped).
pub fn parse_release(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        if line.starts_with("-----BEGIN PGP SIGNATURE") {
            break;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        if let Some((k, v)) = line.split_once(':')
            && ["Origin", "Label", "Suite", "Codename", "Date"].contains(&k)
        {
            out.insert(k.to_string(), v.trim().to_string());
        }
    }
    out
}

/// The Release file a Packages list belongs to: the (In)Release of the same folder whose name, without
/// "InRelease"/"Release", is the longest start of the list's name.
pub fn release_for(list: &str, releases: &[String]) -> Option<String> {
    releases
        .iter()
        .filter_map(|r| {
            let base = r.strip_suffix("InRelease").or_else(|| r.strip_suffix("Release"))?;
            list.starts_with(base).then_some((base.len(), r.ends_with("InRelease"), r))
        })
        .max_by_key(|(len, inrel, _)| (*len, *inrel))
        .map(|(_, _, r)| r.clone())
}

/// One Packages list: the stanzas of installed package names → (name, arch, version, phased).
pub fn parse_packages(reader: impl BufRead, installed: &BTreeSet<String>) -> Vec<(String, String, String, Option<u32>)> {
    let mut out = Vec::new();
    let (mut name, mut arch, mut version, mut phased) = (String::new(), String::new(), String::new(), None);
    let mut flush = |name: &mut String, arch: &mut String, version: &mut String, phased: &mut Option<u32>| {
        if !name.is_empty() && installed.contains(name.as_str()) {
            out.push((std::mem::take(name), std::mem::take(arch), std::mem::take(version), phased.take()));
        }
        name.clear();
        arch.clear();
        version.clear();
        *phased = None;
    };
    for line in reader.lines() {
        let Ok(line) = line else { break };
        if line.is_empty() {
            flush(&mut name, &mut arch, &mut version, &mut phased);
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            match k {
                "Package" => name = v.trim().to_string(),
                "Architecture" => arch = v.trim().to_string(),
                "Version" => version = v.trim().to_string(),
                "Phased-Update-Percentage" => phased = v.trim().parse().ok(),
                _ => {}
            }
        }
    }
    flush(&mut name, &mut arch, &mut version, &mut phased);
    out
}

/// Names of packages on hold in the dpkg status file.
pub fn dpkg_held(status: &str) -> Vec<String> {
    let mut out = Vec::new();
    for block in status.split("\n\n") {
        let mut name = "";
        let mut hold = false;
        for line in block.lines() {
            if let Some(v) = line.strip_prefix("Package:") {
                name = v.trim();
            } else if let Some(v) = line.strip_prefix("Status:") {
                hold = v.split_whitespace().next() == Some("hold");
            }
        }
        if hold && !name.is_empty() {
            out.push(name.to_string());
        }
    }
    out
}

fn apt_lists() -> Vec<(&'static str, PathBuf, Vec<String>)> {
    APT_LISTS
        .iter()
        .filter_map(|(kind, dir)| {
            let mut names: Vec<String> = fs::read_dir(dir)
                .ok()?
                .flatten()
                .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            Some((*kind, PathBuf::from(dir), names))
        })
        .collect()
}

fn apt_stamp() -> String {
    let mut newest = 0;
    let mut count = 0;
    for (_, dir, names) in apt_lists() {
        for n in names.iter().filter(|n| n.ends_with("_Packages") || n.ends_with("Release")) {
            newest = newest.max(mtime(&dir.join(n)));
            count += 1;
        }
    }
    format!("apt:{newest}:{count}")
}

fn apt_seen(installed: &BTreeSet<String>, errors: &mut Vec<String>) -> Seen {
    let mut seen = Seen { tool: "apt".into(), updated_at: mtime(Path::new("/var/lib/apt/periodic/update-success-stamp")), ..Default::default() };
    for (kind, dir, names) in apt_lists() {
        let releases: Vec<String> = names.iter().filter(|n| n.ends_with("Release")).cloned().collect();
        for list in names.iter().filter(|n| n.ends_with("_Packages")) {
            let path = dir.join(list);
            seen.lists_changed_at = seen.lists_changed_at.max(mtime(&path));
            let mut index = Index { id: list.clone(), lists: kind.to_string(), updated_at: mtime(&path), ..Default::default() };
            if let Some(r) = release_for(list, &releases) {
                let f = parse_release(&fs::read_to_string(dir.join(&r)).unwrap_or_default());
                let get = |k: &str| f.get(k).cloned().unwrap_or_default();
                (index.origin, index.label, index.suite, index.codename, index.date) =
                    (get("Origin"), get("Label"), get("Suite"), get("Codename"), get("Date"));
            }
            let file = match fs::File::open(&path) {
                Ok(f) => f,
                Err(e) => {
                    errors.push(format!("{}: {e}", path.display()));
                    continue;
                }
            };
            let at = seen.indexes.len();
            seen.indexes.push(index);
            for (name, arch, version, phased) in parse_packages(BufReader::new(file), installed) {
                seen.available.push(Available { name, arch, version, index: at, phased, ..Default::default() });
            }
        }
    }
    seen.held = dpkg_held(&fs::read_to_string(super::packages::DPKG_STATUS).unwrap_or_default());
    seen
}

// dnf

pub const DNF_CACHE: &str = "/var/cache/dnf";
pub const DNF_QF: &str = "%{name}\\t%{epoch}\\t%{version}\\t%{release}\\t%{arch}\\t%{repoid}\\n";

/// Newest change in dnf's cache (top level and each repository's repodata) and how many entries there are.
fn dnf_stamp() -> String {
    let root = Path::new(DNF_CACHE);
    let mut newest = mtime(root);
    let mut count = 0;
    if let Ok(rd) = fs::read_dir(root) {
        for e in rd.flatten() {
            newest = newest.max(mtime(&e.path()));
            count += 1;
            newest = newest.max(mtime(&e.path().join("repodata")));
            newest = newest.max(mtime(&e.path().join("repodata/repomd.xml")));
        }
    }
    format!("dnf:{newest}:{count}")
}

/// Copy dnf's cache without downloaded packages (dnf refuses a repository whose metadata is incomplete, so all of
/// the metadata goes); links are skipped.
fn copy_tree(from: &Path, to: &Path) -> std::io::Result<u64> {
    fs::create_dir_all(to)?;
    let mut bytes = 0;
    for e in fs::read_dir(from)?.flatten() {
        let name = e.file_name();
        let n = name.to_string_lossy();
        let t = e.file_type()?;
        if t.is_dir() {
            if n == "packages" {
                continue;
            }
            bytes += copy_tree(&e.path(), &to.join(&name))?;
        } else if t.is_file() {
            bytes += fs::copy(e.path(), to.join(&name))?;
        }
    }
    Ok(bytes)
}

/// `dnf repoquery` lines → (name, epoch, version, release, arch, repo).
pub fn parse_repoquery(text: &str) -> Vec<(String, u32, String, String, String, String)> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            (f.len() == 6).then(|| (f[0].into(), f[1].parse().unwrap_or(0), f[2].into(), f[3].into(), f[4].into(), f[5].into()))
        })
        .collect()
}

fn dnf_seen(installed: &BTreeSet<String>, errors: &mut Vec<String>) -> Seen {
    let mut seen = Seen { tool: "dnf".into(), updated_at: mtime(&Path::new(DNF_CACHE).join("last_makecache")), ..Default::default() };
    // The collector's /tmp is its own (PrivateTmp) and is gone after the run.
    let tmp = std::env::temp_dir().join(format!("cybercop-dnf-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let cache = tmp.join("cache");
    if let Err(e) = copy_tree(Path::new(DNF_CACHE), &cache) {
        errors.push(format!("dnf cache not copied: {e}"));
        let _ = fs::remove_dir_all(&tmp);
        return seen;
    }
    let c = cache.to_string_lossy();
    let set = |k: &str, v: &str| format!("--setopt={k}={v}");
    let out = Command::new("dnf")
        .args(["-C", "-q", "-y", "--disableplugin=*"])
        .arg(set("cachedir", &c))
        .arg(set("system_cachedir", &c))
        .arg(set("logdir", &tmp.join("log").to_string_lossy()))
        .arg(set("persistdir", &tmp.join("lib").to_string_lossy()))
        .args(["repoquery", "--available", "--qf", DNF_QF])
        .env("LC_ALL", "C")
        .output();
    match out {
        Ok(o) => {
            if !o.status.success() {
                let err = String::from_utf8_lossy(&o.stderr);
                errors.push(format!("dnf repoquery: exit {}: {}", o.status, err.lines().last().unwrap_or("").chars().take(200).collect::<String>()));
            }
            let mut repos: BTreeMap<String, usize> = BTreeMap::new();
            for (name, epoch, version, release, arch, repo) in parse_repoquery(&String::from_utf8_lossy(&o.stdout)) {
                if !installed.contains(&name) {
                    continue;
                }
                let at = *repos.entry(repo.clone()).or_insert_with(|| {
                    seen.indexes.push(Index { id: repo.clone(), ..Default::default() });
                    seen.indexes.len() - 1
                });
                seen.available.push(Available { name, arch, version, release, epoch, index: at, phased: None });
            }
        }
        Err(e) => errors.push(format!("dnf: {e}")),
    }
    // When each repository's metadata was written: repodata/repomd.xml of `<repo>-<hash>` folders.
    if let Ok(rd) = fs::read_dir(DNF_CACHE) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            let at = mtime(&e.path().join("repodata/repomd.xml"));
            if at == 0 {
                continue;
            }
            seen.lists_changed_at = seen.lists_changed_at.max(at);
            if let Some((repo, _)) = n.rsplit_once('-')
                && let Some(i) = seen.indexes.iter_mut().find(|i| i.id == repo)
            {
                i.updated_at = i.updated_at.max(at);
            }
        }
    }
    let _ = fs::remove_dir_all(&tmp);
    for f in read_files(&[PathBuf::from("/etc/dnf/plugins/versionlock.list")], errors) {
        seen.held.extend(f.lines.into_iter().map(|l| l.text));
    }
    seen
}

#[derive(Serialize, Deserialize)]
struct Cached {
    stamp: String,
    seen: Seen,
}

/// The package manager's view, read again only when its lists or the installed packages changed (`state` — where
/// the last one is kept; None — read every time).
pub fn seen(format: &str, installed: &BTreeSet<String>, state: Option<&Path>, errors: &mut Vec<String>) -> Option<Seen> {
    let apt = format == "deb" && Path::new(APT_LISTS[0].1).is_dir();
    let dnf = format == "rpm" && Path::new(DNF_CACHE).is_dir() && which("dnf");
    if !apt && !dnf {
        return None;
    }
    let stamp = format!("{}:{}", if apt { apt_stamp() } else { dnf_stamp() }, super::packages::db_stamp());
    let path = state.map(|s| s.join("pkgmgr.json"));
    if let Some(p) = &path
        && let Some(c) = fs::read(p).ok().and_then(|b| serde_json::from_slice::<Cached>(&b).ok())
        && c.stamp == stamp
    {
        return Some(c.seen);
    }
    let mut errs = Vec::new();
    let seen = if apt { apt_seen(installed, &mut errs) } else { dnf_seen(installed, &mut errs) };
    if let Some(p) = &path
        && errs.is_empty()
    {
        let _ = crate::state::write_private(p, &serde_json::to_vec(&Cached { stamp, seen: seen.clone() }).expect("json"));
    }
    errors.extend(errs);
    Some(seen)
}

fn which(prog: &str) -> bool {
    ["/usr/bin", "/bin", "/usr/sbin", "/sbin"].iter().any(|d| Path::new(d).join(prog).exists())
}

// --- Sources and automatic updates ---

pub fn sources(errors: &mut Vec<String>) -> Vec<FileLines> {
    let mut paths = vec![PathBuf::from("/etc/apt/sources.list")];
    paths.extend(files_in("/etc/apt/sources.list.d", &[".list", ".sources"]));
    paths.push(PathBuf::from("/etc/dnf/dnf.conf"));
    paths.extend(files_in("/etc/yum.repos.d", &[".repo"]));
    read_files(&paths, errors)
}

#[derive(Serialize, Debug, Default)]
pub struct Unit {
    pub unit: String,
    pub enabled: String,
    pub active: String,
}

#[derive(Serialize, Debug, Default)]
pub struct AutoUpdates {
    /// apt: the APT::Periodic and Unattended-Upgrade lines of `apt-config dump`, as they are.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub apt_config: Vec<String>,
    /// dnf-automatic / yum-cron settings files.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<FileLines>,
    /// The timers and services that update by themselves, those that exist.
    pub units: Vec<Unit>,
}

pub const AUTO_UNITS: [&str; 9] = [
    "apt-daily.timer", "apt-daily-upgrade.timer", "unattended-upgrades.service", "dnf-makecache.timer",
    "dnf-automatic.timer", "dnf-automatic-install.timer", "dnf-automatic-download.timer",
    "dnf-automatic-notifyonly.timer", "dnf5-automatic.timer",
];

pub fn apt_config_lines(dump: &str) -> Vec<String> {
    dump.lines()
        .filter(|l| l.starts_with("APT::Periodic") || l.starts_with("Unattended-Upgrade::"))
        .take(FILE_LINES_MAX)
        .map(|l| l.chars().take(LINE_MAX).collect())
        .collect()
}

pub fn auto_updates(errors: &mut Vec<String>) -> AutoUpdates {
    let mut a = AutoUpdates::default();
    if which("apt-config")
        && let Ok(o) = Command::new("apt-config").arg("dump").env("LC_ALL", "C").output()
    {
        a.apt_config = apt_config_lines(&String::from_utf8_lossy(&o.stdout));
    }
    a.files = read_files(
        &["/etc/dnf/automatic.conf", "/etc/dnf/dnf5-plugins/automatic.conf", "/etc/yum/yum-cron.conf"].map(PathBuf::from),
        errors,
    );
    let mut args = vec!["show", "--property=Id,LoadState,UnitFileState,ActiveState", "--"];
    args.extend(AUTO_UNITS);
    if let Ok(o) = Command::new("systemctl").args(&args).output() {
        for u in crate::systemd::parse_show(&String::from_utf8_lossy(&o.stdout)) {
            let get = |k: &str| u.get(k).and_then(|v| v.first()).cloned().unwrap_or_default();
            if get("LoadState") == "loaded" {
                a.units.push(Unit { unit: get("Id"), enabled: get("UnitFileState"), active: get("ActiveState") });
            }
        }
    }
    a
}

// --- Ubuntu Pro ---

pub const PRO_STATUS: &str = "/var/lib/ubuntu-advantage/status.json";

/// status.json as it is, without the account's and the contract's name and number.
pub fn pro_without_ids(mut v: serde_json::Value) -> serde_json::Value {
    for (part, keys) in [("account", &["name", "id", "external_account_ids"][..]), ("contract", &["name", "id"][..])] {
        if let Some(o) = v.get_mut(part).and_then(|p| p.as_object_mut()) {
            for k in keys {
                o.remove(*k);
            }
        }
    }
    v
}

pub fn pro(errors: &mut Vec<String>) -> Option<serde_json::Value> {
    let data = match fs::read(PRO_STATUS) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            errors.push(format!("{PRO_STATUS}: {e}"));
            return None;
        }
    };
    match serde_json::from_slice(&data) {
        Ok(v) => Some(pro_without_ids(v)),
        Err(e) => {
            errors.push(format!("{PRO_STATUS}: {e}"));
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_reads_logins() {
        assert!(forbidden(Path::new("/etc/apt/auth.conf")));
        assert!(forbidden(Path::new("/etc/apt/auth.conf.d/90ubuntu-advantage")));
        assert!(forbidden(Path::new("/var/lib/ubuntu-advantage/private/machine-token.json")));
        assert!(!forbidden(Path::new("/etc/apt/sources.list.d/ubuntu.sources")));
        assert!(!forbidden(Path::new(PRO_STATUS)));
    }

    #[test]
    fn lines_as_they_are_without_comments() {
        let long = "x".repeat(600);
        let f = file_lines("/etc/apt/sources.list", &format!("# c\n\ndeb https://u:p@h/x noble main\n  ; c\n{long}\n"));
        assert_eq!(f.lines.len(), 2);
        assert_eq!(f.lines[0], Line { n: 3, text: "deb https://u:p@h/x noble main".into() });   // logins stay: the centre drops them
        assert_eq!((f.lines[1].n, f.lines[1].text.len()), (5, LINE_MAX));
    }

    #[test]
    fn release_files_and_lists() {
        let rel = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: Ubuntu\nLabel: Ubuntu\nSuite: noble-updates\nCodename: noble\nDate: Mon, 07 Dec 2026 18:00:00 UTC\nSHA256:\n abc 1 main/x\n-----BEGIN PGP SIGNATURE-----\nOrigin: evil\n";
        let f = parse_release(rel);
        assert_eq!(f["Suite"], "noble-updates");
        assert_eq!(f["Origin"], "Ubuntu");
        assert_eq!(f.len(), 5);
        let releases = vec!["archive.ubuntu.com_ubuntu_dists_noble_InRelease".to_string(),
                            "archive.ubuntu.com_ubuntu_dists_noble-updates_InRelease".to_string(),
                            "example.com_repo_._Release".to_string()];
        assert_eq!(release_for("archive.ubuntu.com_ubuntu_dists_noble-updates_main_binary-amd64_Packages", &releases).as_deref(),
                   Some("archive.ubuntu.com_ubuntu_dists_noble-updates_InRelease"));
        assert_eq!(release_for("archive.ubuntu.com_ubuntu_dists_noble_main_binary-amd64_Packages", &releases).as_deref(),
                   Some("archive.ubuntu.com_ubuntu_dists_noble_InRelease"));
        assert_eq!(release_for("example.com_repo_._Packages", &releases).as_deref(), Some("example.com_repo_._Release"));
    }

    #[test]
    fn packages_only_installed_with_phasing() {
        let text = "Package: openssl\nArchitecture: amd64\nVersion: 3.0.13-0ubuntu3.6\nPhased-Update-Percentage: 30\nDescription: x\n more\n\n\
Package: other\nArchitecture: amd64\nVersion: 1\n\nPackage: bash\nArchitecture: amd64\nVersion: 5.2.21-2ubuntu4\n";
        let installed: BTreeSet<String> = ["openssl", "bash"].iter().map(|s| s.to_string()).collect();
        let p = parse_packages(text.as_bytes(), &installed);
        assert_eq!(p, vec![("openssl".into(), "amd64".into(), "3.0.13-0ubuntu3.6".into(), Some(30)),
                           ("bash".into(), "amd64".into(), "5.2.21-2ubuntu4".into(), None)]);
    }

    #[test]
    fn held_packages() {
        let s = "Package: a\nStatus: hold ok installed\n\nPackage: b\nStatus: install ok installed\n";
        assert_eq!(dpkg_held(s), vec!["a"]);
    }

    #[test]
    fn repoquery_lines() {
        let r = parse_repoquery("openssl\t1\t3.2.2\t16.el10_1\tx86_64\tbaseos\nbad line\n");
        assert_eq!(r, vec![("openssl".into(), 1, "3.2.2".into(), "16.el10_1".into(), "x86_64".into(), "baseos".into())]);
    }

    #[test]
    fn apt_periodic_only() {
        let d = "APT::Architecture \"amd64\";\nAPT::Periodic::Update-Package-Lists \"1\";\nUnattended-Upgrade::Allowed-Origins:: \"${distro_id}:${distro_codename}-security\";\nAcquire::http::Proxy \"x\";\n";
        assert_eq!(apt_config_lines(d), vec!["APT::Periodic::Update-Package-Lists \"1\";",
                                             "Unattended-Upgrade::Allowed-Origins:: \"${distro_id}:${distro_codename}-security\";"]);
    }

    #[test]
    fn pro_without_account_and_contract_ids() {
        let v = serde_json::json!({"attached": true, "account": {"name": "ACME", "id": "a1", "created_at": "t", "external_account_ids": [1]},
                                   "contract": {"name": "C", "id": "c1", "tech_support_level": "essential", "products": ["uai"]},
                                   "services": [{"name": "esm-infra", "status": "enabled"}]});
        let p = pro_without_ids(v);
        assert_eq!(p["account"], serde_json::json!({"created_at": "t"}));
        assert_eq!(p["contract"], serde_json::json!({"tech_support_level": "essential", "products": ["uai"]}));
        assert_eq!(p["services"][0]["status"], "enabled");
        assert_eq!(p["attached"], true);
    }
}
