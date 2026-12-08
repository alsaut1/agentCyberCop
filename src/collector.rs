//! Linux collector: `cybercop-agent collect`, root with reduced rights, started by a systemd timer every minute (one
//! run at a time, see `setup`). It never uses the network (the unit allows only local sockets) and never runs
//! anything from the agent's state folder. From there it reads only `agent.json` (intervals; never the key) and
//! whether the request flags exist, without following links.
//!
//! What it leaves for the agent service is in `out/` (group cybercop-agent, read only for the agent):
//! `indicators.json`, `inventory.json`, `auth.json` and `status.json` (written every run). Its own state — the
//! position in the login logs, counters, known networks — is in `state/`, root only.
//!
//! The rates are those of the agent before 0.8.0: login logs every minute, break-in indicators every 15 minutes,
//! the inventory every 6 hours, right after packages change, or when the client presses «Check now». Key exchange
//! settings (`crypto`) — once a day or on «Check now»; in between the inventory carries the last ones.

use crate::state;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const DIR: &str = "/var/lib/cybercop-agent-collector";

pub fn dir() -> PathBuf {
    std::env::var_os("CYBERCOP_COLLECTOR_DIR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(DIR))
}

pub fn out_dir() -> PathBuf {
    dir().join("out")
}

pub fn state_dir() -> PathBuf {
    dir().join("state")
}

/// The agent asks for a fresh inventory («Check now») / password guessing details by creating these files in its
/// own state folder; it removes them itself once the answer is in `out/`.
pub fn request_inventory_file() -> PathBuf {
    state::dir().join("request-inventory")
}

pub fn request_auth_file() -> PathBuf {
    state::dir().join("request-auth-details")
}

/// How the agent tells the setup step that it sees the collector's files (written by the agent, read by root).
pub fn seen_file() -> PathBuf {
    state::dir().join("collector-seen")
}

#[derive(Serialize, Deserialize, Debug, Default)]
pub struct Status {
    pub version: String,
    pub at: u64,
    #[serde(default)]
    pub errors: Vec<String>,
}

/// Modification time (seconds) of a regular file, not following links.
pub fn mtime(path: &Path) -> Option<u64> {
    let m = fs::symlink_metadata(path).ok()?;
    if !m.file_type().is_file() {
        return None;
    }
    Some(m.mtime().max(0) as u64)
}

pub fn age(path: &Path, now: u64) -> Option<u64> {
    mtime(path).map(|m| now.saturating_sub(m))
}

/// Write a file of `out/`: atomically, readable by the group (cybercop-agent), nobody else.
pub fn write_out(name: &str, data: &[u8]) -> std::io::Result<()> {
    write_mode(&out_dir().join(name), data, 0o640)
}

pub fn write_mode(path: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(mode).custom_flags(libc::O_NOFOLLOW).open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    fs::rename(tmp, path)
}

/// The agent's configuration (intervals), read without following links. The key file is never opened.
fn config() -> Option<state::Config> {
    let data = crate::update::read_plain(&state::dir().join("agent.json")).ok()?;
    serde_json::from_slice(&data).ok()
}

/// A request flag exists and is newer than the answer to it.
fn requested(flag: &Path, answer: &Path) -> bool {
    match (mtime(flag), mtime(answer)) {
        (Some(f), Some(a)) => f >= a,
        (Some(_), None) => true,
        _ => false,
    }
}

#[derive(Serialize, Deserialize, Default)]
struct AuthWritten {
    events: usize,
}

pub fn run() -> i32 {
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("cybercop-agent: collect runs as root (from cybercop-agent-collector.service)");
        return 2;
    }
    if state::is_revoked() {
        return 0;
    }
    let Some(cfg) = config() else {
        crate::log("collector: the agent is not enrolled yet");
        return 0;
    };
    let now = crate::inventory::now();
    let mut errors = Vec::new();
    let indicators_every = if cfg.indicators > 0 { cfg.indicators } else { 900 };
    let inventory_every = if cfg.inventory > 0 { cfg.inventory } else { 6 * 3600 };
    let out = out_dir();
    let ind_path = out.join("indicators.json");
    let inv_path = out.join("inventory.json");
    let stamp = crate::inventory::packages::db_stamp().to_string();
    let old_stamp = fs::read_to_string(state_dir().join("packages.stamp")).unwrap_or_default();

    let ind_due = age(&ind_path, now).is_none_or(|a| a + 30 >= indicators_every);
    let asked = requested(&request_inventory_file(), &inv_path);
    let inv_due = age(&inv_path, now).is_none_or(|a| a >= inventory_every)
        || asked
        || (!old_stamp.is_empty() && stamp != old_stamp);

    // Owners of the listening sockets need CAP_SYS_PTRACE; read them first (only when a report is due), then drop it.
    let ports = if ind_due || inv_due { Some(crate::inventory::ports::collect()) } else { None };
    if let Err(e) = crate::caps::drop_cap(crate::caps::CAP_SYS_PTRACE) {
        errors.push(format!("CAP_SYS_PTRACE not dropped: {e}"));
    }

    if ind_due {
        let ind = crate::indicators::collect_with_ports(ports.clone().unwrap_or_default());
        if let Err(e) = write_out("indicators.json", &serde_json::to_vec(&ind).expect("json")) {
            errors.push(format!("indicators not written: {e}"));
        }
    }

    // Login logs: every run, from the position kept in state/ (moved over from the agent by the setup step).
    let mut auth = crate::auth_linux::load_from(&state_dir());
    crate::auth_linux::poll(&mut auth, now);
    crate::auth_linux::save_to(&state_dir(), &auth);
    let auth_path = out.join("auth.json");
    let written: AuthWritten = fs::read(state_dir().join("auth-written.json")).ok()
        .and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let details = requested(&request_auth_file(), &auth_path);
    let new_events = auth.counters.events.len() != written.events;
    if details || new_events || age(&auth_path, now).is_none_or(|a| a + 30 >= indicators_every) {
        let mut report = auth.counters.report("linux", now, details);
        report.notes = crate::auth_linux::notes(&auth);
        match write_out("auth.json", &serde_json::to_vec(&report).expect("json")) {
            Ok(()) => {
                let w = AuthWritten { events: auth.counters.events.len() };
                let _ = state::write_private(&state_dir().join("auth-written.json"), &serde_json::to_vec(&w).expect("json"));
            }
            Err(e) => errors.push(format!("auth summary not written: {e}")),
        }
    }

    if inv_due {
        // Key exchange settings: once a day (or on «Check now»), otherwise the last ones from state/.
        let crypto = crate::crypto::cached(&state_dir(), now, asked);
        let inv = crate::inventory::collect_with_ports(ports.unwrap_or_default(), Some(crypto), Some(&state_dir()));
        match write_out("inventory.json", &serde_json::to_vec(&inv).expect("json")) {
            Ok(()) => {
                let _ = state::write_private(&state_dir().join("packages.stamp"), stamp.as_bytes());
                crate::log(&format!("collector: inventory with {} packages, {} ports", inv.packages.items.len(), inv.ports.len()));
            }
            Err(e) => errors.push(format!("inventory not written: {e}")),
        }
    } else if old_stamp.is_empty() {
        let _ = state::write_private(&state_dir().join("packages.stamp"), stamp.as_bytes());
    }

    for e in &errors {
        crate::log(&format!("collector: {e}"));
    }
    let status = Status { version: crate::VERSION.to_string(), at: now, errors };
    if let Err(e) = write_out("status.json", &serde_json::to_vec(&status).expect("json")) {
        crate::log(&format!("collector: status not written: {e}"));
        return 1;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_newer_than_answer() {
        let d = std::env::temp_dir().join(format!("cc-coll-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let (flag, answer) = (d.join("flag"), d.join("answer"));
        assert!(!requested(&flag, &answer));
        fs::write(&flag, b"1").unwrap();
        assert!(requested(&flag, &answer));
        // a link is not a request: the collector does not follow links from the agent's folder
        fs::remove_file(&flag).unwrap();
        std::os::unix::fs::symlink("/etc/hostname", &flag).unwrap();
        assert!(!requested(&flag, &answer));
        assert_eq!(mtime(&flag), None);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn out_files_group_readable_only() {
        let d = std::env::temp_dir().join(format!("cc-out-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let p = d.join("x.json");
        write_mode(&p, b"{}", 0o640).unwrap();
        assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o640);
        write_mode(&p, b"{\"a\":1}", 0o640).unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"{\"a\":1}");
        let _ = fs::remove_dir_all(&d);
    }
}
