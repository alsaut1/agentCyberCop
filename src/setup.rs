//! `cybercop-agent setup` (root): puts the systemd units in place from the texts built into this signed file — the
//! only place they are written, for a fresh install (`install.sh` calls it) and for an update (the agent asks for
//! it through the root updater, see `request`). Since 0.8.0 the collection is done by the collector (root with
//! reduced rights, no network) and the agent service runs without any extra rights.
//!
//! Order, each step undone if it fails: collector folders and units → the login-log position moved from the agent
//! to the collector (agent stopped meanwhile, nothing is read twice) → one collector run, its files must appear →
//! only then the agent's own unit is rewritten without rights and the agent restarted; if it does not come up or
//! does not see the collector's files within 90 s, its previous unit comes back. The result is left in
//! `setup.json` for the agent, which reports it to the control centre.

use crate::collector;
use crate::state;
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

pub const USER: &str = "cybercop-agent";
pub const UNIT_DIR: &str = "/etc/systemd/system";
pub const AGENT: &str = "cybercop-agent.service";
pub const COLLECTOR: &str = "cybercop-agent-collector.service";
pub const TIMER: &str = "cybercop-agent-collector.timer";
pub const UPDATER: &str = "cybercop-agent-update.service";
pub const UPDATER_PATH: &str = "cybercop-agent-update.path";
/// A failed setup is asked for again after this long (seconds).
pub const RETRY: u64 = 6 * 3600;
const WAIT_AGENT: u64 = 90;

fn unit_dir() -> PathBuf {
    std::env::var_os("CYBERCOP_UNIT_DIR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(UNIT_DIR))
}

pub fn agent_unit() -> String {
    format!(
        "[Unit]
Description=HT CYBERCOP agent (Watcher): talks to the control centre and sends what the collector has gathered
Wants=network-online.target
After=network-online.target

[Service]
User={USER}
Group={USER}
ExecStart={bin} run
Restart=on-failure
RestartSec=60
# No extra rights at all: the collector (cybercop-agent-collector.service) reads the system.
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths={state}
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryMax=256M
CPUQuota=25%
Nice=10

[Install]
WantedBy=multi-user.target
",
        bin = crate::update::BIN,
        state = state::dir().display()
    )
}

pub fn collector_unit() -> String {
    format!(
        "[Unit]
Description=HT CYBERCOP agent collector: root with reduced rights, no network; inventory and signs of a break-in

[Service]
Type=oneshot
ExecStart={bin} collect
User=root
# Reading other users' files (package databases, crontabs, authorized_keys, login logs, site files) and, only for
# the owners of listening ports, other users' processes: CAP_SYS_PTRACE is dropped right after that.
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE
AmbientCapabilities=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE
SecureBits=noroot noroot-locked
NoNewPrivileges=yes
SystemCallFilter=~ptrace process_vm_readv process_vm_writev
# No network: local sockets only (systemd, journald, Docker).
RestrictAddressFamilies=AF_UNIX
IPAddressDeny=any
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths={dir}
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
# Not ProtectKernelModules: the collector reads the list of built-in modules in /usr/lib/modules. It cannot load
# modules all the same: the right to load them is not in its bounding set.
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
UMask=0027
MemoryMax=256M
# A helper (dnf) killed at the memory limit does not stop the collector: the inventory goes without what it
# would have given, with the error.
OOMPolicy=continue
CPUQuota=25%
Nice=10
TimeoutStartSec=15min
",
        bin = crate::update::BIN,
        dir = collector::dir().display()
    )
}

pub fn timer_unit() -> String {
    "[Unit]
Description=HT CYBERCOP agent collector, every minute

[Timer]
OnBootSec=1min
OnUnitActiveSec=1min
AccuracySec=5s

[Install]
WantedBy=timers.target
"
    .to_string()
}

pub fn updater_unit() -> String {
    format!(
        "[Unit]
Description=HT CYBERCOP agent updater (installs a signed version only, puts the agent's units in place)

[Service]
Type=oneshot
ExecStart={bin} apply-update
",
        bin = crate::update::BIN
    )
}

pub fn updater_path_unit() -> String {
    format!(
        "[Unit]
Description=HT CYBERCOP agent: a downloaded update or a setup request is waiting

[Path]
PathExists={ready}
Unit={UPDATER}

[Install]
WantedBy=multi-user.target
",
        ready = state::dir().join("update").join("ready").display()
    )
}

/// All units this version expects, by file name.
pub fn units() -> Vec<(&'static str, String)> {
    vec![(AGENT, agent_unit()), (COLLECTOR, collector_unit()), (TIMER, timer_unit()), (UPDATER, updater_unit()),
         (UPDATER_PATH, updater_path_unit())]
}

/// The units on disk are exactly this version's (the agent checks this; it can read /etc/systemd/system).
pub fn units_current() -> bool {
    units().iter().all(|(name, text)| fs::read_to_string(unit_dir().join(name)).ok().as_deref() == Some(text.as_str()))
}

#[derive(Serialize, Deserialize, Debug, Default, Clone)]
pub struct Outcome {
    pub ok: bool,
    pub version: String,
    pub at: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub step: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

pub fn outcome_file() -> PathBuf {
    collector::dir().join("setup.json")
}

pub fn outcome() -> Option<Outcome> {
    serde_json::from_slice(&fs::read(outcome_file()).ok()?).ok()
}

/// The agent (no rights) asks the root updater to run `setup`: the request carries nothing but itself.
pub fn request() -> std::io::Result<()> {
    let dir = state::dir().join("update");
    fs::create_dir_all(&dir)?;
    if dir.join("ready").exists() {
        return Ok(());
    }
    fs::write(dir.join("ready"), br#"{"setup": true}"#)
}

pub fn is_request(data: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(data).ok().and_then(|v| v["setup"].as_bool()) == Some(true)
}

fn systemctl(args: &[&str]) -> Result<(), String> {
    let o = Command::new("systemctl").args(args).output().map_err(|e| format!("systemctl: {e}"))?;
    if o.status.success() {
        Ok(())
    } else {
        Err(format!("systemctl {}: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim()))
    }
}

fn is_active(unit: &str) -> bool {
    Command::new("systemctl").args(["is-active", "--quiet", unit]).status().map(|s| s.success()).unwrap_or(false)
}

fn write_unit(name: &str, text: &str) -> Result<(), String> {
    collector::write_mode(&unit_dir().join(name), text.as_bytes(), 0o644).map_err(|e| format!("{name}: {e}"))
}

fn ids(user: &str) -> Result<(u32, u32), String> {
    let c = std::ffi::CString::new(user).map_err(|e| e.to_string())?;
    let pw = unsafe { libc::getpwnam(c.as_ptr()) };
    if pw.is_null() {
        return Err(format!("no user {user}"));
    }
    Ok(unsafe { ((*pw).pw_uid, (*pw).pw_gid) })
}

fn make_dir(path: &Path, gid: u32, mode: u32) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(m) if !m.file_type().is_dir() => return Err(format!("{}: not a folder", path.display())),
        Ok(_) => {}
        Err(_) => fs::create_dir(path).map_err(|e| format!("{}: {e}", path.display()))?,
    }
    std::os::unix::fs::chown(path, Some(0), Some(gid)).map_err(|e| format!("{}: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|e| format!("{}: {e}", path.display()))
}

fn save_outcome(o: &Outcome, gid: u32) {
    let data = serde_json::to_vec(o).expect("json");
    if collector::write_mode(&outcome_file(), &data, 0o640).is_ok() {
        let _ = std::os::unix::fs::chown(outcome_file(), Some(0), Some(gid));
    }
}

/// What to undo if a later step fails.
#[derive(Default)]
struct Done {
    agent_stopped: bool,
    auth_moved: bool,
    agent_unit_before: Option<String>,
    agent_unit_written: bool,
}

/// `requested`: asked for by the agent through the root updater (not by the installer or by hand). A failed setup of
/// this version is then not repeated before RETRY has passed — whatever the agent asks: it may not see the outcome.
pub fn run(requested: bool) -> i32 {
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("cybercop-agent: setup runs as root");
        return 2;
    }
    let now = crate::inventory::now();
    if requested
        && let Some(o) = outcome()
        && !o.ok
        && o.version == crate::VERSION
        && now.saturating_sub(o.at) < RETRY
    {
        crate::log(&format!("setup of {} failed {} s ago; the next try is not before {} s have passed", o.version,
                            now.saturating_sub(o.at), RETRY));
        return 1;
    }
    let (uid, gid) = match ids(USER) {
        Ok(x) => x,
        Err(e) => {
            crate::log(&format!("setup refused: {e}"));
            return 1;
        }
    };
    let mut done = Done::default();
    let result = steps(uid, gid, &mut done);
    let outcome = match result {
        Ok(()) => Outcome { ok: true, version: crate::VERSION.into(), at: now, ..Default::default() },
        Err((step, error)) => {
            // The outcome first: the agent restarted by the undo must already see that this version failed.
            let o = Outcome { ok: false, version: crate::VERSION.into(), at: now, step: step.into(), error };
            if collector::dir().is_dir() {
                save_outcome(&o, gid);
            }
            undo(&done, uid, gid);
            o
        }
    };
    if outcome.ok {
        crate::log(&format!("setup: units of {} in place, the collector works, the agent runs without extra rights", crate::VERSION));
    } else {
        crate::log(&format!("setup failed at «{}»: {}; the agent keeps working as before", outcome.step, outcome.error));
    }
    if collector::dir().is_dir() {
        save_outcome(&outcome, gid);
    }
    if outcome.ok { 0 } else { 1 }
}

type Step = Result<(), (&'static str, String)>;

fn steps(uid: u32, gid: u32, done: &mut Done) -> Step {
    let _ = uid;
    let at = |s: &'static str| move |e: String| (s, e);
    // 1. Folders and the collector's units (the updater's units too: their text may change between versions).
    make_dir(&collector::dir(), gid, 0o750).map_err(at("folders"))?;
    make_dir(&collector::out_dir(), gid, 0o2750).map_err(at("folders"))?;
    make_dir(&collector::state_dir(), 0, 0o700).map_err(at("folders"))?;
    for (name, text) in [(COLLECTOR, collector_unit()), (TIMER, timer_unit()), (UPDATER, updater_unit()), (UPDATER_PATH, updater_path_unit())] {
        write_unit(name, &text).map_err(at("collector units"))?;
    }
    systemctl(&["daemon-reload"]).map_err(at("collector units"))?;

    // 2. The login-log position, counters and known networks move from the agent to the collector, once, with the
    //    agent stopped: from now on only the collector reads the logs, from the same place.
    let agent_unit_path = unit_dir().join(AGENT);
    let agent_unit_now = fs::read_to_string(&agent_unit_path).ok();
    let switching = agent_unit_now.as_deref() != Some(agent_unit().as_str());
    let target = collector::state_dir().join(crate::auth_linux::STATE_FILE);
    if switching && !target.exists() {
        if is_active(AGENT) {
            systemctl(&["stop", AGENT]).map_err(at("stop the agent"))?;
            done.agent_stopped = true;
        }
        let source = state::dir().join(crate::auth_linux::STATE_FILE);
        if source.exists() {
            let data = crate::update::read_plain(&source).map_err(at("login-log state"))?;
            serde_json::from_slice::<serde_json::Value>(&data).map_err(|e| ("login-log state", e.to_string()))?;
            state::write_private(&target, &data).map_err(|e| ("login-log state", e.to_string()))?;
            done.auth_moved = true;
        }
    }

    // 3. One collector run; its files must appear.
    let started = crate::inventory::now();
    systemctl(&["start", COLLECTOR]).map_err(at("first collector run"))?;
    let status: collector::Status = fs::read(collector::out_dir().join("status.json")).ok()
        .and_then(|b| serde_json::from_slice(&b).ok()).ok_or(("first collector run", "no status.json".to_string()))?;
    if status.at + 5 < started {
        return Err(("first collector run", "status.json is old".into()));
    }
    for f in ["indicators.json", "inventory.json", "auth.json"] {
        if !collector::out_dir().join(f).exists() {
            return Err(("first collector run", format!("no {f}")));
        }
    }

    // 4. Only now the agent loses its rights: new unit, timer on, agent restarted; it must come up and see the files.
    if switching {
        done.agent_unit_before = agent_unit_now;
        let _ = fs::remove_file(collector::seen_file());
        write_unit(AGENT, &agent_unit()).map_err(at("agent unit"))?;
        done.agent_unit_written = true;
        systemctl(&["daemon-reload"]).map_err(at("agent unit"))?;
    }
    systemctl(&["enable", "--now", TIMER]).map_err(at("collector timer"))?;
    systemctl(&["enable", AGENT, UPDATER_PATH]).map_err(at("enable units"))?;
    let _ = systemctl(&["start", UPDATER_PATH]);
    if switching || done.agent_stopped || !is_active(AGENT) {
        let restarted = crate::inventory::now();
        systemctl(&["restart", AGENT]).map_err(at("agent restart"))?;
        if switching {
            let mut ok = false;
            for _ in 0..WAIT_AGENT {
                std::thread::sleep(Duration::from_secs(1));
                if is_active(AGENT) && collector::mtime(&collector::seen_file()).is_some_and(|m| m + 1 >= restarted) {
                    ok = true;
                    break;
                }
            }
            if !ok {
                let why = if is_active(AGENT) { "does not see the collector's files" } else { "did not start" };
                return Err(("agent restart", format!("the agent {why} within {WAIT_AGENT} s")));
            }
        }
        done.agent_stopped = false;
    }
    Ok(())
}

fn undo(done: &Done, uid: u32, gid: u32) {
    let _ = gid;
    let _ = systemctl(&["disable", "--now", TIMER]);
    if done.agent_unit_written {
        match &done.agent_unit_before {
            Some(text) => {
                let _ = write_unit(AGENT, text);
            }
            None => {
                let _ = fs::remove_file(unit_dir().join(AGENT));
            }
        }
    }
    let target = collector::state_dir().join(crate::auth_linux::STATE_FILE);
    if done.auth_moved || done.agent_unit_written {
        // The collector may have read further: its position goes back to the agent, so nothing is read twice.
        if let Ok(data) = fs::read(&target) {
            let back = state::dir().join(crate::auth_linux::STATE_FILE);
            if state::write_private(&back, &data).is_ok() {
                let _ = std::os::unix::fs::chown(&back, Some(uid), Some(ids(USER).map(|x| x.1).unwrap_or(0)));
            }
        }
        let _ = fs::remove_file(&target);
    }
    for f in ["auth-written.json", "packages.stamp"] {
        let _ = fs::remove_file(collector::state_dir().join(f));
    }
    for name in [COLLECTOR, TIMER] {
        let _ = fs::remove_file(unit_dir().join(name));
    }
    let _ = systemctl(&["daemon-reload"]);
    if done.agent_stopped || done.agent_unit_written {
        let _ = systemctl(&["restart", AGENT]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_unit_has_no_rights_collector_no_network() {
        let a = agent_unit();
        assert!(a.contains("CapabilityBoundingSet=\n") && a.contains("AmbientCapabilities=\n"));
        assert!(!a.contains("CAP_"));
        let c = collector_unit();
        assert!(c.contains("RestrictAddressFamilies=AF_UNIX\n") && c.contains("IPAddressDeny=any"));
        assert!(c.contains("SecureBits=noroot noroot-locked") && c.contains("ReadWritePaths=/var/lib/cybercop-agent-collector"));
        assert!(!c.contains("AF_INET"));
        // 0.10.0: reads the built-in modules list, still cannot load modules.
        assert!(!c.contains("ProtectKernelModules=yes") && !c.contains("CAP_SYS_MODULE"));
        assert!(a.contains("ProtectKernelModules=yes"));
        assert!(c.contains("OOMPolicy=continue"));
        assert!(updater_path_unit().contains("PathExists=/var/lib/cybercop-agent/update/ready"));
    }

    #[test]
    fn setup_request_is_only_a_flag() {
        assert!(is_request(br#"{"setup": true}"#));
        assert!(!is_request(br#"{"version": "9.0.0", "url": "x", "sha256": "y", "signature": "z"}"#));
        assert!(!is_request(b"garbage"));
    }
}
