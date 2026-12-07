//! Agent state on disk: its own Ed25519 key (readable only by the agent user) and the enrolment answer.

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;

#[cfg(unix)]
const DEFAULT_DIR: &str = "/var/lib/cybercop-agent";
/// Windows: the installer gives this folder to SYSTEM, Administrators and the agent's service account only.
#[cfg(windows)]
const DEFAULT_DIR: &str = r"C:\ProgramData\CybercopAgent";

pub fn dir() -> PathBuf {
    #[cfg(test)]
    if let Some(d) = TEST_DIR.with(|d| d.borrow().clone()) {
        return d;
    }
    std::env::var_os("CYBERCOP_AGENT_STATE").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(DEFAULT_DIR))
}

#[cfg(test)]
thread_local! {
    /// A test's own state folder (tests run in parallel threads; the environment would leak into the others).
    pub static TEST_DIR: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Config {
    pub server: String,
    pub agent_id: String,
    #[serde(default)]
    pub heartbeat: u64,
    #[serde(default)]
    pub indicators: u64,
    #[serde(default)]
    pub inventory: u64,
}

/// Write atomically. Unix: mode 0600. Windows: the file inherits the folder's access list (see DEFAULT_DIR).
pub fn write_private(path: &PathBuf, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts.open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    #[cfg(unix)]
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    fs::rename(tmp, path)
}

pub fn new_key() -> std::io::Result<SigningKey> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| std::io::Error::other(e.to_string()))?;
    let key = SigningKey::from_bytes(&seed);
    fs::create_dir_all(dir())?;
    write_private(&dir().join("key"), &seed)?;
    Ok(key)
}

pub fn key() -> std::io::Result<SigningKey> {
    let seed = fs::read(dir().join("key"))?;
    let seed: [u8; 32] = seed.try_into().map_err(|_| std::io::Error::other("bad key file"))?;
    Ok(SigningKey::from_bytes(&seed))
}

pub fn save_config(c: &Config) -> std::io::Result<()> {
    write_private(&dir().join("agent.json"), &serde_json::to_vec_pretty(c).expect("json"))
}

pub fn config() -> std::io::Result<Config> {
    let data = fs::read(dir().join("agent.json"))?;
    serde_json::from_slice(&data).map_err(|e| std::io::Error::other(e.to_string()))
}

#[cfg(unix)]
pub fn save_pending(name: &str, data: &[u8]) -> std::io::Result<()> {
    write_private(&dir().join(format!("pending-{name}.json")), data)
}

#[cfg(unix)]
pub fn take_pending(name: &str) -> Option<Vec<u8>> {
    fs::read(dir().join(format!("pending-{name}.json"))).ok()
}

pub fn drop_pending(name: &str) {
    let _ = fs::remove_file(dir().join(format!("pending-{name}.json")));
}

/// The pause (see `pause`): written when the control centre answers «revoked», removed when it answers normally.
pub fn mark_revoked() {
    let _ = write_private(&dir().join("revoked"), b"paused: the control centre answered that this agent is revoked\n");
}

pub fn clear_revoked() {
    let _ = fs::remove_file(dir().join("revoked"));
}

pub fn is_revoked() -> bool {
    dir().join("revoked").exists()
}
