//! Key exchange settings as they are on the server, taken once a day and sent as they are: the control centre
//! alone decides what they mean. The agent opens no connections for this and judges nothing.
//!
//! - SSH server: the `kexalgorithms` line of `sshd -T` and the `KexAlgorithms` lines of its files (file and line);
//! - nginx: the `ssl_ecdh_curve` lines of its configuration, following `include` (file and line; `nginx -T` cannot
//!   run here: it opens nginx's own logs for writing);
//! - Postfix: `tls_eecdh_auto_curves`, `smtpd_tls_eecdh_grade`, `tls_ffdhe_auto_groups`, `mail_version` from
//!   `postconf`, and which of them are set in its configuration;
//! - OpenSSL: the `Groups` / `Curves` lines of `openssl.cnf` and of the system crypto policy, and the policy name.
//!
//! Each value is one line, at most 200 characters. Whole configuration files are never sent.

use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const MAX_VALUE: usize = 200;
const MAX_LINES: usize = 40;
const MAX_FILES: usize = 300;

#[derive(Serialize, Default)]
pub struct Line {
    pub file: String,
    pub line: usize,
    pub value: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub cut: bool,
}

#[derive(Serialize, Default)]
pub struct Sshd {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kexalgorithms: Option<Line>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<Line>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Serialize, Default)]
pub struct Nginx {
    pub conf: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<Line>,
}

#[derive(Serialize, Default)]
pub struct Postfix {
    pub values: std::collections::BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub set: Vec<String>,
}

#[derive(Serialize, Default)]
pub struct Openssl {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<Line>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub policy: String,
}

#[derive(Serialize, Default)]
pub struct Crypto {
    pub collected_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sshd: Option<Sshd>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nginx: Option<Nginx>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub postfix: Option<Postfix>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub openssl: Option<Openssl>,
}

/// One value, cut to MAX_VALUE characters.
pub fn value(file: &str, line: usize, v: &str) -> Line {
    let v = v.trim();
    let cut = v.chars().count() > MAX_VALUE;
    Line { file: file.to_string(), line, value: v.chars().take(MAX_VALUE).collect(), cut }
}

/// `key = value` / `key value` lines whose key is one of `keys` (case-insensitive), with their line numbers.
pub fn key_lines(file: &str, text: &str, keys: &[&str]) -> Vec<Line> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let l = raw.trim_start();
        if l.starts_with('#') || l.starts_with(';') {
            continue;
        }
        let end = l.find(|c: char| c == '=' || c.is_whitespace()).unwrap_or(l.len());
        let (k, rest) = l.split_at(end);
        if keys.iter().any(|x| x.eq_ignore_ascii_case(k)) {
            let v = rest.trim_start().trim_start_matches('=');
            out.push(value(file, i + 1, v));
        }
    }
    out
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn run(prog: &str, args: &[&str]) -> Option<String> {
    let o = Command::new(prog).args(args).output().ok()?;
    Some(String::from_utf8_lossy(&o.stdout).into_owned())
}

// --- SSH server ---

pub fn sshd_t_kex(text: &str) -> Option<Line> {
    text.lines().find_map(|l| l.strip_prefix("kexalgorithms ").map(|v| value("sshd -T", 0, v)))
}

fn sshd_files(main: &Path) -> Vec<PathBuf> {
    let mut files = vec![main.to_path_buf()];
    if let Some(dir) = main.parent() {
        files.extend(sorted_glob(&dir.join("sshd_config.d"), Some(".conf")));
    }
    files.push(PathBuf::from("/etc/crypto-policies/back-ends/opensshserver.config"));
    files
}

pub fn sshd(bin: &str, main: &Path) -> Option<Sshd> {
    if !Path::new(bin).exists() {
        return None;
    }
    let mut s = Sshd::default();
    match Command::new(bin).arg("-T").output() {
        Ok(o) => {
            s.kexalgorithms = sshd_t_kex(&String::from_utf8_lossy(&o.stdout));
            if s.kexalgorithms.is_none() {
                s.error = String::from_utf8_lossy(&o.stderr).lines().next().unwrap_or("no output").chars().take(MAX_VALUE).collect();
            }
        }
        Err(e) => s.error = format!("{e}"),
    }
    for f in sshd_files(main) {
        if let Ok(t) = std::fs::read_to_string(&f) {
            s.lines.extend(key_lines(&f.to_string_lossy(), &t, &["KexAlgorithms"]));
        }
    }
    s.lines.truncate(MAX_LINES);
    Some(s)
}

// --- nginx ---

/// Files of one directory in name order; `suffix` — only names ending with it. A missing directory — nothing.
fn sorted_glob(dir: &Path, suffix: Option<&str>) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut v: Vec<PathBuf> = rd
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file())
        .filter(|p| suffix.is_none_or(|s| p.file_name().is_some_and(|n| n.to_string_lossy().ends_with(s))))
        .collect();
    v.sort();
    v
}

/// `include` pattern → files. A `*` is understood in the last part of the path only (as nginx packages use it).
fn include_files(prefix: &Path, pattern: &str) -> Vec<PathBuf> {
    let p = if Path::new(pattern).is_absolute() { PathBuf::from(pattern) } else { prefix.join(pattern) };
    let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    if !name.contains('*') {
        return vec![p];
    }
    let (head, tail) = name.split_once('*').unwrap_or((&name, ""));
    let dir = p.parent().map(Path::to_path_buf).unwrap_or_default();
    sorted_glob(&dir, None)
        .into_iter()
        .filter(|f| f.file_name().is_some_and(|n| {
            let n = n.to_string_lossy();
            n.starts_with(head) && n.ends_with(tail) && n.len() >= head.len() + tail.len()
        }))
        .collect()
}

/// Directives `name args;` of one file, with their line numbers (comments removed, several on one line allowed).
pub fn directives(text: &str) -> Vec<(usize, String, String)> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let l = raw.split('#').next().unwrap_or("");
        for part in l.split([';', '{', '}']) {
            let part = part.trim();
            let Some((name, args)) = part.split_once(char::is_whitespace) else { continue };
            if name == "include" || name == "ssl_ecdh_curve" {
                out.push((i + 1, name.to_string(), args.trim().trim_matches(['"', '\'']).to_string()));
            }
        }
    }
    out
}

pub fn nginx(conf: &Path) -> Option<Nginx> {
    if !conf.is_file() {
        return None;
    }
    let prefix = conf.parent().map(Path::to_path_buf).unwrap_or_default();
    let mut n = Nginx { conf: conf.to_string_lossy().into_owned(), lines: Vec::new() };
    let mut queue = vec![conf.to_path_buf()];
    let mut seen = std::collections::HashSet::new();
    while let Some(f) = queue.pop() {
        if seen.len() >= MAX_FILES || !seen.insert(f.clone()) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&f) else { continue };
        let mut inc = Vec::new();
        for (line, name, args) in directives(&text) {
            if name == "include" {
                inc.extend(include_files(&prefix, &args));
            } else if n.lines.len() < MAX_LINES {
                n.lines.push(value(&f.to_string_lossy(), line, &args));
            }
        }
        inc.reverse();
        queue.extend(inc);
    }
    Some(n)
}

// --- Postfix ---

pub const POSTFIX_KEYS: [&str; 4] = ["tls_eecdh_auto_curves", "smtpd_tls_eecdh_grade", "tls_ffdhe_auto_groups", "mail_version"];

pub fn postconf_values(text: &str) -> std::collections::BTreeMap<String, String> {
    text.lines()
        .filter_map(|l| l.split_once(" = ").or_else(|| l.strip_suffix(" =").map(|k| (k, ""))))
        .filter(|(k, _)| POSTFIX_KEYS.contains(&k.trim()))
        .map(|(k, v)| (k.trim().to_string(), v.trim().chars().take(MAX_VALUE).collect()))
        .collect()
}

pub fn postfix(bin: &str) -> Option<Postfix> {
    if !Path::new(bin).exists() {
        return None;
    }
    let values = postconf_values(&run(bin, &POSTFIX_KEYS)?);
    let mut args = vec!["-n"];
    args.extend(POSTFIX_KEYS);
    let set = postconf_values(&run(bin, &args).unwrap_or_default()).into_keys().collect();
    Some(Postfix { values, set })
}

// --- OpenSSL ---

const OPENSSL_FILES: [&str; 3] =
    ["/etc/ssl/openssl.cnf", "/etc/pki/tls/openssl.cnf", "/etc/crypto-policies/back-ends/opensslcnf.config"];

pub fn policy_name(text: &str) -> String {
    text.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with('#')).unwrap_or("").chars().take(MAX_VALUE).collect()
}

pub fn openssl() -> Option<Openssl> {
    let mut o = Openssl::default();
    let mut any = false;
    for f in OPENSSL_FILES {
        if let Ok(t) = std::fs::read_to_string(f) {
            any = true;
            o.lines.extend(key_lines(f, &t, &["Groups", "Curves"]));
        }
    }
    if let Ok(t) = std::fs::read_to_string("/etc/crypto-policies/config") {
        any = true;
        o.policy = policy_name(&t);
    }
    o.lines.truncate(MAX_LINES);
    any.then_some(o)
}

#[cfg(windows)]
pub fn collect() -> Crypto {
    // Windows: only the OpenSSH server, if it is installed (the optional Windows feature).
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let data = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    Crypto {
        collected_at: now(),
        sshd: sshd(&format!(r"{root}\System32\OpenSSH\sshd.exe"), &Path::new(&data).join("ssh").join("sshd_config")),
        ..Default::default()
    }
}

#[cfg(unix)]
pub fn collect() -> Crypto {
    Crypto {
        collected_at: now(),
        sshd: sshd("/usr/sbin/sshd", Path::new("/etc/ssh/sshd_config")),
        nginx: nginx(Path::new("/etc/nginx/nginx.conf")),
        postfix: postfix("/usr/sbin/postconf"),
        openssl: openssl(),
    }
}

/// The collector keeps the last result in its state folder and takes a fresh one once a day (or on «Check now»).
pub const EVERY: u64 = 24 * 3600;

pub fn cached(state: &Path, now: u64, fresh: bool) -> serde_json::Value {
    let path = state.join("crypto.json");
    let last = if fresh { None } else { std::fs::read(&path).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()) };
    if let Some(c) = last.filter(|c| now.saturating_sub(c["collected_at"].as_u64().unwrap_or(0)) < EVERY) {
        return c;
    }
    let c = serde_json::to_value(collect()).expect("json");
    let _ = crate::state::write_private(&path, &serde_json::to_vec(&c).expect("json"));
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sshd_kex_from_t() {
        let t = "port 22\nkexalgorithms mlkem768x25519-sha256,curve25519-sha256\nciphers x\n";
        assert_eq!(sshd_t_kex(t).unwrap().value, "mlkem768x25519-sha256,curve25519-sha256");
        assert!(sshd_t_kex("port 22\n").is_none());
    }

    #[test]
    fn key_lines_with_numbers() {
        let t = "# KexAlgorithms old\nPort 22\nKexAlgorithms curve25519-sha256\n  kexalgorithms=x\n";
        let l = key_lines("/etc/ssh/sshd_config", t, &["KexAlgorithms"]);
        assert_eq!(l.iter().map(|x| (x.line, x.value.as_str())).collect::<Vec<_>>(), [(3, "curve25519-sha256"), (4, "x")]);
        let o = key_lines("f", "[system_default_sect]\nGroups = X25519:prime256v1\nCipherString = DEFAULT\n", &["Groups", "Curves"]);
        assert_eq!((o[0].line, o[0].value.as_str()), (2, "X25519:prime256v1"));
    }

    #[test]
    fn values_cut_to_200() {
        let l = value("f", 1, &"a".repeat(250));
        assert_eq!((l.value.len(), l.cut), (200, true));
        assert!(!value("f", 1, "short").cut);
    }

    #[test]
    fn nginx_directives() {
        let t = "http {\n  include /etc/nginx/conf.d/*.conf; # x\n  server { ssl_ecdh_curve X25519:prime256v1; }\n  # ssl_ecdh_curve old;\n}\n";
        assert_eq!(directives(t), [
            (2, "include".to_string(), "/etc/nginx/conf.d/*.conf".to_string()),
            (3, "ssl_ecdh_curve".to_string(), "X25519:prime256v1".to_string()),
        ]);
    }

    #[test]
    fn nginx_follows_includes() {
        let d = std::env::temp_dir().join(format!("cc-ngx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("sites")).unwrap();
        std::fs::write(d.join("nginx.conf"), "http {\n include sites/*;\n include missing.conf;\n}\n").unwrap();
        std::fs::write(d.join("sites/a"), "server {\n listen 443 ssl;\n ssl_ecdh_curve X25519:secp384r1;\n}\n").unwrap();
        std::fs::write(d.join("sites/b"), "server { listen 80; }\n").unwrap();
        let n = nginx(&d.join("nginx.conf")).unwrap();
        assert_eq!(n.lines.len(), 1);
        assert_eq!((n.lines[0].line, n.lines[0].value.as_str()), (3, "X25519:secp384r1"));
        assert!(Path::new(&n.lines[0].file).ends_with("sites/a"));
        assert!(nginx(&d.join("none.conf")).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn postconf_parsing() {
        let v = postconf_values("tls_eecdh_auto_curves = X25519 X448 prime256v1\nsmtpd_tls_eecdh_grade = auto\nother = 1\ntls_ffdhe_auto_groups =\n");
        assert_eq!(v.get("tls_eecdh_auto_curves").map(String::as_str), Some("X25519 X448 prime256v1"));
        assert_eq!(v.get("tls_ffdhe_auto_groups").map(String::as_str), Some(""));
        assert!(!v.contains_key("other"));
    }

    #[test]
    fn policy() {
        assert_eq!(policy_name("# comment\n\nDEFAULT:NO-MLKEM\n"), "DEFAULT:NO-MLKEM");
    }

    #[test]
    fn cache_once_a_day() {
        let d = std::env::temp_dir().join(format!("cc-crypto-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let old = Crypto { collected_at: 1000, ..Default::default() };
        std::fs::write(d.join("crypto.json"), serde_json::to_vec(&old).unwrap()).unwrap();
        assert_eq!(cached(&d, 1000 + EVERY - 1, false)["collected_at"], 1000);
        assert_ne!(cached(&d, 1000 + EVERY, false)["collected_at"], 1000);
        let _ = std::fs::remove_dir_all(&d);
    }
}
