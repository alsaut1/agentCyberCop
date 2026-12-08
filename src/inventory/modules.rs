//! Kernel modules as the kernel gives them: the loaded ones from /proc/modules and the built-in ones from
//! modules.builtin of the running kernel (that is why the collector's unit does not hide /usr/lib/modules; it still
//! has no right to load modules). Names only, no judgement.

use serde::Serialize;
use std::fs;

#[derive(Serialize, Debug, Default, PartialEq)]
pub struct Loaded {
    pub name: String,
    pub size: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub used_by: Vec<String>,
    pub state: String,
    /// Taint flags as the kernel prints them, e.g. "OE"; empty for none.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub taint: String,
}

#[derive(Serialize, Debug, Default)]
pub struct Modules {
    pub loaded: Vec<Loaded>,
    /// Lines of modules.builtin as they are (`kernel/fs/ext4/ext4.ko`).
    pub builtin: Vec<String>,
}

/// `nf_tables 372736 1 nft_chain_nat, Live 0x0000000000000000 (E)`
pub fn parse_proc_modules(text: &str) -> Vec<Loaded> {
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 5 {
            continue;
        }
        let used_by = f[3].split(',').filter(|s| !s.is_empty() && *s != "-").map(str::to_string).collect();
        let taint = f.get(6).map(|t| t.trim_matches(|c| c == '(' || c == ')').to_string()).unwrap_or_default();
        out.push(Loaded { name: f[0].to_string(), size: f[1].parse().unwrap_or(0), used_by, state: f[4].to_string(), taint });
    }
    out
}

pub fn parse_builtin(text: &str) -> Vec<String> {
    text.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect()
}

pub fn collect(release: &str, errors: &mut Vec<String>) -> Modules {
    let loaded = match fs::read_to_string("/proc/modules") {
        Ok(t) => parse_proc_modules(&t),
        Err(e) => {
            errors.push(format!("modules: /proc/modules: {e}"));
            Vec::new()
        }
    };
    let mut builtin = Vec::new();
    if !release.is_empty() && !release.contains('/') {
        let path = format!("/lib/modules/{release}/modules.builtin");
        match fs::read_to_string(&path) {
            Ok(t) => builtin = parse_builtin(&t),
            // A kernel without modules (or a container) has no such file: nothing to say.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => errors.push(format!("modules: {path}: {e}")),
        }
    }
    Modules { loaded, builtin }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_modules_lines() {
        let m = parse_proc_modules(
            "nf_tables 372736 1 nft_chain_nat, Live 0x0000000000000000 (E)\nvboxdrv 696320 2 vboxnetadp,vboxnetflt, Live 0x0 (OE)\next4 1081344 1 - Live 0x0\nbad\n",
        );
        assert_eq!(m.len(), 3);
        assert_eq!(m[0], Loaded { name: "nf_tables".into(), size: 372736, used_by: vec!["nft_chain_nat".into()], state: "Live".into(), taint: "E".into() });
        assert_eq!(m[1].used_by, vec!["vboxnetadp", "vboxnetflt"]);
        assert_eq!(m[1].taint, "OE");
        assert!(m[2].used_by.is_empty() && m[2].taint.is_empty());
    }

    #[test]
    fn builtin_lines_as_they_are() {
        assert_eq!(parse_builtin("kernel/fs/ext4/ext4.ko\n\nkernel/crypto/aes_generic.ko\n"),
                   vec!["kernel/fs/ext4/ext4.ko", "kernel/crypto/aes_generic.ko"]);
    }
}
