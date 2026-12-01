//! Linux capabilities of this process: which ones it has, and dropping CAP_SYS_PTRACE for good.
//!
//! The collector (`cybercop-agent collect`, root with reduced rights) needs CAP_SYS_PTRACE only to read which process
//! owns each listening socket (/proc/<pid>/fd and /proc/<pid>/exe of other users' processes). It drops it right after
//! that, before anything else is collected, from its effective, permitted and inheritable sets; the unit sets
//! `SecureBits=noroot noroot-locked`, so the programs it starts (journalctl, systemctl, rpm) do not get it back.

pub const CAP_DAC_READ_SEARCH: u32 = 2;
pub const CAP_SYS_PTRACE: u32 = 19;

/// The effective set from /proc/self/status.
pub fn effective() -> u64 {
    let text = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    parse_cap(&text, "CapEff:")
}

pub fn parse_cap(status: &str, field: &str) -> u64 {
    status
        .lines()
        .find_map(|l| l.strip_prefix(field))
        .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
        .unwrap_or(0)
}

pub fn has(cap: u32) -> bool {
    effective() & (1u64 << cap) != 0
}

#[repr(C)]
struct Header {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Data {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

const VERSION_3: u32 = 0x2008_0522;

/// Remove one capability from the effective, permitted and inheritable sets (and so from the ambient set). Cannot be
/// undone by this process.
pub fn drop_cap(cap: u32) -> Result<(), String> {
    let mut h = Header { version: VERSION_3, pid: 0 };
    let mut d = [Data::default(); 2];
    if unsafe { libc::syscall(libc::SYS_capget, &mut h as *mut Header, d.as_mut_ptr()) } != 0 {
        return Err(format!("capget: {}", std::io::Error::last_os_error()));
    }
    let (i, bit) = ((cap / 32) as usize, 1u32 << (cap % 32));
    d[i].effective &= !bit;
    d[i].permitted &= !bit;
    d[i].inheritable &= !bit;
    let mut h = Header { version: VERSION_3, pid: 0 };
    if unsafe { libc::syscall(libc::SYS_capset, &mut h as *mut Header, d.as_ptr()) } != 0 {
        return Err(format!("capset: {}", std::io::Error::last_os_error()));
    }
    if has(cap) {
        return Err("still in the effective set".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_status_fields() {
        let s = "Name:\tx\nCapInh:\t0000000000000000\nCapEff:\t0000000000080004\n";
        let e = parse_cap(s, "CapEff:");
        assert!(e & (1 << CAP_DAC_READ_SEARCH) != 0 && e & (1 << CAP_SYS_PTRACE) != 0);
        assert_eq!(parse_cap(s, "CapInh:"), 0);
        assert_eq!(parse_cap("", "CapEff:"), 0);
    }
}
