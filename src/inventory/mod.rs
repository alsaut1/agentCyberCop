//! The inventory the agent sends: system, kernel, packages, services, listening ports, Docker images, site engines.
//! Never file contents, databases, passwords, keys or traffic.

pub mod addresses;
pub mod docker;
pub mod os;
pub mod modules;
pub mod packages;
pub mod pkgmgr;
pub mod ports;
pub mod services;
pub mod webapps;

use serde::Serialize;

pub const SCHEMA: u32 = 1;

#[derive(Serialize, Debug)]
pub struct Inventory {
    pub schema: u32,
    pub agent_version: String,
    pub collected_at: u64,
    pub hostname: String,
    pub addresses: Vec<String>,
    pub os: os::OsInfo,
    pub kernel: os::Kernel,
    pub packages: packages::Packages,
    pub services: Vec<services::Service>,
    pub ports: Vec<ports::Port>,
    pub docker: docker::Docker,
    pub webapps: Vec<webapps::WebApp>,
    /// Key exchange settings as they are (once a day, see `crypto`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crypto: Option<serde_json::Value>,
    /// 0.10.0: kernel modules, what the package manager sees, package sources, automatic updates, Ubuntu Pro — as
    /// they are (see `modules`, `pkgmgr`).
    pub modules: modules::Modules,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_manager: Option<pkgmgr::Seen>,
    pub sources: Vec<pkgmgr::FileLines>,
    pub auto_updates: pkgmgr::AutoUpdates,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pro: Option<serde_json::Value>,
    pub errors: Vec<String>,
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname").map(|s| s.trim().to_string()).unwrap_or_default()
}

pub fn collect() -> Inventory {
    collect_with_ports(ports::collect(), serde_json::to_value(crate::crypto::collect()).ok(), None)
}

/// With the listening ports already read (the collector reads them first, then drops CAP_SYS_PTRACE). `state` — where
/// the collector keeps the package manager's last view (None — read it every time).
pub fn collect_with_ports(ports: Vec<ports::Port>, crypto: Option<serde_json::Value>, state: Option<&std::path::Path>) -> Inventory {
    let mut errors = Vec::new();
    let packages = packages::collect(&mut errors);
    let services = services::collect(&mut errors);
    let kernel = os::kernel();
    let installed = packages.items.iter().map(|p| p.name.clone()).collect();
    let package_manager = pkgmgr::seen(&packages.format, &installed, state, &mut errors);
    Inventory {
        schema: SCHEMA,
        agent_version: crate::VERSION.to_string(),
        collected_at: now(),
        hostname: hostname(),
        addresses: addresses::collect(),
        os: os::collect(),
        modules: modules::collect(&kernel.release, &mut errors),
        kernel,
        packages,
        services,
        ports,
        docker: docker::collect(),
        webapps: webapps::collect(),
        crypto,
        package_manager,
        sources: pkgmgr::sources(&mut errors),
        auto_updates: pkgmgr::auto_updates(&mut errors),
        pro: pkgmgr::pro(&mut errors),
        errors,
    }
}
