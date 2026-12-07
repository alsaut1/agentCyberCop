//! The agent loop: heartbeat every 5 minutes, full inventory every 6 hours, right after packages change, or when the
//! client presses «Check now». If the control centre is unreachable the inventory waits on disk and goes later.
//! When it answers «revoked», the agent pauses (see `pause`) and comes back to this loop by itself.

use crate::{client, pause, state};
#[cfg(unix)]
use crate::inventory;
#[cfg(unix)]
use std::time::Duration;

pub const TICK: u64 = 30;
#[cfg(unix)]
const AUTH_POLL: u64 = 60;

/// What the control centre asked for in its answer to a heartbeat.
#[derive(Default)]
pub struct Asked {
    /// «Check now»: a fresh inventory.
    pub inventory: bool,
    /// The client asked for password guessing details.
    pub auth_details: bool,
}

/// One heartbeat: tells the version and platform, takes an offered update (download and check only).
#[cfg_attr(unix, allow(dead_code))]
pub fn heartbeat(cfg: &state::Config, key: &ed25519_dalek::SigningKey) -> Result<Asked, client::Error> {
    heartbeat_with(cfg, key, None)
}

/// `collector`: Linux, how the collection works on this server (the control centre shows it and raises an alarm when
/// the collector has been silent too long).
pub fn heartbeat_with(cfg: &state::Config, key: &ed25519_dalek::SigningKey, collector: Option<serde_json::Value>) -> Result<Asked, client::Error> {
    // "clock": this machine's own time without the correction the client keeps after a "clock" refusal — the control
    // centre tells the client when the server clock is off, and judges the age of reports by it.
    let mut body = serde_json::json!({"version": crate::VERSION, "arch": crate::update::ARCH,
                                      "clock": crate::inventory::now()});
    if let Some(c) = collector {
        body["collector"] = c;
    }
    let body = body.to_string();
    let answer = client::signed(&cfg.server, &cfg.agent_id, key, "/agent-api/v1/heartbeat", body.as_bytes())?;
    if let Ok(offer) = serde_json::from_value::<crate::update::Offer>(answer["update"].clone())
        && let Err(e) = crate::update::fetch(&offer) {
            crate::log(&format!("update not taken: {e}"));
        }
    Ok(Asked { inventory: answer["inventory_now"].as_bool() == Some(true), auth_details: answer["auth_details_now"].as_bool() == Some(true) })
}

#[cfg(unix)]
struct Timers {
    last_heartbeat: u64,
    last_indicators: u64,
    last_inventory: u64,
    db_stamp: u64,
    want_inventory: bool,
    last_auth_poll: u64,
    last_auth_sent: u64,
    sent_events: usize,
    want_auth_details: bool,
}

/// What a work loop returns when the control centre answered «revoked»: the caller pauses, then starts the loop again.
pub const PAUSED: i32 = -1;

#[cfg(unix)]
pub fn run() -> i32 {
    let (cfg, key) = match (state::config(), state::key()) {
        (Ok(c), Ok(k)) => (c, k),
        _ => {
            crate::log("not enrolled (run `cybercop-agent enroll <code>`)");
            return 1;
        }
    };
    loop {
        if state::is_revoked() {
            crate::log(&format!("started, version {}, paused: asking the control centre once at once", crate::VERSION));
            pause::wait(&cfg, &key, |s| {
                std::thread::sleep(Duration::from_secs(s));
                true
            });
        }
        // The unit decides: with the old unit (installed before 0.8.0) the agent still has the right to read other
        // users' files and collects itself, as before, until the setup step has switched it to the collector. Without
        // rights it only sends what the collector has left — never an empty list instead.
        let code = if crate::caps::has(crate::caps::CAP_DAC_READ_SEARCH) {
            crate::log(&format!("started, version {}, collecting the old way until the collector is set up", crate::VERSION));
            legacy(cfg.clone(), key.clone())
        } else {
            crate::log(&format!("started, version {}, sending what the collector gathers", crate::VERSION));
            with_collector(cfg.clone(), key.clone())
        };
        if code != PAUSED {
            return code;
        }
    }
}

/// Ask the root updater for the setup step when the units on disk are not this version's: at once the first time
/// and for a new version, after a failure every 6 hours.
#[cfg(unix)]
fn maybe_request_setup(now: u64) {
    if crate::setup::units_current() {
        return;
    }
    let due = match crate::setup::outcome() {
        None => true,
        Some(o) => o.version != crate::VERSION || now.saturating_sub(o.at) >= crate::setup::RETRY,
    };
    if due && let Err(e) = crate::setup::request() {
        crate::log(&format!("setup not requested: {e}"));
    }
}

/// Collector state for the heartbeat of an agent still collecting the old way.
#[cfg(unix)]
fn legacy_state() -> serde_json::Value {
    match crate::setup::outcome() {
        Some(o) if !o.ok => serde_json::json!({"mode": "legacy", "state": "failed", "step": o.step, "error": o.error,
                                               "at": o.at, "version": o.version}),
        _ => serde_json::json!({"mode": "legacy", "state": "pending"}),
    }
}

#[cfg(unix)]
fn legacy(cfg: state::Config, key: ed25519_dalek::SigningKey) -> i32 {
    let heartbeat_every = if cfg.heartbeat > 0 { cfg.heartbeat } else { 300 };
    let inventory_every = if cfg.inventory > 0 { cfg.inventory } else { 6 * 3600 };
    let indicators_every = if cfg.indicators > 0 { cfg.indicators } else { 900 };
    let mut t = Timers {
        last_heartbeat: 0,
        last_indicators: 0,
        last_inventory: 0,
        db_stamp: 0,
        want_inventory: true,
        last_auth_poll: 0,
        last_auth_sent: 0,
        sent_events: 0,
        want_auth_details: false,
    };
    let mut auth = crate::auth_linux::load();
    loop {
        let now = inventory::now();
        if now.saturating_sub(t.last_heartbeat) >= heartbeat_every {
            maybe_request_setup(now);
            match heartbeat_with(&cfg, &key, Some(legacy_state())) {
                Ok(asked) => {
                    t.last_heartbeat = now;
                    t.want_inventory |= asked.inventory;
                    t.want_auth_details |= asked.auth_details;
                }
                Err(client::Error::Revoked) => return revoked(),
                Err(e) => eprintln!("cybercop-agent: heartbeat: {e}"),
            }
        }
        if now.saturating_sub(t.last_indicators) >= indicators_every {
            let body = serde_json::to_vec(&crate::indicators::collect()).expect("json");
            match client::signed(&cfg.server, &cfg.agent_id, &key, "/agent-api/v1/indicators", &body) {
                Ok(_) => t.last_indicators = now,
                Err(client::Error::Revoked) => return revoked(),
                Err(e) => eprintln!("cybercop-agent: indicators: {e}"),
            }
        }
        // Password guessing: read new log records every minute; send the summary every 15 minutes, at once when there
        // is something to raise an alarm about, or when the client asked for details.
        if now.saturating_sub(t.last_auth_poll) >= AUTH_POLL {
            crate::auth_linux::poll(&mut auth, now);
            crate::auth_linux::save(&auth);
            t.last_auth_poll = now;
        }
        let new_events = auth.counters.events.len() != t.sent_events;
        if now.saturating_sub(t.last_auth_sent) >= indicators_every || new_events || t.want_auth_details {
            let mut report = auth.counters.report("linux", now, t.want_auth_details);
            report.notes = crate::auth_linux::notes(&auth);
            let body = serde_json::to_vec(&report).expect("json");
            match client::signed(&cfg.server, &cfg.agent_id, &key, "/agent-api/v1/auth", &body) {
                Ok(_) => {
                    t.last_auth_sent = now;
                    t.sent_events = auth.counters.events.len();
                    t.want_auth_details = false;
                }
                Err(client::Error::Revoked) => return revoked(),
                Err(e) => {
                    eprintln!("cybercop-agent: auth summary: {e}");
                    t.last_auth_sent = now.saturating_sub(indicators_every).saturating_add(300); // retry in ~5 min
                    t.sent_events = auth.counters.events.len();
                }
            }
        }
        let stamp = inventory::packages::db_stamp();
        if stamp != t.db_stamp && t.db_stamp != 0 {
            t.want_inventory = true; // packages were installed or removed
        }
        if t.want_inventory || now.saturating_sub(t.last_inventory) >= inventory_every || state::take_pending("inventory").is_some() {
            let body = if t.want_inventory || state::take_pending("inventory").is_none() {
                let data = serde_json::to_vec(&inventory::collect()).expect("json");
                let _ = state::save_pending("inventory", &data);
                data
            } else {
                state::take_pending("inventory").unwrap_or_default()
            };
            match client::signed(&cfg.server, &cfg.agent_id, &key, "/agent-api/v1/inventory", &body) {
                Ok(_) => {
                    state::drop_pending("inventory");
                    t.last_inventory = now;
                    t.db_stamp = stamp;
                    t.want_inventory = false;
                }
                Err(client::Error::Revoked) => return revoked(),
                Err(e) => {
                    crate::log(&format!("inventory kept for later: {e}"));
                    t.want_inventory = false;
                    t.last_inventory = now.saturating_sub(inventory_every).saturating_add(TICK * 10); // retry in ~5 min
                }
            }
        }
        if t.db_stamp == 0 {
            t.db_stamp = stamp;
        }
        std::thread::sleep(Duration::from_secs(TICK));
    }
}

/// The agent without rights: heartbeat, and the collector's fresh files when they change. A file older than two
/// collection intervals is not sent (the collector is silent — the heartbeat says so); nothing is collected here.
#[cfg(unix)]
fn with_collector(cfg: state::Config, key: ed25519_dalek::SigningKey) -> i32 {
    use crate::collector::{age, mtime, out_dir, request_auth_file, request_inventory_file, seen_file};
    let heartbeat_every = if cfg.heartbeat > 0 { cfg.heartbeat } else { 300 };
    let inventory_every = if cfg.inventory > 0 { cfg.inventory } else { 6 * 3600 };
    let indicators_every = if cfg.indicators > 0 { cfg.indicators } else { 900 };
    let (mut last_hb, mut retry_inv_at, mut seen_status) = (0u64, 0u64, None::<u64>);
    let (mut sent_ind, mut sent_inv, mut sent_auth) = (None::<u64>, None::<u64>, None::<u64>);
    loop {
        let now = inventory::now();
        let status: Option<crate::collector::Status> = std::fs::read(out_dir().join("status.json")).ok()
            .and_then(|b| serde_json::from_slice(&b).ok());
        let status_age = status.as_ref().map(|s| now.saturating_sub(s.at));
        // Tell the setup step (root, waiting after the switch) that this agent sees the collector's files.
        if let Some(st) = &status && seen_status != Some(st.at) {
            seen_status = Some(st.at);
            let _ = state::write_private(&seen_file(), st.at.to_string().as_bytes());
        }
        if now.saturating_sub(last_hb) >= heartbeat_every {
            maybe_request_setup(now);
            let ok = status_age.is_some_and(|a| a <= 180);
            let c = serde_json::json!({"mode": "collector", "state": if ok { "ok" } else { "silent" }, "age": status_age,
                                       "errors": status.as_ref().map(|s| s.errors.clone()).unwrap_or_default()});
            match heartbeat_with(&cfg, &key, Some(c)) {
                Ok(asked) => {
                    last_hb = now;
                    if asked.inventory {
                        let _ = state::write_private(&request_inventory_file(), b"1");
                    }
                    if asked.auth_details {
                        let _ = state::write_private(&request_auth_file(), b"1");
                    }
                }
                Err(client::Error::Revoked) => return revoked(),
                Err(e) => eprintln!("cybercop-agent: heartbeat: {e}"),
            }
        }
        for (file, path, fresh_for, sent) in [
            ("indicators.json", "/agent-api/v1/indicators", 2 * indicators_every, &mut sent_ind),
            ("auth.json", "/agent-api/v1/auth", 2 * indicators_every, &mut sent_auth),
            ("inventory.json", "/agent-api/v1/inventory", 2 * inventory_every, &mut sent_inv),
        ] {
            let p = out_dir().join(file);
            let m = mtime(&p);
            if m.is_none() || m == *sent || age(&p, now).is_none_or(|a| a > fresh_for)
                || (file == "inventory.json" && now < retry_inv_at) {
                continue;
            }
            let Ok(body) = std::fs::read(&p) else { continue };
            match client::signed(&cfg.server, &cfg.agent_id, &key, path, &body) {
                Ok(_) => {
                    *sent = m;
                    // The answer to a request is in what was just sent: the request is done.
                    let flag = if file == "inventory.json" { Some(request_inventory_file()) } else if file == "auth.json" { Some(request_auth_file()) } else { None };
                    if let Some(flag) = flag && mtime(&flag).is_some_and(|f| m.is_some_and(|m| m >= f)) {
                        let _ = std::fs::remove_file(flag);
                    }
                }
                Err(client::Error::Revoked) => return revoked(),
                Err(e) => {
                    crate::log(&format!("{file} kept for later: {e}"));
                    if file == "inventory.json" {
                        retry_inv_at = now + 300;
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_secs(TICK));
    }
}

/// The control centre answered «revoked»: pause (the caller's loop ends and the pause starts).
pub fn revoked() -> i32 {
    pause::enter();
    PAUSED
}
