//! Pause after the control centre answers «revoked» (0.9.1). The agent does not stop for good: it sends nothing —
//! no inventory, no indicators, no summaries, no heartbeats — and every 3 hours sends one empty signed request to
//! ask again; after 30 days of pause once a day, and it never gives up. When the control centre answers normally,
//! the agent goes back to work by itself, and its first heartbeat brings an offered update at once.
//!
//! The pause is the `revoked` file in the agent's state folder, the same file earlier versions left before stopping
//! for good: so the pause survives a restart, an old file is a pause too, and the collector (Linux) and the SYSTEM
//! task (Windows), which do nothing while the file is there, stay idle. The pause started when the file was written.
//! At every start of the service the agent asks once at once.

use crate::{client, state};

/// How often a paused agent asks again, and after how long a pause it asks only once a day.
pub const EVERY: u64 = 3 * 3600;
pub const DAILY_AFTER: u64 = 30 * 86400;
pub const DAILY: u64 = 86400;

/// What the empty request is sent to: the heartbeat, which the control centre answers «revoked» for an agent it
/// does not know or has revoked, and which takes nothing from such an agent.
pub const PATH: &str = "/agent-api/v1/heartbeat";

/// Seconds between two requests for a pause that started at `since`. A development build can shorten them for the
/// acceptance run (`CYBERCOP_AGENT_PAUSE_EVERY`, `CYBERCOP_AGENT_PAUSE_DAILY_AFTER`, `CYBERCOP_AGENT_PAUSE_DAILY`).
pub fn interval(since: u64, now: u64) -> u64 {
    let (every, daily_after, daily) = (setting("EVERY", EVERY), setting("DAILY_AFTER", DAILY_AFTER), setting("DAILY", DAILY));
    if now.saturating_sub(since) >= daily_after { daily } else { every }
}

fn setting(name: &str, default: u64) -> u64 {
    if !cfg!(feature = "dev") {
        return default;
    }
    std::env::var(format!("CYBERCOP_AGENT_PAUSE_{name}")).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// When the pause started: the time the file was written (an old file from an earlier version too).
pub fn since() -> Option<u64> {
    let m = std::fs::metadata(state::dir().join("revoked")).ok()?.modified().ok()?;
    m.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs())
}

/// The control centre answered «revoked»: drop what waits to be sent and pause.
pub fn enter() {
    state::mark_revoked();
    state::drop_pending("inventory");
    crate::log("the control centre answers that this agent is revoked; pausing: nothing is sent, asking again every 3 hours");
}

/// One empty signed request: Ok — the control centre knows the agent again.
pub fn ask(cfg: &state::Config, key: &ed25519_dalek::SigningKey) -> Result<(), client::Error> {
    client::signed(&cfg.server, &cfg.agent_id, key, PATH, b"{}").map(|_| ())
}

/// The pause: ask at once, then at the interval. `sleep(seconds)` waits and returns false when the service is told
/// to stop (Windows). → true when the agent may go back to work, false when it was stopped while paused.
pub fn wait(cfg: &state::Config, key: &ed25519_dalek::SigningKey, mut sleep: impl FnMut(u64) -> bool) -> bool {
    loop {
        let now = now();
        match ask(cfg, key) {
            Ok(()) => {
                state::clear_revoked();
                crate::log("the control centre answers normally again; back to work");
                return true;
            }
            Err(client::Error::Revoked) => {}
            Err(e) => crate::log(&format!("paused, the control centre did not answer: {e}")),
        }
        let since = since().unwrap_or(now);
        let next = interval(since, now);
        crate::log(&format!("paused since {since}; asking again in {next} s"));
        if !sleep(next) {
            return false;
        }
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_3_hours_then_daily_after_30_days() {
        let since = 1_700_000_000;
        assert_eq!(interval(since, since), 3 * 3600);
        assert_eq!(interval(since, since + 29 * 86400), 3 * 3600);
        assert_eq!(interval(since, since + 30 * 86400), 86400);
        assert_eq!(interval(since, since + 400 * 86400), 86400);     // never gives up
        assert_eq!(interval(since + 100, since), 3 * 3600);           // clock went back: as a fresh pause
    }

    /// A control centre on a local port: answers «revoked» to the first `revoked` requests, then normally; keeps what
    /// it received (path and body).
    fn fake_centre(revoked: usize) -> (String, std::sync::mpsc::Receiver<(String, String)>) {
        use std::io::{BufRead, BufReader, Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = format!("http://{}", listener.local_addr().unwrap());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for (n, conn) in listener.incoming().enumerate() {
                let mut conn = conn.unwrap();
                let mut reader = BufReader::new(conn.try_clone().unwrap());
                let (mut first, mut len) = (String::new(), 0usize);
                reader.read_line(&mut first).unwrap();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0; len];
                reader.read_exact(&mut body).unwrap();
                let path = first.split_whitespace().nth(1).unwrap_or("").to_string();
                tx.send((path, String::from_utf8_lossy(&body).into_owned())).unwrap();
                let (status, answer) = if n < revoked { ("401 Unauthorized", r#"{"error": "revoked"}"#) } else { ("200 OK", "{}") };
                let _ = write!(conn, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len());
            }
        });
        (addr, rx)
    }

    #[test]
    fn pause_asks_empty_then_comes_back_and_marks_survive() {
        let dir = std::env::temp_dir().join(format!("cybercop-pause-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        state::TEST_DIR.with(|d| *d.borrow_mut() = Some(dir.clone()));
        let (server, got) = fake_centre(2);
        let cfg = state::Config { server, agent_id: "00000000-0000-0000-0000-000000000001".into(), heartbeat: 0, indicators: 0,
                                  inventory: 0 };
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);

        // An old mark from an earlier version is a pause.
        std::fs::write(dir.join("revoked"), b"revoked by the control centre\n").unwrap();
        assert!(state::is_revoked() && since().is_some());
        let mut sleeps = Vec::new();
        assert!(wait(&cfg, &key, |s| {
            sleeps.push(s);
            true
        }));
        assert_eq!(sleeps, vec![EVERY, EVERY]);                      // «revoked» twice: asks again in 3 hours each
        assert!(!state::is_revoked());                                // the third answer is normal: back to work
        let asked: Vec<_> = got.try_iter().collect();
        assert_eq!(asked.len(), 3);
        assert!(asked.iter().all(|(path, body)| path == PATH && body == "{}"));   // only empty requests

        // Stopped while paused (Windows service): the mark stays for the next start.
        let (server, _got) = fake_centre(usize::MAX);
        let cfg = state::Config { server, ..cfg };
        enter();
        assert!(!wait(&cfg, &key, |_| false));
        assert!(state::is_revoked());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
