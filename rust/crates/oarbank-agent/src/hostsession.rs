//! Host sessions, the agent's side (docs/design/host-sessions.md; PLAN D64-D69). The agent stays unprivileged and asks
//! the root helper (`oarbank-launcher host-session-helper`, the launcher's host_session/helper.rs) over its socket:
//!
//! - `status`: the node's report (facts `host_session`, the `host_session:<pool>` capacity, `oarbank-node doctor`);
//! - a **lease** per attempt that holds a slot: one connection, opened when the attempt starts and closed when it ends
//!   (the helper then cleans the slot), carrying the broker's `host_session.run` commands, the shares, protection's
//!   pause and lowering, and a usage poll that counts the session's processes as the attempt's (D69).

use serde_json::{json, Value};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
#[cfg(unix)]
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot};
use tracing::{info, warn};

pub const SOCKET: &str = "/var/run/oarbank-hostsession.sock";
pub const TEST_DIR_ENV: &str = "OARBANK_HOST_SESSION_TEST_DIR";
const USAGE_EVERY: Duration = Duration::from_secs(5);
const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(300);

/// Where the helper listens (test mode: its test directory).
pub fn socket() -> PathBuf {
    match std::env::var_os(TEST_DIR_ENV) {
        Some(d) => PathBuf::from(d).join("h.sock"),
        None => PathBuf::from(SOCKET),
    }
}

/// Whether this node can run host sessions at all, and why not (D65): macOS, a system install (the agent runs as its
/// own account under a root helper), or the test mode.
pub fn platform_support(system_install: bool) -> Result<(), String> {
    if std::env::var_os(TEST_DIR_ENV).is_some() {
        return Ok(());
    }
    if !cfg!(target_os = "macos") {
        return Err(format!("host sessions are not built for {} yet", std::env::consts::OS));
    }
    if !system_install {
        return Err("a personal install has no root helper (host sessions need a system install)".into());
    }
    Ok(())
}

/// The socket is the helper's: root's (only root can create it in /var/run anyway), or anything in test mode.
fn trusted(p: &Path) -> Result<(), String> {
    if std::env::var_os(TEST_DIR_ENV).is_some() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::symlink_metadata(p).map_err(|_| "absent".to_string())?;
        if m.uid() != 0 {
            return Err(format!("{} is not root's", p.display()));
        }
    }
    Ok(())
}

/// The helper's status, asked synchronously with short timeouts: Err("absent") when nothing listens.
pub fn helper_status() -> Result<Value, String> {
    #[cfg(unix)]
    {
        use std::io::{BufRead, Write};
        let p = socket();
        trusted(&p)?;
        let mut s = std::os::unix::net::UnixStream::connect(&p).map_err(|_| "absent".to_string())?;
        s.set_read_timeout(Some(Duration::from_secs(3))).ok();
        s.set_write_timeout(Some(Duration::from_secs(3))).ok();
        s.write_all(b"{\"op\":\"status\"}\n").map_err(|e| format!("unreachable: {e}"))?;
        let mut line = String::new();
        std::io::BufReader::new(s).read_line(&mut line).map_err(|e| format!("unreachable: {e}"))?;
        let v: Value = serde_json::from_str(&line).map_err(|e| format!("unreadable: {e}"))?;
        if v["ok"] != true {
            return Err(format!("refused: {}", v["detail"].as_str().unwrap_or("")));
        }
        Ok(v)
    }
    #[cfg(not(unix))]
    Err("absent".into())
}

/// The node's `host_session` facts (docs/design/host-sessions.md, "Facts and doctor"): only what changes rarely (the
/// pools, their sizes and proved network modes), never how many slots are free now; `assigned` is the modules the
/// applied statement assigns.
pub fn facts(system_install: bool, status: &Result<Value, String>, assigned: &[String]) -> Value {
    if let Err(why) = platform_support(system_install) {
        return json!({"supported": false, "reason": why});
    }
    match status {
        Ok(st) => {
            let pools: Vec<Value> = st["pools"].as_array().cloned().unwrap_or_default().iter().map(|p| json!({
                "name": p["name"], "slots": p["slots"], "quarantined": p["quarantined"], "network": p["network"],
                "modules": p["modules"], "home_max_gb": p["home_max_gb"]})).collect();
            json!({"supported": true, "helper": "running", "assigned": assigned, "pools": pools,
                   "test": st["test"].as_bool().unwrap_or(false)})
        }
        Err(why) => json!({"supported": true, "helper": if why == "absent" { "absent" } else { "unreachable" },
                           "reason": why, "assigned": assigned, "pools": []}),
    }
}

/// The node pools its account pools offer: `host_session:<pool>`, one token per slot that is not quarantined (the
/// coordinator counts the slots its attempts hold), none while the setting is off or the helper does not answer.
pub fn pools(enabled: bool, status: &Result<Value, String>) -> Vec<(String, i64)> {
    let Ok(st) = status else { return vec![] };
    if !enabled {
        return vec![];
    }
    st["pools"].as_array().cloned().unwrap_or_default().iter().filter_map(|p| {
        let n = p["slots"].as_i64()? - p["quarantined"].as_i64().unwrap_or(0);
        let name = p["name"].as_str()?;
        (n > 0).then(|| (format!("host_session:{name}"), n))
    }).collect()
}

/// Why this attempt may not hold a host session here (the agent's own check of D64's gates, after the coordinator's).
pub fn gate(policy: &Value, assigned: &serde_json::Map<String, Value>, module: &str, pool: &str, system_install: bool)
            -> Result<(), String> {
    platform_support(system_install)?;
    if policy["host_sessions"].as_bool() == Some(false) {
        return Err("this machine's settings forbid host sessions (host_sessions)".into());
    }
    if assigned.get(module).and_then(|e| e["pool"].as_str()) != Some(pool) {
        return Err(format!("{module} is not assigned host sessions of pool {pool} on this node (its applied statement)"));
    }
    Ok(())
}

// ------------------------------------------------------------------ a lease

#[derive(Debug, Clone, Default)]
pub struct Usage {
    pub pids: Vec<i32>,
    pub footprint_gb: f64,
    pub cpu_s: f64,
}

enum Cmd {
    Run { req: Value, events: mpsc::UnboundedSender<Value> },
    Share { path: PathBuf, reply: oneshot::Sender<Result<PathBuf, (String, String)>> },
    Op(Value),
    Release,
}

/// One attempt's slot: alive as long as its connection to the helper (dropping the last handle, or `release`, ends
/// it and the helper cleans the slot).
#[derive(Debug)]
pub struct Lease {
    pub slot: String,
    pub uid: u32,
    tx: mpsc::UnboundedSender<Cmd>,
    usage: Arc<Mutex<Usage>>,
    gone: Arc<AtomicBool>,
    next_id: AtomicU64,
    /// Why the agent ended the session before its attempt (`network_disabled`: the owner turned open network off).
    stopped: Mutex<Option<String>>,
}

impl std::fmt::Debug for Cmd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Cmd")
    }
}

/// What a lease needs from the attempt.
pub struct Want<'a> {
    pub pool: &'a str,
    pub module: &'a str,
    pub attempt: i64,
    pub network: &'a str,
    pub proxy_port: Option<u16>,
    pub work: &'a Path,
    pub data: &'a Path,
}

impl Lease {
    /// Acquire a slot: Err((code, detail)), the helper's refusal (`pool_exhausted`, `network_unenforced`, ...) or
    /// `host_session_unavailable` when it does not answer.
    pub async fn acquire(w: Want<'_>) -> Result<Arc<Lease>, (String, String)> {
        let p = socket();
        trusted(&p).map_err(|e| ("host_session_unavailable".to_string(), format!("the host-session helper's socket: {e}")))?;
        Lease::acquire_at(&p, w).await
    }

    /// `acquire` on a given socket (tests use their own helper). Not built for Windows: refused there.
    #[cfg(not(unix))]
    pub async fn acquire_at(_p: &Path, _w: Want<'_>) -> Result<Arc<Lease>, (String, String)> {
        Err(("host_session_unsupported".into(), format!("host sessions are not built for {} yet", std::env::consts::OS)))
    }

    /// `acquire` on a given socket (tests use their own helper).
    #[cfg(unix)]
    pub async fn acquire_at(p: &Path, w: Want<'_>) -> Result<Arc<Lease>, (String, String)> {
        let unavailable = |d: String| ("host_session_unavailable".to_string(), d);
        let s = tokio::net::UnixStream::connect(p).await.map_err(|e| unavailable(format!("the host-session helper: {e}")))?;
        let (r, mut wr) = s.into_split();
        let mut lines = BufReader::new(r).lines();
        let mut req = json!({"op": "acquire", "pool": w.pool, "module": w.module, "attempt": w.attempt, "network": w.network,
                             "work": w.work, "data": w.data});
        if let Some(port) = w.proxy_port {
            req["proxy_port"] = json!(port);
        }
        let mut line = serde_json::to_vec(&req).unwrap_or_default();
        line.push(b'\n');
        wr.write_all(&line).await.map_err(|e| unavailable(e.to_string()))?;
        let first = tokio::time::timeout(ACQUIRE_TIMEOUT, lines.next_line()).await
            .map_err(|_| unavailable("the helper did not answer".into()))?
            .map_err(|e| unavailable(e.to_string()))?.ok_or_else(|| unavailable("the helper closed the connection".into()))?;
        let v: Value = serde_json::from_str(&first).map_err(|e| unavailable(e.to_string()))?;
        if v["ok"] != true {
            return Err((v["error"].as_str().unwrap_or("host_session_unavailable").into(), v["detail"].as_str().unwrap_or("").into()));
        }
        let (tx, rx) = mpsc::unbounded_channel();
        let usage = Arc::new(Mutex::new(Usage::default()));
        let gone = Arc::new(AtomicBool::new(false));
        let lease = Arc::new(Lease { slot: v["slot"].as_str().unwrap_or("").into(), uid: v["uid"].as_u64().unwrap_or(0) as u32,
                                     tx, usage: usage.clone(),
                                     gone: gone.clone(), next_id: AtomicU64::new(1), stopped: Mutex::new(None) });
        info!(attempt = w.attempt, slot = %lease.slot, pool = w.pool, "host session leased");
        tokio::spawn(drive(lines, wr, rx, usage, gone, w.attempt));
        Ok(lease)
    }

    /// Start a command (the helper's `run` request without its id): its events, ending with `exit` (or an error reply,
    /// or `lost` when the helper went away).
    pub fn run(&self, mut req: Value) -> mpsc::UnboundedReceiver<Value> {
        let (events, rx) = mpsc::unbounded_channel();
        req["op"] = json!("run");
        req["id"] = json!(self.next_id.fetch_add(1, Ordering::SeqCst));
        if self.gone.load(Ordering::SeqCst) || self.tx.send(Cmd::Run { req, events: events.clone() }).is_err() {
            let _ = events.send(json!({"event": "lost"}));
        }
        rx
    }

    /// Share a directory of the module's data directory with the session for the rest of the attempt.
    pub async fn share(&self, path: &Path) -> Result<PathBuf, (String, String)> {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Cmd::Share { path: path.to_path_buf(), reply }).is_err() {
            return Err(("host_session_unavailable".into(), "the session ended".into()));
        }
        rx.await.unwrap_or_else(|_| Err(("host_session_unavailable".into(), "the session ended".into())))
    }

    /// Protection: stop or continue every process of the session (D69).
    pub fn pause(&self, stop: bool) {
        let _ = self.tx.send(Cmd::Op(json!({"op": "signal", "stop": stop})));
    }

    /// Protection: lower or restore every process of the session.
    pub fn lower(&self, on: bool) {
        let _ = self.tx.send(Cmd::Op(json!({"op": "priority", "background": on})));
    }

    /// The session's processes as last measured.
    pub fn usage(&self) -> Usage {
        self.usage.lock().unwrap().clone()
    }

    /// The session's processes now, by uid (`kern.proc`, readable by any account): fleet work, never the owner's.
    pub fn pids(&self) -> Vec<i32> {
        uid_pids(self.uid)
    }

    pub fn gone(&self) -> bool {
        self.gone.load(Ordering::SeqCst)
    }

    /// End the session before its attempt ends, saying why: every process of the account is killed and the slot
    /// cleaned; later commands are refused with that reason.
    pub fn stop(&self, why: &str) {
        let mut s = self.stopped.lock().unwrap();
        if s.is_none() {
            warn!(slot = %self.slot, "host session stopped: {why}");
            *s = Some(why.to_string());
        }
        drop(s);
        self.release();
    }

    pub fn stopped(&self) -> Option<String> {
        self.stopped.lock().unwrap().clone()
    }

    /// End the lease now: the helper kills every process of the account and cleans the slot.
    pub fn release(&self) {
        let _ = self.tx.send(Cmd::Release);
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let _ = self.tx.send(Cmd::Release);
    }
}

#[cfg(target_os = "macos")]
fn uid_pids(uid: u32) -> Vec<i32> {
    const PROC_UID_ONLY: u32 = 4;
    if uid == 0 {
        return vec![];
    }
    let mut buf = vec![0i32; 4096];
    let n = unsafe { libc::proc_listpids(PROC_UID_ONLY, uid, buf.as_mut_ptr() as *mut libc::c_void, (buf.len() * 4) as libc::c_int) };
    if n <= 0 { vec![] } else { buf[..(n as usize / 4).min(buf.len())].iter().copied().filter(|p| *p > 0).collect() }
}

#[cfg(not(target_os = "macos"))]
fn uid_pids(_uid: u32) -> Vec<i32> {
    vec![]
}

#[cfg(unix)]
async fn drive(mut lines: tokio::io::Lines<BufReader<tokio::net::unix::OwnedReadHalf>>, mut wr: tokio::net::unix::OwnedWriteHalf,
               mut rx: mpsc::UnboundedReceiver<Cmd>, usage: Arc<Mutex<Usage>>, gone: Arc<AtomicBool>, attempt: i64) {
    let mut current: Option<mpsc::UnboundedSender<Value>> = None;
    let mut shares: VecDeque<oneshot::Sender<Result<PathBuf, (String, String)>>> = VecDeque::new();
    let mut tick = tokio::time::interval(USAGE_EVERY);
    async fn send(wr: &mut tokio::net::unix::OwnedWriteHalf, v: &Value) -> bool {
        let mut b = serde_json::to_vec(v).unwrap_or_default();
        b.push(b'\n');
        wr.write_all(&b).await.is_ok()
    }
    loop {
        tokio::select! {
            cmd = rx.recv() => match cmd {
                Some(Cmd::Run { req, events }) => {
                    if current.as_ref().is_some_and(|c| !c.is_closed()) {
                        let _ = events.send(json!({"re": "run", "ok": false, "error": "busy", "detail": "one run at a time"}));
                        continue;
                    }
                    current = Some(events);
                    if !send(&mut wr, &req).await {
                        break;
                    }
                }
                Some(Cmd::Share { path, reply }) => {
                    shares.push_back(reply);
                    if !send(&mut wr, &json!({"op": "share", "path": path})).await {
                        break;
                    }
                }
                Some(Cmd::Op(v)) => {
                    if !send(&mut wr, &v).await {
                        break;
                    }
                }
                Some(Cmd::Release) | None => {
                    let _ = send(&mut wr, &json!({"op": "release"})).await;
                    let _ = wr.shutdown().await;
                    break;
                }
            },
            line = lines.next_line() => {
                let Ok(Some(line)) = line else { break };
                let Ok(v) = serde_json::from_str::<Value>(&line) else { continue };
                if v.get("event").is_some() {
                    if v["event"] == "home_full" {
                        warn!(attempt, "host session: the home grew past its bound; its processes were ended");
                    }
                    if let Some(c) = &current {
                        let _ = c.send(v.clone());
                    }
                    if v["event"] == "exit" {
                        current = None;
                    }
                    continue;
                }
                match v["re"].as_str() {
                    Some("run") => {
                        if let Some(c) = current.take() {
                            let _ = c.send(v);
                        }
                    }
                    Some("share") => {
                        if let Some(r) = shares.pop_front() {
                            let _ = r.send(if v["ok"] == true {
                                Ok(PathBuf::from(v["path"].as_str().unwrap_or("")))
                            } else {
                                Err((v["error"].as_str().unwrap_or("bad_share").into(), v["detail"].as_str().unwrap_or("").into()))
                            });
                        }
                    }
                    Some("usage") => {
                        let mut u = usage.lock().unwrap();
                        u.pids = v["pids"].as_array().map(|a| a.iter().filter_map(|p| p.as_i64().map(|x| x as i32)).collect()).unwrap_or_default();
                        u.footprint_gb = v["footprint_bytes"].as_f64().unwrap_or(0.0) / 1e9;
                        u.cpu_s = u.cpu_s.max(v["cpu_s"].as_f64().unwrap_or(0.0));
                    }
                    _ => {}
                }
            }
            _ = tick.tick() => {
                if !send(&mut wr, &json!({"op": "usage"})).await {
                    break;
                }
            }
        }
    }
    gone.store(true, Ordering::SeqCst);
    if let Some(c) = current.take() {
        let _ = c.send(json!({"event": "lost"}));
    }
    for r in shares {
        let _ = r.send(Err(("host_session_unavailable".into(), "the session ended".into())));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_gates_follow_the_design() {
        let assigned = json!({"ci": {"pool": "macos-ci"}});
        let a = assigned.as_object().unwrap();
        let mac_system = cfg!(target_os = "macos");
        if mac_system && std::env::var_os(TEST_DIR_ENV).is_none() {
            assert!(gate(&json!({}), a, "ci", "macos-ci", true).is_ok());
            assert!(gate(&json!({}), a, "ci", "macos-ci", false).unwrap_err().contains("personal install"));
            assert!(gate(&json!({"host_sessions": false}), a, "ci", "macos-ci", true).unwrap_err().contains("forbid"));
            assert!(gate(&json!({}), a, "ci", "vm", true).unwrap_err().contains("not assigned"));
            assert!(gate(&json!({}), a, "other", "macos-ci", true).unwrap_err().contains("not assigned"));
        } else if std::env::var_os(TEST_DIR_ENV).is_none() {
            assert!(gate(&json!({}), a, "ci", "macos-ci", true).unwrap_err().contains("not built for"));
        }
    }

    #[test]
    fn facts_and_pools_come_from_the_helpers_status() {
        let st: Result<Value, String> = Ok(json!({"ok": true, "pools": [{"name": "macos-ci", "slots": 3, "free": 1, "quarantined": 1,
                                                                         "network": ["none"], "modules": [], "home_max_gb": 50.0}]}));
        assert_eq!(pools(true, &st), vec![("host_session:macos-ci".to_string(), 2)]);
        assert!(pools(false, &st).is_empty(), "the kill switch offers nothing");
        assert!(pools(true, &Err("absent".into())).is_empty());
        if platform_support(true).is_ok() {
            let f = facts(true, &st, &["ci".into()]);
            assert_eq!((f["helper"].as_str(), f["assigned"].clone()), (Some("running"), json!(["ci"])));
            assert!(f["pools"][0].get("free").is_none(), "facts carry no free count (it changes all the time)");
            assert_eq!(facts(true, &Err("absent".into()), &[])["helper"], "absent");
        } else {
            assert_eq!(facts(true, &st, &[])["supported"], false);
        }
    }
}
