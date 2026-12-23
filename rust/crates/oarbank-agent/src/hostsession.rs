//! Host sessions, the agent's side (docs/design/host-sessions.md; PLAN D64-D69). The agent stays unprivileged and asks
//! the root helper (`oarbank-launcher host-session-helper`, the launcher's host_session/helper.rs) over its socket:
//!
//! - `status`: the node's report (facts `host_session`, the `host_session:<pool>` capacity, `oarbank-node doctor`);
//! - a **lease** per attempt that holds a slot: one connection, opened when the attempt starts and closed when it ends
//!   (the helper then cleans the slot), carrying the broker's `host_session.run` commands, the shares, protection's
//!   pause and lowering, and a usage poll that counts the session's processes as the attempt's (D69).
//!
//! Pools declared by the owner (docs/design/host-session-pools.md, D72): the agent never acts on a statement's
//! `host_session_pools` or `host_session_release` itself. It copies the accepted statement and its signature to
//! `<home>/host-sessions/request.json` (`sync_request`), which a root `WatchPaths` job verifies against its own pinned
//! owner keys and applies, and reports that job's `result.json` in the `host_session` facts (`declared`).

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
/// Where the root job writes what it applied (world-readable).
pub const RESULT: &str = "/Library/Application Support/Oarbank/host-sessions/result.json";
pub const REQUEST_FORMAT: i64 = 1;
const USAGE_EVERY: Duration = Duration::from_secs(5);
const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(300);

/// Where the helper listens (test mode: its test directory).
pub fn socket() -> PathBuf {
    match std::env::var_os(TEST_DIR_ENV) {
        Some(d) => PathBuf::from(d).join("h.sock"),
        None => PathBuf::from(SOCKET),
    }
}

/// The root job's result (test mode: in the helper's test directory).
pub fn result_path() -> PathBuf {
    match std::env::var_os(TEST_DIR_ENV) {
        Some(d) => PathBuf::from(d).join("result.json"),
        None => PathBuf::from(RESULT),
    }
}

/// Where the agent hands the root job its request.
pub fn request_path(home: &Path) -> PathBuf {
    home.join("host-sessions").join("request.json")
}

/// Why declared pools are not handed to root on this node (the facts' `declared.error`): the managed policy keeps them
/// local, or the fleet does not sign statements (root has no key to check them by, so it would refuse anyway).
pub fn withheld(declares: bool, signed: bool, local_only: bool) -> Option<String> {
    if !declares {
        None
    } else if local_only {
        Some("HOST_SESSION_POOLS_FORBIDDEN: this machine's managed policy keeps host-session pools local \
              (host_session_pools = \"local\"); the declared pools are not applied".into())
    } else if !signed {
        Some("HOST_SESSION_POOLS_UNSIGNED: this fleet does not sign node statements, so root cannot check the declared \
              pools; they stay managed on the node".into())
    } else {
        None
    }
}

/// Whether the managed policy's settings keep pools local (`host_session_pools = "local"`, tighten-only).
pub fn local_only(managed: &serde_json::Map<String, Value>) -> bool {
    managed.get("host_session_pools").and_then(Value::as_str).is_some_and(|v| v.trim().eq_ignore_ascii_case("local"))
}

/// Hand the accepted statement to the root job: `{"format": 1, "statement", "signature"}` at `path`, owner-only through a
/// rename, written only when its content changes (each write starts the job). Nothing is written while the request is
/// withheld (`withheld`), nor for a statement without pools unless a request exists already (root must then see that
/// pools are no longer declared). Returns whether it wrote.
pub fn sync_request(path: &Path, statement: Option<&str>, signature: Option<&str>, declares: bool, signing: bool,
                    local_only: bool) -> std::io::Result<bool> {
    let (Some(stmt), Some(sig)) = (statement, signature.filter(|_| signing)) else { return Ok(false) };
    if local_only || (!declares && !path.exists()) {
        return Ok(false);
    }
    let body = serde_json::to_vec(&json!({"format": REQUEST_FORMAT, "statement": stmt, "signature": sig}))?;
    if std::fs::read(path).ok().as_deref() == Some(body.as_slice()) {
        return Ok(false);
    }
    // the directory is the agent's alone (0700), as the package makes it; made so here when it is missing
    if let Some(dir) = path.parent().filter(|d| !d.is_dir()) {
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    crate::fsutil::write_private(path, &body)?;
    Ok(true)
}

/// The root job's result: None when it has not written one, or it is unreadable or of another format.
pub fn read_result(p: &Path) -> Option<Value> {
    let v: Value = serde_json::from_slice(&std::fs::read(p).ok()?).ok()?;
    (v["format"].as_i64() == Some(REQUEST_FORMAT)).then_some(v)
}

/// The facts' `declared`: what root last applied (its seq, time, error and per-pool outcome), with the agent's own
/// refusal (`withheld`) as the error when it keeps the request back. None with neither.
pub fn declared(result: Option<&Value>, refusal: Option<String>) -> Option<Value> {
    if result.is_none() && refusal.is_none() {
        return None;
    }
    let r = result.cloned().unwrap_or(Value::Null);
    let pools: serde_json::Map<String, Value> = r["pools"].as_object().cloned().unwrap_or_default().into_iter()
        .map(|(k, p)| (k, json!({"ok": p["ok"].as_bool().unwrap_or(false), "error": p["error"].as_str(), "slots": p["slots"].as_i64()})))
        .collect();
    let error = refusal.or_else(|| r["error"].as_str().map(str::to_string));
    Some(json!({"seq": r["seq"].as_i64(), "applied_at": r["applied_at"], "error": error, "pools": pools}))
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
/// applied statement assigns; each pool's `origin` is the helper's (`declared` by the root job, else `local`);
/// `declared` is what root applied of the owner's declared pools (`declared` above), absent when nothing was; `guests` is
/// the macOS guest images that are ready here (guests.rs).
pub fn facts(system_install: bool, status: &Result<Value, String>, assigned: &[String], declared: Option<Value>,
             guests: &[crate::guests::Image]) -> Value {
    if let Err(why) = platform_support(system_install) {
        return json!({"supported": false, "reason": why});
    }
    let mut f = match status {
        Ok(st) => {
            let pools: Vec<Value> = st["pools"].as_array().cloned().unwrap_or_default().iter().map(|p| json!({
                "name": p["name"], "slots": p["slots"], "quarantined": p["quarantined"], "network": p["network"],
                "modules": p["modules"], "home_max_gb": p["home_max_gb"],
                "origin": if p["origin"] == "declared" { "declared" } else { "local" }})).collect();
            json!({"supported": true, "helper": "running", "assigned": assigned, "pools": pools,
                   "test": st["test"].as_bool().unwrap_or(false)})
        }
        Err(why) => json!({"supported": true, "helper": if why == "absent" { "absent" } else { "unreachable" },
                           "reason": why, "assigned": assigned, "pools": []}),
    };
    f["guests"] = guests.iter().map(crate::guests::Image::fact).collect();
    if let Some(d) = declared {
        f["declared"] = d;
    }
    f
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

    /// A lease of the account `uid` without a helper, for tests of what the agent does with its processes.
    #[cfg(test)]
    pub fn of_uid(uid: u32) -> Arc<Lease> {
        Arc::new(Lease { slot: "test".into(), uid, tx: mpsc::unbounded_channel().0, usage: Default::default(), gone: Default::default(),
                         next_id: AtomicU64::new(1), stopped: Default::default() })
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
            let f = facts(true, &st, &["ci".into()], None, &[]);
            assert_eq!((f["helper"].as_str(), f["assigned"].clone()), (Some("running"), json!(["ci"])));
            assert!(f["pools"][0].get("free").is_none(), "facts carry no free count (it changes all the time)");
            assert_eq!(facts(true, &Err("absent".into()), &[], None, &[])["helper"], "absent");
            assert_eq!(f["guests"], json!([]), "no macOS guest image: an empty list");
            assert!(f.get("declared").is_none(), "no result and no refusal: no declared");
        } else {
            assert_eq!(facts(true, &st, &[], None, &[])["supported"], false);
        }
    }

    fn stmt(seq: i64, pools: bool) -> String {
        let mut s = json!({"type": "oarbank.node/v1", "fleet_id": "f1", "node_id": "n1", "seq": seq, "folders": {}});
        if pools {
            s["host_session_pools"] = json!({"ci": {"slots": 2, "modules": null, "home_max_gb": null}});
        }
        s.to_string()
    }

    #[test]
    fn the_request_is_written_once_per_accepted_statement_and_only_signed() {
        let t = crate::scratch("hs-request");
        let p = request_path(t.path());
        let read = || serde_json::from_slice::<Value>(&std::fs::read(&p).unwrap()).unwrap();
        // without signing mode, or without a signature, or kept local by the managed policy: nothing for root
        assert!(!sync_request(&p, Some(&stmt(1, true)), Some("sig1"), true, false, false).unwrap());
        assert!(!sync_request(&p, Some(&stmt(1, true)), None, true, true, false).unwrap());
        assert!(!sync_request(&p, Some(&stmt(1, true)), Some("sig1"), true, true, true).unwrap());
        assert!(!sync_request(&p, None, None, false, true, false).unwrap());
        // a statement without pools and no request yet: none is made
        assert!(!sync_request(&p, Some(&stmt(1, false)), Some("sig1"), false, true, false).unwrap());
        assert!(!p.exists());
        // accepted with pools: written exactly as received, then not again while it stays
        assert!(sync_request(&p, Some(&stmt(2, true)), Some("sig2"), true, true, false).unwrap());
        assert_eq!(read(), json!({"format": 1, "statement": stmt(2, true), "signature": "sig2"}));
        let before = std::fs::metadata(&p).unwrap().modified().unwrap();
        assert!(!sync_request(&p, Some(&stmt(2, true)), Some("sig2"), true, true, false).unwrap());
        assert_eq!(std::fs::metadata(&p).unwrap().modified().unwrap(), before, "an unchanged request is not touched");
        // a new seq rewrites it
        assert!(sync_request(&p, Some(&stmt(3, true)), Some("sig3"), true, true, false).unwrap());
        assert_eq!(read()["signature"], "sig3");
        // pools no longer declared: root still sees the new statement, since a request exists
        assert!(sync_request(&p, Some(&stmt(4, false)), Some("sig4"), false, true, false).unwrap());
        assert_eq!(read()["statement"], stmt(4, false));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(std::fs::metadata(p.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700,
                       "the directory the agent makes is its own alone");
        }
    }

    #[test]
    fn declares_pools_reads_the_applied_statement() {
        let mut f = crate::folders::Folders { statement: Some(stmt(1, true)), ..Default::default() };
        assert!(f.declares_pools());
        f.statement = Some(stmt(1, false));
        assert!(!f.declares_pools());
        f.statement = Some(json!({"seq": 1, "host_session_release": {"ci": 3}}).to_string());
        assert!(f.declares_pools());
        f.statement = Some(json!({"seq": 1, "host_session_pools": null}).to_string());
        assert!(!f.declares_pools(), "null is absent");
        f.statement = None;
        assert!(!f.declares_pools());
    }

    #[test]
    fn the_root_jobs_result_becomes_declared() {
        let t = crate::scratch("hs-result");
        let p = t.path().join("result.json");
        assert!(read_result(&p).is_none(), "missing");
        std::fs::write(&p, b"{not json").unwrap();
        assert!(read_result(&p).is_none(), "garbled");
        std::fs::write(&p, br#"{"format": 2, "seq": 9}"#).unwrap();
        assert!(read_result(&p).is_none(), "another format");
        std::fs::write(&p, serde_json::to_vec(&json!({"format": 1, "seq": 14, "applied_at": 1700000000, "error": null,
            "pools": {"ci": {"ok": true, "error": null, "slots": 2}, "gpu": {"ok": false, "error": "bounds: 9 slots", "slots": 0}}})).unwrap()).unwrap();
        let r = read_result(&p).unwrap();
        assert_eq!(declared(Some(&r), None).unwrap(), json!({"seq": 14, "applied_at": 1700000000, "error": null,
            "pools": {"ci": {"ok": true, "error": null, "slots": 2}, "gpu": {"ok": false, "error": "bounds: 9 slots", "slots": 0}}}));
        // the agent's own refusal wins, with or without a result
        let unsigned = withheld(true, false, false).unwrap();
        assert!(unsigned.starts_with("HOST_SESSION_POOLS_UNSIGNED: "));
        assert_eq!(declared(Some(&r), Some(unsigned.clone())).unwrap()["error"], json!(unsigned));
        assert_eq!(declared(None, Some(unsigned.clone())).unwrap(), json!({"seq": null, "applied_at": null, "error": unsigned, "pools": {}}));
        assert!(withheld(true, true, true).unwrap().starts_with("HOST_SESSION_POOLS_FORBIDDEN: "));
        assert!(withheld(true, false, true).unwrap().starts_with("HOST_SESSION_POOLS_FORBIDDEN: "));
        assert!(withheld(false, false, true).is_none() && withheld(true, true, false).is_none());
        assert!(declared(None, None).is_none());
        let m = json!({"host_session_pools": " Local "});
        assert!(local_only(m.as_object().unwrap()));
        assert!(!local_only(json!({"host_session_pools": "declared"}).as_object().unwrap()));
        assert!(!local_only(&Default::default()));
    }

    #[test]
    fn facts_carry_each_pools_origin_and_the_declared_state() {
        let st: Result<Value, String> = Ok(json!({"ok": true, "pools": [
            {"name": "a", "slots": 1, "quarantined": 0, "origin": "declared"},
            {"name": "b", "slots": 1, "quarantined": 0, "origin": "local"},
            {"name": "c", "slots": 1, "quarantined": 0}]}));
        if platform_support(true).is_err() {
            return;
        }
        let d = declared(None, withheld(true, false, false));
        let f = facts(true, &st, &[], d.clone(), &[]);
        let origins: Vec<&str> = f["pools"].as_array().unwrap().iter().map(|p| p["origin"].as_str().unwrap()).collect();
        assert_eq!(origins, ["declared", "local", "local"], "a missing origin is local");
        assert_eq!(f["declared"], d.unwrap());
        assert!(facts(true, &Err("absent".into()), &[], Some(json!({"seq": 1})), &[])["declared"].is_object(), "without the helper too");
    }
}
