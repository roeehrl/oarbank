//! The host-session root helper (docs/design/host-sessions.md, D65): `oarbank-launcher host-session-helper`, a
//! LaunchDaemon of its own. It serves one Unix socket that only the agent's account (the registry's `agent_uid`) and
//! root may use, and owns the slot state machine (machine.rs).
//!
//! Protocol: newline-delimited JSON. A connection's first line is `{"op": "status"}` (answered, then closed),
//! `{"op": "retry_quarantine", pool}` (root only: root's reconciler releasing a pool's quarantined slots now for the
//! owner's `host_session_release`, D72; answered with the slots it cleans again, then closed) or
//! `{"op": "acquire", pool, module, attempt, network, proxy_port?, work, data}`; an acquired connection **is** the
//! lease: it ends, and the slot is cleaned, when the agent sends `release` or the connection closes for any reason.
//! On a lease: `run {id, argv, cwd, env, timeout_s, stdin_b64?}` (events `started`, `out {fd, b64}`, `exit {exit_code,
//! signal, timed_out}`, one run at a time), `share {path}`, `signal {stop}`, `priority {background}`, `usage`,
//! `release`. Replies carry `re` (the op), events carry `event`.

use super::machine::{Slots, State, Transition};
use super::os::{HostOs, RunSpec};
use super::pf::Net;
use super::{Paths, Registry, Slot};
use anyhow::{bail, Result};
use base64::Engine;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
const MAX_LINE: usize = 4 << 20;
const QUARANTINE_RETRY: Duration = Duration::from_secs(300);
const HOME_CHECK: Duration = Duration::from_secs(30);
const DEFAULT_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin";
/// The session's own variables: the runner's `env` never sets them (D68).
pub const SESSION_ENV: &[&str] = &["HOME", "USER", "LOGNAME", "TMPDIR", "PATH", "LANG"];

/// What a lease holds besides its slot.
#[derive(Debug, Clone)]
struct Lease {
    slot: Slot,
    pool: String,
    work: PathBuf,
    data: PathBuf,
    shares: Vec<PathBuf>,
    home_max_gb: f64,
}

pub struct Helper {
    pub paths: Paths,
    reg: Mutex<Registry>,
    slots: Mutex<Slots>,
    os: Box<dyn HostOs>,
    /// Pool -> the network modes proved on it.
    network: Mutex<BTreeMap<String, Vec<String>>>,
    /// The pf rules of the leased slots (uid -> network).
    nets: Mutex<BTreeMap<u32, Net>>,
    leases: Mutex<HashMap<u64, Lease>>,
    journal: Mutex<Option<std::fs::File>>,
}

impl Helper {
    pub fn new(paths: Paths, reg: Registry, os: Box<dyn HostOs>) -> Arc<Helper> {
        let slots = Slots::new(reg.slots().map(|(_, s)| s.name.as_str()));
        let journal = std::fs::OpenOptions::new().create(true).append(true).open(&paths.journal).ok();
        let h = Arc::new(Helper { paths, reg: Mutex::new(reg), slots: Mutex::new(slots), os, network: Mutex::new(BTreeMap::new()),
                                  nets: Mutex::new(BTreeMap::new()), leases: Mutex::new(HashMap::new()), journal: Mutex::new(journal) });
        h.flush();
        h
    }

    /// Write the machine's transitions to the journal (S32).
    fn flush(&self) {
        let pending: Vec<Transition> = std::mem::take(&mut self.slots.lock().unwrap().pending);
        if let Some(f) = self.journal.lock().unwrap().as_mut() {
            for t in pending {
                let mut line = serde_json::to_vec(&json!({"t": now(), "transition": t})).unwrap_or_default();
                line.push(b'\n');
                let _ = f.write_all(&line);
            }
        }
    }

    fn slot(&self, name: &str) -> Option<(String, Slot, f64)> {
        let reg = self.reg.lock().unwrap();
        let found = reg.slots().find(|(_, s)| s.name == name).map(|(p, s)| (p.name.clone(), s.clone(), p.home_max_gb));
        found
    }

    /// Clean a slot (it is `cleaning`): kill every process of its account, revoke its shares and network, wipe it. Its
    /// outcome moves it to free or quarantined.
    pub fn clean(&self, name: &str, shares: &[PathBuf]) {
        let Some((_, slot, _)) = self.slot(name) else { return };
        let mut errs = vec![];
        if let Err(e) = self.os.check_account(&slot) {
            errs.push(e);
        } else {
            if let Err(e) = self.os.kill_all(&slot) {
                errs.push(format!("kill: {e}"));
            }
            let reg = self.reg.lock().unwrap().clone();
            for root in shares {
                if let Err(e) = self.os.unshare(&slot, root, &reg) {
                    errs.push(format!("unshare {}: {e}", root.display()));
                }
            }
            if let Err(e) = self.os.wipe(&slot) {
                errs.push(format!("wipe: {e}"));
            }
        }
        {
            let mut nets = self.nets.lock().unwrap();
            if nets.remove(&slot.uid).is_some() {
                if let Err(e) = self.os.net_set(&nets) {
                    errs.push(format!("pf: {e}"));
                }
            }
        }
        self.slots.lock().unwrap().cleaned(name, if errs.is_empty() { Ok(()) } else { Err(errs.join("; ")) });
        self.forget_shares(name);
        self.flush();
    }

    /// The shares a lease made, kept on disk so a helper that died still revokes them at its next start.
    fn shares_file(&self) -> PathBuf {
        self.paths.journal.with_file_name("shares.json")
    }

    fn save_shares(&self) {
        let leases = self.leases.lock().unwrap();
        let doc: Map<String, Value> = leases.values().map(|l| (l.slot.name.clone(), json!(l.shares))).collect();
        let _ = std::fs::write(self.shares_file(), serde_json::to_vec(&doc).unwrap_or_default());
    }

    fn forget_shares(&self, slot: &str) {
        let mut doc: Map<String, Value> = std::fs::read(self.shares_file()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        if doc.remove(slot).is_some() {
            let _ = std::fs::write(self.shares_file(), serde_json::to_vec(&doc).unwrap_or_default());
        }
    }

    fn old_shares(&self, slot: &str) -> Vec<PathBuf> {
        let doc: Map<String, Value> = std::fs::read(self.shares_file()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        doc.get(slot).and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|p| p.as_str().map(PathBuf::from)).collect()).unwrap_or_default()
    }

    /// The helper's start: clean every slot (what a helper before it left), then prove each pool's network on a free
    /// slot.
    pub fn start_cleaning(self: &Arc<Self>) {
        let names: Vec<String> = self.slots.lock().unwrap().states().keys().cloned().collect();
        let handles: Vec<_> = names.into_iter().map(|n| {
            let h = self.clone();
            std::thread::spawn(move || {
                let old = h.old_shares(&n);
                h.clean(&n, &old);
            })
        }).collect();
        for t in handles {
            let _ = t.join();
        }
        self.prove();
    }

    /// Prove the network of every pool that offers no mode yet, on a free slot. At the start, and again every few minutes
    /// (`retry_loop`): a proof that failed once, for a passing reason or because no slot was free, would otherwise keep
    /// the pool from every job until the helper's next start. The proof loads rules of its own in place of the leases',
    /// so it runs only while there are none, and holds their lock: a lease granted meanwhile waits for it, and loads its
    /// rules, before its first command.
    fn prove(&self) {
        let nets = self.nets.lock().unwrap();
        if !nets.is_empty() {
            return;
        }
        let pools: Vec<(String, Vec<String>)> = self.reg.lock().unwrap().pools.iter()
            .map(|p| (p.name.clone(), p.slots.iter().map(|s| s.name.clone()).collect())).collect();
        for (pool, slots) in pools {
            if self.network.lock().unwrap().get(&pool).is_some_and(|m| !m.is_empty()) {
                continue;
            }
            let free = slots.iter().find(|s| self.slots.lock().unwrap().state(s) == Some(&State::Free)).cloned();
            let modes = free.and_then(|s| self.slot(&s)).map(|(_, slot, _)| self.os.network_modes(&slot)).unwrap_or_default();
            self.network.lock().unwrap().insert(pool, modes);
        }
    }

    /// Clean every quarantined slot of `pool` again now (the owner's release, D72), as the 5-minute retry would: the
    /// slots it moved to cleaning, cleaned in the background.
    pub fn retry_quarantine(self: &Arc<Self>, pool: &str) -> Value {
        let Some(names) = self.reg.lock().unwrap().pool(pool).map(|p| p.slots.iter().map(|s| s.name.clone()).collect::<Vec<_>>()) else {
            return json!({"ok": false, "re": "retry_quarantine", "error": "unknown_pool", "detail": format!("no pool {pool:?}")});
        };
        let retried: Vec<String> = names.into_iter().filter(|n| self.slots.lock().unwrap().retry(n)).collect();
        self.flush();
        for n in retried.clone() {
            let h = self.clone();
            std::thread::spawn(move || {
                let old = h.old_shares(&n);
                h.clean(&n, &old);
            });
        }
        json!({"ok": true, "re": "retry_quarantine", "pool": pool, "retried": retried})
    }

    /// Retry quarantined slots every 5 minutes (D67).
    fn retry_loop(self: &Arc<Self>) {
        let h = self.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(QUARANTINE_RETRY);
            h.prove();
            let names: Vec<String> = h.slots.lock().unwrap().states().keys().cloned().collect();
            for n in names {
                if h.slots.lock().unwrap().retry(&n) {
                    h.flush();
                    let old = h.old_shares(&n);
                    h.clean(&n, &old);
                }
            }
        });
    }

    pub fn status(&self) -> Value {
        let reg = self.reg.lock().unwrap();
        let s = self.slots.lock().unwrap();
        let net = self.network.lock().unwrap();
        let pools: Vec<Value> = reg.pools.iter().map(|p| {
            let names: Vec<String> = p.slots.iter().map(|x| x.name.clone()).collect();
            let quarantine: Vec<Value> = p.slots.iter().filter_map(|x| match s.state(&x.name) {
                Some(State::Quarantined { why }) => Some(json!({"slot": x.name, "why": why})),
                _ => None,
            }).collect();
            json!({"name": p.name, "slots": names.len(), "free": s.count(&names, "free"), "leased": s.count(&names, "leased"),
                   "cleaning": s.count(&names, "cleaning"), "quarantined": s.count(&names, "quarantined"),
                   "network": net.get(&p.name).cloned().unwrap_or_default(), "modules": p.modules, "home_max_gb": p.home_max_gb,
                   "origin": p.origin,
                   "quarantine": quarantine})
        }).collect();
        json!({"ok": true, "supported": true, "helper": "running", "test": self.paths.test, "pools": pools})
    }

    /// Lease a slot for an attempt: (lease, its slot), or a refusal (code, detail).
    fn acquire(&self, req: &Value) -> Result<(u64, Lease), (String, String)> {
        let refuse = |c: &str, d: String| Err((c.to_string(), d));
        let (Some(pool), Some(module)) = (req["pool"].as_str(), req["module"].as_str()) else {
            return refuse("bad_request", "acquire needs pool and module".into());
        };
        let reg = self.reg.lock().unwrap().clone();
        let Some(p) = reg.pool(pool) else { return refuse("unknown_pool", format!("this node has no host-session pool {pool:?}")) };
        if !p.modules.is_empty() && !p.modules.iter().any(|m| m == module) {
            return refuse("module_not_allowed", format!("pool {pool} serves {:?}, not {module}", p.modules));
        }
        let mode = req["network"].as_str().unwrap_or("none");
        let net = match Net::parse(mode, req["proxy_port"].as_u64().map(|p| p as u16)) {
            Ok(n) => n,
            Err(e) => return refuse("bad_request", e),
        };
        if !self.network.lock().unwrap().get(pool).is_some_and(|m| m.iter().any(|x| x == mode)) {
            return refuse("network_unenforced", format!("this node did not prove network {mode} for pool {pool}"));
        }
        let root = |k: &str| -> Result<PathBuf, (String, String)> {
            let p = req[k].as_str().map(PathBuf::from).ok_or_else(|| ("bad_request".to_string(), format!("acquire needs {k}")))?;
            inside_agent(&p, &reg).map_err(|e| ("bad_request".to_string(), e))
        };
        let (work, data) = (root("work")?, root("data")?);
        let names: Vec<String> = p.slots.iter().map(|s| s.name.clone()).collect();
        let attempt = req["attempt"].as_i64().unwrap_or(0);
        let got = self.slots.lock().unwrap().acquire(&names, attempt, module);
        self.flush();
        let Some((name, lease)) = got else {
            return refuse("pool_exhausted", format!("every slot of pool {pool} is in use or being cleaned"));
        };
        let slot = p.slots.iter().find(|s| s.name == name).cloned().expect("a slot of the pool");
        let l = Lease { slot: slot.clone(), pool: pool.into(), work: work.clone(), data, shares: vec![work.clone()], home_max_gb: p.home_max_gb };
        self.leases.lock().unwrap().insert(lease, l.clone());
        self.save_shares();
        let setup = self.os.share(&slot, &work, true, &reg).and_then(|_| {
            let mut nets = self.nets.lock().unwrap();
            nets.insert(slot.uid, net);
            self.os.net_set(&nets)
        });
        if let Err(e) = setup {
            self.end(lease, "setup failed");
            return refuse("host_session_unavailable", format!("slot {name}: {e}"));
        }
        Ok((lease, l))
    }

    /// End a lease (idempotent): its slot is cleaned in the background.
    pub fn end(self: &Helper, lease: u64, why: &str) {
        let l = self.leases.lock().unwrap().remove(&lease);
        let released = self.slots.lock().unwrap().release(lease, why);
        self.flush();
        if let (Some(slot), Some(l)) = (released, l) {
            self.clean(&slot, &l.shares);
        }
    }
}

/// `p` resolved, inside the agent's home and owned by the agent's account: the only directories a lease may share.
fn inside_agent(p: &Path, reg: &Registry) -> Result<PathBuf, String> {
    let real = std::fs::canonicalize(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let home = std::fs::canonicalize(&reg.agent_home).map_err(|e| format!("{}: {e}", reg.agent_home.display()))?;
    if real == home || !real.starts_with(&home) {
        return Err(format!("{} is not inside the agent's home", real.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::symlink_metadata(&real).map_err(|e| e.to_string())?;
        if !m.is_dir() || m.uid() != reg.agent_uid {
            return Err(format!("{} is not a directory of the agent's account", real.display()));
        }
    }
    Ok(real)
}

fn now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

fn valid_env_name(k: &str) -> bool {
    let b = k.as_bytes();
    !b.is_empty() && (b[0].is_ascii_alphabetic() || b[0] == b'_') && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// The exact environment of a session's command (D68): what the runner passes, then the session's own variables.
pub fn session_env(slot: &Slot, env: &Map<String, Value>) -> Result<Vec<(String, String)>, String> {
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in env {
        let Some(v) = v.as_str().filter(|v| !v.contains('\0')) else { return Err(format!("env {k} must be a string")) };
        if !valid_env_name(k) {
            return Err(format!("env name {k:?} is not like PATH or my_var"));
        }
        if !SESSION_ENV.contains(&k.as_str()) || k == "PATH" || k == "LANG" {
            out.insert(k.clone(), v.to_string());
        }
    }
    let home = slot.home.display().to_string();
    out.insert("HOME".into(), home.clone());
    out.insert("USER".into(), slot.name.clone());
    out.insert("LOGNAME".into(), slot.name.clone());
    out.insert("TMPDIR".into(), format!("{home}/tmp/"));
    out.entry("PATH".into()).or_insert_with(|| DEFAULT_PATH.into());
    out.entry("LANG".into()).or_insert_with(|| "en_US.UTF-8".into());
    Ok(out.into_iter().collect())
}

// ------------------------------------------------------------------ one connection

struct Conn {
    w: Mutex<std::os::unix::net::UnixStream>,
}

impl Conn {
    fn send(&self, v: &Value) {
        let mut b = serde_json::to_vec(v).unwrap_or_default();
        b.push(b'\n');
        let _ = self.w.lock().unwrap().write_all(&b);
    }
}

fn peer_uid(s: &std::os::unix::net::UnixStream) -> Option<u32> {
    use std::os::unix::io::AsRawFd;
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        let (mut uid, mut gid) = (0, 0);
        (unsafe { libc::getpeereid(s.as_raw_fd(), &mut uid, &mut gid) } == 0).then_some(uid)
    }
    #[cfg(target_os = "linux")]
    {
        let mut c: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let r = unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, &mut c as *mut _ as *mut libc::c_void, &mut len) };
        (r == 0).then_some(c.uid)
    }
}

fn serve(h: Arc<Helper>, stream: std::os::unix::net::UnixStream) {
    let me = unsafe { libc::geteuid() };
    let agent = h.reg.lock().unwrap().agent_uid;
    let peer = peer_uid(&stream);
    let ok = peer.is_some_and(|u| u == agent || u == 0 || (h.paths.test && u == me));
    // root's own requests: the reconciler's (the test helper's own account in test mode), never the agent's
    let root = peer.is_some_and(|u| u == 0 || (h.paths.test && u == me));
    let Ok(w) = stream.try_clone() else { return };
    let conn = Arc::new(Conn { w: Mutex::new(w) });
    if !ok {
        conn.send(&json!({"ok": false, "error": "not_allowed", "detail": "only the agent's account may use this helper"}));
        return;
    }
    let mut r = BufReader::new(stream);
    let Some(first) = read_line(&mut r) else { return };
    match first["op"].as_str() {
        Some("status") => conn.send(&h.status()),
        Some("retry_quarantine") if root => conn.send(&h.retry_quarantine(first["pool"].as_str().unwrap_or(""))),
        Some("retry_quarantine") => conn.send(&json!({"ok": false, "re": "retry_quarantine", "error": "not_allowed",
                                                       "detail": "only root releases quarantined slots"})),
        Some("acquire") => match h.acquire(&first) {
            Ok((lease, l)) => {
                conn.send(&json!({"ok": true, "re": "acquire", "slot": l.slot.name, "uid": l.slot.uid, "home": l.slot.home,
                                  "pool": l.pool}));
                lease_loop(&h, &conn, &mut r, lease);
                h.end(lease, "the agent ended the lease");
            }
            Err((code, detail)) => conn.send(&json!({"ok": false, "re": "acquire", "error": code, "detail": detail})),
        },
        _ => conn.send(&json!({"ok": false, "error": "bad_request", "detail": "the first request is status, acquire or retry_quarantine"})),
    }
}

fn read_line<R: BufRead>(r: &mut R) -> Option<Value> {
    let mut buf = Vec::new();
    match r.take(MAX_LINE as u64).read_until(b'\n', &mut buf) {
        Ok(0) | Err(_) => None,
        Ok(_) => serde_json::from_slice(&buf).ok(),
    }
}

/// A lease's requests until `release` or the end of the connection.
fn lease_loop<R: BufRead>(h: &Arc<Helper>, conn: &Arc<Conn>, r: &mut R, lease: u64) {
    let running = Arc::new(AtomicBool::new(false));
    let ended = Arc::new(AtomicBool::new(false));
    home_watch(h.clone(), conn.clone(), lease, ended.clone());
    let mut cpu = super::os::CpuMeter::default();
    while let Some(req) = read_line(r) {
        let op = req["op"].as_str().unwrap_or("").to_string();
        let Some(l) = h.leases.lock().unwrap().get(&lease).cloned() else { break };
        let reply = |v: Value| {
            let mut v = v;
            v["re"] = json!(op);
            conn.send(&v);
        };
        match op.as_str() {
            "release" => {
                reply(json!({"ok": true}));
                break;
            }
            "run" => {
                if running.swap(true, Ordering::SeqCst) {
                    reply(json!({"ok": false, "error": "busy", "detail": "one run at a time", "id": req["id"]}));
                    continue;
                }
                match start_run(h, conn, &l, &req, running.clone()) {
                    Ok(()) => {}
                    Err(e) => {
                        running.store(false, Ordering::SeqCst);
                        reply(json!({"ok": false, "error": "bad_request", "detail": e, "id": req["id"]}));
                    }
                }
            }
            "share" => {
                let reg = h.reg.lock().unwrap().clone();
                let res = req["path"].as_str().ok_or("share needs path".to_string())
                    .and_then(|p| inside_agent(Path::new(p), &reg))
                    .and_then(|p| if p.starts_with(&l.data) { Ok(p) } else { Err(format!("{} is not in the module's data directory", p.display())) });
                match res {
                    Ok(p) => {
                        if let Some(x) = h.leases.lock().unwrap().get_mut(&lease) {
                            if !x.shares.contains(&p) {
                                x.shares.push(p.clone());
                            }
                        }
                        h.save_shares();
                        match h.os.share(&l.slot, &p, false, &reg) {
                            Ok(()) => reply(json!({"ok": true, "path": p})),
                            Err(e) => reply(json!({"ok": false, "error": "share_failed", "detail": e})),
                        }
                    }
                    Err(e) => reply(json!({"ok": false, "error": "bad_share", "detail": e})),
                }
            }
            "signal" => {
                let stop = req["stop"].as_bool().unwrap_or(false);
                reply(match h.os.signal_all(&l.slot, stop) {
                    Ok(()) => json!({"ok": true, "stopped": stop}),
                    Err(e) => json!({"ok": false, "error": "signal_failed", "detail": e}),
                });
            }
            "priority" => {
                let on = req["background"].as_bool().unwrap_or(false);
                reply(match h.os.set_background(&l.slot, on) {
                    Ok(()) => json!({"ok": true, "background": on}),
                    Err(e) => json!({"ok": false, "error": "priority_failed", "detail": e}),
                });
            }
            "usage" => {
                let u = h.os.usage(&l.slot);
                // the session's CPU time so far, exited processes included: it only grows (CpuMeter)
                let total = if u.per_pid.is_empty() { u.cpu_s } else { cpu.total(&u.per_pid) };
                reply(json!({"ok": true, "pids": u.pids, "procs": u.pids.len(), "footprint_bytes": u.footprint_bytes,
                             "cpu_s": (total * 1000.0).round() / 1000.0}));
            }
            _ => reply(json!({"ok": false, "error": "bad_request", "detail": format!("unknown op {op:?}")})),
        }
    }
    ended.store(true, Ordering::SeqCst);
}

/// End the session's processes when its home grows past the pool's bound (D68).
fn home_watch(h: Arc<Helper>, conn: Arc<Conn>, lease: u64, ended: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        let mut next = Instant::now() + HOME_CHECK;
        while !ended.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(250));
            if Instant::now() < next {
                continue;
            }
            next = Instant::now() + HOME_CHECK;
            let Some(l) = h.leases.lock().unwrap().get(&lease).cloned() else { return };
            let gb = h.os.home_bytes(&l.slot) as f64 / 1e9;
            if gb > l.home_max_gb {
                let _ = h.os.kill_all(&l.slot);
                conn.send(&json!({"event": "home_full", "gb": (gb * 10.0).round() / 10.0, "max_gb": l.home_max_gb}));
            }
        }
    });
}

/// Validate and start one command; its output and its end are events.
fn start_run(h: &Arc<Helper>, conn: &Arc<Conn>, l: &Lease, req: &Value, running: Arc<AtomicBool>) -> Result<(), String> {
    let id = req["id"].clone();
    let argv: Vec<String> = req["argv"].as_array().ok_or("argv must be a list")?.iter()
        .map(|a| a.as_str().filter(|s| !s.contains('\0')).map(str::to_string).ok_or("argv must be strings")).collect::<Result<_, _>>()?;
    if argv.is_empty() {
        return Err("argv is empty".into());
    }
    let cwd = std::fs::canonicalize(req["cwd"].as_str().ok_or("cwd is required")?).map_err(|e| format!("cwd: {e}"))?;
    if !cwd.starts_with(&l.work) || !cwd.is_dir() {
        return Err(format!("cwd {} is not a directory in the work directory", cwd.display()));
    }
    let env = session_env(&l.slot, req["env"].as_object().unwrap_or(&Map::new()))?;
    let stdin = match req["stdin_b64"].as_str() {
        Some(s) => B64.decode(s).map_err(|e| format!("stdin_b64: {e}"))?,
        None => vec![],
    };
    let timeout = Duration::from_secs_f64(req["timeout_s"].as_f64().filter(|t| *t > 0.0).unwrap_or(3600.0).min(7.0 * 86400.0));
    let mut child = h.os.spawn(&l.slot, &RunSpec { argv, cwd, env }).map_err(|e| format!("cannot start: {e}"))?;
    let pid = child.id();
    conn.send(&json!({"event": "started", "id": id, "pid": pid, "account": l.slot.name}));
    let pumps: Vec<_> = [(1, child.stdout.take().map(|s| Box::new(s) as Box<dyn Read + Send>)),
                         (2, child.stderr.take().map(|s| Box::new(s) as Box<dyn Read + Send>))]
        .into_iter().filter_map(|(fd, s)| s.map(|s| (fd, s))).map(|(fd, mut s)| {
            let (c, id) = (conn.clone(), id.clone());
            std::thread::spawn(move || {
                let mut buf = vec![0u8; 65536];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    c.send(&json!({"event": "out", "id": id, "fd": fd, "b64": B64.encode(&buf[..n])}));
                }
            })
        }).collect();
    if let Some(mut i) = child.stdin.take() {
        std::thread::spawn(move || {
            let _ = i.write_all(&stdin);
        });
    }
    let (h, conn, slot) = (h.clone(), conn.clone(), l.slot.clone());
    std::thread::spawn(move || {
        let t0 = Instant::now();
        let mut timed_out = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break Some(s),
                Ok(None) if t0.elapsed() >= timeout => {
                    timed_out = true;
                    let _ = h.os.kill_all(&slot);         // the run's time is up: every process of the session ends
                    break child.wait().ok();
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                Err(_) => break None,
            }
        };
        // a process the command left behind may hold the pipes open: wait briefly, never for its end
        let until = Instant::now() + Duration::from_millis(500);
        for p in pumps {
            while !p.is_finished() && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        use std::os::unix::process::ExitStatusExt;
        let (code, sig) = match status {
            Some(s) => (s.code(), s.signal()),
            None => (None, None),
        };
        // free the lease for its next run before saying this one ended: an agent that sends the next run as soon as
        // it reads `exit` must not find it still busy
        running.store(false, Ordering::SeqCst);
        conn.send(&json!({"event": "exit", "id": id, "exit_code": if timed_out { None } else { code },
                          "signal": if timed_out { None } else { sig }, "timed_out": timed_out,
                          "duration_s": (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0}));
    });
    Ok(())
}

/// The OS for this helper: test mode (unprivileged, refused to root), or macOS as root.
fn host_os(paths: &Paths) -> Result<Box<dyn HostOs>> {
    if paths.test {
        let net: Vec<String> = std::env::var(super::TEST_NETWORK_ENV).unwrap_or_default().split(',')
            .filter(|s| !s.is_empty()).map(str::to_string).collect();
        return Ok(Box::new(super::os::TestOs::new(net).map_err(anyhow::Error::msg)?));
    }
    #[cfg(target_os = "macos")]
    {
        if unsafe { libc::geteuid() } != 0 {
            bail!("the host-session helper runs as root (its LaunchDaemon), or in test mode ({})", super::TEST_DIR_ENV);
        }
        return Ok(Box::new(super::os::MacOs::new()));
    }
    #[allow(unreachable_code)]
    {
        bail!("host sessions are not built for this platform")
    }
}

/// `host-session-helper`: serve until killed.
pub fn main(_rest: &[String]) -> Result<i32> {
    let paths = Paths::from_env();
    let os = host_os(&paths)?;
    let reg = Registry::load(&paths.registry)?;
    if let Some(d) = paths.socket.parent() {
        std::fs::create_dir_all(d)?;
    }
    let _ = std::fs::remove_file(&paths.socket);
    let listener = std::os::unix::net::UnixListener::bind(&paths.socket)?;
    {
        use std::os::unix::fs::PermissionsExt;
        // everyone may connect; the peer's uid decides (only the agent's account and root are served)
        std::fs::set_permissions(&paths.socket, std::fs::Permissions::from_mode(if paths.test { 0o600 } else { 0o666 }))?;
    }
    let h = Helper::new(paths, reg, os);
    h.start_cleaning();
    h.retry_loop();
    eprintln!("host-session helper: serving {} ({} pools)", h.paths.socket.display(), h.reg.lock().unwrap().pools.len());
    for s in listener.incoming() {
        match s {
            Ok(s) => {
                let h = h.clone();
                std::thread::spawn(move || serve(h, s));
            }
            Err(e) => {
                eprintln!("host-session helper: accept: {e}");
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host_session::os::{TestOs, Usage};
    use crate::host_session::Pool;
    use std::os::unix::net::UnixStream;

    /// A helper in test mode on a fresh directory: (dir, its agent home's work and data directories, the helper).
    fn world(slots: usize, network: &[&str]) -> (tempfile::TempDir, PathBuf, PathBuf, Arc<Helper>) {
        let t = tempfile::Builder::new().prefix("obhs-").tempdir().unwrap();
        let me = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let agent = t.path().join("agent");
        let (work, data) = (agent.join("work/7"), agent.join("modules-data/ci"));
        std::fs::create_dir_all(work.join(".grants")).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let reg = Registry { version: 1, agent_account: "me".into(), agent_uid: me, agent_gid: gid, agent_home: agent.clone(),
                             pools: vec![Pool { name: "ci".into(), home_max_gb: 50.0, modules: vec![], origin: Default::default(),
                                                slots: (1..=slots).map(|i| Slot { name: format!("obhs-ci-{i}"), uid: me, gid,
                                                                                  home: t.path().join(format!("home{i}")) }).collect() }],
                             pending: vec![], retired: vec![] };
        let paths = Paths { registry: t.path().join("pools.json"), journal: t.path().join("journal.jsonl"), socket: t.path().join("h.sock"), test: true };
        let os = TestOs::new(network.iter().map(|s| s.to_string()).collect()).unwrap();
        let h = Helper::new(paths, reg, Box::new(os));
        h.start_cleaning();
        (t, work, data, h)
    }

    fn connect(h: &Arc<Helper>) -> (UnixStream, BufReader<UnixStream>) {
        let (a, b) = UnixStream::pair().unwrap();
        let h2 = h.clone();
        std::thread::spawn(move || serve(h2, b));
        let r = BufReader::new(a.try_clone().unwrap());
        (a, r)
    }

    fn send(s: &mut UnixStream, v: Value) {
        let mut b = serde_json::to_vec(&v).unwrap();
        b.push(b'\n');
        s.write_all(&b).unwrap();
    }

    fn acquire(h: &Arc<Helper>, work: &Path, data: &Path, network: &str) -> (UnixStream, BufReader<UnixStream>, Value) {
        let (mut s, mut r) = connect(h);
        send(&mut s, json!({"op": "acquire", "pool": "ci", "module": "ci", "attempt": 7, "network": network,
                            "work": work, "data": data}));
        let v = read_line(&mut r).unwrap();
        (s, r, v)
    }

    /// Run a command: its output and its exit event.
    fn run(s: &mut UnixStream, r: &mut BufReader<UnixStream>, id: i64, req: Value) -> (String, Value) {
        let mut req = req;
        req["op"] = json!("run");
        req["id"] = json!(id);
        send(s, req);
        let mut out = String::new();
        loop {
            let v = read_line(r).expect("an event");
            match v["event"].as_str() {
                Some("out") => out.push_str(&String::from_utf8_lossy(&B64.decode(v["b64"].as_str().unwrap()).unwrap())),
                Some("exit") => return (out, v),
                Some("started") => {}
                _ if v["re"] == "run" => return (out, v),
                _ => {}
            }
        }
    }

    fn wait_free(h: &Arc<Helper>, n: usize) {
        let until = Instant::now() + Duration::from_secs(10);
        while h.status()["pools"][0]["free"].as_u64() != Some(n as u64) {
            assert!(Instant::now() < until, "{}", h.status());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn a_lease_runs_commands_with_exactly_their_environment_and_ends_what_they_left() {
        let (t, work, data, h) = world(1, &["none"]);
        wait_free(&h, 1);
        let (mut s, mut r, v) = acquire(&h, &work, &data, "none");
        assert_eq!((v["ok"].as_bool(), v["slot"].as_str()), (Some(true), Some("obhs-ci-1")), "{v}");
        assert_eq!(h.status()["pools"][0]["leased"], 1);
        let (out, end) = run(&mut s, &mut r, 1, json!({"argv": ["/bin/sh", "-c", "env | sort; cat; echo err >&2"], "cwd": work,
                                                         "env": {"CI": "true", "HOME": "/tmp/nope"}, "stdin_b64": B64.encode("fed\n")}));
        assert_eq!(end["exit_code"], 0, "{end}");
        let names: Vec<&str> = out.lines().filter_map(|l| l.split_once('=').map(|(k, _)| k)).collect();
        assert!(names.contains(&"CI") && out.contains("fed") && out.contains("err"));
        assert!(out.contains(&format!("HOME={}", t.path().join("home1").display())), "HOME is the session's: {out}");
        for n in &names {
            assert!(["CI", "PWD", "SHLVL", "_", "OLDPWD"].contains(n) || SESSION_ENV.contains(n), "unexpected {n} in {out}");
        }
        // a timeout ends every process of the session and is no refusal
        let (_, end) = run(&mut s, &mut r, 2, json!({"argv": ["/bin/sleep", "30"], "cwd": work, "env": {}, "timeout_s": 0.3}));
        assert_eq!((end["timed_out"].as_bool(), end["exit_code"].is_null()), (Some(true), true), "{end}");
        // a background process stays for the attempt, and ends with the lease
        let (_, end) = run(&mut s, &mut r, 3, json!({"argv": ["/bin/sh", "-c", "sleep 300 & echo $! > bg.pid"], "cwd": work, "env": {}}));
        assert_eq!(end["exit_code"], 0);
        let bg: i32 = std::fs::read_to_string(work.join("bg.pid")).unwrap().trim().parse().unwrap();
        assert!(unsafe { libc::kill(bg, 0) } == 0);
        // refusals
        let (_, end) = run(&mut s, &mut r, 4, json!({"argv": [], "cwd": work, "env": {}}));
        assert_eq!(end["error"], "bad_request");
        let (_, end) = run(&mut s, &mut r, 5, json!({"argv": ["/usr/bin/true"], "cwd": t.path(), "env": {}}));
        assert!(end["detail"].as_str().unwrap().contains("not a directory in the work directory"), "{end}");
        let (_, end) = run(&mut s, &mut r, 6, json!({"argv": ["/usr/bin/true"], "cwd": work, "env": {"A-B": "x"}}));
        assert_eq!(end["error"], "bad_request");
        // usage and pause reach the session's processes
        send(&mut s, json!({"op": "usage"}));
        let u = read_line(&mut r).unwrap();
        assert_eq!(u["re"], "usage");
        send(&mut s, json!({"op": "share", "path": t.path()}));
        assert_eq!(read_line(&mut r).unwrap()["error"], "bad_share", "outside the data directory");
        send(&mut s, json!({"op": "share", "path": data}));
        assert_eq!(read_line(&mut r).unwrap()["ok"], true);
        std::fs::write(t.path().join("home1/cache"), b"x").unwrap();
        s.shutdown(std::net::Shutdown::Both).unwrap();   // the agent's connection ends: the lease ends
        wait_free(&h, 1);
        let until = Instant::now() + Duration::from_secs(5);
        while unsafe { libc::kill(bg, 0) } == 0 {
            assert!(Instant::now() < until, "the background process outlived its lease");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(std::fs::read_dir(t.path().join("home1")).unwrap().next().is_none(), "the home is wiped");
        let journal: Vec<Transition> = std::fs::read_to_string(t.path().join("journal.jsonl")).unwrap().lines()
            .map(|l| serde_json::from_value(serde_json::from_str::<Value>(l).unwrap()["transition"].clone()).unwrap()).collect();
        super::super::machine::check_s32(&journal).unwrap();
        assert_eq!(journal.iter().filter(|t| t.to == "leased").count(), 1);
        let _ = Usage::default();
    }

    #[test]
    fn acquire_refuses_what_the_pool_and_the_network_do_not_allow() {
        let (t, work, data, h) = world(1, &["none"]);
        wait_free(&h, 1);
        let (_s, _r, v) = acquire(&h, &work, &data, "open");
        assert_eq!(v["error"], "network_unenforced", "{v}");
        let (_s, _r, v) = acquire(&h, t.path(), &data, "none");
        assert_eq!(v["error"], "bad_request", "work outside the agent's home: {v}");
        let (mut s1, _r1, v) = acquire(&h, &work, &data, "none");
        assert_eq!(v["ok"], true);
        let (_s2, _r2, v) = acquire(&h, &work, &data, "none");
        assert_eq!(v["error"], "pool_exhausted");
        send(&mut s1, json!({"op": "release"}));
        wait_free(&h, 1);
        let (mut s, mut r) = connect(&h);
        send(&mut s, json!({"op": "acquire", "pool": "vm", "module": "ci", "work": work, "data": data}));
        assert_eq!(read_line(&mut r).unwrap()["error"], "unknown_pool");
        let (mut s, mut r) = connect(&h);
        send(&mut s, json!({"op": "status"}));
        let st = read_line(&mut r).unwrap();
        assert_eq!((st["supported"].as_bool(), st["pools"][0]["network"].clone()), (Some(true), json!(["none"])));
    }

    /// A pool whose network could not be proved when the helper started is proved later, but never while a lease's rules
    /// are loaded: the proof replaces them.
    #[test]
    fn an_unproved_network_is_proved_again_only_while_nothing_is_leased() {
        let (_t, work, data, h) = world(2, &["none"]);
        wait_free(&h, 2);
        let (mut s, _r, v) = acquire(&h, &work, &data, "none");
        assert_eq!(v["ok"], true, "{v}");
        h.network.lock().unwrap().insert("ci".into(), vec![]);
        h.prove();
        assert_eq!(h.status()["pools"][0]["network"], json!([]), "a lease is on: its rules stay");
        send(&mut s, json!({"op": "release"}));
        wait_free(&h, 2);
        h.prove();
        assert_eq!(h.status()["pools"][0]["network"], json!(["none"]));
    }

    /// The owner's release (D72): root asks, the pool's quarantined slots are cleaned again now, not in 5 minutes.
    #[test]
    fn retry_quarantine_cleans_a_quarantined_slot_now() {
        let (_t, _work, _data, h) = world(2, &["none"]);
        wait_free(&h, 2);
        {
            let mut s = h.slots.lock().unwrap();
            let names = vec!["obhs-ci-1".to_string()];
            let (n, l) = s.acquire(&names, 1, "ci").unwrap();
            s.release(l, "test");
            s.cleaned(&n, Err("home not wiped".into()));
        }
        h.flush();
        assert_eq!(h.status()["pools"][0]["quarantined"], 1);
        assert_eq!(h.status()["pools"][0]["origin"], "local");
        let (mut s, mut r) = connect(&h);
        send(&mut s, json!({"op": "retry_quarantine", "pool": "ci"}));
        let v = read_line(&mut r).unwrap();
        assert_eq!((v["ok"].as_bool(), v["retried"].clone()), (Some(true), json!(["obhs-ci-1"])), "{v}");
        wait_free(&h, 2);
        let (mut s, mut r) = connect(&h);
        send(&mut s, json!({"op": "retry_quarantine", "pool": "vm"}));
        assert_eq!(read_line(&mut r).unwrap()["error"], "unknown_pool");
    }

    #[test]
    fn no_proved_network_means_no_mode() {
        let (_t, work, data, h) = world(1, &[]);
        wait_free(&h, 1);
        assert_eq!(h.status()["pools"][0]["network"], json!([]));
        let (_s, _r, v) = acquire(&h, &work, &data, "none");
        assert_eq!(v["error"], "network_unenforced");
    }

    #[test]
    fn the_session_environment_is_the_runners_plus_the_sessions_own() {
        let slot = Slot { name: "obhs-ci-1".into(), uid: 601, gid: 601, home: "/Users/obhs-ci-1".into() };
        let env = session_env(&slot, json!({"CI": "1", "HOME": "/x", "USER": "root", "PATH": "/opt/bin"}).as_object().unwrap()).unwrap();
        let m: BTreeMap<_, _> = env.into_iter().collect();
        assert_eq!(m["HOME"], "/Users/obhs-ci-1");
        assert_eq!(m["USER"], "obhs-ci-1");
        assert_eq!(m["TMPDIR"], "/Users/obhs-ci-1/tmp/");
        assert_eq!(m["PATH"], "/opt/bin", "a runner may set the PATH");
        assert_eq!(m["CI"], "1");
        assert!(session_env(&slot, json!({"1A": "x"}).as_object().unwrap()).is_err());
        assert!(session_env(&slot, json!({"A": 1}).as_object().unwrap()).is_err());
    }
}
