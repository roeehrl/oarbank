//! Running a grant (docs/protocol.md, "Work": Running a job; runner protocol 1): stage its datasets (and the checkpoint it
//! resumes from) into a fresh work directory, write spec.json and control.json, start the runner in its own process
//! group under the module sandbox with exactly the protocol's environment, watch it (deadline, stop, pause, usage, its
//! portable checkpoints), then upload its artifacts and complete, or fail with the runner's own fault attribution.

use crate::api::Api;
use crate::doctor::{base_env, grant_files, module_env, resolve_exec};
use crate::paths::Layout;
use crate::release::Release;
use crate::runtime::Runtime;
use crate::{procs, staging};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use tracing::{info, warn};

/// Why the agent ends an attempt itself.
#[derive(Debug, Clone, PartialEq)]
pub enum Stop {
    /// `cancel`: stop and release(user_cancel).
    Cancel,
    /// `revoke` or `kill`: kill silently, report nothing.
    Revoke,
    /// release with this reason (drain, protection, limits).
    Release(String),
}

#[derive(Debug, Clone)]
pub struct JobState {
    pub attempt_id: i64,
    pub module: String,
    pub phase: String,
    pub cpu: f64,
    pub mem_gb: f64,
    pub gpu: bool,
    pub pgid: Option<i32>,
    pub stop: Option<Stop>,
    pub pause: bool,
    pub usage: procs::Usage,
    pub log_bytes: u64,
    /// Unix time the attempt started (protection orders work by age).
    pub started_at: f64,
    /// The runner's declared capabilities and bandwidth class (what protection may do to it).
    pub caps: Vec<String>,
    pub bandwidth: Option<String>,
    /// Cooperative throttle: the thread ceiling protection set (written into control.json).
    pub threads: Option<i64>,
    /// Cooperative throttle: the GPU duty protection set (`gpu_duty` in control.json: a harness run's level, or a
    /// co-tenancy certificate's under `gpu_jobs = certified`).
    pub gpu_duty: Option<f64>,
    /// Pools the job reserves or needs (services start on demand for them; the job uses the services providing them).
    pub needs: Vec<String>,
    /// Wakes the job's monitor when `stop`, `pause` or `threads` change, so control.json follows at once.
    pub wake: Arc<Notify>,
    /// The agent is stopping (agent.rs `stop_jobs`): the runner is killed at this instant at the latest, whatever its
    /// own grace, so the agent ends within its service manager's stop timeout.
    pub stop_by: Option<Instant>,
    /// The attempt's host session (docs/design/host-sessions.md, D69): its processes are the attempt's, paused, lowered
    /// and measured with it through the root helper.
    pub host_session: Option<Arc<crate::hostsession::Lease>>,
    /// Its stage is run-to-completion (D71, docs/design/run-to-completion.md): protection never lowers, throttles or
    /// pauses it; whatever would releases it (`preempt_rtc`). A host session started for the attempt gets the same.
    pub rtc: bool,
}

/// Whether the job runs a run-to-completion stage (D71): the grant says so, or the module's entry in the signed release
/// marks its stage (either only ever makes the job yield by stopping instead of slowing).
pub fn is_rtc(grant: &Value, entry: &Value) -> bool {
    let stage = grant["spec"]["stage"].as_str();
    grant["run_to_completion"].as_bool() == Some(true) || stage.is_some_and(|st| entry["stages"].as_array().is_some_and(|ss| {
        ss.iter().any(|s| s["name"].as_str() == Some(st) && s["run_to_completion"].as_bool() == Some(true))
    }))
}

/// Whether the job runs a stage the release marks `bootstrap` (spec/sandbox.md, "Bootstrap jobs"): taken from the
/// module's entry in the signed release, never from the grant.
pub fn is_bootstrap(entry: &Value, stage: Option<&str>) -> bool {
    stage.is_some_and(|st| entry["stages"].as_array().is_some_and(|ss| {
        ss.iter().any(|s| s["name"].as_str() == Some(st) && s["bootstrap"].as_bool() == Some(true))
    }))
}

/// The module entry a bootstrap job runs under: its approved network if that is an egress allowlist (the SDK refuses
/// egress-any for a module with a bootstrap stage; any other mode becomes none) and no other grant: no host tools,
/// GPU, containers or execution of written files. The job also gets no module data directory and no settings.
pub fn bootstrap_entry(entry: &Value) -> Value {
    let mut e = entry.clone();
    let net = if entry["sandbox"]["net"]["mode"].as_str() == Some("egress-allowlist") {
        entry["sandbox"]["net"].clone()
    } else {
        json!({"mode": "none", "allow": []})
    };
    e["sandbox"] = json!({"contract": entry["sandbox"]["contract"], "net": net, "tools": [], "devices": {"gpu": "none"},
                          "exec_writable": false, "containers": []});
    e
}

/// The pool names a grant's resources reserve (`pools`) or only require (`needs_pools`).
pub fn needs_of(resources: &Value) -> Vec<String> {
    let mut out: Vec<String> = resources["pools"].as_object().map(|m| m.keys().cloned().collect()).unwrap_or_default();
    for p in resources["needs_pools"].as_array().cloned().unwrap_or_default() {
        if let Some(p) = p.as_str() {
            if !out.iter().any(|x| x == p) {
                out.push(p.to_string());
            }
        }
    }
    out
}

pub type Table = Arc<Mutex<HashMap<i64, JobState>>>;

pub struct Ctx {
    pub api: Arc<Api>,
    pub layout: Layout,
    pub runtime: Runtime,
    pub release: Release,
    pub policy: Value,
    pub table: Table,
    pub registry: Option<Arc<oarbank_protection::SpawnRegistry>>,
    /// The agent's container runtimes, for modules approved for containers.
    pub containers: Option<crate::container_runtime::Containers>,
    /// Verifies container set images (shared by every attempt of the agent).
    pub images: Arc<crate::imageset::Verifier>,
    /// The module services, for the readiness gate before a runner that needs their pools starts.
    pub services: Option<Arc<Mutex<crate::services::ServiceManager>>>,
    /// The node statement this node applies (folders.rs): which folders runners may get, and where.
    pub folders: crate::folders::Folders,
    /// A system install (the agent runs as its own account beside the root helpers): host sessions need one.
    pub system_install: bool,
}

/// How long a job waits for the services providing its pools to become ready.
const SERVICE_WAIT_S: u64 = 900;

fn mount_of(spec: &Value, did: &str) -> String {
    spec["mounts"][did].as_str().map(str::to_string).unwrap_or_else(|| did.replace(':', "_"))
}

fn set_phase(t: &Table, aid: i64, phase: &str) {
    if let Some(j) = t.lock().unwrap().get_mut(&aid) {
        j.phase = phase.into();
    }
}

fn stop_of(t: &Table, aid: i64) -> Option<Stop> {
    t.lock().unwrap().get(&aid).and_then(|j| j.stop.clone())
}

/// A job's control document (runner protocol 1, "Control"): `{"seq": 0}` before the runner starts, then every change
/// replaced atomically with a newer seq and followed by a nudge (sys.rs `Nudge`), so the runner re-reads it when it
/// changes and never polls.
pub struct ControlFile {
    ws: PathBuf,
    seq: u64,
    nudge: crate::sys::Nudge,
    leader: i32,
}

impl ControlFile {
    pub fn create(ws: &Path) -> std::io::Result<ControlFile> {
        let c = ControlFile { ws: ws.to_path_buf(), seq: 0, nudge: crate::sys::Nudge::new()?, leader: 0 };
        c.replace(json!({}))?;
        Ok(c)
    }

    /// Take over the document in `dir` an earlier agent wrote for a process still running (a workload it adopts):
    /// the next write continues its `seq`. The nudge is new, so only a SIGUSR1 (POSIX) reaches the process; on
    /// Windows it reads the document on its own (workloads re-read it at least every 2 s).
    pub fn resume(dir: &Path, leader: i32) -> std::io::Result<ControlFile> {
        let seq = std::fs::read(dir.join("control.json")).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .and_then(|v| v["seq"].as_u64()).unwrap_or(0);
        Ok(ControlFile { ws: dir.to_path_buf(), seq, nudge: crate::sys::Nudge::new()?, leader })
    }

    /// The runner's command, after its environment is set: how the nudge reaches it.
    pub fn prepare(&self, cmd: &mut std::process::Command) {
        self.nudge.prepare(cmd);
    }

    /// The runner started: its container's leader.
    pub fn started(&mut self, leader: i32) {
        self.leader = leader;
    }

    /// Replace the document with a newer seq, then nudge the runner.
    pub fn write(&mut self, doc: Value) -> std::io::Result<()> {
        self.seq += 1;
        self.replace(doc)?;
        self.nudge.send(self.leader);
        Ok(())
    }

    /// Atomically; a replace refused because the runner has the file open (Windows) is retried for up to 2 s.
    fn replace(&self, mut doc: Value) -> std::io::Result<()> {
        doc["seq"] = json!(self.seq);
        let tmp = self.ws.join("control.json.tmp");
        std::fs::write(&tmp, serde_json::to_vec(&doc)?)?;
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            match std::fs::rename(&tmp, self.ws.join("control.json")) {
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && Instant::now() < until => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                r => return r,
            }
        }
    }
}

/// The failure.json reasons that become the attempt's end reason (the SDK's `FAILURE_REASONS`; the coordinator maps
/// each to its code). Anything else, a module's own `<module-short>/<code>` included, ends it as `exit_nonzero` with
/// the reason in the detail.
const FAILURE_REASONS: [&str; 5] = ["bad_input", "mode_mismatch", "oom", "doctor", "no_metrics"];

enum Outcome {
    Completed(Value),
    /// `failure`: the runner's own failure.json `{reason, detail, retryable?}` when it wrote one (the coordinator keeps
    /// it on the job and ends a job that can never succeed at once); None for the agent's own failures.
    Failed { reason: String, exit_code: Option<i32>, stderr_tail: String, fault: Option<String>, failure: Option<Value> },
    Stopped(Stop),
}

/// Stage the grant's datasets and place them at their mounts.
async fn stage_workspace(ctx: &Ctx, spec: &Value, ws: &Path) -> Result<()> {
    for did in spec["datasets"].as_array().cloned().unwrap_or_default() {
        let did = did.as_str().context("dataset id")?;
        staging::stage(&ctx.api, &ctx.layout, did).await?;
        let m = staging::manifest(&ctx.api, &ctx.layout, did).await?;
        let mount = mount_of(spec, did);
        oarbank_core::portable::check_portable_path(&mount, false).map_err(|e| anyhow::anyhow!("mount {mount:?}: {}", e.0))?;
        for f in m["files"].as_array().cloned().unwrap_or_default() {
            let rel = f["path"].as_str().context("file path")?;
            oarbank_core::portable::check_portable_path(rel, true).map_err(|e| anyhow::anyhow!("file {rel:?}: {}", e.0))?;
            let blob = staging::blob_path(&ctx.layout, f["digest"].as_str().unwrap_or(""));
            staging::place(&blob, &ws.join(&mount).join(rel))?;
        }
    }
    Ok(())
}

fn tail(p: &Path, n: usize) -> String {
    std::fs::read(p).map(|b| String::from_utf8_lossy(&b[b.len().saturating_sub(n)..]).to_string()).unwrap_or_default()
}

/// At start no attempt is live: every work directory an earlier run left behind (it crashed or was killed mid-job)
/// goes, with any secrets file in it.
pub fn clear_workdirs(layout: &Layout) {
    for e in std::fs::read_dir(layout.work()).into_iter().flatten().flatten() {
        if std::fs::remove_dir_all(e.path()).is_err() {
            warn!(path = %e.path().display(), "could not remove a work directory left by an earlier run");
        }
    }
}

/// Run one granted attempt. `deadline`: when it must stop, on this node's monotonic clock (clock::local_deadline).
pub async fn run(ctx: Arc<Ctx>, grant: Value, deadline: Option<Instant>) {
    let aid = grant["attempt_id"].as_i64().unwrap_or(0);
    let ws = ctx.layout.work().join(aid.to_string());
    let started = Instant::now();
    // what it stages stays in the dataset cache until it ends (cache.rs)
    let _held = crate::cache::hold(&strings(&grant["spec"]["datasets"]), &checkpoint_digests(&grant));
    let ran_images = Mutex::new(Vec::new());
    let outcome = match execute(&ctx, &grant, &ws, deadline, &ran_images).await {
        Ok(o) => o,
        Err(e) => Outcome::Failed { reason: if format!("{e:#}").contains("dataset") || format!("{e:#}").contains("blob") {
                                        "input_missing".into() } else { "exit_nonzero".into() },
                                    exit_code: None, stderr_tail: format!("{e:#}"), fault: None, failure: None },
    };
    let images = ran_images.into_inner().unwrap_or_default();
    report(&ctx, aid, &ws, outcome, started.elapsed(), images, &secrets_of(&grant)).await;
    ctx.table.lock().unwrap().remove(&aid);
    remove_workdir(ws, REMOVE_RETRY).await;
}

/// How long to wait before each further try to remove an ended attempt's work directory; the last one repeats.
const REMOVE_RETRY: &[Duration] = &[Duration::from_secs(5), Duration::from_secs(30), Duration::from_secs(120), Duration::from_secs(600)];
/// How many tries before it is left to the next start (`clear_workdirs`): about a day.
const REMOVE_TRIES: usize = 150;

/// Remove an ended attempt's work directory, and keep trying while it will not go. A killed host session's files are
/// the slot account's until the root helper has cleaned the slot and given them back, which is after the attempt ends
/// here (longer when the slot is quarantined); nothing else would remove the directory before the agent's next start.
async fn remove_workdir(ws: PathBuf, wait: &[Duration]) {
    for n in 0..REMOVE_TRIES {
        let d = ws.clone();
        let err = match tokio::task::spawn_blocking(move || std::fs::remove_dir_all(&d)).await {
            Ok(Ok(())) => None,
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => None,
            Ok(Err(e)) => Some(e.to_string()),
            Err(e) => Some(e.to_string()),
        };
        match err {
            None if n == 0 => return,
            None => return info!(path = %ws.display(), tries = n + 1, "removed the work directory"),
            Some(e) if n == 0 => warn!(path = %ws.display(), "could not remove the work directory yet: {e}"),
            Some(_) => {}
        }
        tokio::time::sleep(wait[n.min(wait.len() - 1)]).await;
    }
    warn!(path = %ws.display(), "the work directory is still there: the next start removes it");
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().into_iter().flatten().filter_map(|x| x.as_str().map(str::to_string)).collect()
}

/// The blobs of the checkpoint a grant resumes from.
fn checkpoint_digests(grant: &Value) -> Vec<String> {
    grant["checkpoint"]["files"].as_array().into_iter().flatten().filter_map(|f| f["digest"].as_str().map(str::to_string)).collect()
}

/// A runner's settings: the module's own node settings with the grant's `settings` (the job's campaign overrides of
/// them) laid over key by key, the grant's value winning.
fn runner_settings(module_settings: &Value, grant: &Value) -> Value {
    let mut out = module_settings.as_object().cloned().unwrap_or_default();
    if let Some(over) = grant["settings"].as_object() {
        out.extend(over.iter().map(|(k, v)| (k.clone(), v.clone())));
    }
    Value::Object(out)
}

/// The secrets a grant carries for its stage, `(name, value)`.
fn secrets_of(grant: &Value) -> Vec<(String, Value)> {
    grant["secrets"].as_object().map(|m| m.iter().filter(|(_, v)| v.is_string()).map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default()
}

/// `<grants>/secrets.json` holding the stage's secrets, owner-only from the first byte (POSIX 0600; on Windows the work
/// directory's protected DACL); None when the grant carries none.
fn secrets_file(grants_dir: &Path, secrets: &[(String, Value)]) -> std::io::Result<Option<PathBuf>> {
    if secrets.is_empty() {
        return Ok(None);
    }
    let f = grants_dir.join("secrets.json");
    crate::fsutil::write_private(&f, &serde_json::to_vec(&secrets.iter().cloned().collect::<serde_json::Map<_, _>>())?)?;
    Ok(Some(f))
}

/// Shorter values are not redacted: they would mangle ordinary text.
const REDACT_MIN: usize = 6;

/// Every exact occurrence of a delivered value (at least REDACT_MIN bytes) replaced with `[secret:<name>]`, longest
/// first. A safety net, not a guarantee: an encoded or split value passes through.
pub fn redact(text: &str, secrets: &[(String, Value)]) -> String {
    let mut vals: Vec<(&str, &str)> = secrets.iter().filter_map(|(k, v)| Some((k.as_str(), v.as_str()?)))
        .filter(|(_, v)| v.len() >= REDACT_MIN).collect();
    vals.sort_by_key(|(_, v)| std::cmp::Reverse(v.len()));
    let mut out = text.to_string();
    for (name, v) in vals {
        if out.contains(v) {
            out = out.replace(v, &format!("[secret:{name}]"));
        }
    }
    out
}

#[cfg_attr(windows, allow(unused_variables))]
async fn execute(ctx: &Ctx, grant: &Value, ws: &Path, hard_deadline: Option<Instant>, ran_images: &Mutex<Vec<Value>>)
                 -> Result<Outcome> {
    let aid = grant["attempt_id"].as_i64().context("grant without attempt id")?;
    let spec = &grant["spec"];
    let module = grant["module"].as_str().context("grant without module")?;
    let entry = ctx.release.module(module).context("the module is not in this node's release")?.clone();
    let bootstrap = is_bootstrap(&entry, spec["stage"].as_str());
    let entry = if bootstrap { bootstrap_entry(&entry) } else { entry };
    let _ = std::fs::remove_dir_all(ws);
    crate::fsutil::private_dir(&ws.join("tmp"))?;
    set_phase(&ctx.table, aid, "staging");
    stage_workspace(ctx, spec, ws).await?;
    crate::checkpoints::stage_resume(&ctx.api, &ctx.layout, grant, ws).await?;
    // the module uses these datasets and blobs on this node: they stay while it does (cache.rs)
    crate::cache::used(&ctx.layout, &strings(&spec["datasets"]), &checkpoint_digests(grant), Some(module));
    if let Some(s) = stop_of(&ctx.table, aid) {
        return Ok(Outcome::Stopped(s));
    }
    let needs = needs_of(&spec["resources"]);
    if let (false, Some(svc)) = (needs.is_empty(), &ctx.services) {
        // the agent's tick starts the services this job counts towards; the runner waits for their readiness, woken by
        // every change of the services' state and by a stop of the job, never by a timer
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(SERVICE_WAIT_S);
        let changed = svc.lock().unwrap().changed();
        let wake = ctx.table.lock().unwrap().get(&aid).map(|j| j.wake.clone()).unwrap_or_default();
        loop {
            let notified = changed.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if svc.lock().unwrap().ready_for(&needs) {
                break;
            }
            if let Some(s) = stop_of(&ctx.table, aid) {
                return Ok(Outcome::Stopped(s));
            }
            if tokio::time::Instant::now() >= deadline {
                return Ok(Outcome::Failed { reason: "exit_nonzero".into(), exit_code: None, fault: Some("host".into()), failure: None,
                                            stderr_tail: format!("the services providing {needs:?} did not become ready") });
            }
            tokio::select! {
                _ = notified => {}
                _ = wake.notified() => {}
                _ = tokio::time::sleep_until(deadline) => {}
            }
        }
    }
    // an endpoint service's connector for each one this job reserves a pool of (spec/service-protocol.md, "Endpoints")
    let reserved: Vec<String> = spec["resources"]["pools"].as_object().map(|m| m.keys().cloned().collect()).unwrap_or_default();
    let mut connectors = match (&ctx.services, bootstrap || reserved.is_empty()) {
        (Some(svc), false) => svc.lock().unwrap().connectors(module, &reserved, aid)?,
        _ => vec![],
    };
    std::fs::write(ws.join("spec.json"), serde_json::to_vec(spec)?)?;
    let mut control = ControlFile::create(ws)?;
    let bundle = ctx.release.bundle(&entry);
    let python = ctx.runtime.module_python(&ctx.release.dir, module);
    let data = ctx.layout.module_data().join(module);
    if !bootstrap {
        crate::fsutil::private_dir(&data.join("tmp"))?;
    }
    let grants_dir = ws.join(".grants");
    let settings = if bootstrap {
        json!({})                                        // operators keep credentials in settings: never a bootstrap job's
    } else {
        runner_settings(&ctx.policy["module_settings"][module], grant)
    };
    // folders: runners only, never a bootstrap job; exactly what this node's applied statement provides for the
    // module's approved requests
    let folders = if bootstrap { serde_json::Map::new() } else { ctx.folders.granted(&entry["sandbox"]["folders"]) };
    // tools: the module's resolution on this node (tools.rs); a bootstrap entry asks for none and gets none
    let (tools_file, settings_file, tool_paths) = grant_files(&grants_dir, &entry, &settings, &ctx.policy["tool_grants"][module])?;
    // the secrets this job's stage lists (only such a grant carries any): an owner-only file inside the work directory,
    // deleted with it; never in spec.json, the environment or a log
    let secrets = secrets_of(grant);
    let secrets_file = if bootstrap { None } else { secrets_file(&grants_dir, &secrets)? };
    let folders_file = grants_dir.join("folders.json");
    std::fs::write(&folders_file, serde_json::to_vec(&folders)?)?;
    let runner_caps: Vec<String> = entry["runner"]["capabilities"].as_array().cloned().unwrap_or_default().iter()
        .filter_map(|c| c.as_str().map(str::to_string)).collect();
    // portable checkpoints: never for a bootstrap job, nor a golden (certification runs a golden whole)
    let ckpt_limits = (!bootstrap && grant["kind"].as_str() != Some("golden") && runner_caps.iter().any(|c| c == "checkpoint"))
        .then(|| crate::checkpoints::limits(&entry, spec["stage"].as_str())).flatten();
    let net = entry["sandbox"]["net"]["mode"].as_str().unwrap_or("none").to_string();
    let proxy = if net == "egress-allowlist" {
        let allow: Vec<String> = entry["sandbox"]["net"]["allow"].as_array().cloned().unwrap_or_default().iter()
            .filter_map(|a| a.as_str().map(str::to_string)).collect();
        Some(crate::proxy::start(allow).await?)
    } else {
        None
    };
    let images: Vec<(String, String)> = entry["sandbox"]["containers"].as_array().cloned().unwrap_or_default().iter()
        .filter_map(|c| Some((c["image"].as_str()?.to_string(), c["platform"].as_str()?.to_string()))).collect();
    let sets = entry["sandbox"]["container_sets"].as_array().cloned().unwrap_or_default();
    // a broker only for a job whose stage runs containers (it reserves the agent's containers pool); a module's other
    // stages, its goldens among them, need no container runtime on the node
    let runs_containers = (!images.is_empty() || !sets.is_empty()) && needs.iter().any(|p| p == "containers");
    // a host session (docs/design/host-sessions.md): the module requests one and the stage reserves its pool; never a
    // bootstrap job's. The agent checks the gates again and leases a slot for the whole attempt, or releases the attempt
    // (host_session_unavailable: requeued, charged to nobody)
    let hs_req = &entry["sandbox"]["host_session"];
    let hs_pool = hs_req["pool"].as_str().map(str::to_string);
    let wants_session = !bootstrap && hs_pool.as_ref().is_some_and(|p| needs.iter().any(|n| *n == format!("host_session:{p}")));
    let host_session = if !wants_session {
        crate::broker::HostSession::None
    } else {
        let pool = hs_pool.clone().unwrap_or_default();
        let network = hs_req["network"].as_str().unwrap_or("none").to_string();
        let mut gate = crate::hostsession::gate(&ctx.policy, &ctx.folders.host_sessions, module, &pool, ctx.system_install);
        if gate.is_ok() && network == "open" && !crate::opennet::flag().load(std::sync::atomic::Ordering::SeqCst) {
            gate = Err("open network is off on this node (network.disable_open or open_network; D70)".into());
        }
        if let Err(why) = gate {
            warn!(attempt = aid, "host session refused: {why}");
            return Ok(Outcome::Stopped(Stop::Release("host_session_unavailable".into())));
        }
        let want = crate::hostsession::Want { pool: &pool, module, attempt: aid, network: &network,
                                              proxy_port: proxy.as_ref().map(|p| p.port), work: ws, data: &data };
        ctx.layout.close_to_others();   // the session's account passes through work/ and modules-data/ for the lease
        match crate::hostsession::Lease::acquire(want).await {
            Ok(lease) => {
                if let Some(j) = ctx.table.lock().unwrap().get_mut(&aid) {
                    j.host_session = Some(lease.clone());
                }
                let accounts = crate::hostsession::helper_status().ok().and_then(|s| s["pools"].as_array()?.iter()
                    .find(|p| p["name"] == pool.as_str()).and_then(|p| p["slots"].as_i64())).unwrap_or(0);
                // macOS guests (docs/design/macos-guests.md): the images the approved version names, usable only with
                // the stage's own macos_guest token
                let guests = crate::broker::GuestGrant {
                    images: strings(&hs_req["guests"]), only: hs_req["guest_only"].as_bool() == Some(true),
                    held: spec["resources"]["pools"][crate::guests::POOL].as_i64().unwrap_or(0) > 0,
                    proxy_port: proxy.as_ref().map(|p| p.port), deadline: hard_deadline, node: Default::default(),
                };
                crate::broker::HostSession::Leased { lease, pool, network, accounts, guests }
            }
            Err((code, detail)) => {
                warn!(attempt = aid, code = %code, "no host-session slot: {detail}");
                return Ok(Outcome::Stopped(Stop::Release("host_session_unavailable".into())));
            }
        }
    };
    let hs_open = hs_req["network"].as_str() == Some("open");
    let mut hs_lease = match &host_session {
        crate::broker::HostSession::Leased { lease, .. } => Some(lease.clone()),
        _ => None,
    };
    let mut image_rt = None;
    let broker = if !runs_containers && hs_lease.is_none() {
        None
    } else if !runs_containers {
        let bind = crate::broker::bind_for(&ctx.layout.home, aid)?;
        let res = &spec["resources"];
        let grant = crate::broker::BrokerGrant { attempt_id: aid, module: module.to_string(), approved_images: vec![], sets: vec![],
            job_images: vec![], gpu: false, workdir: ws.to_path_buf(), module_data: data.clone(), network_granted: false,
            open_network: crate::opennet::flag(),
            #[cfg(windows)]
            sandbox_id: entry["module_id"].as_str().unwrap_or(module).to_string(),
            cpus: res["cpu"].as_f64().unwrap_or(1.0), mem_gb: res["mem_gb"].as_f64().unwrap_or(1.0), host_session: host_session.clone() };
        Some(crate::broker::Broker::start(bind, grant, Arc::new(crate::broker::NoRuntime), ctx.images.clone()).await?)
    } else {
        let rts = ctx.containers.clone().context("the module runs containers but this node has no container runtime")?;
        let bind = crate::broker::bind_for(&ctx.layout.home, aid)?;
        let res = &spec["resources"];
        let gpu = res["pools"]["gpu"].as_i64().unwrap_or(0) > 0;
        // a job that reserved the gpu pool runs every container on the GPU runtime (macOS: the krunkit VM)
        let rt = rts.for_job(gpu);
        image_rt = Some((rt.clone(), gpu));
        let sets = sets.iter().map(oarbank_core::images::ContainerSet::from_json).collect::<Result<Vec<_>, _>>()
            .map_err(|e| anyhow::anyhow!("the release's container sets: {e}"))?;
        let job_images = grant["images"].as_array().cloned().unwrap_or_default().iter()
            .filter_map(|i| i.as_str().map(str::to_string)).collect();
        let grant = crate::broker::BrokerGrant { attempt_id: aid, module: module.to_string(), approved_images: images, sets,
            job_images, gpu,
            workdir: ws.to_path_buf(), module_data: data.clone(),
            // D70: open container network only with the approved `open` grant for containers, never from net.mode
            network_granted: entry["sandbox"]["net"]["open"].as_array().is_some_and(|o| o.iter().any(|s| s == "containers")),
            open_network: crate::opennet::flag(),
            #[cfg(windows)]
            sandbox_id: entry["module_id"].as_str().unwrap_or(module).to_string(),
            cpus: res["cpu"].as_f64().unwrap_or(1.0), mem_gb: res["mem_gb"].as_f64().unwrap_or(1.0), host_session: host_session.clone() };
        Some(crate::broker::Broker::start(bind, grant, rt, ctx.images.clone()).await?)
    };
    let runner = &entry["runner"];
    let mut argv = resolve_exec(runner["exec"].as_array().map(Vec::as_slice).unwrap_or(&[]), &bundle, &python);
    if argv.is_empty() {
        bail!("the module entry has no runner exec");
    }
    argv.extend(["run", "--spec"].map(String::from));
    argv.push(ws.join("spec.json").display().to_string());
    argv.extend(["--workdir".to_string(), ws.display().to_string(), "--out".to_string(), ws.join("result.json").display().to_string()]);
    if runner_caps.iter().any(|c| c == "progress_events" || c == "checkpoint") {
        argv.extend(["--events".to_string(), ws.join("events.ndjson").display().to_string()]);
    }
    let mut env = base_env(module, ws, &ws.join("tmp"));
    env.extend([("OARBANK_WORKDIR".into(), ws.display().to_string()), ("OARBANK_TMP".into(), ws.join("tmp").display().to_string()),
                ("OARBANK_ATTEMPT_ID".into(), aid.to_string()), ("OARBANK_TOOLS_FILE".into(), tools_file.display().to_string()),
                ("OARBANK_SETTINGS_FILE".into(), settings_file.display().to_string()),
                ("OARBANK_FOLDERS_FILE".into(), folders_file.display().to_string())]);
    if !bootstrap {
        env.push(("OARBANK_MODULE_DATA".into(), data.display().to_string()));   // a bootstrap job keeps nothing on the node
    }
    if let Some(f) = &secrets_file {
        env.push(("OARBANK_SECRETS_FILE".into(), f.display().to_string()));
    }
    if let Some(p) = &proxy {
        let url = format!("http://127.0.0.1:{}", p.port);
        for k in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy"] {
            env.push((k.into(), url.clone()));
        }
    }
    if let Some(b) = &broker {
        env.push(("OARBANK_BROKER".into(), b.endpoint()));
    }
    env.extend(connectors.iter().map(|c| c.env()));
    if let Some(off) = ctx.policy["disabled_services"].as_array() {
        let mine: Vec<String> = off.iter().filter_map(|s| s.as_str()).filter_map(|s| s.strip_prefix(&format!("{module}/")))
            .map(str::to_string).collect();
        env.push(("OARBANK_DISABLED_SERVICES".into(), mine.join(",")));
    }
    env.extend(module_env(&entry).map_err(|e| anyhow::anyhow!(e))?);
    if crate::sandbox::available() {
        let mut pol = oarbank_core::sandbox::Policy::new(entry["module_id"].as_str().unwrap_or(module));
        pol.ro = vec![bundle.display().to_string(), python.display().to_string()];
        let venv = ctx.release.dir.join("venvs").join(module);
        if venv.exists() {
            pol.ro.push(venv.display().to_string());
        }
        pol.ro.extend(ctx.runtime.roots.iter().cloned());
        pol.ro.extend(tool_paths);
        pol.rw = if bootstrap { vec![ws.display().to_string()] } else { vec![ws.display().to_string(), data.display().to_string()] };
        pol.net = net.clone();
        pol.proxy_port = proxy.as_ref().map(|p| p.port);
        pol.broker_socket = broker.as_ref().map(|b| b.endpoint().trim_start_matches("unix:").to_string());
        pol.gpu = entry["sandbox"]["devices"]["gpu"].as_str().is_some_and(|g| g != "none");
        pol.exec_rw = entry["sandbox"]["exec_writable"].as_bool() == Some(true);
        pol.kind = "runner".into();
        pol.exe = Some(python.display().to_string());
        for (id, f) in &folders {
            let path = f["path"].as_str().unwrap_or("").to_string();
            if let Some(g) = pol.ro.iter().chain(pol.rw.iter()).find(|g| crate::folders::overlaps(Path::new(&path), Path::new(g))) {
                bail!("folder {id} ({path}) overlaps the sandbox grant {g}");
            }
            if f["access"] == "read" { pol.rd.push(path) } else { pol.wo.push(path) }
        }
        #[cfg(windows)]
        crate::sandbox_windows::record_folder_grants(&ctx.layout, &pol)?;
        argv = crate::sandbox::wrap(&pol, &grants_dir.join("runner.sb"), &argv).map_err(|e| anyhow::anyhow!(e))?;
    }
    let log = std::fs::File::create(ws.join(".runner.log"))?;
    let mut cmd = tokio::process::Command::new(&argv[0]);
    cmd.args(&argv[1..]).env_clear().envs(env).current_dir(ws).stdin(std::process::Stdio::null())
        .stdout(log.try_clone()?).stderr(log).kill_on_drop(true);
    control.prepare(cmd.as_std_mut());
    let signal = crate::sandbox::available().then(crate::sandbox::ConfinedSignal::new).transpose()
        .context("the sandbox launcher's confinement signal")?;
    if let Some(s) = &signal {
        s.prepare(cmd.as_std_mut());
    }
    for c in &connectors {
        c.prepare(cmd.as_std_mut());
    }
    let spawned = crate::sys::spawn_contained_async(&mut cmd, false);
    let pgid = spawned.as_ref().ok().and_then(|c| c.id()).map(|p| p as i32);
    for c in connectors.iter_mut() {
        c.spawned(pgid);
    }
    let mut child = spawned.context("starting the runner")?;
    let pid = child.id().unwrap_or(0) as i32;
    control.started(pid);
    // the node's policy may turn the job's reservation into hard limits where the OS has them (spec/sandbox.md,
    // "Resources"): exceeding the memory limit is then the job's fault (oom)
    if ctx.policy["hard_limits"].as_bool() == Some(true) {
        let res = &spec["resources"];
        crate::sys::limit(pid, res["cpu"].as_f64().unwrap_or(0.0), res["mem_gb"].as_f64().unwrap_or(0.0));
    }
    if let Some(r) = &ctx.registry {
        r.register(pid, Some(aid), None);                 // only registered groups may ever be signalled (S16)
    }
    // what a later agent (or this one's watchdog) needs to end the runner should this agent die without stopping it
    #[cfg(unix)]
    let mut record = crate::runners::Record::create(&ctx.layout, aid, pid);
    {
        let mut t = ctx.table.lock().unwrap();
        if let Some(j) = t.get_mut(&aid) {
            j.pgid = Some(pid);
            j.phase = "running".into();
        }
    }
    // the launcher says when its sandbox holds, just before the module runs: a runner that does not come up confined
    // is killed, never left running
    let sandboxed = signal.is_some();
    if let Some(s) = signal {
        use crate::sandbox::Came;
        let came = tokio::task::spawn_blocking(move || s.wait(pid as u32, crate::sandbox::CONFINE_GUARD)).await
            .unwrap_or(Came::Hung);
        let fault = match came {
            Came::Confined if crate::sandbox::holds(pid) || matches!(child.try_wait(), Ok(Some(_))) => None,
            Came::Confined => Some("sandbox_missing: the launcher said it was confined, but the runner is not"),
            Came::Ended => None,                               // it could not confine itself: its exit says why
            Came::Hung => Some("sandbox_hung: the launcher did not confine itself within the guard"),
        };
        if let Some(f) = fault {
            warn!(attempt = aid, "{f}; killed");
            procs::signal_group(pid, procs::Sig::Kill);
            #[cfg(unix)]
            if let Some(r) = record.take() {
                r.remove();
            }
            bail!("the runner did not come up sandboxed");
        }
    }
    let grace = runner["stop_grace_s"].as_f64().unwrap_or(20.0);
    let ckpt_grace = runner["checkpoint_grace_s"].as_f64().unwrap_or(120.0);
    let mut ck = ckpt_limits.map(|l| crate::checkpoints::Checkpointer::new(&ctx.layout, aid, ws, l));
    let mut uploads = Uploads::default();
    let mut asked_checkpoint = false;
    let wake = ctx.table.lock().unwrap().get(&aid).map(|j| j.wake.clone()).unwrap_or_default();
    // why the agent stops the runner, since when, and the grace before the kill
    let mut stopping: Option<(Stop, Instant, f64)> = None;
    let mut paused = false;
    let mut threads: Option<i64> = None;
    let mut gpu_duty: Option<f64> = None;
    let mut log_sent = 0u64;
    let holdback = secrets.iter().map(|(_, v)| v.as_str().unwrap_or("").len() as u64).max().unwrap_or(0);
    let mut escaped: Option<String> = None;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        // for as long as it runs, nothing of it may run outside the sandbox: killed at once, reported as the job's
        if let Some(e) = sandboxed.then(|| crate::sandbox::escape(pid)).flatten() {
            warn!(attempt = aid, "sandbox_escape: {e}; killed");
            procs::signal_group(pid, procs::Sig::Kill);
            escaped = Some(e);
            break child.wait().await?;
        }
        let mut usage = procs::group_usage(pid);
        // an open session ends when the owner turns open network off (D70), as a container with open network does
        if let (Some(l), true) = (&hs_lease, hs_open) {
            if !crate::opennet::flag().load(std::sync::atomic::Ordering::SeqCst) && l.stopped().is_none() {
                l.stop("network_disabled");
            }
        }
        if let Some(l) = &hs_lease {
            // the session's processes are the attempt's (D69): their memory and CPU time count with the runner's
            let u = l.usage();
            usage.footprint_gb += u.footprint_gb;
            usage.cpu_s += u.cpu_s;
            usage.procs += u.pids.len();
        }
        let log_len = std::fs::metadata(ws.join(".runner.log")).map(|m| m.len()).unwrap_or(0);
        #[cfg(unix)]
        if let Some(r) = record.as_mut() {
            r.track();
        }
        let (stop, want_pause, want_threads, want_duty, stop_by) = {
            let mut t = ctx.table.lock().unwrap();
            let j = t.get_mut(&aid);
            match j {
                Some(j) => {
                    j.usage = usage;
                    j.log_bytes = log_len;
                    if let Ok(p) = std::fs::read_to_string(ws.join("phase")) {
                        let p = p.trim().chars().take(40).collect::<String>();
                        if !p.is_empty() && !j.pause {
                            j.phase = p;
                        }
                    }
                    (j.stop.clone(), j.pause, j.threads, j.gpu_duty, j.stop_by)
                }
                None => (Some(Stop::Revoke), false, None, None, None),
            }
        };
        // a value split across two chunks would escape redaction: hold back as many bytes as the longest secret
        let upto = log_len.saturating_sub(holdback);
        if upto > log_sent + 4096 {
            let chunk = std::fs::read(ws.join(".runner.log")).ok()
                .map(|b| redact(&String::from_utf8_lossy(&b[log_sent as usize..(upto as usize).min(b.len())]), &secrets));
            if let Some(c) = chunk {
                if ctx.api.post_text(&format!("/v1/attempts/{aid}/log"), c).await.is_ok() {
                    log_sent = upto;
                }
            }
        }
        if want_pause != paused || want_threads != threads || want_duty != gpu_duty {
            let mut doc = json!({"pause": want_pause, "reason": "protection"});
            if let Some(t) = want_threads {
                doc["threads"] = json!(t);
            }
            if let Some(d) = want_duty {
                doc["gpu_duty"] = json!(d);
            }
            gpu_duty = want_duty;
            control.write(doc)?;
            if want_pause != paused {
                set_phase(&ctx.table, aid, if want_pause { "paused" } else { "running" });
            }
            paused = want_pause;
            threads = want_threads;
        }
        if let Some(c) = ck.as_mut() {
            uploads.step(ctx, aid, c, false, ws);
        }
        if stopping.is_none() {
            let timed_out = hard_deadline.is_some_and(|d| Instant::now() > d);
            if let Some(s) = stop.or(if timed_out { Some(Stop::Release("timeout".into())) } else { None }) {
                if ck.is_some() && matches!(s, Stop::Release(_)) {
                    // the job must leave the node (protection, a cap, a drain, its deadline): a checkpointing runner is
                    // asked to checkpoint first, with its own grace and no SIGTERM, so the next attempt resumes
                    control.write(json!({"stop": true, "checkpoint": true}))?;
                    asked_checkpoint = true;
                    stopping = Some((s, Instant::now(), ckpt_grace));
                } else {
                    control.write(json!({"stop": true}))?;
                    // POSIX also asks the container with SIGTERM; Windows has no such request (Term terminates the Job
                    // Object), so there the nudged document is the request and the kill waits for the grace period
                    #[cfg(unix)]
                    procs::signal_group(pid, procs::Sig::Term);
                    stopping = Some((s, Instant::now(), grace));
                }
            }
        }
        if let Some((_, at, g)) = &stopping {
            // its grace is over, or the agent is stopping and cannot wait for it any longer
            if at.elapsed() > Duration::from_secs_f64(*g) || stop_by.is_some_and(|d| Instant::now() >= d) {
                procs::signal_group(pid, procs::Sig::Kill);
            }
        }
        // the runner's exit and a control change act at once; usage, logs, phase and deadlines are sampled
        tokio::select! {
            _ = child.wait() => {}
            _ = wake.notified() => {}
            _ = tokio::time::sleep(Duration::from_millis(500)) => {}
        }
    };
    let oom = crate::sys::oom(pid);
    procs::signal_group(pid, procs::Sig::Kill);                     // nothing outlives its attempt
    #[cfg(unix)]
    if let Some(r) = record.take() {
        r.remove();                                                 // its processes are gone: nothing to reap
    }
    let stop_by = ctx.table.lock().unwrap().get(&aid).and_then(|j| j.stop_by);
    // the runner is gone: the last checkpoint it wrote (always taken when it answers the request) is uploaded before
    // the attempt ends, so the job's next attempt finds it; a finished job needs none
    if let Some(c) = ck.as_mut() {
        if status.code() == Some(0) && ws.join("result.json").exists() {
            uploads.abort();
        } else {
            uploads.step(ctx, aid, c, asked_checkpoint, ws);
            if uploads.busy() {
                set_phase(&ctx.table, aid, "checkpointing");
                match stop_by {
                    // the agent is stopping: the upload gets what is left of its stop budget
                    Some(d) => {
                        let until = tokio::time::Instant::from_std(d + crate::agent::STOP_REPORT);
                        if tokio::time::timeout_at(until, uploads.finish(ctx, aid, c, ws)).await.is_err() {
                            warn!(attempt = aid, "the agent is stopping: the last checkpoint's upload was cut short");
                            uploads.abort();
                        }
                    }
                    None => uploads.finish(ctx, aid, c, ws).await,
                }
            }
        }
        c.clean();
    }
    if let Some(r) = &ctx.registry {
        r.unregister(pid);
    }
    crate::sys::release(pid);
    drop(proxy);
    let mut used_images = vec![];
    if let Some(b) = &broker {
        *ran_images.lock().unwrap() = b.ran_images();
        used_images = b.used_images();
    }
    drop(broker);                                              // stops serving and removes this attempt's containers
    if let Some(l) = hs_lease.take() {
        l.release();                                           // the helper kills every process of the slot and cleans it
        if let Some(j) = ctx.table.lock().unwrap().get_mut(&aid) {
            j.host_session = None;
        }
    }
    if let (Some((rt, gpu)), false) = (image_rt, used_images.is_empty()) {
        // the module's images on this node, removed when it is deleted here (cleanup.rs)
        let (l, m) = (Layout::new(ctx.layout.home.clone()), module.to_string());
        let _ = tokio::task::spawn_blocking(move || for (image, platform) in used_images {
            crate::cleanup::record_image(&l, &m, &image, &platform, gpu, || rt.image_size(&image));
        }).await;
    }
    drop(connectors);                                          // closes them and tells each service the attempt ended
    if let Some(e) = escaped {
        return Ok(Outcome::Failed { reason: "sandbox_escape".into(), exit_code: status.code(), fault: Some("job".into()), failure: None,
                                    stderr_tail: format!("{e}\n{}", tail(&ws.join(".runner.log"), 2000)) });
    }
    if let Some((s, _, _)) = stopping {
        if s == Stop::Release("timeout".into()) {
            return Ok(Outcome::Failed { reason: "timeout".into(), exit_code: status.code(), stderr_tail: tail(&ws.join(".runner.log"), 2000),
                                        fault: None, failure: None });
        }
        return Ok(Outcome::Stopped(s));
    }
    let code = status.code();
    if code == Some(0) {
        if let Ok(b) = std::fs::read(ws.join("result.json")) {
            return Ok(Outcome::Completed(serde_json::from_slice(&b).context("result.json is not JSON")?));
        }
    }
    let failure: Option<Value> = std::fs::read(ws.join("failure.json")).ok().and_then(|b| serde_json::from_slice(&b).ok());
    let fault = failure.as_ref().and_then(|f| f["fault"].as_str().map(str::to_string)).or_else(|| failure.as_ref().and(match code {
        Some(2) => Some("job".into()),
        Some(3) => Some("host".into()),
        Some(75) => Some("transient".into()),
        _ => None,
    }));
    if oom {
        return Ok(Outcome::Failed { reason: "oom".into(), exit_code: code, fault: Some("job".into()), failure: None,
                                    stderr_tail: format!("over its memory limit\n{}", tail(&ws.join(".runner.log"), 2000)) });
    }
    let reason = failure.as_ref().and_then(|f| f["reason"].as_str()).filter(|r| FAILURE_REASONS.contains(r))
        .map(str::to_string).unwrap_or_else(|| "exit_nonzero".into());
    let detail = failure.as_ref().map(|f| format!("{}: {}\n", f["reason"], f["detail"])).unwrap_or_default();
    let failure = failure.as_ref().map(declared_failure);
    Ok(Outcome::Failed { reason, exit_code: code, stderr_tail: detail + &tail(&ws.join(".runner.log"), 2000), fault, failure })
}

/// The runner's failure.json as the coordinator gets it: `reason` and `detail` (at most 4 KiB, runner protocol) as
/// written, and `retryable` only when it is a boolean.
fn declared_failure(f: &Value) -> Value {
    let detail: String = match &f["detail"] {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        v => v.to_string(),
    };
    let mut cut = detail.len().min(4096);
    while !detail.is_char_boundary(cut) {
        cut -= 1;
    }
    let mut out = json!({"reason": f["reason"].as_str().unwrap_or_default(), "detail": &detail[..cut]});
    if let Some(r) = f["retryable"].as_bool() {
        out["retryable"] = json!(r);
    }
    out
}

/// Upload artifacts named by the result (`files[].local`, relative to the work directory, and each file's
/// `thumbnail.local`) through the coordinator's resumable upload, and replace each `local` with its `digest` and `size`.
async fn upload_artifacts(ctx: &Ctx, ws: &Path, result: &mut Value) -> Result<()> {
    let Some(arts) = result["artifacts"].as_array_mut() else { return Ok(()) };
    for a in arts.iter_mut() {
        for f in a["files"].as_array_mut().into_iter().flatten() {
            upload_local(ctx, ws, f).await?;
            if f["thumbnail"].is_object() {
                upload_local(ctx, ws, &mut f["thumbnail"]).await?;
            }
        }
    }
    Ok(())
}

async fn upload_local(ctx: &Ctx, ws: &Path, f: &mut Value) -> Result<()> {
    let Some(local) = f["local"].as_str().map(str::to_string) else { return Ok(()) };
    oarbank_core::portable::check_portable_path(&local, true).map_err(|e| anyhow::anyhow!("artifact {local:?}: {}", e.0))?;
    let p: PathBuf = ws.join(&local);
    let meta = std::fs::symlink_metadata(&p).with_context(|| format!("artifact {local} missing"))?;
    if !meta.is_file() {
        bail!("artifact {local} is not a regular file");
    }
    let digest = crate::fsutil::sha256_file(&p)?;
    ctx.api.upload(&digest, &p, meta.len()).await?;
    let o = f.as_object_mut().unwrap();
    o.remove("local");
    o.insert("digest".into(), json!(digest));
    o.insert("size".into(), json!(meta.len()));
    Ok(())
}

/// A line in the attempt's log (the coordinator gets it with the runner's output).
fn note(ws: &Path, line: &str) {
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().append(true).open(ws.join(".runner.log")) {
        let _ = writeln!(f, "[agent] {line}");
    }
}

/// A job's checkpoint uploads: one at a time, and the newest waiting one replaces an older one that waits.
#[derive(Default)]
struct Uploads {
    running: Option<tokio::task::JoinHandle<Result<Value>>>,
    queued: Option<crate::checkpoints::Taken>,
}

impl Uploads {
    /// Take the runner's newest checkpoint, if it announced one, and keep an upload going.
    fn step(&mut self, ctx: &Ctx, aid: i64, ck: &mut crate::checkpoints::Checkpointer, requested: bool, ws: &Path) {
        use futures_util::FutureExt;
        if let Some(ev) = ck.latest_event() {
            match ck.take(&ev, requested) {
                Ok(Some(t)) => {
                    if let Some(old) = self.queued.replace(t) {
                        let _ = std::fs::remove_dir_all(old.dir);
                    }
                }
                Ok(None) => note(ws, "checkpoint skipped: sooner than the stage's min_interval_s after the last upload"),
                Err(e) => note(ws, &format!("checkpoint refused: {e:#}")),
            }
        }
        if let Some(done) = self.running.as_mut().and_then(|h| h.now_or_never()) {
            self.running = None;
            report_upload(aid, ws, done);
        }
        if self.running.is_none() {
            if let Some(t) = self.queued.take() {
                ck.uploaded();
                let (api, layout) = (ctx.api.clone(), Layout::new(ctx.layout.home.clone()));
                self.running = Some(tokio::spawn(async move { crate::checkpoints::upload(&api, &layout, aid, &t).await }));
            }
        }
    }

    fn busy(&self) -> bool {
        self.running.is_some() || self.queued.is_some()
    }

    /// Wait for the running upload, then upload what waits.
    async fn finish(&mut self, ctx: &Ctx, aid: i64, ck: &mut crate::checkpoints::Checkpointer, ws: &Path) {
        while self.busy() {
            if let Some(h) = self.running.take() {
                report_upload(aid, ws, h.await);
            }
            self.step(ctx, aid, ck, true, ws);
        }
    }

    fn abort(&mut self) {
        if let Some(h) = self.running.take() {
            h.abort();
        }
        self.queued = None;
    }
}

fn report_upload(aid: i64, ws: &Path, done: std::result::Result<Result<Value>, tokio::task::JoinError>) {
    match done {
        Ok(Ok(r)) => info!(attempt = aid, digest = r["digest"].as_str().unwrap_or(""), recorded = r["recorded"].as_bool(), "checkpoint uploaded"),
        Ok(Err(e)) => {
            warn!(attempt = aid, error = %e, "checkpoint upload failed");
            note(ws, &format!("checkpoint upload failed: {e:#}"));
        }
        Err(e) => warn!(attempt = aid, error = %e, "checkpoint upload task"),
    }
}

/// Report how the attempt ended and log it with how long it ran (from the grant, staging included).
/// `images`: the container set images the attempt ran (`[{set, image}]`), which the coordinator audits.
async fn report(ctx: &Ctx, aid: i64, ws: &Path, o: Outcome, ran: Duration, images: Vec<Value>, secrets: &[(String, Value)]) {
    let ran_s = (ran.as_secs_f64() * 10.0).round() / 10.0;
    match o {
        Outcome::Completed(mut result) => {
            // an upload the site holds may take a while: the attempt stays leased while it waits (docs/design/sites.md)
            set_phase(&ctx.table, aid, "uploading");
            if let Err(e) = upload_artifacts(ctx, ws, &mut result).await {
                warn!(attempt = aid, error = %e, "artifact upload failed");
                let _ = ctx.api.post(&format!("/v1/attempts/{aid}/fail"),
                                     &json!({"reason": "exit_nonzero", "stderr_tail": format!("artifacts: {e:#}")})).await;
                return;
            }
            let mut body = json!({"idempotency_key": format!("att-{aid}-complete"), "result": result});
            if !images.is_empty() {
                body["images"] = json!(images);
            }
            crate::outbox::send(&ctx.api, &ctx.layout, &format!("/v1/attempts/{aid}/complete"), &body).await;
            info!(attempt = aid, ran_s, "completed");
        }
        Outcome::Failed { reason, exit_code, stderr_tail, fault, failure } => {
            let stderr_tail = redact(&stderr_tail, secrets);
            let mut body = json!({"reason": reason, "exit_code": exit_code, "stderr_tail": stderr_tail.chars().rev().take(2000)
                .collect::<String>().chars().rev().collect::<String>(), "fault": fault});
            if let Some(mut f) = failure {
                // the runner's detail is kept on the job: never a secret's value (as for the stderr tail)
                if let Some(d) = f["detail"].as_str() {
                    f["detail"] = json!(redact(d, secrets));
                }
                if let Some(r) = f["retryable"].as_bool() {
                    body["retryable"] = json!(r);
                }
                body["failure"] = f;
            }
            if !images.is_empty() {
                body["images"] = json!(images);
            }
            crate::outbox::send(&ctx.api, &ctx.layout, &format!("/v1/attempts/{aid}/fail"), &body).await;
            info!(attempt = aid, %reason, ran_s, "failed");
        }
        Outcome::Stopped(Stop::Revoke) => info!(attempt = aid, ran_s, "revoked"),
        Outcome::Stopped(Stop::Cancel) => {
            let _ = ctx.api.post(&format!("/v1/attempts/{aid}/release"), &json!({"reason": "user_cancel"})).await;
            info!(attempt = aid, reason = "user_cancel", ran_s, "cancelled");
        }
        Outcome::Stopped(Stop::Release(reason)) => {
            let _ = ctx.api.post(&format!("/v1/attempts/{aid}/release"), &json!({"reason": reason})).await;
            info!(attempt = aid, %reason, ran_s, "released");
        }
    }
}

/// The heartbeat's `attempts` list.
pub fn attempts(t: &Table) -> Value {
    json!(t.lock().unwrap().values().map(|j| json!({"attempt_id": j.attempt_id, "phase": j.phase, "cpu_s": j.usage.cpu_s,
        "log_bytes": j.log_bytes, "rss_gb": j.usage.footprint_gb})).collect::<Vec<_>>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_runners_declared_failure_keeps_its_reason_detail_and_a_boolean_retryable() {
        let f = declared_failure(&json!({"reason": "mod/config", "detail": "bad key", "fault": "job", "retryable": false}));
        assert_eq!(f, json!({"reason": "mod/config", "detail": "bad key", "retryable": false}));
        let f = declared_failure(&json!({"reason": "mod/x", "retryable": "no"}));          // not a boolean: not declared
        assert_eq!(f, json!({"reason": "mod/x", "detail": ""}));
        let long = "é".repeat(3000);                                                          // 6000 bytes, cut on a char
        let f = declared_failure(&json!({"reason": "mod/x", "detail": long}));
        assert_eq!(f["detail"].as_str().unwrap().len(), 4096);
    }

    /// A directory that will not go when the attempt ends (its files are still the session account's) goes once it can.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_ended_attempts_work_directory_is_removed_once_it_can_be() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return; // root is refused nothing here
        }
        let (_home, home) = scratch("retry");
        let (ws, held) = (home.join("work/9"), home.join("work/9/src"));
        std::fs::create_dir_all(&held).unwrap();
        std::fs::write(held.join("f"), "x").unwrap();
        std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o500)).unwrap();
        const SOON: &[Duration] = &[Duration::from_millis(20)];
        let t = tokio::spawn(remove_workdir(ws.clone(), SOON));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(held.join("f").exists() && !t.is_finished(), "refused, and still trying");
        std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o700)).unwrap();
        tokio::time::timeout(Duration::from_secs(10), t).await.unwrap().unwrap();
        assert!(!ws.exists());
    }

    #[test]
    fn work_directories_left_by_an_earlier_run_are_removed_at_start() {
        let (_home, home) = scratch("clear");
        let layout = Layout::new(home.clone());
        std::fs::create_dir_all(layout.work().join("17/.grants")).unwrap();
        std::fs::write(layout.work().join("17/.grants/secrets.json"), "{}").unwrap();
        clear_workdirs(&layout);
        assert!(layout.work().exists() && std::fs::read_dir(layout.work()).unwrap().next().is_none());
    }

    #[test]
    fn delivered_secret_values_are_redacted_from_what_the_agent_sends() {
        let grant = json!({"secrets": {"api_key": "sk-live-0123456789", "pin": "1234", "long": "sk-live-0123456789-extra"},
                           "spec": {}});
        let s = secrets_of(&grant);
        assert_eq!(s.len(), 3);
        let text = "calling with sk-live-0123456789-extra and sk-live-0123456789; pin 1234";
        assert_eq!(redact(text, &s), "calling with [secret:long] and [secret:api_key]; pin 1234");
        assert!(secrets_of(&json!({"spec": {}})).is_empty(), "a grant for another stage carries none");
        let (_dir, dir) = scratch("secrets-file");
        assert!(secrets_file(&dir, &[]).unwrap().is_none());
        let f = secrets_file(&dir, &s).unwrap().unwrap();
        let doc: Value = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
        assert_eq!(doc, json!({"api_key": "sk-live-0123456789", "pin": "1234", "long": "sk-live-0123456789-extra"}));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    /// A campaign's overrides of the module's settings reach its runners, key by key; the rest stay the node's.
    #[test]
    fn a_grants_settings_override_the_modules_key_by_key() {
        let module = json!({"region": "eu", "batch": 8, "token": "t"});
        assert_eq!(runner_settings(&module, &json!({"settings": {"batch": 32, "extra": true}})),
                   json!({"region": "eu", "batch": 32, "token": "t", "extra": true}));
        assert_eq!(runner_settings(&module, &json!({"spec": {}})), module);
        assert_eq!(runner_settings(&Value::Null, &json!({"settings": {"batch": 2}})), json!({"batch": 2}));
        assert_eq!(runner_settings(&Value::Null, &json!({"settings": "x"})), json!({}));
    }

    /// (what removes the scratch directory when dropped, its path)
    fn scratch(name: &str) -> (tempfile::TempDir, PathBuf) {
        let d = crate::scratch(&format!("control-{name}"));
        let p = d.path().to_path_buf();
        (d, p)
    }

    fn seq_of(doc: &str) -> Option<i64> {
        serde_json::from_str::<Value>(doc).ok().and_then(|d| d["seq"].as_i64())
    }

    fn entry() -> Value {
        json!({"name": "depot", "stages": [{"name": "eval"}, {"name": "fetch", "bootstrap": true}],
               "sandbox": {"contract": 1, "net": {"mode": "egress-allowlist", "allow": ["tools.example.org"]},
                           "tools": [{"id": "java17", "trust": "code-exec", "paths": ["/opt/jdk"]}], "devices": {"gpu": "compute"},
                           "exec_writable": true, "containers": [{"image": "docker.io/x/y@sha256:00", "platform": "linux/amd64"}]}})
    }

    /// A stage is a bootstrap stage only when the release says so, whatever the grant names.
    #[test]
    fn bootstrap_comes_from_the_release_entry() {
        let e = entry();
        assert!(is_bootstrap(&e, Some("fetch")));
        assert!(!is_bootstrap(&e, Some("eval")) && !is_bootstrap(&e, None) && !is_bootstrap(&e, Some("other")));
        assert!(!is_bootstrap(&json!({"stages": [{"name": "fetch", "bootstrap": "yes"}]}), Some("fetch")));
    }

    /// A bootstrap job keeps the egress allowlist and loses every other grant (spec/sandbox.md, "Bootstrap jobs").
    #[test]
    fn a_bootstrap_job_gets_the_allowlist_and_nothing_else() {
        let b = bootstrap_entry(&entry());
        assert_eq!(b["sandbox"], json!({"contract": 1, "net": {"mode": "egress-allowlist", "allow": ["tools.example.org"]},
                                        "tools": [], "devices": {"gpu": "none"}, "exec_writable": false, "containers": []}));
        assert_eq!(b["stages"], entry()["stages"]);
        let mut any = entry();
        any["sandbox"]["net"] = json!({"mode": "egress-any", "allow": []});
        assert_eq!(bootstrap_entry(&any)["sandbox"]["net"], json!({"mode": "none", "allow": []}));
    }

    /// The agent and the SDK's runner-failure schema agree on the end reasons a runner may give.
    #[test]
    fn failure_reasons_match_the_sdk_schema() {
        let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../vendor/oarbank-sdk/schemas/runner-failure-1.schema.json");
        let schema: Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
        let sdk: Vec<&str> = schema["properties"]["reason"]["anyOf"].as_array().unwrap().iter()
            .find_map(|a| a["enum"].as_array()).unwrap().iter().map(|r| r.as_str().unwrap()).collect();
        assert_eq!(sdk, FAILURE_REASONS);
    }

    /// The runner's nudge handler reads control.json: it must already be the new document.
    #[cfg(unix)]
    #[test]
    fn the_nudge_follows_the_replaced_document() {
        let (_ws, ws) = scratch("unix");
        let mut control = ControlFile::create(&ws).unwrap();
        assert_eq!(seq_of(&std::fs::read_to_string(ws.join("control.json")).unwrap()), Some(0));
        let mut cmd = std::process::Command::new("python3");
        cmd.args(["-I", "-c", "import pathlib, signal, sys, time\n\
            d = pathlib.Path(sys.argv[1])\n\
            signal.signal(signal.SIGUSR1, lambda *_: (d / 'seen').write_text((d / 'control.json').read_text()))\n\
            (d / 'ready').write_text('1')\n\
            while True: time.sleep(0.05)\n"]).arg(&ws);
        control.prepare(&mut cmd);
        let mut child = crate::sys::spawn_contained(&mut cmd, false).unwrap();
        control.started(child.id() as i32);
        let wait = |f: &str| (0..600).find_map(|_| std::fs::read_to_string(ws.join(f)).ok().filter(|s| !s.is_empty())
            .or_else(|| { std::thread::sleep(Duration::from_millis(50)); None }));
        assert!(wait("ready").is_some());
        control.write(json!({"pause": true})).unwrap();
        let seen: Value = serde_json::from_str(&wait("seen").expect("the runner was nudged")).unwrap();
        assert_eq!((seen["seq"].as_i64(), seen["pause"].as_bool()), (Some(1), Some(true)));
        procs::signal_group(child.id() as i32, procs::Sig::Kill);
        let _ = child.wait();
    }

    /// A waiter woken by the control event reads control.json: it must already be the new document.
    #[cfg(windows)]
    #[test]
    fn the_nudge_follows_the_replaced_document() {
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        use windows_sys::Win32::System::Threading::WaitForSingleObject;
        let (_ws, ws) = scratch("windows");
        let mut control = ControlFile::create(&ws).unwrap();
        assert_eq!(seq_of(&std::fs::read_to_string(ws.join("control.json")).unwrap()), Some(0));
        let mut cmd = std::process::Command::new("cmd.exe");
        control.prepare(&mut cmd);
        let event: usize = cmd.get_envs().find(|(k, _)| *k == crate::sys::CONTROL_EVENT_ENV).and_then(|(_, v)| v)
            .and_then(|v| v.to_str()?.parse().ok()).expect("OARBANK_CONTROL_EVENT is set");
        let path = ws.join("control.json");
        let waiter = std::thread::spawn(move || {
            (unsafe { WaitForSingleObject(event as _, 10_000) } == WAIT_OBJECT_0).then(|| std::fs::read_to_string(path).unwrap())
        });
        std::thread::sleep(Duration::from_millis(100));
        control.write(json!({"pause": true})).unwrap();
        let seen: Value = serde_json::from_str(&waiter.join().unwrap().expect("the event was set")).unwrap();
        assert_eq!((seen["seq"].as_i64(), seen["pause"].as_bool()), (Some(1), Some(true)));
    }
}
