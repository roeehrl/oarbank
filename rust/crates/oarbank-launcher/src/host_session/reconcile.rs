//! `oarbank-launcher host-session-reconcile --once` (docs/design/host-session-pools.md, D72): root applies the pools
//! the owner declared in the signed node statement. The agent (`_oarbank`) only copies the statement and its signature
//! to `<agent home>/host-sessions/request.json` (`{format: 1, statement, signature}`); launchd runs this job
//! (`dev.codonic.oarbank.agent.pools`, `WatchPaths` on that file, and at load) as root.
//!
//! The job trusts nothing in the request: it verifies the signature against the owner keys pinned in the update
//! runner's root-owned trust (`/Library/Application Support/Oarbank/update/trust.json`, D57), checks the statement's
//! type, node and fleet, and refuses a seq below the last it applied (its own root-owned journal, `declared.json`
//! beside the registry). Then it reconciles the registry to `host_session_pools` with the account code of
//! `host-session-pool` (pool.rs): missing pools made, grown, shrunk (highest-numbered slots first), undeclared
//! `declared` pools removed; an administrator's `local` pools are never touched, except that a declared pool of the same
//! name and exactly the same number of slots adopts one (it becomes `declared`, no account changes). `host_session_release`
//! asks the helper to clean a pool's quarantined slots now, once per rising number. Every run writes `result.json`
//! (0644) beside the registry, which the agent reports.
//!
//! Bounds root enforces whatever the statement says: at most 8 slots per pool and 4 declared pools, pool names by
//! `valid_pool_name`, `home_max_gb` above 0 and at most the volume's free space.

use super::pool::{self, Plan};
use super::{valid_pool_name, Origin, Paths, Pool, Registry, Slot, HOME_MAX_GB};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const USAGE: &str = "usage: oarbank-launcher host-session-reconcile --once [--agent-home P] [--state P] [--update-state P] [--dry-run]";
/// The job's launchd label.
pub const JOB: &str = "dev.codonic.oarbank.agent.pools";
pub const MAX_SLOTS: usize = 8;
pub const MAX_POOLS: usize = 4;
/// The statement type (the agent's folders.rs reads the same).
pub const STATEMENT_TYPE: &str = "oarbank.node/v1";
/// The request, under the agent's home.
pub const REQUEST: &str = "host-sessions/request.json";
/// The journal and the result, beside the registry.
pub const JOURNAL: &str = "declared.json";
pub const RESULT: &str = "result.json";

/// Whole-statement refusals (`result.json`'s `error` is `"<CODE>: <message>"`).
pub const UNSIGNED: &str = "HOST_SESSION_POOLS_UNSIGNED";
pub const FORBIDDEN: &str = "HOST_SESSION_POOLS_FORBIDDEN";
pub const BAD_REQUEST: &str = "HOST_SESSION_POOLS_BAD_REQUEST";
pub const BAD_SIGNATURE: &str = "HOST_SESSION_POOLS_BAD_SIGNATURE";
pub const WRONG_NODE: &str = "HOST_SESSION_POOLS_WRONG_NODE";
pub const WRONG_FLEET: &str = "HOST_SESSION_POOLS_WRONG_FLEET";
pub const REPLAY: &str = "HOST_SESSION_POOLS_REPLAY";
pub const BOUNDS: &str = "HOST_SESSION_POOLS_BOUNDS";
/// One pool's failures (its `pools.<name>.error`).
pub const POOL_INVALID: &str = "HOST_SESSION_POOL_INVALID";
pub const POOL_LOCAL: &str = "HOST_SESSION_POOL_LOCAL";
pub const POOL_FAILED: &str = "HOST_SESSION_POOL_FAILED";

fn flag(opts: &[String], name: &str) -> Option<String> {
    opts.iter().position(|o| o == name).and_then(|i| opts.get(i + 1)).cloned()
}

fn has(opts: &[String], name: &str) -> bool {
    opts.iter().any(|o| o == name)
}

/// Where the job reads and writes. Test mode (`OARBANK_HOST_SESSION_TEST_DIR=D`, refused to root): the registry,
/// journal and result in D (as the test helper's), the agent home D/agent, the trust D/update/trust.json and the managed
/// policy D/policy.json (JSON); every one also by flag.
#[derive(Debug, Clone)]
pub struct Where {
    pub agent_home: PathBuf,
    pub registry: PathBuf,
    pub journal: PathBuf,
    pub result: PathBuf,
    pub trust: PathBuf,
    /// The managed policy as JSON (test mode); None: the managed preferences of `dev.codonic.oarbank.agent`.
    pub policy: Option<PathBuf>,
    pub socket: PathBuf,
    pub test: bool,
}

impl Where {
    pub fn from_args(opts: &[String]) -> Where {
        let paths = Paths::from_env();
        let test_dir = std::env::var_os(super::TEST_DIR_ENV).map(PathBuf::from);
        let state = flag(opts, "--state").map(PathBuf::from)
            .unwrap_or_else(|| paths.registry.parent().map(Path::to_path_buf).unwrap_or_default());
        let agent_home = flag(opts, "--agent-home").map(PathBuf::from).unwrap_or_else(|| match &test_dir {
            Some(d) => d.join("agent"),
            None => crate::update::default_agent_home(),
        });
        let update = flag(opts, "--update-state").map(PathBuf::from).unwrap_or_else(|| match &test_dir {
            Some(d) => d.join("update"),
            None => crate::update::default_state(),
        });
        Where { agent_home, registry: state.join("pools.json"), journal: state.join(JOURNAL), result: state.join(RESULT),
                trust: update.join("trust.json"), policy: test_dir.as_ref().map(|d| d.join("policy.json")), socket: paths.socket,
                test: paths.test }
    }

    pub fn request(&self) -> PathBuf {
        self.agent_home.join(REQUEST)
    }
}

/// A pool as the statement declares it, its bounds checked.
#[derive(Debug, Clone, PartialEq)]
pub struct Want {
    pub slots: usize,
    pub modules: Vec<String>,
    pub home_max_gb: f64,
}

fn valid_module(m: &str) -> bool {
    let b = m.as_bytes();
    !b.is_empty() && b.len() <= 200 && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(c))
}

/// One declared pool's entry: its bounds, or why it is refused.
fn parse_want(name: &str, v: &Value) -> Result<Want, String> {
    let bad = |m: String| Err(format!("{POOL_INVALID}: {m}"));
    if !valid_pool_name(name) {
        return bad(format!("{name:?} is not a pool name (^[a-z][a-z0-9-]{{0,31}}$)"));
    }
    let Some(o) = v.as_object() else { return bad("a pool is {slots, modules, home_max_gb}".into()) };
    let slots = match o.get("slots").and_then(Value::as_u64) {
        Some(n) if (1..=MAX_SLOTS as u64).contains(&n) => n as usize,
        _ => return bad(format!("slots must be a whole number from 1 to {MAX_SLOTS}, not {}", o.get("slots").unwrap_or(&Value::Null))),
    };
    let modules = match o.get("modules") {
        None | Some(Value::Null) => vec![],
        Some(Value::Array(a)) if a.len() <= 64 => {
            let mut out: Vec<String> = vec![];
            for m in a {
                match m.as_str().filter(|m| valid_module(m)) {
                    Some(m) if !out.iter().any(|x| x == m) => out.push(m.to_string()),
                    Some(_) => {}
                    None => return bad(format!("{m} is not a module name")),
                }
            }
            out
        }
        Some(m) => return bad(format!("modules must be a list of at most 64 module names or null, not {m}")),
    };
    let home_max_gb = match o.get("home_max_gb") {
        None | Some(Value::Null) => HOME_MAX_GB,
        Some(g) => match g.as_f64() {
            Some(g) if g.is_finite() && g > 0.0 && g <= 1_000_000.0 => g,
            _ => return bad(format!("home_max_gb must be a number of GB above 0, not {g}")),
        },
    };
    Ok(Want { slots, modules, home_max_gb })
}

/// `host_session_pools`: each pool's entry checked (a refused one is left as it is on the node), or the whole set
/// refused (not an object, or more than 4 pools: `HOST_SESSION_POOLS_BOUNDS`).
pub fn parse_wants(v: &Value) -> Result<BTreeMap<String, Result<Want, String>>, String> {
    let Some(o) = v.as_object() else { return Err("host_session_pools must be an object".into()) };
    if o.len() > MAX_POOLS {
        return Err(format!("{} pools declared, at most {MAX_POOLS} per node", o.len()));
    }
    Ok(o.iter().map(|(k, v)| (k.clone(), parse_want(k, v))).collect())
}

/// One step of the plan.
#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    Create { pool: String, want: Want },
    Grow { pool: String, from: usize, to: usize },
    Shrink { pool: String, from: usize, to: usize },
    /// A declared pool's modules or home bound, in place.
    Update { pool: String, modules: Vec<String>, home_max_gb: f64 },
    /// An administrator's pool of the declared size becomes declared (no account changes).
    Adopt { pool: String, modules: Vec<String>, home_max_gb: f64 },
    Remove { pool: String },
}

impl Step {
    pub fn pool(&self) -> &str {
        match self {
            Step::Create { pool, .. } | Step::Grow { pool, .. } | Step::Shrink { pool, .. } | Step::Update { pool, .. }
            | Step::Adopt { pool, .. } | Step::Remove { pool } => pool,
        }
    }

    /// Removals and shrinks first (they free nothing the others need, but a failed create must not hold them up).
    fn order(&self) -> u8 {
        match self {
            Step::Remove { .. } => 0,
            Step::Shrink { .. } => 1,
            Step::Adopt { .. } | Step::Update { .. } => 2,
            Step::Create { .. } | Step::Grow { .. } => 3,
        }
    }
}

impl std::fmt::Display for Step {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mods = |m: &[String]| if m.is_empty() { "any assigned module".to_string() } else { m.join(", ") };
        match self {
            Step::Create { pool, want } => write!(f, "create pool {pool}: {} slots ({}), modules {}, home at most {} GB", want.slots,
                                                  (1..=want.slots).map(|i| pool::slot_name(pool, i)).collect::<Vec<_>>().join(", "),
                                                  mods(&want.modules), want.home_max_gb),
            Step::Grow { pool, from, to } => write!(f, "grow pool {pool} from {from} to {to} slots"),
            Step::Shrink { pool, from, to } => write!(f, "shrink pool {pool} from {from} to {to} slots (its highest-numbered slots drained and deleted)"),
            Step::Update { pool, modules, home_max_gb } => write!(f, "update pool {pool}: modules {}, home at most {home_max_gb} GB", mods(modules)),
            Step::Adopt { pool, modules, home_max_gb } => write!(f, "adopt pool {pool} (made on this node, the declared size): origin declared, \
                                                                     modules {}, home at most {home_max_gb} GB", mods(modules)),
            Step::Remove { pool } => write!(f, "remove pool {pool} (no longer declared): its slots drained, its accounts deleted"),
        }
    }
}

/// The plan: its steps, and the pools refused (pool -> "CODE: why").
#[derive(Debug, Default, PartialEq)]
pub struct Planned {
    pub steps: Vec<Step>,
    pub errors: BTreeMap<String, String>,
}

/// The steps that take the registry to the declared pools. `free_gb`: the space free for the homes, which a new home
/// bound may not exceed (None: unknown, not checked).
pub fn plan(reg: Option<&Registry>, wants: &BTreeMap<String, Result<Want, String>>, free_gb: Option<f64>) -> Planned {
    let mut out = Planned::default();
    let fits = |g: f64| match free_gb {
        Some(free) if g > free => Err(format!("{POOL_INVALID}: home_max_gb {g} is more than the {:.1} GB free for the homes", free)),
        _ => Ok(()),
    };
    for (name, want) in wants {
        let w = match want {
            Ok(w) => w,
            Err(e) => {
                out.errors.insert(name.clone(), e.clone());
                continue;
            }
        };
        let existing = reg.and_then(|r| r.pool(name));
        let changed_home = existing.is_none_or(|p| p.home_max_gb != w.home_max_gb);
        if changed_home {
            if let Err(e) = fits(w.home_max_gb) {
                out.errors.insert(name.clone(), e);
                continue;
            }
        }
        match existing {
            None => out.steps.push(Step::Create { pool: name.clone(), want: w.clone() }),
            Some(p) if p.origin == Origin::Declared => {
                let n = p.slots.len();
                if w.slots > n {
                    out.steps.push(Step::Grow { pool: name.clone(), from: n, to: w.slots });
                } else if w.slots < n {
                    out.steps.push(Step::Shrink { pool: name.clone(), from: n, to: w.slots });
                }
                if p.modules != w.modules || p.home_max_gb != w.home_max_gb {
                    out.steps.push(Step::Update { pool: name.clone(), modules: w.modules.clone(), home_max_gb: w.home_max_gb });
                }
            }
            Some(p) if p.slots.len() == w.slots => {
                out.steps.push(Step::Adopt { pool: name.clone(), modules: w.modules.clone(), home_max_gb: w.home_max_gb });
            }
            Some(p) => {
                out.errors.insert(name.clone(), format!("{POOL_LOCAL}: pool {name} was made on this node (origin local) with {} slots; \
                    declare it with exactly {} slots to adopt it, then resize it, or remove it on the node first", p.slots.len(), p.slots.len()));
            }
        }
    }
    for p in reg.map(|r| r.pools.as_slice()).unwrap_or_default() {
        if p.origin == Origin::Declared && !wants.contains_key(&p.name) {
            out.steps.push(Step::Remove { pool: p.name.clone() });
        }
    }
    out.steps.sort_by_key(Step::order);
    out
}

/// What applying a plan does to the machine: macOS accounts as root, the test mode's stand-ins, or a test's record.
pub trait Ops {
    /// A registry for the first pool: the agent's account and home.
    fn new_registry(&self) -> Result<Registry>;
    /// The uids and gids in use on the machine.
    fn used_ids(&self) -> Result<Vec<u32>>;
    /// Make slot `i` of `pool` (uid and gid `id`): its account, group and home.
    fn make_slot(&mut self, pool: &str, i: usize, id: u32) -> Result<Slot>;
    /// Delete a slot: its processes killed, its account, group and home deleted.
    fn delete_slot(&mut self, slot: &Slot) -> Result<()>;
    fn save(&mut self, reg: &Registry) -> Result<()>;
    /// Stop the helper before the registry changes (its leases end; its next start cleans every slot).
    fn stop_helper(&mut self);
    /// Start the helper on the new registry, or remove its job when no pool is left.
    fn start_helper(&mut self, pools: usize) -> Result<()>;
    /// Ask the helper to clean a pool's quarantined slots now: its answer.
    fn retry_quarantine(&mut self, pool: &str) -> Result<Value, String>;
    /// GB free for the slots' homes (None: unknown).
    fn free_gb(&self) -> Option<f64>;
}

/// The slot's number in `obhs-<pool>-<n>`.
fn slot_number(pool: &str, s: &Slot) -> usize {
    s.name.strip_prefix(&format!("obhs-{pool}-")).and_then(|n| n.parse().ok()).unwrap_or(0)
}

/// Apply the plan's steps, pool by pool: (pool -> error) for those that failed. The registry is saved after every
/// account change, so a failure leaves it describing exactly the accounts that exist.
pub fn execute(reg: &mut Option<Registry>, planned: &Planned, ops: &mut dyn Ops) -> BTreeMap<String, String> {
    let mut errors = BTreeMap::new();
    if planned.steps.is_empty() {
        return errors;
    }
    ops.stop_helper();
    let mut used: Option<Vec<u32>> = None;
    for step in &planned.steps {
        let name = step.pool().to_string();
        if errors.contains_key(&name) {
            continue;
        }
        if let Err(e) = apply_step(reg, step, ops, &mut used) {
            errors.insert(name, format!("{POOL_FAILED}: {e:#}"));
        }
    }
    let pools = reg.as_ref().map(|r| r.pools.len()).unwrap_or(0);
    if let Err(e) = ops.start_helper(pools) {
        // the registry is right; the helper starts at the next restart or change
        eprintln!("host-session-reconcile: the helper could not be (re)started: {e:#}");
    }
    errors
}

fn apply_step(reg: &mut Option<Registry>, step: &Step, ops: &mut dyn Ops, used: &mut Option<Vec<u32>>) -> Result<()> {
    if reg.is_none() {
        *reg = Some(ops.new_registry()?);
    }
    let r = reg.as_mut().expect("a registry");
    let ids = |r: &Registry, used: &mut Option<Vec<u32>>, ops: &mut dyn Ops, n: usize| -> Result<Vec<u32>> {
        if used.is_none() {
            *used = Some(ops.used_ids()?);
        }
        let u = used.as_mut().expect("ids");
        u.extend(r.slots().flat_map(|(_, s)| [s.uid, s.gid]));
        let got = pool::free_ids(u, n);
        u.extend(&got);
        Ok(got)
    };
    match step {
        Step::Create { pool: name, want } => {
            let got = ids(r, used, ops, want.slots)?;
            let mut made = vec![];
            let mut failed = None;
            for (i, id) in got.iter().enumerate() {
                match ops.make_slot(name, i + 1, *id) {
                    Ok(s) => made.push(s),
                    Err(e) => {
                        failed = Some(e);
                        break;
                    }
                }
            }
            if !made.is_empty() {
                r.pools.push(Pool { name: name.clone(), slots: made, home_max_gb: want.home_max_gb, modules: want.modules.clone(),
                                    origin: Origin::Declared });
                ops.save(r)?;
            }
            if let Some(e) = failed {
                return Err(e);
            }
        }
        Step::Grow { pool: name, to, .. } => {
            let p = r.pools.iter().find(|p| &p.name == name).context("the pool went")?;
            let next = p.slots.iter().map(|s| slot_number(name, s)).max().unwrap_or(0);
            let need = to - p.slots.len();
            let got = ids(r, used, ops, need)?;
            for (k, id) in got.iter().enumerate() {
                let s = ops.make_slot(name, next + k + 1, *id)?;
                r.pools.iter_mut().find(|p| &p.name == name).expect("the pool").slots.push(s);
                ops.save(r)?;
            }
        }
        Step::Shrink { pool: name, to, .. } => loop {
            let p = r.pools.iter_mut().find(|p| &p.name == name).context("the pool went")?;
            if p.slots.len() <= *to {
                break;
            }
            p.slots.sort_by_key(|s| slot_number(name, s));
            let last = p.slots.last().cloned().expect("a slot");
            ops.delete_slot(&last)?;
            p.slots.pop();
            ops.save(r)?;
        },
        Step::Update { pool: name, modules, home_max_gb } | Step::Adopt { pool: name, modules, home_max_gb } => {
            let p = r.pools.iter_mut().find(|p| &p.name == name).context("the pool went")?;
            p.modules = modules.clone();
            p.home_max_gb = *home_max_gb;
            p.origin = Origin::Declared;
            ops.save(r)?;
        }
        Step::Remove { pool: name } => {
            loop {
                let p = r.pools.iter_mut().find(|p| &p.name == name).context("the pool went")?;
                p.slots.sort_by_key(|s| slot_number(name, s));
                let Some(last) = p.slots.last().cloned() else { break };
                ops.delete_slot(&last)?;
                p.slots.pop();
                ops.save(r)?;
            }
            r.pools.retain(|p| &p.name != name);
            ops.save(r)?;
        }
    }
    Ok(())
}

/// The job's journal: per node id (a re-join brings a new one; switching back never replays an old seq), the last
/// statement seq applied, the last release number per pool, and that run's result.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct Journal {
    pub format: u32,
    #[serde(default)]
    pub nodes: BTreeMap<String, NodeJournal>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct NodeJournal {
    pub seq: i64,
    #[serde(default)]
    pub release: BTreeMap<String, i64>,
    #[serde(default)]
    pub result: Option<Value>,
}

/// One pool in the result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PoolResult {
    pub ok: bool,
    pub error: Option<String>,
    pub slots: usize,
}

/// `result.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Outcome {
    pub format: u32,
    pub seq: Option<i64>,
    pub applied_at: f64,
    pub error: Option<String>,
    pub pools: BTreeMap<String, PoolResult>,
}

impl Outcome {
    fn refused(seq: Option<i64>, now: f64, code: &str, msg: impl std::fmt::Display) -> Outcome {
        Outcome { format: 1, seq, applied_at: now, error: Some(format!("{code}: {msg}")), pools: BTreeMap::new() }
    }

    fn failed(&self) -> bool {
        self.error.is_some() || self.pools.values().any(|p| !p.ok)
    }
}

fn read_json(p: &Path) -> Option<Value> {
    serde_json::from_slice(&std::fs::read(p).ok()?).ok()
}

/// Whether the managed policy keeps pools on the machine (`host_session_pools = "local"`, at the top of the
/// `dev.codonic.oarbank.agent` domain or in its `Settings`, as the agent reads settings keys).
pub fn policy_local(w: &Where) -> bool {
    let v = match &w.policy {
        Some(p) => read_json(p),
        None => managed_preferences(),
    };
    let key = |v: &Value| v.get("host_session_pools").and_then(Value::as_str).map(|s| s.trim().eq_ignore_ascii_case("local"));
    v.and_then(|v| key(&v).or_else(|| v.get("Settings").and_then(key))).unwrap_or(false)
}

#[cfg(target_os = "macos")]
fn managed_preferences() -> Option<Value> {
    let p = "/Library/Managed Preferences/dev.codonic.oarbank.agent.plist";
    if !Path::new(p).exists() {
        return None;
    }
    let out = std::process::Command::new("/usr/bin/plutil").args(["-convert", "json", "-o", "-", p]).output().ok()?;
    out.status.success().then(|| serde_json::from_slice(&out.stdout).ok()).flatten()
}

#[cfg(not(target_os = "macos"))]
fn managed_preferences() -> Option<Value> {
    None
}

/// The owner keys root pinned (the update runner's trust): a signed trust with keys, root's and written by root only
/// (outside test mode), else why not.
fn owner_keys(w: &Where) -> Result<(Vec<String>, Option<String>), String> {
    let raw = std::fs::read(&w.trust).map_err(|e| format!("no update trust pinned ({}: {e}); declared pools need the fleet's owner \
                                                           keys pinned: {}", w.trust.display(), oarbank_core::fleet::TRUST_REMEDY))?;
    #[cfg(unix)]
    if !w.test {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(&w.trust).map_err(|e| e.to_string())?;
        if m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(format!("{} is not root's alone", w.trust.display()));
        }
    }
    let t: oarbank_core::fleet::Trust = serde_json::from_slice(&raw).map_err(|e| format!("{}: {e}", w.trust.display()))?;
    if t.mode != oarbank_core::fleet::Mode::Signed || t.owner_keys.is_empty() {
        return Err("the update trust is unsigned: a fleet without owner signing cannot declare pools; they stay managed on the node".into());
    }
    Ok((t.owner_keys, t.fleet_id))
}

/// The node's id: the agent's `agent.json`.
fn node_id(w: &Where) -> Option<String> {
    read_json(&w.agent_home.join("agent.json"))?["node_id"].as_str().map(str::to_string)
}

/// The result of a run with no request: the last one this node's journal holds, else nothing applied.
fn idle(w: &Where, journal: &Journal, now: f64) -> Outcome {
    node_id(w).and_then(|n| journal.nodes.get(&n)?.result.clone()).and_then(|r| serde_json::from_value(r).ok())
        .unwrap_or(Outcome { format: 1, seq: None, applied_at: now, error: None, pools: BTreeMap::new() })
}

/// One run: the request verified and applied (`dry`: the plan printed, nothing changed). The outcome, and the journal
/// to write (None: unchanged).
pub fn run(w: &Where, ops: &mut dyn Ops, dry: bool, now: f64) -> (Outcome, Option<Journal>) {
    let mut journal: Journal = read_json(&w.journal).and_then(|v| serde_json::from_value(v).ok()).unwrap_or_default();
    journal.format = 1;
    let req = match std::fs::read(w.request()) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (idle(w, &journal, now), None),
        Err(e) => return (Outcome::refused(None, now, BAD_REQUEST, format!("{}: {e}", w.request().display())), None),
    };
    let req: Value = match serde_json::from_slice(&req) {
        Ok(v) => v,
        Err(e) => return (Outcome::refused(None, now, BAD_REQUEST, format!("the request is not JSON: {e}")), None),
    };
    let (Some(1), Some(text)) = (req["format"].as_i64(), req["statement"].as_str()) else {
        return (Outcome::refused(None, now, BAD_REQUEST, "the request is not {format: 1, statement, signature}"), None);
    };
    let st: Value = match serde_json::from_str(text) {
        Ok(v @ Value::Object(_)) => v,
        _ => return (Outcome::refused(None, now, BAD_REQUEST, "the statement is not a JSON object"), None),
    };
    let seq = st["seq"].as_i64();
    if policy_local(w) {
        return (Outcome::refused(seq, now, FORBIDDEN, "the managed policy keeps host-session pools on this Mac (host_session_pools = local)"), None);
    }
    let (keys, fleet) = match owner_keys(w) {
        Ok(k) => k,
        Err(e) => return (Outcome::refused(seq, now, UNSIGNED, e), None),
    };
    let Some(sig) = req["signature"].as_str().filter(|s| !s.is_empty()) else {
        return (Outcome::refused(seq, now, UNSIGNED, "the statement is not signed yet (oarbank node sign)"), None);
    };
    if !oarbank_core::owner::any_key_verifies(&keys, text.as_bytes(), sig) {
        return (Outcome::refused(seq, now, BAD_SIGNATURE, "no owner key pinned in the update trust signed this statement"), None);
    }
    if st["type"].as_str() != Some(STATEMENT_TYPE) {
        return (Outcome::refused(seq, now, BAD_REQUEST, format!("a statement of type {}, not {STATEMENT_TYPE}", st["type"])), None);
    }
    let Some(node) = node_id(w) else {
        return (Outcome::refused(seq, now, WRONG_NODE, "this node has no node id yet (it has not joined)"), None);
    };
    if st["node_id"].as_str() != Some(node.as_str()) {
        return (Outcome::refused(seq, now, WRONG_NODE, format!("a statement for node {}, this is {node}", st["node_id"])), None);
    }
    if let Some(f) = &fleet {
        if st["fleet_id"].as_str() != Some(f.as_str()) {
            return (Outcome::refused(seq, now, WRONG_FLEET, format!("a statement of fleet {}, this node's is {f}", st["fleet_id"])), None);
        }
    }
    let Some(seq) = seq.filter(|s| *s >= 1) else {
        return (Outcome::refused(None, now, BAD_REQUEST, "the statement has no seq"), None);
    };
    let mut nj = journal.nodes.get(&node).cloned().unwrap_or_default();
    if seq < nj.seq {
        return (Outcome::refused(Some(seq), now, REPLAY, format!("seq {seq} is below the last applied, {}", nj.seq)), None);
    }
    // the same statement again (the agent wrote it again, a restart's RunAtLoad): nothing to do, unless a pool failed
    // last time, which this tries again (a reconcile that converged plans nothing)
    let last: Option<Outcome> = nj.result.clone().and_then(|r| serde_json::from_value(r).ok());
    if seq == nj.seq {
        if let Some(l) = last.as_ref().filter(|l| !l.failed()) {
            if dry {
                println!("statement seq {seq} is applied already: nothing to do");
            }
            return (l.clone(), None);
        }
    }
    let mut out = Outcome { format: 1, seq: Some(seq), applied_at: now, error: None, pools: BTreeMap::new() };
    // the pools, when the statement declares them (absent: managed on the node, nothing to do)
    if let Some(decl) = st.get("host_session_pools").filter(|v| !v.is_null()) {
        let wants = match parse_wants(decl) {
            Ok(w) => w,
            Err(e) => return (Outcome::refused(Some(seq), now, BOUNDS, e), None),
        };
        let mut reg = match Registry::load(&w.registry) {
            Ok(r) => Some(r),
            Err(_) if !w.registry.exists() => None,
            Err(e) => return (Outcome::refused(Some(seq), now, POOL_FAILED, format!("{e:#}")), None),
        };
        let planned = plan(reg.as_ref(), &wants, ops.free_gb());
        let errors = if dry {
            if planned.steps.is_empty() {
                println!("pools: as declared, nothing to change");
            }
            for s in &planned.steps {
                println!("{s}");
            }
            BTreeMap::new()
        } else {
            execute(&mut reg, &planned, ops)
        };
        let mut errors: BTreeMap<String, String> = planned.errors.clone().into_iter().chain(errors).collect();
        if dry {
            for (p, e) in &errors {
                println!("pool {p}: {e}");
            }
        }
        let actual = |n: &str| reg.as_ref().and_then(|r| r.pool(n)).map(|p| p.slots.len()).unwrap_or(0);
        let mut names: Vec<String> = wants.keys().cloned().collect();
        names.extend(planned.steps.iter().filter(|s| matches!(s, Step::Remove { .. })).map(|s| s.pool().to_string()));
        for n in names {
            let e = errors.remove(&n);
            out.pools.insert(n.clone(), PoolResult { ok: e.is_none(), error: e, slots: actual(&n) });
        }
    }
    // releases: once per rising number per pool
    if let Some(rel) = st.get("host_session_release").and_then(Value::as_object) {
        for (pool, n) in rel {
            let Some(n) = n.as_i64() else { continue };
            if n <= nj.release.get(pool).copied().unwrap_or(0) {
                continue;
            }
            if dry {
                println!("release pool {pool}'s quarantined slots (release {n})");
                continue;
            }
            match ops.retry_quarantine(pool) {
                Ok(v) => eprintln!("host-session-reconcile: release {pool} ({n}): {v}"),
                Err(e) => eprintln!("host-session-reconcile: release {pool} ({n}): {e}"),
            }
            nj.release.insert(pool.clone(), n);
        }
    }
    if dry {
        return (out, None);
    }
    nj.seq = seq;
    nj.result = serde_json::to_value(&out).ok();
    journal.nodes.insert(node, nj);
    (out, Some(journal))
}

/// Write a file whole: (owner-only or world-readable) from the first byte, then renamed into place.
fn write_atomic(p: &Path, body: &[u8], mode: u32) -> Result<()> {
    use std::io::Write;
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = p.with_extension("json.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, mode);
    #[cfg(not(unix))]
    let _ = mode;
    let mut f = o.open(&tmp)?;
    f.write_all(body)?;
    f.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // the umask may have taken bits create_new's mode asked for
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    }
    std::fs::rename(&tmp, p)?;
    Ok(())
}

/// The last result root's job wrote on this node (for `host-session-pool list`).
pub fn last_result() -> Option<Value> {
    read_json(&Where::from_args(&[]).result)
}

/// The macOS side, as root (`dry`: every command printed, nothing changed).
struct MacOps {
    plan: Plan,
    w: Where,
}

impl Ops for MacOps {
    fn new_registry(&self) -> Result<Registry> {
        let (uid, gid) = pool::account(pool::AGENT_ACCOUNT).with_context(|| format!("no account {}: is this a system install of the node?",
                                                                                   pool::AGENT_ACCOUNT))?;
        Ok(Registry { version: 1, agent_account: pool::AGENT_ACCOUNT.into(), agent_uid: uid, agent_gid: gid,
                      agent_home: self.w.agent_home.clone(), pools: vec![] })
    }
    fn used_ids(&self) -> Result<Vec<u32>> {
        pool::used_ids()
    }
    fn make_slot(&mut self, pool: &str, i: usize, id: u32) -> Result<Slot> {
        pool::make_slot(&self.plan, pool, i, id)
    }
    fn delete_slot(&mut self, slot: &Slot) -> Result<()> {
        pool::delete_slot(&self.plan, slot)
    }
    fn save(&mut self, reg: &Registry) -> Result<()> {
        reg.save(&self.w.registry)
    }
    fn stop_helper(&mut self) {
        pool::stop_helper(&self.plan)
    }
    fn start_helper(&mut self, pools: usize) -> Result<()> {
        if pools == 0 { pool::remove_helper(&self.plan) } else { pool::install_helper(&self.plan) }
    }
    fn retry_quarantine(&mut self, pool: &str) -> Result<Value, String> {
        ask_helper(&self.w.socket, pool)
    }
    fn free_gb(&self) -> Option<f64> {
        free_gb(Path::new("/Users"))
    }
}

/// Test mode's stand-ins (unprivileged): a slot is the test's own account with a home under the test directory; the
/// test runs its own helper (which reads the registry at its start).
struct TestOps {
    w: Where,
}

impl TestOps {
    fn homes(&self) -> PathBuf {
        self.w.registry.parent().unwrap_or(Path::new(".")).join("homes")
    }
}

#[cfg(unix)]
fn me() -> (u32, u32) {
    unsafe { (libc::getuid(), libc::getgid()) }
}

#[cfg(not(unix))]
fn me() -> (u32, u32) {
    (0, 0)
}

impl Ops for TestOps {
    fn new_registry(&self) -> Result<Registry> {
        let (uid, gid) = me();
        Ok(Registry { version: 1, agent_account: "test".into(), agent_uid: uid, agent_gid: gid, agent_home: self.w.agent_home.clone(),
                      pools: vec![] })
    }
    fn used_ids(&self) -> Result<Vec<u32>> {
        Ok(vec![])
    }
    fn make_slot(&mut self, pool: &str, i: usize, _id: u32) -> Result<Slot> {
        let name = pool::slot_name(pool, i);
        let home = self.homes().join(&name);
        std::fs::create_dir_all(&home)?;
        let (uid, gid) = me();
        Ok(Slot { name, uid, gid, home })
    }
    fn delete_slot(&mut self, slot: &Slot) -> Result<()> {
        if slot.home.starts_with(self.homes()) {
            let _ = std::fs::remove_dir_all(&slot.home);
        }
        Ok(())
    }
    fn save(&mut self, reg: &Registry) -> Result<()> {
        reg.save(&self.w.registry)
    }
    fn stop_helper(&mut self) {}
    fn start_helper(&mut self, _pools: usize) -> Result<()> {
        Ok(())
    }
    fn retry_quarantine(&mut self, pool: &str) -> Result<Value, String> {
        ask_helper(&self.w.socket, pool)
    }
    fn free_gb(&self) -> Option<f64> {
        free_gb(self.w.registry.parent().unwrap_or(Path::new(".")))
    }
}

/// The helper's answer to `retry_quarantine`; a helper that does not answer has no quarantined slot (its next start
/// cleans every slot).
#[cfg(unix)]
fn ask_helper(socket: &Path, pool: &str) -> Result<Value, String> {
    use std::io::{BufRead, BufReader, Write};
    let Ok(mut s) = std::os::unix::net::UnixStream::connect(socket) else {
        return Ok(json!({"ok": true, "helper": "not running", "retried": []}));
    };
    s.set_read_timeout(Some(std::time::Duration::from_secs(10))).map_err(|e| e.to_string())?;
    let mut line = serde_json::to_vec(&json!({"op": "retry_quarantine", "pool": pool})).unwrap_or_default();
    line.push(b'\n');
    s.write_all(&line).map_err(|e| e.to_string())?;
    let mut answer = String::new();
    BufReader::new(s).read_line(&mut answer).map_err(|e| e.to_string())?;
    let v: Value = serde_json::from_str(&answer).map_err(|e| format!("the helper's answer: {e}"))?;
    if v["ok"] == true || v["error"] == "unknown_pool" { Ok(v) } else { Err(v.to_string()) }
}

#[cfg(not(unix))]
fn ask_helper(_socket: &Path, _pool: &str) -> Result<Value, String> {
    Err("host sessions are not built for this platform".into())
}

#[cfg(unix)]
fn free_gb(p: &Path) -> Option<f64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?;
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    (unsafe { libc::statvfs(c.as_ptr(), &mut s) } == 0).then(|| s.f_bavail as f64 * s.f_frsize as f64 / 1e9)
}

#[cfg(not(unix))]
fn free_gb(_p: &Path) -> Option<f64> {
    None
}

/// One job at a time (a manual run beside launchd's): a lock beside the registry, held for the process's life.
#[cfg(unix)]
fn lock(dir: &Path) -> Result<Option<std::fs::File>> {
    use std::os::unix::io::AsRawFd;
    std::fs::create_dir_all(dir)?;
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("reconcile.lock"))?;
    Ok((unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0).then_some(f))
}

#[cfg(not(unix))]
fn lock(_dir: &Path) -> Result<Option<std::fs::File>> {
    bail!("host sessions are not built for this platform")
}

/// `host-session-reconcile --once`: one run, its result written (unless `--dry-run`). Exit 0 when the statement was
/// applied or there was none, 1 when it or a pool was refused or failed, 2 for usage, 77 without root.
pub fn main(rest: &[String]) -> Result<i32> {
    if !cfg!(target_os = "macos") {
        eprintln!("host-session-reconcile is not built for this platform (host sessions are macOS-only: host_session_unsupported)");
        return Ok(2);
    }
    if !has(rest, "--once") || rest.iter().any(|a| a.starts_with("--") && !["--once", "--dry-run", "--agent-home", "--state",
                                                                               "--update-state"].contains(&a.as_str())) {
        eprintln!("{USAGE}");
        return Ok(2);
    }
    let w = Where::from_args(rest);
    let dry = has(rest, "--dry-run");
    let root = pool::is_root();
    if w.test && root {
        bail!("{} is a test mode: never as root", super::TEST_DIR_ENV);
    }
    if !w.test && !dry && !root {
        eprintln!("this changes accounts and a LaunchDaemon: it runs as root (its job {JOB}), or with --dry-run to see the plan");
        return Ok(77);
    }
    let state = w.registry.parent().map(Path::to_path_buf).unwrap_or_default();
    let _lock = if dry { None } else {
        match lock(&state)? {
            Some(l) => Some(l),
            None => {
                eprintln!("host-session-reconcile: another run is in progress");
                return Ok(0);
            }
        }
    };
    let (out, journal) = if w.test {
        run(&w, &mut TestOps { w: w.clone() }, dry, crate::now())
    } else {
        run(&w, &mut MacOps { plan: Plan { dry }, w: w.clone() }, dry, crate::now())
    };
    let text = serde_json::to_string_pretty(&out)?;
    if dry {
        println!("# would write {}:\n{text}", w.result.display());
    } else {
        if let Some(j) = journal {
            write_atomic(&w.journal, &serde_json::to_vec_pretty(&j)?, 0o600)?;
        }
        write_atomic(&w.result, text.as_bytes(), 0o644)?;
    }
    if let Some(e) = &out.error {
        eprintln!("host-session-reconcile: {e}");
    }
    for (p, r) in &out.pools {
        if let Some(e) = &r.error {
            eprintln!("host-session-reconcile: pool {p}: {e}");
        }
    }
    Ok(if out.failed() { 1 } else { 0 })
}

#[cfg(test)]
pub(crate) mod tests;
