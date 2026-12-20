//! `oarbank-launcher host-session-reconcile --once` (docs/design/host-session-pools.md, D72): root applies the pools
//! the owner declared in the signed node statement. The agent (`_oarbank`) only copies the statement and its signature
//! to `<agent home>/host-sessions/request.json` (`{format: 1, statement, signature}`), a directory it makes itself;
//! launchd runs this job (`dev.codonic.oarbank.agent.pools`: `WatchPaths` on that file, every 5 minutes, and at load)
//! as root. Root never creates, chowns or chmods anything in the agent's home, and reads the agent's files there
//! without following links, without blocking, as regular files only and at most 256 KiB (`read_untrusted`).
//!
//! The job trusts nothing in the request: it verifies the signature against the owner keys pinned in the update
//! runner's root-owned trust (`/Library/Application Support/Oarbank/update/trust.json`, D57; it must carry the fleet's
//! id), checks the statement's type, fleet and node: the node id is pinned in root's own journal (`declared.json`
//! beside the registry) at the first statement applied, and a statement for another node is refused until root unpins
//! it (`oarbank-node leave`, `sudo oarbank-node host-session-pool repin`). It refuses a seq below the last it applied;
//! the same seq again is a no-op, or, when a pool failed, tried again only when the request changed or after a delay
//! that grows with each failure. Then it reconciles the registry to `host_session_pools` with the account code of
//! `host-session-pool` (pool.rs): missing pools made, grown, shrunk (highest-numbered slots first), undeclared
//! `declared` pools removed; an administrator's `local` pools are never touched, except that a declared pool entry
//! with `"adopt": true` (the coordinator's `pool_adopt`) and exactly the same number of slots adopts one (it becomes
//! `declared`, no account changes). Every slot is recorded as pending in the registry before its account changes, so
//! a crash or a failure halfway is finished by the next run. `host_session_release` asks the helper to clean a pool's
//! quarantined slots now, once per rising number. At the end of every run the helper is loaded while pools exist.
//! Every run writes `result.json` (0644) beside the registry, which the agent reports.
//!
//! Bounds root enforces whatever the statement says: at most 8 slots per pool and 4 declared pools, pool names by
//! `valid_pool_name`, module names of at most 64 characters, `home_max_gb` above 0, at most 4096 and at most the
//! volume's free space.

use super::pool::{self, Plan};
use super::{valid_pool_name, Origin, Paths, Pending, PendingOp, Pool, Registry, Slot, HOME_MAX_GB};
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
/// The request, under the agent's home: its directory and its file.
pub const REQUEST: &str = "host-sessions/request.json";
const REQUEST_DIR: &str = "host-sessions";
const REQUEST_FILE: &str = "request.json";
/// The most root reads of a file in the agent's home.
pub const MAX_REQUEST: u64 = 256 * 1024;
/// The most a slot's home may be bounded to, in GB (the coordinator's bound too).
pub const MAX_HOME_GB: f64 = 4096.0;
/// The longest module name (the coordinator's bound too).
pub const MAX_MODULE: usize = 64;
/// The first delay before a failed statement is tried again, and the longest (it doubles with each failure).
pub const RETRY_FIRST_S: f64 = 300.0;
pub const RETRY_MAX_S: f64 = 6.0 * 3600.0;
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
    /// The owner adopts the administrator's pool of this name (`"adopt": true`, set by the coordinator's `pool_adopt`
    /// and kept in the entry): without it a local pool of the same name is never taken over.
    pub adopt: bool,
}

fn valid_module(m: &str) -> bool {
    let b = m.as_bytes();
    !b.is_empty() && b.len() <= MAX_MODULE && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(c))
}

/// One declared pool's entry: its bounds, or why it is refused.
fn parse_want(name: &str, v: &Value) -> Result<Want, String> {
    let bad = |m: String| Err(format!("{POOL_INVALID}: {m}"));
    if !valid_pool_name(name) {
        return bad(format!("{name:?} is not a pool name (^[a-z][a-z0-9-]{{0,31}}$)"));
    }
    let Some(o) = v.as_object() else { return bad("a pool is {slots, modules, home_max_gb, adopt}".into()) };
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
            Some(g) if g.is_finite() && g > 0.0 && g <= MAX_HOME_GB => g,
            _ => return bad(format!("home_max_gb must be a number of GB above 0 and at most {MAX_HOME_GB}, not {g}")),
        },
    };
    let adopt = match o.get("adopt") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(a) => return bad(format!("adopt must be true or false, not {a}")),
    };
    Ok(Want { slots, modules, home_max_gb, adopt })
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
    /// An administrator's pool the owner adopts explicitly, of the declared size, becomes declared (no account changes).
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
            Step::Adopt { pool, modules, home_max_gb } => write!(f, "adopt pool {pool} (made on this node, adopted by the owner, the declared size): origin declared, \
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
            // an administrator's pool: taken over only when the owner adopts it explicitly, at its exact size
            Some(p) if w.adopt && p.slots.len() == w.slots => {
                out.steps.push(Step::Adopt { pool: name.clone(), modules: w.modules.clone(), home_max_gb: w.home_max_gb });
            }
            Some(p) if w.adopt => {
                out.errors.insert(name.clone(), format!("{POOL_LOCAL}: pool {name} was made on this node (origin local) with {} slots; \
                    adopt it with exactly {} slots, then resize it, or remove it on the node first", p.slots.len(), p.slots.len()));
            }
            Some(p) => {
                out.errors.insert(name.clone(), format!("{POOL_LOCAL}: pool {name} was made on this node (origin local, {} slots) and is \
                    never taken over by a declaration: adopt it (oarbank host-session pool adopt <node> {name}) with exactly {} slots, or remove it on \
                    the node first", p.slots.len(), p.slots.len()));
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
    /// Whether an account or group of this name exists (a slot is never made over one).
    fn taken(&self, name: &str) -> bool;
    /// Where a slot's home is.
    fn home_of(&self, name: &str) -> PathBuf;
    /// Make slot `i` of `pool` (uid and gid `id`): its account, group and home.
    fn make_slot(&mut self, pool: &str, i: usize, id: u32) -> Result<Slot>;
    /// Delete a slot of `pool`: its processes killed, its account, group and home deleted; a part already gone is
    /// skipped (a retry finishes the job).
    fn delete_slot(&mut self, pool: &str, slot: &Slot) -> Result<()>;
    fn save(&mut self, reg: &Registry) -> Result<()>;
    /// Stop the helper before slots are deleted (its leases end; its next start cleans every slot).
    fn stop_helper(&mut self);
    /// Start the helper on the registry, or remove its job when no pool is left.
    fn start_helper(&mut self, pools: usize) -> Result<()>;
    /// Whether the helper's job is loaded (launchd keeps it running).
    fn helper_up(&self) -> bool;
    /// Ask the helper to clean a pool's quarantined slots now: its answer.
    fn retry_quarantine(&mut self, pool: &str) -> Result<Value, String>;
    /// GB free for the slots' homes (None: unknown).
    fn free_gb(&self) -> Option<f64>;
}

/// The slot's number in `obhs-<pool>-<n>`.
fn slot_number(pool: &str, s: &Slot) -> usize {
    s.name.strip_prefix(&format!("obhs-{pool}-")).and_then(|n| n.parse().ok()).unwrap_or(0)
}

/// What `execute` did: (pool -> error) for the pools that failed, and the helper's (re)start when it had to be
/// (None: the registry did not change and the helper was not stopped).
#[derive(Debug, Default)]
pub struct Executed {
    pub errors: BTreeMap<String, String>,
    pub helper: Option<Result<(), String>>,
}

/// Apply the plan's steps, pool by pool. The registry is saved after every account change, and every slot is recorded
/// as pending before its account changes, so a failure or a crash leaves it describing exactly the accounts that
/// exist or a pending record the next run finishes. The helper is stopped only before a slot is deleted (its leases
/// end), and (re)started once at the end when it was stopped or the registry changed: a step that fails before it
/// changes anything leaves it serving.
pub fn execute(reg: &mut Option<Registry>, planned: &Planned, ops: &mut dyn Ops) -> Executed {
    let mut out = Executed::default();
    if planned.steps.is_empty() {
        return out;
    }
    let before = reg.clone();
    let mut stopped = false;
    let mut used: Option<Vec<u32>> = None;
    for step in &planned.steps {
        let name = step.pool().to_string();
        if out.errors.contains_key(&name) {
            continue;
        }
        if !stopped && matches!(step, Step::Shrink { .. } | Step::Remove { .. }) {
            ops.stop_helper();
            stopped = true;
        }
        if let Err(e) = apply_step(reg, step, ops, &mut used) {
            out.errors.insert(name, format!("{POOL_FAILED}: {e:#}"));
        }
    }
    if stopped || *reg != before {
        let pools = reg.as_ref().map(|r| r.pools.len()).unwrap_or(0);
        out.helper = Some(ops.start_helper(pools).map_err(|e| format!("{e:#}")));
    }
    out
}

/// Make slot `i` of `pool` with uid and gid `id`: refused over an account or group this node did not make; recorded as
/// pending first; on a failure, what was made is deleted again (the record stays while that fails).
fn create_slot(r: &mut Registry, pool: &str, i: usize, id: u32, ops: &mut dyn Ops) -> Result<Slot> {
    let name = pool::slot_name(pool, i);
    if ops.taken(&name) {
        bail!("an account or group {name} exists already and this node did not make it: it is never taken over \
               (delete it on the node, or declare another pool name)");
    }
    let pending = Pending { pool: pool.into(), op: PendingOp::Create, slot: Slot { name: name.clone(), uid: id, gid: id, home: ops.home_of(&name) } };
    r.pending.push(pending.clone());
    ops.save(r)?;
    match ops.make_slot(pool, i, id) {
        Ok(s) => {
            r.pending.retain(|p| p != &pending);
            Ok(s)
        }
        Err(e) => {
            // an id handed to a creation that failed is never given again: whatever ran or was left as it stays its own
            r.retire(&pending.slot);
            let undo = ops.delete_slot(pool, &pending.slot);
            if undo.is_ok() {
                r.pending.retain(|p| p != &pending);
            }
            ops.save(r)?;
            match undo {
                Ok(()) => Err(e),
                Err(u) => Err(e.context(format!("and what was made of {name} could not be deleted again ({u:#}); the next run tries again"))),
            }
        }
    }
}

/// Delete a pool's slot: out of the pool and recorded as pending first, then its account; the record goes once the
/// account, group and home are gone. Its ids are retired with the pending record: never given to another account.
fn remove_slot(r: &mut Registry, pool: &str, slot: Slot, ops: &mut dyn Ops) -> Result<()> {
    if let Some(p) = r.pools.iter_mut().find(|p| p.name == pool) {
        p.slots.retain(|s| s != &slot);
    }
    let pending = Pending { pool: pool.into(), op: PendingOp::Delete, slot };
    r.retire(&pending.slot);
    r.pending.push(pending.clone());
    ops.save(r)?;
    ops.delete_slot(pool, &pending.slot)?;
    r.pending.retain(|p| p != &pending);
    ops.save(r)
}

/// Finish the account changes a run left pending (a crash, or a failure halfway): each slot's account, group and home
/// deleted (a creation is rolled back, never completed: the plan makes the slot again, under a new id) and its ids
/// retired. The errors, one per slot.
pub fn recover_pending(r: &mut Registry, ops: &mut dyn Ops) -> Vec<String> {
    let mut errors = vec![];
    for p in r.pending.clone() {
        match ops.delete_slot(&p.pool, &p.slot) {
            Ok(()) => {
                r.retire(&p.slot);
                r.pending.retain(|x| x != &p);
                if let Err(e) = ops.save(r) {
                    errors.push(format!("{e:#}"));
                    break;
                }
            }
            Err(e) => errors.push(format!("unfinished slot {} of pool {}: {e:#}", p.slot.name, p.pool)),
        }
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
        u.extend(r.ids());
        let got = pool::free_ids(u, n);
        u.extend(&got);
        Ok(got)
    };
    match step {
        Step::Create { pool: name, want } => {
            let got = ids(r, used, ops, want.slots)?;
            r.pools.push(Pool { name: name.clone(), slots: vec![], home_max_gb: want.home_max_gb, modules: want.modules.clone(),
                                origin: Origin::Declared });
            let mut failed = None;
            for (i, id) in got.iter().enumerate() {
                match create_slot(r, name, i + 1, *id, ops) {
                    Ok(s) => {
                        r.pools.iter_mut().find(|p| &p.name == name).expect("the pool").slots.push(s);
                        ops.save(r)?;
                    }
                    Err(e) => {
                        failed = Some(e);
                        break;
                    }
                }
            }
            // a pool none of whose slots could be made is not recorded
            if r.pool(name).is_some_and(|p| p.slots.is_empty()) {
                r.pools.retain(|p| &p.name != name);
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
                let s = create_slot(r, name, next + k + 1, *id, ops)?;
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
            remove_slot(r, name, last, ops)?;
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
                remove_slot(r, name, last, ops)?;
            }
            r.pools.retain(|p| &p.name != name);
            ops.save(r)?;
        }
    }
    Ok(())
}

/// The job's journal, root's alone: the node id it pinned (at the first statement applied; cleared only by root:
/// `oarbank-node leave`, `host-session-pool repin`), the last statement seq applied for it, the last release number
/// per pool, that run's result, the backoff of a statement that failed, and the node ids pinned before with their last
/// seq (so an old statement of theirs never applies again).
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct Journal {
    pub format: u32,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub seq: i64,
    #[serde(default)]
    pub release: BTreeMap<String, i64>,
    #[serde(default)]
    pub result: Option<Value>,
    #[serde(default)]
    pub retry: Retry,
    #[serde(default)]
    pub retired: BTreeMap<String, i64>,
}

/// A failed statement's backoff: how many runs of it failed, when the next may run, and the request they read (a
/// changed request runs at once).
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct Retry {
    pub failures: u32,
    pub after: f64,
    pub request_sha256: String,
}

pub const JOURNAL_FORMAT: u32 = 2;

/// The delay before a statement that failed `failures` times runs again: 5 minutes, doubled each time, at most 6 h.
pub fn retry_delay(failures: u32) -> f64 {
    (RETRY_FIRST_S * 2f64.powi(failures.saturating_sub(1).min(16) as i32)).min(RETRY_MAX_S)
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

    /// Another whole-run error, after any the run has.
    fn add_error(&mut self, e: String) {
        self.error = Some(match self.error.take() {
            Some(prev) => format!("{prev}; {e}"),
            None => e,
        });
    }
}

fn read_json(p: &Path) -> Option<Value> {
    serde_json::from_slice(&std::fs::read(p).ok()?).ok()
}

/// Read a file root does not trust (in the agent's home): each directory below `base` opened without following a
/// link, the file itself without following one and without blocking (a FIFO or a device never holds the job up), and
/// only a regular file with one link (never another file linked in), at most `cap` bytes. Ok(None): it, or a
/// directory on the way, does not exist.
#[cfg(unix)]
pub fn read_untrusted(base: &Path, rel: &[&str], cap: u64) -> std::io::Result<Option<Vec<u8>>> {
    use std::io::{Error, ErrorKind, Read};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    fn open(dir: Option<&OwnedFd>, name: &[u8], flags: libc::c_int) -> std::io::Result<OwnedFd> {
        let c = std::ffi::CString::new(name).map_err(|_| Error::new(ErrorKind::InvalidInput, "a NUL in a path"))?;
        // SAFETY: a NUL-terminated path; the descriptor returned is owned below
        let fd = unsafe {
            match dir {
                Some(d) => libc::openat(d.as_raw_fd(), c.as_ptr(), flags | libc::O_CLOEXEC),
                None => libc::open(c.as_ptr(), flags | libc::O_CLOEXEC),
            }
        };
        if fd < 0 {
            let e = Error::last_os_error();
            return Err(match e.raw_os_error() {
                Some(libc::ELOOP) => Error::new(ErrorKind::InvalidData, format!("{} is a symbolic link", String::from_utf8_lossy(name))),
                Some(libc::ENOTDIR) => Error::new(ErrorKind::InvalidData, format!("{} is not a directory", String::from_utf8_lossy(name))),
                _ => e,
            });
        }
        // SAFETY: a descriptor just opened, owned by nothing else
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
    let found = |r: std::io::Result<OwnedFd>| match r {
        Ok(fd) => Ok(Some(fd)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    };
    let Some((file, dirs)) = rel.split_last() else { return Err(Error::new(ErrorKind::InvalidInput, "no file named")) };
    let Some(mut dir) = found(open(None, base.as_os_str().as_bytes(), libc::O_RDONLY | libc::O_DIRECTORY))? else { return Ok(None) };
    for d in dirs {
        let Some(next) = found(open(Some(&dir), d.as_bytes(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW))? else { return Ok(None) };
        dir = next;
    }
    let Some(fd) = found(open(Some(&dir), file.as_bytes(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK))? else { return Ok(None) };
    let f = std::fs::File::from(fd);
    let m = f.metadata()?;
    if !m.file_type().is_file() {
        return Err(Error::new(ErrorKind::InvalidData, format!("{file} is not a regular file")));
    }
    if m.nlink() != 1 {
        return Err(Error::new(ErrorKind::InvalidData, format!("{file} has {} links (another file linked in)", m.nlink())));
    }
    if m.len() > cap {
        return Err(Error::new(ErrorKind::InvalidData, format!("{file} is larger than {cap} bytes")));
    }
    let mut buf = vec![];
    f.take(cap + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > cap {
        return Err(Error::new(ErrorKind::InvalidData, format!("{file} is larger than {cap} bytes")));
    }
    Ok(Some(buf))
}

#[cfg(not(unix))]
pub fn read_untrusted(_base: &Path, _rel: &[&str], _cap: u64) -> std::io::Result<Option<Vec<u8>>> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "host sessions are not built for this platform"))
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

/// The uid that must own root's own files: root, or in test mode the test's own account.
fn owner_uid(w: &Where) -> u32 {
    if w.test { me().0 } else { 0 }
}

/// The owner keys root pinned (the update runner's trust) and the fleet's id: a signed trust with keys and a fleet id,
/// in a directory and a file only root may write (the test's own account in test mode), else why not.
fn owner_keys(w: &Where) -> Result<(Vec<String>, String), String> {
    let missing = |e: &dyn std::fmt::Display| format!("no update trust pinned ({}: {e}); declared pools need the fleet's owner keys pinned: {}",
                                                       w.trust.display(), oarbank_core::fleet::TRUST_REMEDY);
    let raw = {
        #[cfg(unix)]
        {
            use std::io::Read;
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
            let want = owner_uid(w);
            let root_alone = |m: &std::fs::Metadata| m.uid() == want && m.mode() & 0o022 == 0;
            let dir = w.trust.parent().unwrap_or(Path::new("/"));
            match std::fs::symlink_metadata(dir) {
                Ok(m) if m.is_dir() && root_alone(&m) => {}
                Ok(_) => return Err(format!("{} is not a directory only root may write", dir.display())),
                Err(e) => return Err(missing(&e)),
            }
            let mut f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&w.trust)
                .map_err(|e| missing(&e))?;
            let m = f.metadata().map_err(|e| e.to_string())?;
            if !m.is_file() || !root_alone(&m) {
                return Err(format!("{} is not a file only root may write", w.trust.display()));
            }
            let mut raw = vec![];
            f.by_ref().take(MAX_REQUEST + 1).read_to_end(&mut raw).map_err(|e| e.to_string())?;
            if raw.len() as u64 > MAX_REQUEST {
                return Err(format!("{} is larger than {MAX_REQUEST} bytes", w.trust.display()));
            }
            raw
        }
        #[cfg(not(unix))]
        std::fs::read(&w.trust).map_err(|e| missing(&e))?
    };
    let t: oarbank_core::fleet::Trust = serde_json::from_slice(&raw).map_err(|e| format!("{}: {e}", w.trust.display()))?;
    if t.mode != oarbank_core::fleet::Mode::Signed || t.owner_keys.is_empty() {
        return Err("the update trust is unsigned: a fleet without owner signing cannot declare pools; they stay managed on the node".into());
    }
    let Some(fleet) = t.fleet_id.filter(|f| !f.is_empty()) else {
        return Err(format!("the update trust in {} carries no fleet id, so a statement cannot be bound to this fleet: declared pools \
                            need a trust pinned with the fleet's id ({})", w.trust.display(), oarbank_core::fleet::TRUST_REMEDY));
    };
    Ok((t.owner_keys, fleet))
}

/// The fleet the agent's own pin names (`agent.json`), printable: only ever named in a refusal.
fn agent_fleet(w: &Where) -> Option<String> {
    let raw = read_untrusted(&w.agent_home, &["agent.json"], MAX_REQUEST).ok()??;
    serde_json::from_slice::<Value>(&raw).ok()?["coordinator_trust"]["fleet_id"].as_str().and_then(oarbank_core::fleet::printable_fleet)
}

/// The node's id as the agent's `agent.json` says (trusted only until root pinned one).
fn node_id(w: &Where) -> Option<String> {
    let raw = read_untrusted(&w.agent_home, &["agent.json"], MAX_REQUEST).ok()??;
    serde_json::from_slice::<Value>(&raw).ok()?["node_id"].as_str().map(str::to_string)
}

/// The last result the journal holds, else nothing applied.
fn last(journal: &Journal, now: f64) -> Outcome {
    journal.result.clone().and_then(|r| serde_json::from_value(r).ok())
        .unwrap_or(Outcome { format: 1, seq: None, applied_at: now, error: None, pools: BTreeMap::new() })
}

/// The journal as root wrote it (another format, or none: empty).
pub fn load_journal(p: &Path) -> Journal {
    let mut j: Journal = read_json(p).and_then(|v| serde_json::from_value(v).ok())
        .filter(|j: &Journal| j.format == JOURNAL_FORMAT).unwrap_or_default();
    j.format = JOURNAL_FORMAT;
    j
}

/// Forget the pinned node id (root: `oarbank-node leave`, `host-session-pool repin`): its last seq is kept among the
/// retired ones, the seq, releases, result and backoff start over. The id that was pinned, if any.
pub fn unpin(journal: &Path) -> Result<Option<String>> {
    if !journal.exists() {
        return Ok(None);
    }
    let mut j = load_journal(journal);
    let Some(node) = j.node_id.take() else { return Ok(None) };
    let prev = j.retired.get(&node).copied().unwrap_or(0);
    j.retired.insert(node.clone(), prev.max(j.seq));
    j = Journal { format: JOURNAL_FORMAT, retired: j.retired, ..Default::default() };
    write_atomic(journal, &serde_json::to_vec_pretty(&j)?, 0o600)?;
    Ok(Some(node))
}

/// One run: root's unfinished account changes finished, the request verified and applied (`dry`: the plan printed,
/// nothing changed), and the helper loaded while pools exist. The outcome, and the journal to write (None: unchanged).
pub fn run(w: &Where, ops: &mut dyn Ops, dry: bool, now: f64) -> (Outcome, Option<Journal>) {
    let journal = load_journal(&w.journal);
    let mut reg = match Registry::load(&w.registry) {
        Ok(r) => Ok(Some(r)),
        Err(_) if !w.registry.exists() => Ok(None),
        Err(e) => Err(format!("{e:#}")),
    };
    let mut pending_errors = vec![];
    if !dry {
        if let Ok(Some(r)) = &mut reg {
            pending_errors = recover_pending(r, ops);
        }
    }
    let (mut out, journal, helper) = statement(w, ops, dry, now, journal, &mut reg);
    if dry {
        return (out, journal);
    }
    for e in pending_errors {
        out.add_error(format!("{POOL_FAILED}: {e}"));
    }
    if let Some(e) = ensure_helper(ops, reg.as_ref().ok().and_then(Option::as_ref), helper) {
        out.add_error(format!("{POOL_FAILED}: helper did not start: {e}"));
    }
    (out, journal)
}

/// The helper at the end of a run: when this run (re)started it, how that went; else, while pools exist and its job
/// is not loaded (a crash between its stop and its start, a failed start), started now. The error, if it did not start.
fn ensure_helper(ops: &mut dyn Ops, reg: Option<&Registry>, started: Option<Result<(), String>>) -> Option<String> {
    if let Some(r) = started {
        return r.err();
    }
    let pools = reg.map(|r| r.pools.len()).unwrap_or(0);
    if pools == 0 || ops.helper_up() {
        return None;
    }
    ops.start_helper(pools).err().map(|e| format!("{e:#}"))
}

/// The statement's part of a run: its outcome, the journal to write and the helper's (re)start if it had one.
fn statement(w: &Where, ops: &mut dyn Ops, dry: bool, now: f64, mut journal: Journal, reg: &mut Result<Option<Registry>, String>)
             -> (Outcome, Option<Journal>, Option<Result<(), String>>) {
    let refuse = |seq: Option<i64>, code: &str, msg: String| (Outcome::refused(seq, now, code, msg), None, None);
    let req = match read_untrusted(&w.agent_home, &[REQUEST_DIR, REQUEST_FILE], MAX_REQUEST) {
        Ok(Some(b)) => b,
        Ok(None) => return (last(&journal, now), None, None),
        Err(e) => return refuse(None, BAD_REQUEST, format!("{}: {e}", w.request().display())),
    };
    let req_v: Value = match serde_json::from_slice(&req) {
        Ok(v) => v,
        Err(e) => return refuse(None, BAD_REQUEST, format!("the request is not JSON: {e}")),
    };
    let (Some(1), Some(text)) = (req_v["format"].as_i64(), req_v["statement"].as_str()) else {
        return refuse(None, BAD_REQUEST, "the request is not {format: 1, statement, signature}".into());
    };
    let st: Value = match serde_json::from_str(text) {
        Ok(v @ Value::Object(_)) => v,
        _ => return refuse(None, BAD_REQUEST, "the statement is not a JSON object".into()),
    };
    // nothing of the statement (its seq included) reaches the world-readable result before its signature verified, but
    // a plain fleet id that explains a refusal (another fleet than the one root pinned)
    if policy_local(w) {
        return refuse(None, FORBIDDEN, "the managed policy keeps host-session pools on this Mac (host_session_pools = local)".into());
    }
    let (keys, fleet) = match owner_keys(w) {
        Ok(k) => k,
        Err(e) => return refuse(None, UNSIGNED, e),
    };
    let Some(sig) = req_v["signature"].as_str().filter(|s| !s.is_empty()) else {
        return refuse(None, UNSIGNED, "the statement is not signed yet (oarbank node sign)".into());
    };
    if !oarbank_core::owner::any_key_verifies(&keys, text.as_bytes(), sig) {
        // the usual cause: the machine moved to another coordinator without leaving, so the trust names the old fleet.
        // Said with both fleets and the repair; of the unverified statement only its fleet id, and only a plain one
        let named = st["fleet_id"].as_str().and_then(oarbank_core::fleet::printable_fleet);
        let why = oarbank_core::fleet::fleet_mismatch(Some(&fleet), named.as_deref(), "the statement names")
            .or_else(|| oarbank_core::fleet::fleet_mismatch(Some(&fleet), agent_fleet(w).as_deref(), "this node's agent belongs to"));
        return refuse(None, BAD_SIGNATURE, match why {
            Some(why) => format!("no owner key pinned in the update trust signed this statement; {why}"),
            None => "no owner key pinned in the update trust signed this statement".into(),
        });
    }
    let seq = st["seq"].as_i64();
    if st["type"].as_str() != Some(STATEMENT_TYPE) {
        return refuse(seq, BAD_REQUEST, format!("a statement of type {}, not {STATEMENT_TYPE}", st["type"]));
    }
    if st["fleet_id"].as_str() != Some(fleet.as_str()) {
        let named = st["fleet_id"].as_str().and_then(oarbank_core::fleet::printable_fleet);
        return refuse(seq, WRONG_FLEET, match oarbank_core::fleet::fleet_mismatch(Some(&fleet), named.as_deref(), "the statement names") {
            Some(why) => why,
            None => format!("a statement of no valid fleet id, this node's is {fleet}"),
        });
    }
    let Some(node) = st["node_id"].as_str().filter(|n| !n.is_empty()).map(str::to_string) else {
        return refuse(seq, WRONG_NODE, "the statement names no node".into());
    };
    // the node id: root's pin once there is one (the agent's agent.json is not trusted for it then); before, the
    // agent's, and the first statement applied pins it
    match &journal.node_id {
        Some(pin) if *pin != node => {
            return refuse(seq, WRONG_NODE, format!("a statement for node {node}; root pinned this Mac to node {pin} at the first statement it \
                                                    applied (after a legitimate re-join under a new node id: sudo oarbank-node host-session-pool repin)"));
        }
        Some(_) => {}
        None => match node_id(w) {
            None => return refuse(seq, WRONG_NODE, "this node has no node id yet (it has not joined)".into()),
            Some(n) if n != node => return refuse(seq, WRONG_NODE, format!("a statement for node {node}, this is {n}")),
            Some(_) => {}
        },
    }
    let Some(seq) = seq.filter(|s| *s >= 1) else {
        return refuse(None, BAD_REQUEST, "the statement has no seq".into());
    };
    let pinned = journal.node_id.is_some();
    if pinned && seq < journal.seq {
        return refuse(Some(seq), REPLAY, format!("seq {seq} is below the last applied, {}", journal.seq));
    }
    if let Some(old) = journal.retired.get(&node).filter(|old| !pinned && seq <= **old) {
        return refuse(Some(seq), REPLAY, format!("seq {seq} is at or below {old}, the last applied for node {node} before it was unpinned"));
    }
    let sha = oarbank_core::fleet::sha256_hex(&req);
    // the same statement again (the agent wrote it again, a restart's RunAtLoad, the 5-minute poll): nothing to do,
    // unless a pool failed last time, which this tries again when the request changed or once its delay is over
    let prev: Option<Outcome> = journal.result.clone().and_then(|r| serde_json::from_value(r).ok());
    if pinned && seq == journal.seq {
        if let Some(l) = &prev {
            if !l.failed() {
                if dry {
                    println!("statement seq {seq} is applied already: nothing to do");
                }
                return (l.clone(), None, None);
            }
            if journal.retry.request_sha256 == sha && now < journal.retry.after {
                if dry {
                    println!("statement seq {seq} failed {} time(s); it is tried again from {:.0}", journal.retry.failures, journal.retry.after);
                }
                return (l.clone(), None, None);
            }
        }
    }
    let mut out = Outcome { format: 1, seq: Some(seq), applied_at: now, error: None, pools: BTreeMap::new() };
    let mut helper = None;
    // the pools, when the statement declares them (absent: managed on the node, nothing to do)
    if let Some(decl) = st.get("host_session_pools").filter(|v| !v.is_null()) {
        let wants = match parse_wants(decl) {
            Ok(w) => w,
            Err(e) => return refuse(Some(seq), BOUNDS, e),
        };
        let r = match reg {
            Ok(r) => r,
            Err(e) => return refuse(Some(seq), POOL_FAILED, e.clone()),
        };
        let planned = plan(r.as_ref(), &wants, ops.free_gb());
        let errors = if dry {
            if planned.steps.is_empty() {
                println!("pools: as declared, nothing to change");
            }
            for s in &planned.steps {
                println!("{s}");
            }
            BTreeMap::new()
        } else {
            let done = execute(r, &planned, ops);
            helper = done.helper;
            done.errors
        };
        let mut errors: BTreeMap<String, String> = planned.errors.clone().into_iter().chain(errors).collect();
        if dry {
            for (p, e) in &errors {
                println!("pool {p}: {e}");
            }
        }
        let actual = |n: &str| r.as_ref().and_then(|r| r.pool(n)).map(|p| p.slots.len()).unwrap_or(0);
        let mut names: Vec<String> = wants.keys().cloned().collect();
        names.extend(planned.steps.iter().filter(|s| matches!(s, Step::Remove { .. })).map(|s| s.pool().to_string()));
        for n in names {
            let e = errors.remove(&n);
            out.pools.insert(n.clone(), PoolResult { ok: e.is_none(), error: e, slots: actual(&n) });
        }
    }
    // releases: once per rising number per pool. One the helper could not take is not recorded (the next run asks
    // again) and fails its pool in the result; a helper (re)started by this run cleans every slot at its start
    let mut release = if pinned { journal.release.clone() } else { BTreeMap::new() };
    if let Some(rel) = st.get("host_session_release").and_then(Value::as_object) {
        for (pool, n) in rel {
            let Some(n) = n.as_i64() else { continue };
            if n <= release.get(pool).copied().unwrap_or(0) {
                continue;
            }
            if dry {
                println!("release pool {pool}'s quarantined slots (release {n})");
                continue;
            }
            let asked = if matches!(helper, Some(Ok(()))) { Ok(json!({"helper": "restarted: it cleans every slot at its start"})) }
                        else { ops.retry_quarantine(pool) };
            match asked {
                Ok(v) => {
                    eprintln!("host-session-reconcile: release {pool} ({n}): {v}");
                    release.insert(pool.clone(), n);
                }
                Err(e) => {
                    let msg = format!("{POOL_FAILED}: release {n} of pool {pool}: the helper did not take it: {e}");
                    let slots = reg.as_ref().ok().and_then(|r| r.as_ref()?.pool(pool)).map(|p| p.slots.len()).unwrap_or(0);
                    let p = out.pools.entry(pool.clone()).or_insert(PoolResult { ok: true, error: None, slots });
                    p.ok = false;
                    p.error = Some(match p.error.take() {
                        Some(prev) => format!("{prev}; {msg}"),
                        None => msg,
                    });
                }
            }
        }
    }
    if dry {
        return (out, None, None);
    }
    journal.retry = if !out.failed() {
        Retry::default()
    } else {
        let failures = if pinned && seq == journal.seq { journal.retry.failures + 1 } else { 1 };
        Retry { failures, after: now + retry_delay(failures), request_sha256: sha }
    };
    journal.node_id = Some(node);
    journal.seq = seq;
    journal.release = release;
    journal.result = serde_json::to_value(&out).ok();
    (out, Some(journal), helper)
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
                      agent_home: self.w.agent_home.clone(), pools: vec![], pending: vec![], retired: vec![] })
    }
    fn used_ids(&self) -> Result<Vec<u32>> {
        pool::used_ids()
    }
    fn taken(&self, name: &str) -> bool {
        pool::taken(name)
    }
    fn home_of(&self, name: &str) -> PathBuf {
        PathBuf::from(format!("/Users/{name}"))
    }
    fn make_slot(&mut self, pool: &str, i: usize, id: u32) -> Result<Slot> {
        pool::make_slot(&self.plan, pool, i, id)
    }
    fn delete_slot(&mut self, pool: &str, slot: &Slot) -> Result<()> {
        pool::delete_slot(&self.plan, pool, slot)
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
    fn helper_up(&self) -> bool {
        self.plan.dry || pool::helper_loaded()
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
                      pools: vec![], pending: vec![], retired: vec![] })
    }
    fn used_ids(&self) -> Result<Vec<u32>> {
        Ok(vec![])
    }
    fn taken(&self, _name: &str) -> bool {
        false
    }
    fn home_of(&self, name: &str) -> PathBuf {
        self.homes().join(name)
    }
    fn make_slot(&mut self, pool: &str, i: usize, _id: u32) -> Result<Slot> {
        let name = pool::slot_name(pool, i);
        let home = self.homes().join(&name);
        std::fs::create_dir_all(&home)?;
        let (uid, gid) = me();
        Ok(Slot { name, uid, gid, home })
    }
    /// The slot's home deleted, with the checks root makes before deleting one (pool::check_home).
    fn delete_slot(&mut self, pool: &str, slot: &Slot) -> Result<()> {
        if pool::check_home(pool, slot, &self.homes())? {
            std::fs::remove_dir_all(&slot.home)?;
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
    fn helper_up(&self) -> bool {
        true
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

// the reconciler acts on unix accounts, modes and links: its tests are unix's
#[cfg(all(test, unix))]
pub(crate) mod tests;
