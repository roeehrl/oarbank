//! Host sessions on the node (docs/design/host-sessions.md; PLAN D64-D69, invariant S32): the root helper that runs a
//! stage's commands as a pooled local account, outside the module sandbox, and the administrator's pool commands.
//!
//! - `oarbank-node host-session-pool create|list|remove` (pool.rs): an administrator makes a pool of dedicated,
//!   hidden, non-admin accounts, one per slot, records it in the root-owned registry and installs the helper's
//!   LaunchDaemon.
//! - `oarbank-launcher host-session-reconcile --once` (reconcile.rs, D72): root's job that applies the pools the owner
//!   declared in the signed node statement the agent hands it, with the same account code, never touching the
//!   administrator's own (`local`) pools.
//! - `oarbank-launcher host-session-helper` (helper.rs): the root helper. It owns the slot state machine (machine.rs),
//!   serves the agent's account on a Unix socket, starts commands as a slot's account (`launchctl asuser` and the
//!   privilege-dropping shim `host-session-exec`, exec.rs), signals, lowers and measures the account's processes,
//!   shares the agent's own directories with it by ACL, filters its network per uid in pf (pf.rs) and cleans the slot
//!   when its lease ends (os.rs).
//!
//! The agent stays unprivileged; a lease lives exactly as long as the agent's connection that holds it.

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub mod empty;
pub mod exec;
#[cfg(unix)]
pub mod helper;
pub mod machine;
pub mod os;
pub mod pf;
pub mod pool;
pub mod reconcile;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The root-owned registry of pools (0600 root; only `pool.rs` writes it, as an administrator).
pub const REGISTRY: &str = "/Library/Application Support/Oarbank/host-sessions/pools.json";
/// The helper's journal of slot transitions (S32), beside the registry.
pub const JOURNAL: &str = "/Library/Application Support/Oarbank/host-sessions/journal.jsonl";
/// The helper's socket: only the agent's account and root may use it (peer uid checked).
pub const SOCKET: &str = "/var/run/oarbank-hostsession.sock";
/// The helper's LaunchDaemon.
pub const LABEL: &str = "dev.codonic.oarbank.agent.hostsession";
/// Test mode (an unprivileged helper whose slots are the test's own account, docs/design/host-sessions.md
/// "Verification"): the directory holding the registry, the journal and the socket. Refused when the helper is root.
pub const TEST_DIR_ENV: &str = "OARBANK_HOST_SESSION_TEST_DIR";
/// Test mode: the network modes the test helper reports (it enforces none of them; never set outside tests).
pub const TEST_NETWORK_ENV: &str = "OARBANK_HOST_SESSION_TEST_NETWORK";
/// Another directory for the registry, journal and socket of a real (root) helper: the real-account end-to-end test
/// runs a helper of its own beside the node's (tests/rust/test_agent_host_session.py). Only root reads it: the
/// LaunchDaemon's environment is root's.
pub const DIR_ENV: &str = "OARBANK_HOST_SESSION_DIR";
/// Tests that set the test mode's variables hold this: the process's environment is shared by its threads.
#[cfg(test)]
pub(crate) static TEST_ENV: std::sync::Mutex<()> = std::sync::Mutex::new(());
/// The default bound on a slot's home (D68).
pub const HOME_MAX_GB: f64 = 50.0;

/// One account of a pool.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Slot {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: PathBuf,
}

/// Who made a pool (docs/design/host-session-pools.md, D72): an administrator on the node (`local`, the default for a
/// registry written before 2.13), or root's reconciler from the owner-signed node statement (`declared`). The
/// reconciler never touches a `local` pool, except to adopt one the owner adopts explicitly (`"adopt": true`) at its
/// exact size.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    #[default]
    Local,
    Declared,
}

impl Origin {
    pub fn name(self) -> &'static str {
        match self {
            Origin::Local => "local",
            Origin::Declared => "declared",
        }
    }
}

/// A pool: its accounts and the owner's bounds.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Pool {
    pub name: String,
    pub slots: Vec<Slot>,
    #[serde(default = "default_home_max")]
    pub home_max_gb: f64,
    /// Modules this pool serves (empty: any module the owner assigned to the node).
    #[serde(default)]
    pub modules: Vec<String>,
    #[serde(default)]
    pub origin: Origin,
}

fn default_home_max() -> f64 {
    HOME_MAX_GB
}

/// The registry: the agent's account (the only client besides root) and home (the only directories it may share), and
/// the pools.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Registry {
    pub version: u32,
    pub agent_account: String,
    pub agent_uid: u32,
    pub agent_gid: u32,
    pub agent_home: PathBuf,
    #[serde(default)]
    pub pools: Vec<Pool>,
    /// Slots root's reconciler is making or deleting (D72), recorded before any account changes, so a crash or a
    /// failure halfway leaves a record that the next run finishes (rolls back or deletes). Never a pool's slot: the
    /// helper never serves them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending: Vec<Pending>,
    /// Ids of slots deleted or rolled back (a manual `remove`, the reconciler's shrink, remove and rollback), never
    /// given to another account: one that reused an id would own every file the old account left outside its home
    /// (/private/tmp, /Users/Shared, ...). Ascending, no duplicates; the range up to 60000 is ample.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retired: Vec<u32>,
}

/// An account change root's reconciler has begun: the slot it is making (`create`) or deleting (`delete`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Pending {
    pub pool: String,
    pub op: PendingOp,
    pub slot: Slot,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PendingOp {
    Create,
    Delete,
}

impl Registry {
    pub fn load(p: &Path) -> Result<Registry> {
        let r: Registry = serde_json::from_slice(&std::fs::read(p).with_context(|| format!("reading {}", p.display()))?)
            .with_context(|| format!("{} is not a pool registry", p.display()))?;
        if r.version != 1 {
            bail!("{}: registry version {} (this launcher reads 1)", p.display(), r.version);
        }
        Ok(r)
    }

    /// Write it whole and owner-only (root's, 0600 from the first byte).
    pub fn save(&self, p: &Path) -> Result<()> {
        use std::io::Write;
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d)?;
        }
        let tmp = p.with_extension("json.tmp");
        let _ = std::fs::remove_file(&tmp);
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let mut f = o.open(&tmp)?;
        f.write_all(&serde_json::to_vec_pretty(self)?)?;
        f.sync_all()?;
        std::fs::rename(&tmp, p)?;
        Ok(())
    }

    pub fn pool(&self, name: &str) -> Option<&Pool> {
        self.pools.iter().find(|p| p.name == name)
    }

    /// Every uid and gid no new slot may take: its pools' slots, the pending ones and the retired ones.
    pub fn ids(&self) -> impl Iterator<Item = u32> + '_ {
        self.slots().map(|(_, s)| s).chain(self.pending.iter().map(|p| &p.slot)).flat_map(|s| [s.uid, s.gid])
            .chain(self.retired.iter().copied())
    }

    /// Retire a slot's uid and gid: no later account is given them (recorded before or as the slot is deleted or its
    /// creation rolled back; the caller saves the registry).
    pub fn retire(&mut self, s: &Slot) {
        for id in [s.uid, s.gid] {
            if let Err(i) = self.retired.binary_search(&id) {
                self.retired.insert(i, id);
            }
        }
    }

    /// Every slot of every pool, with its pool's name.
    pub fn slots(&self) -> impl Iterator<Item = (&Pool, &Slot)> {
        self.pools.iter().flat_map(|p| p.slots.iter().map(move |s| (p, s)))
    }
}

/// A pool name (the manifest's `sandbox.host_session.pool`): `^[a-z][a-z0-9-]{0,31}$`.
pub fn valid_pool_name(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty() && b.len() <= 32 && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Where this helper keeps its registry, journal and socket: the system paths, or the test directory.
#[derive(Debug, Clone)]
pub struct Paths {
    pub registry: PathBuf,
    pub journal: PathBuf,
    pub socket: PathBuf,
    pub test: bool,
}

impl Paths {
    pub fn from_env() -> Paths {
        match std::env::var_os(TEST_DIR_ENV) {
            Some(d) => {
                let d = PathBuf::from(d);
                Paths { registry: d.join("pools.json"), journal: d.join("journal.jsonl"), socket: d.join("h.sock"), test: true }
            }
            None => match std::env::var_os(DIR_ENV) {
                Some(d) => {
                    let d = PathBuf::from(d);
                    Paths { registry: d.join("pools.json"), journal: d.join("journal.jsonl"), socket: d.join("h.sock"), test: false }
                }
                None => Paths { registry: REGISTRY.into(), journal: JOURNAL.into(), socket: SOCKET.into(), test: false },
            },
        }
    }
}

/// `host-session-helper`, `host-session-exec`, `host-session-sweep`, `host-session-wipe`, `host-session-probe`,
/// `host-session-pool`, `host-session-reconcile`: the launcher's subcommands for host sessions. Returns the process's exit code.
pub fn main(cmd: &str, rest: &[String]) -> Result<i32> {
    match cmd {
        "host-session-pool" => pool::main(rest),
        "host-session-reconcile" => reconcile::main(rest),
        #[cfg(unix)]
        "host-session-helper" => helper::main(rest),
        #[cfg(not(unix))]
        "host-session-helper" => bail!("host sessions are not built for this platform"),
        "host-session-exec" => exec::exec_main(rest),
        "host-session-sweep" => exec::sweep_main(rest),
        "host-session-wipe" => exec::wipe_main(rest),
        "host-session-probe" => exec::probe_main(rest),
        "host-session-dirs" => exec::dirs_main(rest),
        "host-session-sealed" => exec::sealed_main(rest),
        _ => bail!("unknown command {cmd}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_names_follow_the_manifest() {
        for ok in ["macos-ci", "a", "vm2", "a-b-c"] {
            assert!(valid_pool_name(ok), "{ok}");
        }
        for bad in ["", "Mac", "1ci", "ci_x", &"a".repeat(33), "ci/x", "-ci"] {
            assert!(!valid_pool_name(bad), "{bad}");
        }
    }

    #[test]
    fn the_registry_round_trips_owner_only() {
        let t = tempfile::Builder::new().prefix("obhs-reg-").tempdir().unwrap();
        let p = t.path().join("hs").join("pools.json");
        let r = Registry { version: 1, agent_account: "_oarbank".into(), agent_uid: 499, agent_gid: 499,
                           agent_home: "/Library/Application Support/Oarbank/agent".into(),
                           pools: vec![Pool { name: "ci".into(), home_max_gb: 20.0, modules: vec!["ci".into()], origin: Origin::Declared,
                                              slots: vec![Slot { name: "obhs-ci-1".into(), uid: 601, gid: 601, home: "/Users/obhs-ci-1".into() }] }],
                           pending: vec![], retired: vec![600, 602] };
        r.save(&p).unwrap();
        assert_eq!(Registry::load(&p).unwrap(), r);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::write(&p, br#"{"version": 2, "agent_account": "x", "agent_uid": 1, "agent_gid": 1, "agent_home": "/"}"#).unwrap();
        assert!(Registry::load(&p).unwrap_err().to_string().contains("version 2"));
        // a registry from before 2.13 has no origin: its pools are the administrator's
        std::fs::write(&p, br#"{"version": 1, "agent_account": "x", "agent_uid": 1, "agent_gid": 1, "agent_home": "/",
                               "pools": [{"name": "ci", "slots": []}]}"#).unwrap();
        assert_eq!(Registry::load(&p).unwrap().pools[0].origin, Origin::Local);
        // ... and no retired ids
        assert!(Registry::load(&p).unwrap().retired.is_empty());
    }

    #[test]
    fn retired_ids_are_kept_sorted_once_and_count_as_taken() {
        let mut r = Registry { version: 1, agent_account: "x".into(), agent_uid: 1, agent_gid: 1, agent_home: "/".into(),
                               pools: vec![], pending: vec![], retired: vec![] };
        let slot = |id| Slot { name: "obhs-ci-1".into(), uid: id, gid: id, home: "/Users/obhs-ci-1".into() };
        r.retire(&slot(605));
        r.retire(&slot(601));
        r.retire(&slot(605));
        assert_eq!(r.retired, vec![601, 605]);
        assert_eq!(r.ids().collect::<Vec<_>>(), vec![601, 605]);
        assert_eq!(pool::free_ids(&r.ids().collect::<Vec<_>>(), 3), vec![600, 602, 603]);
        // an empty list is not written, so a registry without retired ids reads as before
        let t = tempfile::Builder::new().prefix("obhs-ret-").tempdir().unwrap();
        let p = t.path().join("pools.json");
        r.retired.clear();
        r.save(&p).unwrap();
        assert!(!std::fs::read_to_string(&p).unwrap().contains("retired"));
        r.retire(&slot(700));
        r.save(&p).unwrap();
        assert_eq!(Registry::load(&p).unwrap().retired, vec![700]);
    }
}
