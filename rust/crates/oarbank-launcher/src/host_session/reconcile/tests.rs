//! The reconciler without root: a test trust, a fake machine (or test mode's stand-ins), the plan and its outcome.

use super::*;
use crate::host_session::{Origin, Pool, Registry, Slot};

const OWNER: [u8; 32] = [7; 32];
const OTHER: [u8; 32] = [8; 32];

/// What the fake machine was asked to do.
#[derive(Default)]
struct Fake {
    log: Vec<String>,
    reg: Option<Registry>,
    /// a slot whose account cannot be made
    fail_make: Option<String>,
    free: Option<f64>,
}

impl Ops for Fake {
    fn new_registry(&self) -> Result<Registry> {
        Ok(Registry { version: 1, agent_account: "_oarbank".into(), agent_uid: 499, agent_gid: 499, agent_home: "/agent".into(), pools: vec![] })
    }
    fn used_ids(&self) -> Result<Vec<u32>> {
        Ok(vec![600, 601])
    }
    fn make_slot(&mut self, pool: &str, i: usize, id: u32) -> Result<Slot> {
        let name = crate::host_session::pool::slot_name(pool, i);
        if self.fail_make.as_deref() == Some(name.as_str()) {
            bail!("an account {name} exists already");
        }
        self.log.push(format!("make {name} {id}"));
        Ok(Slot { name: name.clone(), uid: id, gid: id, home: format!("/Users/{name}").into() })
    }
    fn delete_slot(&mut self, slot: &Slot) -> Result<()> {
        self.log.push(format!("delete {}", slot.name));
        Ok(())
    }
    fn save(&mut self, reg: &Registry) -> Result<()> {
        self.reg = Some(reg.clone());
        Ok(())
    }
    fn stop_helper(&mut self) {
        self.log.push("stop helper".into());
    }
    fn start_helper(&mut self, pools: usize) -> Result<()> {
        self.log.push(format!("start helper {pools}"));
        Ok(())
    }
    fn retry_quarantine(&mut self, pool: &str) -> Result<Value, String> {
        self.log.push(format!("release {pool}"));
        Ok(json!({"ok": true, "retried": []}))
    }
    fn free_gb(&self) -> Option<f64> {
        self.free
    }
}

/// A node: its agent home (joined as n1), root's signed trust for fleet f1 with the owner's key, the state directory.
struct Node {
    _t: tempfile::TempDir,
    w: Where,
}

fn node() -> Node {
    let t = tempfile::Builder::new().prefix("obhs-rec-").tempdir().unwrap();
    let w = Where { agent_home: t.path().join("agent"), registry: t.path().join("hs/pools.json"), journal: t.path().join("hs").join(JOURNAL),
                    result: t.path().join("hs").join(RESULT), trust: t.path().join("update/trust.json"),
                    policy: Some(t.path().join("policy.json")), socket: t.path().join("hs/h.sock"), test: true };
    std::fs::create_dir_all(w.agent_home.join("host-sessions")).unwrap();
    std::fs::write(w.agent_home.join("agent.json"), json!({"node_id": "n1"}).to_string()).unwrap();
    let (key, _) = oarbank_core::owner::sign_ed25519(&OWNER, b"");
    trust(&w, oarbank_core::fleet::Trust::signed(Some("f1".into()), 1, vec![key], 0.0, "test"));
    Node { _t: t, w }
}

fn trust(w: &Where, t: oarbank_core::fleet::Trust) {
    std::fs::create_dir_all(w.trust.parent().unwrap()).unwrap();
    std::fs::write(&w.trust, serde_json::to_vec(&t).unwrap()).unwrap();
}

fn statement(seq: i64, extra: Value) -> Value {
    let mut s = json!({"type": STATEMENT_TYPE, "fleet_id": "f1", "node_id": "n1", "seq": seq, "folders": {}});
    for (k, v) in extra.as_object().unwrap() {
        s[k] = v.clone();
    }
    s
}

/// The agent's request: the statement's text and the signature of `seed` over it.
fn request(w: &Where, s: &Value, seed: &[u8; 32]) {
    let text = serde_json::to_string(s).unwrap();
    let (_, sig) = oarbank_core::owner::sign_ed25519(seed, text.as_bytes());
    std::fs::write(w.request(), json!({"format": 1, "statement": text, "signature": sig}).to_string()).unwrap();
}

/// One run, its journal written as main does.
fn go(w: &Where, m: &mut Fake) -> Outcome {
    if let Some(r) = &m.reg {
        r.save(&w.registry).unwrap();
    }
    let (out, j) = run(w, m, false, 100.0);
    if let Some(j) = j {
        write_atomic(&w.journal, &serde_json::to_vec(&j).unwrap(), 0o600).unwrap();
    }
    out
}

fn code(o: &Outcome) -> &str {
    o.error.as_deref().and_then(|e| e.split(':').next()).unwrap_or("")
}

fn pool(name: &str, n: usize, origin: Origin) -> Pool {
    Pool { name: name.into(), home_max_gb: 50.0, modules: vec![], origin,
           slots: (1..=n).map(|i| Slot { name: format!("obhs-{name}-{i}"), uid: 610 + i as u32, gid: 610 + i as u32,
                                         home: format!("/Users/obhs-{name}-{i}").into() }).collect() }
}

fn registry(pools: Vec<Pool>) -> Registry {
    Registry { version: 1, agent_account: "_oarbank".into(), agent_uid: 499, agent_gid: 499, agent_home: "/agent".into(), pools }
}

/// Plan a declaration against `r` and execute it.
fn apply(r: &mut Option<Registry>, decl: Value, m: &mut Fake) -> BTreeMap<String, String> {
    let p = plan(r.as_ref(), &wants(decl), None);
    execute(r, &p, m)
}

fn wants(v: Value) -> BTreeMap<String, Result<Want, String>> {
    parse_wants(&v).unwrap()
}

#[test]
fn a_statement_signed_by_the_pinned_owner_key_is_applied() {
    let n = node();
    let mut m = Fake::default();
    request(&n.w, &statement(3, json!({"host_session_pools": {"ci": {"slots": 2, "modules": ["ci"], "home_max_gb": 20}}})), &OWNER);
    let out = go(&n.w, &mut m);
    assert_eq!(out.error, None, "{out:?}");
    assert_eq!(out.seq, Some(3));
    assert_eq!(out.pools["ci"], PoolResult { ok: true, error: None, slots: 2 });
    assert_eq!(m.log, ["stop helper", "make obhs-ci-1 602", "make obhs-ci-2 603", "start helper 1"], "ids past the used ones");
    let p = m.reg.as_ref().unwrap().pool("ci").unwrap().clone();
    assert_eq!((p.origin, p.modules.clone(), p.home_max_gb), (Origin::Declared, vec!["ci".to_string()], 20.0));
}

#[test]
fn a_bad_or_foreign_signature_or_no_trust_is_refused() {
    let n = node();
    let s = statement(3, json!({"host_session_pools": {"ci": {"slots": 1}}}));
    // another key
    request(&n.w, &s, &OTHER);
    let mut m = Fake::default();
    assert_eq!(code(&go(&n.w, &mut m)), BAD_SIGNATURE);
    // the statement changed after signing
    request(&n.w, &s, &OWNER);
    let mut r: Value = serde_json::from_slice(&std::fs::read(n.w.request()).unwrap()).unwrap();
    r["statement"] = json!(r["statement"].as_str().unwrap().replace("\"slots\":1", "\"slots\":8"));
    std::fs::write(n.w.request(), r.to_string()).unwrap();
    assert_eq!(code(&go(&n.w, &mut m)), BAD_SIGNATURE);
    // not signed yet
    r["signature"] = Value::Null;
    std::fs::write(n.w.request(), r.to_string()).unwrap();
    assert_eq!(code(&go(&n.w, &mut m)), UNSIGNED);
    // an unsigned fleet, and no trust at all
    request(&n.w, &s, &OWNER);
    trust(&n.w, oarbank_core::fleet::Trust::unsigned(0.0, "test"));
    assert_eq!(code(&go(&n.w, &mut m)), UNSIGNED);
    std::fs::remove_file(&n.w.trust).unwrap();
    let out = go(&n.w, &mut m);
    assert_eq!(code(&out), UNSIGNED);
    assert!(out.pools.is_empty() && m.log.is_empty() && m.reg.is_none(), "nothing changed: {:?}", m.log);
    assert!(!n.w.journal.exists());
}

#[test]
fn replays_and_lower_seqs_are_refused_and_the_same_seq_is_a_no_op() {
    let n = node();
    let mut m = Fake::default();
    request(&n.w, &statement(5, json!({"host_session_pools": {"ci": {"slots": 1}}})), &OWNER);
    let first = go(&n.w, &mut m);
    assert_eq!(first.error, None);
    let made = m.log.len();
    // the same statement again (the agent wrote it again; a restart): the result as it was, nothing done
    let again = go(&n.w, &mut m);
    assert_eq!(again, first);
    assert_eq!(m.log.len(), made);
    // an older statement, signed and all
    request(&n.w, &statement(4, json!({"host_session_pools": {}})), &OWNER);
    let out = go(&n.w, &mut m);
    assert_eq!((code(&out), out.seq), (REPLAY, Some(4)));
    assert_eq!(m.reg.as_ref().unwrap().pools.len(), 1, "the pool stays");
    // the next one applies
    request(&n.w, &statement(6, json!({"host_session_pools": {}})), &OWNER);
    assert_eq!(go(&n.w, &mut m).error, None);
    assert!(m.reg.as_ref().unwrap().pools.is_empty());
}

#[test]
fn another_node_fleet_or_type_is_refused() {
    let n = node();
    let mut m = Fake::default();
    let decl = json!({"host_session_pools": {"ci": {"slots": 1}}});
    let mut s = statement(2, decl.clone());
    s["node_id"] = json!("n2");
    request(&n.w, &s, &OWNER);
    assert_eq!(code(&go(&n.w, &mut m)), WRONG_NODE);
    let mut s = statement(2, decl.clone());
    s["fleet_id"] = json!("f2");
    request(&n.w, &s, &OWNER);
    assert_eq!(code(&go(&n.w, &mut m)), WRONG_FLEET);
    let mut s = statement(2, decl.clone());
    s["type"] = json!("oarbank.release/v1");
    request(&n.w, &s, &OWNER);
    assert_eq!(code(&go(&n.w, &mut m)), BAD_REQUEST);
    // not joined: no node id to check against
    std::fs::write(n.w.agent_home.join("agent.json"), "{}").unwrap();
    request(&n.w, &statement(2, decl), &OWNER);
    assert_eq!(code(&go(&n.w, &mut m)), WRONG_NODE);
    assert!(m.log.is_empty());
    // a request that is not one
    std::fs::write(n.w.request(), "{\"format\": 2}").unwrap();
    assert_eq!(code(&go(&n.w, &mut m)), BAD_REQUEST);
}

#[test]
fn a_journal_per_node_id_never_lets_an_old_seq_back_in() {
    let n = node();
    let mut m = Fake::default();
    request(&n.w, &statement(9, json!({"host_session_pools": {}})), &OWNER);
    assert_eq!(go(&n.w, &mut m).error, None);
    // a re-join: a new node id starts its own seqs
    std::fs::write(n.w.agent_home.join("agent.json"), json!({"node_id": "n9"}).to_string()).unwrap();
    let mut s = statement(1, json!({"host_session_pools": {}}));
    s["node_id"] = json!("n9");
    request(&n.w, &s, &OWNER);
    assert_eq!(go(&n.w, &mut m).error, None);
    // back to n1: its seq 9 still holds
    std::fs::write(n.w.agent_home.join("agent.json"), json!({"node_id": "n1"}).to_string()).unwrap();
    request(&n.w, &statement(8, json!({"host_session_pools": {}})), &OWNER);
    assert_eq!(code(&go(&n.w, &mut m)), REPLAY);
}

#[test]
fn the_managed_policy_can_keep_pools_local() {
    let n = node();
    let mut m = Fake::default();
    request(&n.w, &statement(2, json!({"host_session_pools": {"ci": {"slots": 1}}})), &OWNER);
    std::fs::write(n.w.policy.as_ref().unwrap(), json!({"Settings": {"host_session_pools": "local"}}).to_string()).unwrap();
    assert_eq!(code(&go(&n.w, &mut m)), FORBIDDEN);
    std::fs::write(n.w.policy.as_ref().unwrap(), json!({"host_session_pools": "Local"}).to_string()).unwrap();
    assert_eq!(code(&go(&n.w, &mut m)), FORBIDDEN);
    assert!(m.log.is_empty());
    std::fs::write(n.w.policy.as_ref().unwrap(), json!({"host_session_pools": "declared"}).to_string()).unwrap();
    assert_eq!(go(&n.w, &mut m).error, None);
}

#[test]
fn the_plan_creates_grows_shrinks_updates_and_removes_only_declared_pools() {
    let reg = registry(vec![pool("grow", 1, Origin::Declared), pool("shrink", 3, Origin::Declared), pool("gone", 2, Origin::Declared),
                            pool("mine", 2, Origin::Local), pool("same", 2, Origin::Declared)]);
    let p = plan(Some(&reg), &wants(json!({"new": {"slots": 2}, "grow": {"slots": 3}, "shrink": {"slots": 1, "modules": ["ci"]},
                                           "same": {"slots": 2, "home_max_gb": 50}})), Some(500.0));
    assert!(p.errors.is_empty(), "{:?}", p.errors);
    assert_eq!(p.steps, vec![
        Step::Remove { pool: "gone".into() },
        Step::Shrink { pool: "shrink".into(), from: 3, to: 1 },
        Step::Update { pool: "shrink".into(), modules: vec!["ci".into()], home_max_gb: 50.0 },
        Step::Grow { pool: "grow".into(), from: 1, to: 3 },
        Step::Create { pool: "new".into(), want: Want { slots: 2, modules: vec![], home_max_gb: 50.0 } },
    ], "the local pool `mine` is never in it, `same` needs nothing");
    // an empty declaration removes every declared pool and leaves the local one
    let p = plan(Some(&reg), &wants(json!({})), None);
    assert_eq!(p.steps.iter().map(|s| s.pool()).collect::<Vec<_>>(), ["grow", "shrink", "gone", "same"]);
    assert!(p.steps.iter().all(|s| matches!(s, Step::Remove { .. })));
}

#[test]
fn a_local_pool_is_adopted_only_at_its_exact_size() {
    let reg = registry(vec![pool("oarbank-ci", 2, Origin::Local)]);
    let p = plan(Some(&reg), &wants(json!({"oarbank-ci": {"slots": 2, "modules": ["ci"]}})), None);
    assert_eq!(p.steps, vec![Step::Adopt { pool: "oarbank-ci".into(), modules: vec!["ci".into()], home_max_gb: 50.0 }]);
    let p = plan(Some(&reg), &wants(json!({"oarbank-ci": {"slots": 3}})), None);
    assert!(p.steps.is_empty());
    assert!(p.errors["oarbank-ci"].starts_with(POOL_LOCAL) && p.errors["oarbank-ci"].contains("exactly 2 slots"), "{:?}", p.errors);
    // adopting changes no account: only the registry
    let mut m = Fake::default();
    let mut r = Some(reg);
    let errs = apply(&mut r, json!({"oarbank-ci": {"slots": 2}}), &mut m);
    assert!(errs.is_empty());
    assert_eq!(m.log, ["stop helper", "start helper 1"]);
    assert_eq!(m.reg.unwrap().pools[0].origin, Origin::Declared);
}

#[test]
fn bounds_hold_whatever_the_statement_says() {
    for (decl, why) in [(json!({"ci": {"slots": 9}}), "slots"), (json!({"ci": {"slots": 0}}), "slots"), (json!({"ci": {}}), "slots"),
                        (json!({"ci": {"slots": 1.5}}), "slots"), (json!({"Bad_Name": {"slots": 1}}), "not a pool name"),
                        (json!({"ci": {"slots": 1, "home_max_gb": -1}}), "home_max_gb"),
                        (json!({"ci": {"slots": 1, "home_max_gb": "big"}}), "home_max_gb"),
                        (json!({"ci": {"slots": 1, "modules": ["ok", "no spaces"]}}), "module"),
                        (json!({"ci": {"slots": 1, "modules": "ci"}}), "modules"), (json!({"ci": 2}), "a pool is")] {
        let w = wants(decl.clone());
        let e = w.values().next().unwrap().as_ref().unwrap_err();
        assert!(e.starts_with(POOL_INVALID) && e.contains(why), "{decl}: {e}");
        // refused, left as it is: an existing declared pool of that name is not removed
        let reg = registry(vec![pool("ci", 1, Origin::Declared)]);
        let name = w.keys().next().unwrap().clone();
        assert!(plan(Some(&reg), &w, None).steps.iter().all(|s| s.pool() != name), "{decl}");
    }
    assert!(parse_wants(&json!({"a": {"slots": 1}, "b": {"slots": 1}, "c": {"slots": 1}, "d": {"slots": 1}, "e": {"slots": 1}}))
        .unwrap_err().contains("at most 4"));
    assert!(parse_wants(&json!([1])).is_err());
    // a home bound above the free space, for a new or changed bound only
    let p = plan(None, &wants(json!({"ci": {"slots": 1, "home_max_gb": 80}})), Some(60.0));
    assert!(p.steps.is_empty() && p.errors["ci"].contains("GB free"), "{:?}", p.errors);
    let reg = registry(vec![Pool { home_max_gb: 80.0, ..pool("ci", 1, Origin::Declared) }]);
    assert!(plan(Some(&reg), &wants(json!({"ci": {"slots": 1, "home_max_gb": 80}})), Some(60.0)).errors.is_empty());
}

#[test]
fn too_many_pools_refuse_the_whole_declaration() {
    let n = node();
    let mut m = Fake { reg: Some(registry(vec![pool("ci", 1, Origin::Declared)])), ..Default::default() };
    let five: Value = (0..5).map(|i| (format!("p{i}"), json!({"slots": 1}))).collect::<serde_json::Map<_, _>>().into();
    request(&n.w, &statement(2, json!({"host_session_pools": five})), &OWNER);
    assert_eq!(code(&go(&n.w, &mut m)), BOUNDS);
    assert!(m.log.is_empty());
}

#[test]
fn grow_adds_the_next_numbers_and_shrink_drains_the_highest() {
    let mut m = Fake::default();
    let mut r = Some(registry(vec![pool("ci", 2, Origin::Declared)]));
    assert!(apply(&mut r, json!({"ci": {"slots": 4}}), &mut m).is_empty());
    assert_eq!(m.log, ["stop helper", "make obhs-ci-3 602", "make obhs-ci-4 603", "start helper 1"]);
    m.log.clear();
    assert!(apply(&mut r, json!({"ci": {"slots": 1}}), &mut m).is_empty());
    assert_eq!(m.log, ["stop helper", "delete obhs-ci-4", "delete obhs-ci-3", "delete obhs-ci-2", "start helper 1"]);
    assert_eq!(r.as_ref().unwrap().pools[0].slots.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["obhs-ci-1"]);
    // the last declared pool removed: the helper's job goes
    m.log.clear();
    assert!(apply(&mut r, json!({}), &mut m).is_empty());
    assert_eq!(m.log, ["stop helper", "delete obhs-ci-1", "start helper 0"]);
    // nothing to do: the helper is left alone
    m.log.clear();
    assert!(apply(&mut r, json!({}), &mut m).is_empty());
    assert!(m.log.is_empty());
}

#[test]
fn a_failed_pool_is_reported_kept_as_made_and_tried_again_on_the_same_seq() {
    let n = node();
    let mut m = Fake { fail_make: Some("obhs-ci-2".into()), ..Default::default() };
    request(&n.w, &statement(4, json!({"host_session_pools": {"ci": {"slots": 2}, "vm": {"slots": 1}}})), &OWNER);
    let out = go(&n.w, &mut m);
    assert_eq!(out.error, None);
    assert!(!out.pools["ci"].ok && out.pools["ci"].error.as_deref().unwrap().starts_with(POOL_FAILED), "{out:?}");
    assert_eq!(out.pools["ci"].slots, 1, "the slot it made is recorded");
    assert_eq!(out.pools["vm"], PoolResult { ok: true, error: None, slots: 1 });
    // the same statement again: the failed pool is tried again
    m.fail_make = None;
    let out = go(&n.w, &mut m);
    assert!(out.pools.values().all(|p| p.ok), "{out:?}");
    assert_eq!(out.pools["ci"].slots, 2);
    assert!(m.log.contains(&"make obhs-ci-2 603".to_string()), "the free id between: {:?}", m.log);
}

#[test]
fn a_statement_without_pools_leaves_the_node_alone() {
    let n = node();
    let mut m = Fake { reg: Some(registry(vec![pool("ci", 1, Origin::Declared), pool("mine", 1, Origin::Local)])), ..Default::default() };
    request(&n.w, &statement(2, json!({})), &OWNER);
    let out = go(&n.w, &mut m);
    assert_eq!((out.error.as_deref(), out.pools.len()), (None, 0));
    assert!(m.log.is_empty());
}

#[test]
fn dry_run_prints_the_plan_and_changes_nothing() {
    let n = node();
    let reg = registry(vec![pool("ci", 1, Origin::Declared)]);
    reg.save(&n.w.registry).unwrap();
    let mut m = Fake::default();
    request(&n.w, &statement(2, json!({"host_session_pools": {"ci": {"slots": 3}, "vm": {"slots": 1}},
                                       "host_session_release": {"ci": 1}})), &OWNER);
    let (out, journal) = run(&n.w, &mut m, true, 1.0);
    assert!(journal.is_none() && m.log.is_empty() && m.reg.is_none(), "{:?}", m.log);
    assert_eq!(Registry::load(&n.w.registry).unwrap(), reg);
    assert!(!n.w.journal.exists() && !n.w.result.exists());
    assert_eq!(out.pools["ci"].slots, 1, "the actual size, unchanged");
    assert_eq!(Step::Grow { pool: "ci".into(), from: 1, to: 3 }.to_string(), "grow pool ci from 1 to 3 slots");
    assert!(Step::Create { pool: "vm".into(), want: Want { slots: 1, modules: vec![], home_max_gb: 50.0 } }.to_string()
        .contains("(obhs-vm-1)"));
}

#[test]
fn a_release_is_applied_once_per_rising_number() {
    let n = node();
    let mut m = Fake { reg: Some(registry(vec![pool("ci", 1, Origin::Local)])), ..Default::default() };
    request(&n.w, &statement(2, json!({"host_session_release": {"ci": 1}})), &OWNER);
    go(&n.w, &mut m);
    assert_eq!(m.log, ["release ci"], "a local pool's quarantine is released too: it only cleans again sooner");
    request(&n.w, &statement(3, json!({"host_session_release": {"ci": 1, "vm": 0}})), &OWNER);
    go(&n.w, &mut m);
    assert_eq!(m.log.len(), 1, "release 1 was applied already; 0 is none");
    request(&n.w, &statement(4, json!({"host_session_release": {"ci": 2}})), &OWNER);
    go(&n.w, &mut m);
    assert_eq!(m.log, ["release ci", "release ci"]);
    let j: Journal = serde_json::from_slice(&std::fs::read(&n.w.journal).unwrap()).unwrap();
    assert_eq!((j.nodes["n1"].seq, j.nodes["n1"].release["ci"]), (4, 2));
}

#[test]
fn no_request_keeps_the_last_result() {
    let n = node();
    let mut m = Fake::default();
    let (out, j) = run(&n.w, &mut m, false, 5.0);
    assert_eq!((out.seq, out.error.clone(), j), (None, None, None));
    request(&n.w, &statement(2, json!({"host_session_pools": {"ci": {"slots": 1}}})), &OWNER);
    let applied = go(&n.w, &mut m);
    std::fs::remove_file(n.w.request()).unwrap();
    assert_eq!(run(&n.w, &mut m, false, 9.0).0, applied, "a restart's run reports what was applied");
}

/// The command itself in test mode (no root): the result world-readable, the journal root's alone, the pool's homes
/// made, and the plan printed by --dry-run.
#[cfg(target_os = "macos")]
#[test]
fn the_command_runs_in_test_mode() {
    use std::os::unix::fs::PermissionsExt;
    let _g = crate::host_session::TEST_ENV.lock().unwrap_or_else(|e| e.into_inner());
    let t = tempfile::Builder::new().prefix("obhs-cmd-").tempdir().unwrap();
    std::env::set_var(crate::host_session::TEST_DIR_ENV, t.path());
    let w = Where::from_args(&[]);
    assert_eq!((w.registry.clone(), w.trust.clone(), w.request()),
               (t.path().join("pools.json"), t.path().join("update/trust.json"), t.path().join("agent/host-sessions/request.json")));
    std::fs::create_dir_all(w.agent_home.join("host-sessions")).unwrap();
    std::fs::write(w.agent_home.join("agent.json"), json!({"node_id": "n1"}).to_string()).unwrap();
    let (key, _) = oarbank_core::owner::sign_ed25519(&OWNER, b"");
    trust(&w, oarbank_core::fleet::Trust::signed(Some("f1".into()), 1, vec![key], 0.0, "test"));
    request(&w, &statement(2, json!({"host_session_pools": {"ci": {"slots": 2}}})), &OWNER);
    let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(main(&args(&[])).unwrap(), 2, "--once is required");
    assert_eq!(main(&args(&["--once", "--dry-run"])).unwrap(), 0);
    assert!(!w.registry.exists() && !w.result.exists());
    assert_eq!(main(&args(&["--once"])).unwrap(), 0);
    let reg = Registry::load(&w.registry).unwrap();
    assert_eq!(reg.pools[0].slots.len(), 2);
    assert!(t.path().join("homes/obhs-ci-2").is_dir());
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!((mode(&w.result), mode(&w.journal), mode(&w.registry)), (0o644, 0o600, 0o600));
    let r: Value = serde_json::from_slice(&std::fs::read(&w.result).unwrap()).unwrap();
    assert_eq!(r, json!({"format": 1, "seq": 2, "applied_at": r["applied_at"], "error": null,
                         "pools": {"ci": {"ok": true, "error": null, "slots": 2}}}));
    // refused: exit 1, the result says why
    request(&w, &statement(1, json!({"host_session_pools": {}})), &OWNER);
    assert_eq!(main(&args(&["--once"])).unwrap(), 1);
    let r: Value = serde_json::from_slice(&std::fs::read(&w.result).unwrap()).unwrap();
    assert!(r["error"].as_str().unwrap().starts_with(REPLAY), "{r}");
    std::env::remove_var(crate::host_session::TEST_DIR_ENV);
}
