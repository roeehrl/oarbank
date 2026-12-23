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
    /// the accounts and groups on the machine (by slot name)
    accounts: std::collections::BTreeSet<String>,
    /// a slot whose account cannot be made (its group is made first, then it fails)
    fail_make: Option<String>,
    /// a slot whose account cannot be deleted
    fail_delete: Option<String>,
    /// the helper's start fails
    fail_start: bool,
    /// the helper does not take a release
    fail_release: bool,
    /// the helper's job is loaded
    up: bool,
    free: Option<f64>,
}

impl Ops for Fake {
    fn new_registry(&self) -> Result<Registry> {
        Ok(Registry { version: 1, agent_account: "_oarbank".into(), agent_uid: 499, agent_gid: 499, agent_home: "/agent".into(), pools: vec![],
                      pending: vec![], retired: vec![] })
    }
    fn used_ids(&self) -> Result<Vec<u32>> {
        Ok(vec![600, 601])
    }
    fn taken(&self, name: &str) -> bool {
        self.accounts.contains(name)
    }
    fn home_of(&self, name: &str) -> PathBuf {
        format!("/Users/{name}").into()
    }
    fn make_slot(&mut self, pool: &str, i: usize, id: u32) -> Result<Slot> {
        let name = crate::host_session::pool::slot_name(pool, i);
        // a partial creation: the group is there when the account fails
        self.accounts.insert(name.clone());
        if self.fail_make.as_deref() == Some(name.as_str()) {
            self.log.push(format!("partly made {name}"));
            bail!("dscl -create /Users/{name}: eDSPermissionError");
        }
        self.log.push(format!("make {name} {id}"));
        Ok(Slot { name: name.clone(), uid: id, gid: id, home: format!("/Users/{name}").into() })
    }
    fn delete_slot(&mut self, _pool: &str, slot: &Slot) -> Result<()> {
        if self.fail_delete.as_deref() == Some(slot.name.as_str()) {
            bail!("dscl -delete /Users/{}: eDSPermissionError", slot.name);
        }
        // a slot already gone is fine (a retry)
        self.accounts.remove(&slot.name);
        self.log.push(format!("delete {}", slot.name));
        Ok(())
    }
    fn save(&mut self, reg: &Registry) -> Result<()> {
        self.reg = Some(reg.clone());
        Ok(())
    }
    fn stop_helper(&mut self) {
        self.up = false;
        self.log.push("stop helper".into());
    }
    fn start_helper(&mut self, pools: usize) -> Result<()> {
        self.log.push(format!("start helper {pools}"));
        if self.fail_start {
            bail!("launchctl bootstrap: 5: Input/output error");
        }
        self.up = pools > 0;
        Ok(())
    }
    fn helper_up(&self) -> bool {
        self.up
    }
    fn retry_quarantine(&mut self, pool: &str) -> Result<Value, String> {
        self.log.push(format!("release {pool}"));
        if self.fail_release {
            return Err("the helper's answer: timed out".into());
        }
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

/// Root's trust (the test's own account's in test mode): its directory 0711, the file 0644.
fn trust(w: &Where, t: oarbank_core::fleet::Trust) {
    use std::os::unix::fs::PermissionsExt;
    let d = w.trust.parent().unwrap();
    std::fs::create_dir_all(d).unwrap();
    std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o711)).unwrap();
    std::fs::write(&w.trust, serde_json::to_vec(&t).unwrap()).unwrap();
    std::fs::set_permissions(&w.trust, std::fs::Permissions::from_mode(0o644)).unwrap();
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
    go_at(w, m, 100.0)
}

fn go_at(w: &Where, m: &mut Fake, now: f64) -> Outcome {
    if let Some(r) = &m.reg {
        r.save(&w.registry).unwrap();
    }
    let (out, j) = run(w, m, false, now);
    if let Some(j) = j {
        write_atomic(&w.journal, &serde_json::to_vec(&j).unwrap(), 0o600).unwrap();
    }
    out
}

fn journal(w: &Where) -> Journal {
    load_journal(&w.journal)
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
    Registry { version: 1, agent_account: "_oarbank".into(), agent_uid: 499, agent_gid: 499, agent_home: "/agent".into(), pools, pending: vec![], retired: vec![] }
}

/// Plan a declaration against `r` and execute it.
fn apply(r: &mut Option<Registry>, decl: Value, m: &mut Fake) -> BTreeMap<String, String> {
    let p = plan(r.as_ref(), &wants(decl), None);
    execute(r, &p, m).errors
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
    assert_eq!(m.log, ["make obhs-ci-1 602", "make obhs-ci-2 603", "start helper 1"], "ids past the used ones; nothing deleted, so \
               the helper was not stopped first");
    assert!(m.reg.as_ref().unwrap().pending.is_empty());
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

/// A machine that moved to another coordinator without leaving: root's trust still names the old fleet and its keys.
/// The refusal names both fleets and the repair (of the unverified statement, its fleet id only, and only a plain one).
#[test]
fn a_trust_pinned_to_another_fleet_is_named_in_the_refusal() {
    let n = node();
    let mut m = Fake::default();
    let err = |o: &Outcome| o.error.clone().unwrap_or_default();
    // the new fleet's owner signed a statement for fleet f2; root's trust is f1's
    let mut s = statement(2, json!({"host_session_pools": {"ci": {"slots": 1}}}));
    s["fleet_id"] = json!("f2");
    request(&n.w, &s, &OTHER);
    let out = go(&n.w, &mut m);
    assert_eq!((code(&out), out.seq), (BAD_SIGNATURE, None));
    let e = err(&out);
    assert!(e.contains("no owner key pinned in the update trust signed this statement; the update trust is pinned to fleet f1, \
                        but the statement names fleet f2"), "{e}");
    assert!(e.contains("oarbank-node leave") && e.contains("--fleet f2"), "{e}");
    // a statement naming a fleet that is not a plain id: not echoed; the agent's own fleet is named instead
    s["fleet_id"] = json!("f2\u{1b}[31m; rm -rf /");
    request(&n.w, &s, &OTHER);
    let e = err(&go(&n.w, &mut m));
    assert!(!e.contains("rm -rf") && !e.contains("but the statement names"), "{e}");
    assert!(!e.contains("agent belongs to"), "the agent's agent.json names no fleet: nothing to compare: {e}");
    std::fs::write(n.w.agent_home.join("agent.json"), json!({"node_id": "n1", "coordinator_trust": {"fleet_id": "f2"}}).to_string()).unwrap();
    let e = err(&go(&n.w, &mut m));
    assert!(e.contains("the update trust is pinned to fleet f1, but this node's agent belongs to fleet f2"), "{e}");
    // the agent is f1's and the statement names f1: a plain bad signature
    std::fs::write(n.w.agent_home.join("agent.json"), json!({"node_id": "n1", "coordinator_trust": {"fleet_id": "f1"}}).to_string()).unwrap();
    request(&n.w, &statement(2, json!({})), &OTHER);
    assert_eq!(err(&go(&n.w, &mut m)), format!("{BAD_SIGNATURE}: no owner key pinned in the update trust signed this statement"));
    // signed by the pinned key but for another fleet (an owner whose keys serve both): WRONG_FLEET, both fleets named
    s["fleet_id"] = json!("f2");
    request(&n.w, &s, &OWNER);
    let out = go(&n.w, &mut m);
    assert_eq!(code(&out), WRONG_FLEET);
    assert!(err(&out).contains("the update trust is pinned to fleet f1, but the statement names fleet f2"), "{}", err(&out));
    assert!(m.log.is_empty() && m.reg.is_none(), "nothing changed: {:?}", m.log);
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
fn the_node_id_is_pinned_at_the_first_statement_and_agent_json_cannot_switch_it() {
    let n = node();
    let mut m = Fake::default();
    request(&n.w, &statement(9, json!({"host_session_pools": {}})), &OWNER);
    assert_eq!(go(&n.w, &mut m).error, None);
    assert_eq!((journal(&n.w).node_id.as_deref(), journal(&n.w).seq), (Some("n1"), 9));
    // a compromised agent switches agent.json to another node and hands root that node's old signed statement
    std::fs::write(n.w.agent_home.join("agent.json"), json!({"node_id": "n9"}).to_string()).unwrap();
    let mut s = statement(1, json!({"host_session_pools": {"ci": {"slots": 1}}}));
    s["node_id"] = json!("n9");
    request(&n.w, &s, &OWNER);
    let out = go(&n.w, &mut m);
    assert_eq!(code(&out), WRONG_NODE);
    assert!(out.error.as_deref().unwrap().contains("repin"), "{out:?}");
    assert!(m.log.is_empty());
    // the pinned node's statements still apply, whatever agent.json says
    request(&n.w, &statement(10, json!({"host_session_pools": {}})), &OWNER);
    assert_eq!(go(&n.w, &mut m).error, None);
    // and an older one of its own is a replay
    request(&n.w, &statement(8, json!({"host_session_pools": {}})), &OWNER);
    assert_eq!(code(&go(&n.w, &mut m)), REPLAY);
    // root unpins (leave, repin): the new node id applies from its own seq 1, and pins
    assert_eq!(unpin(&n.w.journal).unwrap().as_deref(), Some("n1"));
    assert_eq!(unpin(&n.w.journal).unwrap(), None, "nothing pinned any more");
    request(&n.w, &s, &OWNER);
    assert_eq!(go(&n.w, &mut m).error, None);
    assert_eq!((journal(&n.w).node_id.as_deref(), journal(&n.w).seq), (Some("n9"), 1));
    // switching back after another unpin: n1's old statements stay refused, its newer ones apply
    unpin(&n.w.journal).unwrap();
    std::fs::write(n.w.agent_home.join("agent.json"), json!({"node_id": "n1"}).to_string()).unwrap();
    request(&n.w, &statement(10, json!({"host_session_pools": {}})), &OWNER);
    assert_eq!(code(&go(&n.w, &mut m)), REPLAY);
    request(&n.w, &statement(11, json!({"host_session_pools": {}})), &OWNER);
    assert_eq!(go(&n.w, &mut m).error, None);
    assert_eq!(journal(&n.w).retired, BTreeMap::from([("n1".to_string(), 10), ("n9".to_string(), 1)]));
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
        Step::Create { pool: "new".into(), want: Want { slots: 2, modules: vec![], home_max_gb: 50.0, adopt: false } },
    ], "the local pool `mine` is never in it, `same` needs nothing");
    // an empty declaration removes every declared pool and leaves the local one
    let p = plan(Some(&reg), &wants(json!({})), None);
    assert_eq!(p.steps.iter().map(|s| s.pool()).collect::<Vec<_>>(), ["grow", "shrink", "gone", "same"]);
    assert!(p.steps.iter().all(|s| matches!(s, Step::Remove { .. })));
}

#[test]
fn a_local_pool_is_adopted_only_when_the_owner_adopts_it_at_its_exact_size() {
    let reg = registry(vec![pool("oarbank-ci", 2, Origin::Local)]);
    // a plain declaration of the same name and size never takes the administrator's pool over
    let p = plan(Some(&reg), &wants(json!({"oarbank-ci": {"slots": 2, "modules": ["ci"]}})), None);
    assert!(p.steps.is_empty());
    assert!(p.errors["oarbank-ci"].starts_with(POOL_LOCAL) && p.errors["oarbank-ci"].contains("adopt"), "{:?}", p.errors);
    let p = plan(Some(&reg), &wants(json!({"oarbank-ci": {"slots": 2, "adopt": false}})), None);
    assert!(p.steps.is_empty() && p.errors["oarbank-ci"].starts_with(POOL_LOCAL));
    // adopted explicitly: at its exact size only
    let p = plan(Some(&reg), &wants(json!({"oarbank-ci": {"slots": 2, "modules": ["ci"], "adopt": true}})), None);
    assert_eq!(p.steps, vec![Step::Adopt { pool: "oarbank-ci".into(), modules: vec!["ci".into()], home_max_gb: 50.0 }]);
    let p = plan(Some(&reg), &wants(json!({"oarbank-ci": {"slots": 3, "adopt": true}})), None);
    assert!(p.steps.is_empty());
    assert!(p.errors["oarbank-ci"].starts_with(POOL_LOCAL) && p.errors["oarbank-ci"].contains("exactly 2 slots"), "{:?}", p.errors);
    assert!(wants(json!({"x": {"slots": 1, "adopt": "yes"}}))["x"].as_ref().unwrap_err().contains("adopt"));
    // adopting changes no account: only the registry, and the helper restarts on it
    let mut m = Fake::default();
    let mut r = Some(reg);
    let errs = apply(&mut r, json!({"oarbank-ci": {"slots": 2, "adopt": true}}), &mut m);
    assert!(errs.is_empty());
    assert_eq!(m.log, ["start helper 1"]);
    assert_eq!(m.reg.unwrap().pools[0].origin, Origin::Declared);
    // the flag kept in the entry afterwards: ignored on a declared pool (a resize applies as usual)
    let p = plan(r.as_ref(), &wants(json!({"oarbank-ci": {"slots": 3, "adopt": true}})), None);
    assert_eq!(p.steps, vec![Step::Grow { pool: "oarbank-ci".into(), from: 2, to: 3 }]);
}

#[test]
fn bounds_hold_whatever_the_statement_says() {
    for (decl, why) in [(json!({"ci": {"slots": 9}}), "slots"), (json!({"ci": {"slots": 0}}), "slots"), (json!({"ci": {}}), "slots"),
                        (json!({"ci": {"slots": 1.5}}), "slots"), (json!({"Bad_Name": {"slots": 1}}), "not a pool name"),
                        (json!({"ci": {"slots": 1, "home_max_gb": -1}}), "home_max_gb"),
                        (json!({"ci": {"slots": 1, "home_max_gb": "big"}}), "home_max_gb"),
                        (json!({"ci": {"slots": 1, "modules": ["ok", "no spaces"]}}), "module"),
                        (json!({"ci": {"slots": 1, "modules": "ci"}}), "modules"), (json!({"ci": 2}), "a pool is"),
                        (json!({"ci": {"slots": 1, "home_max_gb": 4097}}), "home_max_gb"),
                        (json!({"ci": {"slots": 1, "modules": ["m".repeat(65)]}}), "module")] {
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
    // the coordinator's own bounds are accepted
    let w = wants(json!({"ci": {"slots": 8, "home_max_gb": 4096, "modules": ["m".repeat(64)]}}));
    assert_eq!(w["ci"].as_ref().unwrap().home_max_gb, 4096.0);
    // a home bound above the free space, for a new or changed bound only
    let p = plan(None, &wants(json!({"ci": {"slots": 1, "home_max_gb": 80}})), Some(60.0));
    assert!(p.steps.is_empty() && p.errors["ci"].contains("GB free"), "{:?}", p.errors);
    let reg = registry(vec![Pool { home_max_gb: 80.0, ..pool("ci", 1, Origin::Declared) }]);
    assert!(plan(Some(&reg), &wants(json!({"ci": {"slots": 1, "home_max_gb": 80}})), Some(60.0)).errors.is_empty());
}

#[test]
fn too_many_pools_refuse_the_whole_declaration() {
    let n = node();
    let mut m = Fake { reg: Some(registry(vec![pool("ci", 1, Origin::Declared)])), up: true, ..Default::default() };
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
    assert_eq!(m.log, ["make obhs-ci-3 602", "make obhs-ci-4 603", "start helper 1"]);
    m.log.clear();
    assert!(apply(&mut r, json!({"ci": {"slots": 1}}), &mut m).is_empty());
    assert_eq!(m.log, ["stop helper", "delete obhs-ci-4", "delete obhs-ci-3", "delete obhs-ci-2", "start helper 1"]);
    assert_eq!(r.as_ref().unwrap().pools[0].slots.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["obhs-ci-1"]);
    // the deleted slots' ids are retired, and growing again never hands them out
    assert_eq!(r.as_ref().unwrap().retired, vec![602, 603, 612]);
    m.log.clear();
    assert!(apply(&mut r, json!({"ci": {"slots": 2}}), &mut m).is_empty());
    assert_eq!(m.log, ["make obhs-ci-2 604", "start helper 1"]);
    assert!(apply(&mut r, json!({"ci": {"slots": 1}}), &mut m).is_empty());
    // the last declared pool removed: the helper's job goes, and every id it had is retired
    m.log.clear();
    assert!(apply(&mut r, json!({}), &mut m).is_empty());
    assert_eq!(m.log, ["stop helper", "delete obhs-ci-1", "start helper 0"]);
    assert_eq!(r.as_ref().unwrap().retired, vec![602, 603, 604, 611, 612]);
    m.log.clear();
    assert!(apply(&mut r, json!({"vm": {"slots": 1}}), &mut m).is_empty());
    assert_eq!(m.log, ["make obhs-vm-1 605", "start helper 1"], "another pool never gets a retired id");
    assert!(apply(&mut r, json!({}), &mut m).is_empty());
    // nothing to do: the helper is left alone
    m.log.clear();
    assert!(apply(&mut r, json!({}), &mut m).is_empty());
    assert!(m.log.is_empty());
}

#[test]
fn a_failed_pool_is_reported_rolled_back_and_tried_again_on_the_same_seq_with_a_growing_delay() {
    let n = node();
    let mut m = Fake { fail_make: Some("obhs-ci-2".into()), up: true, ..Default::default() };
    request(&n.w, &statement(4, json!({"host_session_pools": {"ci": {"slots": 2}, "vm": {"slots": 1}}})), &OWNER);
    let out = go_at(&n.w, &mut m, 100.0);
    assert_eq!(out.error, None);
    assert!(!out.pools["ci"].ok && out.pools["ci"].error.as_deref().unwrap().starts_with(POOL_FAILED), "{out:?}");
    assert_eq!(out.pools["ci"].slots, 1, "the slot it made is recorded");
    assert_eq!(out.pools["vm"], PoolResult { ok: true, error: None, slots: 1 });
    // what the failed creation made is deleted again, and no pending record is left
    assert!(m.log.contains(&"delete obhs-ci-2".to_string()) && !m.accounts.contains("obhs-ci-2"), "{:?}", m.log);
    assert!(m.reg.as_ref().unwrap().pending.is_empty());
    let j = journal(&n.w);
    assert_eq!((j.retry.failures, j.retry.after), (1, 100.0 + RETRY_FIRST_S));
    // the same statement again before its delay (the 5-minute poll, a restart): nothing done, the helper left alone
    m.fail_make = None;
    m.log.clear();
    assert_eq!(go_at(&n.w, &mut m, 200.0), out);
    assert!(m.log.is_empty(), "{:?}", m.log);
    // it still fails after the delay: the next delay is twice as long, and a failing create never stops the helper
    m.fail_make = Some("obhs-ci-2".into());
    go_at(&n.w, &mut m, 500.0);
    assert!(!m.log.contains(&"stop helper".to_string()), "{:?}", m.log);
    let j = journal(&n.w);
    assert_eq!((j.retry.failures, j.retry.after), (2, 500.0 + 2.0 * RETRY_FIRST_S));
    assert_eq!(retry_delay(30), RETRY_MAX_S);
    // after the delay it is tried again and converges
    m.fail_make = None;
    let out = go_at(&n.w, &mut m, 1200.0);
    assert!(out.pools.values().all(|p| p.ok), "{out:?}");
    assert_eq!(out.pools["ci"].slots, 2);
    // the ids the two failed creations had (603, then 605) are retired: never given again, the next free one is
    assert_eq!(m.reg.as_ref().unwrap().retired, vec![603, 605]);
    assert!(m.log.contains(&"make obhs-ci-2 606".to_string()), "a new id, not a failed one's: {:?}", m.log);
    assert_eq!(journal(&n.w).retry, Retry::default());
}

#[test]
fn a_changed_request_for_a_failed_seq_runs_at_once() {
    let n = node();
    let mut m = Fake { fail_make: Some("obhs-ci-1".into()), up: true, ..Default::default() };
    let s = statement(4, json!({"host_session_pools": {"ci": {"slots": 1}}}));
    request(&n.w, &s, &OWNER);
    go_at(&n.w, &mut m, 100.0);
    m.fail_make = None;
    // the same statement signed again (a new signature): another request
    let text = serde_json::to_string(&s).unwrap() + " ";
    let (_, sig) = oarbank_core::owner::sign_ed25519(&OWNER, text.as_bytes());
    std::fs::write(n.w.request(), json!({"format": 1, "statement": text, "signature": sig}).to_string()).unwrap();
    assert!(go_at(&n.w, &mut m, 101.0).pools["ci"].ok);
}

#[test]
fn a_statement_without_pools_leaves_the_node_alone() {
    let n = node();
    let mut m = Fake { reg: Some(registry(vec![pool("ci", 1, Origin::Declared), pool("mine", 1, Origin::Local)])), up: true, ..Default::default() };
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
    assert!(Step::Create { pool: "vm".into(), want: Want { slots: 1, modules: vec![], home_max_gb: 50.0, adopt: false } }.to_string()
        .contains("(obhs-vm-1)"));
}

#[test]
fn a_release_is_applied_once_per_rising_number() {
    let n = node();
    let mut m = Fake { reg: Some(registry(vec![pool("ci", 1, Origin::Local)])), up: true, ..Default::default() };
    request(&n.w, &statement(2, json!({"host_session_release": {"ci": 1}})), &OWNER);
    go(&n.w, &mut m);
    assert_eq!(m.log, ["release ci"], "a local pool's quarantine is released too: it only cleans again sooner");
    request(&n.w, &statement(3, json!({"host_session_release": {"ci": 1, "vm": 0}})), &OWNER);
    go(&n.w, &mut m);
    assert_eq!(m.log.len(), 1, "release 1 was applied already; 0 is none");
    request(&n.w, &statement(4, json!({"host_session_release": {"ci": 2}})), &OWNER);
    go(&n.w, &mut m);
    assert_eq!(m.log, ["release ci", "release ci"]);
    let j = journal(&n.w);
    assert_eq!((j.seq, j.release["ci"]), (4, 2));
}

#[test]
fn a_release_the_helper_did_not_take_is_not_recorded_and_fails_its_pool() {
    let n = node();
    let mut m = Fake { reg: Some(registry(vec![pool("ci", 1, Origin::Local)])), up: true, fail_release: true, ..Default::default() };
    request(&n.w, &statement(2, json!({"host_session_release": {"ci": 1}})), &OWNER);
    let out = go(&n.w, &mut m);
    let p = &out.pools["ci"];
    assert!(!p.ok && p.error.as_deref().unwrap().starts_with(POOL_FAILED) && p.error.as_deref().unwrap().contains("release 1"), "{out:?}");
    assert_eq!((p.slots, out.seq), (1, Some(2)));
    assert!(!journal(&n.w).release.contains_key("ci"), "not applied: the next run asks again");
    // the helper takes it the next time (after the delay)
    m.fail_release = false;
    let out = go_at(&n.w, &mut m, 100.0 + RETRY_FIRST_S);
    assert!(out.error.is_none() && out.pools.is_empty(), "{out:?}");
    assert_eq!(journal(&n.w).release["ci"], 1);
    // a run that (re)starts the helper records the release without asking: its start cleans every slot
    let mut m = Fake { reg: Some(registry(vec![pool("ci", 2, Origin::Declared)])), up: true, fail_release: true, ..Default::default() };
    request(&n.w, &statement(3, json!({"host_session_pools": {"ci": {"slots": 1}}, "host_session_release": {"ci": 2}})), &OWNER);
    let out = go(&n.w, &mut m);
    assert!(out.pools["ci"].ok, "{out:?}");
    assert!(!m.log.contains(&"release ci".to_string()), "{:?}", m.log);
    assert_eq!(journal(&n.w).release["ci"], 2);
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
    request(&w, &statement(2, json!({"host_session_pools": {"ci": {"slots": 2, "home_max_gb": 1}}})), &OWNER);
    let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(main(&args(&[])).unwrap(), 2, "--once is required");
    assert_eq!(main(&args(&["--once", "--dry-run"])).unwrap(), 0);
    assert!(!w.registry.exists() && !w.result.exists());
    // the lock of the run before: another test's child holds a copy of it until it runs, and a run that finds it taken
    // does nothing
    let settled = || while lock(t.path()).unwrap().is_none() {
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    settled();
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
    settled();
    assert_eq!(main(&args(&["--once"])).unwrap(), 1);
    let r: Value = serde_json::from_slice(&std::fs::read(&w.result).unwrap()).unwrap();
    assert!(r["error"].as_str().unwrap().starts_with(REPLAY), "{r}");
    std::env::remove_var(crate::host_session::TEST_DIR_ENV);
}

#[test]
fn nothing_of_an_unverified_statement_reaches_the_result() {
    let n = node();
    let mut m = Fake::default();
    request(&n.w, &statement(77, json!({"host_session_pools": {"ci": {"slots": 1}}})), &OWNER);
    let mut r: Value = serde_json::from_slice(&std::fs::read(n.w.request()).unwrap()).unwrap();
    r["signature"] = json!(r["signature"].as_str().unwrap().replace('A', "B"));
    std::fs::write(n.w.request(), r.to_string()).unwrap();
    let out = go(&n.w, &mut m);
    assert_eq!((code(&out), out.seq), (BAD_SIGNATURE, None));
    std::fs::write(n.w.policy.as_ref().unwrap(), json!({"host_session_pools": "local"}).to_string()).unwrap();
    assert_eq!(go(&n.w, &mut m).seq, None);
}

#[cfg(unix)]
#[test]
fn root_reads_no_link_fifo_hard_link_or_oversized_file_from_the_agent_home() {
    use std::os::unix::fs::symlink;
    let n = node();
    let mut m = Fake::default();
    let other = n.w.agent_home.parent().unwrap().join("elsewhere");
    std::fs::create_dir_all(&other).unwrap();
    request(&n.w, &statement(2, json!({"host_session_pools": {"ci": {"slots": 1}}})), &OWNER);
    let good = std::fs::read(n.w.request()).unwrap();
    // the request a link to another file (even a validly signed one)
    std::fs::write(other.join("request.json"), &good).unwrap();
    std::fs::remove_file(n.w.request()).unwrap();
    symlink(other.join("request.json"), n.w.request()).unwrap();
    let out = go(&n.w, &mut m);
    assert!(code(&out) == BAD_REQUEST && out.error.as_deref().unwrap().contains("symbolic link"), "{out:?}");
    // its directory a link
    std::fs::remove_file(n.w.request()).unwrap();
    std::fs::remove_dir(n.w.agent_home.join("host-sessions")).unwrap();
    symlink(&other, n.w.agent_home.join("host-sessions")).unwrap();
    let out = go(&n.w, &mut m);
    assert_eq!(code(&out), BAD_REQUEST, "{out:?}");
    std::fs::remove_file(n.w.agent_home.join("host-sessions")).unwrap();
    std::fs::create_dir(n.w.agent_home.join("host-sessions")).unwrap();
    // a FIFO: refused at once, never blocking the job
    let c = std::ffi::CString::new(n.w.request().as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    let out = go(&n.w, &mut m);
    assert!(code(&out) == BAD_REQUEST && out.error.as_deref().unwrap().contains("not a regular file"), "{out:?}");
    std::fs::remove_file(n.w.request()).unwrap();
    // another file hard-linked in
    std::fs::hard_link(other.join("request.json"), n.w.request()).unwrap();
    let out = go(&n.w, &mut m);
    assert!(code(&out) == BAD_REQUEST && out.error.as_deref().unwrap().contains("links"), "{out:?}");
    std::fs::remove_file(n.w.request()).unwrap();
    // too large
    std::fs::write(n.w.request(), vec![b' '; MAX_REQUEST as usize + 1]).unwrap();
    let out = go(&n.w, &mut m);
    assert!(code(&out) == BAD_REQUEST && out.error.as_deref().unwrap().contains("larger than"), "{out:?}");
    assert!(m.log.is_empty() && m.reg.is_none());
    // agent.json a link: no node id is read through it
    std::fs::write(n.w.request(), &good).unwrap();
    std::fs::write(other.join("agent.json"), json!({"node_id": "n1"}).to_string()).unwrap();
    std::fs::remove_file(n.w.agent_home.join("agent.json")).unwrap();
    symlink(other.join("agent.json"), n.w.agent_home.join("agent.json")).unwrap();
    assert_eq!(code(&go(&n.w, &mut m)), WRONG_NODE);
    // the plain files are read
    std::fs::remove_file(n.w.agent_home.join("agent.json")).unwrap();
    std::fs::write(n.w.agent_home.join("agent.json"), json!({"node_id": "n1"}).to_string()).unwrap();
    assert_eq!(go(&n.w, &mut m).error, None);
    // no request directory at all: nothing to do
    assert_eq!(read_untrusted(&n.w.agent_home, &["nowhere", "request.json"], 10).unwrap(), None);
}

#[cfg(unix)]
#[test]
fn the_trust_must_be_roots_alone_and_name_the_fleet() {
    use std::os::unix::fs::PermissionsExt;
    let n = node();
    let mut m = Fake::default();
    request(&n.w, &statement(2, json!({"host_session_pools": {"ci": {"slots": 1}}})), &OWNER);
    let set = |p: &Path, mode: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    // writable by others: the file, then its directory
    set(&n.w.trust, 0o664);
    let out = go(&n.w, &mut m);
    assert!(code(&out) == UNSIGNED && out.error.as_deref().unwrap().contains("only root may write"), "{out:?}");
    set(&n.w.trust, 0o644);
    let dir = n.w.trust.parent().unwrap().to_path_buf();
    set(&dir, 0o777);
    assert_eq!(code(&go(&n.w, &mut m)), UNSIGNED);
    set(&dir, 0o711);
    // a link to a trust elsewhere
    let real = dir.parent().unwrap().join("trust-elsewhere.json");
    std::fs::rename(&n.w.trust, &real).unwrap();
    std::os::unix::fs::symlink(&real, &n.w.trust).unwrap();
    assert_eq!(code(&go(&n.w, &mut m)), UNSIGNED);
    std::fs::remove_file(&n.w.trust).unwrap();
    // no fleet id: a statement cannot be bound to this fleet
    let (key, _) = oarbank_core::owner::sign_ed25519(&OWNER, b"");
    trust(&n.w, oarbank_core::fleet::Trust::signed(None, 1, vec![key.clone()], 0.0, "test"));
    let out = go(&n.w, &mut m);
    assert!(code(&out) == UNSIGNED && out.error.as_deref().unwrap().contains("fleet id"), "{out:?}");
    assert!(m.log.is_empty());
    trust(&n.w, oarbank_core::fleet::Trust::signed(Some("f1".into()), 1, vec![key], 0.0, "test"));
    assert_eq!(go(&n.w, &mut m).error, None);
}

#[test]
fn an_account_this_node_did_not_make_is_never_taken_over_or_deleted() {
    let mut m = Fake::default();
    m.accounts.insert("obhs-ci-1".into());
    let mut r = None;
    let errs = apply(&mut r, json!({"ci": {"slots": 1}}), &mut m);
    assert!(errs["ci"].contains("exists already"), "{errs:?}");
    assert!(m.accounts.contains("obhs-ci-1") && !m.log.iter().any(|l| l.starts_with("delete")), "{:?}", m.log);
    let r = r.unwrap();
    assert!(r.pools.is_empty() && r.pending.is_empty(), "{r:?}");
}

#[test]
fn unfinished_slots_are_finished_by_the_next_run() {
    let n = node();
    let slot = |name: &str, id: u32| Slot { name: name.into(), uid: id, gid: id, home: format!("/Users/{name}").into() };
    // a crash mid-creation of ci-2 and mid-deletion of ci-3 (no request at all: root's own record is enough)
    let mut reg = registry(vec![pool("ci", 1, Origin::Declared)]);
    reg.pending = vec![Pending { pool: "ci".into(), op: PendingOp::Create, slot: slot("obhs-ci-2", 650) },
                       Pending { pool: "ci".into(), op: PendingOp::Delete, slot: slot("obhs-ci-3", 651) }];
    let mut m = Fake { reg: Some(reg.clone()), up: true, fail_delete: Some("obhs-ci-3".into()), ..Default::default() };
    m.accounts.extend(["obhs-ci-1".to_string(), "obhs-ci-2".into(), "obhs-ci-3".into()]);
    let out = go(&n.w, &mut m);
    assert_eq!(m.log, ["delete obhs-ci-2"]);
    assert!(out.error.as_deref().unwrap().starts_with(POOL_FAILED) && out.error.as_deref().unwrap().contains("obhs-ci-3"), "{out:?}");
    assert_eq!(m.reg.as_ref().unwrap().pending.len(), 1, "the one that failed stays recorded");
    // the next run finishes it
    m.fail_delete = None;
    let out = go(&n.w, &mut m);
    assert_eq!(out.error, None);
    assert!(m.reg.as_ref().unwrap().pending.is_empty() && m.accounts == ["obhs-ci-1".to_string()].into());
    assert_eq!(m.reg.as_ref().unwrap().pools[0].slots.len(), 1, "the pool's own slot is left alone");
    // both finished slots' ids are retired (the rolled-back creation's too: something may have run as it)
    assert_eq!(m.reg.as_ref().unwrap().retired, vec![650, 651]);
}

#[test]
fn a_deletion_that_fails_leaves_a_record_and_a_create_whose_rollback_fails_too() {
    // shrink: the slot leaves the pool, its pending record stays while its deletion fails
    let mut m = Fake { fail_delete: Some("obhs-ci-2".into()), ..Default::default() };
    let mut r = Some(registry(vec![pool("ci", 2, Origin::Declared)]));
    let errs = apply(&mut r, json!({"ci": {"slots": 1}}), &mut m);
    assert!(errs["ci"].starts_with(POOL_FAILED), "{errs:?}");
    let reg = r.as_ref().unwrap();
    assert_eq!((reg.pools[0].slots.len(), reg.pending.len(), reg.pending[0].op), (1, 1, PendingOp::Delete));
    assert_eq!(reg.retired, vec![612], "retired with the pending record, before its account is touched");
    assert_eq!(m.log.last().unwrap(), "start helper 1", "the helper restarts after it was stopped: {:?}", m.log);
    // a creation that fails, and whose rollback fails: recorded for the next run
    let mut m = Fake { fail_make: Some("obhs-vm-1".into()), fail_delete: Some("obhs-vm-1".into()), ..Default::default() };
    let mut r = None;
    let errs = apply(&mut r, json!({"vm": {"slots": 1}}), &mut m);
    assert!(errs["vm"].contains("could not be deleted again"), "{errs:?}");
    let reg = r.unwrap();
    assert!(reg.pools.is_empty());
    assert_eq!((reg.pending.len(), reg.pending[0].op, reg.pending[0].slot.uid), (1, PendingOp::Create, 602));
    assert_eq!(reg.retired, vec![602]);
}

#[test]
fn the_helper_is_started_at_the_end_of_every_run_while_pools_exist() {
    let n = node();
    // a crash between the helper's stop and its start: the next run (no request) starts it
    let mut m = Fake { reg: Some(registry(vec![pool("ci", 1, Origin::Declared)])), ..Default::default() };
    let out = go(&n.w, &mut m);
    assert_eq!((out.error.clone(), m.log.clone()), (None, vec!["start helper 1".to_string()]));
    // up: left alone
    m.log.clear();
    go(&n.w, &mut m);
    assert!(m.log.is_empty());
    // it does not start: the result says so
    m.up = false;
    m.fail_start = true;
    let out = go(&n.w, &mut m);
    assert!(out.error.as_deref().unwrap().starts_with(&format!("{POOL_FAILED}: helper did not start: ")), "{out:?}");
    // no pools: nothing to start
    let n = node();
    let mut m = Fake::default();
    go(&n.w, &mut m);
    assert!(m.log.is_empty());
}

#[test]
fn a_failed_helper_start_after_changes_fails_the_run() {
    let n = node();
    let mut m = Fake { fail_start: true, ..Default::default() };
    request(&n.w, &statement(2, json!({"host_session_pools": {"ci": {"slots": 1}}})), &OWNER);
    let out = go(&n.w, &mut m);
    assert!(out.pools["ci"].ok, "the pool itself was made: {out:?}");
    assert!(out.error.as_deref().unwrap().starts_with(&format!("{POOL_FAILED}: helper did not start: ")), "{out:?}");
    assert_eq!(m.log.iter().filter(|l| l.starts_with("start helper")).count(), 1, "one attempt per run: {:?}", m.log);
    // the statement converged: the next runs only start the helper, they do not redo the pools or stop the helper
    m.fail_start = false;
    m.log.clear();
    let out = go(&n.w, &mut m);
    assert_eq!((out.error, m.log.clone()), (None, vec!["start helper 1".to_string()]));
}

#[test]
fn a_slots_home_is_deleted_only_at_its_own_path_and_never_through_a_link() {
    use crate::host_session::pool::check_home;
    let t = tempfile::Builder::new().prefix("obhs-home-").tempdir().unwrap();
    let homes = t.path().join("homes");
    std::fs::create_dir_all(homes.join("obhs-ci-1")).unwrap();
    let slot = |name: &str, home: PathBuf| Slot { name: name.into(), uid: 601, gid: 601, home };
    assert!(check_home("ci", &slot("obhs-ci-1", homes.join("obhs-ci-1")), &homes).unwrap());
    assert!(!check_home("ci", &slot("obhs-ci-2", homes.join("obhs-ci-2")), &homes).unwrap(), "already gone: nothing to delete");
    for (pool, s) in [("ci", slot("obhs-ci-1", t.path().into())), ("ci", slot("obhs-ci-1", homes.join("obhs-ci-1/.."))),
                      ("ci", slot("obhs-vm-1", homes.join("obhs-vm-1"))), ("ci", slot("obhs-ci-0", homes.join("obhs-ci-0"))),
                      ("ci", slot("obhs-ci-01", homes.join("obhs-ci-01"))), ("ci", slot("admin", homes.join("admin"))),
                      ("Bad", slot("obhs-Bad-1", homes.join("obhs-Bad-1")))] {
        assert!(check_home(pool, &s, &homes).is_err(), "{s:?}");
    }
    // a link where the home was: refused, its target untouched
    let target = t.path().join("precious");
    std::fs::create_dir_all(&target).unwrap();
    std::os::unix::fs::symlink(&target, homes.join("obhs-ci-3")).unwrap();
    let e = check_home("ci", &slot("obhs-ci-3", homes.join("obhs-ci-3")), &homes).unwrap_err().to_string();
    assert!(e.contains("symbolic link"), "{e}");
    std::fs::write(homes.join("obhs-ci-4"), b"").unwrap();
    assert!(check_home("ci", &slot("obhs-ci-4", homes.join("obhs-ci-4")), &homes).is_err());
    // the test mode's stand-in deletes through the same checks
    let w = Where { agent_home: t.path().join("agent"), registry: t.path().join("pools.json"), journal: t.path().join(JOURNAL),
                    result: t.path().join(RESULT), trust: t.path().join("update/trust.json"), policy: None, socket: t.path().join("h.sock"),
                    test: true };
    let mut ops = TestOps { w };
    assert!(ops.delete_slot("ci", &slot("obhs-ci-3", homes.join("obhs-ci-3"))).is_err());
    assert!(target.is_dir());
    ops.delete_slot("ci", &slot("obhs-ci-1", homes.join("obhs-ci-1"))).unwrap();
    assert!(!homes.join("obhs-ci-1").exists());
    ops.delete_slot("ci", &slot("obhs-ci-1", homes.join("obhs-ci-1"))).unwrap();
}

#[test]
fn a_missing_account_or_group_is_skipped_and_another_ids_is_left_alone() {
    use crate::host_session::pool::{ours, parse_ds_id, DsId};
    assert_eq!(parse_ds_id(true, "UniqueID: 601\n", "", "UniqueID").unwrap(), DsId::Id(601));
    assert_eq!(parse_ds_id(true, "No such key: UniqueID\n", "", "UniqueID").unwrap(), DsId::NoId);
    assert_eq!(parse_ds_id(false, "", "<dscl_cmd> DS Error: -14136 (eDSRecordNotFound)", "UniqueID").unwrap(), DsId::Missing);
    assert!(parse_ds_id(false, "", "<dscl_cmd> DS Error: -14120 (eDSPermissionError)", "UniqueID").is_err());
    assert!(!ours("/Users/obhs-ci-1", DsId::Missing, 601), "already deleted: skipped");
    assert!(ours("/Users/obhs-ci-1", DsId::Id(601), 601));
    assert!(ours("/Users/obhs-ci-1", DsId::NoId, 601), "a creation cut short before its id");
    assert!(!ours("/Users/obhs-ci-1", DsId::Id(501), 601), "someone else's: never deleted");
}
