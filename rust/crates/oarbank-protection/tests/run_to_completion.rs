//! Run-to-completion jobs (D71, docs/design/run-to-completion.md): never lowered, throttled, duty-cycled or paused;
//! whatever would act on one releases it (`preempt_rtc`), and the node reports full speed only while nothing would.

mod common;

use std::sync::Arc;

use common::{controller, no_cpu, proc_fp, tick, SeededRandom};
use oarbank_protection::*;
use serde_json::{json, Value};

fn rtc(id: i64, pausable: bool, gpu: bool) -> FleetJobView {
    FleetJobView { pausable, gpu, cooperative: true, duty: true, rtc: true, ..FleetJobView::new(id, Some(100 + id as i32), 1.0, 0.0, 1.0) }
}

fn plain(id: i64, pausable: bool, gpu: bool) -> FleetJobView {
    FleetJobView { rtc: false, ..rtc(id, pausable, gpu) }
}

fn journaled(central: Value) -> (ProtectionController, Arc<DecisionJournal>) {
    let j = Arc::new(DecisionJournal::in_memory());
    let mut ctl = ProtectionController::new(Some(j.clone()), Host::unavailable());
    ctl.apply(Some(&central), &LocalProtection::Absent);
    (ctl, j)
}

fn rule(id: &str, name: &str, action: Value) -> Value {
    let mut r = json!({"id": id, "match": {"name": name}, "active_when": {"for_s": 0}});
    for (k, v) in action.as_object().unwrap() {
        r[k] = v.clone();
    }
    r
}

fn reason(r: &ProtectionTickResult, id: i64) -> Option<&str> {
    r.evictions.iter().find(|e| e.attempt_id == id).map(|e| e.reason.as_str())
}

fn mem() -> MemorySignals {
    MemorySignals::new(64.0, 20.0, 0)
}

fn with_cores(now: f64, jobs: Vec<FleetJobView>) -> TickInputs {
    TickInputs { allocatable_cores: 8.0, ..tick(now, mem(), jobs) }
}

#[test]
fn a_lowering_rule_releases_a_run_to_completion_job_and_lowers_the_rest() {
    let (mut ctl, j) = journaled(json!({"node": {"mode": "fleet_first"}, "rule": [rule("build", "xcodebuild", json!({"lower_fleet": {}}))]}));
    let jobs = vec![rtc(1, false, false), plain(2, false, false)];
    let app = [proc_fp(5, "/x/xcodebuild", 0.5)];
    let r = ctl.evaluate(&with_cores(0.0, jobs.clone()), &app, &no_cpu());
    assert_eq!(reason(&r, 1), Some("preempt_rtc"));
    assert!(!r.lowered.contains(&1) && r.lowered.contains(&2));
    assert_eq!(reason(&r, 2), None, "other work still yields by slowing down");
    let recs = j.recent_records();
    let stop: Vec<_> = recs.iter().filter(|r| r.kind() == "attempt_rtc_stopped").collect();
    assert_eq!(stop.len(), 1);
    assert_eq!((stop[0].reason(), stop[0].get("attempts"), stop[0].get("why"), stop[0].get("rule")),
               ("RTC_STOP", Some(&json!([1])), Some(&json!(["lowered"])), Some(&json!("rule:build"))));
    let lowered: Vec<_> = recs.iter().filter(|r| r.kind() == "attempt_lowered").collect();
    assert_eq!(lowered[0].get("attempts"), Some(&json!([2])), "the journal never names the run-to-completion job lowered");
    // the agent is still stopping it on the next tick: journaled once
    ctl.evaluate(&with_cores(2.0, jobs), &app, &no_cpu());
    assert_eq!(j.recent_records().iter().filter(|r| r.kind() == "attempt_rtc_stopped").count(), 1);
}

#[test]
fn a_pause_rule_releases_it_even_when_it_could_pause() {
    let mut ctl = controller(json!({"node": {"mode": "fleet_first"}, "rule": [rule("call", "zoom", json!({"pause_fleet": {}}))]}));
    let r = ctl.evaluate(&with_cores(0.0, vec![rtc(1, true, false), plain(2, true, false)]), &[proc_fp(5, "/x/zoom", 0.5)], &no_cpu());
    assert_eq!(reason(&r, 1), Some("preempt_rtc"));
    assert!(!r.paused.contains(&1) && r.paused.contains(&2));
}

#[test]
fn a_cpu_cap_below_what_fleet_work_may_use_releases_it_and_one_at_it_does_not() {
    for (cores, released) in [(2.0, true), (8.0, false)] {
        let mut ctl = controller(json!({"node": {"mode": "fleet_first"},
                                        "rule": [rule("cap", "render", json!({"cap_fleet": {"cpu_cores": cores}}))]}));
        let r = ctl.evaluate(&with_cores(0.0, vec![rtc(1, false, false)]), &[proc_fp(5, "/x/render", 0.5)], &no_cpu());
        assert_eq!(reason(&r, 1) == Some("preempt_rtc"), released, "cap {cores}");
    }
    // a thread cap always binds
    let mut ctl = controller(json!({"node": {"mode": "fleet_first"}, "rule": [rule("t", "render", json!({"cap_fleet": {"threads": 2}}))]}));
    let r = ctl.evaluate(&with_cores(0.0, vec![rtc(1, false, false)]), &[proc_fp(5, "/x/render", 0.5)], &no_cpu());
    assert_eq!(reason(&r, 1), Some("preempt_rtc"));
}

#[test]
fn a_gpu_gate_releases_a_gpu_job_and_leaves_a_cpu_job_alone() {
    let mut ctl = controller(json!({"node": {"mode": "fleet_first"}, "rule": [rule("g", "game", json!({"pause_fleet": {"scope": "gpu"}}))]}));
    let r = ctl.evaluate(&with_cores(0.0, vec![rtc(1, true, true), rtc(2, true, false)]), &[proc_fp(5, "/x/game", 0.5)], &no_cpu());
    assert_eq!(reason(&r, 1), Some("preempt_rtc"));
    assert_eq!(reason(&r, 2), None);
    assert!(r.paused.is_empty() && r.lowered.is_empty());
}

#[test]
fn strict_yield_releases_it_at_once() {
    let mut ctl = controller(json!({"node": {"mode": "strict_yield"}}));
    let mut i = with_cores(0.0, vec![rtc(1, true, false)]);
    i.user_idle_s = 0.0;
    let r = ctl.evaluate(&i, &[], &no_cpu());
    assert_eq!(reason(&r, 1), Some("preempt_rtc"));
    assert!(r.paused.is_empty() && r.lowered.is_empty() && r.throttle.is_empty());
}

#[test]
fn an_eviction_for_another_reason_keeps_its_reason() {
    let mut ctl = controller(json!({"node": {"mode": "fleet_first"}, "rule": [rule("ev", "x", json!({"evict": {}}))]}));
    let r = ctl.evaluate(&with_cores(0.0, vec![rtc(1, false, false)]), &[proc_fp(5, "/x/x", 0.5)], &no_cpu());
    assert_eq!(reason(&r, 1), Some("preempt_protection"));
    assert_eq!(r.evictions.iter().filter(|e| e.attempt_id == 1).count(), 1);
}

fn capacity(ctl: &ProtectionController, r: &ProtectionTickResult, f: impl FnOnce(&mut CapacityInputs)) -> CapacityResult {
    let mut i = CapacityInputs::new(64.0, 6, 4, Policy::default(), Limits::uncapped());
    i.constraint = r.constraint.clone();
    i.full_speed_block = ctl.full_speed_block(r);
    f(&mut i);
    CapacityModel::compute(&i)
}

#[test]
fn full_speed_needs_nothing_acting_and_a_reservation_alone_keeps_it() {
    let central = json!({"node": {"mode": "fleet_first"}, "rule": [
        rule("keep", "trainer", json!({"reserve": {"mem_gb": "4"}})),
        rule("build", "xcodebuild", json!({"lower_fleet": {}}))]});
    let mut ctl = controller(central);
    let idle = ctl.evaluate(&with_cores(0.0, vec![]), &[], &no_cpu());
    let c = capacity(&ctl, &idle, |_| {});
    assert!(c.full_speed && c.full_speed_why.is_none(), "{c:?}");
    assert_eq!(c.to_json()["full_speed"], json!(true));
    // a reserve-only rule shapes admission, never a running job
    let r = ctl.evaluate(&with_cores(2.0, vec![]), &[proc_fp(5, "/x/trainer", 2.0)], &no_cpu());
    assert!(capacity(&ctl, &r, |_| {}).full_speed);
    // a lowering rule ends full speed even with no job running to lower
    let r = ctl.evaluate(&with_cores(4.0, vec![]), &[proc_fp(6, "/x/xcodebuild", 0.5)], &no_cpu());
    let c = capacity(&ctl, &r, |_| {});
    assert_eq!((c.full_speed, c.full_speed_why.as_deref()), (false, Some("rule:build")));
    assert_eq!(c.to_json()["full_speed_why"], json!("rule:build"));
    // the capacity's own reasons: thermal, the local pause, the schedule
    let idle = ctl.evaluate(&with_cores(6.0, vec![]), &[], &no_cpu());
    assert_eq!(capacity(&ctl, &idle, |i| i.thermal = 1).full_speed_why.as_deref(), Some("thermal"));
    assert_eq!(capacity(&ctl, &idle, |i| i.local_pause = true).full_speed_why.as_deref(), Some("local_pause"));
    assert_eq!(capacity(&ctl, &idle, |i| i.in_schedule = false).full_speed_why.as_deref(), Some("outside_schedule"));
}

#[test]
fn memory_pressure_and_a_pause_rule_end_full_speed() {
    let mut ctl = controller(json!({"node": {"mode": "fleet_first"}, "rule": [rule("call", "zoom", json!({"pause_fleet": {"scope": "cpu"}}))]}));
    let r = ctl.evaluate(&with_cores(0.0, vec![]), &[proc_fp(5, "/x/zoom", 0.5)], &no_cpu());
    assert_eq!(capacity(&ctl, &r, |_| {}).full_speed_why.as_deref(), Some("rule:call"));
    let mut ctl = controller(json!({"node": {"mode": "fleet_first"}}));
    let r = ctl.evaluate(&tick(0.0, MemorySignals::new(64.0, 61.0, 3), vec![]), &[], &no_cpu());
    assert!(!capacity(&ctl, &r, |_| {}).full_speed);
    // the node's own gpu_jobs = never is a standing setting, not protection acting
    let mut ctl = controller(json!({"node": {"mode": "fleet_first", "gpu_jobs": "never"}}));
    let r = ctl.evaluate(&with_cores(0.0, vec![]), &[], &no_cpu());
    assert!(capacity(&ctl, &r, |_| {}).full_speed);
}

/// The property behind S33, over random rules, modes, jobs and ticks: no run-to-completion attempt is ever lowered,
/// paused or sent a throttle document, no pause or lowering record names one, and marking some jobs run-to-completion
/// never changes how the other jobs yield.
#[test]
fn property_run_to_completion_jobs_are_never_slowed_and_other_work_is_unchanged() {
    let actions = [json!({"lower_fleet": {}}), json!({"pause_fleet": {}}), json!({"pause_fleet": {"scope": "gpu"}}),
                   json!({"pause_fleet": {"scope": "cpu"}}), json!({"cap_fleet": {"cpu_cores": 2}}),
                   json!({"cap_fleet": {"threads": 1}}), json!({"reserve": {"mem_gb": "2"}})];
    let names = ["zoom", "game", "build", "trainer"];
    let mut rng = SeededRandom::new(0x5332);
    for case in 0..200 {
        let mode = ["fleet_first", "moderate", "strict_yield"][rng.int(0, 2) as usize];
        let rules: Vec<Value> = (0..rng.int(0, 3))
            .map(|k| rule(&format!("r{k}"), names[rng.int(0, 3) as usize], actions[rng.int(0, 6) as usize].clone()))
            .collect();
        let gpu_jobs = ["always", "when_no_gpu_protected"][rng.int(0, 1) as usize];
        let central = json!({"node": {"mode": mode, "gpu_jobs": gpu_jobs}, "rule": rules});
        let (mut a, ja) = journaled(central.clone());
        let mut b = controller(central);
        let jobs: Vec<FleetJobView> = (1..=rng.int(1, 5))
            .map(|id| FleetJobView { rtc: rng.chance(0.5), ..plain(id, rng.boolean(), rng.chance(0.3)) })
            .collect();
        let flagged: Vec<i64> = jobs.iter().filter(|j| j.rtc).map(|j| j.attempt_id).collect();
        let unflagged: Vec<FleetJobView> = jobs.iter().map(|j| FleetJobView { rtc: false, ..j.clone() }).collect();
        for t in 0..8 {
            let procs: Vec<ProcessRecord> =
                names.iter().enumerate().filter(|_| rng.chance(0.4)).map(|(n, p)| proc_fp(10 + n as i32, &format!("/x/{p}"), 0.5)).collect();
            let mut i = with_cores(f64::from(t) * 2.0, jobs.clone());
            i.user_idle_s = if rng.chance(0.3) { 0.0 } else { 1e9 };
            let mut ib = i.clone();
            ib.jobs = unflagged.clone();
            let ra = a.evaluate(&i, &procs, &no_cpu());
            let rb = b.evaluate(&ib, &procs, &no_cpu());
            for id in &flagged {
                assert!(!ra.lowered.contains(id) && !ra.paused.contains(id) && !ra.throttle.contains_key(id),
                        "case {case} tick {t}: run-to-completion {id} slowed: {ra:?}");
                let acted = rb.lowered.contains(id) || rb.paused.contains(id) || reason(&rb, *id).is_some();
                if acted {
                    assert!(reason(&ra, *id).is_some(), "case {case} tick {t}: protection acted on {id} without releasing it");
                }
            }
            let others = |s: &std::collections::BTreeSet<i64>| s.iter().filter(|x| !flagged.contains(x)).copied().collect::<Vec<_>>();
            assert_eq!(others(&ra.lowered), others(&rb.lowered), "case {case} tick {t}: other work lowered differently");
            assert_eq!(others(&ra.paused), others(&rb.paused), "case {case} tick {t}: other work paused differently");
        }
        for rec in ja.recent_records().iter().filter(|r| matches!(r.kind(), "attempt_paused" | "attempt_lowered")) {
            let named: Vec<i64> = rec.get("attempts").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_i64).collect();
            assert!(named.iter().all(|x| !flagged.contains(x)), "case {case}: {} names a run-to-completion attempt", rec.kind());
        }
    }
}
