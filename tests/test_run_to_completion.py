"""Run-to-completion stages on the coordinator (PLAN D71; docs/design/run-to-completion.md): claim and explain admit such
a job only where the agent reports full speed and its site holds nothing, one per exclusive class on a node; the grant
says so; a `preempt_rtc` release is never charged; S33 catches a run-to-completion attempt that was lowered, paused or
not released; the release entry carries the stage's flags."""
import dataclasses
import json

import pytest

from oarbank.coordinator import clock, core, explain, invariants, modcalls, releases, sites
from oarbank.contracts import reason_codes as rc

from helpers import PARAMS, READY, SCENES, certify, create_study, enrolled_node, fresh, make_db, run_op

T0 = 1_900_000_000.0
FULL = {"free_cpu": 8, "free_mem_gb": 64, "ready_datasets": READY, "full_speed": True, "full_speed_why": None}


@pytest.fixture
def db(tmp_path):
    clock.set_fake(T0)
    d = make_db(tmp_path / "oarbank.sqlite3")
    yield d
    clock.set_fake(None)
    d.conn.close()


def rtc_relay(monkeypatch, exclusive="timing"):
    """The relay fixture with every stage run-to-completion (and exclusive within `exclusive`)."""
    info = modcalls.info("relay")
    man = info.manifest
    stages = [s.model_copy(update={"run_to_completion": True, "exclusive": exclusive}) for s in man.stages]
    monkeypatch.setitem(modcalls.CATALOG, "relay", dataclasses.replace(info, manifest=man.model_copy(update={"stages": stages})))


def study(db, n=2):
    return create_study(db, "p", [{"label": "c0", "params": {**PARAMS, "samples": 21}}], list(SCENES[:n]),
                        {"label": "base", "params": PARAMS})


def relay_grants(db, node, body):
    return [g for g in core.claim(db, fresh(db, node), body)["grants"] if g["module"] == "relay"]


def failing(db, job_id, node, body):
    doc = explain.job_doc(db, job_id, bodies={node["node_id"]: body}, now=clock.now())
    return {r.code: r for m in doc.matrix if m.node == node["hostname"] for r in m.results if r.outcome != "pass"}


def test_a_run_to_completion_job_waits_for_full_speed_and_explain_says_why(db, monkeypatch):
    rtc_relay(monkeypatch)
    mini = certify(db, enrolled_node(db, "mini")[1])
    sid = study(db)
    job = db.one("SELECT job_id FROM jobs WHERE campaign_id=? AND state='pending' ORDER BY job_id", (sid,))["job_id"]
    slow = {**FULL, "full_speed": False, "full_speed_why": "rule:build"}
    assert relay_grants(db, mini, slow) == []
    why = failing(db, job, mini, slow)["WAITING_FOR_FULL_SPEED"]
    assert why.observed == "rule:build"
    # an agent that does not report full speed (older than 2.12) is never at full speed
    old = {k: v for k, v in FULL.items() if not k.startswith("full_speed")}
    assert relay_grants(db, mini, old) == []
    assert "older than 2.12" in failing(db, job, mini, old)["WAITING_FOR_FULL_SPEED"].observed
    # full speed: granted, and the grant says run_to_completion
    g = relay_grants(db, mini, FULL)
    assert len(g) == 1 and g[0]["run_to_completion"] is True
    assert "WAITING_FOR_FULL_SPEED" in rc.REGISTRY and "EXCLUSIVE_CLASS_BUSY" in rc.REGISTRY


def test_one_job_of_an_exclusive_class_per_node(db, monkeypatch):
    rtc_relay(monkeypatch)
    mini = certify(db, enrolled_node(db, "mini")[1])
    studio = certify(db, enrolled_node(db, "studio")[1])
    sid = study(db, 4)
    assert len(relay_grants(db, mini, FULL)) == 1, "one per class, this claim's own grants counted"
    assert relay_grants(db, mini, FULL) == [], "the live one holds the class on the node"
    left = db.one("SELECT job_id FROM jobs WHERE campaign_id=? AND state='pending' ORDER BY job_id", (sid,))["job_id"]
    busy = failing(db, left, mini, FULL)["EXCLUSIVE_CLASS_BUSY"]
    assert (busy.observed, busy.required) == (1, 0)
    assert len(relay_grants(db, studio, FULL)) == 1, "another node runs one of its own"
    assert core.exclusive_live(db, mini["node_id"]) == {"timing": 1}


def test_without_a_class_jobs_run_side_by_side_at_full_speed(db, monkeypatch):
    mini = certify(db, enrolled_node(db, "mini")[1])
    studio = certify(db, enrolled_node(db, "studio")[1])
    study(db, 6)
    plain = len(relay_grants(db, mini, FULL))
    rtc_relay(monkeypatch, exclusive=None)
    assert plain > 1 and len(relay_grants(db, studio, FULL)) > 1, "the flag alone limits nothing at full speed"


def test_a_site_hold_keeps_every_run_to_completion_job_off_its_members(db, monkeypatch):
    rtc_relay(monkeypatch)
    mini = certify(db, enrolled_node(db, "mini")[1])
    studio = certify(db, enrolled_node(db, "studio")[1])
    run_op(db, "sites.create", "home", {"nodes": [mini["node_id"], studio["node_id"]]})
    sid = study(db)
    phase = {"key": "trainer#0", "rule": "trainer", "block": 0, "on": True, "since": T0, "readable": True, "reader": "agent",
             "tags": ["uplink"], "immediate": True}
    core.heartbeat(db, fresh(db, studio), {"telemetry": {"protection": {"phases": [phase]}}, "capacity": {"pools": {"scorer": 4}}})
    assert sites.claim_view(db, fresh(db, mini))["hold"]
    assert relay_grants(db, mini, FULL) == [], "not network-heavy, yet a hold mid-run would release it"
    job = db.one("SELECT job_id FROM jobs WHERE campaign_id=? AND state='pending' ORDER BY job_id", (sid,))["job_id"]
    assert "site home" in failing(db, job, mini, FULL)["WAITING_FOR_FULL_SPEED"].observed


def test_a_preempt_rtc_release_is_never_charged(db, monkeypatch):
    rtc_relay(monkeypatch)
    mini = certify(db, enrolled_node(db, "mini")[1])
    study(db)
    g = relay_grants(db, mini, FULL)[0]
    core.release(db, fresh(db, mini), g["attempt_id"], "preempt_rtc")
    j = db.one("SELECT state, exec_failures FROM jobs WHERE job_id=?", (g["job_id"],))
    assert (j["state"], j["exec_failures"]) == ("pending", 0)
    assert db.one("SELECT end_reason FROM attempts WHERE attempt_id=?", (g["attempt_id"],))["end_reason"] == "preempt_rtc"
    assert rc.REGISTRY[rc.WIRE["preempt_rtc"]].counts_against_job is False
    assert not invariants.check_all(db)


def record(db, node, seq, kind, t, **rec):
    db.x("INSERT INTO protection_decisions(node_id,seq,t,kind,reason,rule,record_json) VALUES(?,?,?,?,?,?,?)",
         (node["node_id"], seq, t, kind, kind.upper(), None, json.dumps(rec)))


def test_s32_catches_a_run_to_completion_attempt_slowed_or_not_released(db, monkeypatch):
    rtc_relay(monkeypatch)
    mini = certify(db, enrolled_node(db, "mini")[1])
    study(db)
    aid = relay_grants(db, mini, FULL)[0]["attempt_id"]
    assert invariants.s33_run_to_completion_never_slowed(db) == []
    record(db, mini, 1, "attempt_lowered", T0, attempts=[aid], rules=["build"])
    record(db, mini, 2, "attempt_paused", T0, attempts=[aid], rules=["call"])
    v = invariants.s33_run_to_completion_never_slowed(db)
    assert len(v) == 2 and "was lowered" in v[0] and "was paused" in v[1]
    db.x("DELETE FROM protection_decisions")
    # a release journaled: fine while the agent stops it, a violation if the attempt is still live a minute later
    record(db, mini, 3, "attempt_rtc_stopped", T0, attempts=[aid], why=["lowered"])
    assert invariants.s33_run_to_completion_never_slowed(db, now=T0 + 10) == []
    assert "still live" in invariants.s33_run_to_completion_never_slowed(db, now=T0 + 120)[0]
    core.release(db, fresh(db, mini), aid, "preempt_rtc")
    assert invariants.s33_run_to_completion_never_slowed(db, now=T0 + 120) == []
    assert "s33_run_to_completion_never_slowed" in [f.__name__ for f in invariants.SAFETY]


def test_a_plain_attempt_may_be_lowered(db):
    mini = certify(db, enrolled_node(db, "mini")[1])
    study(db)
    aid = relay_grants(db, mini, FULL)[0]["attempt_id"]
    record(db, mini, 1, "attempt_lowered", T0, attempts=[aid])
    assert invariants.s33_run_to_completion_never_slowed(db) == []


def test_the_release_entry_carries_the_stage_flags(db, monkeypatch):
    from oarbank_sdk import manifest as mf
    info = modcalls.info("relay")
    entry = releases.module_entry("relay", info.version, "d" * 64, info.path)
    assert not any("run_to_completion" in s for s in entry["stages"]), "only when set: other entries keep their bytes"
    real = mf.load
    first = info.manifest.stages[0].name

    def load(p):
        m = real(p)
        return m.model_copy(update={"stages": [s.model_copy(update={"run_to_completion": True, "exclusive": "timing"})
                                               if s.name == first else s for s in m.stages]})
    monkeypatch.setattr(mf, "load", load)
    entry = releases.module_entry("relay", info.version, "d" * 64, info.path)
    st = {s["name"]: s for s in entry["stages"]}
    assert (st[first]["run_to_completion"], st[first]["exclusive"]) == (True, "timing")
    assert all("run_to_completion" not in s for n, s in st.items() if n != first)


def test_the_console_marks_a_run_to_completion_job_and_module(db, monkeypatch):
    from oarbank.console import views
    mini = certify(db, enrolled_node(db, "mini")[1])
    study(db)
    g = relay_grants(db, mini, FULL)[0]
    j = db.one("SELECT * FROM jobs WHERE job_id=?", (g["job_id"],))
    atts = db.q("SELECT * FROM attempts WHERE job_id=?", (g["job_id"],))
    assert views.stage_rtc(db, j, atts) == (False, None)
    row = db.one("SELECT name, version, manifest_json FROM modules WHERE name='relay' AND version=?", (atts[-1]["module_version"],))
    man = json.loads(row["manifest_json"])
    for st in man["stages"]:
        st.update(run_to_completion=True, exclusive="timing")
    man["requires"]["core"] = ">=2.12,<3"
    db.x("UPDATE modules SET manifest_json=? WHERE name='relay' AND version=?", (json.dumps(man), row["version"]))
    assert views.stage_rtc(db, j, atts) == (True, "timing")
    rtc_relay(monkeypatch)
    rows = {r["name"]: r for r in modcalls.catalog_rows(db)}
    assert set(rows["relay"]["run_to_completion"].values()) == {"timing"}
