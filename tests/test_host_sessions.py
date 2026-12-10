"""Host sessions on the coordinator (docs/design/host-sessions.md; PLAN D64-D69): the request in the version's grants
(highest trust, the open-network grant), the release entry, a stage's reservation stored as the account pool's node
pool, the owner's assignment in the node statement, the setting and its managed key, every placement reason code in
its order and explain, the agent's release reason, the operations, the console and the CLI. The agent and its root
helper are tested in the Rust crates and tests/rust."""
import json
import shutil
from pathlib import Path

import pytest

from oarbank.contracts import reason_codes as RC
from oarbank.coordinator import core, explain, hostsessions, listeners, modcalls, modsandbox, modstore, releases, statements
from oarbank.coordinator.settings import registry as R

from helpers import FACTS, enrolled_node, fresh, install, make_db, run_op, set_fleet, set_node

TOY_DIR = Path(__file__).parents[1] / "vendor" / "oarbank-sdk" / "examples" / "toy"
POOL = "host_session:macos-ci"
DOCTOR = {"modules": {"toy": {"health": "healthy", "checks": []}}}


def hosted_toy(tmp_path, network="none") -> Path:
    """toy whose `run` stage holds a host session of pool macos-ci."""
    d = tmp_path / "toy"
    shutil.copytree(TOY_DIR, d, ignore=shutil.ignore_patterns("__pycache__"))
    t = (d / "oarbank-module.toml").read_text(encoding="utf-8")
    t = t.replace('core = ">=2.9,<3"', 'core = ">=2.12,<3"')
    t = t.replace('requires.resources = { cpu = 1, mem_gb = 0.1 }',
                  'requires.resources = { cpu = 1, mem_gb = 0.1 }\nrequires.pools = { host_session = 1 }')
    t = t.replace("[[stages]]", f'[sandbox]\nhost_session = {{ pool = "macos-ci", network = "{network}" }}\n\n[[stages]]', 1)
    (d / "oarbank-module.toml").write_text(t, encoding="utf-8")
    return d


@pytest.fixture(autouse=True)
def core_2_12(monkeypatch):
    """Host sessions need core 2.12: this branch's coordinator is that core before its version is bumped."""
    monkeypatch.setattr(modstore, "CORE_VERSION", "2.12.0")


@pytest.fixture
def db(tmp_path):
    d = make_db(tmp_path / "oarbank.sqlite3", modules=())
    r = install(d, hosted_toy(tmp_path), enable=False)
    modsandbox.approve(d, "toy", r["version"], "test", None)
    modstore.enable(d, "toy", r["version"])
    modcalls.use(d)
    releases.sync(d)
    listeners._STATUS_CACHE.clear()
    return d


def report(assigned=("toy",), helper="running", network=("none", "allowlist", "open"), slots=1, **pool):
    return {"supported": True, "helper": helper, "assigned": list(assigned),
            "pools": [{"name": "macos-ci", "slots": slots, "free": slots, "quarantined": 0, "network": list(network), **pool}]}


def node(db, hs=None, name="mini"):
    facts = {**FACTS, **({"host_session": hs} if hs is not None else {})}
    _, n = enrolled_node(db, name, facts)
    core.hello(db, n, {"release_id": releases.assigned(db, fresh(db, n)), "facts": facts, "live_attempts": [],
                       "ready_datasets": []})
    return fresh(db, n)


def beat(db, n, hs=None, tokens=1):
    if hs is not None:
        db.x("UPDATE nodes SET facts_json=? WHERE node_id=?", (json.dumps({**FACTS, "host_session": hs}), n["node_id"]))
    core.heartbeat(db, fresh(db, n), {"doctor": DOCTOR, "attempts": [], "ready_datasets": [],
                                      "capacity": {"pools": {POOL: tokens} if tokens else {}}})
    return fresh(db, n)


def claim(db, n):
    return core.claim(db, fresh(db, n), {"free_cpu": 8, "free_mem_gb": 32, "ready_datasets": []})["grants"]


def golden_codes(db, n) -> list[str]:
    j = db.one("SELECT job_id FROM jobs WHERE kind='golden' AND target_node=? ORDER BY job_id", (n["node_id"],))
    assert j, "the node's golden job exists"
    return [s.code for s in explain.explain(db, "job", str(j["job_id"])).summary]


# ------------------------------------------------------------------ the grant and the release

def test_the_request_is_the_highest_trust_and_open_is_its_own_grant(db, tmp_path):
    st = modsandbox.status(db, "toy", "0.1.0")
    assert st["requests"]["host_session"] == {"pool": "macos-ci", "network": "none"} and st["approved"]
    assert "network_open" not in st["requests"] and modsandbox.highest_trust(st["requests"])
    text = modsandbox.describe(st["requests"])
    assert text.startswith("HIGHEST TRUST: runs commands OUTSIDE the sandbox as a local account of pool macos-ci")
    from oarbank_sdk import manifest as mf
    man = mf.load(hosted_toy(tmp_path / "open", network="open") / "oarbank-module.toml")
    req = modsandbox.requests(man, tmp_path)
    assert req["network_open"] == ["host_session"] and "OPEN NETWORK (any address, not filtered by the agent) for: " \
                                                      "host sessions" in modsandbox.describe(req)
    assert modsandbox.describe(req).count("OPEN NETWORK") == 1, "one line for every surface (D70)"
    assert "open:host_session" in modsandbox.full_trust(req)


def test_the_release_carries_the_pool_never_accounts_and_jobs_reserve_the_pool_of_their_account_pool(db):
    entry = releases.module_entry("toy", "0.1.0", "h2:x", modstore.record(db, "toy", "0.1.0")["path"])
    assert entry["sandbox"]["host_session"] == {"pool": "macos-ci", "network": "none"}
    assert entry["stages"][0]["pools"] == ["host_session"]
    assert modcalls.CATALOG["toy"].stage_resources("run")["pools"] == {POOL: 1}
    assert hostsessions.pool_of(POOL) == "macos-ci" and hostsessions.pool_of("containers") is None


# ------------------------------------------------------------------ the owner's assignment

def test_an_assignment_goes_into_the_signed_statement_only_with_approved_grants(db):
    n = node(db, report(assigned=()))
    with pytest.raises(Exception) as e:
        run_op(db, "hostsessions.assign", n["node_id"], params={"module": "toy", "pool": "other"})
    assert "pool_mismatch" in str(e.value)
    r = run_op(db, "hostsessions.assign", n["node_id"], params={"module": "toy"})["result"]
    assert r["in_statement"] and r["pool"] == "macos-ci"
    s = json.loads(statements.statement(db, n["node_id"])["statement"])
    assert s["host_sessions"] == {"toy": {"pool": "macos-ci"}} and "host_sessions" in statements.SIGNED_FIELDS
    # a version whose grants are not approved keeps the assignment out of the statement
    db.x("DELETE FROM module_grants WHERE name='toy'")
    listeners._STATUS_CACHE.clear()
    statements.refresh(db, [n["node_id"]])
    assert "host_sessions" not in json.loads(statements.statement(db, n["node_id"])["statement"])
    assert hostsessions.node_doc(db, fresh(db, n))["assignments"] == [
        {"module": "toy", "pool": "macos-ci", "in_statement": False, "applied": False}]
    modsandbox.approve(db, "toy", "0.1.0", "test", None)
    listeners._STATUS_CACHE.clear()
    statements.refresh(db, [n["node_id"]])
    assert json.loads(statements.statement(db, n["node_id"])["statement"])["host_sessions"]
    assert run_op(db, "hostsessions.unassign", n["node_id"], params={"module": "toy"})["result"]["removed"]
    assert "host_sessions" not in json.loads(statements.statement(db, n["node_id"])["statement"])
    assert not run_op(db, "hostsessions.unassign", n["node_id"], params={"module": "toy"})["result"]["removed"]


def test_a_module_that_requests_no_host_session_cannot_be_assigned(tmp_path):
    d = make_db(tmp_path / "plain.sqlite3")
    n = node(d, report())
    with pytest.raises(Exception) as e:
        run_op(d, "hostsessions.assign", n["node_id"], params={"module": "toy"})
    assert "host_session_not_requested" in str(e.value)


# ------------------------------------------------------------------ the setting

def test_the_kill_switch_is_a_managed_setting_off_is_strictest():
    d = R.REGISTRY["host_sessions"]
    assert d.default is True and d.wire == "policy" and d.managed and d.tighten_dir == "lower"
    assert R.tighter(d, True, False) is False


# ------------------------------------------------------------------ placement

def test_every_reason_code_in_its_order_then_the_job_runs_and_the_next_waits(db):
    n = node(db, {"supported": False, "reason": "not built for linux yet"})
    n = beat(db, n, tokens=0)
    assert not claim(db, n)
    assert "HOST_SESSION_UNSUPPORTED" in golden_codes(db, n)
    n = beat(db, n, report(assigned=()))
    assert "HOST_SESSION_NOT_ASSIGNED" in golden_codes(db, n)
    run_op(db, "hostsessions.assign", n["node_id"], params={"module": "toy"})
    n = beat(db, n, report(helper="absent"))
    assert "HOST_SESSION_POOL_MISSING" in golden_codes(db, n)
    n = beat(db, n, {**report(), "pools": []})
    assert "HOST_SESSION_POOL_MISSING" in golden_codes(db, n)
    n = beat(db, n, report(modules=["other"]))
    assert "HOST_SESSION_POOL_MISSING" in golden_codes(db, n)
    n = beat(db, n, report(network=["allowlist"]))
    assert "HOST_SESSION_NETWORK_UNENFORCED" in golden_codes(db, n)
    set_node(db, n, "host_sessions", False)
    n = beat(db, n, report())
    assert "HOST_SESSION_DISABLED" in golden_codes(db, n)
    set_node(db, n, "host_sessions", reset=True)
    n = beat(db, n, report())
    g = claim(db, n)
    assert len(g) == 1 and g[0]["kind"] == "golden"
    assert json.loads(db.one("SELECT resources_json FROM jobs WHERE job_id=?", (g[0]["job_id"],))["resources_json"])["pools"] == {POOL: 1}


def test_an_open_session_waits_while_open_network_is_off():
    """D70: the open network kill switch and the open_network setting keep open host sessions off a node."""
    node = {"facts_json": json.dumps({"host_session": report()})}
    assert hostsessions.check(node, "toy", "macos-ci", "open") is None
    assert hostsessions.check(node, "toy", "macos-ci", "open", open_off=True)[0] == "HOST_SESSION_OPEN_NETWORK_OFF"
    assert hostsessions.check(node, "toy", "macos-ci", "none", open_off=True) is None, "only open sessions"


def test_busy_is_the_wait_once_everything_else_holds(db):
    """With the gates open and no free slot, the reason is HOST_SESSION_BUSY (the job waits for a slot)."""
    from oarbank.coordinator import predicates
    n = node(db, report())
    run_op(db, "hostsessions.assign", n["node_id"], params={"module": "toy"})
    n = beat(db, n, report())
    nv = core.node_view_for_claim(db, fresh(db, n), {"toy"}, set(), 8, 32, {})
    nv = predicates.NodeView(**{**nv.__dict__, "pool_use": {POOL: 1}})
    j = db.one("SELECT * FROM jobs WHERE kind='golden' AND target_node=?", (n["node_id"],))
    res = predicates.placement(core._job_facts(db, j), nv, 0, dep_done=True, campaign_state=None,
                               resources={"cpu": 1, "mem_gb": 0.1, "pools": {POOL: 1}})
    hs = [r for r in res if r.code.startswith("HOST_SESSION")]
    assert [(r.code, r.outcome) for r in hs] == [("HOST_SESSION_BUSY", "fail")]


def test_the_agents_release_is_charged_to_nobody_and_every_code_is_registered():
    from oarbank.coordinator.core import NON_FAILURE_RELEASES
    assert "host_session_unavailable" in NON_FAILURE_RELEASES
    known = {c.code for c in RC.CODES}
    assert set(hostsessions.CODES) | {"HOST_SESSION_UNAVAILABLE"} <= known
    end = next(c for c in RC.CODES if c.code == "HOST_SESSION_UNAVAILABLE")
    assert end.wire == ("host_session_unavailable",) and not end.counts_against_job and not end.counts_against_node


# ------------------------------------------------------------------ console and CLI

def test_the_console_marks_the_highest_trust_and_shows_the_node_card(db):
    from oarbank.console import views
    from oarbank.coordinator.db import DB
    n = node(db, report())
    run_op(db, "hostsessions.assign", n["node_id"], params={"module": "toy"})
    beat(db, n, report())
    r = DB(db.path)
    card = views.host_sessions_card(r, fresh(r, n), {"mods": {"toy": {}}}, lambda m: modcalls.CATALOG[m].manifest)
    assert card["report"]["pools"][0]["name"] == "macos-ci" and card["assignments"][0]["applied"]
    assert card["choices"] == []                          # assigned already
    assert "helper running; macos-ci 1 slots (network none allowlist open)" == card["summary"]
