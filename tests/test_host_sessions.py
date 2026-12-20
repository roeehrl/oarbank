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


# ------------------------------------------------------------------ pools declared by the owner (host-session-pools.md, D72)

@pytest.fixture
def signing(monkeypatch):
    """A fleet in signing mode with the owner's key pinned: (the key, sign(node) -> the owner signs its statement)."""
    import base64
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from oarbank.coordinator import config as C
    monkeypatch.setattr(C, "RELEASE_SIGNING", True)
    owner = Ed25519PrivateKey.generate()

    def sign(db, n):
        db.set_state("release_pubkey", base64.b64encode(owner.public_key().public_bytes_raw()).decode())
        stmt = statements.statement(db, n["node_id"])["statement"]
        return run_op(db, "nodes.sign_statement", n["node_id"],
                      params={"statement": stmt, "signature": base64.b64encode(owner.sign(stmt.encode())).decode()})
    return sign


def stmt_of(db, n) -> dict:
    return json.loads(statements.statement(db, n["node_id"])["statement"])


def refused(db, op, target, params, code):
    with pytest.raises(Exception) as e:
        run_op(db, op, target, params=params)
    assert code in str(getattr(e.value, "code", "")) + str(e.value), (code, e.value)


def test_declared_pools_are_absent_until_declared_and_stay_as_empty_after_the_last_goes(db, signing):
    n = node(db, {**report(assigned=()), "pools": []})
    run_op(db, "hostsessions.assign", n["node_id"], params={"module": "toy"})
    assert "host_session_pools" not in stmt_of(db, n) and "host_session_release" not in stmt_of(db, n)
    seq = stmt_of(db, n)["seq"]
    r = run_op(db, "hostsessions.pool_set", n["node_id"], params={"pool": "macos-ci", "slots": 2,
                                                                  "modules": ["toy"], "home_max_gb": 20})["result"]
    assert r["pending_signature"] == [n["node_id"]] and r["slots"] == 2
    s = stmt_of(db, n)
    assert s["host_session_pools"] == {"macos-ci": {"slots": 2, "modules": ["toy"], "home_max_gb": 20.0}}
    assert s["seq"] == seq + 1 and {"host_session_pools", "host_session_release"} <= statements.SIGNED_FIELDS
    signing(db, n)
    assert statements.statement(db, n["node_id"])["signature"]
    # the same declaration again: no new seq
    run_op(db, "hostsessions.pool_set", n["node_id"], params={"pool": "macos-ci", "slots": 2, "modules": ["toy"],
                                                             "home_max_gb": 20})
    assert stmt_of(db, n)["seq"] == seq + 1
    run_op(db, "hostsessions.pool_remove", n["node_id"], params={"pool": "macos-ci"})
    s = stmt_of(db, n)
    assert s["host_session_pools"] == {} and s["seq"] == seq + 2, "{} tells the node to remove the pools it made"
    signing(db, n)                                       # a statement with {} pools is signable
    statements.refresh(db, [n["node_id"]])
    assert stmt_of(db, n)["seq"] == seq + 2, "stable: no new seq"
    refused(db, "hostsessions.pool_remove", n["node_id"], {"pool": "macos-ci"}, "unknown_pool")


def test_a_statement_without_pools_still_signs_and_a_new_node_with_only_an_empty_declaration_gets_one(db, signing):
    n = node(db, report(assigned=()))
    run_op(db, "hostsessions.assign", n["node_id"], params={"module": "toy"})
    signing(db, n)                                       # no host_session_pools field: optional for the signature
    from oarbank.coordinator import hostsessions as H
    m = node(db, report(assigned=()), name="mini2")
    H.set_declared(db, m["node_id"], "x", None)          # declared, nothing in it
    assert statements.refresh(db, [m["node_id"]]) == [m["node_id"]] and stmt_of(db, m)["host_session_pools"] == {}


def test_pool_set_bounds_and_refusals(db, signing, monkeypatch):
    n = node(db, report(assigned=()))
    nid = n["node_id"]
    refused(db, "hostsessions.pool_set", nid, {"pool": "Bad_Name", "slots": 1}, "bad_pool_name")
    refused(db, "hostsessions.pool_set", nid, {"pool": "x" * 33, "slots": 1}, "bad_pool_name")
    for slots in (0, 9, True, "2", None):
        refused(db, "hostsessions.pool_set", nid, {"pool": "ci", "slots": slots}, "bad_slots")
    refused(db, "hostsessions.pool_set", nid, {"pool": "ci", "slots": 1, "modules": ["-bad"]}, "bad_modules")
    refused(db, "hostsessions.pool_set", nid, {"pool": "ci", "slots": 1, "home_max_gb": 0}, "bad_home_max_gb")
    refused(db, "hostsessions.pool_set", "nowhere", {"pool": "ci", "slots": 1}, "not_found")
    for p in ("a", "b", "c", "d"):
        run_op(db, "hostsessions.pool_set", nid, params={"pool": p, "slots": 1})
    refused(db, "hostsessions.pool_set", nid, {"pool": "e", "slots": 1}, "too_many_pools")
    run_op(db, "hostsessions.pool_set", nid, params={"pool": "d", "slots": 8})      # resizing one of the four is fine
    # a pool made on the node is adopted first, whatever size the declaration names
    n = beat(db, n, report(slots=3), tokens=0)
    run_op(db, "hostsessions.pool_remove", nid, params={"pool": "a"})
    refused(db, "hostsessions.pool_set", nid, {"pool": "macos-ci", "slots": 2}, "pool_is_local")
    refused(db, "hostsessions.pool_set", nid, {"pool": "macos-ci", "slots": 3}, "pool_is_local")
    run_op(db, "hostsessions.pool_adopt", nid, params={"pool": "macos-ci"})
    # the managed policy keeps pools local
    set_node(db, n, "host_session_pools", "local")
    refused(db, "hostsessions.pool_set", nid, {"pool": "b", "slots": 2}, "HOST_SESSION_POOLS_FORBIDDEN")
    refused(db, "hostsessions.release_quarantine", nid, {"pool": "b"}, "HOST_SESSION_POOLS_FORBIDDEN")
    set_node(db, n, "host_session_pools", reset=True)
    run_op(db, "hostsessions.pool_set", nid, params={"pool": "b", "slots": 2})
    # without owner signing root has no key to check: refused
    from oarbank.coordinator import config as C
    monkeypatch.setattr(C, "RELEASE_SIGNING", False)
    beat(db, n, report(), tokens=0)
    for op, p in (("hostsessions.pool_set", {"pool": "b", "slots": 2}), ("hostsessions.pool_remove", {"pool": "b"}),
                  ("hostsessions.pool_adopt", {"pool": "macos-ci"}), ("hostsessions.release_quarantine", {"pool": "b"})):
        refused(db, op, nid, p, "HOST_SESSION_POOLS_UNSIGNED")


def test_adopt_takes_the_local_pool_as_it_is_and_only_a_local_one(db, signing):
    n = node(db, report(assigned=(), slots=2, modules=["toy"], home_max_gb=30, origin="local"))
    n = beat(db, n, report(assigned=(), slots=2, modules=["toy"], home_max_gb=30, origin="local"), tokens=0)
    refused(db, "hostsessions.pool_adopt", n["node_id"], {"pool": "other"}, "unknown_pool")
    r = run_op(db, "hostsessions.pool_adopt", n["node_id"], params={"pool": "macos-ci"})["result"]
    assert (r["slots"], r["modules"], r["home_max_gb"]) == (2, ["toy"], 30.0)
    assert r["adopt"] is True
    assert stmt_of(db, n)["host_session_pools"] == {"macos-ci": {"slots": 2, "modules": ["toy"], "home_max_gb": 30.0,
                                                                 "adopt": True}}
    refused(db, "hostsessions.pool_adopt", n["node_id"], {"pool": "macos-ci"}, "adopted already")
    n = beat(db, n, report(assigned=(), origin="declared"), tokens=0)
    from oarbank.coordinator import hostsessions as H
    H.set_declared(db, n["node_id"], "macos-ci", None)
    refused(db, "hostsessions.pool_adopt", n["node_id"], {"pool": "macos-ci"}, "pool_not_local")


def test_pool_set_never_takes_over_a_local_pool_and_an_adopted_pool_keeps_its_flag(db, signing):
    n = node(db, report(assigned=(), slots=3, origin="local"))
    nid = n["node_id"]
    for slots in (3, 2):
        with pytest.raises(Exception) as e:
            run_op(db, "hostsessions.pool_set", nid, params={"pool": "macos-ci", "slots": slots})
        assert e.value.code == "pool_is_local" and "oarbank host-session pool adopt mini macos-ci" in e.value.detail
    assert hostsessions.declared(db, nid) is None
    plan = ops_plan(db, "hostsessions.pool_adopt", nid, {"pool": "macos-ci"})
    assert "marked adopt" in plan["impact"]["means"] and "A later remove deletes those accounts" in plan["impact"]["means"]
    run_op(db, "hostsessions.pool_adopt", nid, params={"pool": "macos-ci"})
    entry = {"slots": 3, "modules": None, "home_max_gb": None, "adopt": True}
    assert stmt_of(db, n)["host_session_pools"] == {"macos-ci": entry}
    # the node has not applied it yet (still reports it local): resizing the adopted pool keeps the flag
    r = run_op(db, "hostsessions.pool_set", nid, params={"pool": "macos-ci", "slots": 4})["result"]
    assert r["adopted"] == [nid] and "adopt" not in r
    assert stmt_of(db, n)["host_session_pools"]["macos-ci"] == {**entry, "slots": 4}
    n = beat(db, n, report(assigned=(), slots=4, origin="declared"), tokens=0)
    plan = ops_plan(db, "hostsessions.pool_set", nid, {"pool": "macos-ci", "slots": 2, "modules": ["toy"]})
    assert "stays adopted" in plan["impact"]["nodes"][0]
    run_op(db, "hostsessions.pool_set", nid, params={"pool": "macos-ci", "slots": 2, "modules": ["toy"]})
    assert stmt_of(db, n)["host_session_pools"]["macos-ci"] == {**entry, "slots": 2, "modules": ["toy"]}
    plan = ops_plan(db, "hostsessions.pool_remove", nid, {"pool": "macos-ci"})
    assert "the accounts an administrator made are deleted too" in plan["impact"]["nodes"][0]
    run_op(db, "hostsessions.pool_remove", nid, params={"pool": "macos-ci"})
    assert stmt_of(db, n)["host_session_pools"] == {}
    # a declared pool the node later reports as made there (an administrator made one by hand) is not resized either
    m = node(db, {**report(assigned=()), "pools": []}, name="mini2")
    run_op(db, "hostsessions.pool_set", m["node_id"], params={"pool": "macos-ci", "slots": 1})
    m = beat(db, m, report(assigned=(), slots=2, origin="local"), tokens=0)
    refused(db, "hostsessions.pool_set", m["node_id"], {"pool": "macos-ci", "slots": 2}, "pool_is_local")
    run_op(db, "hostsessions.pool_adopt", m["node_id"], params={"pool": "macos-ci"})     # adopting it says so
    assert stmt_of(db, m)["host_session_pools"]["macos-ci"] == {"slots": 2, "modules": None, "home_max_gb": None,
                                                                "adopt": True}


def test_the_bounds_are_the_nodes_and_adopt_names_the_value_a_node_pool_breaks(db, signing):
    H = hostsessions
    assert H.check_pool_entry("ci", 1, ["m" * 64], 4096)["home_max_gb"] == 4096.0
    assert H.check_pool_entry("ci", 1, ["a.b_c+d-1", "Z9"])["modules"] == ["Z9", "a.b_c+d-1"]
    for mods, bad in ((["m" * 65], "m" * 65), (["ok", "-x"], "-x"), (["a b"], "a b"), ([""], "")):
        with pytest.raises(H.HostSessionError) as e:
            H.check_pool_entry("ci", 1, mods)
        assert e.value.code == "bad_modules" and repr(bad) in e.value.detail
    for home in (0, -1, 4096.5, True, "5"):
        with pytest.raises(H.HostSessionError) as e:
            H.check_pool_entry("ci", 1, None, home)
        assert e.value.code == "bad_home_max_gb" and repr(home) in e.value.detail
    n = node(db, report(assigned=()))
    for pool, code, shown in (({"modules": ["toy", "bad name!"]}, "bad_modules", "'bad name!'"),
                              ({"home_max_gb": 5000}, "bad_home_max_gb", "5000"),
                              ({"modules": ["x" * 65]}, "bad_modules", "x" * 65)):
        n = beat(db, n, report(assigned=(), origin="local", **pool), tokens=0)
        with pytest.raises(Exception) as e:
            run_op(db, "hostsessions.pool_adopt", n["node_id"], params={"pool": "macos-ci"})
        assert e.value.code == code and shown in e.value.detail and "cannot be adopted as the node reports it" in \
            e.value.detail and "change it on the node first" in e.value.detail, e.value.detail
    assert hostsessions.declared(db, n["node_id"]) is None


def test_a_group_target_changes_every_member_or_none_and_names_each_member_that_refused(db, signing):
    a = node(db, {**report(assigned=()), "pools": []}, "a")
    b = node(db, report(assigned=(), origin="local"), "b")
    c = node(db, report(assigned=(), origin="local"), "c")
    run_op(db, "groups.create", "lab", {"name": "lab", "members": [a["node_id"], b["node_id"], c["node_id"]]})
    with pytest.raises(Exception) as e:
        run_op(db, "hostsessions.pool_set", "lab", params={"pool": "macos-ci", "slots": 1})
    d = e.value.detail
    assert e.value.code == "pool_is_local" and "nothing declared on any member: 2 of 3 refused" in d
    assert "b: b has a pool macos-ci" in d and "c: c has a pool macos-ci" in d and "a:" not in d
    assert all(hostsessions.declared(db, x["node_id"]) is None for x in (a, b, c)), "no member half-declared"
    # removing from a group: the members that declare it, the others named
    run_op(db, "hostsessions.pool_set", "lab", params={"pool": "ios", "slots": 1})
    run_op(db, "hostsessions.pool_remove", a["node_id"], params={"pool": "ios"})
    plan = ops_plan(db, "hostsessions.pool_remove", "lab", {"pool": "ios"})
    assert len(plan["impact"]["nodes"]) == 2 and plan["impact"]["not declared on"] == "a"
    r = run_op(db, "hostsessions.pool_remove", "lab", params={"pool": "ios"})["result"]
    assert sorted(r["nodes"]) == sorted([b["node_id"], c["node_id"]]) and r["not_declared"] == [a["node_id"]]


def test_a_pool_is_applied_only_on_a_statement_whose_signature_statements_sign_verified(db, signing):
    import base64
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    n = node(db, {**report(assigned=()), "pools": []})
    run_op(db, "hostsessions.pool_set", n["node_id"], params={"pool": "ios", "slots": 1})
    signing(db, n)                                       # pins the owner's key
    run_op(db, "hostsessions.pool_set", n["node_id"], params={"pool": "ios", "slots": 2})
    seq = stmt_of(db, n)["seq"]
    text = statements.statement(db, n["node_id"])["statement"]
    forged = base64.b64encode(Ed25519PrivateKey.generate().sign(text.encode())).decode()
    refused(db, "nodes.sign_statement", n["node_id"], {"statement": text, "signature": forged}, "bad_statement_signature")
    refused(db, "nodes.sign_statement", n["node_id"], {"statement": text.replace('"slots":2', '"slots":8'),
                                                       "signature": forged}, "bad_statement_signature")
    n = beat(db, n, declared_report(seq=seq, pools={"ios": {"ok": True, "error": None, "slots": 2}}, origin="declared"),
             tokens=0)
    row = next(r for r in hostsessions.pool_rows(db, fresh(db, n)) if r["name"] == "ios")
    assert row["state"] == "pending signature", "a node reporting the seq does not make an unsigned statement applied"
    signing(db, n)
    row = next(r for r in hostsessions.pool_rows(db, fresh(db, n)) if r["name"] == "ios")
    assert row["state"] == "applied"


def test_release_bumps_its_pools_number_which_outlives_the_pool(db, signing):
    n = node(db, report(assigned=(), quarantined=1))
    refused(db, "hostsessions.release_quarantine", n["node_id"], {"pool": "nope"}, "unknown_pool")
    r = run_op(db, "hostsessions.release_quarantine", n["node_id"], params={"pool": "macos-ci"})["result"]
    assert r["release"] == 1 and r["quarantined"] == 1 and r["pending_signature"] == [n["node_id"]]
    s = stmt_of(db, n)
    assert s["host_session_release"] == {"macos-ci": 1} and "host_session_pools" not in s, "a local pool stays local"
    run_op(db, "hostsessions.release_quarantine", n["node_id"], params={"pool": "macos-ci"})
    assert stmt_of(db, n)["host_session_release"] == {"macos-ci": 2} and stmt_of(db, n)["seq"] == s["seq"] + 1
    signing(db, n)


def test_a_group_target_declares_the_pool_on_every_member_with_a_statement_each(db, signing):
    a, b, c = node(db, report(assigned=()), "a"), node(db, report(assigned=()), "b"), node(db, report(assigned=()), "c")
    run_op(db, "groups.create", "lab", {"name": "lab", "members": [a["node_id"], b["node_id"]]})
    r = run_op(db, "hostsessions.pool_set", "lab", params={"pool": "ci", "slots": 2})["result"]
    assert sorted(r["nodes"]) == sorted([a["node_id"], b["node_id"]]) and sorted(r["statements"]) == sorted(r["nodes"])
    for x in (a, b):
        assert stmt_of(db, x)["node_id"] == x["node_id"] and stmt_of(db, x)["host_session_pools"] == {
            "ci": {"slots": 2, "modules": None, "home_max_gb": None}}
    assert statements.statement(db, c["node_id"]) is None or "host_session_pools" not in stmt_of(db, c)
    plan = ops_plan(db, "hostsessions.pool_remove", "lab", {"pool": "ci"})
    assert len(plan["impact"]["nodes"]) == 2 and "every host session running on that node ends" in plan["impact"]["means"]
    run_op(db, "hostsessions.pool_remove", "lab", params={"pool": "ci"})
    assert stmt_of(db, a)["host_session_pools"] == {} == stmt_of(db, b)["host_session_pools"]


def ops_plan(db, op, target, params):
    from oarbank.coordinator import ops
    return ops.execute(db, ops.OpRequest(op=op, actor="test", source="system", target=target, params=params,
                                         reason="test", dry_run=True))["plan"]


def declared_report(seq=None, error=None, pools=None, applied_at=None, **kw):
    import time
    return {**report(**kw), "declared": {"seq": seq, "applied_at": applied_at or time.time() + 5, "error": error,
                                         "pools": pools or {}}}


def test_each_pools_state_comes_from_the_statement_and_the_root_jobs_report(db, signing):
    from oarbank.coordinator import hostsessions as H
    n = node(db, report(assigned=()))
    state = lambda: {r["name"]: (r["state"], r["error"]) for r in H.pool_rows(db, fresh(db, n))}
    assert state() == {"macos-ci": ("local", None)}
    run_op(db, "hostsessions.pool_set", n["node_id"], params={"pool": "ios", "slots": 2})
    assert state()["ios"] == ("pending signature", None)
    row = next(r for r in H.node_doc(db, fresh(db, n))["pools"] if r["name"] == "ios")
    assert row == {"name": "ios", "origin": "declared", "declared": {"slots": 2, "modules": None, "home_max_gb": None},
                   "actual": None, "state": "pending signature", "error": None}
    signing(db, n)
    seq = stmt_of(db, n)["seq"]
    assert state()["ios"] == ("applying", None)
    beat(db, n, declared_report(seq=seq - 1), tokens=0)
    assert state()["ios"] == ("applying", None), "an older seq applied"
    beat(db, n, declared_report(seq=seq, pools={"ios": {"ok": False, "error": "no free uid", "slots": 0}}), tokens=0)
    assert state()["ios"] == ("failed", "no free uid")
    beat(db, n, declared_report(seq=seq, pools={"ios": {"ok": False, "error": "HOST_SESSION_POOL_LOCAL: clash",
                                                        "slots": 0}}), tokens=0)
    assert state()["ios"] == ("failed", "HOST_SESSION_POOL_LOCAL: clash")
    beat(db, n, declared_report(seq=None, error="HOST_SESSION_POOLS_BAD_SIGNATURE: no pinned key"), tokens=0)
    assert state()["ios"] == ("failed", "HOST_SESSION_POOLS_BAD_SIGNATURE: no pinned key"), \
        "the whole statement refused after it was built"
    hs = declared_report(seq=seq, pools={"ios": {"ok": True, "error": None, "slots": 2}})
    hs["pools"].append({"name": "ios", "slots": 2, "quarantined": 1, "network": ["none"], "origin": "declared"})
    beat(db, n, hs, tokens=0)
    row = next(r for r in H.node_doc(db, fresh(db, n))["pools"] if r["name"] == "ios")
    assert row["state"] == "applied" and row["actual"]["slots"] == 2 and row["actual"]["quarantined"] == 1
    assert H.node_doc(db, fresh(db, n))["managed"] == "coordinator"
    withheld = lambda code: {**hs, "declared": {"seq": None, "applied_at": 1, "error": f"{code}: withheld", "pools": {}}}
    beat(db, n, withheld("HOST_SESSION_POOLS_FORBIDDEN"), tokens=0)
    assert state()["ios"] == ("forbidden", None) and state()["macos-ci"] == ("local", None)
    beat(db, n, withheld("HOST_SESSION_POOLS_UNSIGNED"), tokens=0)
    assert state()["ios"] == ("failed", "HOST_SESSION_POOLS_UNSIGNED: withheld")
    assert H.declared_reason(H.pool_states(db, fresh(db, n))["ios"], "ios")[0] == "HOST_SESSION_POOLS_UNSIGNED"
    assert {r["state"] for r in H.pool_rows(db, fresh(db, n))} <= {"pending signature", "applying", "applied", "failed",
                                                                    "forbidden", "local"}


def test_explain_names_why_a_declared_pool_is_not_there_yet(db, signing):
    n = node(db, report(assigned=()))
    run_op(db, "hostsessions.assign", n["node_id"], params={"module": "toy"})
    n = beat(db, n, {**report(), "pools": []}, tokens=0)
    assert "HOST_SESSION_POOL_MISSING" in golden_codes(db, n)
    run_op(db, "hostsessions.pool_set", n["node_id"], params={"pool": "macos-ci", "slots": 1})
    codes = golden_codes(db, n)
    assert "HOST_SESSION_POOL_APPLYING" in codes and "HOST_SESSION_POOL_MISSING" not in codes
    signing(db, n)
    seq = stmt_of(db, n)["seq"]
    assert "HOST_SESSION_POOL_APPLYING" in golden_codes(db, n)
    n = beat(db, n, {**declared_report(seq=seq, pools={"macos-ci": {"ok": False, "error": "disk full", "slots": 0}}),
                     "pools": []}, tokens=0)
    assert "HOST_SESSION_POOL_FAILED" in golden_codes(db, n)
    assert {"HOST_SESSION_POOL_APPLYING", "HOST_SESSION_POOL_FAILED", "HOST_SESSION_POOLS_UNSIGNED",
            "HOST_SESSION_POOLS_FORBIDDEN"} <= {c.code for c in RC.CODES}
    # applied: the pool is there and the job runs
    n = beat(db, n, declared_report(seq=seq, pools={"macos-ci": {"ok": True, "error": None, "slots": 1}},
                                    origin="declared"))
    assert len(claim(db, n)) == 1


def test_the_cli_runs_every_pool_subcommand_and_lists_declared_next_to_actual(db, signing, monkeypatch, capsys):
    import argparse
    from fastapi.testclient import TestClient
    from oarbank.cli import main as cli
    from oarbank.coordinator import app as coord_app
    from helpers import admin_headers
    n = node(db, report(assigned=()))
    run_op(db, "hostsessions.pool_set", n["node_id"], params={"pool": "ios", "slots": 2})
    api = TestClient(coord_app.admin_app(db), base_url="http://127.0.0.1:7401")
    monkeypatch.setattr(cli, "api", lambda method, path, body=None, timeout=600:
                        api.request(method, path, headers=admin_headers(db), json=body).json())
    calls = []
    monkeypatch.setattr(cli, "run_op", lambda op, target=None, params=None, reason=None, yes=False, **k:
                        calls.append((op, target, params)) or {"result": {"pending_signature": [target]}})
    p = cli.parser()
    run = lambda *argv: cli.cmd_host_session(p.parse_args(["host-session", *argv]))
    run("pool", "list")
    out = capsys.readouterr().out
    assert "pools managed on the coordinator" in out and "macos-ci" in out and "local" in out
    assert "ios" in out and "declared 2, actual none" in out and "pending signature" in out
    run("pool", "list", "mini", "--json")
    assert json.loads(capsys.readouterr().out)["nodes"][0]["pools"][0]["name"] == "ios"
    run("pool", "set", "lab", "ios", "--slots", "3", "--modules", "toy,other", "--home-max-gb", "25", "--yes")
    assert "pending signature: oarbank node sign lab" in capsys.readouterr().out
    run("pool", "remove", "mini", "ios", "--yes")
    run("pool", "adopt", "mini", "macos-ci", "--yes")
    run("pool", "release", "mini", "macos-ci")
    run("assign", "mini", "toy", "--yes")
    run("unassign", "mini", "toy")
    assert calls == [("hostsessions.pool_set", "lab", {"pool": "ios", "slots": 3, "modules": ["toy", "other"],
                                                       "home_max_gb": 25.0}),
                     ("hostsessions.pool_remove", "mini", {"pool": "ios"}),
                     ("hostsessions.pool_adopt", "mini", {"pool": "macos-ci"}),
                     ("hostsessions.release_quarantine", "mini", {"pool": "macos-ci"}),
                     ("hostsessions.assign", "mini", {"module": "toy"}), ("hostsessions.unassign", "mini", {"module": "toy"})]
    run("list")
    assert "ios" in capsys.readouterr().out
    for bad in (["pool", "set", "mini", "ios"], ["pool", "remove", "mini"], ["pool", "frob", "a", "b"], ["assign", "mini"]):
        with pytest.raises(SystemExit):
            run(*bad)
    from oarbank.contracts import operations, parity
    for op in ("hostsessions.pool_set", "hostsessions.pool_remove", "hostsessions.pool_adopt",
               "hostsessions.release_quarantine"):
        assert all(parity.cli_exists(c) for c in operations.REGISTRY[op].cli), op


def test_readiness_counts_the_modules_account_pool_as_claim_does(db):
    """A stage reserves the core pool `host_session`; a node offers it as `host_session:<account pool>`. Readiness said
    "no host_session pool" on every node, whatever pools it had (jobs placed all the same)."""
    from oarbank.coordinator import readiness
    n = node(db, report())
    run_op(db, "hostsessions.assign", n["node_id"], params={"module": "toy"})
    n = beat(db, n, report())
    from oarbank_sdk import manifest as mf
    man = mf.load(Path(modstore.installed(db, "toy")[-1]["path"]) / "oarbank-module.toml")
    stage = next(s for s in man.job_stages() if hostsessions.POOL in s.requires.pools)
    assert readiness._stage_reasons("toy", stage, fresh(db, n), set(), True, man) == []
    bare = beat(db, n, report(), tokens=0)                  # the node offers no slot of that pool
    why = readiness._stage_reasons("toy", stage, bare, set(), True, man)
    assert len(why) == 1 and why[0].startswith("no host-session pool macos-ci assigned to toy on this node")
    assert "oarbank host-session pool set <node> macos-ci" in why[0] and "host_session pool" not in why[0]


def test_a_job_that_sizes_itself_keeps_the_pool_its_stage_reserves(db):
    """jobs.enqueue took an item's resources in place of the stage's: a module that set cpu and mem_gb lost the stage's
    pools, so its runner got no host session (and no way to name the pool itself: only the stage's is renamed)."""
    from oarbank.coordinator import effects, modcalls
    stage = next(s.name for s in modcalls.info("toy").manifest.stages if hostsessions.POOL in s.requires.pools)
    base = effects.job_resources("toy", stage, None)
    assert base["pools"] == {POOL: 1}
    sized = effects.job_resources("toy", stage, {"cpu": 2.0, "mem_gb": 0.5})
    assert sized == {"cpu": 2.0, "mem_gb": 0.5, "pools": {POOL: 1}}
    # an item that names pools replaces the stage's, the core pool renamed like the stage's
    assert effects.job_resources("toy", stage, {"cpu": 1, "mem_gb": 1, "pools": {hostsessions.POOL: 1, "gpu": 1}})["pools"] \
        == {POOL: 1, "gpu": 1}
    assert effects.job_resources("toy", stage, {"cpu": 1, "mem_gb": 1, "pools": {}})["pools"] == {}
