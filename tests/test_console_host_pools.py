"""The node page's Host sessions card with pools declared from the coordinator (docs/design/host-session-pools.md, D72):
pool rows (origin, declared next to actual, state and its reason), the Add, Resize, Remove, Release quarantine and Manage
from here forms, and how the console turns the pool form into operation parameters. The coordinator's operations are
built apart from the console: the registry gets stand-ins here when it lacks them, and the node document's `pools` are
stubbed."""
import json

import pytest

from oarbank.console import forms, views
from oarbank.contracts import operations
from oarbank.coordinator import hostsessions

from helpers import FACTS
from test_console import env, Server  # noqa: F401  (the console fixture)

POOL_OPS = {"hostsessions.pool_set": "T2", "hostsessions.pool_remove": "T2", "hostsessions.pool_adopt": "T2",
            "hostsessions.release_quarantine": "T1"}


@pytest.fixture
def pool_ops(monkeypatch):
    for op, tier in POOL_OPS.items():
        if op not in operations.REGISTRY:
            monkeypatch.setitem(operations.REGISTRY, op, operations.Operation(
                id=op, area="nodes", summary=f"stand-in {op}", tier=tier, preview=tier == "T2", min_role="admin",
                category="modify", idempotency="declarative", routes=operations.OPR(op), gui=operations.CON(op)))


ACTUAL = {"slots": 2, "quarantined": 1, "network": ["none", "allowlist"], "modules": ["toy"], "home_max_gb": None}
POOLS = [
    {"name": "ci", "origin": "declared", "declared": {"slots": 3, "modules": ["toy"], "home_max_gb": 20}, "actual": ACTUAL,
     "state": "applying", "error": None},
    {"name": "lab", "origin": "declared", "declared": {"slots": 1, "modules": None, "home_max_gb": None}, "actual": None,
     "state": "failed", "error": "volume has 2 GB free, home_max_gb 20 needs more"},
    {"name": "wait", "origin": "declared", "declared": {"slots": 1, "modules": None, "home_max_gb": None}, "actual": None,
     "state": "pending signature", "error": None},
    {"name": "nope", "origin": "declared", "declared": {"slots": 1, "modules": None, "home_max_gb": None}, "actual": None,
     "state": "forbidden", "error": None},
    {"name": "hand", "origin": "local", "declared": None, "actual": {**ACTUAL, "quarantined": 0}, "state": "local", "error": None},
]


def dress(env, monkeypatch, pools=POOLS):
    db, n = env["db"], env["node"]
    hs = {"supported": True, "helper": "running", "assigned": [],
          "pools": [{"name": "ci", **ACTUAL}, {"name": "hand", **{**ACTUAL, "quarantined": 0}}]}
    db.x("UPDATE nodes SET facts_json=? WHERE node_id=?", (json.dumps({**FACTS, "host_session": hs}), n["node_id"]))
    real = hostsessions.node_doc
    monkeypatch.setattr(hostsessions, "node_doc", lambda r, node: {**real(r, node), **({"pools": pools} if pools is not None else {})})
    return n["node_id"]


def card(env, nid) -> str:
    r = env["c"].get(f"/nodes/{nid}")
    assert r.status_code == 200, r.text[:300]
    assert 'id="host-sessions"' in r.text
    return r.text.split('id="host-sessions"', 1)[1].split("<h2", 1)[0]


def test_each_state_is_shown_with_its_reason(env, monkeypatch, pool_ops):
    page = card(env, dress(env, monkeypatch))
    assert "A pool is a set of hidden local accounts" in page and "oarbank node sign" in page
    for text in ("Managed", "Local", "applying", "pending signature", "failed", "volume has 2 GB free", "forbidden",
                 "made on the Mac, managed there"):
        assert text in page, text
    assert 'id="pool-ci"' in page and '<span title="declared">3</span> / <span title="actual">2</span>' in page
    assert 'class="chip bad">1</span>' in page                                          # one quarantined slot


def test_actions_follow_origin_and_quarantine(env, monkeypatch, pool_ops):
    page = card(env, dress(env, monkeypatch))
    assert page.count('action="/do/hostsessions.release_quarantine"') == 1              # only ci has quarantined slots
    assert page.count('action="/do/hostsessions.pool_adopt"') == 1                      # only the local pool
    assert page.count('action="/do/hostsessions.pool_remove"') == 4                     # the declared ones
    assert page.count('action="/do/hostsessions.pool_set"') == 5                        # four Resize forms and Add pool
    assert "deletes its accounts and their home folders" in page and "ends any session running" in page
    assert 'name="p.slots" type="number" min="1" max="8"' in page


def test_old_data_renders_from_the_reported_pools_without_managing_them(env, monkeypatch, pool_ops):
    page = card(env, dress(env, monkeypatch, pools=None))
    assert 'id="pool-ci"' in page and 'id="pool-hand"' in page and "made on the Mac, managed there" in page
    assert "Managed" not in page and page.count('action="/do/hostsessions.pool_remove"') == 0


def test_without_the_operations_the_card_is_as_before(env, monkeypatch):
    for op in POOL_OPS:
        monkeypatch.delitem(operations.REGISTRY, op, raising=False)
    page = card(env, dress(env, monkeypatch))
    assert "/do/hostsessions.pool_" not in page and "sudo oarbank-node host-session-pool create" not in page
    assert "Add pool" not in page


def test_pool_rows_read_defensively():
    rows = views.pool_rows({"pools": [{"name": "x"}, {"nope": 1}, "junk",
                                      {"name": "y", "origin": "declared", "state": "weird", "declared": "bad",
                                       "actual": {"quarantined": None}}]}, {"x": 2})
    assert [(r["name"], r["origin"], r["state"], r["in_use"], r["quarantined"]) for r in rows] == [
        ("x", "local", "local", 2, 0), ("y", "declared", "applying", 0, 0)]
    assert views.pool_rows({}, {}) == []
    assert views.pool_rows({"report": {"pools": [{"name": "a", "slots": 1}]}}, {})[0]["origin"] == "local"


def test_the_pool_form_becomes_operation_params():
    f = {"p.pool": " ci ", "p.slots": "3", "p.modules": "toy, other  third", "p.home_max_gb": "12.5"}
    assert forms.params_for("hostsessions.pool_set", f, None) == {"pool": "ci", "slots": 3, "modules": ["toy", "other", "third"],
                                                                  "home_max_gb": 12.5}
    assert forms.params_for("hostsessions.pool_set", {"p.pool": "a", "p.slots": "1", "p.modules": "", "p.home_max_gb": ""}, None) == \
        {"pool": "a", "slots": 1}
    assert forms.params_for("hostsessions.pool_remove", {"params": '{"pool": "ci"}'}, None) == {"pool": "ci"}


def test_remedies_for_the_pool_operations_open_the_card():
    for op in POOL_OPS:
        assert views.REMEDY_FORMS[op][0] == "/nodes/{node}#host-sessions"
