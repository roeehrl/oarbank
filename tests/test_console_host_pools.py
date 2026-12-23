"""The node page's Host sessions card with pools declared from the coordinator (docs/design/host-session-pools.md, D72):
pool rows (origin, declared next to actual, state and its reason), the Add, Resize, Remove, Release quarantine and Manage
from here forms, and how the console turns the pool form into operation parameters. The card renders the real
`hostsessions.node_doc`: the pools are declared with the real operations (hostsessions.pool_set, nodes.sign_statement) in
signing mode, and the node's report (its helper's pools and the root job's `declared` result) is written as the agent
sends it."""
import base64
import json
import time

import pytest

from oarbank.console import forms, views
from oarbank.contracts import operations
from oarbank.coordinator import hostsessions, statements

from helpers import FACTS, run_op, set_node
from test_console import env, Server  # noqa: F401  (the console fixture)

POOL_OPS = {"hostsessions.pool_set": "T2", "hostsessions.pool_remove": "T2", "hostsessions.pool_adopt": "T2",
            "hostsessions.release_quarantine": "T1"}


@pytest.fixture
def owner(monkeypatch):
    """Signing mode with the owner's key pinned: sign(db, node_id) signs the node's current statement (its seq)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from oarbank.coordinator import config as C
    monkeypatch.setattr(C, "RELEASE_SIGNING", True)
    key = Ed25519PrivateKey.generate()

    def sign(db, nid):
        db.set_state("release_pubkey", base64.b64encode(key.public_key().public_bytes_raw()).decode())
        cur = statements.statement(db, nid)
        run_op(db, "nodes.sign_statement", nid, params={"statement": cur["statement"],
                                                         "signature": base64.b64encode(key.sign(cur["statement"].encode())).decode()})
        return cur["seq"]
    return sign


def pool(name, slots, quarantined=0, origin="local", modules=(), home_max_gb=50.0):
    return {"name": name, "slots": slots, "quarantined": quarantined, "network": ["none", "allowlist"],
            "modules": list(modules), "home_max_gb": home_max_gb, "origin": origin}


def report(db, nid, pools, declared=None):
    """The agent's `host_session` facts (hostsession.rs `facts`): its helper's pools and the root job's result."""
    hs = {"supported": True, "helper": "running", "assigned": [], "pools": pools}
    if declared is not None:
        hs["declared"] = declared
    db.x("UPDATE nodes SET facts_json=? WHERE node_id=?", (json.dumps({**FACTS, "host_session": hs}), nid))


def result(seq, pools=None, error=None):
    return {"seq": seq, "applied_at": time.time() + 5, "error": error, "pools": pools or {}}


def card(env, nid) -> str:
    r = env["c"].get(f"/nodes/{nid}")
    assert r.status_code == 200, r.text[:300]
    assert 'id="host-sessions"' in r.text
    return r.text.split('id="host-sessions"', 1)[1].split("<h2", 1)[0]


def row(page, name) -> str:
    return page.split(f'id="pool-{name}"', 1)[1].split("</tr>", 1)[0]


def doc_row(env, nid, name) -> dict:
    n = env["db"].one("SELECT * FROM nodes WHERE node_id=?", (nid,))
    return next(r for r in hostsessions.node_doc(env["db"], n)["pools"] if r["name"] == name)


def test_each_state_of_the_real_document_is_shown_with_its_reason(env, owner):
    db, nid = env["db"], env["node"]["node_id"]
    hand = pool("hand", 2)
    report(db, nid, [hand])
    page = card(env, nid)
    assert "A pool is a set of hidden local accounts" in page and "oarbank node sign" in page
    assert "Local" in row(page, "hand") and "made on the Mac, managed there" in row(page, "hand")
    # declared: pending signature until the owner signs
    run_op(db, "hostsessions.pool_set", nid, params={"pool": "ci", "slots": 2, "modules": ["toy"], "home_max_gb": 20})
    assert doc_row(env, nid, "ci")["state"] == "pending signature"
    page = card(env, nid)
    assert "Managed" in row(page, "ci") and "pending signature" in row(page, "ci")
    assert '<span title="declared">2</span> / <span title="actual">–</span>' in row(page, "ci")
    # signed: applying until the node reports that seq
    s1 = owner(db, nid)
    assert "applying" in row(card(env, nid), "ci")
    # root applied it, the helper reports the pool (one slot quarantined)
    report(db, nid, [hand, pool("ci", 2, quarantined=1, origin="declared", modules=["toy"], home_max_gb=20.0)],
           result(s1, {"ci": {"ok": True, "error": None, "slots": 2}}))
    assert doc_row(env, nid, "ci")["state"] == "applied"
    page = card(env, nid)
    assert "applied" in row(page, "ci") and '<span title="declared">2</span> / <span title="actual">2</span>' in row(page, "ci")
    assert 'class="chip bad">1</span>' in row(page, "ci")                                 # one quarantined slot
    # a resize root has not applied yet
    run_op(db, "hostsessions.pool_set", nid, params={"pool": "ci", "slots": 3, "modules": ["toy"], "home_max_gb": 20})
    owner(db, nid)
    page = card(env, nid)
    assert "applying" in row(page, "ci") and '<span title="declared">3</span> / <span title="actual">2</span>' in row(page, "ci")
    # root refused the pool
    s2 = statements.statement(db, nid)["seq"]
    report(db, nid, [hand, pool("ci", 2, origin="declared", modules=["toy"], home_max_gb=20.0)],
           result(s2, {"ci": {"ok": False, "error": "HOST_SESSION_POOL_INVALID: home_max_gb 20 is more than the 2.0 GB free",
                              "slots": 2}}))
    page = card(env, nid)
    assert "failed" in row(page, "ci") and "more than the 2.0 GB free" in row(page, "ci")
    # this Mac keeps its pools local
    set_node(db, env["node"], "host_session_pools", "local")
    page = card(env, nid)
    assert "forbidden" in row(page, "ci") and "made on the Mac, managed there" in row(page, "hand")


def test_actions_follow_origin_and_quarantine(env, owner):
    db, nid = env["db"], env["node"]["node_id"]
    hand = pool("hand", 1)
    report(db, nid, [hand])
    run_op(db, "hostsessions.pool_set", nid, params={"pool": "ci", "slots": 2})
    run_op(db, "hostsessions.pool_set", nid, params={"pool": "lab", "slots": 1})
    s = owner(db, nid)
    report(db, nid, [hand, pool("ci", 2, quarantined=1, origin="declared"), pool("lab", 1, origin="declared")],
           result(s, {"ci": {"ok": True, "error": None, "slots": 2}, "lab": {"ok": True, "error": None, "slots": 1}}))
    page = card(env, nid)
    assert page.count('action="/do/hostsessions.release_quarantine"') == 1              # only ci has quarantined slots
    assert page.count('action="/do/hostsessions.pool_adopt"') == 1                      # only the local pool
    assert page.count('action="/do/hostsessions.pool_remove"') == 2                     # the declared ones
    assert page.count('action="/do/hostsessions.pool_set"') == 3                        # two Resize forms and Add pool
    assert "deletes its accounts and their home folders" in page and "ends any session running" in page
    assert 'name="p.slots" type="number" min="1" max="8"' in page
    assert 'pattern="[a-z][a-z0-9-]*"' in page, "the Add form's name rule is the coordinator's (a letter first)"
    # the Release quarantine form runs the real operation: the statement asks root to clean ci's slots once
    run_op(db, "hostsessions.release_quarantine", nid, params={"pool": "ci"})
    assert json.loads(statements.statement(db, nid)["statement"])["host_session_release"] == {"ci": 1}
    # the Manage from here form adopts the local pool at its size
    run_op(db, "hostsessions.pool_adopt", nid, params={"pool": "hand"})
    assert hostsessions.declared(db, nid)["hand"]["slots"] == 1
    assert "pending signature" in row(card(env, nid), "hand")


def test_old_data_renders_from_the_reported_pools_without_managing_them(env, monkeypatch, owner):
    db, nid = env["db"], env["node"]["node_id"]
    report(db, nid, [pool("ci", 2, quarantined=1), pool("hand", 1)])
    real = hostsessions.node_doc                         # a document from before 2.13: no `pools`
    monkeypatch.setattr(hostsessions, "node_doc", lambda r, n: {k: v for k, v in real(r, n).items() if k != "pools"})
    page = card(env, nid)
    assert 'id="pool-ci"' in page and 'id="pool-hand"' in page and "made on the Mac, managed there" in page
    assert "Managed" not in page and page.count('action="/do/hostsessions.pool_remove"') == 0


def test_without_the_operations_the_card_is_as_before(env, monkeypatch):
    db, nid = env["db"], env["node"]["node_id"]
    report(db, nid, [pool("hand", 1)])
    for op in POOL_OPS:
        monkeypatch.delitem(operations.REGISTRY, op, raising=False)
    page = card(env, nid)
    assert "/do/hostsessions.pool_" not in page and "sudo oarbank-node host-session-pool create" not in page
    assert "Add pool" not in page


def test_the_operations_are_registered_with_their_tiers():
    for op, tier in POOL_OPS.items():
        assert operations.REGISTRY[op].tier == tier, op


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


def test_the_card_lists_the_macos_guest_images(env):
    """docs/design/macos-guests.md: an image shows the card even without a pool, and what the node wrote is escaped."""
    db, nid = env["db"], env["node"]["node_id"]
    image = {"name": "xcode", "build": "b1", "macos": "27.3.1", "xcode": "27.3", "runtimes": ["iOS 27.3", "<b>x</b>"],
             "built_at": 1.7e9, "bytes": 41e9}
    hs = {"supported": True, "helper": "running", "assigned": [], "pools": [], "guests": [image, {"name": "bare"}]}
    db.x("UPDATE nodes SET facts_json=? WHERE node_id=?", (json.dumps({**FACTS, "host_session": hs}), nid))
    page = card(env, nid)
    got = page.split('id="guest-xcode"', 1)[1].split("</tr>", 1)[0]
    for want in ("27.3.1", "<td>27.3</td>", "iOS 27.3, &lt;b&gt;x&lt;/b&gt;", "b1", "41 GB"):
        assert want in got, (want, got)
    assert "not reported" in page.split('id="guest-bare"', 1)[1].split("</tr>", 1)[0]
    assert "0 of 2 guests reserved now" in page
    report(db, nid, [pool("hand", 1)])
    assert "macos-guests" not in card(env, nid)
