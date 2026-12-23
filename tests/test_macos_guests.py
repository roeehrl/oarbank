"""macOS guests on the coordinator (docs/design/macos-guests.md; D73-D77, S34): the images in the version's grants, digest
and approval text, the release entry, the node's report of its images (untrusted, bounded), placement by every image the
module version on the node names, explain, readiness, two guests a node, the console and the CLI. The guest program and
the agent are tested in the Rust crates and tests/rust."""
import json
import shutil
from pathlib import Path

import pytest

from oarbank.contracts import reason_codes as RC
from oarbank.coordinator import core, detail, explain, hostsessions, invariants, listeners, modcalls, modsandbox, modstore, \
    readiness, releases

from helpers import FACTS, enrolled_node, fresh, install, make_db, run_op
from test_host_sessions import DOCTOR, POOL, TOY_DIR, golden_codes, report

IMAGE = {"name": "xcode", "build": "b1", "macos": "27.3.1", "xcode": "27.3", "runtimes": ["iOS 27.3"], "built_at": 1.7e9,
         "bytes": 41_000_000_000}


def guest_toy(tmp_path, guests=("xcode",), guest_only=False, network="none", version=None) -> Path:
    """toy whose `run` stage holds a host session of pool macos-ci and a macOS guest."""
    d = tmp_path / "toy"
    shutil.copytree(TOY_DIR, d, ignore=shutil.ignore_patterns("__pycache__"))
    t = (d / "oarbank-module.toml").read_text(encoding="utf-8")
    t = t.replace('core = ">=2.9,<3"', 'core = ">=2.14,<3"')
    t = t.replace('requires.resources = { cpu = 1, mem_gb = 0.1 }',
                  'requires.resources = { cpu = 1, mem_gb = 0.1 }\nrun_to_completion = true\n'
                  'requires.pools = { macos_guest = 1, host_session = 1 }')
    t = t.replace("[[stages]]", f'[sandbox]\nhost_session = {{ pool = "macos-ci", network = "{network}", '
                                f'guests = {json.dumps(list(guests))}, guest_only = {str(guest_only).lower()} }}\n\n[[stages]]', 1)
    if version:
        t = t.replace('version = "0.1.0"', f'version = "{version}"', 1)
    (d / "oarbank-module.toml").write_text(t, encoding="utf-8")
    return d


def requests_of(path) -> dict:
    from oarbank_sdk import manifest as mf
    return modsandbox.requests(mf.load(path / "oarbank-module.toml"), path)


@pytest.fixture(autouse=True)
def core_2_14(monkeypatch):
    """The module's keys need core 2.14, the release these tests ship in."""
    monkeypatch.setattr(modstore, "CORE_VERSION", "2.14.0")


@pytest.fixture
def db(tmp_path):
    d = make_db(tmp_path / "oarbank.sqlite3", modules=())
    r = install(d, guest_toy(tmp_path, guests=("xcode", "beta")), enable=False)
    modsandbox.approve(d, "toy", r["version"], "test", None)
    modstore.enable(d, "toy", r["version"])
    modcalls.use(d)
    releases.sync(d)
    listeners._STATUS_CACHE.clear()
    return d


def with_images(*names, **kw):
    return {**report(**kw), "guests": [{**IMAGE, "name": n} for n in names]}


def node(db, hs, name="mini", assign=True):
    facts = {**FACTS, "host_session": hs}
    _, n = enrolled_node(db, name, facts)
    core.hello(db, n, {"release_id": releases.assigned(db, fresh(db, n)), "facts": facts, "live_attempts": [],
                       "ready_datasets": []})
    if assign:
        run_op(db, "hostsessions.assign", n["node_id"], params={"module": "toy"})
    return fresh(db, n)


def beat(db, n, hs=None, sessions=4, guests=2):
    if hs is not None:
        core.hello(db, fresh(db, n), {"release_id": releases.assigned(db, fresh(db, n)), "live_attempts": [],
                                      "facts": {**FACTS, "host_session": hs}, "ready_datasets": []})
    core.heartbeat(db, fresh(db, n), {"doctor": DOCTOR, "attempts": [], "ready_datasets": [],
                                      "capacity": {"full_speed": True, "pools": {POOL: sessions, "macos_guest": guests}}})
    return fresh(db, n)


def claim(db, n):
    return core.claim(db, fresh(db, n), {"free_cpu": 8, "free_mem_gb": 32, "ready_datasets": [], "full_speed": True})["grants"]


def golden(db, n):
    return db.one("SELECT * FROM jobs WHERE kind='golden' AND target_node=? ORDER BY job_id", (n["node_id"],))


# ------------------------------------------------------------------ the grant and the release

def test_the_images_are_part_of_the_approval_and_its_digest(tmp_path):
    from test_host_sessions import hosted_toy
    plain = requests_of(hosted_toy(tmp_path / "plain"))
    one = requests_of(guest_toy(tmp_path / "one"))
    two = requests_of(guest_toy(tmp_path / "two", guests=("xcode", "beta")))
    only = requests_of(guest_toy(tmp_path / "only", guest_only=True))
    assert plain["host_session"] == {"pool": "macos-ci", "network": "none"}, "no guests: the same bytes, the same digest"
    assert one["host_session"] == {"pool": "macos-ci", "network": "none", "guests": ["xcode"], "guest_only": False}
    assert len({modsandbox.digest(r) for r in (plain, one, two, only)}) == 4
    assert modsandbox.digest(two) == modsandbox.digest(requests_of(guest_toy(tmp_path / "order", guests=("beta", "xcode"))))
    text = modsandbox.describe(two)
    assert "as a local account of pool macos-ci, and in fresh macOS virtual machines (images beta, xcode), on nodes" in text
    assert "virtual machines only" not in text and "virtual machines" not in modsandbox.describe(plain).split("(")[0]
    text = modsandbox.describe(only)
    assert "in fresh macOS virtual machines only (image xcode; no network)" in text and text.startswith("HIGHEST TRUST")
    assert "as a local account" not in text
    assert all(modsandbox.highest_trust(r) for r in (plain, one, only))


def test_a_version_that_adds_a_guest_needs_a_new_approval(db, tmp_path):
    r = install(db, guest_toy(tmp_path / "v2", guests=("xcode", "beta"), guest_only=True, version="0.2.0"), enable=False)
    assert modsandbox.status(db, "toy", "0.1.0")["approved"] and not modsandbox.status(db, "toy", r["version"])["approved"]
    from oarbank.coordinator import ops
    plan = ops.execute(db, ops.OpRequest(op="modules.approve", actor="test", source="system", target="toy@0.2.0",
                                         reason="test", dry_run=True))["plan"]["impact"]
    assert plan["host_session"]["guest_only"] and "in fresh macOS virtual machines only" in plan["host_session_note"]
    assert "images beta, xcode" in plan["grants"]


def test_the_release_carries_the_images_and_jobs_reserve_both_pools(db):
    entry = releases.module_entry("toy", "0.1.0", "h2:x", modstore.record(db, "toy", "0.1.0")["path"])
    assert entry["sandbox"]["host_session"] == {"pool": "macos-ci", "network": "none", "guests": ["beta", "xcode"],
                                                "guest_only": False}
    assert entry["stages"][0]["pools"] == ["host_session", "macos_guest"] and entry["stages"][0]["run_to_completion"]
    assert modcalls.CATALOG["toy"].stage_resources("run")["pools"] == {POOL: 1, "macos_guest": 1}


# ------------------------------------------------------------------ the node's report

def test_a_nodes_report_of_its_images_is_bounded_where_it_is_stored(db):
    odd = [IMAGE, {**IMAGE, "build": "second"}, {"name": "../etc"}, {"name": "x" * 33}, {"name": "ok\n"}, "junk", None,
           {"name": "odd", "build": "b" * 65, "macos": "27\x1b[31m", "xcode": 27, "runtimes": ["iOS 27", 5, "x" * 99],
            "built_at": True, "bytes": -1, "extra": {"a": [1] * 999}},
           {"name": "when", "built_at": "2026-12-20T10:00:00Z", "bytes": 1e300, "runtimes": "iOS"}]
    n = node(db, {**report(), "guests": odd}, assign=False)
    stored = json.loads(n["facts_json"])["host_session"]["guests"]
    empty = {"build": "", "macos": "", "xcode": "", "runtimes": [], "built_at": None, "bytes": None}
    assert stored == [IMAGE, {**empty, "name": "odd", "runtimes": ["iOS 27"]},
                      {**empty, "name": "when", "built_at": "2026-12-20T10:00:00Z"}]
    many = hostsessions.clean_guests([{**IMAGE, "name": f"i{k}", "runtimes": ["r"] * 99} for k in range(99)])
    assert len(many) == hostsessions.MAX_IMAGES and len(many[0]["runtimes"]) == hostsessions.MAX_RUNTIMES
    for junk in (None, {}, "x", 5, float("nan")):
        assert hostsessions.clean_guests(junk) == []
    assert hostsessions.clean_guests([{"name": "a", "bytes": float("nan"), "built_at": float("inf")}]) == [{**empty, "name": "a"}]
    # a row written some other way is read the same
    raw = {"facts_json": json.dumps({"host_session": {"supported": True, "guests": odd}})}
    assert [g["name"] for g in hostsessions.guests(raw)] == ["odd", "when", "xcode"]
    assert "guests" not in hostsessions.facts({"facts_json": json.dumps({"host_session": report()})})


# ------------------------------------------------------------------ placement

def test_a_job_waits_for_every_image_and_explain_names_them_with_the_nodes_that_lack_them(db):
    a, b = node(db, with_images("xcode"), "mini-a"), node(db, report(), "mini-b")
    a, b = beat(db, a), beat(db, b, guests=0)
    assert not claim(db, a) and not claim(db, b)
    assert "MACOS_GUEST_IMAGE_MISSING" in golden_codes(db, a) and "MACOS_GUEST_IMAGE_MISSING" in golden_codes(db, b)
    # a job for any node: the summary covers both nodes, and says which lacks what
    db.x("UPDATE jobs SET target_node=NULL, kind='work' WHERE job_id=?", (golden(db, a)["job_id"],))
    db.x("UPDATE nodes SET modules_json=?", (json.dumps({"toy": {"state": "certified"}}),))
    doc = explain.explain(db, "job", str(db.one("SELECT job_id FROM jobs WHERE target_node IS NULL")["job_id"]))
    row = next(s for s in doc.summary if s.code == "MACOS_GUEST_IMAGE_MISSING")
    assert sorted(row.nodes) == ["mini-a", "mini-b"]
    assert "beta (not on mini-a, mini-b); xcode (not on mini-b)" in row.detail["text"], row.detail["text"]
    assert "macos-guest build" in row.detail["text"] and "?" not in row.detail["text"]
    result = next(r for m in doc.matrix if m.node == "mini-a" for r in m.results if r.code == "MACOS_GUEST_IMAGE_MISSING")
    assert (result.observed, result.required) == (["beta"], ["beta", "xcode"])


def test_what_keeps_the_host_session_away_comes_first(db):
    n = beat(db, node(db, {**report(assigned=()), "guests": []}, assign=False))
    codes = golden_codes(db, n)
    assert "HOST_SESSION_NOT_ASSIGNED" in codes and "MACOS_GUEST_IMAGE_MISSING" not in codes
    assert RC.REGISTRY["MACOS_GUEST_IMAGE_MISSING"].category == "job_pending"


def test_with_every_image_the_job_runs(db):
    n = beat(db, node(db, with_images("xcode")))
    assert not claim(db, n)
    n = beat(db, n, with_images("beta", "xcode", "other"))
    g = claim(db, n)
    assert len(g) == 1 and g[0]["run_to_completion"] is True
    assert json.loads(golden(db, n)["resources_json"])["pools"] == {POOL: 1, "macos_guest": 1}


def test_the_images_are_those_of_the_version_the_node_runs(db, tmp_path):
    n = beat(db, node(db, with_images("xcode")))
    assert hostsessions.guest_images(db, n, "toy") == (["beta", "xcode"], ["beta"])
    r = install(db, guest_toy(tmp_path / "v2", version="0.2.0"), enable=False)
    modsandbox.approve(db, "toy", r["version"], "test", None)
    db.x("INSERT INTO module_pins(name,node_id,version) VALUES('toy',?,?)", (n["node_id"], r["version"]))
    assert hostsessions.guest_images(db, n, "toy") == (["xcode"], [])
    res = {"pools": {POOL: 1, "macos_guest": 1}}
    assert hostsessions.guests_fit(db, n, "toy", res)
    other = beat(db, node(db, with_images("xcode"), "mini2"))
    assert not hostsessions.guests_fit(db, other, "toy", res)
    assert hostsessions.guests_fit(db, other, "toy", {"pools": {POOL: 1}}), "a job that reserves no guest needs no image"


def test_a_node_without_the_image_is_not_another_node_that_can_take_the_job(db):
    """Retries, replicas and unit classes count only nodes that have the images."""
    from oarbank.coordinator import placement
    a, b = beat(db, node(db, with_images("beta", "xcode"), "a")), beat(db, node(db, with_images("xcode"), "b"))
    db.x("UPDATE nodes SET modules_json=?", (json.dumps({"toy": {"state": "certified"}}),))
    j = {**golden(db, a), "target_node": None, "kind": "work"}
    assert not core._other_node_can_take(db, j, a["node_id"]) and core._other_node_can_take(db, j, b["node_id"])
    assert core._retry_possible(db, j) and core._eligible_nodes(db, j, {a["node_id"]}) == 0
    assert placement.classes_running(db, "toy", ["run"], "platform")
    beat(db, a, with_images("xcode"))
    assert not placement.classes_running(db, "toy", ["run"], "platform") and not core._retry_possible(db, j)


# ------------------------------------------------------------------ two a node (D77, S34)

def test_a_node_never_runs_more_than_two_guests_whatever_it_offers(db):
    n = beat(db, node(db, with_images("beta", "xcode")), sessions=8, guests=8)
    db.x("UPDATE nodes SET modules_json=? WHERE node_id=?", (json.dumps({"toy": {"state": "certified"}}), n["node_id"]))
    assert core._node_pools(fresh(db, n))["macos_guest"] == 2
    j = golden(db, n)
    cols = [c for c in j if c != "job_id"]
    for i in range(4):                                       # five jobs of the stage
        db.x(f"INSERT INTO jobs({','.join(cols)}) VALUES({','.join('?' * len(cols))})",
             [f"k{i}" if c == "job_key" else j[c] for c in cols])
    assert len(claim(db, n)) == 2 and claim(db, n) == []
    left = db.one("SELECT job_id FROM jobs WHERE state='pending' AND module='toy'")["job_id"]
    doc = explain.explain(db, "job", str(left))
    assert "No free macos_guest token (0 free, 1 needed)" in next(
        s.detail["text"] for s in doc.summary if s.code == "POOL_EXHAUSTED")
    assert invariants.s34_two_guests_a_node(db) == []
    a = db.one("SELECT * FROM attempts WHERE state='live' LIMIT 1")
    cols = [c for c in a if c != "attempt_id"]
    db.x(f"INSERT INTO attempts({','.join(cols)}) VALUES({','.join('?' * len(cols))})",
         [left if c == "job_id" else a[c] for c in cols])
    found = invariants.s34_two_guests_a_node(db)
    assert len(found) == 1 and "reserve 3 macOS guests" in found[0]
    assert invariants.s34_two_guests_a_node in invariants.SAFETY


# ------------------------------------------------------------------ readiness, console, CLI

def test_readiness_names_the_missing_image_and_how_to_build_it(db):
    from oarbank_sdk import manifest as mf
    man = mf.load(Path(modstore.installed(db, "toy")[-1]["path"]) / "oarbank-module.toml")
    why = lambda n: readiness._stage_reasons("toy", man.stage("run"), n, set(), True, man)
    n = beat(db, node(db, report()), guests=0)
    assert why(n) == ["no macOS guest image beta, xcode on this node: build them there (`sudo oarbank-node macos-guest build "
                      "beta`; `sudo oarbank-node macos-guest build xcode`)"]
    n = beat(db, n, with_images("beta", "xcode"))
    assert why(n) == []
    n = beat(db, n, guests=0)                                # the images are there and the node offers no guest
    assert why(n) == ["no macos_guest pool"]


def test_the_assignment_preview_names_the_images_the_node_lacks(db):
    from oarbank.coordinator import ops
    n = node(db, with_images("xcode"), assign=False)
    plan = ops.execute(db, ops.OpRequest(op="hostsessions.assign", actor="test", source="system", target=n["node_id"],
                                         params={"module": "toy"}, reason="test", dry_run=True))["plan"]["impact"]
    assert plan["guest_images"].startswith("beta, xcode (not on this node: beta;")


def test_the_documents_and_the_cli_show_the_images(db, monkeypatch, capsys):
    from fastapi.testclient import TestClient
    from oarbank.cli import main as cli
    from oarbank.coordinator import app as coord_app
    from helpers import admin_headers
    n = node(db, {**with_images("xcode"), "pools": []}, assign=False)
    assert hostsessions.node_doc(db, n)["guests"][0]["xcode"] == "27.3"
    assert hostsessions.describe_node(n) == "helper running; no pools; macOS guest images xcode"
    assert [d["hostname"] for d in hostsessions.fleet_doc(db)["nodes"]] == ["mini"], "an image alone lists the node"
    assert detail.node(db, "mini", 0, lambda m: None)["macos_guests"][0]["name"] == "xcode"
    api = TestClient(coord_app.admin_app(db), base_url="http://127.0.0.1:7401")
    monkeypatch.setattr(cli, "api", lambda method, path, body=None, timeout=600:
                        api.request(method, path, headers=admin_headers(db), json=body).json())
    line = "macOS guest image xcode: macOS 27.3.1, Xcode 27.3, simulators iOS 27.3, build b1, 41 GB"
    cli.cmd_host_session(cli.parser().parse_args(["host-session", "list"]))
    assert line in capsys.readouterr().out
    cli.node_show("mini")
    assert line in capsys.readouterr().out
