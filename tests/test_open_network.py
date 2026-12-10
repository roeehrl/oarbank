"""Open network grants on the coordinator (PLAN D70; docs/design/open-network.md): `[sandbox.net] open` is a request of
its own in the approval (by digest, shown as full trust), reaches the release entry only when declared, and the owner's
kill switch (`network.disable_open` / `network.resume_open`, node or fleet) and the managed `open_network` setting reach
the agent. The agent side (the broker's refusals, the switch stopping a running container, the egress tests) is tested
in the Rust crates."""
import json
import shutil

import pytest

from oarbank.contracts import operations as registry
from oarbank.coordinator import core, modsandbox, modstore, opennet, ops, releases
from oarbank.coordinator.settings import registry as R

from helpers import TOY_DIR, bundle, enrolled_node, fresh, make_db, run_op

IMAGE = "docker.io/org/tool:1@sha256:" + "a" * 64


@pytest.fixture
def db(tmp_path):
    d = make_db(tmp_path / "oarbank.sqlite3")
    yield d
    d.conn.close()


def toy(tmp_path, version, net: str) -> dict:
    """toy at `version` with containers and the given [sandbox] net line (core 2.12 keys need requires.core >= 2.12)."""
    src = tmp_path / f"toy-{version}"
    shutil.copytree(TOY_DIR, src)
    m = (src / "oarbank-module.toml").read_text(encoding="utf-8").replace('version = "0.1.0"', f'version = "{version}"', 1)
    m = m.replace('core = ">=2.9,<3"', 'core = ">=2.12,<3"', 1)
    m += f'\n[sandbox]\nnet = {net}\ncontainers = [{{ image = "{IMAGE}", platform = "linux/amd64" }}]\n'
    (src / "oarbank-module.toml").write_text(m, encoding="utf-8")
    return src


def install(db, src):
    return modstore.install(db, bundle(src), actor="test", self_test=False)


def test_open_network_is_a_full_trust_request_of_its_own(db, tmp_path, monkeypatch):
    monkeypatch.setattr(modstore, "CORE_VERSION", "2.12.0")
    plain = install(db, toy(tmp_path, "0.2.0", '{ mode = "egress-allowlist", allow = ["api.example.org"] }'))
    opened = install(db, toy(tmp_path, "0.3.0", '{ mode = "egress-allowlist", allow = ["api.example.org"], open = ["containers"] }'))
    p, o = modsandbox.status(db, "toy", plain["version"]), modsandbox.status(db, "toy", opened["version"])
    assert "network_open" not in p["requests"], "a version that asks for no open network keeps its digest"
    assert o["requests"]["network_open"] == ["containers"] and o["digest"] != p["digest"]
    text = modsandbox.describe(o["requests"])
    assert "OPEN NETWORK (any address, not filtered by the agent) for: containers" in text
    assert "full trust" in text and "loopback" in text
    # one request key and one line for every surface: host sessions (docs/design/host-sessions.md) join the same list
    assert modsandbox.open_text(["containers", "host_session"]).startswith(
        "OPEN NETWORK (any address, not filtered by the agent) for: containers, host sessions")
    assert modsandbox.full_trust(o["requests"]) == ["open:containers"] and modsandbox.full_trust(p["requests"]) == []
    # approving one version approves exactly its requests: the other still needs its own
    modsandbox.approve(db, "toy", plain["version"], "test", None)
    assert not modsandbox.status(db, "toy", opened["version"])["approved"]
    plan = ops.execute(db, ops.OpRequest(op="modules.approve", actor="t", target=f"toy@{opened['version']}", dry_run=True))
    assert plan["plan"]["impact"]["open_network"] == ["containers"] and plan["plan"]["impact"]["full_trust"] == ["open:containers"]
    # the release entry carries `open` only when declared
    e_plain = releases.module_entry("toy", plain["version"], plain["content_digest"], plain["path"], "darwin-arm64")
    e_open = releases.module_entry("toy", opened["version"], opened["content_digest"], opened["path"], "darwin-arm64")
    assert "open" not in e_plain["sandbox"]["net"] and e_open["sandbox"]["net"]["open"] == ["containers"]


def test_egress_any_does_not_imply_open_network(db, tmp_path, monkeypatch):
    monkeypatch.setattr(modstore, "CORE_VERSION", "2.12.0")
    r = install(db, toy(tmp_path, "0.4.0", '{ mode = "egress-any" }'))
    e = releases.module_entry("toy", r["version"], r["content_digest"], r["path"], "darwin-arm64")
    assert e["sandbox"]["net"] == {"mode": "egress-any", "allow": []}
    assert modsandbox.full_trust(modsandbox.status(db, "toy", r["version"])["requests"]) == ["egress-any"]


def hb(db, n):
    return core.heartbeat(db, fresh(db, n), {"attempts": []})


def test_the_kill_switch_for_a_node_and_the_fleet(db):
    o = registry.REGISTRY
    assert (o["network.disable_open"].tier, o["network.disable_open"].min_role) == ("T0", "operator")
    assert o["network.resume_open"].tier == "T1" and o["network.disable_open"].reverses == "network.resume_open"
    a, b = enrolled_node(db, "a")[1], enrolled_node(db, "b")[1]
    assert hb(db, a)["open_network_disabled"] is False
    run_op(db, "network.disable_open", a["node_id"])
    assert hb(db, a)["open_network_disabled"] is True and hb(db, b)["open_network_disabled"] is False
    run_op(db, "network.disable_open", "fleet")
    assert hb(db, b)["open_network_disabled"] is True and opennet.state(db)["fleet"] is True
    run_op(db, "network.resume_open", "fleet")
    assert hb(db, b)["open_network_disabled"] is False and hb(db, a)["open_network_disabled"] is True
    run_op(db, "network.resume_open", a["node_id"])
    assert hb(db, a)["open_network_disabled"] is False
    kinds = [e["kind"] for e in db.q("SELECT kind FROM events WHERE kind LIKE 'open_network_%' ORDER BY event_id")]
    assert kinds == ["open_network_disabled", "open_network_disabled", "open_network_resumed", "open_network_resumed"]


def test_the_open_network_setting_is_managed_and_tighten_only():
    s = R.REGISTRY["open_network"]
    assert (s.default, s.managed, s.tighten, s.wire) == (True, True, "lower", "policy")


def test_the_api_and_cli_show_and_turn_the_switch(db, capsys, monkeypatch):
    from fastapi.testclient import TestClient
    from oarbank.cli import main as cli
    from oarbank.coordinator import app as coord_app
    from helpers import admin_headers
    a = enrolled_node(db, "a")[1]
    api = TestClient(coord_app.admin_app(db), base_url="http://127.0.0.1:7401")
    h = admin_headers(db)
    assert api.get("/api/v1/open-network", headers=h).json() == {"fleet": False, "nodes": [
        {"node_id": a["node_id"], "hostname": "a", "disabled": False}]}
    assert api.get("/api/v1/open-network?node=nope", headers=h).status_code == 404
    run_op(db, "network.disable_open", a["node_id"])
    assert api.get("/api/v1/open-network?node=a", headers=h).json()["nodes"][0]["disabled"] is True
    calls = []
    monkeypatch.setattr(cli, "api", lambda m, p, **kw: api.request(m, p, headers=h).json())
    monkeypatch.setattr(cli, "run_op", lambda op, target, params, reason, yes: calls.append((op, target)) or {"result": {}})
    def run(*argv):
        a = cli.parser().parse_args(list(argv))
        a.fn(a)
    run("open-network", "status")
    assert "a (" in capsys.readouterr().out
    run("open-network", "resume", "--node", "a")
    run("open-network", "disable", "--all")
    assert calls == [("network.resume_open", "a"), ("network.disable_open", "fleet")]
    with pytest.raises(SystemExit):
        run("open-network", "disable")
    detail = json.loads(json.dumps(api.get(f"/api/v1/nodes/{a['node_id']}", headers=h).json(), default=str))
    assert detail["open_network"]["node"] is True
