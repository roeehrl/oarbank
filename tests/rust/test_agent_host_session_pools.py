"""Host-session pools declared from the coordinator, end to end (docs/design/host-session-pools.md; PLAN D72).

Without root: a real coordinator in signing mode, the real agent and the node's real root pieces in their unprivileged
test mode (OARBANK_HOST_SESSION_TEST_DIR=D): the helper (`host-session-helper`, slots are this test's own account) and
the reconciler (`host-session-reconcile --once`: the registry, its journal and result.json in D, the agent's home D/agent,
root's trust D/update/trust.json, the managed policy D/policy.json). In a real install launchd's WatchPaths job runs the
reconciler when the agent writes its request and the reconciler restarts the helper; here the test does both.

The path: the owner declares a pool (hostsessions.pool_set), signs the node statement, the agent hands it to root
(request.json), root verifies it against its own trust and makes the pool (result.json), the agent reports the result
and the helper's pools, and the coordinator's state goes `pending signature` -> `applying` -> `applied`. Then a resize, a
quarantined slot released from the coordinator, a tampered and a replayed request, root's unsigned trust and managed
policy, the adoption of a pool made on the node, the removal, and the coordinator's `host_session_pools = local`."""
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(__file__))
from conftest import Coordinator, agent_env  # noqa: E402
from procguard import SpawnTree  # noqa: E402
from test_agent_move import t3  # noqa: E402
from test_agent_session import read_json, wait  # noqa: E402

import agentbin  # noqa: E402
from oarbank import signing  # noqa: E402

macos = pytest.mark.skipif(sys.platform != "darwin", reason="host sessions run on macOS nodes")
SIGNED = {"OARBANK_RELEASE_SIGNING": "1"}


class Node:
    """The node's side: the agent, the test helper and the reconciler, all on D."""

    def __init__(self, d: Path, env: dict, tree: SpawnTree):
        self.d, self.env, self.tree, self.helper, self.out = d, env, tree, None, ""
        self.home = d / "agent"

    @property
    def request(self) -> Path:
        return self.home / "host-sessions" / "request.json"

    def start_helper(self):
        """The helper reads the registry at its start (launchd restarts it after a reconcile on a real node)."""
        self.stop_helper()
        sock = self.d / "h.sock"
        if sock.exists():
            sock.unlink()
        self.helper = subprocess.Popen([str(agentbin.LAUNCHER_BIN), "host-session-helper"], env=self.env,
                                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        wait(lambda: sock.exists() or self.helper.poll() is not None, timeout=30)
        assert self.helper.poll() is None, self.helper.communicate()[0]

    def stop_helper(self):
        if self.helper is not None:
            self.tree.signal(self.helper.pid, signal.SIGTERM)
            try:
                self.out += self.helper.communicate(timeout=20)[0] or ""
            except subprocess.TimeoutExpired:
                self.tree.signal(self.helper.pid, signal.SIGKILL)
                self.out += self.helper.communicate(timeout=10)[0] or ""
            self.helper = None

    def reconcile(self) -> tuple[int, dict, str]:
        r = subprocess.run([str(agentbin.LAUNCHER_BIN), "host-session-reconcile", "--once"], env=self.env,
                           capture_output=True, text=True, timeout=120)
        return r.returncode, json.loads((self.d / "result.json").read_text()), r.stdout + r.stderr

    def registry(self) -> dict:
        return json.loads((self.d / "pools.json").read_text())

    def journal(self) -> dict:
        return json.loads((self.d / "declared.json").read_text())


def facts(c) -> dict:
    n = next(iter(c.api("GET", "/api/v1/fleet")["nodes"]), None)
    return (json.loads(n["facts_json"] or "{}") if n else {}).get("host_session") or {}


def doc(c, nid) -> dict:
    return c.api("GET", f"/api/v1/host-sessions?node={nid}")["nodes"][0]


def rows(c, nid) -> dict:
    return {r["name"]: r for r in doc(c, nid)["pools"]}


def state(c, nid, pool):
    r = rows(c, nid).get(pool)
    return (r["state"], r["error"]) if r else None


def actual(c, nid, pool) -> dict:
    """The pool as the node reports it ({} while the helper restarts and reports no pools)."""
    return (rows(c, nid).get(pool) or {}).get("actual") or {}


def stmt(c, nid) -> dict:
    return c.api("GET", "/api/v1/statements")["statements"][nid]


def sign(c, nid, key: Path) -> int:
    """The owner signs the node's current statement (oarbank node sign): its seq."""
    s = stmt(c, nid)
    assert not s["signature"], "a fresh statement waits for the owner's signature"
    t3(c, "nodes.sign_statement", target=nid, params={"statement": s["statement"], "signature": signing.sign(s["statement"], key)})
    return s["seq"]


def handed(node: Node, seq: int) -> dict:
    """The agent wrote the request for statement `seq` (it applied the signed statement)."""
    def got():
        try:
            r = read_json(node.request)
        except FileNotFoundError:
            return None
        return r if json.loads(r["statement"])["seq"] == seq else None
    return wait(got, timeout=90)


def refused(c, op, target, params, code):
    import httpx
    r = httpx.post(f"{c.admin}/api/v1/ops/{op}", headers=c.auth(), json={"target": target, "params": params, "dry_run": True},
                   timeout=30)
    assert r.status_code >= 400 and code in r.text, (op, r.status_code, r.text)


def mode(p: Path) -> int:
    return stat.S_IMODE(p.stat().st_mode)


@macos
def test_pools_declared_on_the_coordinator_are_made_resized_released_adopted_and_removed_by_root(agent_bin, tmp_path):
    d = Path(tempfile.mkdtemp(prefix="obhs-", dir="/tmp"))     # the helper's socket path must stay short
    home = d / "agent"
    (home / "work").mkdir(parents=True)
    me, gid = os.getuid(), os.getgid()
    # a pool an administrator made on the node by hand (origin local: never touched unless adopted)
    (d / "pools.json").write_text(json.dumps({
        "version": 1, "agent_account": os.environ.get("USER", "me"), "agent_uid": me, "agent_gid": gid, "agent_home": str(home),
        "pools": [{"name": "legacy", "home_max_gb": 1, "modules": [], "slots": [
            {"name": "obhs-legacy-1", "uid": me, "gid": gid, "home": str(d / "homes" / "obhs-legacy-1")}]}]}))
    key = tmp_path / "owner.key"
    pub = signing.keygen(key)
    env = {**agent_env(), "OARBANK_HOST_SESSION_TEST_DIR": str(d), "OARBANK_HOST_SESSION_TEST_NETWORK": "none"}
    coord_home = tmp_path / "coordinator"
    coord_home.mkdir()
    tree = SpawnTree().__enter__()
    node = Node(d, env, tree)
    agent, out = None, ""
    try:
        with Coordinator(coord_home, extra_env=SIGNED) as c:
            fleet = c.api("GET", "/api/v1/coordinator")["fleet_id"]
            anchors = signing.owner_anchors_statement(fleet, 1, [pub])
            t3(c, "owner.set_anchors", params={"statement": anchors, "signatures": [{"key": pub, "sig": signing.sign(anchors, key)}]})
            # root's trust: what the update runner pins on a real node (update-trust), the owner keys of this fleet
            trust = {"format": 1, "mode": "signed", "fleet_id": fleet, "owner_version": 1, "owner_keys": [pub],
                     "pinned_at": time.time(), "pinned_by": "test"}
            (d / "update").mkdir()
            (d / "update" / "trust.json").write_text(json.dumps(trust))
            node.start_helper()
            agent = subprocess.Popen([str(agent_bin), "--home", str(home), "run", "--coordinator", c.url], env=env,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            pending = wait(lambda: [e for e in c.api("GET", "/api/v1/fleet")["enrollments"] if e["status"] == "pending"])
            nid = c.admit(pending[0]["enrollment_id"])["result"]["node_id"]
            wait(lambda: read_json(home / "agent.json").get("release_pubkey") == pub, timeout=60)
            wait(lambda: [p["origin"] for p in facts(c).get("pools") or []] == ["local"], timeout=60)
            assert doc(c, nid)["managed"] == "node" and state(c, nid, "legacy") == ("local", None)
            # nothing declared: the reconciler has nothing to do and says so
            code, res, _ = node.reconcile()
            assert (code, res["seq"], res["error"], res["pools"]) == (0, None, None, {})

            # ---- declare: pending signature -> applying -> applied
            t3(c, "hostsessions.pool_set", target=nid, params={"pool": "e2e", "slots": 1, "home_max_gb": 1})
            assert state(c, nid, "e2e") == ("pending signature", None)
            assert doc(c, nid)["managed"] == "coordinator"
            time.sleep(3)
            assert not node.request.exists(), "an unsigned statement never reaches root"
            s1 = sign(c, nid, key)
            assert state(c, nid, "e2e") == ("applying", None)
            req1 = handed(node, s1)
            assert mode(node.request) == 0o600 and mode(node.request.parent) & 0o077 == 0
            assert json.loads(req1["statement"])["host_session_pools"] == {"e2e": {"slots": 1, "modules": None, "home_max_gb": 1.0}}
            code, res, log = node.reconcile()
            assert code == 0 and res["seq"] == s1 and res["error"] is None, log
            assert res["pools"] == {"e2e": {"ok": True, "error": None, "slots": 1}}, res
            assert mode(d / "result.json") == 0o644 and mode(d / "declared.json") == 0o600
            assert {p["name"]: p["origin"] for p in node.registry()["pools"]} == {"legacy": "local", "e2e": "declared"}
            node.start_helper()
            wait(lambda: state(c, nid, "e2e") == ("applied", None), timeout=60)
            r = wait(lambda: (lambda x: x if x.get("actual") else None)(rows(c, nid)["e2e"]), timeout=60)
            assert r["origin"] == "declared" and r["declared"]["slots"] == r["actual"]["slots"] == 1, r
            assert facts(c)["declared"]["seq"] == s1 and state(c, nid, "legacy") == ("local", None)
            # the same statement again (launchd's RunAtLoad, the agent writing it again): nothing changes
            code, res2, _ = node.reconcile()
            assert code == 0 and res2 == res

            # ---- resize to 2; the new slot's home is made unusable, so the helper quarantines it at its start
            t3(c, "hostsessions.pool_set", target=nid, params={"pool": "e2e", "slots": 2, "home_max_gb": 1})
            assert state(c, nid, "e2e") == ("pending signature", None)
            s2 = sign(c, nid, key)
            handed(node, s2)
            code, res, log = node.reconcile()
            assert code == 0 and res["pools"]["e2e"] == {"ok": True, "error": None, "slots": 2}, log
            assert [s["name"] for s in next(p for p in node.registry()["pools"] if p["name"] == "e2e")["slots"]] == \
                ["obhs-e2e-1", "obhs-e2e-2"]
            broken = d / "homes" / "obhs-e2e-2"
            shutil.rmtree(broken)
            broken.write_text("not a home")
            node.start_helper()
            wait(lambda: state(c, nid, "e2e") == ("applied", None) and actual(c, nid, "e2e").get("quarantined") == 1,
                 timeout=60)
            assert actual(c, nid, "e2e")["slots"] == rows(c, nid)["e2e"]["declared"]["slots"] == 2

            # ---- release the quarantined slot from the coordinator
            broken.unlink()
            t3(c, "hostsessions.release_quarantine", target=nid, params={"pool": "e2e"})
            s3 = sign(c, nid, key)
            req3 = handed(node, s3)
            assert json.loads(req3["statement"])["host_session_release"] == {"e2e": 1}
            code, res, log = node.reconcile()
            assert code == 0 and res["seq"] == s3, log
            j = node.journal()
            assert j["node_id"] == nid and j["release"] == {"e2e": 1}, j        # root pinned this node at its first statement
            wait(lambda: actual(c, nid, "e2e").get("quarantined") == 0, timeout=60)
            assert broken.is_dir(), "the release cleaned the slot again: its home is back"
            wait(lambda: state(c, nid, "e2e") == ("applied", None), timeout=60)
            # the same release again does nothing (a replayed statement cannot repeat it)
            code, _, log = node.reconcile()
            assert code == 0 and "release" not in log

            # ---- refusals by root: a tampered statement, a replayed one, an unsigned trust, the managed policy
            good = node.request.read_bytes()
            tampered = {**req3, "statement": req3["statement"].replace('"slots":2', '"slots":8')}
            assert tampered["statement"] != req3["statement"]
            node.request.write_text(json.dumps(tampered))
            code, res, _ = node.reconcile()
            assert code == 1 and res["error"].startswith("HOST_SESSION_POOLS_BAD_SIGNATURE: "), res
            wait(lambda: str((state(c, nid, "e2e") or ("", ""))[1]).startswith("HOST_SESSION_POOLS_BAD_SIGNATURE"), timeout=60)
            assert state(c, nid, "e2e")[0] == "failed"
            node.request.write_text(json.dumps(req1))
            code, res, _ = node.reconcile()
            assert code == 1 and res["error"].startswith("HOST_SESSION_POOLS_REPLAY: ") and res["seq"] == s1, res
            node.request.write_bytes(good)
            (d / "update" / "trust.json").write_text(json.dumps({**trust, "mode": "unsigned", "owner_keys": []}))
            code, res, _ = node.reconcile()
            assert code == 1 and res["error"].startswith("HOST_SESSION_POOLS_UNSIGNED: "), res
            (d / "update" / "trust.json").write_text(json.dumps(trust))
            (d / "policy.json").write_text(json.dumps({"Settings": {"host_session_pools": "local"}}))
            code, res, _ = node.reconcile()
            assert code == 1 and res["error"].startswith("HOST_SESSION_POOLS_FORBIDDEN: "), res
            wait(lambda: state(c, nid, "e2e") == ("forbidden", None), timeout=60)
            (d / "policy.json").unlink()
            code, res, _ = node.reconcile()
            assert code == 0 and res["seq"] == s3 and res["error"] is None, res
            assert len(next(p for p in node.registry()["pools"] if p["name"] == "e2e")["slots"]) == 2, "nothing changed"
            wait(lambda: state(c, nid, "e2e") == ("applied", None), timeout=60)

            # ---- adopt the pool made on the node: declared at its size, no account changes
            refused(c, "hostsessions.pool_set", nid, {"pool": "legacy", "slots": 2}, "pool_is_local")
            t3(c, "hostsessions.pool_adopt", target=nid, params={"pool": "legacy"})
            entry = json.loads(stmt(c, nid)["statement"])["host_session_pools"]["legacy"]
            # adoption is explicit: the entry carries the flag, which root requires to take over a pool made by hand
            assert entry == {"slots": 1, "modules": None, "home_max_gb": 1.0, "adopt": True}, entry
            s4 = sign(c, nid, key)
            handed(node, s4)
            before = next(p for p in node.registry()["pools"] if p["name"] == "legacy")["slots"]
            code, res, log = node.reconcile()
            assert code == 0 and res["pools"]["legacy"] == {"ok": True, "error": None, "slots": 1}, log
            legacy = next(p for p in node.registry()["pools"] if p["name"] == "legacy")
            assert legacy["origin"] == "declared" and legacy["slots"] == before
            node.start_helper()
            wait(lambda: (rows(c, nid).get("legacy") or {}).get("origin") == "declared" and state(c, nid, "legacy") == ("applied", None),
                 timeout=60)

            # ---- remove the declared pool: its accounts and homes go, the adopted one stays
            t3(c, "hostsessions.pool_remove", target=nid, params={"pool": "e2e"})
            s5 = sign(c, nid, key)
            handed(node, s5)
            code, res, log = node.reconcile()
            assert code == 0 and res["pools"]["e2e"] == {"ok": True, "error": None, "slots": 0}, log
            assert [p["name"] for p in node.registry()["pools"]] == ["legacy"]
            assert not (d / "homes" / "obhs-e2e-1").exists() and not (d / "homes" / "obhs-e2e-2").exists()
            node.start_helper()
            wait(lambda: "e2e" not in rows(c, nid) and state(c, nid, "legacy") == ("applied", None), timeout=60)

            # ---- the coordinator's setting keeps this node's pools local: the agent withholds the request
            c.api("POST", "/api/v1/ops/settings.apply", json={"target": nid, "reason": "e2e", "params": {"changes": [
                {"scope": "node", "scope_id": nid, "key": "host_session_pools", "value": "local"}]}})
            wait(lambda: state(c, nid, "legacy") == ("forbidden", None), timeout=60)
            refused(c, "hostsessions.pool_set", nid, {"pool": "e2e", "slots": 1}, "HOST_SESSION_POOLS_FORBIDDEN")
            wait(lambda: str((facts(c).get("declared") or {}).get("error") or "").startswith("HOST_SESSION_POOLS_FORBIDDEN"),
                 timeout=60)
            assert json.loads(read_json(node.request)["statement"])["seq"] == s5, "nothing new handed to root"
    finally:
        if agent is not None:
            tree.signal(agent.pid, signal.SIGTERM)
            try:
                out += agent.communicate(timeout=20)[0] or ""
            except subprocess.TimeoutExpired:
                tree.signal(agent.pid, signal.SIGKILL)
                out += agent.communicate(timeout=10)[0] or ""
        node.stop_helper()
        tree.__exit__(None, None, None)
        shutil.rmtree(d, ignore_errors=True)
        print(out[-6000:])
        print(node.out[-3000:])
