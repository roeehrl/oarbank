"""Host sessions end to end (docs/design/host-sessions.md; PLAN D64-D69, S32).

Without root (this suite, CI): a real coordinator, the real agent and the real root helper in its unprivileged test mode
(OARBANK_HOST_SESSION_TEST_DIR: the slot is this test's own account, commands start without `launchctl asuser`, and
only the process groups the helper started are ever signalled). The module's `build` stage runs `xcrun simctl list` and
`xcodebuild -version` through the broker's `host_session.run`; what it started in the background is gone once the
attempt ends, the slot's home is wiped, its shared cache is kept, a timeout is reported as such, and the session's
environment holds nothing of the runner's. The account switch, the ACL shares, pf and the secrets' privacy need real
accounts and root: the second test, for a throwaway macOS VM (below)."""
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(__file__))
from conftest import REPO, Coordinator, agent_env, install_module  # noqa: E402
from procguard import SpawnTree, wait_until  # noqa: E402
from test_agent_session import wait  # noqa: E402

import agentbin  # noqa: E402

HOSTCI = REPO / "tests" / "fixtures" / "modules" / "hostci"
macos = pytest.mark.skipif(sys.platform != "darwin", reason="host sessions run on macOS nodes")


def node_row(c):
    return next(iter(c.api("GET", "/api/v1/fleet")["nodes"]), None)


def node_modules(c):
    n = node_row(c)
    return json.loads(n["modules_json"] or "{}") if n else {}


def facts(c):
    n = node_row(c)
    return json.loads(n["facts_json"] or "{}") if n else {}


def op(c, name, target, params, key):
    o = c.api("POST", f"/api/v1/ops/{name}", json={"target": target, "params": params, "dry_run": True})
    if "plan" in (o or {}):
        return c.api("POST", f"/api/v1/ops/{name}", json={"plan_id": o["plan"]["plan_id"], "reason": "e2e"})
    return o


@macos
def test_a_stage_runs_xcode_tools_in_a_host_session_and_leaves_nothing(agent_bin, tmp_path):
    hsdir = Path(tempfile.mkdtemp(prefix="obhs-", dir="/tmp"))     # the helper's socket path must stay short
    home = tmp_path / "agent"
    slot_home = tmp_path / "slot-home"
    (home / "work").mkdir(parents=True)
    me, gid = os.getuid(), os.getgid()
    (hsdir / "pools.json").write_text(json.dumps({
        "version": 1, "agent_account": os.environ.get("USER", "me"), "agent_uid": me, "agent_gid": gid, "agent_home": str(home),
        "pools": [{"name": "e2e", "home_max_gb": 50, "modules": [], "slots": [
            {"name": "obhs-e2e-1", "uid": me, "gid": gid, "home": str(slot_home)}]}]}))
    # a macOS guest image and its program, as an administrator's build leaves them (docs/design/macos-guests.md)
    image = hsdir / "guests" / "xcode"
    image.mkdir(parents=True)
    (image / "disk.img").write_bytes(b"disk")
    (image / "nvram.bin").write_bytes(b"nvram")
    (image / "image.json").write_text(json.dumps({"contract": 1, "name": "xcode", "build": "b1", "macos": "27.3.1", "macos_build": "26D1",
                                                  "xcode": "27.2", "runtimes": ["iOS 27.2"], "built_at": 1700000000,
                                                  "hardwareModel": "x", "machineIdentifier": "y", "bytes": 9}))
    (hsdir / "guests" / "unfinished").mkdir()
    (hsdir / "oarbank-macos-guest").write_text("#!/bin/sh\nexit 125\n")
    (hsdir / "oarbank-macos-guest").chmod(0o755)
    env = {**agent_env(), "OARBANK_HOST_SESSION_TEST_DIR": str(hsdir), "OARBANK_HOST_SESSION_TEST_NETWORK": "none",
           "OARBANK_MACOS_GUEST_TEST_DIR": str(hsdir)}
    coord_home = tmp_path / "coordinator"
    coord_home.mkdir()
    tree = SpawnTree().__enter__()
    helper = subprocess.Popen([str(agentbin.LAUNCHER_BIN), "host-session-helper"], env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True)
    agent, out, bg = None, "", None
    try:
        with Coordinator(coord_home) as c:
            install_module(c, HOSTCI, tmp_path, approve=True)
            agent = subprocess.Popen([str(agent_bin), "--home", str(home), "run", "--coordinator", c.url], env=env,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            pending = wait(lambda: [e for e in c.api("GET", "/api/v1/fleet")["enrollments"] if e["status"] == "pending"])
            c.admit(pending[0]["enrollment_id"])
            wait(lambda: node_modules(c).get("hostci", {}).get("state") == "certified", timeout=180)
            nid = node_row(c)["node_id"]
            # the node reports its pool; nothing runs until the owner assigns the module to it
            wait(lambda: (facts(c).get("host_session") or {}).get("helper") == "running", timeout=60)
            assert facts(c)["host_session"]["pools"][0]["name"] == "e2e"
            assert facts(c)["host_session"]["guests"] == [{"name": "xcode", "build": "b1", "macos": "27.3.1", "xcode": "27.2",
                                                           "runtimes": ["iOS 27.2"], "built_at": 1700000000, "bytes": 9}]
            assert wait(lambda: "macos_guest" in json.dumps(node_row(c)), timeout=60), "the node offers the guests' pool"
            r = c.api("POST", "/api/v1/ops/mod.hostci.build", json={"params": {"tag": "a"}, "reason": "e2e"},
                      headers={"idempotency-key": "hs-1"})
            cid = r["result"]["result"]["campaign_id"]
            import sqlite3
            db = sqlite3.connect(f"file:{coord_home / 'oarbank.sqlite3'}?mode=ro", uri=True)
            jid = db.execute("SELECT job_id FROM jobs WHERE campaign_id=?", (cid,)).fetchone()[0]
            db.close()
            # the owner has not assigned the module to this node yet: the job waits, and says why
            wait(lambda: "HOST_SESSION_NOT_ASSIGNED" in json.dumps(c.api("GET", f"/api/v1/jobs/{jid}")["explain"]), timeout=60)
            op(c, "hostsessions.assign", nid, {"module": "hostci"}, "hs-assign")
            wait(lambda: "hostci" in ((facts(c).get("host_session") or {}).get("assigned") or []), timeout=90)
            done = wait(lambda: (lambda j: j if j["d"] + j["f"] >= 1 else None)(c.api("GET", f"/api/v1/campaigns/{cid}")["jobs"]),
                        timeout=300)
            assert done["f"] == 0, (done, c.api("GET", f"/api/v1/jobs/{jid}"))
            reports = list(home.rglob("report-a.json"))
            assert reports, "the build stage wrote its report"
            payload = json.loads(reports[0].read_text())
            assert payload["status"]["available"] and payload["status"]["pool"] == "e2e", payload
            assert payload["simctl"] == {"exit": 0, "runtimes": True, "error": None}, payload
            assert payload["xcodebuild"]["exit"] == 0 and payload["xcodebuild"]["first"].startswith("Xcode"), payload
            assert payload["background"]["exit"] == 0, payload
            assert payload["home"] == str(slot_home), "HOME is the slot's"
            assert not [n for n in payload["env_names"] if n.startswith("OARBANK_")], payload["env_names"]
            assert {"CI", "CACHE", "HOME", "USER", "TMPDIR", "PATH"} <= set(payload["env_names"])
            assert payload["timeout"] == {"timed_out": True, "exit": None}
            assert payload["cache_kept"], "a shared data path keeps what the session wrote"
            bg = payload["bg_pid"]
            tree.add(bg) if bg else None
            # the attempt ended: what the session left running is gone, its home is empty, the slot is free again
            assert wait_until(lambda: not tree.alive(bg), timeout=30), "the background process outlived its attempt"
            assert wait_until(lambda: slot_home.is_dir() and not any(slot_home.iterdir()), timeout=30), list(slot_home.iterdir())
            assert any(p.parent.name == "cache" for p in home.rglob("kept")), "the shared cache stays on the node"
            journal = [json.loads(line)["transition"] for line in (hsdir / "journal.jsonl").read_text().splitlines()]
            assert [t["to"] for t in journal if t["slot"] == "obhs-e2e-1"].count("leased") == 1
            assert tree.check_journal(home) >= 0
    finally:
        for p in (agent, helper):
            if p is not None:
                tree.signal(p.pid, signal.SIGTERM)
                try:
                    out += p.communicate(timeout=20)[0] or ""
                except subprocess.TimeoutExpired:
                    tree.signal(p.pid, signal.SIGKILL)
                    out += p.communicate(timeout=10)[0] or ""
        if bg and tree.alive(bg):
            tree.signal(bg, signal.SIGKILL)
        tree.__exit__(None, None, None)
        shutil.rmtree(hsdir, ignore_errors=True)
        print(out[-6000:])


ROOT = pytest.mark.skipif(not (sys.platform == "darwin" and os.environ.get("OARBANK_TEST_HOST_SESSION_ROOT") == "1"
                               and hasattr(os, "geteuid") and os.geteuid() == 0),
                          reason="real accounts: macOS, root and OARBANK_TEST_HOST_SESSION_ROOT=1, in a throwaway VM with a "
                                 "pool made first: sudo oarbank-node host-session-pool create e2e --slots 1")


def _ask(sock: Path, lines: list[dict], until_exit: bool = True):
    """A lease of the helper's, as the agent holds one: the answers and events per request."""
    import socket as S
    s = S.socket(S.AF_UNIX, S.SOCK_STREAM)
    s.connect(str(sock))
    f = s.makefile("rwb")
    got = []
    for req in lines:
        f.write(json.dumps(req).encode() + b"\n")
        f.flush()
        while True:
            v = json.loads(f.readline())
            got.append(v)
            if v.get("event") == "exit" or "re" in v or (req["op"] == "acquire"):
                break
    return s, f, got


@ROOT
def test_real_accounts_run_xcode_cannot_read_the_secrets_and_are_cleaned(tmp_path):
    """For a throwaway macOS VM (docs/design/host-sessions.md, "What the owner verifies"): a helper of the test's own
    (OARBANK_HOST_SESSION_DIR) on the slot of pool e2e, root as its agent. A command runs as the slot's account in its
    user domain: simctl and xcodebuild answer, the agent's `.grants` file is unreadable, `network = none` refuses a
    connection, a background process is killed at release, the home is empty and another account's process is untouched."""
    reg = json.loads(Path("/Library/Application Support/Oarbank/host-sessions/pools.json").read_text())
    pool = next(p for p in reg["pools"] if p["name"] == "e2e")
    slot = pool["slots"][0]
    subprocess.run(["/bin/launchctl", "bootout", "system/dev.codonic.oarbank.agent.hostsession"], capture_output=True)
    d = Path(tempfile.mkdtemp(prefix="obhs-", dir="/tmp"))
    agent_home = d / "agent"
    work, data = agent_home / "work", agent_home / "data"
    (work / ".grants").mkdir(parents=True)
    data.mkdir()
    (work / ".grants" / "settings.json").write_text("{}")
    os.chmod(work / ".grants", 0o700)
    (d / "pools.json").write_text(json.dumps({**reg, "agent_account": "root", "agent_uid": 0, "agent_gid": 0,
                                              "agent_home": str(agent_home), "pools": [pool]}))
    helper = subprocess.Popen([str(agentbin.LAUNCHER_BIN), "host-session-helper"], env={**os.environ, "OARBANK_HOST_SESSION_DIR": str(d)})
    other = subprocess.Popen(["/bin/sleep", "300"])                # another account's (root's) process: never touched
    try:
        assert wait_until(lambda: (d / "h.sock").exists(), timeout=60)
        assert wait_until(lambda: json.loads(subprocess.run([str(agentbin.LAUNCHER_BIN), "host-session-pool", "list", "--json"],
                                                            env={**os.environ, "OARBANK_HOST_SESSION_DIR": str(d)},
                                                            capture_output=True, text=True).stdout or "{}").get("helper") is not None,
                          timeout=60)
        s, f, got = _ask(d / "h.sock", [{"op": "acquire", "pool": "e2e", "module": "hostci", "attempt": 1, "network": "none",
                                         "work": str(work), "data": str(data)}])
        assert got[0]["ok"], got
        runs = [["/usr/bin/xcrun", "simctl", "list", "runtimes"], ["/usr/bin/xcodebuild", "-version"],
                ["/bin/cat", str(work / ".grants" / "settings.json")], ["/usr/bin/id", "-un"],
                ["/usr/bin/curl", "-sS", "-m", "5", "https://example.com"],
                ["/bin/sh", "-c", "sleep 300 >/dev/null 2>&1 & echo $! > bg.pid; touch $HOME/left"]]
        ends = []
        for i, argv in enumerate(runs):
            f.write(json.dumps({"op": "run", "id": i, "argv": argv, "cwd": str(work), "env": {}, "timeout_s": 300}).encode() + b"\n")
            f.flush()
            out = ""
            while True:
                v = json.loads(f.readline())
                if v.get("event") == "out":
                    import base64
                    out += base64.b64decode(v["b64"]).decode(errors="replace")
                if v.get("event") == "exit" or v.get("re") == "run":
                    ends.append((v, out))
                    break
        assert ends[0][0]["exit_code"] == 0 and "== Runtimes ==" in ends[0][1], ends[0]
        assert ends[1][0]["exit_code"] == 0 and ends[1][1].startswith("Xcode"), ends[1]
        assert ends[2][0]["exit_code"] != 0, "the agent's .grants are not the session's to read"
        assert ends[3][1].strip() == slot["name"], ends[3]
        assert ends[4][0]["exit_code"] != 0, "network none refuses a connection"
        bg = int((work / "bg.pid").read_text())
        f.write(b'{"op": "release"}\n')
        f.flush()
        s.close()
        assert wait_until(lambda: subprocess.run(["ps", "-p", str(bg)], capture_output=True).returncode != 0, timeout=60)
        assert wait_until(lambda: not any(Path(slot["home"]).iterdir()), timeout=60)
        assert other.poll() is None, "another account's process is untouched"
    finally:
        other.kill()
        other.wait()
        helper.terminate()
        helper.wait(20)
        shutil.rmtree(d, ignore_errors=True)
        plist = Path("/Library/LaunchDaemons/dev.codonic.oarbank.agent.hostsession.plist")
        if plist.exists():
            subprocess.run(["/bin/launchctl", "bootstrap", "system", str(plist)], capture_output=True)
