"""Run-to-completion on a real agent (docs/design/run-to-completion.md, D71): a toy stage marked run_to_completion runs a
slow job; a synthetic protected process appears mid-run and the owner's rule for it lowers fleet work. The agent never
lowers the job: it releases it (`preempt_rtc`), journals `attempt_rtc_stopped`, and no `attempt_lowered` names it; the
coordinator requeues it uncharged and holds it (WAITING_FOR_FULL_SPEED) while the rule lasts, and grants it again once
the protected process is gone. Synthetic processes only; every process the test signals, and every one the agent acts
on, is the test's own (procguard).

The coordinator runs this branch's code under the version the feature ships in (2.12.0), so it installs a module that
needs it: a `sitecustomize` on its PYTHONPATH sets the version before anything imports it (the test's process only)."""
import json
import os
import shutil
import signal
import subprocess
import sys
import textwrap
import uuid

sys.path.insert(0, os.path.dirname(__file__))
import pytest  # noqa: E402

from conftest import REPO, Coordinator, agent_env, install_module  # noqa: E402
from procguard import KILL, SpawnTree  # noqa: E402
from test_agent_files import admit_next, db_rows, module_state, op  # noqa: E402
from test_agent_session import wait  # noqa: E402

TOY = REPO / "vendor" / "oarbank-sdk" / "examples" / "toy"
SLOW_N = 777777                       # the job the patched runner holds for a while

PROTECTED = textwrap.dedent("""
    import sys, time
    tag = sys.argv[1]
    while True:
        time.sleep(0.5)
""")


def rtc_toy(tmp):
    """toy 0.9.0 whose `run` stage is run-to-completion and whose runner holds SLOW_N for up to two minutes."""
    src = tmp / "toy"
    shutil.copytree(TOY, src, ignore=shutil.ignore_patterns("__pycache__"))
    m = (src / "oarbank-module.toml").read_text(encoding="utf-8")
    m = m.replace('version = "0.1.0"', 'version = "0.9.0"', 1).replace('core = ">=2.9,<3"', 'core = ">=2.12,<3"', 1)
    old = 'name = "run"\ntimeout_s = 60\n'
    assert old in m
    m = m.replace(old, 'name = "run"\ntimeout_s = 300\nrun_to_completion = true\nexclusive = "timing"\n', 1)
    (src / "oarbank-module.toml").write_text(m, encoding="utf-8")
    r = (src / "toy_runner.py").read_text(encoding="utf-8")
    old = "    total = n * (n - 1) // 2\n"
    assert old in r
    r = r.replace(old, f"    if n == {SLOW_N}:\n        import time\n        time.sleep(120)\n" + old, 1)
    (src / "toy_runner.py").write_text(r, encoding="utf-8")
    return src


@pytest.fixture
def coordinator_212(tmp_path):
    shim = tmp_path / "shim"
    shim.mkdir()
    (shim / "sitecustomize.py").write_text("import oarbank\noarbank.__version__ = '2.12.0'\n", encoding="utf-8")
    home = tmp_path / "coordinator"
    home.mkdir()
    path = os.pathsep.join([str(shim), os.environ.get("PYTHONPATH", "")]).rstrip(os.pathsep)
    with Coordinator(home, extra_env={"PYTHONPATH": path}) as c:
        yield c


def records(c, nid, kind):
    return [json.loads(r["record_json"]) for r in db_rows(c, "SELECT record_json FROM protection_decisions WHERE node_id=? "
                                                             "AND kind=? ORDER BY seq", (nid, kind))]


def attempts(c, job_id):
    return db_rows(c, "SELECT attempt_id, state, end_reason, phase FROM attempts WHERE job_id=? ORDER BY attempt_id", (job_id,))


def test_a_rule_that_would_lower_it_mid_run_releases_it_and_it_runs_again_once_clear(agent_bin, coordinator_212, tmp_path):
    c = coordinator_212
    install_module(c, rtc_toy(tmp_path), tmp_path)
    tag = f"fake-builder-{uuid.uuid4().hex[:8]}"
    script = tmp_path / "builder.py"
    script.write_text(PROTECTED)
    tree = SpawnTree().__enter__()
    home = tmp_path / "agent"
    log = open(f"{home}.log", "ab")
    agent = subprocess.Popen([str(agent_bin), "--home", str(home), "run", "--coordinator", c.url], env=agent_env(),
                             stdout=log, stderr=subprocess.STDOUT)
    protected = None
    try:
        nid = admit_next(c)
        # fleet_first: no dynamic layer or implicit protection, so only the owner's rule below acts
        rule = {"schema": 1, "node": {"mode": "fleet_first"}, "rule": [{
            "id": "builder", "match": {"argv_regex": tag}, "active_when": "present", "enter_for_s": 0, "exit_after_s": 0,
            "lower_fleet": {}}]}
        plan = c.api("POST", "/api/v1/ops/protection.rules.update", json={"target": nid, "params": {"config": rule}, "dry_run": True})["plan"]
        c.api("POST", "/api/v1/ops/protection.rules.update", json={"plan_id": plan["plan_id"], "reason": "e2e"})
        wait(lambda: module_state(c, nid, "toy") == "certified", timeout=300)
        cid = op(c, "mod.toy.queue_sums", params={"ns": [SLOW_N]})["result"]["result"]["campaign_id"]
        job = wait(lambda: db_rows(c, "SELECT job_id FROM jobs WHERE campaign_id=?", (cid,)), timeout=60)[0]["job_id"]
        first = wait(lambda: [a for a in attempts(c, job) if a["state"] == "live" and a["phase"] == "running"], timeout=180)[0]
        # the protected program starts mid-run: its rule would lower fleet work
        protected = subprocess.Popen([sys.executable, str(script), tag])
        ended = wait(lambda: [a for a in attempts(c, job) if a["attempt_id"] == first["attempt_id"] and a["state"] != "live"],
                     timeout=120, step=0.5)[0]
        assert ended["end_reason"] == "preempt_rtc", ended
        stopped = wait(lambda: records(c, nid, "attempt_rtc_stopped"), timeout=60, step=0.5)
        assert first["attempt_id"] in stopped[0]["attempts"] and stopped[0]["why"] == ["lowered"], stopped
        assert not [r for r in records(c, nid, "attempt_lowered") if first["attempt_id"] in r["attempts"]]
        j = db_rows(c, "SELECT state, exec_failures FROM jobs WHERE job_id=?", (job,))[0]
        assert j["exec_failures"] == 0, j
        # while the rule lasts the node is not at full speed: the job waits there
        wait(lambda: db_rows(c, "SELECT state FROM jobs WHERE job_id=?", (job,))[0]["state"] == "pending", timeout=60)
        doc = c.api("GET", f"/api/v1/explain/job/{job}")
        assert "WAITING_FOR_FULL_SPEED" in json.dumps(doc), doc
        # the protected program exits: the job is granted again and runs
        tree.signal(protected.pid, signal.SIGTERM)
        protected.wait(10)
        wait(lambda: [a for a in attempts(c, job) if a["attempt_id"] != first["attempt_id"] and a["state"] == "live"],
             timeout=180, step=0.5)
        assert not [v for v in c.api("GET", "/api/v1/verify")["violations"] if v.startswith("S33")]
    finally:
        for p in (protected, agent):
            if p is not None and p.poll() is None:
                tree.signal(p.pid, signal.SIGTERM)
        for p in (protected, agent):
            if p is None:
                continue
            try:
                p.wait(30)
            except subprocess.TimeoutExpired:
                tree.signal(p.pid, KILL)
                p.wait(10)
        print((home.parent / f"{home.name}.log").read_text(errors="replace")[-4000:])
        tree.check_journal(home)
        tree.__exit__(None, None, None)
