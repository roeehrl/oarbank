"""oarbank: command line for oarbankd's admin API (the same API the console uses). Module-specific commands (a
module's importers, its campaign kinds) live in the module's own CLI, which calls the same API.

Talks to oarbankd's admin API at http://127.0.0.1:7401 by default (on the coordinator; works while oarbank-console
is down, e.g. for `oarbank pause --all`), or OARBANKD_URL, e.g. https://oarbank.<tailnet>.ts.net from any
tailnet device (oarbank-console forwards /api/* with your Tailscale identity).
"""
import argparse
import json
import os
import sys
import time
from pathlib import Path

import httpx

URL = os.environ.get("OARBANKD_URL", "http://127.0.0.1:7401")


def _local_channel():
    """A transport to the coordinator's local admin channel when this account can reach it (reaching it is the
    credential: platform/localchannel.py), else None."""
    if os.environ.get("OARBANKD_URL") or os.environ.get("OARBANK_TOKEN"):
        return None
    from ..coordinator import config as C
    from ..platform import localchannel
    return localchannel.transport(C.HOME) if localchannel.reachable(C.HOME) else None


def http_request(method, url, **kw):
    """httpx.request, through the local admin channel when this is the coordinator's own account."""
    local = _local_channel()
    if local and url.startswith(URL):
        with httpx.Client(transport=local, base_url="http://oarbank") as c:
            return c.request(method, url[len(URL):], **kw)
    return httpx.request(method, url, **kw)


def auth_headers() -> dict:
    """The caller's credential: OARBANK_TOKEN (a personal access token, or the admin token), else the local owner's
    admin token from the coordinator's home (readable only by the account that runs oarbankd, and root)."""
    tok = os.environ.get("OARBANK_TOKEN")
    if not tok and _local_channel():
        return {}
    if not tok:
        from ..coordinator import config as C
        p = C.HOME / "admin.token"
        try:
            tok = p.read_text(encoding="utf-8").strip()
        except OSError:
            from ..platform import localchannel
            why = localchannel.unreachable_reason(C.HOME)
            sys.exit(f"no credential: {why}" if why else
                     f"no credential: set OARBANK_TOKEN, use the local admin channel as one of the coordinator's owners, "
                     f"or run this as the account that runs oarbankd ({p})")
    return {"authorization": f"Bearer {tok}"}


def api(method, path, body=None, timeout=600):
    r = http_request(method, URL + path, json=body, timeout=timeout, headers=auth_headers())
    if r.status_code >= 400:
        sys.exit(f"{method} {path}: {r.status_code} {r.text}")
    return r.json() if r.text else None


def _kv(items):
    out = {}
    for it in items or []:
        k, _, v = it.partition("=")
        try:
            out[k] = json.loads(v)
        except json.JSONDecodeError:
            out[k] = v
    return out


def ask(prompt: str, flag: str) -> str:
    """A question for the person at the terminal; with nobody to answer (stdin closed: a script, ssh, CI), name the flag
    that answers it instead of failing with a traceback."""
    try:
        return input(prompt)
    except EOFError:
        sys.exit(f"\n{prompt.strip()} has no answer on stdin: pass {flag}")


def run_op(op, target=None, params=None, reason=None, yes=False, confirm=None, if_match=None, dry_run=False, out=print,
           secret=None, preview=False):
    """One operation through POST /api/v1/ops/<op>: T2/T3 (and `preview`: settings changes) preview first, print the
    impact, ask (unless --yes), then apply the plan; creations get an Idempotency-Key. The plan's tier decides the
    questions (a settings change set's tier follows its keys and scopes). Exit codes: 0 applied / no-op, 2 changes
    previewed but not applied, 1 error (Terraform's -detailed-exitcode convention)."""
    import uuid
    info = {o["id"]: o for o in api("GET", "/api/v1/ops")}.get(op)
    if info is None:
        sys.exit(f"unknown operation {op}")
    reason = reason or os.environ.get("OARBANK_REASON")
    headers = {"x-oarbank-source": "cli"}
    if info["idempotency"] == "key":
        headers["idempotency-key"] = str(uuid.uuid4())
    if if_match is not None:
        headers["if-match"] = str(if_match)
    body = {"target": target, "params": params or {}, "reason": reason}
    if secret is not None:
        body["secret"] = secret                  # secrets.set's value, beside params (never echoed back)

    def post(b):
        r = http_request("POST", f"{URL}/api/v1/ops/{op}", json=b, headers={**headers, **auth_headers()}, timeout=3600)
        return r.status_code, (r.json() if r.text else {})

    if info["tier"] in ("T2", "T3") or dry_run or preview:
        code, res = post({**body, "dry_run": True})
        if code >= 400:
            if res.get("errors"):
                sys.exit(f"{op} refused:\n" + "\n".join(f"  {e.get('key') or ''}: {e.get('message')}" for e in res["errors"]))
            sys.exit(f"{op}: {code} {res}")
        plan = res["plan"]
        tier = plan.get("tier") or info["tier"]
        from ..contracts import impact
        from ..contracts.operations import DEFAULT_REASON
        on = plan.get("target") or target
        out(f"{op} ({tier})" + (f" on {on}" if on else "") + ":")
        for line in impact.lines(plan["impact"]):
            out(line)
        if dry_run:
            out(f"plan {plan['plan_id']} (expires in 30 min)")
            sys.exit(2)
        if tier != "T0" and not yes and ask("apply? [y/N] ", "--yes").strip().lower() != "y":
            sys.exit(2)
        if tier == "T3" and not confirm:
            confirm = ask(f"type {plan['confirm_name']!r} to confirm: ", f"--confirm {plan['confirm_name']!r}").strip()
        if (info["reason_policy"] if tier == info["tier"] else DEFAULT_REASON[tier]) == "required" and not reason:
            reason = ask("reason: ", "--reason").strip()
        body = {"plan_id": plan["plan_id"], "reason": reason, "confirm": confirm}
    elif info["tier"] == "T1" and not yes and sys.stdin.isatty():
        if input(f"{op} on {target}? [y/N] ").strip().lower() != "y":
            sys.exit(2)
    code, res = post(body)
    if code >= 400:
        sys.exit(f"{op}: {code} {json.dumps(res)}")
    return res


def cmd_op(a):
    res = run_op(a.op, a.target, {**_kv(a.param), **(json.loads(a.json) if a.json else {})}, a.reason, a.yes,
                 a.confirm, a.if_match, a.dry_run)
    print(json.dumps(res, indent=1, default=str))


def cmd_secret(a):
    """Module secrets, write-only: set reads the value from stdin (or a prompt that does not echo), never from argv."""
    if a.action == "list":
        d = api("GET", f"/api/v1/modules/{a.module}/secrets")
        for s in d["secrets"]:
            scopes = ([f"module {s['module']['fingerprint']}{'' if s['module']['readable'] else ' (unreadable here)'}"]
                      if s["module"] else []) + [f"group {g['group']} {g['fingerprint']}" for g in s.get("groups") or []] \
                + [f"{n['hostname'] or n['node_id']} {n['fingerprint']}" for n in s["nodes"]]
            print(f"{s['name']:<24} {'set' if s['set'] else 'NOT SET':<8} stages={','.join(s['stages']) or '-'}"
                  f"{' +coordinator' if s['coordinator'] else ''}  {'; '.join(scopes)}")
        return
    if not a.name:
        sys.exit(f"oarbank secret {a.action} <module> <name>")
    params = {"name": a.name, **({"node": a.node} if a.node else {}), **({"group": a.group} if a.group else {})}
    if a.action == "clear":
        print(json.dumps(run_op("secrets.clear", a.module, params, a.reason, a.yes)["result"], default=str))
        return
    if sys.stdin.isatty():
        import getpass
        value = getpass.getpass(f"{a.module}/{a.name}: ")
        if getpass.getpass("again: ") != value:
            sys.exit("the two entries differ; nothing was set")
    else:
        value = sys.stdin.read()
        value = value[:-1] if value.endswith("\n") else value
    res = run_op("secrets.set", a.module, params, a.reason, True, secret=value)["result"]
    print(f"{a.module}/{a.name} set for {res.get('scope') or 'the module'}: fingerprint {res['fingerprint']}")


def cmd_workload(a):
    """Workloads (docs/design/workloads.md): list, assign, unassign, restart, logs [--follow]."""
    if a.action == "list":
        q = "&".join(f"{k}={v}" for k, v in (("node", a.node), ("module", a.module)) if v)
        rows = api("GET", "/api/v1/workloads" + (f"?{q}" if q else ""))["workloads"]
        if a.json:
            print(json.dumps(rows, indent=1, default=str))
            return
        if not rows:
            print("no workloads assigned")
        for r in rows:
            rep = r["report"] or {}
            seat = f" seat {r['seat_id']} fence {r['fence']}" if r.get("seat_id") else ""
            lease = f" lease {rep['lease_left_s']:.0f} s" if rep.get("lease_left_s") is not None else ""
            extra = [x for x in (rep.get("held") and f"held: {rep['held']}", rep.get("paused") and "paused",
                                 rep.get("lowered") and "lowered", rep.get("error")) if x]
            print(f"{r['key']:<28} {r['hostname'] or r['node_id']:<16} {r['state']:<10}"
                  f"{(' ' + r['reason']) if r.get('reason') else ''}{seat}{lease}"
                  f"{'  (' + '; '.join(map(str, extra)) + ')' if extra else ''}")
        return
    if not a.workload or "/" not in a.workload:
        sys.exit(f"oarbank workload {a.action} <module>/<workload> --node N")
    if a.action == "logs":
        if not a.node:
            sys.exit("oarbank workload logs <module>/<workload> --node N [--follow]")
        module, name = a.workload.split("/", 1)
        seen = None
        while True:
            d = api("GET", f"/api/v1/workloads/{module}/{name}/logs?node={a.node}")
            text = d["log_tail"]
            if text != seen:
                new = text
                if seen:                                 # only what came after the last part already printed
                    tail = seen[-200:]
                    at = text.rfind(tail)
                    new = text[at + len(tail):] if at >= 0 else text
                print(new, end="" if not new or new.endswith("\n") else "\n")
                seen = text
            if not a.follow:
                return
            time.sleep(2)
    params = {"node": a.node} if a.node else ({"count": a.count} if a.count is not None else {})
    op = {"assign": "workloads.assign", "unassign": "workloads.unassign", "restart": "workloads.restart"}[a.action]
    res = run_op(op, a.workload, params, a.reason, a.yes, dry_run=a.dry_run)
    print(json.dumps(res.get("result", res), indent=1, default=str))


MARK = {"done": "[done]   ", "blocked": "[BLOCKED]", "waiting": "[waiting]", "next": "[next]   ", "skipped": "[n/a]    "}


def print_readiness(r: dict) -> None:
    """A module's readiness checklist (GET /api/v1/modules/<name>/readiness): each step, why, and the command that fixes it."""
    print(f"{r['name']} {r['version']}: {r['summary']}")
    for s in r["steps"]:
        print(f"  {MARK.get(s['status'], s['status'])} {s['title']}: {s['reason']}")
        for i in s["items"]:
            if s["id"] == "next":
                print(f"      {i['title']} ({i['verb']}, {i['tier']}): {i['command']}")
                continue
            print(f"      {MARK.get(i.get('status') or '', '')} {i['text']}" + (f"  (needs {i['needs']})" if i.get("needs") else ""))
            if i.get("command"):
                print(f"          {i['command']}")
            for g in i.get("groups") or []:
                if any(g["reasons"]):
                    print(f"          {', '.join(g['nodes'])}: {'; '.join(x for x in g['reasons'] if x)}")
        for act in s["actions"]:
            if act.get("command"):
                print(f"      -> {act['command']}")
            elif act.get("href") and s["id"] != "next":
                print(f"      -> console: {act['label']} ({act['href']})")
    print()


def cmd_module(a):
    """oarbank module <list|show|install|verify|enable|canary|promote|rollback|disable|pin|unpin|uninstall|purge>."""
    ask = dict(reason=a.reason, yes=a.yes, dry_run=a.dry_run)
    if a.action == "list":
        s = api("GET", "/api/v1/modules/store")
        for name, ch in sorted(s["channels"].items()):
            flags = " DISABLED" if ch["disabled"] else ""
            canary = f"  canary {ch['canary']} on {', '.join(ch['canary_nodes'])}" if ch["canary"] else ""
            print(f"{name:<14} current {ch['current'] or '-':<8} previous {ch['previous'] or '-':<8}{canary}{flags}")
        for r in s["installed"]:
            print(f"  {r['name']}@{r['version']:<8} {r['content_digest'][:19]}…  installed by {r['installed_by']}")
        for p in s["pins"]:
            print(f"  pin {p['name']}@{p['version']} on {p['node_id']}")
        return
    if a.action == "ready":
        for r in ([api("GET", f"/api/v1/modules/{a.what}/readiness")] if a.what else api("GET", "/api/v1/modules/readiness")):
            print_readiness(r)
        return
    if a.action == "show":
        m = next((m for m in api("GET", "/api/v1/modules") if m["name"] == a.what), None)
        if m is None:
            sys.exit(f"no enabled or current module {a.what!r} (oarbank module list)")
        print(f"{m['name']}  {m['id']} {m['version']}  {'enabled' if m['enabled'] else 'disabled'}  stages {', '.join(m['stages'])}")
        if m["coordinator_unsupported"]:
            print(f"  this coordinator cannot run it: {m['coordinator_unsupported']}")
        print(f"  {'platform':<16} {'runner':<6} {'coordinator':<11} nodes certified")
        for p in m["platforms"]:
            why = "; ".join(x for x in (p["runner_reason"], p["coordinator_reason"]) if x)
            print(f"  {p['platform'] + (' *' if p['here'] else ''):<16} {'yes' if p['runner'] else 'no':<6} "
                  f"{'yes' if p['coordinator'] else 'no':<11} {p['nodes']:>5} {p['certified']:>9}" + (f"  {why}" if why else ""))
        print("  * this coordinator's platform")
        print(f"  getting it running: oarbank module ready {m['name']}")
        return
    if a.action == "install":
        data = Path(a.what).read_bytes()
        r = http_request("POST", f"{URL}/api/v1/modules/bundles", content=data, headers={"x-oarbank-source": "cli", **auth_headers()}, timeout=600)
        if r.status_code >= 400:
            sys.exit(f"upload: {r.status_code} {r.text}")
        res = run_op("modules.install", None, {"sha256": r.json()["sha256"]}, **ask)
    elif a.action == "verify":
        res = run_op("modules.verify", a.what, **ask)
    elif a.action == "check":
        res = run_op("modules.check", a.what, {"deep": True} if a.deep else {}, **ask)
        for name, c in ((res.get("result") or {}).get("modules") or {}).items():
            print(f"{name:<14} {'ok' if c['ok'] else 'FAILED'}  fingerprint {(c.get('fingerprint') or '-')[:16]}")
            for x in c["checks"]:
                print(f"  {'✓' if x['ok'] else '✗'} {x['name']}" + (f": {x['detail']}" if x.get("detail") else ""))
        sys.exit(0 if (res.get("result") or {}).get("ok") else 1)
    elif a.action == "canary":
        if not a.node and not a.group:
            sys.exit("oarbank module canary <name>@<version> --node N [--node M] | --group G")
        res = run_op("modules.enable_canary", a.what, {**({"nodes": a.node} if a.node else {}),
                                                       **({"group": a.group} if a.group else {})}, **ask)
    elif a.action in ("pin", "unpin"):
        if not a.node or len(a.node) != 1:
            sys.exit(f"oarbank module {a.action} <name>@<version> --node N")
        res = run_op("modules.pin", a.what, {"node": a.node[0], **({"clear": True} if a.action == "unpin" else {})}, **ask)
    elif a.action == "purge":
        if not a.what or bool(a.node) == bool(a.all) or len(a.node or []) > 1:
            sys.exit("oarbank module purge <name> --node N | --all")
        res = run_op("modules.purge", a.what, {"node": a.node[0]} if a.node else {"all": True}, **ask)
        r = res.get("result") or {}
        print(f"{r.get('module')}: deleted at the next heartbeat of {', '.join(r.get('nodes') or [])} "
              "(oarbank node show <node> lists what is left)")
        return
    else:
        res = run_op(f"modules.{a.action}", a.what, **ask)
    print(json.dumps(res, indent=1, default=str))


def _duration(s: str) -> int:
    s = s.strip().lower()
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    return int(float(s[:-1]) * mult[s[-1]]) if s and s[-1] in mult else int(s)


def cmd_coordinator(a):
    """oarbank coordinator <status|prepare|move|cancel|finalize>: move the coordinator to another machine (no ssh)."""
    ask = dict(reason=a.reason, yes=a.yes, dry_run=a.dry_run, confirm=a.confirm)
    if a.action == "migrate":
        sys.exit(_migrate(a))
    if a.action == "status":
        s = api("GET", "/api/v1/coordinator")
        print(f"role {s['role']}  epoch {s['epoch']}  phase {s['phase']}  fleet {s['fleet_id']}  key {s['cik_fingerprint'][:16]}")
        h = s["host"]
        print(f"platform {h['platform']}  {h['manager']}  pid {h['pid']}" + ("" if h["managed"] else " (not run by the service manager)")
              + f"  sandbox {h['sandbox']['backend'] or 'none'}")
        print(f"form  {form_words(h)}")
        if h.get("migration"):
            m = h["migration"]
            print(f"migration  {m.get('state')}" + (f": {m['steps'][-1]['detail']}" if m.get("steps") else ""))
        for v in h["services"]:
            print(f"  {v['name']:<30} " + (f"{v['state']}  start {v['start']}  as {v['account']}" + (f"  pid {v['pid']}" if v["pid"] else "")
                                           if v["installed"] else "not installed"))
        if "helper" in h["sandbox"]:
            hp = h["sandbox"]["helper"]
            print(f"  {hp['name']:<30} " + (f"{hp['state']}  start {hp['start']}" if hp["installed"] else "not installed")
                  + f"  (module CLI allowlist {hp['allowlist']})")
        if s.get("plan"):
            p = s["plan"]
            print(f"plan {p['plan_id']} -> {p.get('target_url')} ({p['state']})")
        if s.get("move"):
            m = s["move"]
            nb = time.strftime("%Y-%m-%d %H:%M", time.localtime(m["not_before"])) if m.get("not_before") else "-"
            print(f"move {m['move_id']} epoch {m['epoch']} {m['state']}  not before {nb}")
        for n in s["agents"]:
            mv = n.get("move") or {}
            print(f"  {n['hostname']:<22} {mv.get('state') or '-':<12} {(mv.get('error') or '')[:80]}")
        return
    if a.action == "prepare":
        if not a.to:
            sys.exit("oarbank coordinator prepare --to <enrolled node | http://host:port>")
        res = run_op("coordinator.prepare", a.to, {}, **{**ask, "confirm": a.confirm or a.to})
    elif a.action == "move":
        params = {"timelock_s": _duration(a.timelock)} if a.timelock else {}
        if a.force:
            params["force"] = True
        res = run_op("coordinator.move", None, params, **{**ask, "confirm": a.confirm or "move"})
        st = (res.get("result") or {}).get("state")
        if st == "awaiting_owner" and a.owner_key:
            print(json.dumps(res, indent=1, default=str))
            res = _sign_move(a, yes=False)      # --yes answered the move; the signature is the owner's own answer
            if res is None:
                return
        elif st == "awaiting_owner":
            print("this fleet requires the owner's signature: oarbank coordinator sign --owner-key <key> (it shows the move "
                  "and asks)")
    elif a.action == "sign":
        res = _sign_move(a, yes=a.yes)
        if res is None:
            return
    else:
        res = run_op(f"coordinator.{a.action}", None, {}, **ask)
    print(json.dumps(res, indent=1, default=str))


def form_words(h: dict) -> str:
    """The coordinator's service form in plain words (coordinator-system-service.md, decision 12)."""
    form = h.get("form")
    account = next((v.get("account") for v in h.get("services") or [] if v.get("installed") and v.get("account")), None)
    if form == "system":
        return f"system service — runs from boot, as {account or 'its service account'}"
    if form == "per-user":
        return (f"per-user service — runs only while {account or 'its owner'} is logged in; move it to a system service: "
                "open Oarbank Coordinator, or run `oarbank coordinator migrate`")
    return "not installed as a service (run by hand)"


def _migrate(a) -> int:
    """oarbank coordinator migrate: move a per-user coordinator to the system service (sysmigrate.py)."""
    from .. import sysmigrate
    try:
        if a.status:
            print(json.dumps(sysmigrate.status(), indent=1, default=str))
            return 0
        if a.export_keys:
            home = Path(a.home) if a.home else None
            if not home:
                import getpass
                found = sysmigrate.find_installs(sysmigrate.Layout(), [(getpass.getuser(), os.getuid(), os.getgid(), Path.home())])
                if not found:
                    sys.exit("this account has no per-user coordinator")
                home = found[0].old_home
            names = sysmigrate.export_keys(home)
            print("keys in the file store: " + (", ".join(names) or "none in the Keychain"))
            sysmigrate.check_keys(home)          # the database's keys must all be there now (NeedsPerson otherwise)
            return 0
        if a.run:
            return sysmigrate.run_as_root(a.user, Path(a.build) if a.build else None, a.from_installer, a.dry_run)
        return sysmigrate.run_as_person(a.dry_run)
    except sysmigrate.MigrationError as e:
        print(f"oarbank coordinator migrate: {e}", file=sys.stderr)
        return 1


def _sign_move(a, yes):
    """Checked, summarised and confirmed on the owner's side (cli/movesign.py); None: --show, nothing signed."""
    from .. import signing
    from . import movesign
    try:
        return movesign.sign_move(Path(a.owner_key) if a.owner_key else signing.DEFAULT_KEY, api=api, run_op=run_op,
                                  show=a.show or a.dry_run, yes=yes, expect_sha256=a.expect_sha256, reason=a.reason)
    except movesign.SignRefused as e:
        sys.exit(f"oarbank coordinator sign: {e}")


def _owner_fleet(key: Path, fleet_id: str) -> None:
    """The coordinator's fleet must be the one keys in this directory sign for (node-statements.json, cli/nodesign.py)."""
    from . import nodesign
    try:
        pinned = nodesign.pinned_fleet(key)
    except nodesign.SignRefused as e:
        sys.exit(str(e))
    if pinned and pinned != fleet_id:
        sys.exit(f"this coordinator runs fleet {fleet_id}; the keys in {key.parent} sign for fleet {pinned} "
                 f"({nodesign.record_path(key)}). Use that fleet's coordinator, or remove the record if these keys now "
                 "sign for another fleet")


def cmd_owner(a):
    """oarbank owner <show|set|disable|rescue-move>: the owner key set in signing mode (coordinator-move.md)."""
    from .. import signing
    ask = dict(reason=a.reason, yes=a.yes, dry_run=a.dry_run)
    if a.action == "rescue-move":
        # where the owner keys are, offline: the new coordinator's request names everything the move needs
        if not a.request or not a.out:
            sys.exit("oarbank owner rescue-move --request rescue-request.json --out move.json [--key KEY] [--to-stable-id ID]")
        from . import movesign
        try:                                     # checked, summarised and confirmed like any move (cli/movesign.py)
            done = movesign.sign_rescue(Path(a.request), Path(a.out), Path(a.key) if a.key else signing.DEFAULT_KEY,
                                        stable_id=a.to_stable_id, show=a.show or a.dry_run, yes=a.yes,
                                        expect_sha256=a.expect_sha256)
        except movesign.SignRefused as e:
            sys.exit(f"oarbank owner rescue-move: {e}")
        if done is None:
            return
        print(f"wrote {a.out}: on the new coordinator, python -m oarbank.coordinator.rescue sign {a.out}; then publish it at"
              f" a rescue location of the owner key set")
        return
    s = api("GET", "/api/v1/coordinator")
    if a.action == "show":
        print(json.dumps(api("GET", "/api/v1/owner"), indent=1))
        return
    cur = api("GET", "/api/v1/owner")
    version = (cur.get("version") or 0) + 1
    if a.action == "set":
        if not a.key or not a.backup_key:
            sys.exit("oarbank owner set --key <primary key file> --backup-key <backup key file> [--old-key <current key file>] [--rescue URL ...]")
        files = [Path(a.key), Path(a.backup_key)]
        _owner_fleet(files[0], s["fleet_id"])
        for f in files:
            if not f.exists():
                print(f"creating {f}"); signing.keygen(f)
        pubs = [signing.public_key_of(f) for f in files]
        stmt = signing.owner_anchors_statement(s["fleet_id"], version, pubs, a.rescue or [])
        sigs = [{"key": signing.public_key_of(f), "sig": signing.sign(stmt, f)} for f in files]
        if a.old_key and signing.public_key_of(Path(a.old_key)) not in pubs:
            sigs.append({"key": signing.public_key_of(Path(a.old_key)), "sig": signing.sign(stmt, Path(a.old_key))})
        res = run_op("owner.set_anchors", None, {"statement": stmt, "signatures": sigs}, **ask, confirm="owner-keys")
        from . import nodesign
        nodesign.pin_fleet(files[0], s["fleet_id"])     # node statements of another fleet are refused from now on
        print("keep the backup key offline (another device, or printed); it recovers a lost primary with no node touched")
    else:
        f = Path(a.key) if a.key else signing.DEFAULT_KEY
        _owner_fleet(f, s["fleet_id"])
        stmt = signing.owner_disable_statement(s["fleet_id"], version)
        res = run_op("owner.disable_signing", None, {"statement": stmt, "signatures": [{"key": signing.public_key_of(f),
                                                                                       "sig": signing.sign(stmt, f)}]},
                     **ask, confirm="disable-signing")
    print(json.dumps(res, indent=1, default=str))


def cmd_agent(a):
    """oarbank agent <list|upload|canary|promote|rollback|sign>: agent self-update through oarbankd (no ssh)."""
    ask = dict(reason=a.reason, yes=a.yes, dry_run=a.dry_run)
    if a.action == "list":
        v = api("GET", "/api/v1/agent/builds")
        ver = {b["sha256"]: b["version"] for b in v["builds"]}
        name = lambda s: f"{ver.get(s, '?')} ({s[:12]})" if s else "-"
        for plat, ch in sorted(v["channels"].items()):
            print(f"{plat:<14} current {name(ch['current'])}  previous {name(ch['previous'])}"
                  + (f"  canary {name(ch['canary'])} on {', '.join(ch['canary_nodes'])}" if ch["canary"] else ""))
        for b in v["builds"]:
            signed = f"  signed seq {b['seq']}" if b.get("signature") else ""
            print(f"  {b['version']:<10} {b['sha256'][:12]}  {', '.join(b['platforms']):<28} {b['size'] // 1024} KB  by {b['uploaded_by']}{signed}")
        if v.get("fleet_floor"):
            print(f"fleet release {v['fleet_floor']}: channel builds older than it are retired")
        for n in v["nodes"]:
            u = n["update"]
            floor = n.get("floor") or {}
            if n.get("runs_older_than_package"):
                state = n["runs_older_than_package"]
            elif n["up_to_date"]:
                state = "up to date"
            elif n.get("assigned"):
                state = f"-> {name(n['assigned'])} (channel build): {u.get('state') or 'pending'}"
            else:
                state = "no agent build assigned"
            err = f" ({u['error'][:80]})" if u.get("error") and not n["up_to_date"] else ""
            # the installed package's agent beside the build that runs: they differ after an agent-only update
            pkg = f"package {floor['version']:<8}" if floor.get("version") else f"package {'?':<8}"
            print(f"  {n['hostname']:<22} runs {n['agent_version'] or '?':<8} {(n['agent_build'] or '')[:12]:<12}  {pkg}  {state}{err}")
            if n.get("superseded"):
                print(f"  {'':<22} {n['superseded']}")
        for plat, rd in sorted((v.get("readiness") or {}).items()):
            print(f"promote {plat} ready: {rd['ready']}  {rd['canary_nodes']}")
        return
    if a.action == "upload":
        if not a.what:
            sys.exit("oarbank agent upload <path to an oarbank-agent binary>")
        r = http_request("POST", f"{URL}/api/v1/agent/builds", content=Path(a.what).read_bytes(), headers={"x-oarbank-source": "cli", **auth_headers()}, timeout=600)
        if r.status_code >= 400:
            sys.exit(f"upload: {r.status_code} {r.text}")
        res = run_op("agent.upload", None, {"sha256": r.json()["sha256"]}, **ask)
    elif a.action == "canary":
        if not a.what or not a.node:
            sys.exit("oarbank agent canary <build: sha256, prefix or version> --node N [--node M]")
        res = run_op("agent.canary", a.what, {"nodes": a.node}, **ask)
    elif a.action == "sign":
        if not a.what:
            sys.exit("oarbank agent sign <build> [--key PATH] [--seq N]")
        if not api("GET", "/api/v1/features")["release_signing"]:
            sys.exit("release signing is off in this oarbankd (OARBANK_RELEASE_SIGNING=0, developer mode)")
        from .. import signing
        v = api("GET", "/api/v1/agent/builds")
        hit = [b for b in v["builds"] if b["sha256"].startswith(a.what) or b["version"] == a.what]
        if len(hit) != 1:
            sys.exit(f"{a.what!r} names {len(hit)} agent builds")
        b = hit[0]
        seq = a.seq or 1 + max([x.get("seq") or 0 for x in v["builds"]] + [0])
        if not _confirm_build(a, [f"agent build {b['version']} for {', '.join(b['platforms'])}, seq {seq}",
                                  f"  sha256 {b['sha256']} (the binary's, as the coordinator reports it)",
                                  "SIGNING THIS LETS EVERY NODE ON THOSE PLATFORMS RUN THIS BINARY AS ITS AGENT"],
                              b["sha256"], f"oarbank agent sign {b['sha256']}", "agent build"):
            return
        stmt = signing.agent_statement(b["sha256"], b["version"], seq, b["platforms"])
        sig = signing.sign(stmt, Path(a.key) if a.key else signing.DEFAULT_KEY)
        res = run_op("agent.sign", b["sha256"], {"statement": stmt, "signature": sig}, **{**ask, "yes": True})
    else:
        res = run_op(f"agent.{a.action}", a.what, {"platform": a.platform} if a.platform else None, **ask)
    print(json.dumps(res, indent=1, default=str))


def _ago(t) -> str:
    import time as _t
    if not t:
        return "never"
    d = _t.time() - float(t)
    return f"{d:.0f}s ago" if d < 90 else f"{d / 60:.0f}m ago" if d < 5400 else f"{d / 3600:.1f}h ago"


def _print_rollout(r: dict):
    print(f"rollout {r['rollout_id']} {r['kind']} to {r['version']}: {r['state']}"
          + (f" (ring {r['ring']})" if r.get("ring") else "") + (f": {r['halted_reason']}" if r.get("halted_reason") else ""))
    for g in r["rings"]:
        if g.get("skipped"):
            print(f"  {g['ring']:<11} skipped ({g['skipped']})")
            continue
        if not g["nodes"] and g["ring"] != "coordinator":
            continue
        gate = []
        if g.get("bake_left_s") is not None:
            gate.append(f"bake {g['bake_left_s'] / 60:.0f} min left")
        if g.get("heartbeats_min") is not None:
            gate.append(f"heartbeats >= {g['heartbeats_min']}")
        state = "baked" if g.get("baked_at") else "finished" if g.get("finished_at") else "running" if g.get("started_at") else "waiting"
        print(f"  {g['ring']:<11} {state:<9} {g['done']}/{g['nodes']} done, {g['busy']} busy"
              + (f" of {g['max_unavailable']}" if g.get("max_unavailable") else "")
              + f", failures {g['failures']}/{g['budget']}" + (f"  ({', '.join(gate)})" if gate else ""))
    for n in r["nodes"]:
        print(f"    {n['hostname'] or n['node_id']:<22} {n['ring']:<7} {n['state']:<11} {n['from_version'] or '?'} -> {n['target']}"
              + (" go" if n["go"] else "") + (f"  {n['error'][:100]}" if n.get("error") else ""))


def _update_upload(dir_: Path) -> str:
    """Stage a release directory's manifest and the artifacts this fleet needs; returns the manifest's sha256."""
    mans = sorted(dir_.glob("oarbank-fleet-*.json"))
    if len(mans) != 1:
        sys.exit(f"{dir_} holds {len(mans)} oarbank-fleet-<version>.json manifests (one is needed)")
    doc = json.loads(mans[0].read_text(encoding="utf-8"))
    st = api("GET", "/api/v1/updates")
    want = {st["coordinator"]["platform"]} | {n["platform"] for n in st["nodes"] if n.get("platform")}

    def put(p: Path) -> str:
        r = http_request("POST", f"{URL}/api/v1/updates/uploads", content=p.read_bytes(),
                         headers={"x-oarbank-source": "cli", **auth_headers()}, timeout=3600)
        if r.status_code >= 400:
            sys.exit(f"upload {p.name}: {r.status_code} {r.text}")
        return r.json()["sha256"]
    for x in doc.get("artifacts") or []:
        if x.get("platform") in want and (dir_ / x["name"]).is_file():
            print(f"uploading {x['name']} ({x.get('size', 0) // 2 ** 20} MB)")
            put(dir_ / x["name"])
    return put(mans[0])


def cmd_update(a):
    """oarbank update <status|releases|import|fetch|sign|plan|start|pause|resume|halt|rollback|skip|hold|unhold|pin|unpin|
    coordinator>: fleet updates (docs/design/fleet-updates.md): whole packages on every node, the coordinator first."""
    ask_ = dict(reason=a.reason, yes=a.yes, dry_run=a.dry_run)
    act = a.action
    if act in ("status", "releases") or (act == "coordinator" and a.what in (None, "status")):
        v = api("GET", "/api/v1/updates")
        c = v["coordinator"]
        if act == "coordinator":
            u = c.get("update") or {}
            print(f"coordinator {c['version']} on {c['platform']}; last self-update: "
                  + (f"{u.get('version')} {u.get('state')}" + (f" ({u['error']})" if u.get("error") else "") if u else "none"))
            return
        if act == "releases" or not v["releases"]:
            for r in v["releases"]:
                print(f"{r['version']:<10} seq {r['seq']:<7} {r['state']:<10} {'signed' if r['signed'] else 'unsigned':<8} "
                      f"from {r['source']}  imported {_ago(r['imported_at'])} by {r['imported_by']}")
                for g in r["gaps"]:
                    print(f"  needs: {g}")
            if not v["releases"]:
                print("no fleet release imported (oarbank update import <dir> | fetch <version>)")
            if act == "releases":
                return
        nr = v.get("newest_ready")
        print(f"coordinator {c['version']} ({c['platform']}); newest ready release: {nr['version'] if nr else 'none'}; "
              f"update_auto {v['update_auto']}; source {v['source']}")
        for r in (v.get("active"), v.get("rolling_back")):
            if r:
                _print_rollout(r)
        for n in v["nodes"]:
            rp = n["report"] or {}
            extra = [f"ring {n['ring']}"]
            if n.get("hold"):
                extra.append(f"held: {n['hold']['reason']}" + (" (expired)" if n["hold_expired"] else ""))
            if n.get("pin"):
                extra.append(f"pinned {n['pin']['version']}: {n['pin']['reason']}" + (" (expired)" if n["pin_expired"] else ""))
            if not n["updater"]:
                extra.append(f"no updater ({(n['install'] or {}).get('why') or 'agent self-update only'})")
            print(f"  {n['hostname']:<22} {n['version'] or '?':<9} -> {n['target'] or '-':<9} {rp.get('state') or 'idle':<11} "
                  + "; ".join(extra) + (f"  error: {rp['error'][:100]}" if rp.get("error") else ""))
        return
    if act == "import":
        if not a.what:
            sys.exit("oarbank update import <dir with oarbank-fleet-<version>.json and its artifacts> [--local]")
        d = Path(a.what).expanduser()
        if a.local:
            res = run_op("updates.import", None, {"dir": str(d.resolve())}, **ask_)
        else:
            res = run_op("updates.import", None, {"manifest": _update_upload(d)}, **ask_)
    elif act == "fetch":
        res = run_op("updates.fetch", a.what or "latest", **ask_)
    elif act == "sign":
        if not a.what:
            sys.exit("oarbank update sign <version> [--key PATH]")
        from .. import signing
        rel = next((r for r in api("GET", "/api/v1/updates")["releases"] if r["version"] == a.what), None)
        if rel is None:
            sys.exit(f"no fleet release {a.what} is imported")
        if not _confirm_build(a, [f"fleet release {rel['version']}, seq {rel['seq']}",
                                  f"  manifest sha256 {rel['manifest_sha256']} (oarbank-fleet-{rel['version']}.json, as the "
                                  "coordinator reports it)",
                                  "SIGNING THIS LETS THE COORDINATOR AND EVERY NODE INSTALL THE PACKAGES THAT MANIFEST NAMES"],
                              rel["manifest_sha256"], f"oarbank update sign {rel['version']}", "fleet release"):
            return
        stmt = signing.fleet_release_statement(rel["version"], rel["seq"], rel["manifest_sha256"])
        sig = signing.sign(stmt, Path(a.key) if a.key else signing.DEFAULT_KEY)
        res = run_op("updates.sign", rel["version"], {"statement": stmt, "signature": sig}, **{**ask_, "yes": True})
    elif act in ("plan", "start", "coordinator"):
        if not a.what:
            sys.exit(f"oarbank update {act} <version>")
        params = {"fast": True} if a.fast else {}
        if act == "coordinator":
            params["rings"] = ["coordinator"]
        if a.rings:
            params["rings"] = a.rings.split(",")
        if a.max_unavailable:
            params["max_unavailable"] = a.max_unavailable
        res = run_op("updates.start", a.what, params, **{**ask_, "dry_run": a.dry_run or act == "plan"})
    elif act in ("pause", "resume", "halt", "rollback"):
        res = run_op(f"updates.{act}", a.what, **ask_)
    elif act in ("skip", "unhold", "unpin"):
        if not a.what:
            sys.exit(f"oarbank update {act} <node>")
        res = run_op(f"updates.{act}", a.what, **ask_)
    elif act == "hold":
        if not a.what or not a.reason:
            sys.exit("oarbank update hold <node> --reason <why> [--until <ISO time>]")
        res = run_op("updates.hold", a.what, {"reason": a.reason, "until": a.until}, **ask_)
    else:                                             # pin
        if not a.what or not a.version or not a.reason:
            sys.exit("oarbank update pin <node> <version> --reason <why> [--until <ISO time>]")
        res = run_op("updates.pin", a.what, {"version": a.version, "reason": a.reason, "until": a.until}, **ask_)
    print(json.dumps((res or {}).get("result") or res, indent=1, default=str))


def cmd_account(a):
    """oarbank account <list|create|disable|enable|role|reset-totp|password>: console accounts (access.py)."""
    ask = dict(reason=a.reason, yes=a.yes, dry_run=a.dry_run)
    if a.action == "list":
        v = api("GET", "/api/v1/access")
        for x in v["accounts"]:
            print(f"{x['name']:<20} {x['role']:<9} {'disabled' if x['disabled'] else 'enabled'}")
        for t in v["tokens"]:
            print(f"  token {t['token_id']} {t['account']:<16} {t['role']:<9} {t['label'] or ''}{'  revoked' if t['revoked'] else ''}")
        for k in v["passkeys"]:
            print(f"  passkey {k['credential_id'][:16]} {k['account']:<16} {k['label']} ({k['rp_id']})")
        return
    if not a.name:
        sys.exit(f"oarbank account {a.action} <name>")
    import getpass
    if a.action == "create":
        pw = getpass.getpass("password (empty: sign in only with a link or a passkey): ") if a.password else None
        res = run_op("access.accounts.create", a.name, {"role": a.role or "admin", **({"password": pw} if pw else {})}, **ask)
        r = (res or {}).get("result") or {}
        if r.get("totp_secret"):
            print(f"account {r['account']} ({r['role']}). Add this to an authenticator app now; it is not shown again:\n"
                  f"  secret {r['totp_secret']}\n  {r['otpauth']}\nSign in: oarbank console login --account {r['account']}")
        return
    if a.action in ("disable", "enable"):
        res = run_op("access.accounts.update", a.name, {"disabled": a.action == "disable"}, **ask)
    elif a.action == "role":
        res = run_op("access.accounts.update", a.name, {"role": a.role}, **ask)
    elif a.action == "reset-totp":
        res = run_op("access.accounts.reset_totp", a.name, **ask)
    else:
        pw = getpass.getpass("new password: ")
        res = run_op("access.accounts.set_password", a.name, {"password": pw}, **ask)
    print(json.dumps((res or {}).get("result") or res, indent=1, default=str))


def cmd_token(a):
    """oarbank token <create|revoke>: personal access tokens for scripts (OARBANK_TOKEN)."""
    ask = dict(reason=a.reason, yes=a.yes, dry_run=a.dry_run)
    if a.action == "create":
        res = run_op("access.tokens.create", a.account, {"label": a.label or "", "role": a.role or "viewer",
                                                         "days": a.days}, **ask)
        r = (res or {}).get("result") or {}
        if r.get("token"):
            print(f"{r['token']}\n(shown once; {r['role']}, expires in {a.days:g} days; use it as OARBANK_TOKEN)")
        return
    if not a.id:
        sys.exit("oarbank token revoke <token id>")
    print(json.dumps(run_op("access.tokens.revoke", a.id, **ask), indent=1, default=str))


def cmd_console(a):
    """oarbank console login: a one-time sign-in link to the console (valid 2 minutes)."""
    res = run_op("access.login_link", a.account, {"console": a.console} if a.console else None, yes=True)
    r = (res or {}).get("result") or {}
    urls = r.get("urls") or ([r["url"]] if r.get("url") else [])
    print("\n".join(urls) or json.dumps(res, indent=1))       # localhost first, then each listen address (console_listen)
    if len(urls) > 1:
        print("(one link per address the console listens on; it works once, from whichever you open)", file=sys.stderr)
    if a.open and r.get("url"):
        import webbrowser
        webbrowser.open(r["url"])


def cmd_coordinator_build(a):
    """oarbank coordinator-build <list|upload|sign>: coordinator builds a move installs (signed, per platform)."""
    ask = dict(reason=a.reason, yes=a.yes, dry_run=a.dry_run)
    if a.action == "list":
        v = api("GET", "/api/v1/coordinator/builds")
        for b in v["builds"]:
            print(f"{b['version']:<10} {b['platform']:<14} {b['sha256'][:12]}  {'signed seq ' + str(b['seq']) if b.get('signature') else 'unsigned'}")
        print(f"signing: {'on' if v['signing'] else 'off (developer mode: a move bundles the running checkout)'}")
        return
    if not a.what:
        sys.exit(f"oarbank coordinator-build {a.action} <{'archive' if a.action == 'upload' else 'build sha256 prefix'}>")
    if a.action == "upload":
        r = http_request("POST", f"{URL}/api/v1/coordinator/builds", content=Path(a.what).read_bytes(),
                       headers={"x-oarbank-source": "cli", **auth_headers()}, timeout=600)
        if r.status_code >= 400:
            sys.exit(f"upload: {r.status_code} {r.text}")
        res = run_op("coordinator.builds.upload", None, {"sha256": r.json()["sha256"]}, **ask)
    else:
        from .. import signing
        v = api("GET", "/api/v1/coordinator/builds")
        hit = [b for b in v["builds"] if b["sha256"].startswith(a.what)]
        if len(hit) != 1:
            sys.exit(f"{a.what!r} names {len(hit)} coordinator builds")
        b = hit[0]
        seq = a.seq or 1 + max([x.get("seq") or 0 for x in v["builds"]] + [0])
        if not _confirm_build(a, [f"coordinator build {b['version']} for {b['platform']}, seq {seq}",
                                  f"  sha256 {b['sha256']} (the archive's, as the coordinator reports it)",
                                  "SIGNING THIS LETS A COORDINATOR MOVE INSTALL THIS BUILD AS THE FLEET'S COORDINATOR"],
                              b["sha256"], f"oarbank coordinator-build sign {b['sha256']}", "coordinator build"):
            return
        stmt = signing.coordinator_statement(b["sha256"], b["version"], b["platform"], seq)
        sig = signing.sign(stmt, Path(a.key) if a.key else signing.DEFAULT_KEY)
        res = run_op("coordinator.builds.sign", b["sha256"], {"statement": stmt, "signature": sig}, **{**ask, "yes": True})
    print(json.dumps(res, indent=1, default=str))


def cmd_vendor_metadata(a):
    """oarbank vendor-metadata upload <dir>: mirror the vendor's TUF metadata (root, N.root, timestamp, snapshot,
    targets) for agents, which verify agent builds against the vendor root compiled into them."""
    d = Path(a.dir)
    files = {p.name: p.read_text(encoding="utf-8") for p in sorted(d.glob("*.json"))}
    if not files:
        sys.exit(f"no .json metadata in {d}")
    res = run_op("vendor.metadata.upload", None, {"files": files}, a.reason, a.yes)
    print(json.dumps(res, indent=1, default=str))


def cmd_join_code(a):
    """oarbank join-code [revoke <id>]: a join code for new machines (node-enrollment.md): single use and approved at once
    by default; `--uses N` makes a multi-use code whose machines wait for approval unless `--approve`."""
    if a.action == "revoke":
        if not a.target:
            sys.exit("oarbank join-code revoke <id>")
        print(json.dumps(run_op("nodes.revoke_join_code", a.target, {}, a.reason, a.yes), indent=1, default=str))
        return
    params = {"label": a.label or "", "ttl_s": a.ttl, "uses": a.uses, "system": a.system, "containers": a.containers}
    if a.approve is not None:
        params["approve"] = a.approve
    res = run_op("nodes.join_code", None, params, a.reason, a.yes)
    r = (res or {}).get("result") or {}
    if r.get("code"):
        uses = "single use" if r["uses"] == 1 else f"up to {r['uses']} machines"
        then = "approved at once" if r["approve"] else "each waits for your approval"
        print(f"{r['code']}\n\n({uses}, {then}; expires in {a.ttl / 3600:.1f} h; id {r['id']})\n"
              f"On the machine: install the Oarbank node package, then `sudo oarbank-node join` and paste the code.")


def cmd_join_codes(a):
    """oarbank join-codes: outstanding join codes, their uses and the machines that used them."""
    for c in api("GET", f"/api/v1/join-codes?spent={'true' if a.all else 'false'}"):
        print(f"{c['id']}  {c['state']:<8} {c['uses']}/{c['max_uses']} uses  "
              f"{'auto-approve' if c['approve'] else 'needs approval'}  {c['label'] or '-'}  "
              f"expires {time.strftime('%Y-%m-%d %H:%M', time.localtime(c['expires_at']))}")
        for e in c["enrollments"]:
            print(f"    {e['enrollment_id']}  {e['status']:<8} {e['node_name'] or e['hostname']}  {e['peer_ip'] or ''}")


def cmd_alerts(a):
    """oarbank alerts <list|ack|snooze|resolve|precision>."""
    if a.action == "list":
        for x in api("GET", f"/api/v1/alerts?state={a.state}"):
            print(f"#{x['alert_id']:<5} {x['severity']} {x['state']:<9} {x['rule']:<28} {x['detail'][:90]}")
        return
    if a.action == "precision":
        r = api("GET", f"/api/v1/alerts/precision?days={a.days}")
        print(f"precision over {r['days']:g} days (P4/P5 rules need >= 50 %):")
        for s in r["rules"]:
            p = "-" if s["precision"] is None else f"{s['precision']:.0%}"
            print(f"  {s['rule']:<28} {s['severity']} fired {s['fired']:>3}  useful {s['useful']:>3}  noise {s['not_useful']:>3}  "
                  f"unrated {s['unrated']:>3}  precision {p:>5}{'' if s['meets_bar'] else '  BELOW THE BAR'}")
        return
    params = {}
    if a.useful or a.noise:
        params["useful"] = bool(a.useful)
    if a.action == "snooze":
        params["minutes"] = a.minutes
    print(json.dumps(run_op(f"alerts.{a.action}", a.id, params, a.reason, yes=True), indent=1, default=str))


def print_explain(d: dict, kind: str, ident) -> None:
    from ..contracts import operations as registry
    print(f"{kind} {ident}: {d['verdict']} - {d['headline']['text']} [{d['headline']['code']}]")
    for x in d.get("system_actions") or []:
        print(f"  {x}")
    for s in d.get("summary") or []:
        print(f"  {s['code']:<24} {', '.join(s.get('nodes') or [])} {json.dumps(s.get('detail') or {}) if s.get('detail') else ''}")
    for row in d.get("matrix") or []:
        bad = [r for r in row["results"] if r["outcome"] != "pass"]
        print(f"  {row['node']:<16} " + ("eligible" if not bad else
              "; ".join(f"{r['predicate']} ({r['observed']} vs {r['required']}) {r['code']}" for r in bad[:3])))
    for r in d.get("remedies") or []:
        print(f"  remedy: {r['label']}: {registry.command(r['op'], r.get('target'))}")


def cmd_explain(a):
    d = api("GET", f"/api/v1/explain/{a.kind}/{a.id}")
    if a.json:
        print(json.dumps(d, indent=1))
        return
    print_explain(d, a.kind, a.id)


def cmd_audit(a):
    if a.action == "verify":
        params = {}
        if a.against:          # an off-host copy of the digests (audit/digests.jsonl from another machine)
            params["digests"] = [json.loads(l) for l in Path(a.against).read_text(encoding="utf-8").splitlines() if l.strip()]
        r = run_op("audit.verify", "audit", params, yes=True)["result"]
        print(json.dumps(r, indent=1))
        sys.exit(0 if r["ok"] else 1)
    q = f"/api/v1/audit?limit={a.limit}" + (f"&op={a.op}" if a.op else "") + (f"&target={a.target}" if a.target else "")
    for r in reversed(api("GET", q)):
        print(f"{time.strftime('%m-%d %H:%M:%S', time.localtime(r['ts']))} #{r['event_id']:<6} {r['actor']:<22} "
              f"{r['source']:<4} {r['operation']:<30} {r['target_type']}:{r['target_id']:<14} {r['outcome']:<9} "
              f"{r['reason'] or ''}")


def cmd_fleet(a):
    d = api("GET", "/api/v1/fleet")
    for n in d["nodes"]:
        cap, tel, lim = n["cap"], n["tel"], n["limits"]
        caps = ",".join(f"{k}={v}" for k, v in lim.items() if k != "enforce") or "none"
        mods = ",".join(f"{m}:{st.get('state')}" for m, st in (n.get("mods") or {}).items()) or "-"
        g = (n.get("doctor") or {}).get("gpu_apis") or {}
        gpu = f"gpu {','.join(g.get('host') or []) or '-'} containers {','.join(g.get('containers') or []) or '-'}"
        # a container runtime that reports its own state (Windows: the agent's WSL containers session; macOS: its Colima
        # profile), and what it misses
        ct = (n.get("facts") or {}).get("containers") or {}
        runtime = f" runtime {ct['runtime']} {ct.get('state')}" if ct.get("runtime") else ""
        runtime += "".join(f" MISSING {m.get('what')}" for m in ct.get("missing") or [])
        print(f"{n['hostname']:<20} {n['node_id']:<11} {n['lifecycle']:<11} {n['desired_state']:<9} "
              f"{'online ' if n['online'] else 'OFFLINE'} jobs {n['live']}/{cap.get('cpu_slots', 0)} "
              f"(auto {cap.get('auto_cpu_slots')}, bind {cap.get('binding_limit')}) guard {tel.get('guard')} "
              f"protecting {','.join((tel.get('protection') or {}).get('active') or []) or '-'} "
              f"modules {mods} {gpu}{runtime} caps {caps}"
              + "".join(f" STOPPED {k} ({why})" for k, why in sorted((tel.get("services_held") or {}).items())))
        if n.get("why"):
            print(f"  {n['why']['line']}")
        for m in ct.get("missing") or []:
            print(f"  containers missing {m.get('what')}: {m.get('detail')}  -> {m.get('fix')}")
        if ct.get("detail"):
            print(f"  containers {ct.get('state')}: {ct['detail']}")
        if n.get("containers_line"):
            print(f"  {n['containers_line']}")
    for e in d["enrollments"]:
        print(f"PENDING enrollment {e['enrollment_id']} from {e['hostname']} ({e['peer_ip']})  -> oarbank node approve {e['enrollment_id']}")
        ident = e.get("identity") or {}
        if ident.get("node_id"):
            print(f"  re-enrolment of {ident['hostname']} ({ident['node_id']}): keeps its node id and settings"
                  + ("; its Tailscale device changed" if ident.get("ts_changed") else ""))
        for n in ident.get("lookalikes") or []:
            print(f"  WARNING looks like {n['hostname']} ({n['node_id']}) but cannot prove it: approving makes a NEW node "
                  f"without that node's settings; retire the old one with: oarbank op nodes.retire {n['node_id']}")
    for c in d["campaigns"]:
        j = c["jobs"]
        print(f"campaign {c['campaign_id']} {c['module']:<11} {c['name']:<30} {c['state']:<8} {j['d'] or 0}/{j['n']} done, "
              f"{j['l'] or 0} running")
    for al in d["alerts"]:
        print(f"ALERT {al['rule']}: {al['detail']}")


NODE_STATE_OPS = {"paused": "nodes.pause", "active": "nodes.resume", "draining": "nodes.drain"}
PROTECTION_MODES = ("fleet_first", "moderate", "strict_yield")


def _when(t) -> str:
    return time.strftime("%m-%d %H:%M", time.localtime(t)) if t else "-"


def node_show(target: str, as_json: bool = False):
    """A node as the console's node page shows it (detail.node, GET /api/v1/nodes/<node>): its state, modules, the doctor's
    failed checks, GPU APIs with their evidence, the container runtime and what it misses, module services, folder grants
    and per-capability sandbox enforcement."""
    d = api("GET", f"/api/v1/nodes/{target}")
    if as_json:
        print(json.dumps(d, indent=1, default=str))
        return
    n, g = d["node"], d["gpu"]
    print(f"{n['hostname']} {n['node_id']} {n['platform'] or '-'} {n['lifecycle']} {n['desired_state']} "
          f"{'online' if n['online'] else 'OFFLINE'} agent {n['agent_version'] or '-'}"
          + (f" QUARANTINED: {n['quarantine_reason']}" if n["quarantine_reason"] else ""))
    if n.get("agent_behind"):
        print(f"  update: {n['agent_behind']['text']}")
    if n.get("agent_package"):
        print(f"  agent: runs {n['agent_version'] or '?'} ({(n.get('agent_build') or '?')[:12]}); package: {n['agent_package']['text']}")
    if d.get("why"):
        print(f"  why: {d['why']['line']}")
    for m, st in d["modules"].items():
        print(f"  module {m}: {st['state']}" + (f" ({st['reason']})" if st["reason"] else ""))
    doc = d["doctor"]
    if doc is None:
        print("  doctor: not reported yet")
    else:
        print(f"  doctor {_when(doc['at'])}, release {doc['release_id'] or '-'}: capabilities {', '.join(doc['capabilities']) or 'none'}")
        for m in doc["modules"]:
            print(f"    {m['module']}: {m['health'] or '?'}, {m['checks']} checks"
                  + "".join(f"\n      failed {c['name']}" + (f": {c['detail']}" if c["detail"] else "") for c in m["failed"]))
    if not g["reported"]:
        print("  gpu apis: not reported yet")
    else:
        print(f"  gpu apis: host {', '.join(g['host']) or '-'}; containers {', '.join(g['containers']) or '-'}"
              + (f" ({g['mechanism']})" if g["mechanism"] else ""))
        for api_, ev in sorted(g["evidence"].items()):
            print(f"    {api_}: {ev}")
    ct = d["containers"]
    if ct and ct.get("runtime"):
        print(f"  containers: {ct['runtime']} {ct.get('state')}" + (f" · {', '.join(ct['platforms'])}" if ct.get("platforms") else "")
              + (f"; {ct['detail']}" if ct.get("detail") else ""))
    elif ct and ct.get("state") == "absent":
        print(f"  containers: none ({ct.get('detail') or 'no container runtime'})")
    for m in (ct or {}).get("missing") or []:
        print(f"    missing {m.get('what')}: {m.get('detail')}" + (f"; fix: {m['fix']}" if m.get("fix") else ""))
    if d.get("containers_line"):
        print(f"  container runtime: {d['containers_line']}")
    for g in d.get("macos_guests") or []:
        print(f"  macOS guest image {g['name']}: {g['text']}")
    if not d["services"]:
        print("  services: none reported")
    for sv in d["services"]:
        print(f"  service {sv['module']}/{sv['service']}: {sv['state']}, {sv['health'] or 'health unknown'}"
              + (f", stopped: {sv['stopped_reason']}" if sv["stopped_reason"] else "")
              + (f" ({sv['gpu_api_missing']})" if sv["gpu_api_missing"] else "")
              + (f", {sv['users']} jobs using it" if sv["users"] else "") + (f", error: {sv['error']}" if sv["error"] else ""))
    for f in d["folders"]:
        print(f"  folder {f['id']}: {f['access'] or '?'} {f['path'] or '(no longer mapped)'}, {f['status']}"
              + (f" (statement {f['statement_seq']}, {'signed' if f['signed'] else 'unsigned'})" if f["statement_seq"] else ""))
    t = d.get("tools") or {}
    if not t.get("reported"):
        print(f"  host tools: not reported: {t.get('unreported_why') or 'not yet'}")
    for tid, insts in sorted((t.get("tools") or {}).items()):
        for i in insts:
            print(f"  tool {tid}: {i.get('version') or '?'} {i.get('arch') or ''} at {i.get('path')}, {i.get('status')} [{i.get('source')}]")
    for mod, rows in sorted((t.get("modules") or {}).items()):
        for r in rows:
            got = r["detail"] if r["status"] != "ok" else f"{(r['installation'] or {}).get('version')} at {(r['installation'] or {}).get('path')}"
            print(f"  {mod} needs {r['need']}: {r['status']} ({got})"
                  + "".join(f"\n    {f['label']}: {f['command']}" for f in r.get("fixes") or [] if f.get("command")))
    _print_storage(d.get("storage") or {})
    sb = d["sandbox"]
    print(f"  sandbox: {sb['backend'] or 'no backend: no module work'}")
    for c in sb["capabilities"]:
        who = f", keeps out {', '.join(c['blocks'])}" if c["blocks"] else \
            f", needed by {', '.join(c['needed_by'])}" if c["needed_by"] else ""
        print(f"    {c['capability']}: {c['state']}{who}")
    st = d.get("settings") or {}
    if st:
        print(f"  settings: {st['applied']['text']}; groups {', '.join(st.get('groups') or []) or 'none'}")
        labs = st.get("labels") or {}
        if labs.get("all"):
            print(f"  labels: {', '.join(labs['owner']) or '-'}" + (f" (from facts: {', '.join(labs['facts'])})" if labs.get("facts") else ""))
        for g in st.get("memberships") or []:
            print(f"    in {g['name']} because {', '.join(g['why']) or 'it matches'}")
        for x in st["settings"]:
            if (x.get("source") or {}).get("scope") in ("node", "group") or x.get("errors"):
                print(f"    {x['key']} ({x['label']}): {x['value_text']} · {x['badge']}"
                      + (f"  reset: oarbank settings reset {x['key']} --node {n['hostname']}" if x["source"]["scope"] == "node" else "")
                      + "".join(f"\n      error: {e}" for e in x.get("errors") or []))
        print(f"    everything else inherited: oarbank settings get --node {n['hostname']}")


def _print_storage(s: dict) -> None:
    """What modules keep on the node and when what is leaving goes (modcleanup.node_doc)."""
    if not s.get("reported"):
        print("  module data: not reported yet")
        return
    days = s.get("retention_days")
    print(f"  module data (reported {_when(s.get('at'))}; a turned-off module's stays {days:g} days):" if days is not None
          else f"  module data (reported {_when(s.get('at'))}):")
    for m in s["modules"]:
        when = (f", deleted {'now' if (m.get('delete_at') or 0) <= time.time() else _when(m['delete_at'])} ({m['why']})"
                if m.get("leaving") and m.get("delete_at") is not None else "")
        print(f"    {m['module']}: {m['total_text']} (data {m['data_text']}, datasets {m['cache_text']} in {m.get('datasets') or 0}, "
              f"images {m['images_text']}){when}")
    c = s.get("cache") or {}
    print(f"  dataset cache: {c.get('text')}, {c.get('datasets') or 0} datasets" + (" OVER THE CAP: what is left is in use"
                                                                                       if c.get("over_cap") else ""))
    if s.get("unremoved_images"):
        print(f"  images of deleted modules waiting for the container runtime: {s['unremoved_images']}")
    if s.get("purges"):
        print(f"  purges waiting for the node: {', '.join(s['purges'])}")


def admission_params(a) -> dict:
    """`oarbank node approve|approve-code` options: what the node starts as (docs/design/node-enrollment.md,
    "Admission"). `--set key=value` is a node setting (`<module>:key=value` for a module's), its value read as
    `oarbank settings set` reads one."""
    out = {}
    if a.state:
        out["state"] = a.state
    mods = {**{m: False for m in a.module_off or []}, **{m: True for m in a.module_on or []}}
    clash = set(a.module_off or []) & set(a.module_on or [])
    if clash:
        sys.exit(f"--module-off and --module-on both name {', '.join(sorted(clash))}")
    if mods:
        out["modules"] = mods
    sets = []
    for x in a.set or []:
        key, eq, raw = x.partition("=")
        if not eq or not key.strip():
            sys.exit(f"--set {x!r}: key=value (a module's own setting: <module>:key=value)")
        mod, colon, name = key.strip().partition(":")
        mod, name = (mod, name) if colon else ("", mod)
        sets.append({"key": name, "value": _setting_value(name, raw), **({"module": mod} if mod else {})})
    if sets:
        out["settings"] = sets
    for k in ("labels", "groups"):
        v = [y.strip() for x in getattr(a, k) or [] for y in x.split(",") if y.strip()]
        if v:
            out[k] = v
    if a.adopt_settings_from:
        out["adopt_settings_from"] = a.adopt_settings_from
    return out


def _approval_flags_outside_approval(a) -> None:
    """The approval options (`--state`, `--module-on|off`, `--set`, `--labels`, `--groups`, `--adopt-settings-from`) only
    mean something when a node is approved: with another action each is either applied by it (`state` takes `--state`
    for its value and `--module-on|off` as module switches on the node) or refused, naming the command that does it;
    none is ever dropped without a word."""
    if a.action in ("approve", "approve-code"):
        return
    n = a.target
    if a.state:
        if a.action != "state":
            sys.exit(f"--state is for approving a node (it names the state the node starts in). For a node that is already "
                     f"approved: oarbank node state {n} {a.state}")
        if a.value is not None and a.value != a.state:
            sys.exit(f"oarbank node state {n}: the state is given twice ({a.value} and --state {a.state})")
        a.value = a.state
    if (a.module_on or a.module_off) and a.action != "state":
        m = (a.module_on or a.module_off)[0]
        sys.exit(f"--module-on and --module-off are for approving a node, or for oarbank node state. For a node that is "
                 f"already approved, the module's switch is a setting: oarbank settings set enabled "
                 f"{'true' if a.module_on else 'false'} --module {m} --node {n}")
    if a.set:
        sys.exit(f"--set is for approving a node. For one that is already approved: oarbank settings set <key> <value> --node {n} "
                 f"(a module's own key: --module <module>)")
    if a.labels:
        sys.exit(f"--labels is for approving a node. For one that is already approved: oarbank node label {n} <label>[,<label>...]")
    if a.groups:
        sys.exit("--groups is for approving a node. For one that is already approved: oarbank groups update <group> --member "
                 f"{n}")
    if a.adopt_settings_from:
        sys.exit("--adopt-settings-from is for approving a node: it carries an old node's settings over to the new one")


def _node_modules_on_off(a) -> None:
    """`oarbank node state <node> <state> --module-on|--module-off <module>`: the module's `enabled` on the node, as
    `oarbank settings set enabled <true|false> --module <module> --node <node>` sets it."""
    mods = {**{m: False for m in a.module_off or []}, **{m: True for m in a.module_on or []}}
    changes = [{"key": "enabled", "module": m, "value": v, "scope": "node", "scope_id": a.target} for m, v in sorted(mods.items())]
    res = run_op("settings.apply", a.target, {"changes": changes}, a.reason, a.yes, a.confirm, preview=True)
    print(((res or {}).get("result") or {}).get("message") or json.dumps((res or {}).get("result"), indent=1, default=str))


def cmd_node(a):
    if a.action == "show":
        return node_show(a.target, a.json)
    _approval_flags_outside_approval(a)
    clash = set(a.module_off or []) & set(a.module_on or [])
    if clash:
        sys.exit(f"--module-off and --module-on both name {', '.join(sorted(clash))}")
    if a.action == "confirm-identity":
        res = run_op("nodes.confirm_identity", a.target, {}, yes=True)
    elif a.action == "sign":
        from .. import signing
        from . import nodesign
        try:                                     # checked, summarised and confirmed on the owner's side (cli/nodesign.py)
            res = nodesign.sign_node(a.target, Path(a.key) if a.key else signing.DEFAULT_KEY, api=api, run_op=run_op,
                                     show=a.show, yes=a.yes, expect_sha256=a.expect_sha256, reason=a.reason)
        except nodesign.SignRefused as e:
            sys.exit(f"oarbank node sign {a.target}: {e}")
        if res is None:
            return
    elif a.action == "approve":
        res = run_op("nodes.admit", a.target, admission_params(a), a.reason, a.yes, a.confirm)
    elif a.action == "approve-code":
        res = run_op("nodes.admit_code", None, {"user_code": a.target, **admission_params(a)}, a.reason, a.yes, a.confirm)
    elif a.action == "reject":
        res = run_op("nodes.reject_enrollment", a.target, reason=a.reason, yes=a.yes)
    elif a.action == "mode":
        if a.value not in PROTECTION_MODES:
            sys.exit(f"oarbank node mode <node> {'|'.join(PROTECTION_MODES)}")
        res = run_op("nodes.set_mode", a.target, {"mode": a.value}, a.reason, a.yes)
    elif a.action == "label":
        labels = [x.strip() for x in (a.value or "").split(",") if x.strip()]
        if not labels:
            sys.exit("oarbank node label <node> <label>[,<label>...] [--remove]")
        res = run_op("nodes.label", a.target, {"remove" if a.remove else "add": labels}, a.reason, a.yes, preview=True)
        r = (res or {}).get("result") or {}
        for nid, labs in (r.get("labels") or {}).items():
            print(f"{nid}: labels {', '.join(labs) or 'none'}")
        for x in (r.get("joins") or []) + (r.get("leaves") or []):
            print(f"  {x}")
        print(r.get("message") or "")
        return
    elif a.action == "state":
        if a.value not in NODE_STATE_OPS:
            sys.exit(f"oarbank node state <node> {'|'.join(NODE_STATE_OPS)}")
        res = run_op(NODE_STATE_OPS[a.value], a.target, reason=a.reason, yes=a.yes)
        if a.module_on or a.module_off:
            print(json.dumps((res or {}).get("result"), indent=1, default=str))
            return _node_modules_on_off(a)
    print(json.dumps((res or {}).get("result"), indent=1, default=str))


def _setting_value(key: str, raw: str, schema: dict | None = None):
    """A value from the command line: JSON when it parses (true, 2, 1.5, null, ["a"]), a list from commas for a list
    setting, else the text; the text itself for a text setting (`schema`: a module's own key's, from the coordinator)."""
    from ..coordinator.settings import REGISTRY
    d = REGISTRY.get(key)
    sch = d.schema if d is not None else (schema or {})
    types = sch.get("type") if isinstance(sch.get("type"), list) else [sch.get("type")]
    try:
        v = json.loads(raw)
    except json.JSONDecodeError:
        v = raw
    if "string" in types and not isinstance(v, str) and v is not None:
        v = raw
    if "array" in types and isinstance(v, str):
        v = [x.strip() for x in v.split(",") if x.strip()]
    return v


def _scope(a) -> tuple[str, str]:
    if sum(bool(x) for x in (a.node, a.group, getattr(a, "campaign", None))) > 1:
        sys.exit("give one of --node, --group or --campaign")
    if getattr(a, "campaign", None):
        return "campaign", a.campaign
    return ("node", a.node) if a.node else ("group", a.group) if a.group else ("fleet", "")


def print_explain_setting(x: dict) -> None:
    where = f" on {x['node']['hostname']}" if x.get("node") else " (fleet)"
    print(f"{x['label']} ({x['key']}{' [' + x['module'] + ']' if x.get('module') else ''}){where}: {x['value_text']} · {x['badge']}")
    print(f"  {x['help']}")
    if x.get("locked_by"):
        print(f"  locked by {x['locked_by']['name']}")
    for c in x["chain"]:
        role = {"winner": "<- in effect", "shadowed": "(overridden below)", "ignored": "(ignored: locked above)",
                "merged": f"(also applies: {x['merge']})", "looser": "(not applied: looser)"}.get(c.get("role") or "", "")
        when = f"  rev {c['rev']} by {c['by']} at {_when(c['at'])}" + (f" \"{c['comment']}\"" if c.get("comment") else "") if c.get("rev") else ""
        print(f"  {c['name']:<26} {c['value_text']:<22}{' (' + c['reason'] + ')' if c.get('reason') else ''} {role}{when}")
    for e in x.get("errors") or []:
        print(f"  error: {e}")
    if x.get("applied"):
        print(f"  {x['applied']['text']}")


def cmd_settings(a):
    """oarbank settings get|set|reset|overrides|explain|schema|set-secret|clear-secret (docs/design/settings.md)."""
    q = lambda **kw: "&".join(f"{k}={v}" for k, v in kw.items() if v)
    if a.action == "schema":
        d = api("GET", "/api/v1/settings/schema")
        if a.json:
            print(json.dumps(d, indent=1))
            return
        for s in d["settings"]:
            dflt = s["computed_default"] or json.dumps(s["default"])
            print(f"{s['key']:<22} {s['label']:<42} scopes {','.join(s['scopes']):<17} {s['merge']:<7} {s['danger']}  default {dflt}"
                  + (f"  (written by {s['writer']})" if s["writer"] else ""))
        return
    if a.action == "shadowed":
        d = api("GET", "/api/v1/settings/shadowed")
        if a.json:
            print(json.dumps(d, indent=1, default=str))
            return
        if not d["rows"]:
            print("no shadowed values: every value set changes something")
            return
        for x in d["rows"]:
            where = "fleet" if x["scope"] == "fleet" else f"{x['scope']} {x['name']}"
            key = (f"[{x['module']}] " if x["module"] and not x["key"].startswith("module.") else "") + x["key"]
            flag = {"group": f"--group {x['scope_id']}", "node": f"--node {x['name']}"}.get(x["scope"], "")
            print(f"  {where:<22} {key:<28} {x['value_text']:<14} {x['why']}\n"
                  f"      reset: oarbank settings reset {x['key']} {flag}{' --module ' + x['module'] if x['module'] else ''}".rstrip())
        if a.yes and d["reset_all"]:
            res = run_op("settings.apply", "shadowed", {"changes": d["reset_all"], "comment": "reset shadowed values"},
                         a.reason, a.yes, a.confirm, dry_run=a.dry_run, preview=True)
            print(((res or {}).get("result") or {}).get("message") or "")
        else:
            print(f"{d['total']} value(s): {d['counts']['locked']} under a lock, {d['counts']['same']} the same as inherited, "
                  f"{d['counts']['no_effect']} with no effect (oarbank settings shadowed --yes resets them all)")
        return
    if a.action == "export":
        from urllib.parse import urlencode
        r = http_request("GET", URL + "/api/v1/settings/export?" + urlencode({"scope": a.scope or "fleet",
                                                                              **({"module": a.module} if a.module else {})}),
                         headers=auth_headers(), timeout=600)
        if r.status_code >= 400:
            sys.exit(f"export: {r.status_code} {r.text}")
        if a.out:
            Path(a.out).write_text(r.text, encoding="utf-8")
            print(f"wrote {a.out}")
        else:
            sys.stdout.write(r.text)
        return
    if a.action == "import":
        if not a.key:
            sys.exit("oarbank settings import <file> [--dry-run]  (a file oarbank settings export wrote; - reads stdin)")
        text = sys.stdin.read() if a.key == "-" else Path(a.key).read_text(encoding="utf-8")
        params = {"text": text, **({"comment": a.comment} if a.comment else {})}
        if a.dry_run:                                     # exit 0 when the file matches this fleet, 2 when it differs
            op = "settings.import"                        # the operation's preview, through its own route
            r = http_request("POST", f"{URL}/api/v1/ops/{op}", json={"target": "import", "params": params,
                             "dry_run": True}, headers={"x-oarbank-source": "cli", **auth_headers()}, timeout=600)
            body = r.json() if r.text else {}
            if r.status_code >= 400:
                sys.exit("settings.import refused:\n" + "\n".join(f"  {e.get('key') or ''}: {e.get('message')}"
                                                                    for e in body.get("errors") or []) if body.get("errors")
                         else f"settings.import: {r.status_code} {body}")
            from ..contracts import impact
            imp = body["plan"]["impact"]
            print(f"settings.import ({body['plan'].get('tier')}):")
            for line in impact.lines(imp):
                print(line)
            sys.exit(0 if imp.get("empty") else 2)
        res = run_op("settings.import", "import", params, a.reason, a.yes, a.confirm, preview=True)
        r = (res or {}).get("result") or {}
        print(r.get("message") or json.dumps(r, indent=1, default=str))
        return
    if a.action == "drift":
        d = api("GET", "/api/v1/settings/drift")
        if a.json:
            print(json.dumps(d, indent=1, default=str))
            return
        print(d["summary"])
        for x in d["nodes"]:
            lag = f" for {int(x['lag_s'])} s" if x.get("lag_s") else ""
            print(f"  {x['hostname']:<20} sent rev {x['settings_rev']:<5} applied {x['applied_rev'] if x['applied_rev'] is not None else '-':<5} "
                  f"{x['text']}{lag}")
            for g in x["managed"]:
                print(f"      managed on this machine: {g['key']} {g['value_text']} ({'applies' if g['binds'] else 'looser: not applied'})")
        return
    if a.action in ("set-secret", "clear-secret"):
        if not a.key:
            sys.exit(f"oarbank settings {a.action} <name>  (ntfy_token)")
        if a.action == "clear-secret":
            print(json.dumps(run_op("settings.secrets.clear", a.key, {}, a.reason, a.yes)["result"], default=str))
            return
        if sys.stdin.isatty():
            import getpass
            value = getpass.getpass(f"{a.key}: ")
            if getpass.getpass("again: ") != value:
                sys.exit("the two entries differ; nothing was set")
        else:
            value = sys.stdin.read()
            value = value[:-1] if value.endswith("\n") else value
        res = run_op("settings.secrets.set", a.key, {}, a.reason, True, secret=value)["result"]
        print(f"{a.key} set: fingerprint {res['fingerprint']}")
        return
    if a.action in ("explain", "overrides", "set", "reset", "promote") and not a.key:
        sys.exit(f"oarbank settings {a.action} <key>")
    if a.action == "get" and not a.key:
        d = api("GET", "/api/v1/settings/effective?" + q(node=a.node or "", module=a.module or "", campaign=a.campaign or ""))
        if a.json:
            print(json.dumps(d, indent=1, default=str))
            return
        if d.get("campaign"):
            c = d["campaign"]
            print(f"campaign {c['campaign_id']} ({c['module']}, {c['state']}"
                  + ("" if c["active"] else ": its overrides apply only while it runs") + ")"
                  + (f" on {d['node']['hostname']}" if d.get("node") else ""))
            for x in d["settings"]:
                print(f"  {x['key']:<26} {x['label']:<42} {x['value_text']:<16} {x['badge']}"
                      + ("  (set by the campaign)" if x["set_by_campaign"] else "")
                      + (f"  [tighten only: {x['tighten']} is stricter]" if x.get("tighten") else ""))
            return
        if d.get("node"):
            print(f"{d['node']['hostname']}: {d['applied']['text']}; groups {', '.join(d.get('groups') or []) or 'none'}")
        w = max([22, *(len(x["key"]) for x in d["settings"])])
        for x in d["settings"]:
            print(f"  {x['key']:<{w}} {x['label']:<42} {x['value_text']:<16} {x['badge']}"
                  + (f"  [{x['applied']['text']}]" if x.get("applied") and x["applied"]["state"] == "rejected" else "")
                  + "".join(f"\n      error: {e}" for e in x.get("errors") or []))
        return
    if a.action in ("explain", "get"):                    # one key: its value and the whole chain behind it
        d = api("GET", "/api/v1/settings/explain?" + q(key=a.key, node=a.node or "", module=a.module or "",
                                                       campaign=a.campaign or ""))
        return print(json.dumps(d, indent=1, default=str)) if a.json else print_explain_setting(d)
    if a.action == "overrides":
        d = api("GET", "/api/v1/settings/overrides?" + q(key=a.key, module=a.module or ""))
        if a.json:
            print(json.dumps(d, indent=1, default=str))
            return
        print(f"{d['label']} ({d['key']}): fleet {d['fleet']['value_text']} · {d['fleet']['source']}")
        for v in d["values"]:
            print(f"  {v['scope']:<6} {v['name'] or v['id']:<24} {v['value_text']}{' (locked)' if v['enforced'] else ''}"
                  f"  rev {v['rev']} by {v['by']}")
        if not d["values"]:
            print("  no group or node sets it")
        return
    if a.action == "promote":
        if not a.group:
            sys.exit("oarbank settings promote <key> --group G [--to fleet|<group>]: moves the group's value up")
        params = {"key": a.key, "group": a.group, "to": a.to or "fleet", **({"module": a.module} if a.module else {}),
                  **({"comment": a.comment} if a.comment else {})}
        res = run_op("settings.promote", a.key, params, a.reason, a.yes, a.confirm, dry_run=a.dry_run, preview=True)
        r = (res or {}).get("result") or {}
        print(r.get("message") or json.dumps(r, indent=1, default=str))
        return
    if a.action == "set" and a.value is None:
        sys.exit("oarbank settings set <key> <value> [--node N | --group G | --nodes A,B | --label L]")
    base = {"key": a.key, **({"module": a.module} if a.module else {})}
    if a.action == "set":
        schema = None
        mod = a.module
        if a.campaign and not mod:                        # a campaign's module names its own keys
            mod = (api("GET", f"/api/v1/campaigns/{a.campaign}") or {}).get("module")
        if mod:                                           # a module's own key: its type comes from the coordinator
            from ..coordinator.settings import REGISTRY
            if REGISTRY.get(a.key) is None:
                full = a.key if a.key.startswith("module.") else f"module.{mod}.{a.key}"
                schema = next((s["schema"] for s in api("GET", "/api/v1/settings/schema")["settings"] if s["key"] == full), None)
        base["value"] = _setting_value(a.key, a.value, schema)
    else:
        base["reset"] = True
    if a.nodes or a.label:                                # bulk: the same change on every selected node
        if a.node or a.group or a.enforce or a.campaign:
            sys.exit("--nodes and --label set each node's own value: not with --node, --group or --enforce")
        q = lambda **kw: "&".join(f"{k}={v}" for k, v in kw.items() if v)
        picked = [x.strip() for x in (a.nodes or "").split(",") if x.strip()]
        if a.label:
            eff = api("GET", "/api/v1/groups")["labels"]
            picked += [h for h, labs in sorted(eff.items()) if a.label.lower() in labs["all"]]
            if not picked:
                sys.exit(f"no node carries the label {a.label!r}")
        changes = [{**base, "scope": "node", "scope_id": h} for h in dict.fromkeys(picked)]
        target = f"{len(changes)} nodes"
    else:
        scope, sid = _scope(a)
        changes = [{**base, "scope": scope, "scope_id": sid, **({"enforce": True} if a.enforce else {})}]
        target = sid or scope
    params = {"changes": changes, **({"comment": a.comment} if a.comment else {})}
    res = run_op("settings.apply", target, params, a.reason, a.yes, a.confirm, dry_run=a.dry_run, preview=True)
    r = (res or {}).get("result") or {}
    print(r.get("message") or json.dumps(r, indent=1, default=str))


def _group_params(a) -> dict:
    """A group's fields from the command line: selector terms from flags (or --selector JSON), members, name and
    description; only what was given (an update keeps the rest)."""
    out = {}
    sel = json.loads(a.selector) if a.selector else {}
    for k, v in (("os", a.os), ("arch", a.arch), ("labels", a.label), ("hostname", a.hostname), ("ram_gb_min", a.ram_min),
                 ("ram_gb_max", a.ram_max), ("cores_min", a.cores_min)):
        if v not in (None, []):
            sel[k] = v[0] if isinstance(v, list) and len(v) == 1 and k in ("os", "arch", "hostname") else v
    if a.battery is not None:
        sel["battery"] = a.battery
    if sel or a.selector or a.no_selector:
        out["selector"] = {} if a.no_selector else sel
    if a.member is not None or a.no_members:
        out["members"] = [] if a.no_members else [m for x in a.member for m in x.split(",") if m.strip()]
    if a.name:
        out["name"] = a.name
    if a.description is not None:
        out["description"] = a.description
    return out


def cmd_groups(a):
    """oarbank groups list|show|create|update|rank|delete (docs/design/settings.md, "Groups and labels")."""
    if a.action in ("list", "show") and not (a.action == "show" and not a.group):
        d = api("GET", "/api/v1/groups" + (f"/{a.group}" if a.action == "show" else ""))
        if a.json:
            print(json.dumps(d, indent=1, default=str))
            return
        for g in ([d["group"]] if a.action == "show" else d["groups"]):
            kind = "built in" if g["builtin"] else f"rank {g['rank']}"
            print(f"{g['name']} ({g['id']}, {kind}): {g['rule']}" + (f"  — {g['description']}" if g.get("description") else ""))
            print(f"  members ({len(g['members_list'])}): " + (", ".join(m["hostname"] for m in g["members_list"]) or "none"))
            if a.action == "show":
                for m in g["members_list"]:
                    print(f"    {m['hostname']}: {', '.join(m['why'])}")
            for v in g["builtin_values"]:
                print(f"  sets {v['key']} = {v['value_text']} ({v['reason']})")
            for v in g["values"]:
                print(f"  sets {v['key']}{' [' + v['module'] + ']' if v['module'] else ''} = {v['value_text']}"
                      + (" (locked)" if v["enforced"] else "") + f"  rev {v['rev']} by {v['by']}")
        if a.action == "list":
            print("labels:")
            for host, labs in sorted(d["labels"].items()):
                print(f"  {host}: {', '.join(labs['owner']) or '-'}" + (f"  (from facts: {', '.join(labs['facts'])})" if labs["facts"] else ""))
        return
    if not a.group:
        sys.exit(f"oarbank groups {a.action} <group>")
    if a.action == "create":
        res = run_op("groups.create", a.group, _group_params(a), a.reason, a.yes, preview=True)
    elif a.action == "update":
        params = _group_params(a)
        if not params:
            sys.exit("oarbank groups update <group> with what to change: --name, --os, --label, --member, --selector, ...")
        res = run_op("groups.update", a.group, params, a.reason, a.yes)
    elif a.action == "rank":
        if a.move not in ("up", "down", "top", "bottom"):
            sys.exit("oarbank groups rank <group> up|down|top|bottom")
        res = run_op("groups.rank", a.group, {"move": a.move}, a.reason, a.yes)
    else:
        res = run_op("groups.delete", a.group, {}, a.reason, a.yes, a.confirm)
    r = (res or {}).get("result") or {}
    for x in (r.get("joins") or []) + (r.get("leaves") or []):
        print(f"  {x}")
    print(r.get("message") or json.dumps(r, indent=1, default=str))


def _site_params(a) -> dict:
    p = {}
    for k, v in (("uplink_mbps", a.mbps), ("max_transfers", a.transfers), ("max_heavy_jobs", a.heavy_jobs),
                 ("description", a.description), ("name", a.name if a.action == "update" else None)):
        if v is not None:
            p[k] = None if (k == "uplink_mbps" and v == 0) else v
    return p


def _print_site(s: dict, full: bool = False) -> None:
    rate = f"{s['uplink_mbps']:g} Mbit/s ({s['lease_mbps']:g} each)" if s.get("uplink_mbps") else "no rate limit"
    print(f"{s['name']} ({s['site_id']}): {', '.join(s['members']) or 'no members'}")
    print(f"  budget: {s['max_transfers']} transfer(s), {s['max_heavy_jobs']} network-heavy job(s) at once, {rate}")
    print(f"  now: {s['state']}" + ("" if s["hold"] else f" ({s['transfers']} transfer(s), {s['heavy_jobs']} network-heavy job(s) running)"))
    for d, h in sorted((s.get("hint") or {}).items()):
        print(f"  measured {d}: large transfers here reached {h['mbps']:g} Mbit/s ({h['n']})")
    if full:
        for m in s.get("member_rows") or []:
            ph = ", ".join(f"{p['key']} {'on' if p.get('on') else ('unreadable' if p.get('readable') is False else 'off')}"
                           for p in m["phases"]) or "no uplink phase"
            up = m.get("uplink") or {}
            print(f"    {m['hostname']}: {ph}; " + (f"{len(up.get('active') or [])} transfer(s)" + (f", held: {up['held']}" if up.get("held") else "")
                                                   if m.get("reports_uplink") else "its agent does not report transfers"))
        for x in s.get("leases") or []:
            print(f"    lease {x['lease_id']}: {x['node']} {x['kind']} {x['dir']}" + (f" at {x['mbps']:g} Mbit/s" if x["mbps"] else ""))


def cmd_sites(a):
    """oarbank sites list|show|create|update|add|remove|delete|suggest|accept|dismiss (docs/design/sites.md)."""
    if a.action in ("list", "suggest") or (a.action == "show" and not a.site):
        d = api("GET", "/api/v1/sites")
        if a.json:
            print(json.dumps(d if a.action == "list" else d["suggestions"], indent=1, default=str))
            return
        if a.action == "list":
            for s in d["sites"]:
                _print_site(s)
            if not d["sites"]:
                print("no sites (oarbank sites suggest, oarbank sites create <name> --node N ...)")
            if d["unplaced"]:
                print("at no site: " + ", ".join(d["unplaced"]))
        for g in d["suggestions"] if a.action == "suggest" or d["suggestions"] else []:
            nodes = ", ".join(x["hostname"] + (f" (at {x['site']})" if x["site"] else "") for x in g["nodes"])
            print(f"suggestion {g['key']}: {g['text']}: {nodes}")
        if a.action == "suggest" and not d["suggestions"]:
            print("nothing to suggest")
        return
    if a.action == "show":
        d = api("GET", f"/api/v1/sites/{a.site}")
        print(json.dumps(d, indent=1, default=str)) if a.json else _print_site(d, full=True)
        return
    if not a.site:
        sys.exit(f"oarbank sites {a.action} needs {'a suggestion key' if a.action in ('accept', 'dismiss') else 'a site or node'}")
    nodes = [x for n in (a.node or []) + list(a.nodes or []) for x in n.split(",") if x]
    if a.action == "create":
        res = run_op("sites.create", a.site, {**_site_params(a), "nodes": nodes}, a.reason, a.yes, preview=True)
    elif a.action == "update":
        params = _site_params(a)
        if not params:
            sys.exit("oarbank sites update <site> with what to change: --name, --mbps, --transfers, --heavy-jobs, --description")
        res = run_op("sites.update", a.site, params, a.reason, a.yes, preview=True)
    elif a.action == "add":
        if not nodes:
            sys.exit("oarbank sites add <site> <node> [<node> ...]")
        res = run_op("sites.assign", a.site, {"nodes": nodes}, a.reason, a.yes, preview=True)
    elif a.action == "remove":
        res = run_op("sites.unassign", None, {"nodes": [a.site, *nodes]}, a.reason, a.yes, preview=True)
    elif a.action == "delete":
        res = run_op("sites.delete", a.site, {}, a.reason, a.yes, a.confirm)
    elif a.action == "dismiss":
        res = run_op("sites.dismiss", a.site, {}, a.reason, a.yes)
    else:                                                  # accept
        sug = next((g for g in api("GET", "/api/v1/sites")["suggestions"] if g["key"] == a.site), None)
        if sug is None:
            sys.exit(f"no suggestion {a.site} (oarbank sites suggest)")
        ids = [x["node_id"] for x in sug["nodes"]]
        if a.to_site or len(sug["sites"]) == 1 and not a.name:
            res = run_op("sites.assign", a.to_site or sug["sites"][0], {"nodes": ids, "suggestion": sug["key"]}, a.reason,
                         a.yes, preview=True)
        else:
            if not a.name:
                sys.exit("oarbank sites accept <suggestion> --name <name> (a new site) or --site <site> (an existing one)")
            res = run_op("sites.create", a.name, {**_site_params(a), "nodes": ids, "suggestion": sug["key"]}, a.reason,
                         a.yes, preview=True)
    r = (res or {}).get("result") or {}
    print(r.get("message") or json.dumps(r, indent=1, default=str))


def print_job(d: dict) -> None:
    """`oarbank job show`: the job page's facts (detail.job and its explain document, GET /api/v1/jobs/<id>)."""
    j = d["job"]
    print(f"job {j['job_id']} ({j['kind']}) {j['state']}  {j['module']}" + (f"/{j['stage']}" if j["stage"] else "")
          + (f"  campaign {j['campaign_id']}" if j["campaign_id"] else "")
          + (f"  dataset {j['dataset_id']}" if j["dataset_id"] else "")
          + f"  priority {j['priority'] or 0}  generation {j['generation']}  failures {j['exec_failures']}  "
            f"expirations {j['expirations']}" + (f"  target {j['target_node']}" if j["target_node"] else ""))
    f = d.get("failure")
    if f:
        print(("failure: " if j["state"] in ("failed", "quarantined") else "last failure: ") + (f.get("code") or f.get("reason") or "?")
              + (f" (fault {f['fault']})" if f.get("fault") else "")
              + (" - not retried: its runner declared it can never succeed" if f.get("final") else "")
              + (f"\n  {f['detail']}" if f.get("detail") else ""))
    print("attempts:" + ("" if d["attempts"] else " none yet"))
    for x in d["attempts"]:
        r = x["resume"]
        print(f"  #{x['attempt_id']:<6} {x['hostname'] or x['node_id']:<20} {x['state']:<9} {x['end_reason'] or x['phase'] or '':<16} "
              f"cpu {x['cpu_s'] or 0:.0f} s  granted {_when(x['granted_at'])}  ended {_when(x['ended_at'])}"
              + (f"  resumed from #{r['from_attempt']}'s checkpoint (written on {r['node_id']})" if r else ""))
    c = d["checkpoint"]
    if c:
        print(f"checkpoint: attempt {c['attempt_id']} on {c['node_id']}, {c['files']} files, {c['size'] / 1048576:.1f} MB, "
              f"digest {c['digest'][:12]}, {_when(c['at'])}: the next attempt resumes from it on any node")
    for x in d["results"]:
        print(f"result {x['result_id']}: attempt {x['attempt_id']} value {x['value']} "
              + ("canonical" if x["canonical"] else "accepted" if x["accepted"] else f"rejected ({x['reason']})"))
    print_explain(d["explain"], "job", j["job_id"])


def cmd_job(a):
    """oarbank job <show|retry|cancel> <id>."""
    if a.action == "show":
        d = api("GET", f"/api/v1/jobs/{a.id}")
        if a.json:
            print(json.dumps(d, indent=1, default=str))
        else:
            print_job(d)
        return
    res = run_op(f"jobs.{a.action}", a.id, None, a.reason, a.yes)
    print(json.dumps((res or {}).get("result"), indent=1, default=str))


def _protection_file(path: str) -> dict:
    """A protection section from a file: TOML (`.toml`, the local protection file's format) or JSON (the console's)."""
    text = Path(path).read_text(encoding="utf-8")
    if path.endswith(".toml"):
        import tomllib
        return tomllib.loads(text)
    return json.loads(text)


def print_protection(d: dict) -> None:
    live = d["live"]
    print(f"protection on {d['hostname']} ({d['node_id']}): mode {d['mode']} · {d['mode_source']}"
          + (f" (locked by {d['mode_locked_by']})" if d.get("mode_locked_by") else "") + f"; history version {d['version']}")
    print(f"live: active {', '.join(live.get('active') or []) or 'none'}; rung {live.get('rung') or 0}"
          + (f"; budget {live['budget_cores']} cores" if live.get("budget_cores") is not None else "")
          + f"; guard {d['guard'] or 'not reported'}" + (f"; CONFIG ERROR {live['config_error']}" if live.get("config_error") else ""))
    state = {r.get("id"): r for r in live.get("rules") or []}
    print("rules:" + ("" if d["config"].get("rule") else " none (only the memory, thermal and battery guards apply)"))
    for r in d["config"].get("rule") or []:
        st = state.get(r.get("id")) or {}
        print(f"  {r.get('id'):<20} {'active' if st.get('active') else st.get('reason') or 'not reported':<14} "
              f"{st.get('processes', '-')} processes  from {d['sources'].get(r.get('id'), '?'):<18} match {json.dumps(r.get('match'))}")
    for x in d.get("skipped") or []:
        print(f"  {x['rule']:<20} skipped here ({x['source']}): {x['why']}")
    for x in d.get("conflicts") or []:
        print(f"  conflict: {x}")
    for x in d["conditions"]:
        print(f"  {x['code']}: {x['message']}")
    own = d.get("own") or {}
    print(f"this node's own section: {len(own.get('rule') or [])} rules"
          + (f", mode {own['node']['mode']}" if (own.get("node") or {}).get("mode") else "")
          + "  (oarbank protection set <node> <file> replaces it; fleet and group rules: oarbank protection set fleet|group:<g>)")
    print("history:")
    for h in d["history"]:
        print(f"  {h['version']:<4} {_when(h['created_at'])}  {h['actor']:<14} {h['source']:<16} {','.join(h['rules']) or '-'}  "
              f"{h['mode']}  {h['reason'] or ''}")


def cmd_protection(a):
    """oarbank protection <show|set|preview|probe>: protection on the settings chain. `set` replaces a scope's own
    section (a node, `fleet` or `group:<group>`); every scope's rules apply together on a node. To roll rules out, set
    them on a group first, then `oarbank settings promote protection.rules --group <group>` (the mode: oarbank node
    mode, or oarbank settings set protection.mode)."""
    ask = dict(reason=a.reason, yes=a.yes)
    if a.action == "ab":
        return cmd_protection_ab(a, ask)
    if a.action == "duty":
        return cmd_protection_duty(a)
    if a.action == "certificates":
        q = f"?node={a.node}" if a.node else ""
        d = api("GET", f"/api/v1/protection/certificates{q}")
        if a.json:
            print(json.dumps(d, indent=1, default=str))
            return
        if not d["certificates"]:
            print("no co-tenancy certificates (oarbank protection ab start|sweep <node> --rule <id> earns one)")
        for c in d["certificates"]:
            duty = f"duty {c['duty']}" if c.get("duty") is not None else "no duty"
            print(f"{c['cert_id']}  {c['hostname'] or c['node_id']:<22} rule {c['rule']:<16} {c['work']:<10} {duty:<10} "
                  f"R {c['r']:.3f} [{c['r_lo']:.3f}, {c['r_hi']:.3f}] margin {c['margin'] * 100:.0f} %  until "
                  f"{_when(c['valid_until'])}  {c['status']}" + (f" ({c['why']})" if c.get("why") else ""))
        return
    need = {"show": "<node>", "probe": "<node>", "set": "<node|fleet|group:G> <file>", "preview": "<node|fleet|group:G> <file>"}
    if a.action in need and (not a.node or need[a.action].count("<") == 2 and not a.value):
        sys.exit(f"oarbank protection {a.action} {need[a.action]}")
    if a.action == "show":
        d = api("GET", f"/api/v1/nodes/{a.node}/protection")
        if a.json:
            print(json.dumps(d, indent=1, default=str))
        else:
            print_protection(d)
        return
    if a.action in ("set", "preview"):
        res = run_op("protection.rules.update", a.node, {"config": _protection_file(a.value)}, dry_run=a.action == "preview", **ask)
    else:
        res = run_op("protection.probe_now", a.node, None, **ask)
    print(json.dumps((res or {}).get("result"), indent=1, default=str))


def cmd_protection_duty(a) -> None:
    """oarbank protection duty [<node>]: the GPU duty governor (D50) on each node that has one, or on <node>: the budget
    against the certified ceiling, each GPU unit's requested and measured duty and compliance state, and recent steps."""
    q = f"?node={a.node}" if a.node else ""
    d = api("GET", f"/api/v1/protection/duty{q}")
    if a.json:
        print(json.dumps(d, indent=1, default=str))
        return
    if not d["nodes"]:
        print("no node reports a GPU duty budget (it needs gpu_jobs = certified and a protected group using the GPU)")
    for n in d["nodes"]:
        name = n["hostname"] or n["node_id"]
        if n["not_certified"]:
            print(f"{name}: not certified for {', '.join(n['not_certified'])}: GPU work waits "
                  "(oarbank protection ab sweep <node> --rule <id>)")
            continue
        if n["state"] is None:
            print(f"{name}: no GPU duty budget (gpu_jobs is not certified, or no protected group is using the GPU)")
            continue
        lock = f", locked {n['lockout_s']:.0f} s" if n.get("lockout_s") else ""
        print(f"{name}: gpu_duty budget {n['duty']} of ceiling {n['ceiling']} ({n['state']}{lock}) beside "
              f"{', '.join(n['rules']) or '-'}; {n['jobs'] or 0} unit(s) at {n['per_job']} each")
        for rule, b in sorted((n.get("baseline") or {}).items()):
            rate = f"{b['rate']}/s, {b['age_s']:.0f} s old" if b.get("rate") is not None else "not measured yet"
            press = f", last pressure {b['pressure']}" if b.get("pressure") is not None else ""
            print(f"  baseline {rule}: {rate}{press}")
        for u in n["units"]:
            what = f"{u.get('module') or '?'}/{u.get('stage') or '?'} " + ("workload" if u.get("workload") else
                                                                          f"attempt {u['attempt_id']}")
            why = f" ({u['why']}, {u.get('for_s', 0):.0f} s left)" if u.get("why") else ""
            print(f"  {what:<44} duty {u.get('duty') if u.get('duty') is not None else '-':<6} measured "
                  f"{u.get('measured') if u.get('measured') is not None else '-':<6} {u['state']}{why}")
        for x in n["distrusted"]:
            print(f"  not trusted: {x['unit']} for {x['for_s'] / 60:.0f} min more")
        for e in n["events"][:10]:
            detail = e.get("why") or (f"{e.get('unit')} measured {e.get('measured')} against {e.get('duty')}: "
                                      f"{e.get('action')}" if e.get("unit") else "")
            print(f"  {_when(e['t'])}  {e['reason']:<20} duty {e.get('duty', '-')}  {detail}")


def print_ab_run(d: dict) -> None:
    """One harness run as `oarbank protection ab show` prints it: the decision in words, then the blocks."""
    print(f"run {d['run_id']} on {d['hostname'] or d['node_id']}: rule {d['rule']}, work {d['work']}"
          + (f", gpu_duty {d['duty']}" if d.get("duty") is not None else "") + f"; {d['state']}"
          + (f", {d['decision']}" if d.get("decision") else ""))
    print(f"  {d['summary']}")
    rep = d.get("report") or {}
    o = (d.get("outcome") or {})
    if o.get("reason"):
        print(f"  why: {o['reason']}")
    if o.get("min_detectable") is not None:
        print(f"  the pilot's spread lets the planned run detect a {o['min_detectable'] * 100:.1f} % slowdown (80 % power)")
    for i, b in enumerate(rep.get("blocks") or [], 1):
        ratio = b["on_rate"] / b["off_rate"] if b.get("off_rate") else float("nan")
        print(f"  block {i:<3} {'ON first ' if b.get('on_first') else 'OFF first'}  on {b['on_rate']:.3f}/s  "
              f"off {b['off_rate']:.3f}/s  ratio {ratio:.4f}")
    for x in rep.get("excluded") or []:
        print(f"  excluded {_when(x['start'])}: {x['reason']}")
    if d.get("cert_id"):
        print(f"  certificate {d['cert_id']}")


def cmd_protection_ab(a, ask) -> None:
    """oarbank protection ab start|status|show|abort|sweep: the paired on/off harness (docs/design/gpu-cotenancy.md)."""
    sub, target = a.node, a.value
    if sub not in ("start", "status", "show", "abort", "sweep"):
        sys.exit("oarbank protection ab start|status|show|abort|sweep ...")
    if sub in ("start", "sweep"):
        if not target or not a.rule:
            sys.exit(f"oarbank protection ab {sub} <node> --rule <id>")
        params = {"rule": a.rule, "work": a.work, "duty": a.duty, "blocks": a.blocks, "window_s": a.window,
                  "washout_s": a.washout, "margin": a.margin, "off": a.off, "max_hours": a.max_hours}
        if sub == "sweep" and a.levels:
            params["levels"] = [float(x) for x in a.levels.split(",")]
        params = {k: v for k, v in params.items() if v is not None}
        res = run_op(f"protection.ab.{sub}", target, params, **ask)
        print(json.dumps((res or {}).get("result"), indent=1, default=str))
        return
    if sub == "abort":
        if not target:
            sys.exit("oarbank protection ab abort <run>")
        res = run_op("protection.ab.abort", target, None, **ask)
        print(json.dumps((res or {}).get("result"), indent=1, default=str))
        return
    if sub == "show":
        if not target:
            sys.exit("oarbank protection ab show <run>")
        d = api("GET", f"/api/v1/protection/ab/runs/{target}")
        print(json.dumps(d, indent=1, default=str)) if a.json else print_ab_run(d)
        return
    q = f"?node={target}" if target else ""
    d = api("GET", f"/api/v1/protection/ab/runs{q}")
    if a.json:
        print(json.dumps(d, indent=1, default=str))
        return
    if not d["runs"]:
        print("no harness runs")
    for r in d["runs"]:
        prog = f"{r['blocks_done']}/{r['target_blocks'] or '?'} blocks"
        print(f"{r['run_id']}  {r['hostname'] or r['node_id']:<22} {r['rule']:<16} {r['work']:<10} "
              f"{'duty ' + str(r['duty']) if r.get('duty') is not None else '':<10} {r['state']:<9} {prog:<12} "
              f"{r['decision'] or ''}")


def cmd_verify(a):
    """Protocol invariants (S1-S11) + operational health of the live fleet; exit 1 on a violation
    (and on warnings with --strict), so it can gate deploys or run from cron/launchd."""
    r = api("GET", "/api/v1/verify")
    print(("OK" if r["ok"] else "VIOLATIONS") + f"  jobs {r['jobs']}  ({len(r['checked'])} invariants checked)")
    for v in r["violations"]:
        print("  VIOLATION", v)
    for w in r["warnings"]:
        print("  warning  ", w)
    real = [w for w in r["warnings"] if not w.startswith("info:")]
    sys.exit(0 if r["ok"] and not (a.strict and real) else 1)


def cmd_release(a):
    if a.action in ("keygen", "sign") and not api("GET", "/api/v1/features")["release_signing"]:
        sys.exit("release signing is off in this oarbankd (OARBANK_RELEASE_SIGNING=0, developer mode)")
    ask = dict(reason=a.reason, yes=a.yes)
    if a.action in ("keygen", "sign") or a.key:
        from .. import signing
        key = Path(a.key) if a.key else signing.DEFAULT_KEY
    else:
        key = None
    if a.action == "build":
        out = run_op("releases.build", None, **ask)["result"]
        for r in out["releases"]:
            print(f"{r['platform']:<15} {r['release_id']:<16} {r['status']:<9} {', '.join(r.get('modules') or []) or '(no module: needs no signature)'}"
                  + ("  waiting for your signature" if r["needs_signature"] else ""))
        unsigned = [r for r in out["releases"] if r["needs_signature"]]
        if unsigned:
            from .. import signing
            key = key or signing.DEFAULT_KEY
        if not unsigned or not key.exists():
            _print_awaiting(out.get("awaiting") or [], key)
            return
        for r in unsigned:                       # the owner key is here: sign and promote each platform's release
            a.target, a.promote = r["release_id"], True
            _sign_release(a, key, ask)
        return
    if a.action == "keygen":
        pub = signing.keygen(key, overwrite=a.rotate)
        run_op("releases.pin_key", "release-key", {"pubkey": pub, "rotate": a.rotate}, confirm="release-key", **ask)
        print(f"signing key: {key} (0600; keep a backup offline)\npublic key pinned in oarbankd: {pub}")
        print("agents pin it on their next heartbeat; from then on they refuse unsigned or rolled-back releases")
    elif a.action == "sign":
        if not a.target:
            sys.exit("name the release to sign: `oarbank release list` shows the ones waiting for your signature")
        _sign_release(a, key, ask)
    elif a.action == "promote":
        print(json.dumps(run_op("releases.promote", a.target, **ask), indent=1, default=str))
    elif a.action == "list":
        rels = api("GET", "/api/v1/releases")
        print(f"{'RELEASE':<16} {'PLATFORM':<15} {'STATUS':<9} {'SEQ':<4} {'SIGNED':<8} {'BUILT':<11} CONTENTS")
        for r in rels:
            print(f"{r['release_id']:<16} {r.get('platform') or '-':<15} {r['status']:<9} {r['seq'] or '-':<4} "
                  f"{'signed' if r['signed'] else 'UNSIGNED':<8} {time.strftime('%m-%d %H:%M', time.localtime(r['created_at'])):<11} "
                  f"{', '.join(r.get('modules') or []) or '(no module: needs no signature)'}"
                  + ("  <- waiting for your signature" if r.get("awaiting") else ""))
        _print_awaiting([r["awaiting"] for r in rels if r.get("awaiting")], key)


def _sign_release(a, key, ask):
    """Sign a release offline with the owner key (a seq above every signed one) and, with --promote, make it current."""
    from .. import signing
    rels = {r["release_id"]: r for r in api("GET", "/api/v1/releases")}
    r = rels.get(a.target) or sys.exit(f"unknown release {a.target}")
    seq = max([x["seq"] or 0 for x in rels.values() if x["signed"]] + [0]) + 1
    if r["signed"] and r["seq"]:
        seq = max(seq, r["seq"] + 1)
    if not _confirm_build(a, [f"release {r['release_id']} for {r.get('platform') or 'its node'}, seq {seq}: "
                              + (", ".join(r.get("modules") or []) or "no module"),
                              f"  bundle sha256 {r['sha256']} (as the coordinator built it)",
                              "SIGNING THIS LETS ITS NODES RUN THE MODULE CODE IT HOLDS"],
                          r["sha256"], f"oarbank release sign {r['release_id']}", "release"):
        return
    stmt = signing.statement(r["release_id"], r["sha256"], seq)
    print(json.dumps(run_op("releases.attach_signature", r["release_id"],
                            {"statement": stmt, "signature": signing.sign(stmt, key)}, **{**ask, "yes": True}),
                     indent=1, default=str))
    if a.promote:
        print(json.dumps(run_op("releases.promote", r["release_id"], **ask), indent=1, default=str))


def _confirm_build(a, lines: list[str], sha: str, command: str, what: str) -> bool:
    """Show what an owner signature over a coordinator-reported hash vouches for and confirm it (cli/ownersign.py)."""
    from . import ownersign
    try:
        return ownersign.sign_build(lines, sha, command, show=getattr(a, "show", False) or getattr(a, "dry_run", False),
                                    yes=a.yes, expect_sha256=getattr(a, "expect_sha256", None), what=what)
    except ownersign.SignRefused as e:
        sys.exit(f"{command}: {e}")


def _print_awaiting(items: list, key) -> None:
    """The releases only the owner can let through, each with the command that does it."""
    if not items:
        return
    print(f"\n{len(items)} release{'s' if len(items) != 1 else ''} waiting for your signature (their nodes get no new module "
          "code until then; an empty release, for a platform no module runs on, never waits):")
    for w in items:
        who = f"nodes {', '.join(w['nodes'])}" if w["kind"] == "node" else f"{len(w['nodes'])} {w['platform']} node(s)"
        holds = ", ".join(w.get("modules") or [])
        print(f"  {w['platform']:<15} {w['release_id']:<16} {holds}, for {who}\n    {w['command']}")
    if key is not None and not Path(key).exists():
        print(f"  (run these on the machine that holds the owner key; there is none at {key})")


def cmd_campaign(a):
    if a.action == "list":
        for c in api("GET", "/api/v1/campaigns" + (f"?module={a.module}" if a.module else "")):
            j = c["jobs"]
            print(f"{c['campaign_id']:<14} {c['module']:<12} {c['state']:<9} p{c['priority']:<3} w{c['weight']:<4} "
                  f"{j['d']}/{j['n']} done {j['l']} running {j['f']} failed  {c['name']}")
        return
    if a.action == "show":
        c = api("GET", f"/api/v1/campaigns/{a.id}")
        p = c.get("placement")
        print("placement: " + (f"{p['mix']} per {p['unit']}, bind {p['bind']}, rebind {p['rebind']}"
                               + (f"; bound to {p['class']} ({p['state']})" if p.get("class") else
                                  f"; units {', '.join(f'{n} {s}' for s, n in sorted(p['units'].items())) or 'none yet'}")
                               + (f"; stranded: {', '.join(p['stranded'])}" if p.get("stranded") else "")
                               if p else "any (no unit of work is kept on one platform)"))
        print(json.dumps(c, indent=1, default=str))
        return
    if a.action == "download":
        from . import transfer
        sys.exit(1 if transfer.download_campaign(a.id, Path(a.value or f"{a.id}-artifacts")) else 0)
    if a.action == "rebind" and not a.platform or a.action == "placement" and not a.mix:
        sys.exit(f"oarbank campaign {a.action} <id> " + ("--platform <token>" if a.action == "rebind" else "--mix <mix>"))
    op = {"pause": "campaigns.pause", "resume": "campaigns.resume", "cancel": "campaigns.cancel",
          "retry-failed": "campaigns.retry_failed", "weight": "campaigns.set_weight", "priority": "campaigns.set_priority",
          "rebind": "campaigns.rebind_platform", "placement": "campaigns.set_placement"}[a.action]
    params = {"weight": float(a.value)} if a.action == "weight" else {"priority": int(a.value)} if a.action == "priority" else \
        {"platform": a.platform} if a.action == "rebind" else {"mix": a.mix} if a.action == "placement" else {}
    print(json.dumps(run_op(op, a.id, params, a.reason, a.yes, a.confirm), indent=1, default=str))


def cmd_dataset(a):
    """oarbank dataset <upload|download|list|show|register>: files in and out (cli/transfer.py)."""
    from . import transfer
    if a.action == "upload":
        if not a.what or not a.kind:
            sys.exit("oarbank dataset upload <dir> --kind <kind> [--id ID] [--module NAME] [--meta k=v]")
        if not Path(a.what).is_dir():
            sys.exit(f"{a.what} is not a directory")
        print(json.dumps(transfer.upload(Path(a.what), a.kind, a.id, a.module, _kv(a.meta)), indent=1, default=str))
    elif a.action == "download":
        if not a.what:
            sys.exit("oarbank dataset download <dataset id> [dir]")
        sys.exit(1 if transfer.download_dataset(a.what, Path(a.dest or a.what.replace(":", "_"))) else 0)
    elif a.action == "show":
        print(json.dumps(api("GET", f"/api/v1/datasets/{a.what}"), indent=1, default=str))
    elif a.action == "register":
        params = json.loads(Path(a.what).read_text(encoding="utf-8"))
        print(json.dumps(run_op("datasets.register", None, params, yes=True), indent=1, default=str))
    else:
        print(json.dumps(api("GET", "/api/v1/datasets" + (f"?kind={a.kind}" if a.kind else "")), indent=1, default=str))


def cmd_folders(a):
    """oarbank folders <list|map>: the folder registry (modules ask for folders by id; the operator maps each to a path
    per node). In signing mode each node applies its mapping once the owner signed its statement (oarbank node sign)."""
    if a.action == "list":
        v = api("GET", "/api/v1/folders")
        for fid, e in sorted(v["registry"].items()):
            for nid, path in e["nodes"].items():
                n = v["nodes"].get(nid, {})
                st = (n.get("folders") or {}).get(fid) or {}
                stmt = v["statements"].get(nid) or {}
                print(f"{fid:<16} {e['access']:<6} {n.get('hostname', nid):<20} {path}  "
                      f"{st.get('status', 'not applied yet')}{'  (statement unsigned)' if v['signing'] and not stmt.get('signature') else ''}")
        return
    if not a.what or a.access not in ("read", "write"):
        sys.exit("oarbank folders map <id> --access read|write --node <node>=<path> [--node ...]")
    nodes = {k: v or None for k, _, v in (x.partition("=") for x in a.node or [])}
    res = run_op("settings.folders.update", a.what, {"access": a.access, "nodes": nodes}, a.reason, a.yes)
    print(json.dumps(res, indent=1, default=str))


# ------------------------------------------------------------------ host sessions (docs/design/host-sessions.md)

def _pool_line(r: dict) -> str:
    """One pool as `oarbank host-session pool list` shows it: declared next to actual, and its state."""
    d, x = r.get("declared"), r.get("actual")
    parts = [(f"declared {d['slots']}" + (" (adopt)" if d.get("adopt") else "")) if d else "not declared",
             f"actual {x['slots']}" if x else "actual none"]
    if x and x.get("quarantined"):
        parts.append(f"{x['quarantined']} quarantined")
    state = r["state"] + (f": {r['error']}" if r.get("error") else "")
    mods = (d or x or {}).get("modules")
    return f"  {r['name']:<20} {r['origin']:<9} {', '.join(parts):<36} {state}" + (f"  (modules {', '.join(mods)})"
                                                                                    if mods else "")


def _host_session_pool(a, words):
    """oarbank host-session pool set|remove|adopt|release|list: pools declared in the owner-signed node statement and
    applied by root on the node (docs/design/host-session-pools.md)."""
    from urllib.parse import quote
    verb, rest = (words[0], words[1:]) if words else ("list", [])
    if verb == "list":
        node = rest[0] if rest else a.node
        v = api("GET", "/api/v1/host-sessions" + (f"?node={quote(node)}" if node else ""))
        if a.json:
            print(json.dumps(v, indent=1, default=str))
            return
        rows = [d for d in v["nodes"] if d.get("pools")]
        if not rows:
            print("no node reports or declares a host-session pool (oarbank host-session pool set <node> <pool> --slots N)")
        for d in rows:
            print(f"{d['hostname']} ({d['node_id']}): pools managed on the "
                  f"{'coordinator' if d.get('managed') == 'coordinator' else 'node'}"
                  + (" (its managed policy keeps them local)" if d.get("pools_forbidden") else ""))
            for r in d["pools"]:
                print(_pool_line(r))
        return
    usage = {"set": "pool set <node|group> <pool> --slots N [--modules m1,m2] [--home-max-gb G]",
             "remove": "pool remove <node|group> <pool>", "adopt": "pool adopt <node> <pool>",
             "release": "pool release <node> <pool>"}
    if verb not in usage or len(rest) != 2:
        sys.exit("oarbank host-session " + (usage.get(verb) or "pool set|remove|adopt|release|list ..."))
    target, pool = rest
    params = {"pool": pool}
    if verb == "set":
        if a.slots is None:
            sys.exit("oarbank host-session " + usage["set"])
        params["slots"] = a.slots
        if a.modules is not None:
            params["modules"] = [m.strip() for m in a.modules.split(",") if m.strip()] or None
        if a.home_max_gb is not None:
            params["home_max_gb"] = a.home_max_gb
    op = {"set": "pool_set", "remove": "pool_remove", "adopt": "pool_adopt", "release": "release_quarantine"}[verb]
    res = run_op(f"hostsessions.{op}", target, params, a.reason, a.yes)
    r = res.get("result") or {}
    print(json.dumps(r, indent=1, default=str))
    if verb == "adopt" and r.get("adopt"):
        print(f"pool {pool} is declared with adopt: once you sign, root on the node takes over its accounts as they are "
              f"(at {r.get('slots')} slots only); a later remove deletes them")
    if r.get("pending_signature") and not a.json:       # declared pools exist only in signing mode
        print("pending signature: " + "; ".join(f"oarbank node sign {n}" for n in r["pending_signature"]))


def cmd_host_session(a):
    """oarbank host-session list|assign|unassign|pool: let a module's jobs run commands as a pooled local account (outside
    the sandbox, the highest trust) on a node; `pool` declares the account pools themselves in the signed node statement
    (or an administrator makes them on the node: oarbank-node host-session-pool create)."""
    from urllib.parse import quote
    words = list(a.words or [])
    if a.action == "pool":
        return _host_session_pool(a, words)
    if a.action == "list":
        node = a.node or (words[0] if words else None)
        v = api("GET", "/api/v1/host-sessions" + (f"?node={quote(node)}" if node else ""))
        if a.json:
            print(json.dumps(v, indent=1, default=str))
            return
        if not v["nodes"]:
            print("no node reports a host-session pool or a macOS guest image or has an assignment (oarbank host-session assign <node> <module>)")
        for d in v["nodes"]:
            off = "" if d["enabled"] else " (host_sessions is off here)"
            print(f"{d['hostname']} ({d['node_id']}){off}: {d['summary']}")
            for x in d["assignments"]:
                state = "applied" if x["applied"] else "in the statement, not applied yet" if x["in_statement"] else \
                    "assigned, not in the statement (grants not approved)"
                print(f"  {x['module']:<24} pool {x['pool']:<16} {state}")
            for r in d.get("pools") or []:
                if r["state"] != "local":
                    print(_pool_line(r))
            for g in d.get("guests") or []:
                print(f"  macOS guest image {g['name']}: {g['text']}")
        return
    if len(words) != 2:
        sys.exit(f"oarbank host-session {a.action} <node> <module>")
    target, module = words
    params = {"module": module, **({"pool": a.pool} if a.pool else {})}
    res = run_op(f"hostsessions.{a.action}", target, params, a.reason, a.yes)
    print(json.dumps(res.get("result"), indent=1, default=str))


# ------------------------------------------------------------------ inbound listeners (docs/design/inbound-listeners.md)

def _listener_lines(row: dict) -> list[str]:
    """One listener as the owner reads it: where it is reachable, the agent's result with its text and fix as they are,
    its connections and the latest probe."""
    ext = row.get("external") or "no external address yet"
    out = [f"  {row['key']:<28} {row.get('state') or 'not reported':<10} {ext}"
           + (f"  (IPv6 {row['external_v6']})" if row.get("external_v6") else "")
           + (f"  refused: {row['refused']}" if row.get("refused") else "")]
    if row.get("result"):
        out.append(f"    {row['result']}" + (f" [{', '.join(row['flags'])}]" if row.get("flags") else ""))
    if row.get("text"):
        out.append(f"    {row['text']}")
    if row.get("fix"):
        out.append(f"    fix: {row['fix']}")
    c = row.get("conns") or {}
    if c.get("accepted") is not None:
        ref = ", ".join(f"{k} {v}" for k, v in (c.get("refused") or {}).items() if v)
        out.append(f"    connections: {c.get('open') or 0} open, {c.get('accepted') or 0} accepted"
                   + (f", refused {ref}" if ref else ""))
    p = row.get("probe") or {}
    if p.get("state"):
        out.append(f"    last check from outside: {p['state']}" + (f" via {p['via']}" if p.get("via") else "")
                   + (f" ({p['detail']})" if p.get("detail") else ""))
    if p.get("pending"):
        out.append(f"    a check from outside is running (via {p['pending'].get('via')})")
    if row.get("configured") is not None and row.get("statement") is None:
        out.append("    configured, but not in the node's statement (its module version does not request it, or its grants "
                   "are not approved)")
    return out


def _mapping_line(m: dict) -> str:
    exp = f", expires {time.strftime('%H:%M', time.localtime(m['expires_at']))}" if m.get("expires_at") else ""
    return (f"  {m.get('key') or '?':<28} {m.get('protocol') or '?':<7} {m.get('family') or '':<5} {m.get('external') or '?'}"
            f" -> {m.get('internal') or '?'}  via {m.get('gateway') or '?'}  {m.get('state') or ''}{exp}"
            + ("  permanent" if m.get("permanent") else "") + (f"  error: {m['error']}" if m.get("error") else ""))


def cmd_open_network(a):
    """oarbank open-network status|disable|resume [--node N | --all]: the open network kill switch (D70): modules approved
    for open container networking lose it on the node (or the fleet) at the next heartbeat."""
    if a.action == "status":
        v = api("GET", "/api/v1/open-network" + (f"?node={a.node}" if a.node else ""))
        if a.json:
            print(json.dumps(v, indent=1, default=str))
            return
        print("open network: " + ("disabled for the whole fleet" if v["fleet"] else "allowed for the fleet"))
        for n in v.get("nodes") or []:
            print(f"  {n['hostname']} ({n['node_id']}): " + ("disabled on this node" if n["disabled"] else "allowed"))
        return
    if bool(a.all) == bool(a.node):
        sys.exit(f"oarbank open-network {a.action} --node <node> | --all")
    res = run_op(f"network.{a.action}_open", "fleet" if a.all else a.node, {}, a.reason, a.yes)
    print(json.dumps(res.get("result"), indent=1, default=str))


def cmd_listener(a):
    """oarbank listener list|show|mappings|set|remove|probe|disable|resume: inbound listeners (a module accepting
    connections from the internet on nodes the owner assigns). The agent's results are printed as it words them."""
    from urllib.parse import quote
    if a.action in ("list", "mappings"):
        node = a.node or a.target
        v = api("GET", "/api/v1/listeners" + (f"?node={quote(node)}" if node else ""))
        if a.json:
            print(json.dumps(v, indent=1, default=str))
            return
        if v.get("fleet_disabled"):
            print("listeners are disabled for the whole fleet (oarbank listener resume --all)")
        if not v["nodes"]:
            print("no node has a listener or a router mapping (oarbank listener set <node> <module>/<listener> assigns one)")
        for d in v["nodes"]:
            off = " (listeners disabled on this node)" if d["disabled"]["node"] else ""
            print(f"{d['hostname']} ({d['node_id']}){'' if d['online'] else ' offline'}{off}")
            if a.action == "list":
                for row in d["listeners"]:
                    print("\n".join(_listener_lines(row)))
                if not d["listeners"]:
                    print("  no listeners")
                continue
            for m in d["portmaps"]:
                print(_mapping_line(m))
            others = [m for m in d["router_mappings"] if not m.get("ours")]
            if others:
                print("  other mappings the router reports for this machine (Oarbank never touches them):")
                for m in others:
                    print(f"    {m.get('protocol') or '?'} {m.get('external_port')} -> {m.get('internal')}"
                          + (f"  {m['description']}" if m.get("description") else ""))
            if not d["portmaps"] and not others:
                print("  no router mappings")
        return
    if a.action in ("disable", "resume"):
        if bool(a.all) == bool(a.node):
            sys.exit(f"oarbank listener {a.action} --node <node> | --all")
        res = run_op(f"listeners.{a.action}", "fleet" if a.all else a.node, {}, a.reason, a.yes)
        print(json.dumps(res.get("result"), indent=1, default=str))
        return
    if not a.target or not a.key:
        sys.exit(f"oarbank listener {a.action} <node> <module>/<listener>")
    if a.action == "show":
        v = api("GET", f"/api/v1/nodes/{quote(a.target)}/listeners/{quote(a.key, safe='/')}")
        if a.json:
            print(json.dumps(v, indent=1, default=str))
            return
        row = v["listener"]
        print(f"{v['hostname']} ({v['node_id']}): {row['key']}")
        print("\n".join(_listener_lines(row)))
        if row.get("statement"):
            print(f"  entry: {json.dumps(row['statement'], sort_keys=True)}")
        for m in row.get("portmaps") or []:
            print(_mapping_line(m))
        if row.get("talkers"):
            print("  top client addresses (24 h):")
            for t in row["talkers"]:
                print(f"    {t.get('addr'):<40} {t.get('conns') or 0} connections, {t.get('refused') or 0} refused")
        else:
            print("  top client addresses: asked for; the node sends them with its next heartbeat (run this again)")
        return
    if a.action == "set":
        params = {"key": a.key}
        for k, v in (("external_port", a.external_port), ("fallback", a.fallback), ("mapping", a.mapping),
                     ("ipv6", a.ipv6), ("bind", a.bind), ("internal_port", a.internal_port)):
            if v is not None:
                params[k] = v
        if a.limit:
            params["limits"] = _kv(a.limit)
        if a.allow:
            params["allow"] = [c for x in a.allow for c in x.replace(",", " ").split()]
        res = run_op("listeners.configure", a.target, params, a.reason, a.yes)
        print(json.dumps(res.get("result"), indent=1, default=str))
    elif a.action == "remove":
        print(json.dumps(run_op("listeners.remove", a.target, {"key": a.key}, a.reason, a.yes).get("result"), indent=1))
    elif a.action == "probe":
        print(json.dumps(run_op("listeners.probe", a.target, {"key": a.key}, a.reason, True).get("result"), indent=1))


def _inst(i: dict) -> str:
    return f"{i.get('version') or '?'} {i.get('arch') or ''} {i.get('path')}".replace("  ", " ")


def cmd_tools(a):
    """oarbank tools [list] [--node N] [--module M] | detect <node> | define <id> ... | delete <id> |
    host tools (docs/design/host-tools.md). A tool's path on a node is a setting: oarbank settings set tool.<id>.path <path>
    --node <node> [--module <module>]."""
    if a.action in (None, "list"):
        q = "&".join(f"{k}={v}" for k, v in (("node", a.node), ("module", a.module)) if v)
        v = api("GET", "/api/v1/tools" + (f"?{q}" if q else ""))
        if a.json:
            print(json.dumps(v, indent=1, default=str))
            return
        if "module" in v:
            m = v["module"]
            for r in m["rows"]:
                eff = _inst(r["installation"]) if r["status"] == "ok" else r["detail"]
                print(f"{r['hostname'] or r['node_id']:<20} {r['need']:<24} {r['status']:<14} {eff}")
                for f in r.get("fixes") or []:
                    if f.get("command"):
                        print(f"{'':<20}   {f['label']}: {f['command']}")
            return
        for d in v["definitions"]:
            extra = "; ".join(f"{k}: {', '.join(p)}" for k, p in d["search"].items())
            print(f"{d['id']:<12} {d['kind']:<10} {'built in' if d['builtin'] else 'defined'}{'  extra ' + extra if extra else ''}")
        for n in v["nodes"]:
            print(f"\n{n['hostname']} ({n.get('platform') or '?'})" + ("" if n["reported"] else ": no tools reported yet"))
            for tid, insts in sorted(n["tools"].items()):
                for i in insts:
                    print(f"  {tid:<10} {i.get('status'):<10} {_inst(i)}  [{i.get('source')}]")
            for mod, rows in sorted(n["modules"].items()):
                for r in rows:
                    eff = _inst(r["installation"]) if r["status"] == "ok" else r["detail"]
                    print(f"  {mod}: {r['need']} -> {r['status']}: {eff}")
        return
    if a.action == "detect":
        res = run_op("tools.detect", a.what, {}, a.reason, True)
        if a.wait:                                        # after installing a tool: until the node reports again
            deadline = time.time() + a.wait
            while time.time() < deadline:
                n = next(iter(api("GET", f"/api/v1/tools?node={a.what}").get("nodes") or []), None)
                st = (n or {}).get("redetect") or {}
                if st.get("state") == "done":
                    print(f"{n['hostname']} detected again:")
                    for tid, insts in sorted(n["tools"].items()):
                        for i in insts:
                            print(f"  {tid:<10} {i.get('status'):<10} {_inst(i)}  [{i.get('source')}]")
                    for mod, rows in sorted(n["modules"].items()):
                        for r in rows:
                            print(f"  {mod}: {r['need']} -> {r['status']}: "
                                  + (_inst(r["installation"]) if r["status"] == "ok" else r["detail"]))
                    return
                time.sleep(2)
            sys.exit(f"{a.what} has not reported a new detection within {a.wait:g} s ({st.get('text') or 'no answer'})")
    elif a.action == "define":
        search = {}
        for kv in a.search or []:
            scope, _, pat = kv.partition("=")
            search.setdefault(scope, []).append(pat)
        params = {"search": search, **({"kind": a.kind} if a.kind else {})}
        if a.version_regex:
            params["version"] = {"args": a.version_args.split() if a.version_args else ["--version"], "regex": a.version_regex}
        res = run_op("tools.define", a.what, params, a.reason, a.yes)
    elif a.action == "delete":
        res = run_op("tools.delete", a.what, {}, a.reason, a.yes)
    print(json.dumps(res, indent=1, default=str))


def cmd_mod(a):
    """A module's own operation: mod.<module>.<verb> (see `oarbank ops`)."""
    raw = (Path(a.json).read_text(encoding="utf-8") if Path(a.json).exists() else a.json) if a.json else "{}"
    params = {**_kv(a.param), **json.loads(raw)}
    print(json.dumps(run_op(f"mod.{a.module.replace('-', '_')}.{a.verb}", a.target, params, a.reason, a.yes, a.confirm, dry_run=a.dry_run),
                     indent=1, default=str))


def cli_env(tmp: Path, port: int, token: str, module: str) -> dict:
    """The whole environment of a module CLI: nothing inherited but the locale and terminal."""
    from oarbank_sdk import portable
    return {**portable.os_env(tmp, tmp, os.environ.get("LANG", "C.UTF-8")), "OARBANKD_URL": f"http://127.0.0.1:{port}",
            "OARBANK_TOKEN": token, "OARBANK_MODULE": module, "OARBANK_PLATFORM": portable.host_platform(),
            "TERM": os.environ.get("TERM", "dumb")}


def cmd_cli(a):
    """oarbank cli <module> [args...]: run a module's own CLI ([cli] in its manifest) on the coordinator, sandboxed: its
    bundle read-only, a scratch directory writable, and only the admin API reachable, with a one-hour token scoped to
    that module's operations."""
    import shutil
    import subprocess
    import tempfile
    from oarbank_sdk import manifest as mf, sandbox as S
    from ..coordinator import modsandbox
    from ..coordinator.modulehost import module_python
    info = api("GET", f"/api/v1/modules/{a.module}/cli")
    bundle = Path(info["bundle"])
    if not bundle.is_dir():
        sys.exit(f"{a.module}'s bundle is not on this machine: run `oarbank cli` on the coordinator")
    res = run_op("modules.cli_token", a.module, yes=True, out=lambda *x, **k: None)
    tok = ((res or {}).get("result") or {}).get("token")
    if not tok:
        sys.exit(f"no token: {res}")
    from urllib.parse import urlsplit
    u = urlsplit(URL)
    if u.hostname not in ("127.0.0.1", "localhost", "::1"):
        sys.exit("run `oarbank cli` on the coordinator itself (OARBANKD_URL must be its loopback admin API)")
    port = u.port or 80
    py = module_python(bundle)
    argv = mf.resolve_exec(info["exec"], bundle, py) + list(a.args)
    tmp = Path(tempfile.mkdtemp(prefix=f"oarbank-cli-{a.module}-"))
    try:
        env = cli_env(tmp, port, tok, a.module)
        if modsandbox.backend() is None:
            sys.exit("no module sandbox backend on this OS: a module CLI does not run unconfined")
        from ..coordinator import sandboxexec
        if not sandboxexec.enforced("net.egress-allowlist"):
            sys.exit("this coordinator's sandbox cannot limit a module CLI to the admin API (on Windows that needs the "
                     "elevated helper, OarbankHelper, which the agent's package installs)")
        pol = S.Policy(module=info["module_id"], ro=[str(bundle), *S.interpreter_roots(), py], rw=[str(tmp)],
                       net="egress-allowlist", proxy_port=port, kind="cli", exe=py)
        argv = sandboxexec.wrap(pol, tmp / "cli.sb", argv)
        from ..platform import procs
        sys.exit(procs.run(argv, detach=False, cwd=str(bundle), env=env).returncode)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def parser() -> argparse.ArgumentParser:
    """Every `oarbank` command (the parity report checks the registry's CLI commands against it)."""
    from ..paths import release_key
    key = release_key()
    ap = argparse.ArgumentParser(prog="oarbank")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("fleet").set_defaults(fn=cmd_fleet)
    n = sub.add_parser("node", help="a node: show (doctor, GPU APIs with evidence, containers, services, folders, host tools, "
                                    "sandbox, settings it sets), approve, reject, state, mode, confirm-identity, sign (its "
                                    "statement) (its settings: oarbank settings)")
    n.add_argument("action", choices=["show", "approve", "approve-code", "reject", "state", "mode", "confirm-identity", "sign",
                                      "label"])
    n.add_argument("target")
    n.add_argument("value", nargs="?", help="state: active|paused|draining; mode: " + "|".join(PROTECTION_MODES)
                                            + "; label: labels, comma-separated")
    n.add_argument("--remove", action="store_true", help="label: remove these labels instead of adding them")
    # approve / approve-code: what the node starts as, written with its approval (docs/design/node-enrollment.md)
    n.add_argument("--state", choices=["active", "paused", "draining"],
                   help="approve: the node's state from the start (paused: no jobs, no certification goldens, until resumed); "
                        "state: the new state, as the value")
    n.add_argument("--module-off", action="append", metavar="MODULE", help="approve: turn this module off on the node; state: after the state change")
    n.add_argument("--module-on", action="append", metavar="MODULE",
                   help="approve: turn this module on on the node (with new_node_modules none); state: after the state change")
    n.add_argument("--set", action="append", metavar="KEY=VALUE",
                   help="approve: a setting of the node's own (<module>:key=value for a module's), checked as settings set checks it")
    n.add_argument("--labels", action="append", metavar="L1,L2", help="approve: the node's labels")
    n.add_argument("--groups", action="append", metavar="G1,G2", help="approve: owner groups that list the node")
    n.add_argument("--adopt-settings-from", metavar="OLD_NODE",
                   help="approve: this is the same machine as OLD_NODE (a node it looks like, offline): carry its settings, "
                        "state, labels, groups, protection, holds and pins over, and retire it (asks you to type its name)")
    n.add_argument("--confirm", help="approve --adopt-settings-from: the old node's name, typed")
    n.add_argument("--json", action="store_true", help="show: the node's detail document as JSON")
    n.add_argument("--key", help="sign: the owner's release key (default: the configured one)")
    n.add_argument("--show", "--dry-run", dest="show", action="store_true",
                   help="sign: print what the statement grants, what changed since the one you last signed and its sha256; "
                        "sign nothing")
    n.add_argument("--expect-sha256", metavar="HEX",
                   help="sign: sign only a statement with this sha256 (from --show); needed to sign a change to "
                        "host-session pools without a terminal, where --yes alone is refused")
    n.add_argument("--reason")
    n.add_argument("--yes", action="store_true")
    n.set_defaults(fn=cmd_node)
    st = sub.add_parser("settings", help="owner settings: get (effective values and where they come from), set, reset, "
                                         "overrides (who overrides a fleet default), explain (the whole chain), promote (a "
                                         "group's value to the fleet: canary, then promote), schema, set-secret / "
                                         "clear-secret (the ntfy token), shadowed (values that change nothing), drift "
                                         "(nodes not running their latest settings), export (YAML), import <file>")
    st.add_argument("action", choices=["get", "set", "reset", "overrides", "explain", "promote", "schema", "set-secret",
                                       "clear-secret", "shadowed", "drift", "export", "import"])
    st.add_argument("key", nargs="?", help="a setting's key (oarbank settings schema lists them), or a core secret's name")
    st.add_argument("value", nargs="?", help="set: JSON (true, 2, 1.5, null, [\"a\"]) or text; a list setting also takes a,b")
    st.add_argument("--node", help="a node (id or name): its own value; get/explain: the value in effect on it")
    st.add_argument("--group", help="a group (id or name): built in are macOS, Linux, Windows, Coordinator host; promote: "
                                    "the group whose value moves up")
    st.add_argument("--nodes", help="set/reset: each of these nodes' own value (comma-separated names): one change set")
    st.add_argument("--label", help="set/reset: each node carrying this label: its own value, one change set")
    st.add_argument("--to", help="promote: fleet (the default) or a wider group")
    st.add_argument("--scope", help="export: fleet (the default), group:<group> or node:<node>")
    st.add_argument("--out", "-o", help="export: write the YAML to this file (default: stdout)")
    st.add_argument("--campaign", help="a campaign: set/reset its override of a key it may override (while it runs; safety "
                                       "keys only tighten); get/explain: the value its jobs get")
    st.add_argument("--module", help="a module: one of its own settings (vm_mem_gb, or module.<module>.vm_mem_gb), or a core key "
                                     "set for it (enabled, services.disabled, pipeline, replica_rate); get: all of its keys")
    st.add_argument("--enforce", action="store_true", help="set at the fleet or a group: lock it (lower scopes may not set it)")
    st.add_argument("--explain", action="store_true", help="get: the whole chain for the key")
    st.add_argument("--comment", help="kept with the value (the reason is the audit's)")
    st.add_argument("--dry-run", action="store_true", help="set/reset: show what it would change on each node, change nothing")
    st.add_argument("--json", action="store_true")
    st.add_argument("--reason")
    st.add_argument("--confirm")
    st.add_argument("--yes", "-y", action="store_true")
    st.set_defaults(fn=cmd_settings)
    gr = sub.add_parser("groups", help="node groups: list (by rank, with members and labels), show (members and why), "
                                       "create, update, rank (up|down|top|bottom), delete")
    gr.add_argument("action", choices=["list", "show", "create", "update", "rank", "delete"])
    gr.add_argument("group", nargs="?", help="a group's id or name (create: its name)")
    gr.add_argument("move", nargs="?", help="rank: up, down, top or bottom")
    gr.add_argument("--name", help="update: a new name")
    gr.add_argument("--os", action="append", help="selector: darwin (macOS), linux or windows (repeat for any of several)")
    gr.add_argument("--arch", action="append", help="selector: arm64 or amd64")
    gr.add_argument("--label", action="append", help="selector: nodes carrying this label (repeat: every one)")
    gr.add_argument("--hostname", action="append", help="selector: a node name or glob (mac-*)")
    gr.add_argument("--battery", action=argparse.BooleanOptionalAction, default=None,
                    help="selector: nodes with (--battery) or without (--no-battery) a battery")
    gr.add_argument("--ram-min", type=float, help="selector: at least this many GB of RAM")
    gr.add_argument("--ram-max", type=float, help="selector: at most this many GB of RAM")
    gr.add_argument("--cores-min", type=float, help="selector: at least this many CPU cores")
    gr.add_argument("--selector", help="the selector as JSON (merged under the flags)")
    gr.add_argument("--no-selector", action="store_true", help="update: members only, no selector")
    gr.add_argument("--member", action="append", help="an explicit member (name or id; repeat or comma-separate)")
    gr.add_argument("--no-members", action="store_true", help="update: no explicit members")
    gr.add_argument("--description")
    gr.add_argument("--json", action="store_true")
    gr.add_argument("--reason")
    gr.add_argument("--confirm")
    gr.add_argument("--yes", "-y", action="store_true")
    gr.set_defaults(fn=cmd_groups)
    si = sub.add_parser("sites", help="sites (nodes that share one internet line): list, show, create, update, add, remove, "
                                      "delete; suggest (from what nodes observe of their network), accept, dismiss")
    si.add_argument("action", choices=["list", "show", "create", "update", "add", "remove", "delete", "suggest", "accept",
                                       "dismiss"])
    si.add_argument("site", nargs="?", help="a site's id or name (create: its name; remove: a node; accept, dismiss: a "
                                            "suggestion key)")
    si.add_argument("nodes", nargs="*", help="add, remove: nodes (names or ids)")
    si.add_argument("--node", action="append", help="create: a member (repeat or comma-separate)")
    si.add_argument("--mbps", type=float, help="the rate the site's fleet transfers may use together, Mbit/s (0: no limit)")
    si.add_argument("--transfers", type=int, help="bulk transfers at once (default 1)")
    si.add_argument("--heavy-jobs", type=int, help="network-heavy jobs at once (default 1)")
    si.add_argument("--name", help="update: a new name; accept: the new site's name")
    si.add_argument("--site", dest="to_site", help="accept: add the suggestion's nodes to this existing site")
    si.add_argument("--description")
    si.add_argument("--json", action="store_true")
    si.add_argument("--reason")
    si.add_argument("--confirm")
    si.add_argument("--yes", "-y", action="store_true")
    si.set_defaults(fn=cmd_sites)
    jb = sub.add_parser("job", help="a job: show (attempts, checkpoint, results, why), retry, cancel")
    jb.add_argument("action", choices=["show", "retry", "cancel"])
    jb.add_argument("id")
    jb.add_argument("--json", action="store_true", help="show: the detail document as JSON")
    jb.add_argument("--reason")
    jb.add_argument("--yes", "-y", action="store_true")
    jb.set_defaults(fn=cmd_job)
    pr = sub.add_parser("protection", help="protected-process rules on the settings chain: show (a node's effective "
                                           "rules and where each comes from), set / preview (a node's, the fleet's or "
                                           "a group's own section), probe (the mode: oarbank node mode)")
    pr.add_argument("action", choices=["show", "set", "preview", "probe", "ab", "certificates", "duty"])
    pr.add_argument("node", nargs="?", help="a node id or hostname; set and preview also take fleet or group:<group>; "
                                            "ab: start|status|show|abort|sweep; certificates, duty: a node (all without)")
    pr.add_argument("value", nargs="?", help="set, preview: a protection section file (JSON, or TOML ending .toml); "
                                             "ab start|sweep|status: a node; ab show|abort: a run")
    pr.add_argument("--json", action="store_true", help="show, ab show|status, certificates, duty: as JSON")
    pr.add_argument("--rule", help="ab start|sweep: the protected rule (its progress_rate source is what is measured)")
    pr.add_argument("--work", help="ab start|sweep: the fleet work under test: gpu (default), cpu, all, <module>, "
                                   "<module>/<workload>")
    pr.add_argument("--duty", type=float, help="ab start: the gpu_duty the GPU work under test holds in ON windows")
    pr.add_argument("--blocks", type=int, help="ab start|sweep: planned blocks (default 12)")
    pr.add_argument("--window", type=float, help="ab start|sweep: window length in seconds (default 300)")
    pr.add_argument("--washout", type=float, help="ab start|sweep: seconds discarded after each switch (default 60)")
    pr.add_argument("--margin", type=float, help="ab start|sweep: the slowdown margin (default 0.02)")
    pr.add_argument("--off", choices=["paused", "evicted"], help="ab start|sweep: how OFF holds the work (default paused)")
    pr.add_argument("--max-hours", type=float, help="ab start|sweep: the run's cap (default 8)")
    pr.add_argument("--levels", help="ab sweep: rising gpu_duty levels, comma-separated (default 0.1,0.2,0.35,0.5,...)")
    pr.add_argument("--reason")
    pr.add_argument("--yes", "-y", action="store_true")
    pr.set_defaults(fn=cmd_protection)
    r = sub.add_parser("release", help="build / keygen / sign / promote / list release bundles")
    r.add_argument("action", nargs="?", default="build", choices=["build", "keygen", "sign", "promote", "list"])
    r.add_argument("target", nargs="?", help="release id (sign, promote)")
    r.add_argument("--key", help=f"signing key path (default {key})")
    r.add_argument("--promote", action="store_true", help="sign: also make it current")
    r.add_argument("--rotate", action="store_true", help="keygen: replace an existing key (agents must be re-keyed)")
    r.add_argument("--reason")
    r.add_argument("--yes", action="store_true")
    r.add_argument("--show", action="store_true", help="sign: print what the signature vouches for and its sha256; sign nothing")
    r.add_argument("--expect-sha256", metavar="HEX", help="sign: sign only if the release bundle's sha256 is this one (from --show)")
    r.set_defaults(fn=cmd_release)
    cp = sub.add_parser("campaign", help="campaigns: every module's grouped work (list, show, pause, resume, cancel, download, ...)")
    cp.add_argument("action", choices=["list", "show", "pause", "resume", "cancel", "retry-failed", "weight", "priority",
                                       "rebind", "placement", "download"])
    cp.add_argument("id", nargs="?")
    cp.add_argument("value", nargs="?", help="weight/priority: the value; download: the directory (default <id>-artifacts)")
    cp.add_argument("--module")
    cp.add_argument("--platform", help="rebind: the platform token whose class the campaign's work moves to")
    cp.add_argument("--mix", help="placement: same-os, same-arch or same-platform (stricter only, before the first result)")
    cp.add_argument("--reason")
    cp.add_argument("--yes", "-y", action="store_true")
    cp.add_argument("--confirm")
    cp.set_defaults(fn=cmd_campaign)
    fo = sub.add_parser("folders", help="folders modules may read or write on nodes: list, map (signing mode: oarbank node sign)")
    fo.add_argument("action", choices=["list", "map"])
    fo.add_argument("what", nargs="?", help="map: a folder id")
    fo.add_argument("--access", choices=["read", "write"])
    fo.add_argument("--node", action="append", help="map: <node>=<path> (an empty path removes the node)")
    fo.add_argument("--reason")
    fo.add_argument("--yes", "-y", action="store_true")
    fo.set_defaults(fn=cmd_folders)
    hs = sub.add_parser("host-session", help="host sessions (commands outside the sandbox as a pooled local account): list, "
                                              "assign <node> <module>, unassign <node> <module>, pool set|remove|adopt|"
                                              "release|list (pools declared in the signed node statement)")
    hs.add_argument("action", choices=["list", "assign", "unassign", "pool"])
    hs.add_argument("words", nargs="*", help="assign|unassign: <node> <module>; list: [<node>]; pool set <node|group> "
                                             "<pool>, pool remove <node|group> <pool>, pool adopt|release <node> <pool>, "
                                             "pool list [<node>]")
    hs.add_argument("--node", help="list: one node")
    hs.add_argument("--pool", help="assign: the pool (the module's request names it; given, it must match)")
    hs.add_argument("--slots", type=int, help="pool set: slots, 1-8 (one local account each)")
    hs.add_argument("--modules", help="pool set: the modules the pool serves, comma-separated (default: any assigned)")
    hs.add_argument("--home-max-gb", type=float, help="pool set: the most a slot's home may hold, in GB")
    hs.add_argument("--json", action="store_true")
    hs.add_argument("--reason")
    hs.add_argument("--yes", "-y", action="store_true")
    hs.set_defaults(fn=cmd_host_session)
    on = sub.add_parser("open-network", help="the open network kill switch: status, disable|resume --node N | --all "
                                             "(containers of modules approved for open network lose it there)")
    on.add_argument("action", choices=["status", "disable", "resume"])
    on.add_argument("--node", help="one node")
    on.add_argument("--all", action="store_true", help="disable, resume: the whole fleet")
    on.add_argument("--json", action="store_true")
    on.add_argument("--reason")
    on.add_argument("--yes", "-y", action="store_true")
    on.set_defaults(fn=cmd_open_network)
    li = sub.add_parser("listener", help="inbound listeners: list, show <node> <key>, mappings (router mappings), set <node> "
                                         "<key> (the node's entry; signing mode: oarbank node sign), remove, probe (check "
                                         "from outside now), disable|resume --node N | --all (the kill switch)")
    li.add_argument("action", choices=["list", "show", "mappings", "set", "remove", "probe", "disable", "resume"])
    li.add_argument("target", nargs="?", help="a node (list and mappings: optional)")
    li.add_argument("key", nargs="?", help="the listener: <module>/<listener>")
    li.add_argument("--node", help="list, mappings: one node; disable, resume: this node")
    li.add_argument("--all", action="store_true", help="disable, resume: the whole fleet")
    li.add_argument("--external-port", type=int, help="set: the port to ask the router for")
    li.add_argument("--fallback", help="set: refuse | next_free:<a>-<b> | router_choice")
    li.add_argument("--mapping", choices=["auto", "pcp", "natpmp", "upnp", "manual", "none"])
    li.add_argument("--ipv6", choices=["auto", "off"])
    li.add_argument("--bind", help="set: default_route or an address of the node")
    li.add_argument("--internal-port", type=int, help="set: the local port (fixed, for a forward made by hand)")
    li.add_argument("--limit", action="append", metavar="KEY=VALUE",
                    help="set: lower one of the module's limits (max_conns, max_conns_per_ip, new_conns_per_ip_per_s, "
                         "idle_timeout_s, max_bytes_per_s); repeatable")
    li.add_argument("--allow", action="append", metavar="CIDR", help="set: only these client addresses (repeatable)")
    li.add_argument("--json", action="store_true")
    li.add_argument("--reason")
    li.add_argument("--yes", "-y", action="store_true")
    li.set_defaults(fn=cmd_listener)
    tl = sub.add_parser("tools", help="host tools: list (definitions, what each node found, each module's resolution), "
                                      "detect <node>, define <id>, delete <id> (a tool's path on a node: oarbank settings set "
                                      "tool.<id>.path <path> --node <node>)")
    tl.add_argument("action", nargs="?", choices=["list", "detect", "define", "delete"])
    tl.add_argument("what", nargs="?", help="detect: a node; define, delete: a tool id")
    tl.add_argument("--node", help="list: one node")
    tl.add_argument("--module", help="list: one module's Nodes matrix")
    tl.add_argument("--kind", choices=["jdk", "python", "executable"], help="define: the detector kind")
    tl.add_argument("--search", action="append", metavar="SCOPE=PATTERN",
                    help="define: an extra search pattern for fleet, darwin, linux or windows (repeatable)")
    tl.add_argument("--version-args", help="define, executable: the version command's arguments (default --version)")
    tl.add_argument("--version-regex", help="define, executable: the regex whose first group is the version")
    tl.add_argument("--wait", type=float, nargs="?", const=120.0, default=None,
                    help="detect: wait (default 120 s) until the node reports what it found, and print it")
    tl.add_argument("--json", action="store_true")
    tl.add_argument("--reason")
    tl.add_argument("--yes", "-y", action="store_true")
    tl.set_defaults(fn=cmd_tools)
    jc = sub.add_parser("join-code", help="a join code for new machines (single use and approved at once by default); "
                                          "join-code revoke <id> revokes one")
    jc.add_argument("action", nargs="?", choices=["create", "revoke"], default="create")
    jc.add_argument("target", nargs="?", help="revoke: the code's id (oarbank join-codes)")
    jc.add_argument("--label", help="the new node's name; it keeps it whatever host name its agent reports "
                                    "(default: the name the agent reports; ignored by multi-use codes)")
    jc.add_argument("--ttl", type=float, default=4 * 3600, help="seconds the code stays valid (default 4 h)")
    jc.add_argument("--uses", type=int, default=1, help="how many machines may join with it (default 1)")
    jc.add_argument("--approve", action=argparse.BooleanOptionalAction, default=None,
                    help="approve machines at once (default: yes for a single-use code, no for a multi-use one)")
    jc.add_argument("--system", action="store_true", help="suggest the system service (macOS: runs with no one logged in)")
    jc.add_argument("--containers", action="store_true", help="suggest container jobs (Windows installs WSL components)")
    jc.add_argument("--reason")
    jc.add_argument("--yes", action="store_true")
    jc.set_defaults(fn=cmd_join_code)
    jl = sub.add_parser("join-codes", help="outstanding join codes and the machines that used them")
    jl.add_argument("--all", action="store_true", help="also codes spent more than a day ago")
    jl.set_defaults(fn=cmd_join_codes)
    mc = sub.add_parser("cli", help="run a module's own CLI on the coordinator, sandboxed: oarbank cli <module> [args...]")
    mc.add_argument("module")
    mc.add_argument("args", nargs=argparse.REMAINDER)
    mc.set_defaults(fn=cmd_cli)
    md = sub.add_parser("mod", help="run a module's own operation: oarbank mod <module> <verb> [target] -p k=v | --json FILE")
    md.add_argument("module")
    md.add_argument("verb")
    md.add_argument("target", nargs="?")
    md.add_argument("--param", "-p", action="append")
    md.add_argument("--json", help="params: a JSON object or a path to a JSON file")
    md.add_argument("--reason")
    md.add_argument("--yes", "-y", action="store_true")
    md.add_argument("--confirm")
    md.add_argument("--dry-run", action="store_true")
    md.set_defaults(fn=cmd_mod)
    ds = sub.add_parser("dataset", help="datasets: upload a folder, download one, list, show, or register from a JSON file")
    ds.add_argument("action", choices=["upload", "download", "list", "show", "register"])
    ds.add_argument("what", nargs="?", help="upload: a folder; download and show: a dataset id; register: a JSON file")
    ds.add_argument("dest", nargs="?", help="download: the directory to write into (default: the dataset id)")
    ds.add_argument("--kind")
    ds.add_argument("--id", help="upload: the dataset id (default: <kind>:<folder>-<digest>)")
    ds.add_argument("--module", help="upload: the module the dataset belongs to (its kinds; default: the operator's)")
    ds.add_argument("--meta", action="append", help="upload: key=value (JSON values allowed)")
    ds.set_defaults(fn=cmd_dataset)
    al = sub.add_parser("alerts", help="alerts: list, ack/snooze/resolve (with a useful/noise verdict), precision review")
    al.add_argument("action", choices=["list", "ack", "snooze", "resolve", "precision"])
    al.add_argument("id", nargs="?")
    al.add_argument("--state", default="open")
    al.add_argument("--days", type=float, default=7.0)
    al.add_argument("--minutes", type=float, default=60.0)
    al.add_argument("--useful", action="store_true")
    al.add_argument("--noise", action="store_true")
    al.add_argument("--reason")
    al.set_defaults(fn=cmd_alerts)
    mo = sub.add_parser("module", help="module lifecycle: install a bundle, enable, canary, promote, rollback, disable, pin, "
                                       "purge what it left on nodes")
    mo.add_argument("action", choices=["list", "show", "ready", "install", "verify", "check", "approve", "enable", "canary", "promote", "rollback", "disable",
                                       "pin", "unpin", "uninstall", "purge"])
    mo.add_argument("--deep", action="store_true", help="check: also re-hash every module file")
    mo.add_argument("what", nargs="?", help="a bundle file (install); <name>@<version> (canary, pin, uninstall, approve; enable "
                                            "takes either form); <name> or <name>@<its canary version> (promote); <name> "
                                            "(rollback, disable, verify, check, show: where it runs, per platform; ready: what stands between it and "
                                            "running work, every module without a name; purge: delete what it left on a node "
                                            "where it is turned off)")
    mo.add_argument("--node", action="append", help="canary, pin or purge node (repeat for several canary nodes)")
    mo.add_argument("--all", action="store_true", help="purge: on every node where the module is turned off")
    mo.add_argument("--group", help="canary: on the members of this node group (as it stands when the canary starts)")
    mo.add_argument("--reason")
    mo.add_argument("--yes", action="store_true")
    mo.add_argument("--dry-run", action="store_true")
    mo.set_defaults(fn=cmd_module)
    wl = sub.add_parser("workload", help="workloads (long-running daemons the owner assigns to nodes): list, assign, unassign, "
                        "restart, logs [--follow]")
    wl.add_argument("action", choices=["list", "assign", "unassign", "restart", "logs"])
    wl.add_argument("workload", nargs="?", help="<module>/<workload>")
    wl.add_argument("--node", help="a node (hostname or id)")
    wl.add_argument("--module", help="list: one module's workloads only")
    wl.add_argument("--count", type=int, help="assign: place this many seats of a seat = \"fleet\" workload")
    wl.add_argument("--follow", action="store_true", help="logs: keep printing new lines")
    wl.add_argument("--json", action="store_true")
    wl.add_argument("--reason")
    wl.add_argument("--yes", action="store_true")
    wl.add_argument("--dry-run", action="store_true")
    wl.set_defaults(fn=cmd_workload)
    se = sub.add_parser("secret", help="module secrets, write-only: set (value from stdin or a no-echo prompt), clear, list")
    se.add_argument("action", choices=["set", "clear", "list"])
    se.add_argument("module")
    se.add_argument("name", nargs="?")
    se.add_argument("--node", help="a node's own value (hostname or id) instead of the module's")
    se.add_argument("--group", help="a node group's value: its members use it unless they have their own")
    se.add_argument("--reason")
    se.add_argument("--yes", action="store_true")
    se.set_defaults(fn=cmd_secret)
    co = sub.add_parser("coordinator", help="move the coordinator to another machine: status, prepare, move, cancel, finalize; "
                        "migrate: move a per-user coordinator to the system service")
    co.add_argument("action", choices=["status", "prepare", "move", "sign", "cancel", "finalize", "migrate"])
    co.add_argument("--export-keys", action="store_true", help="migrate: only export this person's Keychain keys into the "
                    "coordinator's file store (macOS)")
    co.add_argument("--home", help="migrate --export-keys: the per-user coordinator's home (default: from its LaunchAgent)")
    co.add_argument("--run", action="store_true", help="migrate: the root half (stop, copy, install, verify, retire)")
    co.add_argument("--user", help="migrate --run: whose per-user coordinator (when there are several)")
    co.add_argument("--build", help="migrate --run: the coordinator build the system services run (default: this one)")
    co.add_argument("--from-installer", action="store_true", help=argparse.SUPPRESS)
    co.add_argument("--status", action="store_true", help="migrate: what is installed and the migration record")
    co.add_argument("--owner-key", help="move/sign: the owner key file that signs the move (signing mode)")
    co.add_argument("--to", help="prepare: an enrolled node (hostname or node id) or http://host:port of a standby")
    co.add_argument("--timelock", help="move: wait before the cutover (default 24h; at least 15m, with --reason)")
    co.add_argument("--reason")
    co.add_argument("--force", action="store_true", help="move: do not let module blockers or failed module checks stop the move")
    co.add_argument("--confirm", help="the T3 confirmation (defaults to the target, or 'move')")
    co.add_argument("--yes", action="store_true", help="the move's own questions; never signs a move (--expect-sha256)")
    co.add_argument("--dry-run", action="store_true", help="sign: like --show")
    co.add_argument("--show", action="store_true", help="sign: print where the move takes the fleet, what changed since the "
                                                        "move you last signed and its sha256; sign nothing")
    co.add_argument("--expect-sha256", metavar="HEX", help="sign: sign only a move statement with this sha256 (from --show); "
                                                           "needed without a terminal, where --yes alone is refused")
    co.set_defaults(fn=cmd_coordinator)
    ow = sub.add_parser("owner", help="the owner key set (signing mode): show, set, disable, rescue-move")
    ow.add_argument("action", choices=["show", "set", "disable", "rescue-move"])
    ow.add_argument("--key", help=f"the primary owner key file (default {key})")
    ow.add_argument("--backup-key", help="set: the backup owner key file (created if missing; keep it offline)")
    ow.add_argument("--old-key", help="set: a key of the current set, when it is not in the new set")
    ow.add_argument("--rescue", action="append", help="set: a rescue location URL agents check when their coordinator is lost")
    ow.add_argument("--request", help="rescue-move: the new coordinator's rescue-request.json (rescue adopt)")
    ow.add_argument("--to-stable-id", help="rescue-move: the new coordinator's Tailscale stable node id (agents check it)")
    ow.add_argument("--out", help="rescue-move: the file to write")
    ow.add_argument("--reason"); ow.add_argument("--yes", action="store_true"); ow.add_argument("--dry-run", action="store_true")
    ow.add_argument("--show", action="store_true", help="rescue-move: print where the move takes the fleet and the request's "
                                                        "sha256; sign nothing (also --dry-run)")
    ow.add_argument("--expect-sha256", metavar="HEX", help="rescue-move: sign only if the request file has this sha256 "
                                                           "(from --show); needed without a terminal")
    ow.set_defaults(fn=cmd_owner)
    vm = sub.add_parser("vendor-metadata", help="mirror the vendor's TUF metadata for agents: upload <dir>")
    vm.add_argument("action", choices=["upload"])
    vm.add_argument("dir")
    vm.add_argument("--reason")
    vm.add_argument("--yes", action="store_true")
    vm.set_defaults(fn=cmd_vendor_metadata)
    cb = sub.add_parser("coordinator-build", help="coordinator builds for moves: list, upload, sign (owner key)")
    cb.add_argument("action", choices=["list", "upload", "sign"])
    cb.add_argument("what", nargs="?")
    cb.add_argument("--key", help=f"sign: the owner key (default {key})")
    cb.add_argument("--seq", type=int)
    cb.add_argument("--reason")
    cb.add_argument("--yes", action="store_true")
    cb.add_argument("--dry-run", action="store_true")
    cb.add_argument("--show", action="store_true", help="sign: print what the signature vouches for and its sha256; sign nothing")
    cb.add_argument("--expect-sha256", metavar="HEX", help="sign: sign only if the build's sha256 is this one (the archive you built: shasum -a 256)")
    cb.set_defaults(fn=cmd_coordinator_build)
    ac = sub.add_parser("account", help="console accounts: list, create, disable, enable, role, reset-totp, password")
    ac.add_argument("action", choices=["list", "create", "disable", "enable", "role", "reset-totp", "password"])
    ac.add_argument("name", nargs="?")
    ac.add_argument("--role", choices=["admin", "operator", "viewer"])
    ac.add_argument("--password", action="store_true", help="create: also set a password (asked for)")
    ac.add_argument("--reason")
    ac.add_argument("--yes", action="store_true")
    ac.add_argument("--dry-run", action="store_true")
    ac.set_defaults(fn=cmd_account)
    tk = sub.add_parser("token", help="personal access tokens: create, revoke")
    tk.add_argument("action", choices=["create", "revoke"])
    tk.add_argument("id", nargs="?", help="revoke: the token id")
    tk.add_argument("--account", help="create: for this account (default: yours)")
    tk.add_argument("--label")
    tk.add_argument("--role", choices=["admin", "operator", "viewer"])
    tk.add_argument("--days", type=float, default=90)
    tk.add_argument("--reason")
    tk.add_argument("--yes", action="store_true")
    tk.add_argument("--dry-run", action="store_true")
    tk.set_defaults(fn=cmd_token)
    co = sub.add_parser("console", help="console sign-in: oarbank console login [--account NAME] [--open]")
    co.add_argument("action", choices=["login"])
    co.add_argument("--account")
    co.add_argument("--console", help="the console's base URL (default: a link for localhost and one for each address of "
                                      "console_listen, e.g. http://100.64.0.1:7400)")
    co.add_argument("--open", action="store_true", help="open the link in the browser")
    co.set_defaults(fn=cmd_console)
    ag = sub.add_parser("agent", help="agent self-update: upload an oarbank-agent build, canary, promote, rollback, sign (no ssh)")
    ag.add_argument("action", choices=["list", "upload", "canary", "promote", "rollback", "sign"])
    ag.add_argument("what", nargs="?", help="an oarbank-agent binary (upload) or a build: sha256, prefix or version")
    ag.add_argument("--node", action="append", help="canary node (repeat for several)")
    ag.add_argument("--platform", help="promote, rollback: only this platform's channel, e.g. linux-amd64 (default: every platform)")
    ag.add_argument("--key", help=f"signing key (sign; default {key})")
    ag.add_argument("--seq", type=int, help="statement seq (sign; default: one above the highest signed agent build)")
    ag.add_argument("--reason")
    ag.add_argument("--yes", action="store_true")
    ag.add_argument("--dry-run", action="store_true")
    ag.add_argument("--show", action="store_true", help="sign: print what the signature vouches for and its sha256; sign nothing")
    ag.add_argument("--expect-sha256", metavar="HEX", help="sign: sign only if the build's sha256 is this one (the binary you built: shasum -a 256)")
    ag.set_defaults(fn=cmd_agent)
    up = sub.add_parser("update", help="fleet updates: import, sign and roll out a release to the coordinator and every node")
    up.add_argument("action", choices=["status", "releases", "import", "fetch", "sign", "plan", "start", "pause", "resume", "halt",
                                       "rollback", "skip", "hold", "unhold", "pin", "unpin", "coordinator"])
    up.add_argument("what", nargs="?", help="a release version, a directory (import), a node, or a rollout id")
    up.add_argument("version", nargs="?", help="pin: the release to pin the node to")
    up.add_argument("--fast", action="store_true", help="start: the fast policy (short bakes) for a critical release")
    up.add_argument("--rings", help="start, plan: only these rings, e.g. coordinator,canary")
    up.add_argument("--max-unavailable", type=int, help="start, plan: nodes updating at once in every node ring")
    up.add_argument("--local", action="store_true", help="import: the directory is on the coordinator's machine (no upload)")
    up.add_argument("--until", help="hold, pin: when it expires (ISO 8601; default never)")
    up.add_argument("--key", help=f"sign: the owner key (default {key})")
    up.add_argument("--reason", help="hold, pin: why (also the audit record's reason)")
    up.add_argument("--yes", action="store_true")
    up.add_argument("--dry-run", action="store_true")
    up.add_argument("--show", action="store_true", help="sign: print what the signature vouches for and its sha256; sign nothing")
    up.add_argument("--expect-sha256", metavar="HEX", help="sign: sign only if the manifest's sha256 is this one (oarbank-fleet-<v>.json from the release: shasum -a 256)")
    up.set_defaults(fn=cmd_update)
    sub.add_parser("modules").set_defaults(fn=lambda a: [print(f"{m['name']:<12} v{m['version']} requires={m['requires']} "
                                                               f"{'enabled' if m['enabled'] else 'disabled'}") for m in api("GET", "/api/v1/modules")])
    v = sub.add_parser("verify", help="check protocol invariants and fleet health (exit 1 on violations)")
    v.add_argument("--strict", action="store_true", help="also fail on warnings")
    v.set_defaults(fn=cmd_verify)
    o = sub.add_parser("op", help="run any operation from the registry (see `oarbank ops`)")
    o.add_argument("op")
    o.add_argument("target", nargs="?")
    o.add_argument("--param", "-p", action="append", help="key=value (value parsed as JSON when possible)")
    o.add_argument("--json", help="params as a JSON object")
    o.add_argument("--reason", help="or OARBANK_REASON")
    o.add_argument("--yes", "-y", action="store_true")
    o.add_argument("--confirm", help="T3: the resource name")
    o.add_argument("--if-match", type=int)
    o.add_argument("--dry-run", action="store_true", help="preview only (exit 2 when there are changes)")
    o.set_defaults(fn=cmd_op)
    sub.add_parser("ops", help="list operations with their tier and reason policy").set_defaults(
        fn=lambda a: [print(f"{x['id']:<32} {x['tier']}  reason:{x['reason_policy']:<9} {x['summary']}")
                      for x in api("GET", "/api/v1/ops")])
    ex = sub.add_parser("explain", help="why is a job pending / a node not taking work (the claim path's own predicates)")
    ex.add_argument("kind", choices=["job", "node"])
    ex.add_argument("id")
    ex.add_argument("--json", action="store_true")
    ex.set_defaults(fn=cmd_explain)
    au = sub.add_parser("audit", help="audit log: list or verify the hash chain and signed digests")
    au.add_argument("action", choices=["log", "verify"], nargs="?", default="log")
    au.add_argument("--limit", type=int, default=50)
    au.add_argument("--op")
    au.add_argument("--target")
    au.add_argument("--against", help="verify against an off-host copy of audit/digests.jsonl")
    au.set_defaults(fn=cmd_audit)
    for name, opid in (("pause", "fleet.pause"), ("halt", "fleet.halt"), ("resume", "fleet.resume")):
        fp = sub.add_parser(name, help=f"{opid} (whole fleet)")
        fp.add_argument("--all", action="store_true", required=True)
        fp.add_argument("--reason")
        fp.add_argument("--yes", "-y", action="store_true")
        fp.set_defaults(fn=lambda a, opid=opid: print(json.dumps(run_op(opid, "fleet", reason=a.reason, yes=a.yes), indent=1)))
    return ap


def main():
    a = parser().parse_args()
    if a.cmd == "node" and a.action == "policy" and a.value:
        a.kv = [a.value] + a.kv
    a.fn(a)


if __name__ == "__main__":
    main()
