"""A module's readiness checklist: "Getting this module running", computed from the fleet's real state.

An owner who installed, approved and enabled a module sees it "ready" while nothing can run: its releases wait for
the owner's signature, no node has a host tool it asks for in a version it accepts, no node reports a capability or a
pool its stages need. This walks the whole path, one step after another, each with its status, the reason and the
exact action (an operation the console offers as a button or a link, and the command):

  installed -> sandbox grants approved -> enabled -> required settings (the keys its manifest marks required, set for
  the fleet or on each node) -> where it runs (the fleet's platforms it supports) -> release
  built per platform -> release signed and current per platform -> host tools on the nodes (per request, how many
  nodes resolve it and why the others do not) -> nodes that can run each stage (and why the others cannot) ->
  certified nodes -> next: the module's own operations.

Statuses: `done`; `blocked` (the owner must act); `waiting` (the fleet is working on it, or an earlier step must be
done first); `next` (the operations to start work with). The console renders it on the module's page and, compact, on
the Modules page; `oarbank module ready <name>` prints it. Read-only: nothing here writes.
"""
import json
import time
from pathlib import Path

from oarbank_sdk import platform as pf
from oarbank_sdk import portable

from . import config as C
from . import containers, hostsessions, modsandbox, modstore, platforms, predicates, releases
from .db import DB, jl

OS_NAMES = {"darwin": "macOS", "linux": "Linux", "windows": "Windows"}
CONTAINER_FIX = {"darwin": "install Colima and Docker on it (`brew install colima docker`); the agent runs its own Colima profile",
                 "linux": "install rootless Podman (or Docker Engine) on it",
                 "windows": "enable WSL containers on it (the agent's WSL containers session)"}
EXCLUSION_WORDS = {
    "TOOL_NOT_FOUND": "{tools}",
    "TOOL_VERSION_UNMET": "{tools}",
    "TOOL_REFUSED": "{tools}",
    "OS_VERSION_UNSUPPORTED": "{os} {os_version} is not a version it supports",
    "FOLDER_UNAVAILABLE": "it does not provide a folder the module asks for",
    "SANDBOX_BACKEND_MISSING": "its agent cannot sandbox module processes",
    "CAPABILITY_NOT_ENFORCED": "its sandbox cannot enforce {gaps}",
    "AGENT_TOO_OLD": "its agent {have} is older than the module needs ({need})",
    "GPU_API_MISSING": "its host has no GPU API the runner needs",
}
MODULE_STATES = {"certifying": "not certified yet: running goldens", "doctor_failed": "the module's doctor fails",
                 "golden_failed": "golden jobs failed", "undetected": "the node cannot run it (doctor: undetected)",
                 "revoked": "revoked after a golden mismatch", "no_golden": "no golden jobs for this node class",
                 "disabled": "turned off on this node"}


def _op_id(name: str, verb: str) -> str:
    return f"mod.{name.replace('-', '_')}.{verb}"


def _step(id_, title, status, reason, actions=(), items=()):
    return {"id": id_, "title": title, "status": status, "reason": reason, "actions": list(actions), "items": list(items)}


def _act(label, op=None, target=None, href=None, command=None, params=None):
    return {k: v for k, v in {"label": label, "op": op, "target": target, "href": href, "command": command,
                              "params": params}.items() if v is not None}


def _plural(n, word, many=None):
    return f"{n} {word if n == 1 else (many or word + 's')}"


def _containers_why(facts: dict, os_: str | None) -> str:
    """Why a node offers no `containers` pool, with what fixes it, from its facts' `containers` report: each missing
    piece the agent names (`[{what, detail, fix}]`, docs/protocol.md) with its own fix, else the OS's general fix."""
    c = (facts or {}).get("containers") or {}
    general = CONTAINER_FIX.get(os_, "install a container runtime on it")
    if not c.get("runtime"):
        return f"no container runtime reported: {general}"
    missing = [m for m in c.get("missing") or [] if isinstance(m, dict) and m.get("what")]
    head = f"no ready container runtime ({c['runtime']} {c.get('state') or 'not ready'}"
    if not missing:
        return f"{head}): {general}"
    return f"{head}: missing {', '.join(m['what'] for m in missing)}): " + "; ".join(
        f"{m['what']}: {m.get('fix') or m.get('detail') or general}" for m in missing)


def _module_reasons(db: DB, man, node: dict, name: str) -> list[str]:
    """Why no stage of this module may run on this node (its exclusion, modsandbox.exclusion), with the fix; the node's
    platform is supported."""
    from . import tools
    code = modsandbox.exclusion(db, man, node, name)
    if not code:
        return []
    plat = platforms.node_platform(node)
    os_ = portable.split_platform(plat)[0] if plat else None
    facts = json.loads(node.get("facts_json") or "{}")
    miss = tools.unmet(db, man, node, name) if code in tools.CODES.values() else None
    return [EXCLUSION_WORDS.get(code, code).format(
        os=OS_NAMES.get(os_, os_), tools=miss[1] if miss else "a host tool", os_version=platforms.os_version(facts) or "?",
        gaps=", ".join(platforms.sandbox_gaps(man, facts)), have=node.get("agent_version") or "?", need=man.requires.agent or "?")
        + (" (stages that need no certification still run)" if code in tools.CODES.values() else "")]


def _stage_reasons(name: str, stage, node: dict, tool_ids: set, has_release: bool, man=None) -> list[str]:
    """Why this node cannot run this stage beyond the module's own exclusion (empty: it can), each with what fixes it."""
    out = []
    plat = platforms.node_platform(node)
    os_ = portable.split_platform(plat)[0] if plat else None
    facts = json.loads(node.get("facts_json") or "{}")
    if stage.requires.platforms and plat not in stage.requires.platforms:
        return [f"stage {stage.name} runs only on {', '.join(stage.requires.platforms)}"]
    have = predicates.node_capabilities(node, name)
    for cap in stage.requires.capabilities:
        if cap in have:
            continue
        hint = f"; install {cap} on the node (the host tool {cap})" if cap in tool_ids else ""
        if not has_release:
            out.append(f"{cap} not reported yet (a node checks it once it runs the release with this module){hint}")
        else:
            out.append(f"{cap} not reported (the module's {cap} probe or service does not find it){hint}")
    pools = predicates_pools(node)
    need = {**{p: 1 for p in stage.requires.needs_pools}, **dict(stage.requires.pools)}
    # a stage reserves the core pool `host_session`; a node offers the module's account pool as `host_session:<pool>`
    # (hostsessions.translate, as claim and explain count it)
    hs = hostsessions.request_of(man) if man is not None else None
    if hs and hostsessions.POOL in need:
        need[hostsessions.pool_key(hs["pool"])] = need.pop(hostsessions.POOL)
    missing = hostsessions.missing_images(node, hs)[1] if hostsessions.GUEST_POOL in need else []
    if missing:                                      # without an image the node offers no guest: the image is the reason
        need.pop(hostsessions.GUEST_POOL)
        out.append(f"no macOS guest image {', '.join(missing)} on this node: build "
                   f"{'it' if len(missing) == 1 else 'them'} there ("
                   + "; ".join(f"`sudo oarbank-node macos-guest build {i}`" for i in missing) + ")")
    for p, k in sorted(need.items()):
        if int(pools.get(p, 0)) >= int(k):
            continue
        if hostsessions.pool_of(p):
            have = int(pools.get(p, 0))
            out.append(f"no host-session pool {hostsessions.pool_of(p)} assigned to {name} on this node"
                       + (f" ({have} of {k} slots)" if have else "")
                       + f": declare it (`oarbank host-session pool set <node> {hostsessions.pool_of(p)} --slots N`) and "
                       f"assign it (`oarbank host-session assign <node> {name} --pool {hostsessions.pool_of(p)}`), "
                       "then sign the node's statement")
            continue
        if p in ("containers", "gpu") and containers.mode(node) == "off":
            out.append("containers are off on this node (containers = off): its container stages run elsewhere and it "
                       "certifies its other stages only; set containers to on_demand or always there to run them")
            break
        if p == "containers":
            out.append(_containers_why(facts, os_))
        else:
            out.append(f"no {p} pool" + (f" ({k} needed)" if k > 1 else ""))
    res = stage.requires.resources
    mem = facts.get("memory_gb")
    if mem is not None and float(mem) < res.mem_gb:
        out.append(f"has {float(mem):g} GB of memory; the stage needs {res.mem_gb:g} GB")
    cores = platforms.cores(facts)
    if cores and cores < res.cpu:
        out.append(f"has {cores} cores; the stage needs {res.cpu:g}")
    from . import nodepolicy
    from .settings.apply import flat_values
    cpu = (stage.for_platform(plat) if plat else stage).requires.resources.cpu
    short = nodepolicy.slot_budget_short(flat_values(node).get("max_slots"), cpu, stage.name)
    if short:
        out.append(short)
    return out


def predicates_pools(node: dict) -> dict:
    from . import core
    return core._node_pools_possible(node)


def _group(rows: list[tuple[str, list[str]]]) -> list[dict]:
    """[(host, reasons)] -> [{reasons, nodes}], nodes with the same reasons together."""
    out = {}
    for host, reasons in rows:
        out.setdefault(tuple(reasons), []).append(host)
    return [{"reasons": list(r), "nodes": hosts} for r, hosts in out.items()]


def _settings_step(db: DB, name: str, man, nodes: list[dict], needs: list) -> dict:
    """"Required settings": the keys the module's settings schema marks required, with a value for the fleet or, for a
    node setting, on every node of a platform it supports; the nodes still missing one, grouped by what they miss."""
    from .settings import modkeys
    from .settings import resolve as V
    snap = V.snapshot(db)
    keys = [k for k in modkeys.declared(db, name) if k.required]
    href = f"/modules/{name}/settings"
    if not keys:
        n = len(modkeys.declared(db, name))
        return _step("settings", "Required settings", "done", f"it declares {_plural(n, 'setting')}, none required" if n else
                     "it declares no settings", [_act("Settings", href=href)] if n else [])
    fleet_missing = set(modkeys.unset(snap, None, name))
    mine = [n for n in nodes if platforms.node_platform(n) in man.requires.platforms]
    per_node = {n["hostname"]: modkeys.unset(snap, n, name) for n in mine}
    short = [(h, [f"{k} not set here" for k in miss]) for h, miss in per_node.items() if miss]
    cmd = lambda k: f"oarbank settings set {k} <value> --module {name}"
    items, blocking = [], []
    for k in keys:
        lacking = [h for h, miss in per_node.items() if k.name in miss]
        if k.name not in fleet_missing:
            items.append({"status": "done", "text": f"{k.label} ({k.name}): set for the fleet"})
            continue
        if k.scope == "fleet" or (mine and len(lacking) == len(mine)) or not mine:
            blocking.append(k.name)
            items.append({"status": "blocked", "text": f"{k.label} ({k.name}, a {k.scope} setting): no value"
                          + (" on any node" if k.scope == "node" and mine else ""), "command": cmd(k.name)})
        else:
            items.append({"status": "waiting" if lacking else "done",
                          "text": f"{k.label} ({k.name}): no fleet value; set on {len(mine) - len(lacking)} of "
                                  f"{_plural(len(mine), 'node')}" + (f", missing on {', '.join(lacking)}" if lacking else "")})
    if short:
        items.append({"status": "waiting", "text": f"{len(short)} of {_plural(len(mine), 'node')}: {name}'s work waits there "
                      "(SETTINGS_NOT_SET)", "groups": _group(short)})
    if blocking:
        needs.append(f"set {', '.join(blocking)}")
        return _step("settings", "Required settings", "blocked",
                     f"{name} needs {', '.join(blocking)} before its work runs (SETTINGS_NOT_SET): set "
                     f"{'it' if len(blocking) == 1 else 'them'} in its Settings tab",
                     [_act("Set in Settings", href=href, command=cmd(blocking[0]))], items)
    if short:
        return _step("settings", "Required settings", "done", f"every required setting has a value, except on "
                     f"{_plural(len(short), 'node')} where its work waits", [_act("Settings", href=href)], items)
    return _step("settings", "Required settings", "done", f"every required setting has a value ({', '.join(k.name for k in keys)})",
                 [_act("Settings", href=href)], items)


def module(db: DB, name: str, now: float | None = None, version: str | None = None) -> dict | None:
    """The checklist of one installed module: {name, version, state, summary, needs, steps}: of its current version, or
    of `version` (an installed one that is not in use yet, such as the fix for what blocks the current one)."""
    from oarbank_sdk import manifest as mf
    now = now or time.time()
    rows = modstore.installed(db, name)
    if not rows:
        return None
    ch = modstore.channel(db, name)
    if version is not None and not any(r["version"] == version for r in rows):
        return None
    ver = version or ch["current"] or rows[-1]["version"]
    rec = next((r for r in rows if r["version"] == ver), rows[-1])
    man = mf.load(Path(rec["path"]) / "oarbank-module.toml")
    steps, needs = [], []
    in_use = ch["current"] is None or ver == ch["current"]
    # an installed version newer than the one in use: what to do next is usually to move to it
    newer = None if not in_use or not ch["current"] else max(
        (r["version"] for r in rows if modstore._ver(r["version"]) > modstore._ver(ch["current"])),
        key=modstore._ver, default=None)

    # 1. installed
    steps.append(_step("installed", "Installed", "done", f"{name} {ver} installed by {rec['installed_by']}"))
    if newer:
        steps.append(_step("newer", "Newer version installed", "next",
                           f"{name} {newer} is installed and not in use: its own checklist says what stands between it and "
                           "running work (approving its grants, enabling it, its tools on the nodes)",
                           [_act(f"Checklist of {newer}", href=f"/modules/{name}?version={newer}#readiness",
                                 command=f"oarbank module ready {name}@{newer}")]))

    # 2. sandbox grants
    st = modsandbox.status(db, name, ver)
    if not st["requests"]:
        steps.append(_step("grants", "Sandbox grants approved", "done", "it requests no sandbox grants"))
    elif st["approved"]:
        steps.append(_step("grants", "Sandbox grants approved", "done", modsandbox.describe(st["requests"])))
    else:
        needs.append("approve its grants")
        steps.append(_step("grants", "Sandbox grants approved", "blocked",
                           f"it requests {modsandbox.describe(st['requests'])}; nothing of it runs on a node until you approve",
                           [_act("Review grants…", op="modules.approve", target=f"{name}@{ver}",
                                 command=f"oarbank module approve {name}@{ver}")]))
    granted = not st["requests"] or st["approved"]

    # 3. enabled
    enabled = in_use and bool(ch["current"]) and not ch["disabled"]
    nodes = [n for n in db.q("SELECT * FROM nodes WHERE lifecycle NOT IN ('retired') ORDER BY hostname")]
    if not in_use:
        needs.append(f"enable {ver}")
        steps.append(_step("enabled", "Enabled", "blocked" if granted else "waiting",
                           f"{ver} is installed but not in use (current: {ch['current']}"
                           + (", switched off by the kill switch" if ch["disabled"] else "") + "): enable it to make it the "
                           "current version on every node, or canary it on a few nodes first"
                           + ("" if granted else "; approve its grants first"),
                           [_act(f"Enable {ver}", op="modules.enable", target=f"{name}@{ver}",
                                 command=f"oarbank module enable {name}@{ver}"),
                            _act("Canary", command=f"oarbank module canary {name}@{ver} --node <node>")]))
    elif enabled:
        steps.append(_step("enabled", "Enabled", "done", f"{ver} is the current version on every node"))
    elif ch["current"] and ch["disabled"]:
        needs.append("re-enable it")
        steps.append(_step("enabled", "Enabled", "blocked", "the kill switch disabled it fleet-wide",
                           [_act("Re-enable", op="modules.enable", target=name, command=f"oarbank module enable {name}")]))
    else:
        needs.append("enable it")
        steps.append(_step("enabled", "Enabled", "blocked" if granted else "waiting",
                           "installing enables nothing" + ("" if granted else "; approve its grants first"),
                           [_act("Enable", op="modules.enable", target=f"{name}@{ver}", command=f"oarbank module enable {name}@{ver}")]))

    # 3b. required settings: keys the module marks required need a value before its work runs (SETTINGS_NOT_SET)
    steps.append(_settings_step(db, name, man, nodes, needs))

    # 4. where it runs
    by_plat = {}
    for n in nodes:
        by_plat.setdefault(platforms.node_platform(n) or "?", []).append(n)
    supported = [p for p in sorted(by_plat) if p in man.requires.platforms]
    items = []
    for p in sorted(by_plat):
        hosts = [n["hostname"] for n in by_plat[p]]
        if p in supported:
            off = [n["hostname"] for n in by_plat[p] if not (n["last_heartbeat_at"] and now - n["last_heartbeat_at"] < C.OFFLINE_AFTER)]
            items.append({"status": "done", "text": f"{p}: {_plural(len(hosts), 'node')} ({', '.join(hosts)})"
                          + (f"; offline now: {', '.join(off)}" if off else "")})
        else:
            why = pf.resolve(man.requires.unsupported.runner, p) if p != "?" else None
            items.append({"status": "skipped", "text": f"{p}: not a platform it supports ({', '.join(hosts)})"
                          + (f": {why}" if why else "") + "; these nodes are not counted below"})
    if supported:
        steps.append(_step("platforms", "Where it runs", "done",
                           f"it runs on {', '.join(man.requires.platforms)}; the fleet has {', '.join(supported)}", items=items))
    else:
        needs.append(f"a node of {' or '.join(man.requires.platforms)}")
        steps.append(_step("platforms", "Where it runs", "blocked",
                           f"no node of a platform it supports ({', '.join(man.requires.platforms)}): add one",
                           [_act("Add machine…", href="/add-machine")], items))

    # 5. and 6. releases, per supported platform
    def has(row):
        return bool(row) and (jl(row["composition_json"], {}) or {}).get(name, {}).get("version") == ver
    built, signed, awaiting = [], [], releases.awaiting(db)
    rel_rows = {}
    for p in supported:
        cur = db.one("SELECT * FROM releases WHERE platform=? AND status='current'", (p,))
        cand = next((r for r in db.q("SELECT * FROM releases WHERE platform=? AND status IN ('current','candidate') "
                                     "ORDER BY created_at DESC", (p,)) if has(r)), None)
        rel_rows[p] = (cur, cand)
        if has(cur):
            built.append({"status": "done", "text": f"{p}: {cur['release_id']}"})
            signed.append({"status": "done", "text": f"{p}: {cur['release_id']} is current"})
        elif cand:
            built.append({"status": "done", "text": f"{p}: {cand['release_id']}"})
            if releases.needs_signature(db, cand):
                holds = ", ".join(releases.contents(cand["composition_json"]))
                signed.append({"status": "blocked", "sign": True, "text": f"{p}: {cand['release_id']} ({holds}) waits for your signature",
                               "command": f"oarbank release sign {cand['release_id']} --promote"})
            else:
                signed.append({"status": "blocked", "text": f"{p}: {cand['release_id']} is signed but not current",
                               "command": f"oarbank release promote {cand['release_id']}", "op": "releases.promote",
                               "target": cand["release_id"]})
        else:
            built.append({"status": "blocked" if enabled else "waiting", "text": f"{p}: no release with {name} {ver} yet"})
            signed.append({"status": "waiting", "text": f"{p}: after its release is built"})
    others = [a for a in awaiting if a["platform"] not in supported]
    for a in others:      # releases of the fleet's other platforms: their nodes need them to become ready at all
        signed.append({"status": "blocked", "sign": True, "text": f"{a['platform']}: {a['release_id']} "
                       f"({', '.join(a.get('modules') or [])}) waits for your signature too "
                       f"(its nodes need it to become ready; {name} does not run there)", "command": a["command"]})
    if not enabled:
        steps.append(_step("built", "Release built per platform", "waiting", "after it is enabled: a release is the bundle of the "
                           "enabled modules, built for each platform of the fleet", items=built))
    elif any(i["status"] != "done" for i in built):
        needs.append("build its releases")
        steps.append(_step("built", "Release built per platform", "blocked", "a platform has no release with this version",
                           [_act("Build releases", op="releases.build", target="release", command="oarbank release build")], built))
    else:
        steps.append(_step("built", "Release built per platform", "done", "every platform it runs on has its release", items=built))
    to_sign = [i for i in signed if i["status"] == "blocked"]
    if not enabled or not supported:
        steps.append(_step("signed", "Release signed and current per platform", "waiting", "after its releases are built",
                           items=signed))
    elif to_sign:
        n_sign = sum(1 for i in to_sign if i.get("sign"))
        needs.append(f"sign {_plural(n_sign, 'release')}" if n_sign else "promote its releases")
        steps.append(_step("signed", "Release signed and current per platform", "blocked",
                           "nothing reaches a node before the owner signs its release offline: run each command on the machine "
                           "that holds the owner key", [_act("Releases in Settings", href="/settings#releases",
                                                             command="oarbank release list")], signed))
    elif any(i["status"] != "done" for i in signed):
        steps.append(_step("signed", "Release signed and current per platform", "waiting", "its releases are being built",
                           items=signed))
    else:
        steps.append(_step("signed", "Release signed and current per platform", "done", "nodes install it on their next "
                           "heartbeat", items=signed))

    # 7. host tools: per request, the nodes of a supported platform that resolve it, and why the others do not
    from . import tools as T
    tool_ids = {t.id for t in man.sandbox.tools}
    mine = [n for n in nodes if platforms.node_platform(n) in supported]
    titems, short, unknown, old_agents = [], [], [], set()
    for row in T.resolution(db, name, man, mine):
        need = row["need"]
        if row["unknown"]:
            unknown.append(row["request"]["id"])
            titems.append({"status": "blocked", "text": f"{need}: this fleet defines no tool {row['request']['id']!r}: the module "
                           "asks for an unknown tool id and needs a new module version (or an admin defines the tool)",
                           "href": f"/settings?tool={row['request']['id']}#tools"})
            continue
        ok_n = len(row["ok"])
        text = f"{need}: {ok_n} of {_plural(len(mine), 'node')}" + (f" ({', '.join(row['ok'])})" if row["ok"] else "")
        titems.append({"status": "done" if ok_n else "blocked", "text": text,
                       "groups": _group([(h, [why]) for h, why, _ in row["failed"]]),
                       "counts": {c: sum(1 for _, _, x in row["failed"] if x == c) for c in sorted({x for _, _, x in row["failed"]})}})
        if not ok_n:
            short.append(row["request"]["id"])
            if row["old_agents"] and len(row["old_agents"]) == len(row["failed"]):
                old_agents.update(row["old_agents"])
    if not man.sandbox.tools:
        steps.append(_step("tools", "Host tools on the nodes", "done", "it asks for no host tools"))
    elif unknown:
        needs.append(f"{newer} (installed), which replaces this version" if newer else
                     f"a new version (unknown tool {', '.join(unknown)})")
        steps.append(_step("tools", "Host tools on the nodes", "blocked",
                           f"it asks for {', '.join(repr(u) for u in unknown)}, which this fleet does not define: tool ids name "
                           "the fleet's tool definitions (jdk, python, or one an admin defines), not paths; publish a new "
                           "module version that asks for a defined tool with a version constraint",
                           [_act(f"Define {u} in Settings → Tools", href=f"/settings?tool={u}#tools") for u in unknown], titems))
    elif short and mine and old_agents:
        needs.append(f"agent updates ({_plural(len(old_agents), 'node')})")
        steps.append(_step("tools", "Host tools on the nodes", "blocked",
                           f"no node reports {', '.join(short)}: {', '.join(sorted(old_agents))} "
                           f"run{'s' if len(old_agents) == 1 else ''} an agent that predates host tools; update "
                           f"{'it' if len(old_agents) == 1 else 'them'} and each reports the tools it finds when it connects",
                           [_act("Agent updates", href="/agent")], titems))
    elif short and mine:
        needs.append(f"{', '.join(short)} on a node")
        steps.append(_step("tools", "Host tools on the nodes", "blocked",
                           "no node has an installation it accepts: install one (the command per node), set a path on a node, "
                           "or add a search path for its OS", [_act("Host tools per node", href=f"/modules/{name}/nodes")], titems))
    elif not mine:
        steps.append(_step("tools", "Host tools on the nodes", "waiting", "after the fleet has a node of a platform it supports",
                           items=titems))
    else:
        steps.append(_step("tools", "Host tools on the nodes", "done",
                           "every host tool it asks for resolves on at least one node", items=titems))

    # 8. nodes that can run each stage, and 9. certified
    comp_of = {r["release_id"]: r for r in db.q("SELECT release_id, composition_json FROM releases")}
    capable_by_stage, sitems, citems = {}, [], []
    online = {n["node_id"]: bool(n["last_heartbeat_at"] and now - n["last_heartbeat_at"] < C.OFFLINE_AFTER) for n in nodes}
    excluded = {n["node_id"]: _module_reasons(db, man, n, name) for n in mine}
    if any(excluded.values()):
        sitems.append({"status": "blocked", "stage": "", "needs": "", "text": "every stage: these nodes may run none of it",
                       "groups": _group([(n["hostname"], excluded[n["node_id"]]) for n in mine if excluded[n["node_id"]]])})
    for stg in man.job_stages():                          # the cleanup stage runs on no node as a job
        reasons, capable = [], []
        for n in mine:
            why = _stage_reasons(name, stg, n, tool_ids, has(comp_of.get(n.get("release_id") or "")), man)
            if why:
                reasons.append((n["hostname"], why))
            elif not excluded[n["node_id"]]:
                capable.append(n)
        capable_by_stage[stg.name] = capable
        req = [*stg.requires.capabilities, *(f"{p} pool" for p in sorted({**dict(stg.requires.pools),
                                                                          **{x: 1 for x in stg.requires.needs_pools}}))]
        cpu = stg.requires.resources.cpu
        req.append(f"{cpu:g} core{'' if cpu == 1 else 's'}, {stg.requires.resources.mem_gb:g} GB")
        off = [n["hostname"] for n in capable if not online[n["node_id"]]]
        sitems.append({"status": "done" if capable else "blocked", "stage": stg.name, "needs": ", ".join(req),
                       "text": f"{stg.name}{' (bootstrap)' if stg.bootstrap else ''}: {len(capable)} of {_plural(len(mine), 'node')}"
                       + (f" ({', '.join(n['hostname'] for n in capable)})" if capable else "")
                       + (f"; offline now: {', '.join(off)}" if off else "")
                       + ("; the nodes above may run none of it" if not capable and not reasons and any(excluded.values()) else ""),
                       "groups": _group(reasons)})
        cert, waiting_on = [], []
        for n in capable:
            s = (jl(n.get("modules_json"), {}) or {}).get(name, {}).get("state")
            ok = s == "certified" or (stg.bootstrap and s == "certifying")
            (cert if ok else waiting_on).append((n["hostname"], MODULE_STATES.get(s, "not doctored yet") if not ok else ""))
        citems.append({"status": "done" if cert else "waiting", "stage": stg.name,
                       "text": f"{stg.name}: {len(cert)} certified" + (f" ({', '.join(h for h, _ in cert)})" if cert else ""),
                       "groups": _group([(h, [w]) for h, w in waiting_on])})
    lacking = [s for s, c in capable_by_stage.items() if not c]
    if not supported:
        steps.append(_step("nodes", "Nodes that can run it", "waiting", "after the fleet has a node of a platform it supports",
                           items=sitems))
    elif lacking:
        needs.append("a node for every stage" if len(lacking) == len(man.job_stages()) > 1 else f"a node for {', '.join(lacking)}")
        steps.append(_step("nodes", "Nodes that can run it", "blocked",
                           f"no node meets what {_plural(len(lacking), 'stage')} ({', '.join(lacking)}) require{'s' if len(lacking) == 1 else ''}: "
                           "the reasons per node say what to install or set", items=sitems))
    else:
        steps.append(_step("nodes", "Nodes that can run it", "done", "every stage has a node that meets its requirements",
                           items=sitems))
    uncert = [i["stage"] for i in citems if i["status"] != "done"]
    if lacking or not supported or not enabled:
        steps.append(_step("certified", "Certified nodes", "waiting", "after nodes can run it: they certify by running its "
                           "golden jobs", items=citems))
    elif uncert:
        steps.append(_step("certified", "Certified nodes", "waiting",
                           f"no certified node yet for {', '.join(uncert)}: the nodes run its golden jobs (a module whose "
                           "goldens need its datasets certifies after its bootstrap operation)", items=citems))
    else:
        steps.append(_step("certified", "Certified nodes", "done", "every stage has a certified node", items=citems))

    # 10. next: the module's own operations, in manifest order
    ops = [{"verb": o.verb, "title": o.title, "op": _op_id(name, o.verb), "tier": o.effective_tier(), "target": o.target,
            "min_role": o.min_role,
            "has_params": bool(o.params_schema),
            "command": f"oarbank op {_op_id(name, o.verb)}" + (" --json '{…}'" if o.params_schema else "")}
           for o in man.operations]
    first = [o for o in ops if o["target"] == "none"][:2]
    pages = [{"title": d.title, "href": f"/modules/{name}" if d.slot == "module.overview" else f"/m/{name}/{d.id}"}
             for d in man.ui.pages]
    if ops:
        steps.append(_step("next", "Start work", "next",
                           ("start with " + " then ".join(f"{o['title']} ({o['verb']})" for o in first) if first else
                            "its operations") + ": on its own pages, or with `oarbank op`",
                           [_act(p["title"], href=p["href"]) for p in pages][:4], items=ops))
    else:
        steps.append(_step("next", "Start work", "next", "it declares no operations: its pages and campaigns start its work",
                           [_act(p["title"], href=p["href"]) for p in pages][:4]))

    blocked = [s for s in steps if s["status"] == "blocked"]
    waiting = [s for s in steps if s["status"] == "waiting"]
    state = "blocked" if blocked else ("waiting" if waiting else "ready")
    summary = ("needs: " + ", ".join(needs) if needs else
               f"waiting: {waiting[0]['title'].lower()}" if waiting else
               "ready" + (f": start with {first[0]['title']}" if first else ""))
    return {"name": name, "version": ver, "state": state, "summary": summary, "needs": needs, "steps": steps,
            "operations": ops}


def all_modules(db: DB, now: float | None = None) -> list[dict]:
    """Every installed module's checklist."""
    names = [r["name"] for r in db.q("SELECT DISTINCT name FROM modules ORDER BY name")]
    return [m for m in (module(db, n, now) for n in names) if m]
