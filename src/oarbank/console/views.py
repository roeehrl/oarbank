"""View models for the console pages: pure functions over a read-only reader (q/one/get_state).

Hot pages (the fleet home) render from the snapshot built by state.ConsoleState; drill-down pages call
these with a pooled read connection. Nothing here writes; module views are materialized by oarbankd, so the
console never runs module code.
"""
import json
from pathlib import Path
import time
from types import SimpleNamespace

from ..coordinator import agentbuilds, containers, detail, nodepolicy, nodeservices
from ..coordinator.failures import failure_breakdown
from ..coordinator.settings import views as settings_views
from ..coordinator.settings.apply import flat_values, node_values

OFFLINE_AFTER = 30.0          # oarbankd config.OFFLINE_AFTER
CLOCK_SKEW_S = 60.0           # oarbankd core.CLOCK_SKEW_S


def jl(s, default=None):
    return default if s in (None, "") else json.loads(s)


def node_stats(r, now: float) -> dict:
    """Per-node counters for every node in three grouped queries (the snapshot rebuilds every second
    under load; per-node queries made it cost O(nodes) round trips)."""
    live = {x["node_id"]: x["n"] for x in r.q("SELECT node_id, COUNT(*) n FROM attempts WHERE state='live' GROUP BY node_id")}
    done = {x["node_id"]: x["n"] for x in r.q("SELECT node_id, COUNT(*) n FROM attempts WHERE state='completed' AND ended_at>? "
                                               "GROUP BY node_id", (now - 3600,))}
    return {"live": live, "done": done}


OS_NAMES = {"darwin": "macOS", "linux": "Linux", "windows": "Windows"}
PRESSURE = {0: "normal", 1: "warning", 3: "critical"}                 # the heartbeat's mem_pressure scale
THERMAL = {0: "nominal", 1: "fair", 2: "serious", 3: "critical"}
HELD = {"guard:memory": "memory guard", "guard:thermal": "heat", "guard:battery": "on battery",
        "memory_in_use": "memory in use on the machine",
        "local:pause": "paused on the machine", "local_pause": "paused on the machine", "thermal": "heat",
        "outside_schedule": "outside its schedule", "cap.mem_gb exceeded": "memory cap reached",
        "protection": "host protection", "user": "the owner"}


def _cores(cpu: dict, perf, eff, total, threads: str) -> str | None:
    """The node's cores: each class by the name the OS gives it ("6 Super + 12 Performance", "12 Performance +
    4 Efficiency"), else performance and efficiency cores ("8P + 4E"), else the count."""
    levels = nodepolicy.core_levels(cpu)
    if len(levels) > 1:
        return " + ".join(f"{n} {name}" for name, n in levels) + threads
    if perf and eff:
        return f"{perf}P + {eff}E{threads}"
    return f"{total} cores{threads}" if total else None


def hardware(facts: dict) -> dict:
    """What the node's facts (format 2) say about its hardware, with None for anything it did not report."""
    facts = facts or {}
    cpu, plat = facts.get("cpu") or {}, facts.get("platform") or {}
    perf, eff, logical = cpu.get("perf_cores"), cpu.get("eff_cores"), cpu.get("logical")
    # physical cores (perf + eff) where the agent reports them; older agents reported only logical processors
    total = ((perf or 0) + (eff or 0)) or logical or None
    threads = f" ({logical} threads)" if logical and total and logical > total else ""
    os_name = OS_NAMES.get(plat.get("os"), plat.get("os"))
    return {"cpu": cpu.get("model") or None, "cores_total": total,
            "cores": _cores(cpu, perf, eff, total, threads),
            "memory_gb": facts.get("memory_gb"), "os": " ".join(x for x in (os_name, plat.get("os_version")) if x) or None,
            "arch": plat.get("arch") or None,
            "gpus": [g.get("model") or g.get("vendor") for g in facts.get("gpus") or [] if g.get("model") or g.get("vendor")]}


def limit_label(b: str | None) -> str | None:
    """A capacity binding or not-admitting cause as a reader says it; None when nothing but the hardware binds."""
    if not b or b == "auto":
        return None
    if b in HELD:
        return HELD[b]
    if b.startswith("desired_state="):
        return b.split("=", 1)[1]
    if b.startswith("cap."):
        return f"the owner's cap on {b[4:].replace('_', ' ')}"
    if b.startswith("rule:"):
        rule, _, during = b[5:].partition("/")
        return f"protecting {rule}" + (f" ({during})" if during else "")
    return b.replace("_", " ")


def capacity_summary(n: dict) -> dict:
    """The node card's jobs line: running jobs against CPU slots, or why the node takes no new jobs.

    `held` is set while the node does not admit (memory guard, pause, schedule, a protection rule); `zero_why` says
    why an admitting node has no CPU slots. Nothing here is invented: a node that has not reported capacity says so."""
    cap, tel = n.get("cap") or {}, n.get("tel") or {}
    if cap.get("cpu_slots") is None:
        return {"reported": False}
    slots, auto = cap["cpu_slots"], cap.get("auto_cpu_slots")
    out = {"reported": True, "slots": slots, "auto": auto if auto is not None and auto != slots else None,
           "held": None, "zero_why": None, "binding": limit_label(cap.get("binding_limit"))}
    if cap.get("admit") is False:
        out["held"] = limit_label(cap.get("why") or cap.get("binding_limit")) or "not admitting"
    elif slots == 0:
        policy = n.get("policy") or {}
        idle = tel.get("user_idle_s")
        out["zero_why"] = out["binding"] or (
            "heat" if (tel.get("thermal") or 0) >= 2 else
            "user present" if idle is not None and policy.get("user_idle_s") is not None and idle < policy["user_idle_s"] else
            "automatic capacity is 0")
    return out


def node_view(r, n: dict, now: float, stats: dict | None = None) -> dict:
    stats = stats or node_stats(r, now)
    hb = n["last_heartbeat_at"] or 0
    tel, cap = jl(n["telemetry_json"], {}), jl(n["capacity_json"], {})
    live = stats["live"].get(n["node_id"], 0)
    done1h = stats["done"].get(n["node_id"], 0)
    online = bool(hb and now - hb < OFFLINE_AFTER)
    facts = jl(n["facts_json"], {}) or {}
    v = {**n, "mods": jl(n.get("modules_json"), {}) or {},
         "facts": facts, "hw": hardware(facts), "tel": tel, "cap": cap,
         "limits": {k: v for k, v in (node_values(n).get("limits") or {}).items() if v is not None},
         "policy": flat_values(n), "protection": (node_values(n).get("policy") or {}).get("protection") or {},
         "doctor": jl(n["doctor_json"]),
         "online": online,
         "hb_age": now - hb if hb else None, "live": live, "done1h": done1h,
         "pressure": PRESSURE.get(tel.get("mem_pressure")), "heat": THERMAL.get(tel.get("thermal"))}
    v["slots"] = capacity_summary(v)
    v["why"] = nodepolicy.why(cap, tel, facts, v["policy"], n.get("os"), n["node_id"])
    v["gpu"] = detail.gpu(facts, v["doctor"])
    v["containers_line"] = containers.line(n) if containers.shown(n) else None
    v["services"] = nodeservices.rows(n)
    v["agent_behind"] = agentbuilds.behind(n)
    return v


def eta(r, campaign_id: str, now: float):
    rem = r.one("SELECT COUNT(*) n FROM jobs WHERE campaign_id=? AND kind!='call' AND state IN ('pending','leased')",
                (campaign_id,))["n"]
    if not rem:
        return 0
    rate = r.one("SELECT COUNT(*) n FROM jobs WHERE campaign_id=? AND kind!='call' AND state='done' AND done_at>?",
                 (campaign_id, now - 900))["n"] / 900.0
    return rem / rate if rate > 0 else None


def fleet_data(r, now: float | None = None) -> dict:
    now = now or time.time()
    stats = node_stats(r, now)
    nodes = [node_view(r, n, now, stats) for n in r.q("SELECT * FROM nodes WHERE lifecycle!='retired' ORDER BY hostname")]
    from ..coordinator import nodeidentity
    enr = [{**e, "hw": hardware(jl(e["facts_json"], {})), "identity": nodeidentity.of_enrollment(r, e)}
           for e in r.q("SELECT * FROM enrollments WHERE status='pending' ORDER BY created_at")]
    camps = r.q("SELECT * FROM campaigns WHERE state IN ('running','paused') ORDER BY created_at DESC")
    counts = {x["campaign_id"]: x for x in r.q(
        "SELECT campaign_id, COUNT(*) n, SUM(state='done') d, SUM(state='leased') l, SUM(state IN ('failed','quarantined')) f, "
        "SUM(state IN ('pending','leased')) rem, SUM(state='done' AND done_at>?) recent FROM jobs WHERE kind!='call' AND "
        "campaign_id IN (SELECT campaign_id FROM campaigns WHERE state IN ('running','paused')) GROUP BY campaign_id",
        (now - 900,))}
    for s in camps:
        c = counts.get(s["campaign_id"], {"n": 0, "d": 0, "l": 0, "f": 0, "rem": 0, "recent": 0})
        s["jobs"] = {k: c[k] for k in ("n", "d", "l", "f")}
        rate = (c["recent"] or 0) / 900.0
        s["eta_s"] = 0 if not c["rem"] else (c["rem"] / rate if rate > 0 else None)
    from ..contracts.alert_rules import policy
    alerts = [{**a, "severity": policy(a["rule"])["severity"], "runbook": policy(a["rule"])["runbook"],
               "snoozed": bool(a.get("snoozed_until") and a["snoozed_until"] > now)}
              for a in r.q("SELECT * FROM alerts WHERE state='open' ORDER BY opened_at DESC")]
    pending = r.one("SELECT COUNT(*) n FROM alerts WHERE state='pending'")["n"]
    known = {n["ts_node_id"] for n in nodes if n["ts_node_id"]}
    discovered = [d for d in (r.get_state("discovered", []) or []) if d["ts_node_id"] not in known]
    events = r.q("SELECT * FROM events ORDER BY event_id DESC LIMIT 25")
    from ..coordinator import joincodes
    codes = [c for c in joincodes.listing(r) if c["state"] == "active"]
    rel = release_state(r)
    for n in nodes:
        n["release_wait"] = release_wait(n, rel)
    return {"nodes": nodes, "enrollments": enr, "campaigns": camps, "alerts": alerts, "alerts_pending": pending, "discovered": discovered,
            "events": events, "now": now, "fleet_state": r.get_state("fleet_state", "active"),
            "modules_disabled": r.get_state("modules_disabled", []) or [], "join_codes": codes,
            "ca_fingerprint": ca_fingerprint(getattr(r, "home", None)), "releases_awaiting": rel["awaiting"],
            "admit_choices": admit_choices(r) if enr else None}


def admit_choices(r) -> dict:
    """What the approve dialog offers (templates/_macros.html admit_options): the modules with a current version, the
    owner groups, and the fleet's onboarding policy the defaults follow (coordinator/admission.py)."""
    from ..coordinator import admission
    from ..coordinator.settings import store
    return {"modules": [x["name"] for x in r.q("SELECT name FROM module_channels WHERE current IS NOT NULL ORDER BY name")],
            "groups": [{"id": g["id"], "name": g["name"]} for g in store.groups(r) if not g["builtin"]],
            "policy": admission.policy(r)}


def release_state(r) -> dict:
    """What the release banners and the node cards need: the releases waiting for the owner's signature (oarbankd keeps
    them in the `releases_awaiting` setting: releases.note_awaiting) and whether any module is enabled."""
    return {"awaiting": r.get_state("releases_awaiting", []) or [],
            "modules_enabled": bool(r.one("SELECT COUNT(*) n FROM module_channels WHERE current IS NOT NULL")["n"])}


def release_wait(n: dict, rel: dict) -> dict | None:
    """Why a node waits for a release, for its card: {text, title}, or None when it does not. An enrolled node waits
    for its first release (none while no module is enabled, or one the owner has not signed); a canary or pinned node
    waits when its own release is unsigned."""
    for a in rel["awaiting"]:
        if n["node_id"] in (a.get("node_ids") or []) and (a["kind"] == "node" or n["lifecycle"] == "enrolled"):
            return {"text": "release needs your signature", "title": f"release {a['release_id']}: {a['command']}"}
    if n["lifecycle"] == "enrolled" and not rel["modules_enabled"]:
        return {"text": "waiting for a release: install and enable a module",
                "title": "a release is the bundle of the enabled modules; there is none until a module is enabled"}
    if n["lifecycle"] == "enrolled" and n.get("assigned_release") is None and not n.get("release_id"):
        return {"text": "waiting for its release", "title": "installing the release for its platform"}
    return None


def ca_fingerprint(home) -> str:
    """The first 16 hex digits of the SHA-256 of the coordinator's TLS CA public key: what `oarbank-node join
    --coordinator` and the join window print, so the owner can see a machine reached this coordinator and not something
    in between before approving it by its code (node-enrollment.md, "Device code"). Empty when there is no CA yet."""
    if home is None:
        return ""
    from ..coordinator import tlsca
    try:
        return (tlsca.pins(home).get("ca_spki_sha256") or "")[:16]
    except (OSError, ValueError):
        return ""


def join_code_status(r, code_id: str, now: float | None = None) -> dict:
    """One join code as the Add machine result and its status page follow it: the code's record and state, the
    machines that enrolled with it (pending, approved, joined: with their node's lifecycle) and the attempts the
    coordinator refused (unknown, expired, used up or revoked: core.enroll records them as join_code_refused events
    with the address they came from). Never the code itself: the coordinator has only its secret's hash."""
    from ..coordinator import joincodes
    now = now or time.time()
    hit = joincodes.listing(r, code_id=code_id)
    if not hit:
        return {"jc": None, "refused": [], "now": now}
    jc = hit[0]
    for e in jc["enrollments"]:
        e["online"] = bool(e.get("last_heartbeat_at") and now - e["last_heartbeat_at"] < OFFLINE_AFTER)
    refused = r.q("SELECT ts, actor, reason FROM events WHERE kind='join_code_refused' AND ts>=? "
                  "AND json_extract(payload_json, '$.join_code_id')=? ORDER BY event_id DESC LIMIT 20",
                  (jc["created_at"] or 0, code_id))
    from ..coordinator import nodeidentity
    for e in jc["enrollments"]:
        if e.get("status") == "pending":
            full = r.one("SELECT * FROM enrollments WHERE enrollment_id=?", (e["enrollment_id"],))
            e["identity"] = nodeidentity.of_enrollment(r, full) if full else {}
    pending = any(e.get("status") == "pending" for e in jc["enrollments"])
    return {"jc": jc, "refused": refused, "now": now, "admit_choices": admit_choices(r) if pending else None}


def node_page(r, nid: str, now: float, manifest_for) -> dict | None:
    """The node page: its card (node_view), its GPU APIs with their evidence, per-capability enforcement and folders
    (detail.node), history, protection and secrets."""
    n = r.one("SELECT * FROM nodes WHERE node_id=?", (nid,))
    if not n:
        return None
    samples = r.q("SELECT ts, telemetry_json, capacity_json, busy FROM node_samples WHERE node_id=? AND ts>? ORDER BY ts",
                  (nid, now - 6 * 3600))
    atts = r.q("SELECT a.*, j.campaign_id, j.dataset_id, j.kind FROM attempts a JOIN jobs j ON j.job_id=a.job_id "
               "WHERE a.node_id=? ORDER BY a.attempt_id DESC LIMIT 40", (nid,))
    fails = r.q("SELECT end_reason, COUNT(*) n FROM attempts WHERE node_id=? AND state IN ('failed','killed') "
                "AND ended_at>? GROUP BY end_reason", (nid, now - 86400))
    events = r.q("SELECT * FROM events WHERE node_id=? ORDER BY event_id DESC LIMIT 40", (nid,))
    history = r.q("SELECT * FROM audit WHERE target_type='node' AND (target_id=? OR target_id=?) ORDER BY event_id DESC LIMIT 30",
                  (nid, n["hostname"]))
    tel = lambda s: jl(s["telemetry_json"], {})
    capj = lambda s: jl(s["capacity_json"], {})
    series = {"t": [s["ts"] for s in samples], "mem": [tel(s).get("mem_used_gb") for s in samples], "busy": [s["busy"] for s in samples],
              "slots": [capj(s).get("cpu_slots") for s in samples],
              "reserved": [((tel(s).get("protection") or {}).get("constraint") or {}).get("reserved_mem_gb") for s in samples]}
    nv = node_view(r, n, now)
    decisions = [{**d, "detail": {k: v for k, v in (jl(d.pop("record_json"), {}) or {}).items()
                                  if k not in ("t", "seq", "kind", "reason", "rule")}}
                 for d in r.q("SELECT t, kind, reason, rule, record_json FROM protection_decisions WHERE node_id=? "
                              "ORDER BY t DESC LIMIT 80", (nid,))]
    # module secrets with a value of this node's own (names, fingerprints: never a value)
    secrets = r.q("SELECT module, name, fingerprint, set_at FROM secrets WHERE node_id=? AND module!='' ORDER BY module, name",
                  (nid,))
    return {"n": nv, "d": detail.node(r, nid, now, manifest_for), "attempts": atts, "fails": fails, "events": events,
            "history": history, "series": json.dumps(series), "decisions": decisions,
            "conditions": node_conditions(nv) + listener_conditions(n), "node_secrets": secrets,
            "listener_choices": listener_choices(r, nv, manifest_for),
            "host_sessions": host_sessions_card(r, n, nv, manifest_for)}


def host_sessions_card(r, n: dict, nv: dict, manifest_for) -> dict:
    """The node page's Host sessions card (docs/design/host-sessions.md): the node's report (its root helper, pools,
    slots and enforced network modes), the owner's assignments, and the enabled modules that request a host session
    (the assign form offers them)."""
    from ..coordinator import hostsessions
    try:
        doc = hostsessions.node_doc(r, n)
    except Exception:                            # noqa: BLE001 (a module's grants that cannot be read: show the report)
        doc = {"report": hostsessions.facts(n), "summary": hostsessions.describe_node(n), "assignments": [],
               "enabled": hostsessions.enabled(n), "guests": hostsessions.guest_rows(n)}
    assigned = {x["module"] for x in doc["assignments"]}
    choices = []
    enabled = {x["name"] for x in r.q("SELECT name FROM module_channels WHERE current IS NOT NULL")}
    for m in sorted(enabled | set(nv.get("mods") or {})):
        req = hostsessions.request_of(manifest_for(m)) if manifest_for(m) is not None else None
        if req and m not in assigned:
            choices.append({"module": m, **req})
    # slots held now: the live attempts that reserve each pool here
    in_use: dict = {}
    guests_live = 0
    for a in r.q("SELECT j.resources_json FROM attempts a JOIN jobs j ON j.job_id=a.job_id WHERE a.node_id=? AND a.state='live'",
                 (n["node_id"],)):
        for p, k in ((jl(a["resources_json"], {}) or {}).get("pools") or {}).items():
            pool = hostsessions.pool_of(p)
            if pool:
                in_use[pool] = in_use.get(pool, 0) + int(k)
            elif p == hostsessions.GUEST_POOL:
                guests_live += int(k)
    return {**doc, "choices": choices, "in_use": in_use, "pool_rows": pool_rows(doc, in_use),
            "guests_live": guests_live, "guests_max": hostsessions.MAX_GUESTS_LIVE,
            "pools_managed": isinstance(doc.get("pools"), list)}


POOL_STATES = ("pending signature", "applying", "applied", "failed", "forbidden", "local")


def pool_rows(doc: dict, in_use: dict) -> list[dict]:
    """The Host sessions card's pool rows (docs/design/host-session-pools.md): the coordinator's `pools` (declared next to
    actual, origin and state), read defensively. A document without them (older data) is shown from the node's report as
    before: each reported pool as made on the Mac."""
    out = []
    pools = doc.get("pools")
    if not isinstance(pools, list):
        pools = [{"name": p.get("name"), "origin": "local", "declared": None, "actual": p, "state": "local", "error": None}
                 for p in (doc.get("report") or {}).get("pools") or [] if isinstance(p, dict)]
    for p in pools:
        if not isinstance(p, dict) or not p.get("name"):
            continue
        declared = p.get("declared") if isinstance(p.get("declared"), dict) else None
        actual = p.get("actual") if isinstance(p.get("actual"), dict) else None
        origin = "declared" if p.get("origin") == "declared" else "local"
        state = p.get("state") if p.get("state") in POOL_STATES else ("local" if origin == "local" else "applying")
        out.append({"name": p["name"], "origin": origin, "declared": declared, "actual": actual, "state": state,
                    "error": p.get("error"), "in_use": in_use.get(p["name"], 0),
                    "quarantined": int((actual or {}).get("quarantined") or 0),
                    "network": (actual or {}).get("network") or [],
                    "modules": (actual or declared or {}).get("modules") or [],
                    "home_max_gb": (declared or actual or {}).get("home_max_gb")})
    return out


def listener_conditions(n: dict) -> list[dict]:
    """The node's listener conditions (coordinator/listeners.py explain_rows): a refused listener, a doctor result to fix."""
    from ..coordinator import listeners
    return [{"code": c["code"], "tone": "warn",
             "message": f"{c['detail'].get('listener')}: " + str(c["detail"].get("text") or c["detail"].get("why") or "")}
            for c in listeners.explain_rows(n)]


def listener_choices(r, nv: dict, manifest_for) -> list[dict]:
    """The inbound listeners the enabled modules request (the Network card's form offers them): [{key, port_hint,
    port_policy, handover}]."""
    out = []
    enabled = {x["name"] for x in r.q("SELECT name FROM module_channels WHERE current IS NOT NULL")}
    for m in sorted(enabled | set(nv.get("mods") or {})):
        man = manifest_for(m)
        decl = getattr(getattr(getattr(man, "sandbox", None), "net", None), "inbound", None)
        if man is None:                          # no catalogue: what the module's approved grants request
            g = r.one("SELECT g.requests_json FROM module_grants g JOIN module_channels c ON c.name=g.name "
                      "AND c.current=g.version WHERE g.name=?", (m,))
            decl = [SimpleNamespace(**x) for x in (jl(g["requests_json"], {}) or {}).get("inbound") or []] if g else []
        for x in decl or []:
            out.append({"key": f"{m}/{x.name}", "port_hint": x.port_hint, "port_policy": x.port_policy,
                        "handover": getattr(x, "handover", "connections")})
    return out


def node_conditions(n: dict) -> list[dict]:
    """Node conditions with causes (admin-console.md): why capacity is what it is."""
    out = []
    cap, tel = n.get("cap") or {}, n.get("tel") or {}
    prot = tel.get("protection") or {}
    cons = prot.get("constraint") or {}
    if (cons.get("reserved_mem_gb") or 0) > 0 or (cons.get("reserved_cpu") or 0) > 0:
        out.append({"code": "PROTECTION_RESERVED", "tone": "acc",
                    "message": f"{cons.get('reserved_mem_gb', 0)} GB / {cons.get('reserved_cpu', 0)} cores held for "
                               f"{', '.join(prot.get('active') or []) or 'protected processes'}"})
    b = cap.get("binding_limit") or ""
    if b.startswith("cap."):
        out.append({"code": "USER_CAP_BINDING", "tone": "acc", "message": f"the owner's cap {b[4:]} binds"})
    if b.startswith("rule:"):
        out.append({"code": "PROTECTION_BINDING", "tone": "acc", "message": f"{b} binds capacity"})
    if tel.get("guard") in ("soft", "hard"):
        out.append({"code": {"soft": "MEMORY_SOFT", "hard": "MEMORY_HARD"}[tel["guard"]], "tone": "warn",
                    "message": prot.get("guard_reason") or ""})
    if cap.get("admit") is False:
        out.append({"code": "NOT_ADMITTING", "tone": "warn", "message": cap.get("why") or b})
    if prot.get("config_error"):
        out.append({"code": "PROTECTION_CONFIG_ERROR", "tone": "bad", "message": prot["config_error"]})
    from ..coordinator import protection
    out += [{k: c[k] for k in ("code", "tone", "message")} for c in protection.runtime_conditions(tel)]
    off = n.get("clock_offset_s") or 0
    if abs(off) > CLOCK_SKEW_S:
        out.append({"code": "CLOCK_SKEW", "tone": "warn",
                    "message": f"its clock is {abs(off):.0f} s {'ahead of' if off > 0 else 'behind'} the coordinator's: set the "
                               "node's time (certificates and update metadata need it)"})
    return out


# explain remedies whose operation needs more than its target: the page whose form collects the rest, formatted with
# the explain document's subject ids, and where to go when the subject does not name them; `jobs.set_priority` takes its
# one value inline
REMEDY_FORMS = {"settings.apply": ("/nodes/{node}/settings#caps", "/settings#node-defaults"), "campaigns.rebind_platform": ("/campaigns/{campaign_id}", "/campaigns"),
                "modules.enable_canary": ("/modules", "/modules"), "secrets.set": ("/modules/{module}/secrets", "/modules"),
                "tools.detect": ("/nodes/{node}#tools", "/"),
                "listeners.configure": ("/nodes/{node}#network", "/"), "listeners.probe": ("/nodes/{node}#network", "/"),
                "hostsessions.assign": ("/nodes/{node}#host-sessions", "/"),
                "hostsessions.pool_set": ("/nodes/{node}#host-sessions", "/"), "hostsessions.pool_remove": ("/nodes/{node}#host-sessions", "/"),
                "hostsessions.pool_adopt": ("/nodes/{node}#host-sessions", "/"),
                "hostsessions.release_quarantine": ("/nodes/{node}#host-sessions", "/"), "network.resume_open": ("/nodes/{node}#network", "/"),
                "tools.define": ("/settings#tools", "/settings"),
                "settings.folders.update": ("/settings", "/settings"),
                "agent.promote": ("/agent", "/agent"), "modules.install": ("/modules", "/modules"),
                "modules.enable": ("/modules", "/modules"), "releases.attach_signature": ("/settings#releases", "/settings"),
                "workloads.assign": ("/modules/{module}/workloads", "/modules"),
                "workloads.unassign": ("/modules/{module}/workloads", "/modules"),
                "workloads.restart": ("/modules/{module}/workloads", "/modules"),
                "protection.ab.sweep": ("/nodes/{node}/protection#cotenancy", "/"),
                "protection.ab.abort": ("/protection/ab/{run_id}", "/"),
                "sites.update": ("/sites", "/sites"), "updates.start": ("/updates", "/updates"),
                "modules.purge": ("/nodes/{node}#module-data", "/")}
REMEDY_INPUTS = {"jobs.set_priority": "priority"}


def remedy_actions(doc: dict) -> list[dict]:
    """Explain's remedies as the console offers them: a button for an operation that needs only its target (T2/T3 still
    open their plan review), the operation's form page when it needs more, else its name with the CLI command."""
    from ..contracts import operations as registry
    out = []
    for r in doc.get("remedies") or []:
        href = None
        if r["op"] in REMEDY_FORMS:
            page, fallback = REMEDY_FORMS[r["op"]]
            try:
                href = page.format(**r.get("params") or {})
            except KeyError:
                href = fallback
        out.append({**r, "href": href, "input": REMEDY_INPUTS.get(r["op"]),
                    "button": href is None and r.get("target") is not None, "command": registry.command(r["op"], r.get("target"))})
    return out


PLATFORM_TOKENS = ("darwin-arm64", "darwin-amd64", "linux-arm64", "linux-amd64", "windows-arm64", "windows-amd64")   # oarbank_sdk.portable


def placement_of(r, c: dict) -> dict:
    """A campaign's placement for the console (D33): its mix and unit, the campaign unit's class and state, its units by
    state, and the units no node of their class can serve (stranded). `label` is the list column: `linux-amd64 · hard`,
    `same-os · 3 units` or `any`."""
    pol = jl(c.get("placement_json")) or {}
    units = r.q("SELECT unit, class, state, stranded_since FROM placement_bindings WHERE campaign_id=? ORDER BY unit",
                (c["campaign_id"],))
    top = next((u for u in units if u["unit"] == f"c:{c['campaign_id']}"), None)
    states: dict = {}
    for u in units:
        states[u["state"]] = states.get(u["state"], 0) + 1
    if top:
        label = f"{top['class']} · {top['state']}" if top["class"] else f"{pol.get('mix')} · {top['state']}"
    elif units:
        label = f"{pol.get('mix') or 'same-platform'} · {len(units)} units"
    else:
        label = pol.get("mix") or "any"
    return {**{k: pol.get(k) for k in ("mix", "unit", "bind", "rebind", "pin")}, "label": label, "units": units,
            "states": states, "stranded": [u["unit"] for u in units if u["stranded_since"] is not None]}


def campaigns_page(r, module: str = "", state: str = "") -> dict:
    rows = r.q("SELECT * FROM campaigns WHERE (?='' OR module=?) AND (?='' OR state=?) ORDER BY created_at DESC LIMIT 300",
               (module, module, state, state))
    counts = {x["campaign_id"]: x for x in r.q(
        "SELECT campaign_id, COUNT(*) n, SUM(state='done') d, SUM(state='leased') l, SUM(state IN ('failed','quarantined')) f "
        "FROM jobs WHERE kind!='call' AND campaign_id IS NOT NULL GROUP BY campaign_id")}
    for c in rows:
        c["jobs"] = {k: (counts.get(c["campaign_id"]) or {}).get(k) or 0 for k in ("n", "d", "l", "f")}
        c["placement"] = placement_of(r, c)
    return {"campaigns": rows, "module": module, "state": state,
            "modules": [x["module"] for x in r.q("SELECT DISTINCT module FROM campaigns ORDER BY module")]}


def campaign_page(r, cid: str, now: float) -> dict | None:
    c = r.one("SELECT * FROM campaigns WHERE campaign_id=?", (cid,))
    if not c:
        return None
    c["labels"] = jl(c["labels_json"], {}) or {}
    jobs = r.one("SELECT COUNT(*) n, COALESCE(SUM(state='done'),0) d, COALESCE(SUM(state='pending'),0) p, "
                 "COALESCE(SUM(state='leased'),0) l, COALESCE(SUM(state IN ('failed','quarantined')),0) f, "
                 "COALESCE(SUM(state='cancelled'),0) x FROM jobs WHERE campaign_id=? AND kind!='call'", (cid,))
    history = r.q("SELECT * FROM audit WHERE target_type='campaign' AND target_id=? ORDER BY event_id DESC LIMIT 30", (cid,))
    events = r.q("SELECT * FROM events WHERE campaign_id=? ORDER BY event_id DESC LIMIT 30", (cid,))
    # each job's canonical result, where it ran: a module without a campaign panel still shows what it produced
    results = r.q("SELECT j.job_id, j.name, rs.value, rs.at, rs.fields_json, n.hostname, rs.platform FROM jobs j "
                  "JOIN results rs ON rs.result_id=j.canonical_result_id LEFT JOIN nodes n ON n.node_id=rs.node_id "
                  "WHERE j.campaign_id=? AND j.kind!='call' ORDER BY rs.at DESC LIMIT 100", (cid,))
    for x in results:
        x["fields"] = {k: v for k, v in (jl(x.pop("fields_json"), {}) or {}).items() if isinstance(v, (int, float, str))}
    stranded = r.q("SELECT rule, detail FROM alerts WHERE subject=? AND state='open' AND rule LIKE 'placement_%'", (f"campaign:{cid}",))
    platforms = sorted(set(PLATFORM_TOKENS) | {x["platform"] for x in r.q("SELECT DISTINCT platform FROM nodes WHERE platform IS NOT NULL")})
    return {"c": c, "jobs": jobs, "eta_s": eta(r, cid, now), "history": history, "events": events, "results": results,
            "placement": placement_of(r, c), "placement_alerts": stranded, "platforms": platforms,
            "overrides": settings_views.campaign_section(r, cid), "failures": failure_breakdown(r, cid)}


def result_cell(v, fmt: str | None, unit: str | None) -> str:
    """One result value as the manifest asks (ui.format: .Nf, .Ne, .N%, d, ,d or s; ui.unit after it)."""
    if v is None:
        return ""
    try:
        s = format(v, fmt) if fmt else f"{v:.2f}" if isinstance(v, float) else f"{v:,}" if type(v) is int else str(v)
    except (TypeError, ValueError):
        s = str(v)
    return f"{s} {unit}" if unit else s


def result_columns(results: list[dict], fields) -> list[dict]:
    """The Results table's columns, and each row's cells: the module's result fields that declare a ui.column, in
    manifest order (the manifest contract: absent = not shown). Without the manifest (the module is gone), every
    short field under its own name."""
    if fields is None:
        keys: list[str] = []
        for x in results:
            keys += [k for k, v in x["fields"].items() if k not in keys and not (isinstance(v, str) and len(v) > 24)]
        cols = [{"key": k, "header": k, "format": None, "unit": None} for k in keys[:6]]
    else:
        cols = [{"key": f.name, "header": f.ui.column, "format": f.ui.format, "unit": f.ui.unit} for f in fields if f.ui.column]
    for x in results:
        x["cells"] = [result_cell(x["fields"].get(c["key"]), c["format"], c["unit"]) for c in cols]
    return cols


def jobs_page(r, state: str, campaign: str, node: str, now: float) -> dict:
    where, args = ["1=1"], []
    if state:
        where.append("j.state=?"); args.append(state)
    if campaign:
        where.append("j.campaign_id=?"); args.append(campaign)
    if node:
        where.append("EXISTS (SELECT 1 FROM attempts a WHERE a.job_id=j.job_id AND a.node_id=?)"); args.append(node)
    rows = r.q("SELECT j.*, r.value AS score FROM jobs j LEFT JOIN results r ON r.result_id=j.canonical_result_id WHERE "
               + " AND ".join(where) + " ORDER BY j.job_id DESC LIMIT 300", tuple(args))
    live = r.q("SELECT a.*, n.hostname, j.dataset_id, j.campaign_id FROM attempts a JOIN nodes n ON n.node_id=a.node_id "
               "JOIN jobs j ON j.job_id=a.job_id WHERE a.state='live' ORDER BY a.granted_at")
    return {"jobs": rows, "live": live, "state": state, "campaign": campaign, "node": node, "now": now}


def job_page(r, jid: int, attempt_log_dir) -> dict | None:
    """The job page: the detail document `oarbank job show` prints (attempts, the checkpoint the next attempt resumes
    from), with results, logs, events, history and the waterfall."""
    d = detail.job(r, jid)
    if d is None:
        return None
    j = r.one("SELECT * FROM jobs WHERE job_id=?", (jid,))
    atts = d["attempts"]
    res = r.q("SELECT * FROM results WHERE job_id=? ORDER BY result_id", (jid,))
    for x in res:
        full = jl(x["result_json"], {}) or {}
        x["fields"], x["prov"], x["mode"] = jl(x["fields_json"], {}) or {}, full.get("provenance") or {}, full.get("effective_mode") or {}
    j["labels"] = jl(j["labels_json"], {}) or {}
    j["run_to_completion"], j["exclusive"] = stage_rtc(r, j, atts)
    logs = {}
    for a in atts[-3:]:
        p = attempt_log_dir / f"{a['attempt_id']}.log"
        if p.exists():
            logs[a["attempt_id"]] = p.read_bytes()[-20000:].decode(errors="replace")
    events = r.q("SELECT * FROM events WHERE job_id=? ORDER BY event_id", (jid,))
    history = r.q("SELECT * FROM audit WHERE target_type='job' AND target_id=? ORDER BY event_id DESC LIMIT 30", (str(jid),))
    return {"j": j, "spec": jl(j["spec_json"], {}), "attempts": atts, "results": res, "logs": logs, "events": events,
            "history": history, "waterfall": waterfall(r, j, atts), "checkpoint": d["checkpoint"], "failure": d["failure"]}


def stage_rtc(r, j: dict, atts: list) -> tuple[bool, str | None]:
    """(run_to_completion, exclusive) of the job's stage (D71), from the manifest of the version its last attempt ran, else
    the module's current version."""
    from oarbank_sdk import manifest as mf
    ver = (atts[-1].get("module_version") if atts else None) or (r.one("SELECT current FROM module_channels WHERE name=?",
                                                                       (j["module"],)) or {}).get("current")
    row = r.one("SELECT manifest_json FROM modules WHERE name=? AND version=?", (j["module"], ver)) if ver else None
    try:
        man = mf.Manifest.model_validate(json.loads(row["manifest_json"])) if row else None
    except Exception:
        return False, None
    st = man and next((s for s in man.stages if s.name == (j.get("stage") or man.default_stage())), None)
    return (True, st.exclusive) if st is not None and st.run_to_completion else (False, None)


SEGMENT_CLASS = {"queued": "seg-q", "staging": "seg-s", "finalizing": "seg-f", "evaluating": "seg-e"}


def waterfall(r, j: dict, atts: list, now: float | None = None) -> dict:
    """Buildkite-style bars: per attempt, queued (created or previous end -> granted), each reported phase,
    finalizing (last phase -> completion received) and evaluating (received -> verdict committed)."""
    now = now or time.time()
    start = j["created_at"] or now
    end = max([start] + [a["ended_at"] or now for a in atts])
    span = max(end - start, 1e-6)
    rows, prev_end = [], start
    for a in atts:
        ph = r.q("SELECT phase, at FROM attempt_phases WHERE attempt_id=? ORDER BY at, rowid", (a["attempt_id"],))
        marks = [(p["phase"], p["at"]) for p in ph]
        if not marks:
            marks = [("granted", a["granted_at"] or prev_end)]
        segs = [("queued", prev_end, marks[0][1])]
        names = {"granted": "staging", "completion_received": "evaluating"}
        for (name, t0), nxt in zip(marks, marks[1:] + [(None, a["ended_at"] or now)]):
            if name == "verdict":
                continue
            label = names.get(name, name)
            if nxt[0] == "completion_received" and name not in ("granted", "completion_received"):
                label = name                                     # the last runner phase runs until the report arrives
            segs.append((label, t0, nxt[1]))
        rows.append({"attempt_id": a["attempt_id"], "node": a.get("hostname"), "state": a["state"], "end_reason": a["end_reason"],
                     "segments": [{"label": l, "cls": SEGMENT_CLASS.get(l, "seg-r"), "secs": max(0.0, t1 - t0),
                                   "left": round(100 * (t0 - start) / span, 2), "width": round(max(0.3, 100 * (t1 - t0) / span), 2)}
                                  for l, t0, t1 in segs if t1 is not None and t0 is not None and t1 >= t0]})
        prev_end = a["ended_at"] or now
    return {"rows": rows, "span_s": span, "start": start}


def events_page(r, kind: str, before: int | None) -> dict:
    where, args = [], []
    if kind:
        where.append("kind=?"); args.append(kind)
    if before:
        where.append("event_id<?"); args.append(before)
    rows = r.q("SELECT * FROM events" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY event_id DESC LIMIT 200",
               tuple(args))
    return {"events": rows, "kind": kind, "next_before": rows[-1]["event_id"] if len(rows) == 200 else None}


def audit_page(r, op: str, target: str, before: int | None) -> dict:
    where, args = [], []
    if op:
        where.append("operation LIKE ?"); args.append(op.replace("*", "%"))
    if target:
        where.append("target_id=?"); args.append(target)
    if before:
        where.append("event_id<?"); args.append(before)
    rows = r.q("SELECT * FROM audit" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY event_id DESC LIMIT 200",
               tuple(args))
    head = r.one("SELECT MAX(event_id) m FROM audit")["m"]
    dig = r.one("SELECT last_event_id, ts FROM audit_digests ORDER BY last_event_id DESC LIMIT 1")
    return {"rows": rows, "op": op, "target": target, "head": head, "digest": dig,
            "next_before": rows[-1]["event_id"] if len(rows) == 200 else None}


def settings_page(r) -> dict:
    """Fleet Settings: node defaults and the fleet-wide sections (settings/views.py), the ntfy token's state (never its
    value), the tool and folder registries, dataset origins, releases."""
    from ..coordinator.modsecrets import core_state
    from ..coordinator.settings import fleet_value
    from ..coordinator import tools
    s = {k: fleet_value(r, k) for k in ("folder_registry", "dataset_origins")}
    s["node_statements"] = r.get_state("node_statements")
    # host tools: the definitions (built-in patterns and extras) and who asks for each (Settings → Tools)
    s["tool_defs"] = tools.definitions(r)
    s["tool_users"] = {}
    for m in r.q("SELECT name, version, requests_json FROM module_grants"):
        for t in (jl(m["requests_json"], {}) or {}).get("tools") or []:
            s["tool_users"].setdefault(t.get("id"), []).append(f"{m['name']} {m['version']}")
    s["ntfy_token"] = core_state(r, "ntfy_token")
    from ..coordinator import protection
    from ..coordinator.settings import resolve as V
    s["fleet_protection"] = json.dumps(protection.own(V.snapshot(r), "fleet", ""), indent=2)
    s["nodes"] = {n["node_id"]: n for n in r.q("SELECT node_id, hostname, platform, folders_json FROM nodes WHERE lifecycle!='retired' "
                                                "ORDER BY hostname")}
    for n in s["nodes"].values():
        n["folders"] = jl(n.pop("folders_json"), {}) or {}
    rel = release_state(r)
    wait = {a["release_id"]: a for a in rel["awaiting"]}
    from ..coordinator.releases import contents
    releases = [{**x, "awaiting": wait.get(x["release_id"]), "modules": contents(x.pop("composition_json"))} for x in r.q(
        "SELECT release_id, platform, created_at, status, sha256, signature IS NOT NULL AS signed, composition_json FROM releases "
        "ORDER BY created_at DESC LIMIT 10")]
    return {"s": s, "releases": releases, "releases_awaiting": rel["awaiting"], "modules_enabled": rel["modules_enabled"],
            "dscount": r.q("SELECT kind, COUNT(*) n FROM datasets GROUP BY kind"), "fs": settings_views.fleet_page(r)}


def node_settings_page(r, nid: str) -> dict | None:
    """The node's Settings tab (settings/views.node_page) and the node's header facts."""
    d = settings_views.node_page(r, nid)
    if d is None:
        return None
    n = d["node"]
    hb = n.get("last_heartbeat_at") or 0
    d["n"] = {"node_id": n["node_id"], "hostname": n["hostname"], "online": bool(hb and time.time() - hb < OFFLINE_AFTER),
              "lifecycle": n["lifecycle"], "desired_state": n["desired_state"], "os": n.get("os"),
              "agent_version": n.get("agent_version"), "release_id": n.get("release_id"),
              "quarantine_reason": n.get("quarantine_reason"), "hw": hardware(jl(n.get("facts_json"), {}) or {})}
    return d


def groups_page(r) -> dict:
    """Groups: every group in rank order (highest first: it wins where groups disagree) with its rule in words, its
    members and the values it sets, the nodes with their labels (the new-group form's member choices)."""
    from ..coordinator.settings import groups as G
    d = G.view(r)
    d["nodes"] = r.q("SELECT node_id, hostname FROM nodes WHERE lifecycle!='retired' ORDER BY hostname")
    d["owner"] = [g for g in d["groups"] if not g["builtin"]]
    d["builtin"] = [g for g in d["groups"] if g["builtin"]]
    d["all_labels"] = sorted({x for labs in d["labels"].values() for x in labs["all"]})
    return d


def sites_page(r) -> dict:
    """Sites (docs/design/sites.md): every site with its members, budget and state in words, the suggestions from what
    nodes observe of their network, the nodes at no site (the new-site form's choices)."""
    from ..coordinator import sites
    d = sites.listing(r)
    d["nodes"] = r.q("SELECT node_id, hostname FROM nodes WHERE lifecycle!='retired' ORDER BY hostname")
    return d


def site_page(r, ref: str) -> dict | None:
    """One site: its members with their uplink phases and the agent's transfers, its budget, the leases in force,
    recent transfers (the measured-capacity hint rests on them) and its holds."""
    from ..coordinator import sites
    try:
        d = sites.detail(r, ref)
    except sites.SiteError:
        return None
    here = {x["node_id"] for x in d["member_rows"]}
    d["others"] = [n for n in r.q("SELECT node_id, hostname FROM nodes WHERE lifecycle!='retired' ORDER BY hostname")
                   if n["node_id"] not in here]
    return d


def group_page(r, gid: str) -> dict | None:
    """One group: its rule and members (and why each is one), the edit form, its settings at group scope (locks,
    Promote to fleet), its own protection section, and its secrets' state."""
    from ..coordinator import modsecrets, protection
    from ..coordinator.settings import groups as G, resolve as V
    one = G.view(r, gid)
    if not one["groups"]:
        return None
    g = one["groups"][0]
    d = settings_views.group_sections(r, g["id"])
    d["g"] = g
    d["nodes"] = r.q("SELECT node_id, hostname FROM nodes WHERE lifecycle!='retired' ORDER BY hostname")
    d["labels"] = one["labels"]
    d["all_labels"] = sorted({x for labs in one["labels"].values() for x in labs["all"]})
    own = protection.own(V.snapshot(r), "group", g["id"])
    d["protection_text"], d["protection_rules"] = json.dumps(own, indent=2), [x.get("id") for x in own["rule"]]
    d["secrets"] = [{"module": x["module"], "name": x["name"], "fingerprint": x["fingerprint"], "set_at": x["set_at"],
                     "set_by": x["set_by"]} for x in r.q("SELECT module, name, fingerprint, set_at, set_by FROM secrets "
                                                         "WHERE node_id=? AND module!='' ORDER BY module, name",
                                                         (modsecrets.GROUP_PREFIX + g["id"],))]
    sel = g["selector"] or {}
    d["sel"] = {"os": sel.get("os") if isinstance(sel.get("os"), str) else "", "arch": sel.get("arch") if isinstance(sel.get("arch"), str) else "",
                "labels": ", ".join(sel.get("labels") or []),
                "hostname": ", ".join(sel["hostname"] if isinstance(sel.get("hostname"), list) else [sel["hostname"]] if sel.get("hostname") else []),
                "battery": "" if "battery" not in sel else ("yes" if sel["battery"] else "no"),
                "ram_gb_min": sel.get("ram_gb_min", ""), "ram_gb_max": sel.get("ram_gb_max", ""), "cores_min": sel.get("cores_min", "")}
    return d


def bulk_page(r, group: str = "", label: str = "") -> dict:
    """Bulk changes: every node with its groups and labels (optionally only a group's members or a label's carriers),
    and the settings a node may set, for one change set across the nodes ticked."""
    from ..coordinator.settings import registry as R, resolve as V
    from ..coordinator.settings.views import input_of
    snap = V.snapshot(r)
    rows = r.q("SELECT node_id, hostname, os, arch, facts_json, last_heartbeat_at FROM nodes WHERE lifecycle!='retired' "
               "ORDER BY hostname")
    now = time.time()
    nodes = []
    for n in rows:
        gs = [g["name"] for g in V.node_groups(snap, n)]
        labs = snap.node_labels(n)
        if group and group.lower() not in [x.lower() for x in gs]:
            continue
        if label and label.lower() not in labs["all"]:
            continue
        nodes.append({"node_id": n["node_id"], "hostname": n["hostname"], "groups": gs, "labels": labs,
                      "online": bool(n["last_heartbeat_at"] and now - n["last_heartbeat_at"] < OFFLINE_AFTER)})
    keys = [{"key": d.key, "label": d.label, "unit": d.unit, "kind": input_of(d)["kind"], "section": R.SECTIONS[d.section][0]}
            for d in R.SETTINGS if "node" in d.scopes and d.section in R.NODE_SECTIONS and not d.writer]
    return {"nodes": nodes, "keys": keys, "groups": [g["name"] for g in sorted(snap.groups, key=lambda g: -g["rank"])],
            "all_labels": sorted({x for labs in snap.labels.values() for x in labs}), "group": group, "label": label}


def overrides_page(r, key: str, module: str = "") -> dict | None:
    """The reverse view: who overrides a fleet default (or a module's fleet value), with what."""
    from ..coordinator.settings import SettingError
    try:
        return settings_views.overrides_doc(r, key, module)
    except SettingError:
        return None


def shadowed_page(r) -> dict:
    """Values that change nothing (settings/reports.shadowed)."""
    from ..coordinator.settings import reports
    return reports.shadowed(r)


def import_page(r) -> dict:
    """Export and import: the scopes an export can cover (the fleet, each group, each node) and the modules."""
    from ..coordinator.settings import resolve as V
    snap = V.snapshot(r)
    return {"groups": [{"id": g["id"], "name": g["name"]} for g in sorted(snap.groups, key=lambda g: -g["rank"])],
            "nodes": r.q("SELECT node_id, hostname FROM nodes WHERE lifecycle!='retired' ORDER BY hostname"),
            "modules": snap.modules}


def drift_page(r) -> dict:
    """Nodes that do not run their latest settings, and what managed policy tightens (settings/reports.drift)."""
    from ..coordinator.settings import reports
    return reports.drift(r)


def module_settings_page(r, name: str) -> dict | None:
    """A module's Settings tab (settings/views.module_page)."""
    return settings_views.module_page(r, name)


# ------------------------------------------------------------------ protection editor

def protection_page(r, nid: str, now: float) -> dict | None:
    """The protection page: the node's effective protection with where each rule and the mode come from, the rules
    its OS skips, its own section (the editor edits it), the history, the node's reported processes (the picker), the
    agent's live per-rule state and the decision timeline."""
    from ..contracts import protection_match as PM
    from ..coordinator import protection
    n = r.one("SELECT * FROM nodes WHERE node_id=? OR hostname=?", (nid, nid))
    if not n:
        return None
    nid = n["node_id"]
    st = protection.status(r, nid, 50)
    hist = r.q("SELECT version, config_json, config_hash, actor, reason, source, created_at FROM protection_versions "
               "WHERE node_id=? ORDER BY version DESC LIMIT 50", (nid,))
    for h in hist:
        h["config"] = jl(h.pop("config_json"), {})
    cfg = st["config"]
    procs = jl(n.get("processes_json"), []) or []
    ids = {x.get("id") for x in cfg.get("rule") or []}
    matched = {p["pid"]: [m["rule"] for m in PM.preview(cfg, procs) if any(q["pid"] == p["pid"] for q in m["processes"])]
               for p in procs}
    picker = [{**p, "name": PM.display_name(p), "rules": matched.get(p["pid"], []), "suggest": json.dumps(PM.suggest_rule(p, ids))}
              for p in procs]
    tel = jl(n["telemetry_json"], {}) or {}
    inherited = [{"rule": x, "source": st["sources"].get(x.get("id"))} for x in cfg.get("rule") or []
                 if st["sources"].get(x.get("id")) != "This node"]
    return {"n": {**n, "online": (n["last_heartbeat_at"] or 0) > now - OFFLINE_AFTER}, "config": cfg, "own": st["own"],
            "config_text": json.dumps(st["own"], indent=2), "version": st["version"], "history": hist,
            "inherited": inherited, "skipped": st["skipped"], "conflicts": st["conflicts"],
            "mode_source": st["mode_source"], "mode_locked_by": st["mode_locked_by"],
            "own_mode": (st["own"].get("node") or {}).get("mode"),
            "picker": picker, "processes_at": n.get("processes_at"), "prot": tel.get("protection") or {},
            "timeline": timeline(r, nid, now), "mode": cfg["node"]["mode"],
            "os_note": os_note(n.get("os")), "runtime": protection.runtime_conditions(tel),
            "cot": cotenancy_card(r, n, cfg)}


def cotenancy_card(r, n: dict, cfg: dict) -> dict:
    """The protection page's Co-tenancy card (docs/design/gpu-cotenancy.md): the GPU budget under gpu_jobs =
    certified, each phase and progress source as the agent reads it, the event path's latency, the certificates, the
    latest harness run, and the rules a run can measure (those with a progress_rate source)."""
    from ..coordinator import cotenancy
    card = cotenancy.node_card(r, n)
    card["rules"] = [x["id"] for x in cfg.get("rule") or []
                     if (x.get("protect") or {}).get("metric") == "progress_rate" and (x.get("protect") or {}).get("source")]
    card["running"] = cotenancy.active_run(r, n["node_id"])
    card["gpu_jobs"] = (cfg.get("node") or {}).get("gpu_jobs") or "when_no_gpu_protected"
    return card


def ab_run_page(r, run_id: str) -> dict | None:
    """A harness run (the Harness page): its blocks as a paired dot plot (OFF and ON rate per block, joined), the
    interval against the margin, the decision in words, and the excluded blocks with why."""
    from ..coordinator import cotenancy
    d = cotenancy.run_detail(r, run_id)
    if d is None:
        return None
    rep = d.get("report") or {}
    blocks = rep.get("blocks") or []
    rates = [x for b in blocks for x in (b.get("on_rate") or 0, b.get("off_rate") or 0)] or [1.0]
    hi = max(rates) * 1.1 or 1.0
    w, h, pad = 640, 220, 30
    step = (w - 2 * pad) / max(1, len(blocks))
    y = lambda v: h - pad - (h - 2 * pad) * (v / hi)
    plot = [{"x": round(pad + step * (i + 0.5), 1), "on": round(y(b["on_rate"]), 1), "off": round(y(b["off_rate"]), 1),
             "ratio": round(b["on_rate"] / b["off_rate"], 4) if b.get("off_rate") else None, "on_first": b.get("on_first"),
             "on_rate": round(b["on_rate"], 4), "off_rate": round(b["off_rate"], 4)} for i, b in enumerate(blocks)]
    a = (d.get("outcome") or {}).get("analysis") or {}
    band = None
    if a.get("n", 0) >= 2:
        lo, hi_r, m = a.get("r_lo") or 0, a.get("r_hi") or 0, a.get("margin") or 0.02
        span = max(1.2 * max(abs(1 - lo), abs(hi_r - 1), m), 0.01)
        sx = lambda v: round(pad + (w - 2 * pad) * ((v - (1 - span)) / (2 * span)), 1)
        band = {"lo": sx(lo), "hi": sx(hi_r), "r": sx(a.get("r") or 1), "one": sx(1.0), "margin": sx(1 - m),
                "left": f"{(1 - span) * 100:.1f} %", "right": f"{(1 + span) * 100:.1f} %"}
    return {"d": d, "plot": plot, "plot_w": w, "plot_h": h, "band": band, "excluded": rep.get("excluded") or [],
            "current": rep.get("current"), "spec": d.get("spec") or {}}


def os_note(os: str | None) -> str | None:
    """What rules can match on this node's OS (the rest is refused there)."""
    from ..contracts import protection as P
    if os not in P.NAME_LIMIT:
        return None
    limit = P.NAME_LIMIT[os]
    if os == "darwin":
        return f"macOS: every match key works; names keep {limit} characters."
    return (f"{os}: match on path_prefix, path_contains, name (up to {limit} characters) or argv_regex. "
            f"Code-signing identity, bundle ids and protect.metric = ipc_ratio are macOS-only and refused here.")


def timeline(r, nid: str, now: float, hours: float = 6.0, width: int = 1000) -> dict:
    """The decision timeline as drawable geometry (server-side SVG, no script): a band per rule while it
    was active, the rung and budget step lines, probe points and guard firings."""
    t0 = now - hours * 3600
    x = lambda t: round((max(t0, min(now, t)) - t0) / (now - t0) * width, 1)
    recs = r.q("SELECT t, kind, reason, rule, record_json FROM protection_decisions WHERE node_id=? AND t>=? ORDER BY t, seq",
               (nid, t0 - 3600))
    bands, open_, rung, budget, probes, guards = {}, {}, [], [], [], []
    for d in recs:
        rec, t = jl(d["record_json"], {}) or {}, d["t"] or 0
        if d["kind"] == "rule_active":
            open_[d["rule"]] = t
        elif d["kind"] == "rule_inactive" and d["rule"] in open_:
            bands.setdefault(d["rule"], []).append((open_.pop(d["rule"]), t))
        elif d["kind"] == "rung_change" and t >= t0:
            rung.append((x(t), rec.get("to") or 0))
        elif d["kind"] == "budget_step" and t >= t0:
            budget.append((x(t), (rec.get("signals") or {}).get("budget") or 0))
        elif d["kind"] == "probe_result":
            if t >= t0:
                probes.append({"x": x(t), "harm": (rec.get("signals") or {}).get("harm")})
        elif d["kind"] == "guard_fired" and t >= t0:
            guards.append({"x": x(t), "reason": d["reason"]})
    for rid, s in open_.items():
        bands.setdefault(rid, []).append((s, now))
    rows = [{"rule": rid, "spans": [{"x": x(a), "w": max(1.0, x(b) - x(a))} for a, b in spans if b >= t0]}
            for rid, spans in sorted(bands.items())]
    def steps(pts, top):
        if not pts:
            return ""
        scale = 40.0 / max(top, 1)
        path, last = [f"M0,{40}"], 0
        for px, v in pts:
            path.append(f"L{px},{40 - last * scale}L{px},{40 - v * scale}")
            last = v
        path.append(f"L{width},{40 - last * scale}")
        return "".join(path)
    return {"rows": [r_ for r_ in rows if r_["spans"]], "rung": steps(rung, 6), "budget": steps(budget, max([b for _, b in budget] or [1])),
            "probes": probes, "guards": guards, "width": width, "hours": hours, "events": len(recs)}


def protection_preview(r, nid: str, config) -> dict:
    """The editor's live preview of this node's own section (no writes: a stale process summary is refreshed by
    oarbankd when the change is reviewed as a plan)."""
    from ..coordinator import protection
    try:
        return protection.preview_doc(r, nid, config)
    except protection.ProtectionError as e:
        raise ValueError(str(e))


# ------------------------------------------------------------------ module lifecycle

def module_store(r) -> dict:
    """Installed bundles, which version runs where (channels, canary nodes, pins), and each canary node's
    certification of the module, for the Modules page's lifecycle panel."""
    inst = r.q("SELECT name, version, module_id, content_digest, installed_at, installed_by, manifest_json, bundle_files, bundle_bytes, "
               "path FROM modules ORDER BY name, installed_at")
    from oarbank.coordinator import modsandbox
    from oarbank_sdk import manifest as mf
    grants = {(g["name"], g["version"]): g["digest"] for g in r.q("SELECT name, version, digest FROM module_grants")}
    for row in inst:
        try:
            req = modsandbox.requests(mf.Manifest.model_validate(json.loads(row.pop("manifest_json") or "{}")),
                                      r.home / row.pop("path"))
        except Exception:
            req = {}
        row["sandbox"] = {"requests": modsandbox.describe(req) if req else "", "full_trust": modsandbox.full_trust(req),
                          "highest": modsandbox.highest_trust(req),
                          "approved": not req or grants.get((row["name"], row["version"])) == modsandbox.digest(req)}
    digest_of = {(i["name"], i["version"]): i["content_digest"] for i in inst}
    chans = {c["name"]: {**c, "canary_nodes": jl(c["canary_nodes_json"], []) or []} for c in r.q("SELECT * FROM module_channels")}
    pins = r.q("SELECT p.name, p.node_id, p.version, n.hostname FROM module_pins p LEFT JOIN nodes n ON n.node_id=p.node_id")
    nodes = r.q("SELECT node_id, hostname, modules_json FROM nodes WHERE lifecycle NOT IN ('retired') ORDER BY hostname")
    out = {}
    for row in inst:
        m = out.setdefault(row["name"], {"name": row["name"], "versions": [], "channel": chans.get(row["name"]) or {}, "pins": []})
        m["versions"].append(row)
    for p in pins:
        if p["name"] in out:
            out[p["name"]]["pins"].append(p)
    for m in out.values():
        ch = m["channel"]
        want = digest_of.get((m["name"], ch.get("canary")))

        def canary_state(n):
            st = jl(n["modules_json"], {}).get(m["name"]) or {}
            return st.get("state") if want and st.get("digest") == want else "installing"   # certified on the canary itself
        m["canary_state"] = [{"hostname": n["hostname"], "state": canary_state(n)}
                             for n in nodes if n["node_id"] in (ch.get("canary_nodes") or [])]
        last = r.one("SELECT scope, at, ok, fingerprint, checks_json FROM module_checks WHERE module=? ORDER BY check_id DESC LIMIT 1",
                     (m["name"],))
        m["integrity"] = {**last, "failed": [c for c in jl(last["checks_json"], []) if not c.get("ok")]} if last else None
        m["files"] = r.one("SELECT COUNT(*) n, COALESCE(SUM(size),0) bytes FROM module_files WHERE module=?", (m["name"],))
    from ..coordinator.settings import store as settings_store
    return {"store": list(out.values()), "nodes": [{"node_id": n["node_id"], "hostname": n["hostname"]} for n in nodes],
            "groups": [g for g in settings_store.groups(r)][::-1]}


def agent_builds(r) -> dict:
    """Agent self-update: the uploaded oarbank-agent builds, the channel (current, previous, canary), and per node
    what it runs, what it is assigned, and its update state, for the Agent page."""
    builds = [{**b, "platforms": b["platform"].split(",")} for b in r.q(
        "SELECT sha256, version, size, uploaded_at, uploaded_by, seq, signature IS NOT NULL AS signed, platform "
        "FROM agent_builds ORDER BY uploaded_at DESC")]
    ver = {b["sha256"]: b["version"] for b in builds}
    chans = {c["platform"]: {"current": c.get("current"), "previous": c.get("previous"), "canary": c.get("canary"),
                             "canary_nodes": jl(c.get("canary_nodes_json"), []) or []}
             for c in r.q("SELECT * FROM agent_channel ORDER BY platform")}
    from ..coordinator import platforms
    # what each node runs, its installed package's agent, and its channel build unless the package supersedes it
    nodes = [agentbuilds.node_view(n, chans.get(platforms.node_platform(n)), ver)
             for n in r.q(f"SELECT {agentbuilds.NODE_COLUMNS} FROM nodes WHERE lifecycle NOT IN ('retired') ORDER BY hostname")]
    for plat, ch in chans.items():
        ch["ready"] = bool(ch["canary"]) and all(n["agent_build"] == ch["canary"] for n in nodes if n["canary"] and n["platform"] == plat)
    return {"builds": builds, "channels": chans, "versions": ver, "nodes": nodes}


def coordinator(r) -> dict:
    """The Coordinator page: identity, epoch, role and move phase, where and how it runs (its platform and services, as
    oarbankd last took them: hostinfo.py), the plan and the move, and per node which coordinator key it pinned (from the
    published public key; the console never reads the private key)."""
    import base64
    import hashlib
    st = {row["key"]: jl(row["value_json"]) for row in r.q(
        "SELECT key, value_json FROM system_state WHERE key IN ('coordinator_cik','coordinator_epoch','coordinator_role',"
        "'move_phase','fleet_id','coordinator_host')")}
    cik = st.get("coordinator_cik") or ""
    fp = hashlib.sha256(base64.b64decode(cik)).hexdigest() if cik else ""
    plan = (r.q("SELECT plan_id, target_url, target_stable_id, state, created_at FROM coordinator_plans "
                "ORDER BY created_at DESC LIMIT 1") or [None])[0]
    mv = (r.q("SELECT move_id, epoch, statement, state, not_before, actor, reason FROM coordinator_moves "
              "ORDER BY created_at DESC LIMIT 1") or [None])[0]
    if mv:
        mv = {**mv, "statement_doc": jl(mv["statement"], {})}
    nodes = [{**n, "move": jl(n["coordinator_move_json"])} for n in r.q(
        "SELECT node_id, hostname, cik_pinned, cik_confirmed, coordinator_move_json FROM nodes "
        "WHERE lifecycle NOT IN ('retired') ORDER BY hostname")]
    role = st.get("coordinator_role") or "active"
    from ..coordinator import config as CC
    cbuilds = r.q("SELECT sha256, version, platform, seq, signature FROM coordinator_builds ORDER BY uploaded_at DESC LIMIT 20")
    return {"cbuilds": cbuilds, "signing": CC.RELEASE_SIGNING,
            "s": {"role": role, "epoch": st.get("coordinator_epoch") or 1, "phase": st.get("move_phase") or "idle",
                  "cik_fingerprint": fp, "fleet_id": st.get("fleet_id") or "", "plan": plan, "move": mv,
                  "host": st.get("coordinator_host")},
            "nodes": nodes, "fp": fp}


def coordinator_banner(r) -> dict | None:
    """The fleet-wide banner: a coordinator move waiting, pending or cutting over, this console reading a coordinator
    that handed off (or is a standby), or a coordinator that still runs as a per-user service (it stops when its owner
    logs out and does not start after a restart: coordinator-system-service.md)."""
    st = {row["key"]: jl(row["value_json"]) for row in r.q(
        "SELECT key, value_json FROM system_state WHERE key IN ('coordinator_role','move_phase','coordinator_host')")}
    mv = (r.q("SELECT move_id, statement, state, not_before FROM coordinator_moves WHERE state IN ('awaiting_owner','pending','cutover') "
              "ORDER BY created_at DESC LIMIT 1") or [None])[0]
    role = st.get("coordinator_role") or "active"
    host = st.get("coordinator_host") or {}
    if not mv and role == "active":
        if host.get("form") == "per-user":
            account = next((v.get("account") for v in host.get("services") or [] if v.get("installed")), None)
            return {"state": "per_user", "role": role, "account": account, "to": None, "not_before": None, "phase": "idle"}
        return None
    to = (jl(mv["statement"], {}) or {}).get("to", {}).get("url") if mv else None
    return {"state": mv["state"] if mv else role, "to": to, "not_before": mv["not_before"] if mv else None, "role": role,
            "phase": st.get("move_phase") or "idle"}



# ------------------------------------------------------------------ datasets (docs/design/datasets-media-checkpoints.md)

def datasets_page(r, kind: str = "", module: str = "") -> dict:
    rows = r.q("SELECT dataset_id, kind, module, files_json, created_at, platform FROM datasets WHERE kind!='artifact' "
               "AND (?='' OR kind=?) AND (?='' OR COALESCE(module,'')=?) ORDER BY created_at DESC LIMIT 500",
               (kind, kind, module, module))
    for d in rows:
        files = jl(d.pop("files_json"), []) or []
        d["n_files"], d["size"] = len(files), sum(int(f.get("size") or 0) for f in files)
        d["origins"] = sum(1 for f in files if f.get("origins"))
    return {"datasets": rows, "kinds": [x["kind"] for x in r.q("SELECT DISTINCT kind FROM datasets WHERE kind!='artifact' ORDER BY kind")],
            "kind": kind, "module": module}


def dataset_page(r, did: str) -> dict | None:
    d = r.one("SELECT * FROM datasets WHERE dataset_id=?", (did,))
    if not d:
        return None
    files = jl(d["files_json"], []) or []
    held = {x["digest"] for x in r.q("SELECT digest FROM blobs WHERE digest IN (%s)" % ",".join("?" * len(files)),
                                       tuple(f["digest"] for f in files))} if files else set()
    for f in files:
        f["held"] = f["digest"] in held
    return {"d": {**d, "meta": jl(d["meta_json"], {}) or {}}, "files": files, "size": sum(int(f.get("size") or 0) for f in files),
            "jobs": r.q("SELECT job_id, state, module FROM jobs WHERE dataset_id=? OR EXISTS (SELECT 1 FROM json_each(jobs.datasets_json) "
                        "WHERE value=?) ORDER BY job_id DESC LIMIT 20", (did, did))}


def blob_file(r, home: Path, digest: str) -> Path | None:
    """A held blob's file (paths in `blobs` are relative to the coordinator's home)."""
    row = r.one("SELECT path FROM blobs WHERE digest=?", (digest,))
    if not row or not row["path"]:
        return None
    p = Path(row["path"])
    p = p if p.is_absolute() else home / p
    return p if p.is_file() else None


def dataset_files(r, home: Path, did: str) -> list[tuple[str, Path]] | None:
    """(path in the dataset, blob file) for each held file of a dataset, or None when it does not exist."""
    d = r.one("SELECT files_json FROM datasets WHERE dataset_id=?", (did,))
    if not d:
        return None
    return [(f["path"], p) for f in jl(d["files_json"], []) or [] if (p := blob_file(r, home, f.get("digest") or ""))]


def campaign_files(r, home: Path, cid: str) -> list[tuple[str, Path]]:
    """(`<job id>[-<name>]/<artifact>/<path>`, blob file) for every artifact file of a campaign's done jobs' canonical
    results: the layout `oarbank campaign download` writes."""
    out = []
    for row in r.q("SELECT j.job_id, j.name, rs.result_json FROM jobs j JOIN results rs ON rs.result_id=j.canonical_result_id "
                   "WHERE j.campaign_id=? AND j.state='done' AND j.kind!='call' ORDER BY j.job_id", (cid,)):
        from ..coordinator.campaigns import artifact_dir
        top = artifact_dir(row["job_id"], row["name"])
        for a in (jl(row["result_json"], {}) or {}).get("artifacts") or []:
            for f in a.get("files") or []:
                p = blob_file(r, home, f.get("digest") or "")
                if p:
                    out.append((f"{top}/{a.get('name')}/{f.get('path')}", p))
    return out

