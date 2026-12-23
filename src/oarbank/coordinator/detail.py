"""Detail documents for one node and one job: what `oarbank node show` and `oarbank job show` print (through
GET /api/v1/nodes/{id} and /api/v1/jobs/{id}) and what the console's node and job pages render. The console calls them
on its own read connection (D10). One function per document, so the CLI and the console never say different
things (docs/design/console-parity.md).

Every function here is pure over a reader (q/one/get_state): oarbankd's DB or the console's query-only pool. Module
manifests come from the caller (`manifest_for`), since only oarbankd holds the active versions in memory and the console
has the catalogue it fetched.
"""
from collections.abc import Callable

from . import agentbuilds, checkpoints, containers, folders, nodepolicy, nodeservices, platforms, tools
from . import config as C
from .db import jl
from .failures import failure_view


def gpu(facts: dict, doctor: dict | None) -> dict:
    """The GPU APIs the node's doctor reports (docs/protocol.md "Doctor"), with the evidence for each API (what was
    found, or why not), and how its containers get the GPU (the facts' `containers.gpu`): `cdi:<kind>` on Linux and
    Windows, `device:/dev/dri` on Linux without a CDI spec, `virtio-gpu:venus` on macOS with krunkit, else none. A node whose facts say it has no container runtime
    (`containers.state` absent) has no GPU APIs in containers, whatever an older report says."""
    g = (doctor or {}).get("gpu_apis")
    ct = (facts or {}).get("containers") or {}
    how = "" if ct.get("state") == "absent" else ct.get("gpu") or ""
    mechanism = f"{how[4:]} (CDI)" if how.startswith("cdi:") else f"{how[7:]} (device)" if how.startswith("device:") \
        else "Venus over virtio-gpu (krunkit)" if how == "virtio-gpu:venus" else None
    return {"reported": g is not None, "host": list((g or {}).get("host") or []),
            "containers": list((g or {}).get("containers") or []) if ct.get("state") != "absent" else [],
            "evidence": dict((g or {}).get("evidence") or {}), "mechanism": mechanism}


def enforcement(facts: dict, mods: list[str], manifest_for: Callable) -> dict:
    """Per sandbox capability: what the node's backend does (`enforced`, `cooperative`, `unavailable`, or `not
    reported`), which of its modules need it, and which of those it therefore keeps out (`CAPABILITY_NOT_ENFORCED`)."""
    enf = platforms.enforcement(facts)
    need = {}
    for m in mods:
        man = manifest_for(m)
        for c in (platforms.sandbox_needs(man) if man else []):
            need.setdefault(c, []).append(m)
    rows = []
    for c in sorted(set(enf) | set(need)):
        state = enf.get(c, "not reported")
        rows.append({"capability": c, "state": state, "needed_by": sorted(need.get(c, [])),
                     "blocks": sorted(need.get(c, [])) if state != "enforced" else []})
    return {"backend": ((facts or {}).get("sandbox") or {}).get("backend"), "capabilities": rows}


def folder_grants(r, n: dict) -> list[dict]:
    """The folders mapped to the node (the folder registry), each with what the node's agent last reported applying,
    and whether the node's current statement carries the owner's signature."""
    from . import statements
    nid, rep = n["node_id"], folders.report(n)
    stmt = statements.statements(r).get(nid) or {}
    out = []
    for fid, e in sorted(folders.registry(r).items()):
        if nid in (e.get("nodes") or {}):
            got = rep.get(fid) or {}
            out.append({"id": fid, "access": e.get("access"), "path": e["nodes"][nid], "status": got.get("status") or "not applied yet",
                        "statement_seq": stmt.get("seq"), "signed": bool(stmt.get("signature"))})
    out += [{"id": fid, "access": got.get("access"), "path": None, "status": got.get("status"), "statement_seq": stmt.get("seq"),
             "signed": bool(stmt.get("signature"))} for fid, got in sorted(rep.items()) if fid not in {x["id"] for x in out}]
    return out


def doctor(doc: dict | None) -> dict | None:
    """The latest doctor report, per module: its health and the checks that failed."""
    if not doc:
        return None
    mods = [{"module": m, "health": rep.get("health"), "checks": len(rep.get("checks") or []),
             "failed": [{"name": c.get("name"), "detail": c.get("detail")} for c in rep.get("checks") or [] if not c.get("ok")]}
            for m, rep in sorted((doc.get("modules") or {}).items())]
    return {"at": doc.get("at"), "release_id": doc.get("release_id"), "capabilities": list(doc.get("capabilities") or []),
            "modules": mods}


def node(r, nid: str, now: float, manifest_for: Callable[[str], object]) -> dict | None:
    """The node's detail document, by node id or hostname: `oarbank node show` prints it (GET /api/v1/nodes/{id}) and the
    console's node page renders its GPU API, enforcement, folder and host tool sections. `services` are the agent's per-service
    report (nodeservices.rows), the rows of the node page's Services table; `why` explains its slots and memory and
    `settings` are its effective settings, each with its source and whether the node applied it (settings/views.py)."""
    n = r.one("SELECT * FROM nodes WHERE node_id=? OR hostname=?", (nid, nid))
    if not n:
        return None
    facts, mods = jl(n["facts_json"], {}) or {}, jl(n.get("modules_json"), {}) or {}
    from .settings import resolve as V, views as SV
    from .settings.apply import flat_values
    policy = flat_values(n)
    snap = V.snapshot(r)
    eff = V.effective(snap, n)
    sources = {k: V.badge(x) for k, x in eff.items()}
    hb, doc = n["last_heartbeat_at"] or 0, jl(n["doctor_json"])
    return {
        "node": {"node_id": n["node_id"], "hostname": n["hostname"], "platform": platforms.node_platform(n),
                 "lifecycle": n["lifecycle"], "desired_state": n["desired_state"], "online": bool(hb and now - hb < C.OFFLINE_AFTER),
                 "agent_version": n.get("agent_version"), "agent_behind": agentbuilds.behind(n),
                 # the running build beside the installed package's agent (they differ after an agent-only update)
                 "agent_build": n.get("agent_build"), "agent_package": agentbuilds.package_floor(n),
                 "quarantine_reason": n.get("quarantine_reason")},
        "modules": {m: {"state": st.get("state"), "reason": st.get("reason")} for m, st in sorted(mods.items())},
        "doctor": doctor(doc), "gpu": gpu(facts, doc), "containers": (facts.get("containers") or None),
        "containers_line": containers.line(n) if containers.shown(n) else None,
        # the macOS guest images on it (hostsessions.guest_rows, docs/design/macos-guests.md)
        "macos_guests": _macos_guests(n),
        "services": nodeservices.rows(n), "services_at": n.get("services_at"), "folders": folder_grants(r, n),
        # host tools: what the node found, and each enabled module's resolution per tool request (tools.py)
        "tools": tools.node_view(r, n),
        "sandbox": enforcement(facts, sorted(mods), manifest_for),
        # the site it shares an internet line with, its state, and the agent's transfers (docs/design/sites.md)
        "site": _site(r, n, now),
        # why it has the slots and memory it has, citing the settings it rests on with their source (nodepolicy.py)
        "why": nodepolicy.why(jl(n["capacity_json"], {}), jl(n["telemetry_json"], {}), facts, policy, n.get("os"),
                              n["node_id"], sources),
        # its effective settings with their source and applied state (settings/views.py)
        "settings": SV.effective_doc(r, n["node_id"]),
        # inbound listeners: each with the owner's entry, the agent's report and the latest probe; router mappings, the
        # network view and reachability (listeners.py, docs/design/inbound-listeners.md)
        "listeners": _listeners(r, n, now),
        # the open network kill switch for the fleet and this node (opennet.py, docs/design/open-network.md)
        "open_network": _open_network(r, n),
        # per module what it keeps there and when what is leaving goes; the dataset cache (modcleanup.py)
        "storage": _storage(n, now)}


def _storage(n: dict, now: float) -> dict:
    from . import modcleanup
    return modcleanup.node_doc(n, now)


def _macos_guests(n: dict) -> list[dict]:
    from . import hostsessions
    return hostsessions.guest_rows(n)


def _open_network(r, n: dict) -> dict:
    from . import opennet
    return opennet.state(r, n)


def _listeners(r, n: dict, now: float) -> dict:
    from . import listeners
    return listeners.node_doc(r, n, now=now)


def _site(r, n: dict, now: float) -> dict | None:
    from . import sites
    s = sites.node_site(r, n["node_id"], now)
    up = (jl(n["telemetry_json"], {}) or {}).get("uplink")
    if s is not None or isinstance(up, dict):
        return {**(s or {"name": None, "hold": False, "state": "at no site"}), "uplink": up if isinstance(up, dict) else None}
    return None


def job(r, jid: int) -> dict | None:
    """The job's detail document (`oarbank job show`, the console's job page): the job, every attempt (and the
    checkpoint it resumed from), the checkpoint its next attempt resumes from, and its results."""
    j = r.one("SELECT * FROM jobs WHERE job_id=?", (jid,))
    if not j:
        return None
    atts = r.q("SELECT a.*, n.hostname FROM attempts a LEFT JOIN nodes n ON n.node_id=a.node_id WHERE a.job_id=? "
               "ORDER BY a.attempt_id", (jid,))
    for a in atts:
        a["resume"] = jl(a.pop("resume_json", None))
    ck = checkpoints.for_job(r, j)
    res = r.q("SELECT result_id, attempt_id, node_id, accepted, canonical, reason, value, digest, module_version, platform, at "
              "FROM results WHERE job_id=? ORDER BY result_id", (jid,))
    keys = ("job_id", "kind", "state", "module", "stage", "campaign_id", "dataset_id", "generation", "priority",
            "exec_failures", "expirations", "target_node", "created_at", "done_at", "depends_on")
    return {"job": {**{k: j[k] for k in keys}, "labels": jl(j["labels_json"], {}) or {},
                    "platforms": jl(j.get("platforms_json")) or None, "images": jl(j.get("images_json")) or []},
            "failure": failure_view(j.get("failure_json")),
            "attempts": atts,
            "checkpoint": {**{k: ck[k] for k in ("attempt_id", "node_id", "seq", "digest", "size", "at")},
                           "files": len(jl(ck["files_json"], []))} if ck else None,
            "results": res}

