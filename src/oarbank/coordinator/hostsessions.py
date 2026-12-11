"""Host sessions on the coordinator side (docs/design/host-sessions.md; PLAN D64-D69, invariant S32).

A module version may request `[sandbox].host_session = {pool, network}`: its stages that reserve the core pool
`host_session` hold one slot of an account pool an administrator made on a node, and their runner runs commands there,
outside the module sandbox. The coordinator's part:

- the request is part of the version's sandbox requests, approved by digest (modsandbox), with `network_open` for
  `network = "open"`;
- the owner's assignment of a module to a node (`hostsessions.assign`, T2; `hostsessions.unassign`, T1) goes into the
  node's signed statement as `host_sessions: {"<module>": {"pool": "<pool>"}}`, only while the module version the node
  runs requests a host session with approved grants;
- a job's `host_session` reservation is stored as the node pool `host_session:<pool>` (pool_key), which the node offers
  with one token per usable slot of that pool;
- placement refuses with a host-session reason code before the generic pool check (check), first failure wins:
  HOST_SESSION_DISABLED, HOST_SESSION_NOT_ASSIGNED, HOST_SESSION_UNSUPPORTED, HOST_SESSION_POOL_MISSING,
  HOST_SESSION_NETWORK_UNENFORCED, HOST_SESSION_OPEN_NETWORK_OFF (an open session while the owner turned open network
  off: D70's kill switch and setting), then HOST_SESSION_BUSY when every slot is held (the job waits).

The node's facts carry `host_session: {supported, helper, reason?, assigned: [modules], pools: [{name, slots, quarantined,
network: [modes], modules, home_max_gb}]}` (the agent's report of its root helper and of the statement it applied; how
many slots are free now is the pool's capacity less the attempts that hold one).
"""
from .db import DB, jl

STATE = "host_session_assignments"          # {node_id: {module: {"pool": pool}}}: the owner's assignments
POOL = "host_session"                       # the core pool a stage reserves
PREFIX = POOL + ":"                         # + the account pool's name: the node pool a job's reservation names
NETWORKS = ("none", "allowlist", "open")
CODES = ("HOST_SESSION_DISABLED", "HOST_SESSION_NOT_ASSIGNED", "HOST_SESSION_UNSUPPORTED", "HOST_SESSION_POOL_MISSING",
         "HOST_SESSION_NETWORK_UNENFORCED", "HOST_SESSION_OPEN_NETWORK_OFF", "HOST_SESSION_BUSY")


class HostSessionError(ValueError):
    def __init__(self, detail: str, status: int = 400, code: str = "bad_request"):
        super().__init__(detail)
        self.detail, self.status, self.code = detail, status, code


def pool_key(pool: str) -> str:
    return PREFIX + pool


def pool_of(key: str) -> str | None:
    """The account pool a node pool key names (`host_session:<pool>`), else None."""
    return key[len(PREFIX):] if isinstance(key, str) and key.startswith(PREFIX) else None


def request_of(manifest) -> dict | None:
    """The version's host-session request, {pool, network}, or None."""
    hs = getattr(getattr(manifest, "sandbox", None), "host_session", None)
    return {"pool": hs.pool, "network": hs.network} if hs is not None else None


def translate(resources: dict, manifest) -> dict:
    """A stage's resources with its `host_session` reservation renamed to the node pool of the module's account pool
    (`host_session:<pool>`), so claim, explain and the agent count tokens of the right pool."""
    req = request_of(manifest)
    pools = resources.get("pools") or {}
    if not req or POOL not in pools:
        return resources
    return {**resources, "pools": {(pool_key(req["pool"]) if p == POOL else p): k for p, k in pools.items()}}


# ------------------------------------------------------------------ the owner's assignments

def assignments(db: DB) -> dict:
    return db.get_state(STATE, {}) or {}


def node_assignments(db: DB, node_id: str) -> dict:
    return dict(assignments(db).get(node_id) or {})


def _version_request(db: DB, node_id: str, module: str) -> tuple[str | None, dict | None]:
    from . import listeners, modstore
    ver = modstore.version_for_node(db, module, node_id)
    man = listeners.manifest_for(db, module, ver)
    return ver, request_of(man) if man is not None else None


def granted(db: DB, node_id: str, module: str) -> dict | None:
    """The module version the node runs requests a host session and its grants are approved by digest: its request."""
    from . import listeners
    ver, req = _version_request(db, node_id, module)
    if not req:
        return None
    st = listeners._grant_status(db, module, ver)
    ok = bool(st and st["approved"] and (st["requests"].get("host_session") or {}).get("pool") == req["pool"])
    return req if ok else None


def statement_host_sessions(db: DB, node_id: str) -> dict:
    """{module: {"pool"}}: the node's assignments whose module version on the node requests a host session of that pool
    with approved grants (statements.content)."""
    out = {}
    for module, entry in sorted(node_assignments(db, node_id).items()):
        req = granted(db, node_id, module)
        if req and req["pool"] == entry.get("pool"):
            out[module] = {"pool": req["pool"]}
    return out


def check_assign(db: DB, node: dict, module: str, pool: str | None) -> tuple[dict, str]:
    """Validate an assignment: (the module's request, its version on the node). HostSessionError names what is wrong."""
    if not isinstance(module, str) or not module:
        raise HostSessionError("params.module: the module whose jobs may use host sessions on this node")
    ver, req = _version_request(db, node["node_id"], module)
    if ver is None:
        raise HostSessionError(f"module {module} is not enabled for {node['hostname']}", 409, "module_not_enabled")
    if not req:
        raise HostSessionError(f"{module} {ver} (the version {node['hostname']} runs) requests no host session "
                               "([sandbox].host_session)", 409, "host_session_not_requested")
    if pool not in (None, "", req["pool"]):
        raise HostSessionError(f"{module} {ver} asks for the pool {req['pool']!r}, not {pool!r}: the pool name is the "
                               "module's request, so a node offers it a pool of that name", 409, "pool_mismatch")
    return req, ver


def set_assignment(db: DB, node_id: str, module: str, entry: dict | None):
    a = assignments(db)
    mine = dict(a.get(node_id) or {})
    if entry is None:
        mine.pop(module, None)
    else:
        mine[module] = entry
    if mine:
        a[node_id] = mine
    else:
        a.pop(node_id, None)
    db.set_state(STATE, a)


# ------------------------------------------------------------------ what the node reports

def facts(node: dict) -> dict:
    """The node's `host_session` facts ({} from an agent before core 2.12)."""
    f = (jl(node.get("facts_json"), {}) or {}).get("host_session")
    return f if isinstance(f, dict) else {}


def enabled(node: dict) -> bool:
    """The node's effective `host_sessions` setting (the kill switch; a machine's managed policy can force it off)."""
    from .settings.apply import flat_values
    return flat_values(node).get("host_sessions") is not False


def node_pool(node: dict, pool: str) -> dict | None:
    return next((p for p in facts(node).get("pools") or [] if isinstance(p, dict) and p.get("name") == pool), None)


def check(node: dict, module: str, pool: str, network: str, open_off: bool = False) -> tuple[str, object, object] | None:
    """Why this node cannot give `module` a slot of `pool` with `network` now, apart from every slot being held:
    (reason code, observed, expected), or None. The order is the design's: the kill switch, the owner's assignment (as
    the node applied it), the platform and install, the pool and its helper, the network."""
    f = facts(node)
    if not enabled(node):
        return "HOST_SESSION_DISABLED", "off", "on (the host_sessions setting)"
    if not f:
        return "HOST_SESSION_UNSUPPORTED", "no host-session report", "an agent of core 2.12 or later on macOS"
    if not f.get("supported"):
        return "HOST_SESSION_UNSUPPORTED", f.get("reason") or "unsupported", "a macOS system install"
    if module not in (f.get("assigned") or []):
        return "HOST_SESSION_NOT_ASSIGNED", sorted(f.get("assigned") or []), f"{module} assigned (hostsessions.assign, " \
                                                                             "statement signed and applied)"
    if f.get("helper") != "running":
        return "HOST_SESSION_POOL_MISSING", f"helper {f.get('helper') or 'absent'}", "the root helper running"
    p = node_pool(node, pool)
    if p is None:
        return "HOST_SESSION_POOL_MISSING", sorted(x.get("name") for x in f.get("pools") or [] if isinstance(x, dict)), \
            f"a pool named {pool}"
    if p.get("modules") and module not in p["modules"]:
        return "HOST_SESSION_POOL_MISSING", f"pool {pool} serves {p['modules']}", f"{module} among them"
    if network not in (p.get("network") or []):
        return "HOST_SESSION_NETWORK_UNENFORCED", p.get("network") or [], f"network {network} enforced"
    if network == "open" and open_off:
        return "HOST_SESSION_OPEN_NETWORK_OFF", "open network off", "on (network.resume_open, the open_network setting)"
    return None


def describe_node(node: dict) -> str:
    """One line for the node page and `oarbank host-session list`."""
    f = facts(node)
    if not f:
        return "not reported (agent before core 2.12)"
    if not f.get("supported"):
        return f"unsupported: {f.get('reason') or 'this platform or install'}"
    pools = ", ".join(f"{p.get('name')} {p.get('slots', 0)} slots"
                      + (f", {p['quarantined']} quarantined" if p.get("quarantined") else "")
                      + f" (network {' '.join(p.get('network') or []) or 'none enforced'})"
                      for p in f.get("pools") or [] if isinstance(p, dict))
    return f"helper {f.get('helper') or 'absent'}" + (f"; {pools}" if pools else "; no pools")


def node_doc(db: DB, node: dict) -> dict:
    """A node's host sessions as the console and `oarbank host-session list` show them: its report, the owner's
    assignments and which of them its statement carries."""
    stmt = statement_host_sessions(db, node["node_id"])
    f = facts(node)
    return {"node_id": node["node_id"], "hostname": node["hostname"], "enabled": enabled(node), "report": f,
            "summary": describe_node(node),
            "assignments": [{"module": m, "pool": e.get("pool"), "in_statement": m in stmt,
                             "applied": m in (f.get("assigned") or [])}
                            for m, e in sorted(node_assignments(db, node["node_id"]).items())]}


def fleet_doc(db: DB, node: str | None = None) -> dict:
    """Every node that reports host sessions or has an assignment (or one node)."""
    rows = db.q("SELECT * FROM nodes WHERE lifecycle!='retired'" + (" AND (node_id=? OR hostname=?)" if node else "")
                + " ORDER BY hostname", (node, node) if node else ())
    a = assignments(db)
    return {"nodes": [node_doc(db, n) for n in rows if node or facts(n).get("pools") or a.get(n["node_id"])]}
