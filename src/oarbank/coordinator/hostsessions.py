"""Host sessions on the coordinator side (docs/design/host-sessions.md; PLAN D64-D69, invariant S32), and the macOS
guests their commands may run in (docs/design/macos-guests.md; D73-D77, invariant S34).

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
network: [modes], modules, home_max_gb, origin}], declared?}` (the agent's report of its root helper and of the statement it applied; how
many slots are free now is the pool's capacity less the attempts that hold one).

Since 2.13 the owner may also declare the pools themselves in the signed statement (`host_session_pools`,
`host_session_release`; docs/design/host-session-pools.md, D72): `hostsessions.pool_set`, `pool_remove`, `pool_adopt`
(T2) and `release_quarantine` (T1), each pool's state from the statement and the root job's report (pool_rows), and
HOST_SESSION_POOL_APPLYING / HOST_SESSION_POOL_FAILED / HOST_SESSION_POOLS_FORBIDDEN / HOST_SESSION_POOLS_UNSIGNED in
place of HOST_SESSION_POOL_MISSING for a declared pool the node has not made yet.

macOS guests (core 2.14): the request may name guest images (`guests`, `guest_only`), and a stage then reserves the core
pool `macos_guest` beside `host_session`. The facts gain `guests: [{name, build, macos, xcode, runtimes, built_at,
bytes}]`, untrusted and bounded by clean_guests; a node with an image offers two `macos_guest` tokens (never more counted,
core._node_pools). A job that reserves one goes only where every image named by the module version the node runs is
present (guest_images), else MACOS_GUEST_IMAGE_MISSING.
"""
import json
import re

from .db import DB, jl

STATE = "host_session_assignments"          # {node_id: {module: {"pool": pool}}}: the owner's assignments
POOL = "host_session"                       # the core pool a stage reserves
PREFIX = POOL + ":"                         # + the account pool's name: the node pool a job's reservation names
NETWORKS = ("none", "allowlist", "open")
GUEST_POOL = "macos_guest"                  # the core pool a stage that uses a macOS guest reserves
MAX_GUESTS_LIVE = 2                         # macOS runs at most two macOS guests at once (D77)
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
    """The version's host-session request, {pool, network} and, when it names guest images, {guests, guest_only}; or
    None. The approval's requests and the release entry carry exactly this, so a request without guests keeps its bytes."""
    hs = getattr(getattr(manifest, "sandbox", None), "host_session", None)
    if hs is None:
        return None
    return {"pool": hs.pool, "network": hs.network,
            **({"guests": sorted(hs.guests), "guest_only": hs.guest_only} if hs.guests else {})}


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



# ------------------------------------------------------------------ pools declared by the owner (host-session-pools.md, D72)
#
# The owner declares a node's pools in its signed statement (`host_session_pools`, `host_session_release`); root on the
# node verifies the signature against its pinned owner keys and reconciles its registry. The coordinator keeps the
# declarations and the release counters, and computes each pool's state from the statement and what the node reports:
# `host_session.pools[].origin` ("local" | "declared"; missing: local) and `host_session.declared` = {seq, applied_at,
# error, pools: {<pool>: {ok, error, slots}}} once the root job ran.

POOLS = "host_session_pools"                # {node_id: {pool: {"slots", "modules", "home_max_gb"[, "adopt"]}}}: present = declared
RELEASES = "host_session_release"           # {node_id: {pool: n}}: rising per pool, kept after a pool goes
POOL_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")   # the manifest's pool name (sandbox.host_session.pool)
MODULE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")   # the node's rule for a pool's module names
MAX_SLOTS, MAX_POOLS = 8, 4                 # what root enforces whatever the statement says
MAX_MODULE, MAX_HOME_GB = 64, 4096          # a module name's length and a slot's home limit, as root checks them
POOL_CODES = ("HOST_SESSION_POOLS_UNSIGNED", "HOST_SESSION_POOLS_FORBIDDEN", "HOST_SESSION_POOL_APPLYING",
              "HOST_SESSION_POOL_FAILED")


def declared(db: DB, node_id: str) -> dict | None:
    """The node's declared pools ({} once the last one was removed), or None: its pools are managed on the node."""
    v = (db.get_state(POOLS, {}) or {}).get(node_id)
    return dict(v) if isinstance(v, dict) else None


def set_declared(db: DB, node_id: str, pool: str, entry: dict | None):
    a = db.get_state(POOLS, {}) or {}
    mine = dict(a.get(node_id) or {})
    if entry is None:
        mine.pop(pool, None)
    else:
        mine[pool] = entry
    a[node_id] = mine                       # stays, as {} after the last pool: the node then removes declared pools
    db.set_state(POOLS, a)


def releases(db: DB, node_id: str) -> dict:
    return dict((db.get_state(RELEASES, {}) or {}).get(node_id) or {})


def bump_release(db: DB, node_id: str, pool: str) -> int:
    a = db.get_state(RELEASES, {}) or {}
    mine = dict(a.get(node_id) or {})
    mine[pool] = int(mine.get(pool, 0)) + 1
    a[node_id] = mine
    db.set_state(RELEASES, a)
    return mine[pool]


def check_pool_entry(pool, slots, modules=None, home_max_gb=None, adopt: bool = False) -> dict:
    """A declared pool's entry, {slots, modules, home_max_gb} (+ `adopt: true` for a pool adopted from the node), within
    root's bounds; HostSessionError names the offending value."""
    if not isinstance(pool, str) or not POOL_RE.match(pool):
        raise HostSessionError(f"params.pool: {pool!r} is not a pool name: lowercase letters, digits and '-', starting "
                               "with a letter, at most 32 characters (the name a module's [sandbox].host_session.pool "
                               "requests)", 400, "bad_pool_name")
    if isinstance(slots, bool) or not isinstance(slots, int) or not 1 <= slots <= MAX_SLOTS:
        raise HostSessionError(f"params.slots: {slots!r} is not a whole number from 1 to {MAX_SLOTS} (one local account "
                               "per slot)", 400, "bad_slots")
    if isinstance(modules, str):
        modules = [m.strip() for m in modules.split(",") if m.strip()]
    if modules is not None:
        if not isinstance(modules, list):
            raise HostSessionError(f"params.modules: {modules!r} is not a list of module names (none: any assigned "
                                   "module)", 400, "bad_modules")
        bad = [m for m in modules if not (isinstance(m, str) and MODULE_RE.match(m) and len(m) <= MAX_MODULE)]
        if bad:
            raise HostSessionError(f"params.modules: {bad[0]!r} is not a module name (letters, digits, '.', '_', '+' "
                                   f"and '-', starting with a letter or digit, at most {MAX_MODULE} characters)", 400,
                                   "bad_modules")
        modules = sorted(set(modules)) or None
    if home_max_gb is not None:
        if isinstance(home_max_gb, bool) or not isinstance(home_max_gb, (int, float)) or \
                not 0 < home_max_gb <= MAX_HOME_GB:
            raise HostSessionError(f"params.home_max_gb: {home_max_gb!r} is not a size in GB above 0 and at most "
                                   f"{MAX_HOME_GB} (the most a slot's home may hold; root also caps it at the volume's "
                                   "free space)", 400, "bad_home_max_gb")
        home_max_gb = float(home_max_gb)
    return {"slots": slots, "modules": modules, "home_max_gb": home_max_gb, **({"adopt": True} if adopt else {})}


def _withheld(node: dict) -> str:
    """The agent's error when it withheld the request from root (`HOST_SESSION_POOLS_FORBIDDEN: ...` or
    `HOST_SESSION_POOLS_UNSIGNED: ...`, seq null), else ""."""
    d = facts(node).get("declared")
    e = str((d or {}).get("error") or "") if isinstance(d, dict) else ""
    return e if e.startswith(("HOST_SESSION_POOLS_FORBIDDEN", "HOST_SESSION_POOLS_UNSIGNED")) else ""


def pools_forbidden(node: dict) -> bool:
    """The node keeps its pools local: the effective `host_session_pools` setting is `local` (a machine's managed policy
    can force it), or the agent withheld a declaration for that reason."""
    from .settings.apply import flat_values
    return flat_values(node).get("host_session_pools") == "local" or \
        _withheld(node).startswith("HOST_SESSION_POOLS_FORBIDDEN")


def check_declare(db: DB, node: dict):
    """Declared pools need owner signing (root has no other key to check) and a node whose policy allows them."""
    from . import config as C
    if not C.RELEASE_SIGNING:
        raise HostSessionError("declared pools need owner signing: root on the node accepts only a statement signed by "
                               "the owner keys it pins, and this fleet does not sign (docs/release-signing.md); make the "
                               "pool on the node instead (sudo oarbank-node host-session-pool create)",
                               409, "HOST_SESSION_POOLS_UNSIGNED")
    if pools_forbidden(node):
        raise HostSessionError(f"{node['hostname']} keeps its host-session pools local (host_session_pools = local, "
                               "a machine's managed policy can force it): they are made on the machine",
                               409, "HOST_SESSION_POOLS_FORBIDDEN")


def _actual(p: dict) -> dict:
    return {"slots": p.get("slots", 0), "quarantined": p.get("quarantined", 0), "network": list(p.get("network") or []),
            "modules": p.get("modules") or None, "home_max_gb": p.get("home_max_gb")}


def pool_rows(db: DB, node: dict) -> list[dict]:
    """Every pool of the node, declared next to actual: [{name, origin, declared, actual, state, error}]. `state`:
    `local` (made on the node, not declared), `pending signature` (the statement that declares it is not signed yet),
    `applying` (signed, the node has not applied that seq yet), `applied`, `failed` (the root job's or the agent's error
    in `error`; a fleet that stopped signing fails with HOST_SESSION_POOLS_UNSIGNED), `forbidden` (the node keeps pools
    local)."""
    from . import config as C, statements
    nid = node["node_id"]
    f = facts(node)
    dec = declared(db, nid)
    actual = {p.get("name"): p for p in f.get("pools") or [] if isinstance(p, dict) and p.get("name")}
    cur = statements.statement(db, nid)
    stmt = json.loads(cur["statement"]) if cur else {}
    in_stmt = stmt.get("host_session_pools")
    applied = f.get("declared") if isinstance(f.get("declared"), dict) else {}
    a_seq = applied.get("seq")
    out = []
    for name in sorted(set(actual) | set(dec or {})):
        p, d = actual.get(name), (dec or {}).get(name)
        origin = (p.get("origin") or "local") if p else "declared"
        row = {"name": name, "origin": origin, "declared": dict(d) if d else None,
               "actual": _actual(p) if p else None, "state": "local", "error": None}
        out.append(row)
        if d is None and (dec is None or origin != "declared"):
            continue                        # made on the node and not declared: the node's own
        if pools_forbidden(node):
            row["state"] = "forbidden"
            continue
        if not C.RELEASE_SIGNING or _withheld(node).startswith("HOST_SESSION_POOLS_UNSIGNED"):
            row["state"] = "failed"
            row["error"] = _withheld(node) or "HOST_SESSION_POOLS_UNSIGNED: this fleet does not sign node statements"
            continue
        if not cur or in_stmt is None or (in_stmt.get(name) != d) or not cur.get("signature"):
            row["state"] = "pending signature"
            continue
        res = (applied.get("pools") or {}).get(name) if isinstance(applied.get("pools"), dict) else None
        if a_seq is None or a_seq < cur["seq"]:
            # the root job ran after this statement was built and refused it as a whole: that is its failure
            if applied.get("error") and (applied.get("applied_at") or 0) >= (stmt.get("signed_at") or 0):
                row["state"], row["error"] = "failed", str(applied["error"])
            else:
                row["state"] = "applying"
            continue
        if isinstance(res, dict) and res.get("ok") is False:
            row["state"], row["error"] = "failed", str(res.get("error") or "the root job did not say why")
        elif applied.get("error") and not res:
            row["state"], row["error"] = "failed", str(applied["error"])
        else:
            row["state"] = "applied"
    return out


def pool_states(db: DB, node: dict) -> dict:
    """{pool: its row} for placement and explain (pool_rows)."""
    return {r["name"]: r for r in pool_rows(db, node)}


def declared_reason(row: dict | None, pool: str):
    """Why a declared pool is not on the node yet, as (code, observed, expected), or None (not declared, or applied)."""
    if not row or row["declared"] is None:
        return None
    s = row["state"]
    if s == "failed" and str(row["error"]).startswith("HOST_SESSION_POOLS_UNSIGNED"):
        return "HOST_SESSION_POOLS_UNSIGNED", row["error"], f"owner signing, or pool {pool} made on the node"
    if s == "failed":
        return "HOST_SESSION_POOL_FAILED", f"failed: {row['error']}", f"pool {pool} applied by the node's root job"
    if s == "forbidden":
        return "HOST_SESSION_POOLS_FORBIDDEN", "host_session_pools = local", f"pool {pool} made on the node"
    if s in ("pending signature", "applying"):
        return "HOST_SESSION_POOL_APPLYING", s, f"pool {pool} applied by the node's root job"
    return None

# ------------------------------------------------------------------ what the node reports

def facts(node: dict) -> dict:
    """The node's `host_session` facts ({} from an agent before core 2.12)."""
    f = (jl(node.get("facts_json"), {}) or {}).get("host_session")
    return clean_facts(f) if isinstance(f, dict) else {}


IMAGE_RE = re.compile(r"[a-z][a-z0-9-]{0,31}")   # a guest image's name, as the manifest and the node's own command allow it
MAX_IMAGES, MAX_RUNTIMES, MAX_IMAGE_BYTES = 16, 16, 1 << 50


def _word(v, limit: int = 64) -> str:
    """A version or build a node reports, as text to show: a short printable string, else ""."""
    return v if isinstance(v, str) and len(v) <= limit and v.isprintable() else ""


def clean_guests(v) -> list[dict]:
    """A node's report of its guest images (each image's `image.json`), bounded: at most MAX_IMAGES entries with a valid
    name, each once, and only the fields of the contract, "" or None where a value is not what it should be."""
    out: dict = {}
    for g in v if isinstance(v, list) else []:
        name = g.get("name") if isinstance(g, dict) else None
        if not isinstance(name, str) or not IMAGE_RE.fullmatch(name) or name in out:
            continue
        at, size, rt = g.get("built_at"), g.get("bytes"), g.get("runtimes")
        number = lambda x: isinstance(x, (int, float)) and not isinstance(x, bool)
        out[name] = {"name": name, "build": _word(g.get("build")), "macos": _word(g.get("macos")), "xcode": _word(g.get("xcode")),
                     "runtimes": [w for w in map(_word, rt[:MAX_RUNTIMES]) if w] if isinstance(rt, list) else [],
                     "built_at": at if number(at) and 0 <= at < 1e11 else (_word(at) or None),
                     "bytes": int(size) if number(size) and 0 <= size <= MAX_IMAGE_BYTES else None}
        if len(out) == MAX_IMAGES:
            break
    return list(out.values())


def clean_facts(f: dict) -> dict:
    """The `host_session` facts with `guests` bounded (hello stores them so; facts() reads any row so)."""
    return {**f, "guests": clean_guests(f["guests"])} if "guests" in f else f


def guests(node: dict) -> list[dict]:
    """The macOS guest images on the node, by name."""
    return sorted(facts(node).get("guests") or [], key=lambda g: g["name"])


def guest_text(g: dict) -> str:
    """One image as the console and the CLI show it: its versions, simulator runtimes, build and size."""
    parts = [f"macOS {g['macos'] or '?'}", f"Xcode {g['xcode']}" if g["xcode"] else "no Xcode"]
    if g["runtimes"]:
        parts.append(f"simulators {', '.join(g['runtimes'])}")
    if g["build"]:
        parts.append(f"build {g['build']}")
    if g["bytes"] is not None:
        parts.append(f"{g['bytes'] / 1e9:.0f} GB")
    return ", ".join(parts)


def guest_rows(node: dict) -> list[dict]:
    return [{**g, "text": guest_text(g)} for g in guests(node)]


def guest_images(db: DB, node: dict, module: str) -> tuple[list[str], list[str]]:
    """(the images the module version this node runs names, those of them the node does not have)."""
    _, req = _version_request(db, node["node_id"], module)
    return missing_images(node, req)


def missing_images(node: dict, req: dict | None) -> tuple[list[str], list[str]]:
    want, have = (req or {}).get("guests") or [], {g["name"] for g in guests(node)}
    return want, [i for i in want if i not in have]


def reserves_guest(resources: dict | None) -> bool:
    return GUEST_POOL in ((resources or {}).get("pools") or {})


def guests_fit(db: DB, node: dict, module: str, resources: dict | None) -> bool:
    """Whether the node has every image a job with these resources needs (true for one that reserves no guest)."""
    return not reserves_guest(resources) or not guest_images(db, node, module)[1]


def enabled(node: dict) -> bool:
    """The node's effective `host_sessions` setting (the kill switch; a machine's managed policy can force it off)."""
    from .settings.apply import flat_values
    return flat_values(node).get("host_sessions") is not False


def node_pool(node: dict, pool: str) -> dict | None:
    return next((p for p in facts(node).get("pools") or [] if isinstance(p, dict) and p.get("name") == pool), None)


def check(node: dict, module: str, pool: str, network: str, open_off: bool = False,
          pools=None) -> tuple[str, object, object] | None:
    """Why this node cannot give `module` a slot of `pool` with `network` now, apart from every slot being held:
    (reason code, observed, expected), or None. The order is the design's: the kill switch, the owner's assignment (as
    the node applied it), the platform and install, the pool and its helper, the network. `pools`: () -> pool_states, read
    only when the pool is missing, so a pool the owner declared and the node has not made yet says why (D72)."""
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
    p = node_pool(node, pool)
    if p is None and pools is not None:
        why = declared_reason(pools().get(pool), pool)
        if why:
            return why
    if f.get("helper") != "running":
        return "HOST_SESSION_POOL_MISSING", f"helper {f.get('helper') or 'absent'}", "the root helper running"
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
    images = ", ".join(g["name"] for g in guests(node))
    return f"helper {f.get('helper') or 'absent'}" + (f"; {pools}" if pools else "; no pools") \
        + (f"; macOS guest images {images}" if images else "")


def node_doc(db: DB, node: dict) -> dict:
    """A node's host sessions as the console and `oarbank host-session list` show them: its report, the owner's
    assignments and which of them its statement carries, and every pool declared next to actual (pool_rows; `managed`:
    "coordinator" once the owner declared pools for the node, else "node"), and its macOS guest images (guest_rows)."""
    stmt = statement_host_sessions(db, node["node_id"])
    f = facts(node)
    return {"node_id": node["node_id"], "hostname": node["hostname"], "enabled": enabled(node), "report": f,
            "summary": describe_node(node), "pools": pool_rows(db, node), "guests": guest_rows(node),
            "managed": "node" if declared(db, node["node_id"]) is None else "coordinator",
            "pools_forbidden": pools_forbidden(node), "releases": releases(db, node["node_id"]),
            "assignments": [{"module": m, "pool": e.get("pool"), "in_statement": m in stmt,
                             "applied": m in (f.get("assigned") or [])}
                            for m, e in sorted(node_assignments(db, node["node_id"]).items())]}


def fleet_doc(db: DB, node: str | None = None) -> dict:
    """Every node that reports host sessions or guest images or has an assignment (or one node)."""
    rows = db.q("SELECT * FROM nodes WHERE lifecycle!='retired'" + (" AND (node_id=? OR hostname=?)" if node else "")
                + " ORDER BY hostname", (node, node) if node else ())
    a, dec = assignments(db), db.get_state(POOLS, {}) or {}
    from . import config as C
    return {"signing": bool(C.RELEASE_SIGNING), "nodes": [node_doc(db, n) for n in rows
                      if node or facts(n).get("pools") or guests(n) or a.get(n["node_id"]) or dec.get(n["node_id"])]}
