"""`oarbank node sign`: the owner's check before signing a node statement (`oarbank.node/v1`, coordinator/statements.py).

The owner's signature is the only gate on what a node applies in signing mode: folder grants, added tool paths,
listeners, host-session assignments and, since 2.13, the host-session pools root creates and deletes local accounts
for (docs/design/host-session-pools.md, D72). The coordinator builds the statement but does not hold the key, so this
side trusts nothing from it beyond the bytes to sign:

- the statement is parsed and checked here: its `type`, that `node_id` is the node asked for, that `fleet_id` is the
  fleet this key directory signs for, that `seq` is above the last statement signed from here for that node, and that
  it has no field this version does not know;
- the summary says what the signature grants and what changed since the statement last signed from here, with
  host-session pools and quarantine releases spelled out;
- the record of what was signed (`node-statements.json`, 0600, next to the signing key; never fetched from the
  coordinator) keeps, per node, the last statement signed, and the fleet id;
- a change to `host_session_pools` or `host_session_release` is never signed by `--yes` alone: at a terminal the owner
  answers, a script passes `--expect-sha256` of the exact statement.
"""
import hashlib
import json
import sys
import time
from pathlib import Path

TYPE = "oarbank.node/v1"
# every field of a node statement (statements.SIGNED_FIELDS, the fleet and the time); anything else is refused
KNOWN = {"type", "fleet_id", "node_id", "seq", "folders", "tools", "listeners", "host_sessions", "host_session_pools",
         "host_session_release", "signed_at"}
POOL_FIELDS = ("host_session_pools", "host_session_release")
RECORD = "node-statements.json"


class SignRefused(Exception):
    pass


def record_path(key: Path) -> Path:
    """The record of the node statements signed with keys in this directory: beside the key, in the owner's config."""
    return Path(key).parent / RECORD


def load_record(key: Path) -> dict:
    p = record_path(key)
    if not p.exists():
        return {"fleet_id": None, "nodes": {}}
    from ..platform import files
    if not files.owner_only(p):
        raise SignRefused(f"{p} has {files.access(p)}; the record of signed statements must be readable by its owner only")
    try:
        r = json.loads(p.read_text(encoding="utf-8"))
    except ValueError as e:
        raise SignRefused(f"{p} is not JSON ({e}): fix or remove it (the next signature then shows everything as new)")
    if not isinstance(r, dict) or not isinstance(r.get("nodes", {}), dict):
        raise SignRefused(f"{p} is not a record of signed statements")
    return {"fleet_id": r.get("fleet_id"), "nodes": dict(r.get("nodes") or {})}


def save_record(key: Path, rec: dict) -> None:
    from ..platform import files
    files.write_private(record_path(key), json.dumps(rec, indent=1, sort_keys=True) + "\n")


def pin_fleet(key: Path, fleet_id: str) -> None:
    """`oarbank owner set`: the owner key set is for this fleet; node statements of another fleet are refused here."""
    rec = load_record(key)
    if rec.get("fleet_id") != fleet_id:
        rec["fleet_id"] = fleet_id
        save_record(key, rec)


def sha256(stmt: str) -> str:
    return hashlib.sha256(stmt.encode()).hexdigest()


def parse(stmt: str) -> dict:
    try:
        s = json.loads(stmt)
    except ValueError as e:
        raise SignRefused(f"the statement is not JSON ({e})")
    if not isinstance(s, dict):
        raise SignRefused("the statement is not a JSON object")
    return s


def check(s: dict, node_id: str, rec: dict) -> list[str]:
    """Why this statement must not be signed for `node_id` (empty: it may)."""
    why = []
    if s.get("type") != TYPE:
        why.append(f"type is {s.get('type')!r}, not {TYPE!r}")
    if s.get("node_id") != node_id:
        why.append(f"it is for node {s.get('node_id')!r}, not {node_id!r}")
    fleet = rec.get("fleet_id")
    if not isinstance(s.get("fleet_id"), str) or not s["fleet_id"]:
        why.append("it names no fleet")
    elif fleet and s["fleet_id"] != fleet:
        why.append(f"it is for fleet {s['fleet_id']!r}; this key signs for fleet {fleet!r}")
    seq = s.get("seq")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
        why.append(f"seq {seq!r} is not a positive whole number")
    else:
        last = (rec["nodes"].get(node_id) or {}).get("seq")
        if isinstance(last, int) and seq <= last:
            why.append(f"seq {seq} is not above seq {last}, the last statement you signed for this node")
    unknown = sorted(set(s) - KNOWN)
    if unknown:
        why.append(f"fields this version of oarbank does not know: {', '.join(unknown)}")
    for f in POOL_FIELDS:
        if f in s and not isinstance(s[f], dict):
            why.append(f"{f} is not an object")
    if isinstance(s.get("host_session_pools"), dict):
        for name, e in s["host_session_pools"].items():
            if not isinstance(e, dict):
                why.append(f"host_session_pools.{name} is not an object")
    return why


def touches_pools(s: dict, prev: dict | None) -> bool:
    """The statement changes what root does with local accounts: its pools or releases differ from the last one signed
    here (first signature for the node: it carries either field)."""
    if prev is None:
        return any(f in s for f in POOL_FIELDS)
    return any(s.get(f) != prev.get(f) or (f in s) != (f in prev) for f in POOL_FIELDS)


# ------------------------------------------------------------------ the summary

def _mark(new, old, first: bool) -> str:
    if first or old is None:
        return "+"
    return " " if new == old else "~"


def _keyed(section, field: str) -> dict:
    """A section as {key: entry} (tools are a list: keyed by module/id/path)."""
    if isinstance(section, dict):
        return section
    if isinstance(section, list):
        return {f"{t.get('module')}/{t.get('id')}" if isinstance(t, dict) else str(t): t for t in section}
    return {}


def _entry_text(field: str, key: str, e) -> str:
    if field == "folders" and isinstance(e, dict):
        return f"{key}: {e.get('access')} {e.get('path')}"
    if field == "tools" and isinstance(e, dict):
        return f"{key}: {e.get('path')}"
    if field == "host_sessions" and isinstance(e, dict):
        return f"{key}: pool {e.get('pool')}"
    return f"{key}: {json.dumps(e, sort_keys=True, default=str)}"


SECTIONS = (("folders", "folders the node's modules may use"), ("tools", "tool paths added for the node"),
            ("listeners", "inbound listeners"), ("host_sessions", "modules assigned host sessions"))


def _pool_text(e: dict) -> str:
    mods = e.get("modules")
    home = e.get("home_max_gb")
    return (f"{e.get('slots')} slot(s), modules {', '.join(mods) if mods else 'any assigned module'}, home limit "
            f"{f'{home:g} GB' if isinstance(home, (int, float)) else 'the node default'}")


def _pool_lines(s: dict, prev: dict | None) -> list[str]:
    first = prev is None
    new = s.get("host_session_pools")
    old = None if first else prev.get("host_session_pools")
    out = []
    if new is None:
        out.append("  pools are managed on the node (this statement declares none)"
                   + ("; the statement you signed before declared some: root keeps the pools as they are"
                      if isinstance(old, dict) and old else ""))
        return out
    old = old if isinstance(old, dict) else {}
    if not new and not old:
        out.append("  no pool declared: root removes any pool it made for an earlier declaration")
    for name in sorted(set(new) | set(old)):
        n, o = new.get(name), old.get(name)
        if n is None:
            out.append(f"  - REMOVE pool {name} (was {_pool_text(o)}): root deletes its accounts and their homes"
                       + (" (they were made on the node by an administrator and adopted)" if o.get("adopt") else ""))
            continue
        adopting = n.get("adopt") and (o is None or not o.get("adopt"))
        adopt = "; ADOPTS the pool an administrator made on the node: its accounts become managed from the " \
            "coordinator, and a later remove deletes them" if adopting else ""
        if o is None:
            out.append(f"  + {'ADOPT' if n.get('adopt') else 'CREATE'} pool {name}: {_pool_text(n)}" + adopt)
        elif o == n:
            out.append(f"    pool {name}: {_pool_text(n)}, unchanged" + (" (adopted)" if n.get("adopt") else ""))
        else:
            what = [f"slots {o.get('slots')} -> {n.get('slots')}"] if o.get("slots") != n.get("slots") else []
            if o.get("modules") != n.get("modules"):
                what.append(f"modules {', '.join(o.get('modules') or ['any'])} -> {', '.join(n.get('modules') or ['any'])}")
            if o.get("home_max_gb") != n.get("home_max_gb"):
                what.append(f"home limit {o.get('home_max_gb') or 'default'} -> {n.get('home_max_gb') or 'default'} GB")
            verb = "RESIZE" if o.get("slots") != n.get("slots") else "CHANGE"
            out.append(f"  ~ {verb} pool {name}: {'; '.join(what) or 'entry changed'} (now {_pool_text(n)})" + adopt)
            if (n.get("slots") or 0) < (o.get("slots") or 0):
                out.append(f"      shrinking deletes the {o.get('slots') - n.get('slots')} highest-numbered account(s) "
                           "and their homes")
    return out


def summary(s: dict, prev: dict | None, node_label: str, digest: str, prev_seq=None) -> list[str]:
    """What signing `s` grants on the node and what changed since `prev`, the statement last signed here (None: the
    first, everything is new)."""
    first = prev is None
    out = [f"node statement for {node_label}: node {s.get('node_id')}, fleet {s.get('fleet_id')}, seq {s.get('seq')}",
           f"  sha256 {digest}",
           "  first statement you sign for this node: everything below is new" if first else
           f"  changes since the statement you last signed for this node (seq {prev_seq}) are marked + new, ~ changed, "
           "- removed"]
    for field, title in SECTIONS:
        new, old = _keyed(s.get(field), field), ({} if first else _keyed(prev.get(field), field))
        out.append(f"{title}:" + ("" if new or old else " none"))
        for k in sorted(set(new) | set(old)):
            if k not in new:
                out.append(f"  - {_entry_text(field, k, old[k])}")
            else:
                out.append(f"  {_mark(new[k], None if first else old.get(k), first)} {_entry_text(field, k, new[k])}")
    pools_changed = touches_pools(s, prev)
    out.append("")
    out.append("HOST-SESSION POOLS: root on the node creates and deletes local accounts (obhs-<pool>-<n>) to match"
               + (" -- THIS SIGNATURE CHANGES THEM" if pools_changed else ""))
    out.extend(_pool_lines(s, prev))
    rel, old_rel = s.get("host_session_release") or {}, ({} if first else prev.get("host_session_release") or {})
    asked = {p: n for p, n in rel.items() if n != old_rel.get(p)}
    out.append("QUARANTINE RELEASES: " + (", ".join(f"pool {p} (request {n})" for p, n in sorted(asked.items()))
                                          + ": root cleans the pool's quarantined slots now" if asked else "none new"))
    if pools_changed:
        out.append("APPLYING THIS RESTARTS THE NODE'S HOST-SESSION HELPER: every host session running on the node ends "
                   "(its job is requeued). Removing a pool deletes its accounts and their homes.")
    return out


# ------------------------------------------------------------------ the command

def resolve(api, target: str, statements: dict) -> tuple[str, str]:
    """(node id, label): the id as the coordinator maps a hostname to it; shown, and the statement must name it."""
    if target in statements:
        return target, target
    from urllib.parse import quote
    try:
        n = api("GET", f"/api/v1/nodes/{quote(target, safe='')}")["node"]
    except (KeyError, TypeError):
        raise SignRefused(f"no node {target!r}")
    return n["node_id"], f"{n.get('hostname') or target} ({n['node_id']})"


def sign_node(target: str, key: Path, *, api, run_op, show=False, yes=False, expect_sha256=None, reason=None,
              out=print, isatty=None) -> dict | None:
    """Check, summarise, confirm, sign and submit the target's current statement; record it once the coordinator took
    it. Returns the operation's response (None with `show`)."""
    from .. import signing
    sts = api("GET", "/api/v1/statements")["statements"]
    node_id, label = resolve(api, target, sts)
    stmt = (sts.get(node_id) or {}).get("statement")
    if not stmt:
        raise SignRefused(f"{label} has no statement (it gets one once a folder, a tool path, a listener, a host session "
                          "or a pool is set for it)")
    s = parse(stmt)
    rec = load_record(key)
    last = rec["nodes"].get(node_id) or {}
    prev = None
    if last.get("statement"):
        try:
            prev = json.loads(last["statement"])
        except ValueError:
            prev = None
    digest = sha256(stmt)
    for line in summary(s, prev, label, digest, last.get("seq")):
        out(line)
    why = check(s, node_id, rec)
    if why:
        raise SignRefused("refusing to sign: " + "; ".join(why))
    pools = touches_pools(s, prev)
    if show:
        out(f"nothing signed (--show). To sign exactly this statement: oarbank node sign {target} --expect-sha256 {digest}")
        return None
    if expect_sha256 is not None:
        if expect_sha256.strip().lower() != digest:
            raise SignRefused(f"the statement's sha256 is {digest}, not {expect_sha256.strip()}: it changed since that "
                              "hash was taken; review it again (--show)")
    elif yes and pools:
        raise SignRefused("this statement changes host-session pools or quarantine releases (root creates or deletes "
                          "local accounts): --yes alone does not sign it. Answer at a terminal, or pass --expect-sha256 "
                          f"{digest} after reviewing it")
    elif not yes:
        tty = sys.stdin.isatty() if isatty is None else isatty
        if not tty:
            raise SignRefused("nobody at a terminal to confirm: pass --expect-sha256 <sha256 above>"
                              + ("" if pools else " (or --yes: it does not change host-session pools)"))
        if input(f"sign this statement for {label}? [y/N] ").strip().lower() != "y":
            raise SignRefused("not signed")
    sig = signing.sign(stmt, key)
    res = run_op("nodes.sign_statement", node_id, {"statement": stmt, "signature": sig}, reason, True)
    rec["nodes"][node_id] = {"seq": s["seq"], "sha256": digest, "statement": stmt, "signed_at": int(time.time())}
    rec["fleet_id"] = rec.get("fleet_id") or s["fleet_id"]
    save_record(key, rec)
    return res
