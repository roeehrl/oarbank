"""Operation execution (PLAN D14, D15, D21): the single path by which anything changes fleet state.

    POST /api/v1/ops/{op}   {"target": ..., "params": {...}, "reason": ..., "dry_run": bool,
                             "plan_id": ..., "confirm": ...}
    headers: If-Match (versioned resources), Idempotency-Key (creations)

`execute()` enforces the registry entry (oarbank.contracts.operations): role, reason
policy, preview-then-apply with plan ids for T2/T3 (409 with a fresh plan on drift), typed
confirmation at T3, If-Match (412 on mismatch, 428 when missing at T2+), idempotency keys (400 missing,
422 reused with another payload), and writes one audit row per request, accepted or refused, in the
same transaction as the mutation (atomic handlers) or right after it (handlers that call module code or
do long file work outside the lock).

The console and oarbank are both clients of this endpoint, so the GUI can do nothing the API cannot.
"""
import hashlib
import json
from pathlib import Path
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from ..common import canonical_json
from ..contracts import operations as registry
from . import audit, clock, core, effects, placement, protection, releases, settings
from .db import DB, jl

PLAN_TTL_S = 1800


@dataclass
class OpRequest:
    op: str
    actor: str
    source: str = "api"                     # gui | cli | api | system | scheduler
    target: str | None = None
    params: dict = field(default_factory=dict)
    reason: str | None = None
    dry_run: bool = False
    plan_id: str | None = None
    confirm: str | None = None
    if_match: int | None = None
    idempotency_key: str | None = None
    user_agent: str | None = None
    request_id: str = field(default_factory=audit.request_id)
    payload: str | None = None              # hash of (op, target, params) as received
    prepared: Any = None                    # Handler.prepare's result (computed outside the transaction)
    plan_impact: dict | None = None         # the reviewed plan's impact (T2/T3), for handlers that need it
    role: str | None = None                 # the caller's role (access.py); None: the coordinator itself
    scope: str | None = None                # a scoped token's scope ("module:<name>"), which limits the operations
    # secrets.set's value, beside params: never in the payload hash, a plan, an idempotency row, the audit or a repr
    secret: str | None = field(default=None, repr=False)

    def payload_hash(self) -> str:
        return hashlib.sha256(canonical_json({"op": self.op, "target": self.target, "params": self.params}).encode()).hexdigest()


@dataclass
class Handler:
    target_type: str
    apply: Callable[[DB, OpRequest], Any]
    snapshot: Callable[[DB, OpRequest], Any] = lambda db, r: None       # before/after state for the audit row
    impact: Callable[[DB, OpRequest], dict] = lambda db, r: {}         # preview: what would change
    versions: Callable[[DB, OpRequest], list[str]] = lambda db, r: []  # versioned resource keys read
    atomic: bool = True                     # False: runs outside the transaction (module IPC, long I/O)
    prepare: Callable[[DB, "OpRequest"], Any] | None = None   # outside the transaction (module IPC); result in req.prepared
    name: Callable[[DB, OpRequest], str] = lambda db, r: str(r.target)  # what a T3 confirmation must type
    target: Callable[[DB, OpRequest], None] | None = None   # checks the target's form (normalizing it) before anything reads it
    tier: Callable[[OpRequest], str] | None = None   # the request's own tier when it depends on what it changes (settings.apply)


def tier_of(req: OpRequest) -> str:
    """The friction tier of this request: the registry's, or the handler's own for an operation whose tier follows
    what it changes (settings.apply: each key's danger tier and scope)."""
    h = HANDLERS.get(req.op)
    return h.tier(req) if h is not None and h.tier is not None else registry.REGISTRY[req.op].tier


HANDLERS: dict[str, Handler] = {}


def handler(op_id: str, **kw):
    if op_id not in registry.REGISTRY:
        raise KeyError(f"no registry entry for {op_id}")

    def deco(fn):
        HANDLERS[op_id] = Handler(apply=fn, **kw)
        return fn
    return deco


# ------------------------------------------------------------------ versions and plans

def version(db: DB, key: str) -> int:
    r = db.one("SELECT version FROM resource_versions WHERE key=?", (key,))
    return r["version"] if r else 0


def bump(db: DB, key: str) -> int:
    v = version(db, key) + 1
    db.x("INSERT INTO resource_versions(key,version) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET version=excluded.version",
         (key, v))
    return v


def _make_plan(db: DB, req: OpRequest, h: Handler, impact: dict | None = None) -> dict:
    vers = {k: version(db, k) for k in h.versions(db, req)}
    impact = h.impact(db, req) if impact is None else impact
    pid = "pl_" + secrets.token_hex(8)
    now = time.time()
    db.x("INSERT INTO plans(plan_id,operation,request_json,versions_json,impact_json,actor,created_at,expires_at)"
         " VALUES(?,?,?,?,?,?,?,?)",
         (pid, req.op, json.dumps({"target": req.target, "params": req.params}), json.dumps(vers), json.dumps(impact, default=str),
          req.actor, now, now + PLAN_TTL_S))
    return {"plan_id": pid, "op": req.op, "target": req.target, "params": req.params, "impact": impact,
            "versions": vers, "expires_at": now + PLAN_TTL_S, "tier": tier_of(req),
            "confirm_required": tier_of(req) == "T3", "confirm_name": h.name(db, req)}


# ------------------------------------------------------------------ execution

class OpError(core.ApiError):
    def __init__(self, status, code, detail="", outcome=None, extra=None, headers=None):
        super().__init__(status, code, detail, headers=headers)
        self.outcome, self.extra = outcome, extra or {}


def identity_role(db) -> str:
    from . import identity
    return identity.role(db)


def execute(db: DB, req: OpRequest) -> dict:
    op = registry.REGISTRY.get(req.op)
    if op is None:
        raise OpError(404, "unknown_operation", req.op)
    h = HANDLERS[req.op]                      # every registered operation has one (tests/test_contracts.py)
    try:
        from . import coordmove
        if not coordmove.serving(db) and not req.op.startswith("coordinator."):
            raise core.ApiError(409, "coordinator_moving", f"this coordinator is {coordmove.phase(db)} "
                                f"({identity_role(db)}): only coordinator operations run now")
        return _execute(db, req, op, h)
    except core.ApiError as e:
        outcome = getattr(e, "outcome", None) or ("denied" if e.status == 403 else "conflict" if e.status in (409, 412)
                                                  else "error" if e.status >= 500 else "rejected")
        audit.append(db, actor=req.actor, source=req.source, operation=req.op, category=op.category,
                     target_type=h.target_type, target_id=str(req.target), outcome=outcome,
                     request_id=req.request_id, reason=req.reason, dry_run=req.dry_run, plan_id=req.plan_id,
                     idempotency_key=req.idempotency_key, user_agent=req.user_agent, error=f"{e.code}: {e.detail}"[:500])
        raise


ROLE_RANK = {"viewer": 0, "operator": 1, "admin": 2}


def _execute(db: DB, req: OpRequest, op: registry.Operation, h: Handler) -> dict:
    tier = tier_of(req)
    if req.role is not None and ROLE_RANK.get(req.role, -1) < ROLE_RANK[op.min_role]:
        raise OpError(403, "forbidden_role", f"{req.op} needs the {op.min_role} role; {req.actor} is {req.role}")
    if req.scope:
        mod = req.scope.split(":", 1)[1] if req.scope.startswith("module:") else ""
        if not mod or not req.op.startswith(f"mod.{mod.replace('-', '_')}."):
            raise OpError(403, "token_scope", f"this token may run only {req.scope}'s own operations, not {req.op}")
    if req.secret is not None and (req.op not in SECRET_OPS or req.dry_run or req.plan_id):
        raise OpError(400, "secret_not_accepted", f"only {' and '.join(SECRET_OPS)} take a secret value, and never as a "
                      "preview or a plan")
    req.payload = req.payload_hash()          # of the request as sent (handlers may fill in the target)
    # reason policy (from the request's tier: a settings change set may be T0 on a node and T2 for the fleet)
    reason_policy = op.reason if op.reason and tier == op.tier else registry.DEFAULT_REASON[tier]
    if reason_policy == "required" and not (req.reason and req.reason.strip()) and not req.dry_run:
        raise OpError(400, "reason_required", f"{req.op} ({tier}) needs a reason")
    # idempotency for creations
    ikey = None
    if op.idempotency == "key":
        if not req.idempotency_key and not req.dry_run:
            raise OpError(400, "idempotency_key_required", f"{req.op} creates something: send an Idempotency-Key")
        if req.idempotency_key:
            ikey = f"op:{req.op}:{req.idempotency_key}"
            prev = db.one("SELECT response_json FROM idempotency WHERE key=?", (ikey,))
            if prev:
                stored = json.loads(prev["response_json"])
                if stored.get("_payload") != req.payload:
                    raise OpError(422, "idempotency_key_reused", "the key was used for a different request")
                return {**stored["response"], "replayed": True}
    if h.target is not None and not req.plan_id:
        h.target(db, req)                     # a plan's target was checked when it was previewed
    # preview
    if req.dry_run:
        impact = h.impact(db, req)                    # outside the lock: may ask the module (op.plan)
        with db.tx():
            plan = _make_plan(db, req, h, impact)
            audit.append(db, actor=req.actor, source=req.source, operation=req.op, category="access",
                         target_type=h.target_type, target_id=str(req.target), outcome="ok", request_id=req.request_id,
                         reason=req.reason, dry_run=True, plan_id=plan["plan_id"], user_agent=req.user_agent)
        return {"ok": True, "plan": plan}
    # T2/T3: apply only a reviewed plan; any tier applies the plan it names exactly as previewed
    plan_row = None
    if tier in ("T2", "T3") and not req.plan_id:
        raise OpError(428, "plan_required", f"{req.op} is {tier}: preview with dry_run and apply the plan_id")
    if req.plan_id:
        plan_row = db.one("SELECT * FROM plans WHERE plan_id=?", (req.plan_id,))
        if not plan_row or plan_row["operation"] != req.op:
            raise OpError(404, "unknown_plan", req.plan_id)
        if plan_row["applied_at"]:
            raise OpError(409, "plan_used", req.plan_id)
        if plan_row["expires_at"] < time.time():
            raise OpError(409, "plan_expired", req.plan_id)
        planned = json.loads(plan_row["request_json"])
        req.target, req.params = planned["target"], planned["params"]
        req.plan_impact = json.loads(plan_row["impact_json"] or "{}")
        if h.tier is not None:                # the planned change decides the tier, and so the reason and confirmation
            tier = tier_of(req)
            if registry.DEFAULT_REASON[tier] == "required" and not (req.reason and req.reason.strip()):
                raise OpError(400, "reason_required", f"{req.op} ({tier}) needs a reason")
        if tier == "T3" and (req.confirm or "") != h.name(db, req):
            raise OpError(400, "confirmation_required", f"type the name {h.name(db, req)!r} to confirm")
    try:
        if h.prepare is not None:
            req.prepared = h.prepare(db, req)         # module IPC happens here, never under the lock
        if not h.atomic:
            return _apply_non_atomic(db, req, op, h, plan_row, ikey)
        return _apply_atomic(db, req, op, h, plan_row, ikey)
    except OpError as e:
        if e.code == "plan_drift":            # after the rollback: hand back a fresh plan to review
            fresh_req = OpRequest(**{**req.__dict__, "dry_run": True, "plan_id": None})
            impact = h.impact(db, fresh_req)
            with db.tx():
                e.extra["plan"] = _make_plan(db, fresh_req, h, impact)
        raise


def _apply_atomic(db, req, op, h, plan_row, ikey):
    with db.tx():
        _check_versions(db, req, op, h, plan_row)
        before = h.snapshot(db, req)
        result = h.apply(db, req)
        after = h.snapshot(db, req)
        new_versions = {k: bump(db, k) for k in h.versions(db, req)} if op.versioned else {}
        if plan_row:
            db.x("UPDATE plans SET applied_at=? WHERE plan_id=?", (time.time(), plan_row["plan_id"]))
        rec = audit.append(db, actor=req.actor, source=req.source, operation=req.op, category=op.category,
                           target_type=h.target_type, target_id=str(req.target), outcome="ok", request_id=req.request_id,
                           reason=req.reason, before=before, after=after, plan_id=req.plan_id,
                           idempotency_key=req.idempotency_key, user_agent=req.user_agent)
        resp = {"ok": True, "op": req.op, "target": req.target, "result": result, "versions": new_versions,
                "audit_event_id": rec.event_id, "request_id": req.request_id}
        if ikey:
            db.x("INSERT INTO idempotency(key,response_json,at) VALUES(?,?,?)",
                 (ikey, json.dumps({"_payload": req.payload, "response": resp}, default=str), time.time()))
    return resp


def _check_versions(db, req, op, h, plan_row):
    keys = h.versions(db, req)
    if not keys:
        return
    if plan_row:
        planned = json.loads(plan_row["versions_json"])
        drift = {k: (planned.get(k), version(db, k)) for k in keys if planned.get(k) != version(db, k)}
        if drift:
            raise OpError(409, "plan_drift", f"changed since the preview: {sorted(drift)}", outcome="conflict")
        return
    if req.if_match is None:
        if op.versioned and op.tier in ("T2", "T3"):
            raise OpError(428, "precondition_required", "send If-Match with the resource version")
        return
    cur = version(db, keys[0])
    if req.if_match != cur:
        raise OpError(412, "version_mismatch", f"{keys[0]} is at version {cur}, not {req.if_match}", outcome="conflict")


def _apply_non_atomic(db, req, op, h, plan_row, ikey):
    before = h.snapshot(db, req)
    if plan_row:
        with db.tx():
            _check_versions(db, req, op, h, plan_row)
            db.x("UPDATE plans SET applied_at=? WHERE plan_id=?", (time.time(), plan_row["plan_id"]))
    result = h.apply(db, req)                       # outside the lock: may call module code or take minutes
    after = h.snapshot(db, req)
    with db.tx():
        rec = audit.append(db, actor=req.actor, source=req.source, operation=req.op, category=op.category,
                           target_type=h.target_type, target_id=str(req.target), outcome="ok", request_id=req.request_id,
                           reason=req.reason, before=before, after=after, plan_id=req.plan_id,
                           idempotency_key=req.idempotency_key, user_agent=req.user_agent)
        resp = {"ok": True, "op": req.op, "target": req.target, "result": result, "audit_event_id": rec.event_id,
                "request_id": req.request_id}
        if ikey:
            db.x("INSERT OR REPLACE INTO idempotency(key,response_json,at) VALUES(?,?,?)",
                 (ikey, json.dumps({"_payload": req.payload, "response": resp}, default=str), time.time()))
    return resp


# ------------------------------------------------------------------ helpers for handlers

def _node(db, nid):
    n = db.one("SELECT * FROM nodes WHERE node_id=? OR hostname=?", (nid, nid))
    if not n:
        raise core.ApiError(404, "not_found", f"node {nid}")
    return n


def _node_snap(db, req):
    return db.one("SELECT node_id, hostname, lifecycle, desired_state, settings_rev, quarantine_reason, want_doctor "
                  "FROM nodes WHERE node_id=? OR hostname=?", (req.target, req.target))


def _nid(db, req):
    return _node(db, req.target)["node_id"]


def _live_on(db, nid):
    return db.one("SELECT COUNT(*) n FROM attempts WHERE node_id=? AND state='live'", (nid,))["n"]


def _job_snap(db, req):
    return db.one("SELECT job_id, state, priority, generation, exec_failures FROM jobs WHERE job_id=?", (req.target,))


def _campaign_snap(db, req):
    return db.one("SELECT campaign_id, module, name, state, weight, priority FROM campaigns WHERE campaign_id=?", (req.target,))


def _setting_snap(key):
    return lambda db, req: {key: db.get_state(key)}


# ------------------------------------------------------------------ fleet

def _fleet_snap(db, req):
    return {"fleet_state": db.get_state("fleet_state", "active")}


def _set_fleet(state):
    def apply(db, req):
        db.set_state("fleet_state", state)
        n = 0
        if state == "halted":
            for a in db.q("SELECT attempt_id, node_id FROM attempts WHERE state='live'"):
                core._end_attempt(db, a["attempt_id"], "released", "fleet_halt", count_failure=False)
                core._push(db, a["node_id"], "revoke", a["attempt_id"])
                n += 1
        db.event("fleet_state", actor=req.actor, reason=f"{state}: {req.reason or ''}".strip())
        return {"fleet_state": state, "attempts_released": n}
    return apply


for _op, _st in (("fleet.pause", "paused"), ("fleet.halt", "halted"), ("fleet.resume", "active")):
    HANDLERS[_op] = Handler(target_type="fleet", apply=_set_fleet(_st), snapshot=_fleet_snap,
                            impact=lambda db, r: {"live_attempts": db.one("SELECT COUNT(*) n FROM attempts WHERE state='live'")["n"],
                                                  "pending_jobs": db.one("SELECT COUNT(*) n FROM jobs WHERE state='pending'")["n"]})


# ------------------------------------------------------------------ nodes

def _admission(fn):
    """Run an approval step, its refusals as the operation's (a settings refusal keeps its per-change errors)."""
    from .admission import AdmissionError
    try:
        return fn()
    except AdmissionError as e:
        raise OpError(e.status, e.code, e.detail, extra={"errors": e.errors} if e.errors else None)


def _admission_params(req) -> dict:
    from . import admission
    return _admission(lambda: admission.parse(req.params))


def _admit_impact(db, req, e: dict | None) -> dict:
    """The enrollment, whether approving it keeps a known node or makes a new one (warning when it looks like a known
    node it cannot prove it is: nodeidentity.py), and what the node starts as: its admission options and the fleet's
    onboarding policy, previewed by running the approval and rolling it back (admission.preview)."""
    from . import admission, nodeidentity
    if not e:
        return {"enrollment": None}
    full = db.one("SELECT * FROM enrollments WHERE enrollment_id=?", (e["enrollment_id"],))
    out = {"enrollment": e, **nodeidentity.impact(db, full)}
    adm = _admission_params(req)
    if full["status"] != "pending":
        return out
    start = _admission(lambda: admission.preview(db, full, adm))
    if start.get("same_machine"):           # the owner says it is the old node: the warning is answered
        out.pop("old_record", None)
        out["warning"] = (f"you confirm this machine is {adm['adopt']}: its settings move to the new node and the old "
                          "record is retired (it cannot be undone by un-retiring)")
    return {**out, **start}


def _admit_tier(req) -> str:
    """T3 when the approval retires the old record it replaces (as nodes.retire is), else the registry's T2."""
    return "T3" if (req.params or {}).get("adopt_settings_from") else "T2"


def _admit_name(db, req) -> str:
    """What a T3 approval (one that retires the node it replaces) must type: that node's name."""
    who = (req.params or {}).get("adopt_settings_from")
    n = db.one("SELECT hostname FROM nodes WHERE node_id=? OR hostname=?", (who, who)) if who else None
    return n["hostname"] if n else str(req.target)


def _enrollment_row(db, r):
    return db.one("SELECT enrollment_id, hostname, peer_ip, status FROM enrollments WHERE enrollment_id=?", (r.target,))


@handler("nodes.admit", target_type="enrollment",
         snapshot=lambda db, r: db.one("SELECT enrollment_id, status, hostname, node_id FROM enrollments WHERE enrollment_id=?",
                                       (r.target,)),
         impact=lambda db, r: _admit_impact(db, r, _enrollment_row(db, r)), tier=_admit_tier, name=_admit_name)
def _admit(db, req):
    """Approve an enrollment, with what the node starts as (admission.py): state, module switches, settings, labels,
    groups, or the settings of the old node it replaces (which is then retired)."""
    adm = _admission_params(req)
    return _admission(lambda: core.approve_enrollment(db, req.target, req.actor, admission=adm))


@handler("nodes.reject_enrollment", target_type="enrollment",
         snapshot=lambda db, r: db.one("SELECT enrollment_id, status FROM enrollments WHERE enrollment_id=?", (r.target,)))
def _reject(db, req):
    return core.reject_enrollment(db, req.target, req.actor)


def _state_handler(desired):
    def apply(db, req):
        core.set_node_state(db, _nid(db, req), desired, req.actor)
        return {"desired_state": desired}
    return apply


for _op, _st in (("nodes.pause", "paused"), ("nodes.resume", "active"), ("nodes.drain", "draining")):
    HANDLERS[_op] = Handler(target_type="node", apply=_state_handler(_st), snapshot=_node_snap,
                            impact=lambda db, r: {"live_attempts": _live_on(db, _nid(db, r))})


@handler("nodes.quarantine", target_type="node", snapshot=_node_snap,
         impact=lambda db, r: {"live_attempts_revoked": _live_on(db, _nid(db, r))})
def _quarantine(db, req):
    core.quarantine(db, _nid(db, req), req.reason or "manual", req.actor)
    return {"lifecycle": "quarantined"}


@handler("nodes.clear_quarantine", target_type="node", snapshot=_node_snap)
def _clear(db, req):
    core.clear_quarantine(db, _nid(db, req), req.actor)
    return {"lifecycle": "enrolled"}


@handler("nodes.run_doctor", target_type="node", snapshot=_node_snap)
def _doctor(db, req):
    nid = _nid(db, req)
    db.x("UPDATE nodes SET want_doctor=1 WHERE node_id=?", (nid,))
    db.event("doctor_requested", actor=req.actor, node_id=nid)
    return {"want_doctor": True}


@handler("nodes.recertify", target_type="node", snapshot=_node_snap)
def _recertify(db, req):
    core.recertify(db, _nid(db, req), req.actor)
    return {"recertify": True}


def _pinned_open(db, nid) -> list[int]:
    return core.pinned_open(db, nid)


def _retire_impact(db, r) -> dict:
    from . import listeners
    out = {"live_attempts": _live_on(db, _nid(db, r)), "pinned_jobs_cancelled": len(_pinned_open(db, _nid(db, r)))}
    warn = listeners.retire_warning(db, _nid(db, r))          # an offline node cannot release its router mappings
    return {**out, "warning": warn} if warn else out


@handler("nodes.retire", target_type="node", snapshot=_node_snap, name=lambda db, r: _node(db, r.target)["hostname"],
         impact=_retire_impact)
def _retire(db, req):
    nid = _nid(db, req)
    n = core.retire_node(db, nid, req.actor)
    return {"lifecycle": "retired", "pinned_jobs_cancelled": n}


# ------------------------------------------------------------------ protection (on the settings chain)

def _prot_scope(db, req) -> tuple[str, str]:
    try:
        return protection.scope_of(db, req.target)
    except protection.ProtectionError as e:
        raise core.ApiError(404, "not_found", str(e))


def _prot_config(db, req) -> dict:
    cfg = req.params.get("config")
    if cfg is None:
        raise core.ApiError(400, "missing_config", "params.config: the scope's own protection section")
    scope, sid = _prot_scope(db, req)
    try:
        return protection.validate(cfg, protection.node_os(db, sid) if scope == "node" else None)
    except protection.ProtectionError as e:
        raise core.ApiError(422, "bad_protection", str(e))


def _prot_changes(db, req) -> list:
    from .settings import resolve as V
    scope, sid = _prot_scope(db, req)
    changes = protection.changes_for(V.snapshot(db), scope, sid, _prot_config(db, req))
    if not changes:
        raise core.ApiError(409, "no_change", "the section is what this scope already sets")
    return changes


def _prot_impact(db, req) -> dict:
    out = _settings(lambda: settings.apply.plan(db, _prot_changes(db, req)))
    scope, sid = _prot_scope(db, req)
    if scope == "node":
        try:
            out.update({k: v for k, v in protection.preview(db, sid, _prot_config(db, req)).items() if k != "node_id"})
        except protection.ProtectionError as e:
            raise core.ApiError(422, "bad_protection", str(e))
    return out


def _prot_snap(db, req):
    from .settings import resolve as V
    try:
        scope, sid = protection.scope_of(db, req.target)
    except protection.ProtectionError:
        return None
    return {"scope": scope, "scope_id": sid, "own": protection.own(V.snapshot(db), scope, sid)}


@handler("protection.rules.update", target_type="protection", snapshot=_prot_snap, versions=lambda db, r: ["settings"],
         impact=_prot_impact, name=lambda db, r: str(r.target))
def _prot_update(db, req):
    """A scope's own protection section (a node, `fleet` or `group:<group>`): its rules, node section and mode, as one
    settings change set; the node's effective section is every scope's rules together (docs/design/settings.md,
    "Protection on the chain")."""
    scope, _ = _prot_scope(db, req)
    if scope != "node" and req.role not in (None, "admin"):
        raise OpError(403, "forbidden_role", f"fleet or group protection needs the admin role; {req.actor} is {req.role}")
    return _settings(lambda: settings.apply.commit(db, _prot_changes(db, req), req.actor, req.reason))


def _mode_impact(db, r):
    from .settings import resolve as V
    nid = _nid(db, r)
    res = V.resolve(V.snapshot(db), _node(db, nid), "protection.mode")
    return {"mode": {"from": res["value"], "to": r.params.get("mode"), "now_from": V.badge(res)},
            "live_attempts": _live_on(db, nid)}


@handler("nodes.set_mode", target_type="node", snapshot=lambda db, r: _prot_snap(db, r), versions=lambda db, r: ["settings"],
         impact=_mode_impact)
def _set_mode(db, req):
    """This node's own protection mode (protection.mode at node scope; a lock above refuses it)."""
    mode = req.params.get("mode")
    if mode not in ("fleet_first", "moderate", "strict_yield"):
        raise core.ApiError(400, "bad_mode", f"{mode!r}: fleet_first | moderate | strict_yield")
    return _settings(lambda: protection.set_mode(db, _nid(db, req), mode, req.actor, req.reason))


@handler("protection.probe_now", target_type="node", snapshot=_node_snap)
def _probe_now(db, req):
    protection.request_probe(db, _nid(db, req), req.actor)
    return {"run_probe": True}


# ------------------------------------------------------------------ co-tenancy: the on/off harness (D52)

def _ab(fn):
    from . import cotenancy
    try:
        return fn(cotenancy)
    except cotenancy.CotenancyError as e:
        raise core.ApiError(422, "bad_ab_run", str(e))


@handler("protection.ab.start", target_type="node", snapshot=_node_snap,
         impact=lambda db, r: _ab(lambda c: c.plan(db, _nid(db, r), r.params)))
def _ab_start(db, req):
    """Ask a node for a paired on/off run over one protected rule (docs/design/gpu-cotenancy.md)."""
    return _ab(lambda c: c.start(db, _nid(db, req), req.params, req.actor, req.reason))


@handler("protection.ab.abort", target_type="ab_run", snapshot=lambda db, r: db.one(
    "SELECT run_id, state, node_id FROM ab_runs WHERE run_id=?", (r.target,)))
def _ab_abort(db, req):
    return _ab(lambda c: c.abort(db, str(req.target), req.actor, req.reason))


@handler("protection.ab.sweep", target_type="node", snapshot=_node_snap,
         impact=lambda db, r: _ab(lambda c: {**c.plan(db, _nid(db, r), {**r.params, "duty": c.levels_of(r.params)[0]}),
                                             "levels": c.levels_of(r.params)}))
def _ab_sweep(db, req):
    return _ab(lambda c: c.sweep(db, _nid(db, req), req.params, req.actor, req.reason))


# ------------------------------------------------------------------ alerts

def _alert_row(db, req):
    try:
        a = db.one("SELECT * FROM alerts WHERE alert_id=?", (int(req.target),))
    except (TypeError, ValueError):
        a = None
    if not a:
        raise core.ApiError(404, "not_found", f"alert {req.target}")
    return a


def _verdict(req):
    u = req.params.get("useful")
    return None if u is None else int(bool(u) if not isinstance(u, str) else u.lower() in ("1", "true", "yes", "useful"))


@handler("alerts.ack", target_type="alert", snapshot=lambda db, r: _alert_row(db, r))
def _ack(db, req):
    a = _alert_row(db, req)
    db.x("UPDATE alerts SET acked_by=?, acked_at=?, useful=COALESCE(?, useful) WHERE alert_id=?",
         (req.actor, clock.now(), _verdict(req), a["alert_id"]))
    db.event("alert_acked", actor=req.actor, reason=a["rule"])
    return {"acked": a["alert_id"]}


@handler("alerts.snooze", target_type="alert", snapshot=lambda db, r: _alert_row(db, r))
def _snooze(db, req):
    a = _alert_row(db, req)
    until = req.params.get("until") or (clock.now() + 60 * float(req.params.get("minutes") or 60))
    db.x("UPDATE alerts SET snoozed_until=?, acked_by=COALESCE(acked_by, ?) WHERE alert_id=?", (float(until), req.actor, a["alert_id"]))
    db.event("alert_snoozed", actor=req.actor, reason=a["rule"])
    return {"snoozed_until": float(until)}


@handler("alerts.resolve", target_type="alert", snapshot=lambda db, r: _alert_row(db, r))
def _aresolve(db, req):
    a = _alert_row(db, req)
    if a["rule"].startswith(("invariant:", "audit_chain_broken")) and not (req.reason or "").strip():
        raise core.ApiError(400, "reason_required", "a latched safety alert is resolved with a note (what was found)")
    db.x("UPDATE alerts SET state='resolved', resolved_at=?, resolved_how='manual', note=?, useful=COALESCE(?, useful), "
         "acked_by=COALESCE(acked_by, ?) WHERE alert_id=? AND state IN ('open','pending')",
         (clock.now(), req.reason, _verdict(req), req.actor, a["alert_id"]))
    db.event("alert_resolved", actor=req.actor, reason=a["rule"], detail=req.reason)
    return {"resolved": a["alert_id"]}


# ------------------------------------------------------------------ jobs

@handler("jobs.retry", target_type="job", snapshot=_job_snap)
def _retry(db, req):
    core.retry_job(db, int(req.target), req.actor)
    return {"retried": int(req.target)}


@handler("jobs.cancel", target_type="job", snapshot=_job_snap,
         impact=lambda db, r: db.one("SELECT COUNT(*) live, COALESCE(SUM(cpu_s),0) cpu_s FROM attempts WHERE job_id=? "
                                     "AND state='live'", (r.target,)))
def _cancel(db, req):
    core.cancel_job(db, int(req.target), req.actor)
    return {"cancelled": int(req.target)}


@handler("jobs.set_priority", target_type="job", snapshot=_job_snap, versions=lambda db, r: [f"job:{r.target}:priority"])
def _priority(db, req):
    db.x("UPDATE jobs SET priority=? WHERE job_id=?", (int(req.params["priority"]), int(req.target)))
    db.event("job_priority", actor=req.actor, job_id=int(req.target), reason=str(req.params["priority"]))
    return {"priority": int(req.params["priority"])}


# ------------------------------------------------------------------ campaigns (D22: the core's only grouping of work)

def _campaign_for(db, req) -> dict:
    """The target campaign, when the operation applies in its state (registry.CAMPAIGN_OPS)."""
    c = db.one("SELECT * FROM campaigns WHERE campaign_id=?", (req.target,))
    if not c:
        raise core.ApiError(404, "not_found", f"campaign {req.target}")
    if not registry.campaign_op_applies(c["state"], req.op):
        raise core.ApiError(409, f"campaign_{c['state']}", f"campaign {req.target} is {c['state']}: {req.op} does not apply")
    return c


def _campaign_state(action):
    def apply(db, req):
        _campaign_for(db, req)
        core.set_campaign_state(db, req.target, action, req.actor)
        return {"action": action}
    return apply


def _campaign_name(db, r):
    return (_campaign_snap(db, r) or {}).get("name") or str(r.target)


for _op, _act in (("campaigns.pause", "pause"), ("campaigns.resume", "resume"), ("campaigns.cancel", "cancel")):
    HANDLERS[_op] = Handler(target_type="campaign", apply=_campaign_state(_act), snapshot=_campaign_snap, name=_campaign_name,
                            impact=lambda db, r: db.one("SELECT COALESCE(SUM(state='pending'),0) pending, COALESCE(SUM(state='leased'),0) "
                                                        "leased FROM jobs WHERE campaign_id=?", (r.target,)))


@handler("campaigns.retry_failed", target_type="campaign", snapshot=_campaign_snap)
def _retry_failed(db, req):
    _campaign_for(db, req)
    ids = [j["job_id"] for j in db.q("SELECT job_id FROM jobs WHERE campaign_id=? AND state IN ('failed','quarantined')", (req.target,))]
    for jid in ids:
        core.retry_job(db, jid, req.actor)
    if ids:
        core.reopen_campaigns(db)
    return {"retried": ids}


@handler("campaigns.set_weight", target_type="campaign", snapshot=_campaign_snap, versions=lambda db, r: [f"campaign:{r.target}:weight"])
def _weight(db, req):
    _campaign_for(db, req)
    w = float(req.params["weight"])
    if not 0 < w <= 1000:
        raise core.ApiError(400, "bad_weight", "0 < weight <= 1000")
    db.x("UPDATE campaigns SET weight=? WHERE campaign_id=?", (w, req.target))
    return {"weight": w}


@handler("campaigns.set_priority", target_type="campaign", snapshot=_campaign_snap,
         versions=lambda db, r: [f"campaign:{r.target}:priority"],
         impact=lambda db, r: db.one("SELECT COUNT(*) pending FROM jobs WHERE campaign_id=? AND state='pending'", (r.target,)))
def _campaign_priority(db, req):
    """Moves the campaign's open jobs by the difference, so relative priorities inside it are kept."""
    c = _campaign_for(db, req)
    new = int(req.params["priority"])
    db.x("UPDATE jobs SET priority=priority+? WHERE campaign_id=? AND state IN ('pending','leased')",
         (new - int(c["priority"] or 0), req.target))
    db.x("UPDATE campaigns SET priority=? WHERE campaign_id=?", (new, req.target))
    return {"priority": new}


def _placement_snap(db, req):
    return {"placement": placement.summary(db, str(req.target)), "units": [
        {k: u[k] for k in ("unit", "mix", "class", "state", "source")} for u in placement.campaign_units(db, str(req.target))]}


def _placement_call(fn):
    """A placement operation: PlacementError answers as the API error it names."""
    def apply(db, req):
        _campaign_for(db, req)
        try:
            return fn(db, req)
        except placement.PlacementError as e:
            raise core.ApiError(e.status, e.code, e.detail)
    return apply


HANDLERS["campaigns.set_placement"] = Handler(
    target_type="campaign", snapshot=_placement_snap, name=_campaign_name,
    impact=lambda db, r: {"mix": r.params.get("mix"), "running": db.one(
        "SELECT COUNT(*) n FROM jobs WHERE campaign_id=? AND state='leased'", (r.target,))["n"]},
    apply=_placement_call(lambda db, req: placement.set_mix(db, req.target, str(req.params.get("mix") or ""))))


def _rebind_impact(db, req):
    """The plan of campaigns.rebind_platform: each top-level unit, the class it moves to and the finished jobs that run
    again there."""
    from oarbank_sdk import platform as pf
    plat = str(req.params.get("platform") or "")
    units = [u for u in placement.campaign_units(db, str(req.target)) if u["parent"] is None]
    rows = [{"unit": u["unit"], "from": u["class"], "to": pf.class_key(plat, u["mix"]) if "-" in plat else None,
             "requeue": placement.requeue_plan(db, u["unit"])} for u in units]
    return {"platform": plat, "units": rows, "requeue": sorted(i for r in rows for i in r["requeue"])}


HANDLERS["campaigns.rebind_platform"] = Handler(
    target_type="campaign", snapshot=_placement_snap, name=_campaign_name, impact=_rebind_impact,
    apply=_placement_call(lambda db, req: placement.rebind_campaign(db, req.target, str(req.params.get("platform") or ""))))


# ------------------------------------------------------------------ datasets

@handler("datasets.register", target_type="dataset", atomic=False,
         snapshot=lambda db, r: db.one("SELECT dataset_id, kind, module FROM datasets WHERE dataset_id=?", (r.target,)))
def _register_dataset(db, req):
    from . import datasets
    req.target = req.params.get("dataset_id")
    try:
        return datasets.register(db, req.params)
    except ValueError as e:
        raise core.ApiError(422, "bad_dataset", str(e))


# The forms of a module operation's target: a module's channel operations take its name, version operations
# <name>@<version>, and modules.promote either form (the version names its canary). A form an operation does not take
# is refused with the form it does take, never misread as a module name.

def _module_name(db, req):
    """Operations on a module, whatever version runs (rollback, disable, restart_host, check, verify, cli_token): the
    target is its name."""
    t = req.target or ""
    if "@" in t:
        n = t.split("@", 1)[0]
        raise OpError(422, "bad_target", f"{req.op} takes a module name ({n}), not {t}: it acts on the module, whichever "
                      "version runs")


def _module_version(db, req):
    """Operations on one version (canary, pin, uninstall, approve): <name>@<version>, or the name with params.version."""
    n, v = _name_ver(req)
    if not v and not req.params.get("clear"):          # unpinning needs no version
        from . import modstore
        have = [r["version"] for r in modstore.installed(db, n)]
        raise OpError(422, "bad_target", f"{req.op} needs <name>@<version>, e.g. {n or 'bench'}@{have[-1] if have else '2.4.1'}"
                      + (f" (installed: {', '.join(have)})" if have else ""))


def _module_canary(db, req):
    """modules.promote: the module's name, or <name>@<version> naming its canary (the version that is promoted)."""
    from . import modstore
    n, _, v = (req.target or "").partition("@")
    if not modstore.installed(db, n):
        raise OpError(404, "not_found", f"no module {n!r} is installed (oarbank module list)")
    canary = modstore.channel(db, n)["canary"]
    if not canary:
        raise OpError(409, "no_canary", f"{n} has no canary to promote: oarbank module canary {n}@<version> --node <node>")
    if v and v != canary:
        raise OpError(409, "not_canary", f"{n}'s canary is {canary}, not {v}: promote {n} or {n}@{canary}")
    req.target = n


@handler("modules.restart_host", target_type="module", target=_module_name)
def _restart_host(db, req):
    from . import modcalls
    modcalls.host(db).restart(req.target)
    db.event("module_restarted", actor=req.actor, reason=req.target, module=req.target)
    return {"restarted": req.target}


def _after_lifecycle(db):
    """The catalog, the module host and the releases follow the new channel state."""
    from . import modcalls
    modcalls.use(db)
    return releases.sync(db)


def _channel_snap(db, r):
    from . import modstore
    return {"channel": modstore.channel(db, r.target), "installed": [x["version"] for x in modstore.installed(db, r.target)]}


def _name_ver(req):
    t = req.target or ""
    if "@" in t:
        n, v = t.split("@", 1)
    else:
        n, v = t, req.params.get("version")
    return n, v


def _lifecycle(fn):
    def run(db, req):
        from . import modstore
        try:
            with db.tx():
                out = fn(db, req)
        except (modstore.LifecycleError, modstore.InstallError) as e:
            raise core.ApiError(409, "module_lifecycle", str(e))
        return {**(out or {}), "releases": _after_lifecycle(db)}
    return run


def _live_of(db, name):
    return db.one("SELECT COUNT(*) n FROM attempts a JOIN jobs j ON j.job_id=a.job_id WHERE a.state='live' AND j.module=?", (name,))["n"]


def _incoming(sha: str):
    from . import config as C
    if not re.fullmatch(r"[0-9a-f]{64}", sha or ""):
        raise core.ApiError(400, "bad_bundle", "params.sha256: the uploaded bundle's sha256 (POST /api/v1/modules/bundles)")
    p = C.HOME / "modules" / "incoming" / f"{sha}.mfb"
    if not p.exists():
        raise core.ApiError(404, "not_found", f"no uploaded bundle {sha}")
    return p


def _install_impact(db, r):
    from oarbank_sdk import bundle as B
    from . import modstore
    try:
        info = B.verify(_incoming(r.params.get("sha256")))
    except B.BundleError as e:
        raise core.ApiError(422, "bad_bundle", str(e))
    prev = modstore.installed(db, info.name)
    return {"module_id": info.module_id, "name": info.name, "version": info.version, "content_digest": info.content_digest,
            "files": len(info.files), "installed_versions": [x["version"] for x in prev],
            "requires": info.manifest.requires.model_dump(mode="json"),
            "permissions": list(info.manifest.coordinator.permissions), "enables": "nothing (enable, canary and promote are separate)"}


@handler("modules.install", target_type="module", atomic=False, impact=_install_impact,
         name=lambda db, r: r.params.get("sha256", "")[:12])
def _install(db, req):
    from . import modstore
    try:
        out = modstore.install(db, _incoming(req.params.get("sha256")), actor=req.actor)
    except modstore.InstallError as e:
        raise core.ApiError(409, "install_refused", str(e))
    req.target = f"{out['name']}@{out['version']}"
    return out


@handler("modules.uninstall", target_type="module", target=_module_version, impact=lambda db, r: {"removes": r.target})
def _uninstall(db, req):
    from . import modstore
    n, v = _name_ver(req)
    if (n, v) in modstore.active_versions(db) or modstore.channel(db, n)["previous"] == v:
        raise core.ApiError(409, "module_in_use", f"{n} {v} is current, previous, canary or pinned")
    r = modstore.record(db, n, v)
    if not r:
        raise core.ApiError(404, "not_found", f"{n} {v}")
    db.x("DELETE FROM modules WHERE name=? AND version=?", (n, v))
    from .settings import modkeys
    modkeys.register(db, n, req.actor)         # the registered version may have been this one (or the last one)
    import shutil
    shutil.rmtree(r["path"], ignore_errors=True)
    db.event("module_uninstalled", actor=req.actor, reason=f"{n} {v}", module=n)
    return {"uninstalled": f"{n}@{v}"}


@handler("modules.verify", target_type="module", target=_module_name)
def _mverify(db, req):
    from . import modstore
    out = modstore.verify_installed(db, req.target or None)
    return {"ok": all(x["ok"] for x in out), "bundles": out}


def _approve_impact(db, r):
    from . import modsandbox, tools
    n, v = _name_ver(r)
    st = modsandbox.status(db, n, v)
    return {"module": f"{n} {v}", "grants": modsandbox.describe(st["requests"]),
            "net": (st["requests"].get("net") or {}).get("mode", "none"),
            "allow": (st["requests"].get("net") or {}).get("allow") or [],
            # D70: open network scopes, and every full-trust grant the approval carries (the page marks each)
            "open_network": st["requests"].get("network_open") or [],
            "full_trust": modsandbox.full_trust(st["requests"]),
            "tools": {t["id"]: {"trust": t["trust"], "version": t.get("version"), "arch": t.get("arch") or "any",
                                "defined": t["id"] in tools.definitions(db)} for t in st["requests"].get("tools") or []},
            "gpu": (st["requests"].get("devices") or {}).get("gpu", "none"),
            "exec_writable": bool(st["requests"].get("exec_writable")),
            "containers": [f"{c['image']} ({c['platform']})" for c in st["requests"].get("containers") or []],
            # host sessions (docs/design/host-sessions.md): commands outside the sandbox, the highest trust
            **({"host_session": st["requests"]["host_session"], "trust": "highest",
                "host_session_note": ("Commands run outside the module sandbox, in fresh macOS virtual machines only, on "
                                      "nodes you assign (hostsessions.assign); each is deleted with its job."
                                      if st["requests"]["host_session"].get("guest_only") else
                                      "Commands run outside the module sandbox as a pooled local account on nodes you "
                                      "assign (hostsessions.assign); every process of the account ends with the job.")}
               if st["requests"].get("host_session") else {}),
            **({"network_open": st["requests"]["network_open"]} if st["requests"].get("network_open") else {}),
            "already_approved": bool(st["approval"] and st["approved"]),
            "note": "Jobs of this version may use exactly these on every node; nothing else outside their own directories."}


@handler("modules.approve", target_type="module", target=_module_version, impact=_approve_impact)
def _approve(db, req):
    """Approve a module version's node-side sandbox grants (spec/sandbox.md), by the digest of its requests."""
    from . import modsandbox
    n, v = _name_ver(req)
    try:
        return modsandbox.approve(db, n, v, req.actor, req.reason)
    except modsandbox.GrantError as e:
        raise OpError(409, "nothing_to_approve" if "no sandbox" in str(e) else "not_found", str(e))


@handler("modules.check", target_type="module", target=_module_name, atomic=False)
def _mcheck(db, req):
    """Run module integrity checks: the module's own integrity.check plus the core's checks of its files."""
    from . import modcalls, modlife
    names = [req.target] if req.target else modcalls.enabled(db)
    unknown = [n for n in names if n not in modcalls.CATALOG]
    if unknown:
        raise OpError(404, "not_found", f"no enabled module {unknown[0]}")
    out = {n: modlife.check(db, n, "on_demand", deep=bool(req.params.get("deep")), actor=req.actor) for n in names}
    return {"ok": all(c["ok"] for c in out.values()), "modules": out}


@handler("modules.enable", target_type="module", atomic=False, snapshot=_channel_snap)
def _enable(db, req):
    def fn(db, req):
        from . import modstore
        n, v = _name_ver(req)
        ch = modstore.enable(db, n, v, req.actor)
        db.event("module_enabled", actor=req.actor, reason=f"{n} {ch['current']}", module=n)
        req.target = n
        return {"channel": ch}
    return _lifecycle(fn)(db, req)


def _canary_nodes(db, req) -> list[str]:
    """The canary's nodes: `nodes` by name or id, and the members of `group` now (a group canary takes the group's
    members when it starts; docs/design/settings.md, "Canary to a group")."""
    nodes = [core_node_id(db, x) for x in (req.params.get("nodes") or [])]
    if req.params.get("group"):
        from .settings import bulk
        nodes += [n["node_id"] for n in _groups(lambda: bulk.select_nodes(db, group=req.params["group"]))]
        if not nodes:
            raise OpError(409, "empty_group", f"the group {req.params['group']} has no members to canary on")
    return list(dict.fromkeys(nodes))


@handler("modules.enable_canary", target_type="module", target=_module_version, atomic=False, snapshot=_channel_snap,
         impact=lambda db, r: {"canary": _name_ver(r), "group": r.params.get("group"),
                               "nodes": [_names(db).get(x, x) for x in _canary_nodes(db, r)],
                               "then": "the canary nodes install it, re-doctor and re-certify on its goldens; promote when they pass"})
def _canary(db, req):
    def fn(db, req):
        from . import modstore
        n, v = _name_ver(req)
        nodes = _canary_nodes(db, req)
        ch = modstore.canary(db, n, v, nodes)
        names = _names(db)
        on = (f"the group {req.params['group']} ({', '.join(names.get(x, x) for x in nodes)})" if req.params.get("group")
              else ", ".join(names.get(x, x) for x in nodes))
        db.event("module_canary", actor=req.actor, reason=f"{n} {v} on {on}", module=n)
        req.target = n
        return {"channel": ch, "group": req.params.get("group")}
    return _lifecycle(fn)(db, req)


def _promote_impact(db, r):
    """Promotable once every canary node is certified on the canary's own digest (not merely certified). `canary_nodes`
    says, per node, where it stands."""
    from . import modstore
    ch = modstore.channel(db, r.target)
    rec = modstore.record(db, r.target, ch["canary"])
    want = (rec or {}).get("content_digest")
    rows = {n["node_id"]: n for n in db.q("SELECT node_id, hostname, lifecycle, release_id, modules_json FROM nodes WHERE node_id "
                                          "IN (%s)" % ",".join("?" * len(ch["canary_nodes"])), tuple(ch["canary_nodes"]))}
    cert = {}
    for nid in ch["canary_nodes"]:
        n = rows.get(nid)
        if n is None or n["lifecycle"] == "retired":
            cert[n["hostname"] if n else nid] = "retired: not a node any more (roll the canary back and start it again)"
            continue
        st = jl(n["modules_json"], {}).get(r.target) or {}
        runs = (releases.composition_of(db, n["release_id"]).get(r.target) or {}).get("digest")
        if want and st.get("state") == "certified" and st.get("digest") == want:
            cert[n["hostname"]] = "certified"
        elif not want or runs != want:
            cert[n["hostname"]] = (f"not on {ch['canary']} yet (installing its release; {st.get('state') or 'nothing reported'} "
                                   "on the previous version)")
        elif st.get("state") in ("certified", "certifying"):
            cert[n["hostname"]] = "certifying: its goldens have not all passed"
        else:
            cert[n["hostname"]] = (st.get("state") or "nothing reported") + (f" ({st['reason']})" if st.get("reason") else "")
    return {"from": ch["current"], "to": ch["canary"], "canary_nodes": cert,
            "ready": bool(cert) and all(s == "certified" for s in cert.values())}


@handler("modules.promote", target_type="module", target=_module_canary, atomic=False, snapshot=_channel_snap, impact=_promote_impact)
def _mpromote(db, req):
    def fn(db, req):
        from . import modstore
        imp = _promote_impact(db, req)
        if not imp["ready"] and not req.params.get("force"):
            waiting = "; ".join(f"{h}: {s}" for h, s in imp["canary_nodes"].items() if s != "certified")
            raise modstore.LifecycleError(f"{req.target} {imp['to']} is not certified on every canary node yet ({waiting}); "
                                          "promote once its goldens pass there")
        ch = modstore.promote(db, req.target)
        db.event("module_promoted", actor=req.actor, reason=f"{req.target} {ch['current']}", module=req.target)
        return {"channel": ch}
    return _lifecycle(fn)(db, req)


@handler("modules.rollback", target_type="module", target=_module_name, atomic=False, snapshot=_channel_snap)
def _mrollback(db, req):
    def fn(db, req):
        from . import modstore
        ch = modstore.rollback(db, req.target)
        db.event("module_rolled_back", actor=req.actor, reason=f"{req.target} -> {ch['current']}", module=req.target)
        return {"channel": ch}
    return _lifecycle(fn)(db, req)


@handler("modules.disable", target_type="module", target=_module_name, atomic=False, snapshot=_channel_snap,
         impact=lambda db, r: {"live_attempts": _live_of(db, r.target)})
def _disable(db, req):
    def fn(db, req):
        from . import modstore
        # the fleet's [module] enabled off: the change set's effects release its live attempts and record the event
        ch = modstore.disable(db, req.target, req.actor, req.reason)
        return {"channel": ch}
    return _lifecycle(fn)(db, req)


def _purge_plan(db, r) -> dict:
    """modules.purge's plan (modcleanup.plan): the nodes where the module's data goes, those where it is enabled."""
    from . import modcleanup
    try:
        return modcleanup.plan(db, r.target, r.params.get("node"), bool(r.params.get("all")))
    except modcleanup.PurgeError as e:
        raise OpError(e.status, e.code, e.detail)


def _purge_snap(db, r) -> dict:
    """Where the module's purge is still pending (the nodes have not reported it deleted yet)."""
    from . import modcleanup
    return {"purging": sorted(n["hostname"] for n in db.q("SELECT hostname, purge_json FROM nodes WHERE purge_json IS NOT NULL")
                              if r.target in modcleanup.purges(n))}


@handler("modules.purge", target_type="module", target=_module_name, snapshot=_purge_snap,
         impact=lambda db, r: {k: v for k, v in _purge_plan(db, r).items() if not k.startswith("_")})
def _purge(db, req):
    """Delete what a module left on a node, or on every node where it is turned off, at once (docs/protocol.md, "Module
    cleanup"); refused where it is enabled."""
    from . import modcleanup
    return modcleanup.purge(db, req.target, _purge_plan(db, req)["_targets"], req.actor)


@handler("modules.pin", target_type="module", target=_module_version, atomic=False, snapshot=_channel_snap)
def _mpin(db, req):
    def fn(db, req):
        from . import modstore
        n, v = _name_ver(req)
        node = core_node_id(db, req.params.get("node") or "")
        out = modstore.pin(db, n, node, v if not req.params.get("clear") else None)
        db.event("module_pinned", actor=req.actor, node_id=node, reason=f"{n} {v or '(cleared)'}", module=n)
        req.target = n
        return out
    return _lifecycle(fn)(db, req)


# ------------------------------------------------------------------ coordinator move

def _coord(fn):
    def run(db, req):
        from . import coordmove
        try:
            return fn(db, req, coordmove)
        except coordmove.MoveError as e:
            raise core.ApiError(409, "move_refused", str(e))
    return run


def _coord_snap(db, r):
    from . import coordmove
    m = coordmove.move(db)
    return {"phase": coordmove.phase(db), "move": m["move_id"] if m else None, "state": m["state"] if m else None}


def _bundle_dirty() -> bool:
    try:
        from . import coordbundle
        return coordbundle.dirty()
    except Exception:
        return False


def _prepare_impact(db, r):
    from . import coordmove, identity, modlife, platforms
    t = r.target or r.params.get("to") or ""
    node = db.one("SELECT hostname, ts_ip, ts_node_id, facts_json, platform FROM nodes WHERE (node_id=? OR hostname=?) "
                  "AND lifecycle!='retired'", (t, t))
    facts = jl(node["facts_json"], {}) if node else {}
    plat = platforms.node_platform(dict(node)) if node else None
    return {"target": t, "kind": "enrolled node: its agent fetches and verifies the standby coordinator; its system service is "
                    "installed as root on the target (a node's agent is unprivileged: it names the command)" if node
                    else "a host where you install the standby as root (install-oarbankd.sh --pair)",
            "target_stable_id": node["ts_node_id"] if node else None,
            "target_platform": plat or "reported by the standby when it pairs",
            "blocking_modules": modlife.platform_blockers(db, plat) or "none",
            "warnings": [w for w in (
                "the target has FileVault on: after a power loss it serves nothing until someone unlocks its disk at the Mac "
                "(restarts with `fdesetup authrestart`, and macOS updates that unlock the disk, come back by themselves)"
                if facts.get("filevault") == "on" else None,
                "this coordinator's checkout has uncommitted changes: the bundle installed on the target carries tracked "
                "files as they are on disk and no untracked ones (commit first)" if node and _bundle_dirty() else None) if w],
            "this_coordinator": {"fingerprint": identity.key(coordmove.home(db)).fingerprint[:16], "epoch": identity.epoch(db)},
            "secrets_carried": _secrets_carried(db)}


@handler("coordinator.prepare", target_type="coordinator", atomic=False, impact=_prepare_impact,
         name=lambda db, r: r.target or r.params.get("to") or "")
def _coord_prepare(db, req):
    return _coord(lambda db, req, cm: cm.prepare(db, req.target or req.params.get("to") or "", req.actor))(db, req)


def _move_impact(db, r):
    from . import coordmove, identity
    p = coordmove.plan(db)
    tl = int(r.params.get("timelock_s") or coordmove.DEFAULT_TIMELOCK_S)
    live = db.one("SELECT COUNT(*) n FROM attempts WHERE state='live'")["n"]
    return {"to": p and p.get("b_url"), "to_fingerprint": p and p.get("b_cik") and identity.fingerprint(p["b_cik"])[:16],
            "to_stable_id": p and p.get("target_stable_id"), "paired": bool(p and p["state"] == "paired"),
            "epoch": f"{identity.epoch(db)} -> {identity.epoch(db) + 1}", "timelock_s": tl,
            "starts_at": time.strftime("%Y-%m-%d %H:%M", time.localtime(time.time() + tl)),
            "signing": "owner-signed" if r.params.get("owner_sig") else "UNSIGNED move (release signing is off)",
            "live_attempts_carried": live, "secrets_carried": _secrets_carried(db),
            "frozen_window": "about a minute (dispatch paused; running work continues)", **_move_modules(db, p, tl, r)}


def _secrets_carried(db) -> list[str] | str:
    """Module secrets the move carries (by name and scope, never values), re-encrypted for the target."""
    from . import modsecrets
    return modsecrets.names_for_preview(db) or "none"


def _move_modules(db, p, tl, r) -> dict:
    """What modules say about the move: blockers now, and what their rules rebuild or drop."""
    from . import modlife
    try:
        pre = modlife.preflight(db, "preview", (p or {}).get("b_url") or "", time.time() + tl, "planned",
                                (p or {}).get("target_platform"))
        rules = modlife.move_plan(db)["items"]
    except Exception as e:
        return {"modules": f"could not ask modules: {e}"[:200]}
    out = {"target_platform": (p or {}).get("target_platform") or "not known until the target pairs",
           "module_blockers": modlife.blockers(pre) or "none",
           "module_rules": [f"{i['module']}: {i['kind']} {i['selector'] or '(all)'} {i['class']} ({i['count']} items, "
                            f"{i['bytes'] / 1e6:.1f} MB)" for i in rules] or "everything is carried"}
    if r.params.get("force"):
        out["force"] = ("module blockers and failed module checks will NOT stop this move; modules whose coordinator side "
                        "does not run on the target start disabled there")
    return out


@handler("coordinator.move", target_type="coordinator", atomic=False, impact=_move_impact, snapshot=_coord_snap,
         name=lambda db, r: "move")
def _coord_move(db, req):
    def fn(db, req, cm):
        tl = req.params.get("timelock_s")
        return cm.request_move(db, req.actor, req.reason, int(tl) if tl else None, req.params.get("canary"),
                               owner_sig=req.params.get("owner_sig"), force=bool(req.params.get("force")))
    out = _coord(fn)(db, req)
    return {k: v for k, v in out.items() if k not in ("statement",)}


@handler("coordinator.cancel", target_type="coordinator", atomic=False, snapshot=_coord_snap)
def _coord_cancel(db, req):
    out = _coord(lambda db, req, cm: cm.cancel(db, req.actor, req.reason))(db, req)
    return {k: v for k, v in out.items() if k not in ("statement",)}


@handler("coordinator.finalize", target_type="coordinator", atomic=False,
         impact=lambda db, r: {"effect": "this oarbankd stops and will not start here again; its data stays for you to archive"})
def _coord_finalize(db, req):
    out = _coord(lambda db, req, cm: cm.finalize(db, req.actor))(db, req)
    import threading
    from ..platform import service
    threading.Timer(2.0, lambda: service.exit_now(0)).start()    # exit 0: the service manager leaves it down
    return out


@handler("coordinator.sign_move", target_type="coordinator", atomic=False, snapshot=_coord_snap,
         impact=lambda db, r: {"effect": "the move is announced to agents and its time lock starts counting from its statement"})
def _coord_sign_move(db, req):
    out = _coord(lambda db, req, cm: cm.sign_move(db, req.params.get("owner_sig") or "", req.actor))(db, req)
    return {k: v for k, v in out.items() if k not in ("statement",)}


def _owner(fn):
    def run(db, req):
        from . import owner
        try:
            return fn(db, req, owner)
        except owner.OwnerError as e:
            raise core.ApiError(409, "owner_refused", str(e))
    return run


def _anchors_impact(db, r):
    from . import owner
    try:
        doc = owner.check_anchors(db, r.params.get("statement") or "", r.params.get("signatures") or [])
    except owner.OwnerError as e:
        return {"refused": str(e)}
    from . import identity
    return {"version": doc["version"], "keys": [identity.fingerprint(k)[:16] for k in doc["keys"]],
            "rescue": doc.get("rescue") or [], "replaces": [identity.fingerprint(k)[:16] for k in owner.keys(db)]}


@handler("owner.set_anchors", target_type="coordinator", impact=_anchors_impact, name=lambda db, r: "owner-keys")
def _owner_set(db, req):
    return _owner(lambda db, req, o: o.set_anchors(db, req.params.get("statement") or "", req.params.get("signatures") or [], req.actor))(db, req)


@handler("owner.disable_signing", target_type="coordinator", name=lambda db, r: "disable-signing",
         impact=lambda db, r: {"effect": "agents unpin the owner keys; releases, agent builds and moves no longer need the owner"})
def _owner_disable(db, req):
    return _owner(lambda db, req, o: o.disable(db, req.params.get("statement") or "", req.params.get("signatures") or [], req.actor))(db, req)


@handler("nodes.confirm_identity", target_type="node")
def _confirm_identity(db, req):
    from . import identity
    n = _node(db, req.target or "")
    fp = identity.key(Path(db.path).parent).fingerprint
    if n.get("cik_pinned") != fp:
        raise core.ApiError(409, "identity_mismatch",
                            f"{n['hostname']} pinned {(n.get('cik_pinned') or 'nothing')[:16]}, this coordinator is {fp[:16]}")
    db.x("UPDATE nodes SET cik_confirmed=?, cik_confirmed_by=?, cik_confirmed_at=? WHERE node_id=?",
         (fp, req.actor, time.time(), n["node_id"]))
    req.target = n["node_id"]
    return {"node": n["hostname"], "confirmed": fp[:16]}


# ------------------------------------------------------------------ agent self-update

def _agent_snap(db, r):
    from . import agentbuilds
    return {"channels": agentbuilds.channels(db)}


def _agent_op(fn):
    def run(db, req):
        from . import agentbuilds
        try:
            with db.tx():
                return fn(db, req, agentbuilds)
        except agentbuilds.BuildError as e:
            raise core.ApiError(409, "agent_build", str(e))
    return run


def _agent_ref(db, req):
    from . import agentbuilds
    try:
        return agentbuilds.resolve(db, req.target or req.params.get("build") or "")
    except agentbuilds.BuildError as e:
        raise core.ApiError(404, "not_found", str(e))


def _agent_upload_impact(db, r):
    from . import agentbuilds
    try:
        p = agentbuilds.incoming(r.params.get("sha256"))
        info = agentbuilds.inspect(p)
    except agentbuilds.BuildError as e:
        return {"refused": str(e)}
    known = agentbuilds.record(db, r.params.get("sha256"))
    return {"version": info["version"], "size": info["size"], "sha256": r.params.get("sha256"), "platforms": info["platforms"],
            "format": info["format"],
            "already_registered": bool(known), "then": "agent.canary on one node, then agent.promote",
            "signing": "this fleet runs in signing mode: sign it (oarbank agent sign) before canary" if _signing() else None}


def _signing() -> bool:
    from . import config as C
    return C.RELEASE_SIGNING


@handler("agent.upload", target_type="agent", atomic=False, impact=_agent_upload_impact,
         name=lambda db, r: (r.params.get("sha256") or "")[:12])
def _agent_upload(db, req):
    from . import agentbuilds
    try:
        out = agentbuilds.register(db, req.params.get("sha256"), actor=req.actor)
    except agentbuilds.BuildError as e:
        raise core.ApiError(409, "agent_build", str(e))
    req.target = out["sha256"]
    return {k: v for k, v in out.items() if k != "path"}


@handler("vendor.metadata.upload", target_type="agent", atomic=False, name=lambda db, r: "vendor-metadata")
def _vendor_metadata(db, req):
    from . import vendortuf
    try:
        names = vendortuf.store(C_HOME(), req.params.get("files") or {})
    except vendortuf.MetadataError as e:
        raise core.ApiError(409, "vendor_metadata", str(e))
    req.target = "vendor-metadata"
    return {"stored": names}


@handler("agent.canary", target_type="agent", atomic=False, snapshot=_agent_snap,
         impact=lambda db, r: {"canary": _agent_ref(db, r)[:12], "nodes": r.params.get("nodes") or [],
                               "then": "each canary node downloads it, drains (running jobs finish), swaps and restarts "
                                       "on it; promote when they all run it"})
def _agent_canary(db, req):
    def fn(db, req, ab):
        sha = _agent_ref(db, req)
        nodes = [core_node_id(db, x) for x in (req.params.get("nodes") or [])]
        chs = ab.canary(db, sha, nodes)
        db.event("agent_canary", actor=req.actor, reason=f"{sha[:12]} on {', '.join(nodes)}")
        req.target = sha
        return {"channels": chs}
    return _agent_op(fn)(db, req)


def _agent_promote_impact(db, r):
    from . import agentbuilds
    plats = [r.params["platform"]] if r.params.get("platform") else \
        [p for p, ch in agentbuilds.channels(db).items() if ch["canary"]]
    return {"platforms": {p: agentbuilds.readiness(db, p) for p in plats}}


@handler("agent.promote", target_type="agent", atomic=False, snapshot=_agent_snap, impact=_agent_promote_impact,
         name=lambda db, r: "agent")
def _agent_promote(db, req):
    def fn(db, req, ab):
        plat = req.params.get("platform")
        for p in ([plat] if plat else [p for p, ch in ab.channels(db).items() if ch["canary"]]):
            imp = ab.readiness(db, p)
            if not imp["ready"] and not req.params.get("force"):
                raise ab.BuildError(f"the {p} canary is not running on every canary node: {imp['canary_nodes']}")
        chs = ab.promote(db, plat)
        db.event("agent_promoted", actor=req.actor, reason=", ".join(f"{p} {(c['current'] or '')[:12]}" for p, c in chs.items()))
        req.target = ",".join(sorted({c["current"] for c in chs.values() if c["current"]})) or "agent"
        return {"channels": chs}
    return _agent_op(fn)(db, req)


@handler("agent.rollback", target_type="agent", atomic=False, snapshot=_agent_snap)
def _agent_rollback(db, req):
    def fn(db, req, ab):
        chs = ab.rollback(db, req.params.get("platform"))
        db.event("agent_rolled_back", actor=req.actor, reason=", ".join(f"{p} current {(c['current'] or '-')[:12]}" for p, c in chs.items()))
        req.target = "agent"
        return {"channels": chs}
    return _agent_op(fn)(db, req)


@handler("agent.sign", target_type="agent", atomic=False)
def _agent_sign(db, req):
    def fn(db, req, ab):
        sha = _agent_ref(db, req)
        req.target = sha
        return ab.attach_signature(db, sha, req.params.get("statement") or "", req.params.get("signature") or "")
    return _agent_op(fn)(db, req)


# ------------------------------------------------------------------ fleet updates (docs/design/fleet-updates.md)

def _updates(fn):
    """A fleet-update handler: the module's refusals become 409 `update`."""
    def run(db, req):
        from . import fleetupdates, rollouts
        try:
            return fn(db, req, fleetupdates, rollouts)
        except (fleetupdates.UpdateError, rollouts.RolloutError) as e:
            raise core.ApiError(409, "update", str(e))
    return run


def _release_ref(db, req) -> str:
    """The release an operation names (its target or params.version), else the newest ready one."""
    from . import fleetupdates
    v = req.target or req.params.get("version")
    if not v:
        rels = [r for r in fleetupdates.releases(db) if r["state"] == "ready"]
        if not rels:
            raise core.ApiError(404, "not_found", "no fleet release is ready (oarbank update import or fetch)")
        v = rels[0]["version"]
    if not db.one("SELECT 1 FROM fleet_releases WHERE version=?", (v,)):
        raise core.ApiError(404, "not_found", f"no fleet release {v} is imported")
    req.target = v
    return v


def _rollout_ref(db, req) -> dict:
    from . import rollouts
    try:
        r = rollouts.resolve_target(db, req.target or req.params.get("rollout"))
    except rollouts.RolloutError as e:
        raise core.ApiError(404, "not_found", str(e))
    req.target = r["rollout_id"]
    return r


def _updates_snap(db, req):
    from . import rollouts
    a = rollouts.active(db)
    return {"rollout": {k: a[k] for k in ("rollout_id", "version", "state", "ring")} if a else None}


@handler("updates.import", target_type="fleet_release", atomic=False)
def _updates_import(db, req):
    def fn(db, req, F, RO):
        if req.params.get("manifest"):
            out = F.import_staged(db, req.params["manifest"], req.actor)
        elif req.params.get("dir"):
            out = F.import_dir(db, req.params["dir"], req.actor)
        else:
            raise F.UpdateError("params: dir (a directory on the coordinator) or manifest (a staged manifest's sha256)")
        req.target = out["version"]
        return out
    return _updates(fn)(db, req)


@handler("updates.fetch", target_type="fleet_release", atomic=False)
def _updates_fetch(db, req):
    def fn(db, req, F, RO):
        out = F.fetch(db, req.target or req.params.get("version") or "latest", req.actor)
        req.target = out["version"]
        return out
    return _updates(fn)(db, req)


@handler("updates.sign", target_type="fleet_release")
def _updates_sign(db, req):
    def fn(db, req, F, RO):
        v = _release_ref(db, req)
        return F.attach_signature(db, v, req.params.get("statement") or "", req.params.get("signature") or "", req.actor)
    return _updates(fn)(db, req)


def _updates_start_impact(db, r):
    from . import rollouts
    try:
        return rollouts.plan_impact(rollouts.plan(db, _release_ref(db, r), r.params))
    except rollouts.RolloutError as e:
        return {"refused": str(e)}


@handler("updates.start", target_type="rollout", impact=_updates_start_impact, snapshot=_updates_snap,
         name=lambda db, r: r.target or "")
def _updates_start(db, req):
    def fn(db, req, F, RO):
        v = _release_ref(db, req)
        out = RO.start(db, v, req.actor, req.params)
        return {"rollout_id": out["rollout_id"], "version": v, "state": out["state"], "ring": out["ring"]}
    return _updates(fn)(db, req)


def _rollout_op(action):
    def apply(db, req):
        def fn(db, req, F, RO):
            r = _rollout_ref(db, req)
            if action == "halt":
                out = RO.halt(db, r, req.reason or f"halted by {req.actor}", req.actor)
            else:
                out = getattr(RO, action)(db, r, req.actor)
            return {"rollout_id": out["rollout_id"], "state": out["state"]}
        return _updates(fn)(db, req)
    return apply


for _a in ("pause", "resume", "halt"):
    handler(f"updates.{_a}", target_type="rollout", snapshot=_updates_snap)(_rollout_op(_a))


def _rollback_impact(db, r):
    from . import rollouts
    try:
        ro = rollouts.resolve_target(db, r.target or r.params.get("rollout"))
    except rollouts.RolloutError as e:
        return {"refused": str(e)}
    moved = rollouts.rollback_plan(db, ro)
    return {"rollout": ro["rollout_id"], "release": ro["version"], "state": ro["state"],
            "nodes": [{"hostname": m["hostname"], "back_to": m["from_version"], "state": m["state"]} for m in moved],
            "then": "each node reinstalls the release it ran (the package its runner kept, or that release's package)"}


@handler("updates.rollback", target_type="rollout", impact=_rollback_impact, snapshot=_updates_snap,
         name=lambda db, r: r.target or "")
def _updates_rollback(db, req):
    def fn(db, req, F, RO):
        r = _rollout_ref(db, req)
        out = RO.rollback(db, r, req.actor, req.reason or f"rolled back by {req.actor}")
        return {"rollout_id": out["rollout_id"], "state": out["state"]}
    return _updates(fn)(db, req)


@handler("updates.skip", target_type="node")
def _updates_skip(db, req):
    def fn(db, req, F, RO):
        nid = _nid(db, req)
        req.target = nid
        return RO.skip(db, nid, req.actor)
    return _updates(fn)(db, req)


def _update_value(db, req, key: str, value):
    """Write a node's update_hold or update_pin (their own operations own those settings: R.Setting.writer)."""
    from .settings import registry as R, store
    nid = _nid(db, req)
    req.target = nid
    try:
        v = R.check(key, value) if value is not None else None
    except R.SettingError as e:
        raise core.ApiError(400, "bad_params", e.detail)
    rev = store.next_rev(db)
    if v is None:
        gone = store.delete(db, "node", nid, "", key)
        db.event(f"{key}_lifted", actor=req.actor, node_id=nid, reason=req.reason)
        return {"node_id": nid, key: None, "was_set": gone, "rev": rev}
    store.put(db, "node", nid, "", key, v, req.actor, rev, req.reason)
    db.event(f"{key}_set", actor=req.actor, node_id=nid, reason=json.dumps(v)[:300])
    return {"node_id": nid, key: v, "rev": rev}


def _hold_snap(key):
    return lambda db, req: {key: (db.one("SELECT value_json FROM setting_values WHERE scope='node' AND key=? AND scope_id IN "
                                         "(SELECT node_id FROM nodes WHERE node_id=? OR hostname=?)", (key, req.target, req.target))
                                  or {}).get("value_json")}


@handler("updates.hold", target_type="node", snapshot=_hold_snap("update_hold"))
def _updates_hold(db, req):
    return _update_value(db, req, "update_hold", {"reason": req.params.get("reason") or req.reason or "",
                                                  "until": req.params.get("until")})


@handler("updates.unhold", target_type="node", snapshot=_hold_snap("update_hold"))
def _updates_unhold(db, req):
    return _update_value(db, req, "update_hold", None)


@handler("updates.pin", target_type="node", snapshot=_hold_snap("update_pin"))
def _updates_pin(db, req):
    return _update_value(db, req, "update_pin", {"version": req.params.get("version") or "",
                                                 "reason": req.params.get("reason") or req.reason or "",
                                                 "until": req.params.get("until")})


@handler("updates.unpin", target_type="node", snapshot=_hold_snap("update_pin"))
def _updates_unpin(db, req):
    return _update_value(db, req, "update_pin", None)


# ------------------------------------------------------------------ coordinator builds

def _cb_impact(db, r):
    from . import coordbuilds
    try:
        info = coordbuilds.inspect(C_HOME() / "coordinator-builds" / "incoming" / (r.params.get("sha256") or "x"))
    except coordbuilds.BuildError as e:
        return {"refused": str(e)}
    return {**info, "sha256": r.params.get("sha256"), "then": "sign it (oarbank coordinator-build sign) so moves can install it"}


def C_HOME():
    from . import config as C
    return C.HOME


@handler("coordinator.builds.upload", target_type="coordinator_build", atomic=False, impact=_cb_impact,
         name=lambda db, r: (r.params.get("sha256") or "")[:12])
def _cb_upload(db, req):
    from . import coordbuilds
    try:
        out = coordbuilds.register(db, req.params.get("sha256"), actor=req.actor)
    except coordbuilds.BuildError as e:
        raise core.ApiError(409, "coordinator_build", str(e))
    req.target = out["sha256"]
    return {k: v for k, v in out.items() if k != "path"}


@handler("coordinator.builds.sign", target_type="coordinator_build", atomic=False)
def _cb_sign(db, req):
    from . import coordbuilds
    try:
        rows = [b for b in coordbuilds.builds(db) if b["sha256"].startswith((req.target or "").lower())] if len(req.target or "") >= 8 else []
        if len(rows) != 1:
            raise coordbuilds.BuildError(f"{req.target!r} names {len(rows)} coordinator builds")
        req.target = rows[0]["sha256"]
        return coordbuilds.attach_signature(db, req.target, req.params.get("statement") or "", req.params.get("signature") or "")
    except coordbuilds.BuildError as e:
        raise core.ApiError(409, "coordinator_build", str(e))


def core_node_id(db, x: str) -> str:
    return _node(db, x)["node_id"]


# ------------------------------------------------------------------ releases

@handler("releases.build", target_type="release", atomic=False)
def _build(db, req):
    """Build every fleet platform's release (and the canary and pinned nodes' own), as a module change does. Nothing
    to build while no module is enabled: a release is the bundle of the enabled modules."""
    if not releases.any_module_enabled(db):
        raise core.ApiError(409, "no_module_enabled", "No module is enabled, so there is no release to build. Install a "
                            "module and enable it (Modules page, or `oarbank module enable <name>@<version>`): its release "
                            "is then built for every platform in the fleet.")
    out = releases.sync(db)
    rows = {r["release_id"]: r for r in db.q("SELECT release_id, status, sha256, signature, composition_json FROM releases "
                                             "WHERE release_id IN "
                                             f"({','.join('?' * len(out['defaults']))})", tuple(out["defaults"].values()))}
    built = []
    for plat, rid in out["defaults"].items():
        r = rows[rid]
        unsigned = releases.needs_signature(db, r)                    # an empty release (no module) needs none
        built.append({"platform": plat, "release_id": rid, "status": r["status"], "sha256": r["sha256"], "needs_signature": unsigned,
                      "modules": releases.contents(r["composition_json"]),
                      **({"next": f"oarbank release sign {rid} --promote"} if unsigned or r["status"] != "current" else {})})
    req.target = ",".join(out["defaults"].values())
    return {"releases": built, "assigned": out["assigned"], "awaiting": releases.awaiting(db)}


@handler("releases.attach_signature", target_type="release")
def _sign(db, req):
    try:
        return releases.attach_signature(db, req.target, req.params["statement"], req.params["signature"])
    except releases.ReleaseRefused as e:
        raise core.ApiError(409, "release_refused", str(e))


@handler("releases.promote", target_type="release",
         snapshot=lambda db, r: {"current": (db.one("SELECT release_id FROM releases WHERE status='current'") or {}).get("release_id")},
         impact=lambda db, r: {"nodes": db.one("SELECT COUNT(*) n FROM nodes WHERE lifecycle NOT IN ('retired')")["n"]})
def _promote(db, req):
    try:
        releases.promote(db, req.target, req.actor)
    except releases.ReleaseRefused as e:
        raise core.ApiError(409, "release_refused", str(e))
    return {"current": req.target}


@handler("releases.pin_key", target_type="release", snapshot=_setting_snap("release_pubkey"), name=lambda db, r: "release-key")
def _pin(db, req):
    import base64
    from . import config as C
    if not C.RELEASE_SIGNING:
        raise core.ApiError(409, "feature_disabled", "release signing is disabled (OARBANK_RELEASE_SIGNING=1)")
    cur = db.get_state("release_pubkey")
    pub = req.params["pubkey"]
    if cur and cur != pub and not req.params.get("rotate"):
        raise core.ApiError(409, "release_key_pinned", "a different release key is already pinned (rotate=true)")
    if len(base64.b64decode(pub)) != 32:
        raise core.ApiError(400, "bad_key", "expected a base64 raw Ed25519 public key")
    db.set_state("release_pubkey", pub)
    db.event("release_key_set", actor=req.actor, reason="rotated" if cur and cur != pub else "pinned")
    return {"pinned": True}


# ------------------------------------------------------------------ settings, audit

def _settings(fn):
    from .settings.apply import ApplyError
    try:
        return fn()
    except ApplyError as e:
        raise OpError(e.status, e.code, e.detail, extra={"errors": e.errors})


def _settings_changes(req) -> list:
    """The change set; an operator changes nodes, only an admin the fleet or a group (every node at once)."""
    extra = set(req.params) - {"changes", "comment"}
    if extra:
        raise OpError(400, "bad_params", f"settings.apply takes changes and comment, not {sorted(extra)}")
    changes = req.params.get("changes")
    wide = [c for c in changes or [] if isinstance(c, dict) and c.get("scope") in ("fleet", "group")]
    if wide and req.role not in (None, "admin"):
        raise OpError(403, "forbidden_role", f"a fleet or group setting needs the admin role; {req.actor} is {req.role}")
    return changes


def _settings_snap(db, req):
    """Each changed row as it is (the audit's before and after): {scope:scope_id:module:key: {value, enforced} | None}."""
    from .settings import store
    out = {}
    for c in req.params.get("changes") or []:
        if isinstance(c, dict) and c.get("key"):
            sid = c.get("scope_id") or ""
            if c.get("scope") == "node":
                n = db.one("SELECT node_id FROM nodes WHERE node_id=? OR hostname=?", (sid, sid))
                sid = n["node_id"] if n else sid
            x = store.row(db, c.get("scope") or "", sid, c.get("module") or "", c["key"])
            out[f"{c.get('scope')}:{sid}:{c.get('module') or ''}:{c['key']}"] = \
                {"value": x["value"], "enforced": bool(x["enforced"]), "rev": x["rev"]} if x else None
    return out


def _settings_confirm(db, req) -> str:
    cs = [c for c in req.params.get("changes") or [] if isinstance(c, dict)]
    return next((c.get("key") for c in cs if c.get("enforce")), None) or (cs[0].get("key") if cs else "") or ""


@handler("settings.apply", target_type="setting", snapshot=_settings_snap, versions=lambda db, r: ["settings"],
         impact=lambda db, r: _settings(lambda: settings.apply.plan(db, _settings_changes(r))),
         tier=lambda r: settings.bulk.tier(r.params.get("changes") if isinstance(r.params.get("changes"), list) else []),
         name=_settings_confirm)
def _settings_apply(db, req):
    """A change set of owner settings (docs/design/settings.md): values set or reset at the fleet, a group or a node,
    checked against the registry and the merged values on every node it reaches, written under one revision. Its tier
    follows the keys and scopes it changes."""
    changes = _settings_changes(req)
    return _settings(lambda: settings.apply.commit(db, changes, req.actor, req.params.get("comment") or req.reason))


def _import_text(req) -> str:
    extra = set(req.params) - {"text", "comment"}
    if extra:
        raise OpError(400, "bad_params", f"settings.import takes text and comment, not {sorted(extra)}")
    text = req.params.get("text")
    if not isinstance(text, str) or not text.strip():
        raise OpError(400, "bad_params", "text: the exported YAML file's content")
    if len(text) > 4_000_000:
        raise OpError(413, "too_large", "an import file is at most 4 MB")
    return text


def _import_impact(db, req) -> dict:
    """The import's preview; the plan's tier follows what it changes (a new lock: T3), so the impact keeps it."""
    from .settings import export
    out = _settings(lambda: export.preview(db, _import_text(req)))
    out = {k: v for k, v in out.items() if k != "_plan"}
    req.plan_impact = out
    return out


def _import_tier(req) -> str:
    t = (req.plan_impact or {}).get("_tier") or "T2"
    return max(t, "T2", key=("T0", "T1", "T2", "T3").index)


@handler("settings.import", target_type="setting", versions=lambda db, r: ["settings"], impact=_import_impact,
         tier=_import_tier, name=lambda db, r: "import")
def _settings_import(db, req):
    """Settings as code (docs/design/settings.md, "Settings as code"): a file `oarbank settings export` wrote, applied
    as one operation (groups, labels and tool definitions first, then the values as one change set). Only the
    differences change; a key the file leaves out inherits."""
    from .settings import export
    _admin_only(req, "an import")
    out = _settings(lambda: export.commit(db, _import_text(req), req.actor, req.params.get("comment") or req.reason))
    if out.get("tools"):
        _sync_releases(db)
    return out


# ------------------------------------------------------------------ groups, labels, bulk and canary (settings)

def _groups(fn):
    from .settings.bulk import BulkError
    from .settings.groups import GroupError
    try:
        return fn()
    except (GroupError, BulkError) as e:
        raise OpError(e.status, e.code, e.detail)


def _admin_only(req, what: str):
    if req.role not in (None, "admin"):
        raise OpError(403, "forbidden_role", f"{what} changes what every member node gets: it needs the admin role; "
                                             f"{req.actor} is {req.role}")


def _snap_as(db, groups=None, labels=None, drop_group: str | None = None):
    """The settings snapshot with groups, labels or a deleted group's values swapped in (a group change's preview)."""
    from .settings import resolve as V
    s = V.snapshot(db)
    if groups is not None:
        s.groups = sorted(groups, key=lambda g: g["rank"])
    if labels is not None:
        s.labels = labels
    if drop_group:
        s.rows = {k: x for k, x in s.rows.items() if not (k[0] == "group" and k[1] == drop_group)}
    return s


def _group_after(db, req) -> tuple:
    """(before, after, extra) for a group operation's preview and apply: the snapshots around the change."""
    from .settings import groups as G, store as S
    from .settings import resolve as V
    before = V.snapshot(db)
    gs = [dict(g) for g in S.groups(db)]
    extra = {}
    if req.op == "groups.create":
        sp = G.spec(db, {**req.params, "name": req.params.get("name") or req.target})
        gs.append({**sp, "rank": G.top_rank(db), "builtin": 0})
        extra["group"] = f"{sp['name']} ({G.describe(sp, _names(db))}), ranked above every other owner group"
        return before, _snap_as(db, groups=gs), extra
    g = G.get_owner(db, req.target or "")
    if req.op == "groups.update":
        sp = G.spec(db, req.params, g)
        gs = [{**x, **sp} if x["id"] == g["id"] else x for x in gs]
        extra["group"] = f"{sp['name']}: {G.describe(sp, _names(db))}"
        return before, _snap_as(db, groups=gs), extra
    if req.op == "groups.rank":
        order = G.reorder(db, g["id"], req.params.get("move"), req.params.get("order"))
        ranks = {gid: S.OWNER_RANK_MIN + 10 * (len(order) - 1 - k) for k, gid in enumerate(order)}
        gs = [{**x, "rank": ranks.get(x["id"], x["rank"])} for x in gs]
        names = {x["id"]: x["name"] for x in gs}
        extra["order"] = " > ".join(names[x] for x in order) + " (highest rank first: it wins where groups disagree)"
        return before, _snap_as(db, groups=gs), extra
    # groups.delete
    vals = [k + (f" [{m}]" if m else "") for (sc, sid, m, k) in before.rows if sc == "group" and sid == g["id"]]
    extra["values_deleted"] = vals or ["none"]
    from . import modsecrets
    extra["secrets_deleted"] = modsecrets.group_secret_names(db, g["id"]) or ["none"]
    return before, _snap_as(db, groups=[x for x in gs if x["id"] != g["id"]], drop_group=g["id"]), extra


def _names(db) -> dict:
    return {n["node_id"]: n["hostname"] for n in db.q("SELECT node_id, hostname FROM nodes WHERE lifecycle!='retired'")}


def _group_impact(db, req) -> dict:
    from .settings import groups as G
    before, after, extra = _group_after(db, req)
    return G.impact(db, before, after, extra)


def _group_snap(db, req):
    from .settings import groups as G
    g = G.find(db, req.target or "") if req.target else None
    return {k: g[k] for k in ("id", "name", "rank", "selector", "members", "description")} if g else None


def _group_commit(db, req, write) -> dict:
    """Write a group change, then refresh every node whose effective settings moved (effects, statements, a new
    settings revision for each)."""
    from .settings import apply as A, groups as G, store as S
    from .settings import resolve as V
    before = V.snapshot(db)
    out = write()
    rev = S.next_rev(db)
    imp = G.impact(db, before, V.snapshot(db))
    touched = A.refresh(db, imp["_diff"], rev, statements=True)
    db.event("groups_changed", actor=req.actor, reason=f"{req.op} {req.target}: {imp['summary']}"[:400], rev=rev,
             joins=imp["joins"], leaves=imp["leaves"])
    return {**(out or {}), "rev": rev, "nodes": touched, "joins": imp["joins"], "leaves": imp["leaves"],
            "message": f"{req.op.split('.')[1].capitalize()} · rev {rev} · {imp['summary']}"}


@handler("groups.create", target_type="group", snapshot=_group_snap, versions=lambda db, r: ["settings"],
         impact=lambda db, r: _groups(lambda: _group_impact(db, r)))
def _groups_create(db, req):
    """An owner group: a name, a selector over node facts and labels, explicit members; it ranks above every other
    owner group (move it with groups.rank)."""
    from .settings import groups as G
    _admin_only(req, "a group")
    sp = _groups(lambda: G.spec(db, {**req.params, "name": req.params.get("name") or req.target}))
    req.target = sp["id"]
    return _group_commit(db, req, lambda: {"group": G.create(db, sp, req.actor)})


@handler("groups.update", target_type="group", snapshot=_group_snap, versions=lambda db, r: ["settings"],
         impact=lambda db, r: _groups(lambda: _group_impact(db, r)))
def _groups_update(db, req):
    from .settings import groups as G
    _admin_only(req, "a group")
    g = _groups(lambda: G.get_owner(db, req.target or ""))
    sp = _groups(lambda: G.spec(db, req.params, g))
    req.target = g["id"]
    return _group_commit(db, req, lambda: G.update(db, g["id"], sp, req.actor))


def _rank_snap(db, req):
    from .settings import store as S
    return {"order": [g["id"] for g in S.groups(db) if not g["builtin"]][::-1]}


@handler("groups.rank", target_type="group", snapshot=_rank_snap, versions=lambda db, r: ["settings"],
         impact=lambda db, r: _groups(lambda: _group_impact(db, r)))
def _groups_rank(db, req):
    """Move an owner group up or down the ranking (`move`: up, down, top, bottom), or give the whole order
    (`order`: every owner group, highest first). Where groups set the same key, the higher rank wins."""
    from .settings import groups as G
    _admin_only(req, "a group's rank")
    g = _groups(lambda: G.get_owner(db, req.target or ""))
    order = _groups(lambda: G.reorder(db, g["id"], req.params.get("move"), req.params.get("order")))
    req.target = g["id"]
    return _group_commit(db, req, lambda: (G.write_order(db, order), {"order": order})[1])


@handler("groups.delete", target_type="group", snapshot=_group_snap, versions=lambda db, r: ["settings"],
         impact=lambda db, r: _groups(lambda: _group_impact(db, r)), name=lambda db, r: str(r.target))
def _groups_delete(db, req):
    """Delete an owner group, its values and its secrets' values; its members fall back to the next layer down."""
    from .settings import groups as G
    _admin_only(req, "a group")
    g = _groups(lambda: G.get_owner(db, req.target or ""))
    req.target = g["id"]
    return _group_commit(db, req, lambda: G.delete(db, g["id"]))


def _label_nodes(db, req) -> list[str]:
    """The target node and `nodes` (the target may be `nodes` when only the list names them: the bulk page)."""
    first = [] if (req.target or "nodes") == "nodes" else [_nid(db, req)]
    ids = list(dict.fromkeys(first + [core_node_id(db, x) for x in (req.params.get("nodes") or [])]))
    if not ids:
        raise OpError(400, "bad_params", "nodes.label: name a node (the target) or nodes")
    return ids


def _label_impact(db, req) -> dict:
    from .settings import groups as G, store as S
    from .settings import resolve as V
    extra = set(req.params) - {"add", "remove", "nodes"}
    if extra:
        raise OpError(400, "bad_params", f"nodes.label takes add, remove and nodes, not {sorted(extra)}")
    labels = {k: list(v) for k, v in S.labels(db).items()}
    add = [_groups(lambda: G.check_label(x)) for x in req.params.get("add") or []]
    remove = [_groups(lambda: G.check_label(x)) for x in req.params.get("remove") or []]
    if not add and not remove:
        raise OpError(400, "bad_params", "give labels to add or remove")
    for nid in _label_nodes(db, req):
        cur = [x for x in labels.get(nid, []) if x not in remove]
        labels[nid] = sorted({*cur, *add})
    names = _names(db)
    return G.impact(db, V.snapshot(db), _snap_as(db, labels=labels),
                    {"labels": [f"{names.get(n, n)}: {', '.join(labels[n]) or 'none'}" for n in _label_nodes(db, req)]})


def _no_lock_escape(db, ids: list, remove: list, actor: str, role: str) -> None:
    """Only an admin may take a node out of a group whose locked value then stops applying to it: removing a label
    must not be a way around a lock."""
    from .settings import resolve as V, store as S
    labels = {k: list(v) for k, v in S.labels(db).items()}
    for nid in ids:
        labels[nid] = [x for x in labels.get(nid, []) if x not in remove]
    before, after = V.snapshot(db), _snap_as(db, labels=labels)
    locked = {sid for (sc, sid, _m, _k), x in before.rows.items() if sc == "group" and x.get("enforced")}
    for nid in ids:
        node = db.one("SELECT node_id, hostname, os, arch, facts_json FROM nodes WHERE node_id=?", (nid,))
        now = {g["id"] for g in V.node_groups(after, node)}
        for g in V.node_groups(before, node):
            if g["id"] in locked and g["id"] not in now:
                raise OpError(403, "forbidden_role", f"{node['hostname']} would leave the group {g['name']}, whose locked "
                                                     f"values then stop applying to it: that needs the admin role; {actor} is {role}")


def _label_snap(db, req):
    from .settings import store as S
    have = S.labels(db)
    try:
        return {n: have.get(n, []) for n in _label_nodes(db, req)}
    except (OpError, core.ApiError):
        return None


@handler("nodes.label", target_type="node", snapshot=_label_snap, versions=lambda db, r: ["settings"],
         impact=lambda db, r: _groups(lambda: _label_impact(db, r)))
def _nodes_label(db, req):
    """Add and remove a node's labels (`nodes`: more nodes to label the same way). A label can move a node into or
    out of a group, so the result names the groups joined and left, and the nodes refresh their settings."""
    from .settings import groups as G
    _label_impact(db, req)                                  # checks the request
    ids = _label_nodes(db, req)
    if req.role not in (None, "admin"):
        _no_lock_escape(db, ids, req.params.get("remove") or [], req.actor, req.role)
    req.target = ids[0]
    return _group_commit(db, req, lambda: {"labels": {n: _groups(lambda: G.set_labels(
        db, n, req.params.get("add") or [], req.params.get("remove") or [], req.actor))["labels"] for n in ids}})


def _promote_changes(db, req) -> list:
    from .settings import bulk
    extra = set(req.params) - {"key", "module", "group", "to", "comment"}
    if extra:
        raise OpError(400, "bad_params", f"settings.promote takes key, module, group, to and comment, not {sorted(extra)}")
    return _groups(lambda: bulk.promote_changes(db, req.params.get("key") or req.target or "", req.params.get("group") or "",
                                                req.params.get("module") or "", req.params.get("to") or "fleet"))


def _promote_tier(req) -> str:
    from .settings import registry as R
    to = req.params.get("to") or "fleet"
    return R.change_tier([{"scope": "fleet" if to == "fleet" else "group", "key": req.params.get("key") or req.target or ""}])


def _promote_snap(db, req):
    """The group's row and the target's row (the audit's before and after)."""
    from .settings import groups as G
    g = G.find(db, req.params.get("group") or "")
    to = req.params.get("to") or "fleet"
    t = None if to == "fleet" else G.find(db, to)
    key, m = req.params.get("key") or req.target or "", req.params.get("module") or ""
    changes = [{"scope": "group", "scope_id": g["id"] if g else "", "module": m, "key": key},
               {"scope": "fleet" if to == "fleet" else "group", "scope_id": t["id"] if t else "", "module": m, "key": key}]
    return _settings_snap(db, OpRequest(op="settings.apply", actor="", params={"changes": changes}))


@handler("settings.promote", target_type="setting", versions=lambda db, r: ["settings"], snapshot=_promote_snap,
         impact=lambda db, r: _settings(lambda: settings.apply.plan(db, _promote_changes(db, r))), tier=_promote_tier,
         name=lambda db, r: str(r.params.get("key") or r.target or ""))
def _settings_promote(db, req):
    """Canary, then promote: a group's value of a key (the canary) moves to the fleet or a wider group in one change
    set: set there, deleted from the group (docs/design/settings.md, "Canary to a group")."""
    _admin_only(req, "promoting a setting")
    changes = _promote_changes(db, req)
    out = _settings(lambda: settings.apply.commit(db, changes, req.actor, req.params.get("comment") or req.reason))
    return {**out, "message": out["message"].replace("Saved", "Promoted", 1)}


def _core_secret(fn):
    from . import modsecrets
    try:
        return fn(modsecrets)
    except modsecrets.SecretError as e:
        raise OpError(e.status, e.code, e.detail)


@handler("settings.secrets.set", target_type="setting",
         snapshot=lambda db, r: _core_secret(lambda S: S.core_state(db, r.target or "")))
def _core_secret_set(db, req):
    """A core secret (the ntfy token): write-only, encrypted like module secrets, shown only as a fingerprint."""
    if set(req.params):
        raise OpError(400, "bad_params", "the value goes beside params, as `secret`")
    if not req.secret:
        raise OpError(400, "secret_required", "send the value beside params, as `secret`")
    out = _core_secret(lambda S: S.core_set(db, req.target or "", req.secret, req.actor))
    db.event("settings_changed", actor=req.actor, reason=f"core secret {req.target} set ({out['fingerprint']})")
    return out


@handler("settings.secrets.clear", target_type="setting",
         snapshot=lambda db, r: _core_secret(lambda S: S.core_state(db, r.target or "")))
def _core_secret_clear(db, req):
    out = _core_secret(lambda S: S.core_clear(db, req.target or ""))
    db.event("settings_changed", actor=req.actor, reason=f"core secret {req.target} cleared")
    return out


def _tool_users(db, tool_id: str) -> list[str]:
    """The approved module versions whose requests name a tool."""
    return sorted({f"{m['name']} {m['version']}" for m in db.q("SELECT name, version, requests_json FROM module_grants")
                   if any(t.get("id") == tool_id for t in (json.loads(m["requests_json"]).get("tools") or []))})


def _define_impact(db, r):
    from . import tools
    try:
        new = tools.check_definition(r.target or "", r.params)
    except tools.ToolError as e:
        return {"refused": str(e)}
    before = tools.definitions(db).get(r.target)
    return {"tool": r.target, "before": {k: before[k] for k in ("kind", "search", "version")} if before else None,
            "after": new, "approved_module_versions": _tool_users(db, r.target or ""),
            "then": "every platform's release is rebuilt with the definitions" + (" and waits for your signature" if _signing() else "")
                    + "; nodes detect again once they install it"}


def _sync_releases(db):
    from . import modstore, releases
    if any(ch["current"] for ch in modstore.channels(db).values()):
        releases.sync(db)


def _tool_snap(db, r):
    from . import tools
    return {"tool": r.target, "definition": tools.definitions(db).get(r.target or "")}


@handler("tools.define", target_type="setting", impact=_define_impact, snapshot=_tool_snap,
         versions=lambda db, r: [f"tool:{r.target}"])
def _tools_define(db, req):
    """A host tool definition (docs/design/host-tools.md): a tool's detector kind and its extra search patterns for every
    OS (`fleet`) or one platform group, and an executable's version command. jdk and python are built in and take extra
    patterns only. The releases are rebuilt: they carry the definitions to the agents."""
    from . import tools
    try:
        d = tools.define(db, req.target or "", req.params, req.actor)
    except tools.ToolError as e:
        raise core.ApiError(400, "bad_tool", str(e))
    db.event("settings_changed", actor=req.actor, reason=f"tool {req.target}: {d['kind']}, extra search "
             + (", ".join(f"{k}={len(v)}" for k, v in d["search"].items()) or "none"))
    _sync_releases(db)
    return {"tool": req.target, "definition": d}


def _delete_impact(db, r):
    from . import tools
    d = tools.definitions(db).get(r.target or "")
    if not d:
        return {"refused": f"no tool {r.target!r}"}
    return {"tool": r.target, "builtin": d["builtin"], "approved_module_versions": _tool_users(db, r.target or ""),
            "then": ("its extra search paths are removed; the built-in patterns stay" if d["builtin"] else
                     "modules asking for it run nowhere (TOOL_NOT_FOUND) until it is defined again")}


@handler("tools.delete", target_type="setting", impact=_delete_impact, snapshot=_tool_snap,
         versions=lambda db, r: [f"tool:{r.target}"])
def _tools_delete(db, req):
    from . import tools
    try:
        out = tools.delete(db, req.target or "")
    except tools.ToolError as e:
        raise core.ApiError(404, "no_tool", str(e))
    db.event("settings_changed", actor=req.actor, reason=f"tool {req.target} deleted" + (" (its extras)" if out["builtin"] else ""))
    _sync_releases(db)
    return out


@handler("tools.detect", target_type="node", snapshot=_node_snap)
def _tools_detect(db, req):
    """Ask a node's agent to detect its host tools again (Re-detect): it reports them with its next heartbeat."""
    nid = _nid(db, req)
    db.x("UPDATE nodes SET want_detect=1, detect_requested_at=? WHERE node_id=?", (time.time(), nid))
    db.event("tools_detect_requested", actor=req.actor, node_id=nid)
    return {"want_detect": True}


def _folders_impact(db, r):
    from . import folders
    try:
        new = folders.check_entry(db, r.target or "", r.params)
    except folders.FolderError as e:
        return {"refused": str(e)}
    users = sorted({f"{m['name']} {m['version']}" for m in db.q("SELECT name, version, requests_json FROM module_grants")
                    if any(f.get("id") == r.target for f in (json.loads(m["requests_json"]).get("folders") or []))})
    return {"folder": r.target, "before": folders.registry(db).get(r.target), "after": new,
            "approved_module_versions": users,
            "then": "each changed node gets a new statement" + (" for the owner to sign (oarbank node sign <node>)"
                                                                if _signing() else "")}


@handler("settings.folders.update", target_type="setting", impact=_folders_impact,
         snapshot=lambda db, r: {"folder_registry": settings.fleet_value(db, "folder_registry")}, versions=lambda db, r: ["setting:folder_registry"])
def _folders(db, req):
    """The folder registry (oarbank-sdk spec/sandbox.md, "Folders"): a folder id mapped to a path on each node, with its
    access. `nodes` entries set to null remove the node; an entry with no nodes left removes the id. Every node whose
    mapping changed gets a new node statement (signed by the owner in signing mode before nodes apply it)."""
    from . import folders, statements
    try:
        entry = folders.check_entry(db, req.target or "", req.params)
    except folders.FolderError as e:
        raise core.ApiError(400, "bad_folder", str(e))
    reg = dict(folders.registry(db))
    before = set((reg.get(req.target) or {}).get("nodes") or {})
    if entry["nodes"]:
        reg[req.target] = entry
    else:
        reg.pop(req.target, None)
    settings.write_fleet(db, folders.REGISTRY, reg, req.actor, comment=f"folder {req.target}")
    changed = statements.refresh(db, sorted(before | set(entry["nodes"])))
    db.event("settings_changed", actor=req.actor, reason=f"folder_registry {req.target}: {entry['access']} on "
             f"{len(entry['nodes'])} nodes; new statements for {', '.join(changed) or 'none'}")
    return {"folder": req.target, "entry": reg.get(req.target), "statements": changed}


@handler("nodes.sign_statement", target_type="node", atomic=False)
def _sign_statement(db, req):
    """Attach the owner's signature to a node's statement (statements.py: its folders and added tool paths)."""
    from . import statements
    try:
        return statements.sign(db, req.target or "", req.params.get("statement") or "", req.params.get("signature") or "")
    except statements.StatementError as e:
        raise core.ApiError(422, "bad_statement_signature", str(e))


# ------------------------------------------------------------------ host sessions (docs/design/host-sessions.md)

def _hs_req(db, req) -> tuple[dict, str]:
    node = _node(db, req.target)
    module = (req.params or {}).get("module")
    if not isinstance(module, str) or not module.strip():
        raise core.ApiError(400, "missing_module", "params.module: the module whose jobs may use host sessions here")
    return node, module.strip()


def _hs_err(fn):
    def run(*a, **kw):
        from . import hostsessions
        try:
            return fn(*a, **kw)
        except hostsessions.HostSessionError as e:
            raise core.ApiError(e.status, e.code, e.detail)
    return run


def _hs_snap(db, req):
    from . import hostsessions
    n = db.one("SELECT node_id FROM nodes WHERE node_id=? OR hostname=?", (req.target, req.target))
    return {"assignments": hostsessions.node_assignments(db, n["node_id"]) if n else {}}


@_hs_err
def _hs_assign_impact(db, r):
    from . import hostsessions
    node, module = _hs_req(db, r)
    req, ver = hostsessions.check_assign(db, node, module, (r.params or {}).get("pool"))
    approved = hostsessions.granted(db, node["node_id"], module) is not None
    pool = hostsessions.node_pool(node, req["pool"])
    want, missing = hostsessions.missing_images(node, req)
    return {"node": f"{node['hostname']} ({node['node_id']})", "module": f"{module} {ver}", "trust": "highest",
            "pool": req["pool"], "network": req["network"],
            **({"guest_images": ", ".join(want) + (f" (not on this node: {', '.join(missing)}; an administrator builds one "
                                                   "with sudo oarbank-node macos-guest build <name>)" if missing else "")}
               if want else {}),
            "node_pool": (f"{pool.get('slots', 0)} slots, network {' '.join(pool.get('network') or []) or 'none enforced'}"
                          if pool else f"none yet: an administrator creates it on the node (sudo oarbank-node "
                                       f"host-session-pool create {req['pool']} --slots N)"),
            "means": "Its jobs on this node run commands in fresh macOS virtual machines only, outside the module sandbox, "
                     "with the work directory to read; each is deleted with its job." if req.get("guest_only") else
                     "Its jobs on this node run commands as a pooled local account, outside the module sandbox, with the "
                     "work directory and the data paths they share; every process of the account ends with the job.",
            "then": ("the node gets a new statement with this assignment"
                     + (f"; sign the node statement (oarbank node sign {node['hostname']}) before the node applies it"
                        if _signing() else "")) if approved else
                    f"kept, but not in the node statement until the sandbox grants of {module} {ver} are approved "
                    f"(oarbank module approve {module}@{ver})"}


@handler("hostsessions.assign", target_type="node", impact=_hs_assign_impact, snapshot=_hs_snap)
@_hs_err
def _hs_assign(db, req):
    """Assign host sessions of a module to a node (its version's pool). The node's statement is rebuilt; in signing mode
    the owner signs it before the node applies it."""
    from . import hostsessions, statements
    node, module = _hs_req(db, req)
    r, _ = hostsessions.check_assign(db, node, module, (req.params or {}).get("pool"))
    hostsessions.set_assignment(db, node["node_id"], module, {"pool": r["pool"]})
    changed = statements.refresh(db, [node["node_id"]])
    db.event("host_session_assigned", actor=req.actor, node_id=node["node_id"], module=module,
             reason=f"pool {r['pool']}, network {r['network']}")
    return {"node": node["node_id"], "module": module, "pool": r["pool"], "statements": changed,
            "in_statement": hostsessions.granted(db, node["node_id"], module) is not None}


@handler("hostsessions.unassign", target_type="node", snapshot=_hs_snap)
def _hs_unassign(db, req):
    """Take a module's host sessions away from a node (not assigned: nothing to do)."""
    from . import hostsessions, statements
    node, module = _hs_req(db, req)
    if module not in hostsessions.node_assignments(db, node["node_id"]):
        return {"node": node["node_id"], "module": module, "removed": False, "statements": []}
    hostsessions.set_assignment(db, node["node_id"], module, None)
    changed = statements.refresh(db, [node["node_id"]])
    db.event("host_session_unassigned", actor=req.actor, node_id=node["node_id"], module=module)
    return {"node": node["node_id"], "module": module, "removed": True, "statements": changed}


# ------------------------------------------------------------------ declared host-session pools (host-session-pools.md, D72)

def _hs_nodes(db, target) -> list[dict]:
    """The nodes a pool operation targets: one node (id or hostname), or every member of a group (statements stay per
    node)."""
    n = db.one("SELECT * FROM nodes WHERE (node_id=? OR hostname=?) AND lifecycle!='retired'", (target, target))
    if n:
        return [n]
    from .settings import groups, store
    g = groups.find(db, target or "")
    if g is None:
        raise core.ApiError(404, "not_found", f"no node or group {target!r}")
    labels = store.labels(db)
    rows = [r for r in db.q("SELECT * FROM nodes WHERE lifecycle!='retired' ORDER BY hostname")
            if groups.membership(g, r, groups.labels_of(labels, r)["all"])["member"]]
    if not rows:
        raise core.ApiError(409, "empty_group", f"group {g['name']} has no member nodes")
    return rows


def _hs_pool_name(req) -> str:
    pool = (req.params or {}).get("pool")
    if not isinstance(pool, str) or not pool.strip():
        raise core.ApiError(400, "missing_pool", "params.pool: the host-session pool")
    return pool.strip()


def _hs_pool_snap(db, req):
    from . import hostsessions
    try:
        nodes = _hs_nodes(db, req.target)
    except core.ApiError:
        return None
    return {n["node_id"]: {"declared": hostsessions.declared(db, n["node_id"]),
                           "release": hostsessions.releases(db, n["node_id"])} for n in nodes}


def _hs_leased(db, node_id: str, pool: str) -> int:
    from . import hostsessions
    return core._pool_usage(db, node_id).get(hostsessions.pool_key(pool), 0)


def _hs_then(nodes) -> str:
    names = ", ".join(n["hostname"] for n in nodes)
    return (f"{'each node gets' if len(nodes) > 1 else 'the node gets'} a new statement; sign it (oarbank node sign "
            f"<node>: {names}), then root on the node applies it and reports the outcome")


def _hs_refuse(nodes: list, refusals: list[tuple[dict, core.ApiError]]):
    """Every member's refusal at once, before anything is declared: a group target changes all its members or none, and
    the error names each member that refused and why."""
    if not refusals:
        return
    if len(nodes) == 1:
        raise refusals[0][1]
    first = refusals[0][1]
    raise core.ApiError(first.status, first.code, f"nothing declared on any member: {len(refusals)} of {len(nodes)} "
                                                  "refused: " + "; ".join(f"{n['hostname']}: {e.detail}"
                                                                          for n, e in refusals))


def _hs_member(fn, n, refusals) -> bool:
    """Run one member's check; its refusal is kept for _hs_refuse. True when it passed."""
    from . import hostsessions
    try:
        fn()
        return True
    except hostsessions.HostSessionError as e:
        refusals.append((n, core.ApiError(e.status, e.code, e.detail)))
    except core.ApiError as e:
        refusals.append((n, e))
    return False


def _hs_is_local(n: dict, pool: str) -> bool:
    from . import hostsessions
    p = hostsessions.node_pool(n, pool)
    return bool(p) and (p.get("origin") or "local") == "local"


@_hs_err
def _hs_pool_set_plan(db, req) -> list[tuple[dict, dict | None, dict]]:
    """[(node, the pool's current declaration or None, the new one)], every member's refusal checked first."""
    from . import hostsessions
    p = req.params or {}
    pool = _hs_pool_name(req)
    entry = hostsessions.check_pool_entry(pool, p.get("slots"), p.get("modules"), p.get("home_max_gb"))
    nodes = _hs_nodes(db, req.target)
    out, refusals = [], []
    for n in nodes:
        dec = hostsessions.declared(db, n["node_id"]) or {}
        before = dec.get(pool)

        def one():
            hostsessions.check_declare(db, n)
            if before is None and len(dec) >= hostsessions.MAX_POOLS:
                raise core.ApiError(409, "too_many_pools", f"{n['hostname']} already has {len(dec)} declared pools "
                                                           f"({', '.join(sorted(dec))}); at most {hostsessions.MAX_POOLS}")
            # a pool an administrator made is never taken over by a declaration: only an explicit adopt does that
            if _hs_is_local(n, pool) and not (before or {}).get("adopt"):
                local = hostsessions.node_pool(n, pool)
                raise core.ApiError(409, "pool_is_local", f"{n['hostname']} has a pool {pool} made on the node "
                                                          f"({local.get('slots', 0)} slots): declaring it would take over "
                                                          "its accounts; adopt it first (oarbank host-session pool adopt "
                                                          f"{n['hostname']} {pool}), then resize it")
        if _hs_member(one, n, refusals):
            # an adopted pool keeps its flag for the life of its declaration
            out.append((n, before, {**entry, "adopt": True} if (before or {}).get("adopt") else entry))
    _hs_refuse(nodes, refusals)
    return out


def _hs_pool_set_impact(db, req):
    rows = _hs_pool_set_plan(db, req)
    pool = _hs_pool_name(req)
    changes = []
    for n, before, after in rows:
        if before == after:
            what = "unchanged"
        elif before is None:
            what = f"declare {after['slots']} slots"
        else:
            what = f"{before['slots']} -> {after['slots']} slots" + (" (adopted from the node: stays adopted)"
                                                                     if after.get("adopt") else "")
            leased = _hs_leased(db, n["node_id"], pool)
            if after["slots"] < before["slots"] and leased:
                what += f" ({leased} leased now: the slots root drains are killed and cleaned first)"
        changes.append(f"{n['hostname']}: {what}")
    e = rows[0][2]
    return {"pool": pool, "slots": e["slots"], "modules": e["modules"] or "any assigned module",
            "home_max_gb": e["home_max_gb"] if e["home_max_gb"] is not None else "the node's default",
            "nodes": changes,
            "means": "Root on each node makes or resizes the pool's hidden, passwordless, shell-less local accounts "
                     "(obhs-<pool>-<n>) once it verifies the owner's signature on the node statement. Applying a change "
                     "restarts the node's host-session helper: every host session running on that node ends and its "
                     "attempt is requeued (host_session_unavailable), in every pool.",
            "then": _hs_then([n for n, b, a in rows if b != a] or [r[0] for r in rows])}


@handler("hostsessions.pool_set", target_type="node", impact=_hs_pool_set_impact, snapshot=_hs_pool_snap)
def _hs_pool_set(db, req):
    """Declare a host-session pool on a node or every node of a group, or resize or update it: the node statement gets
    it (host_session_pools) with a rising seq; root applies it once the owner signed it."""
    from . import hostsessions, statements
    pool = _hs_pool_name(req)
    rows = _hs_pool_set_plan(db, req)
    for n, before, after in rows:
        if before != after:
            hostsessions.set_declared(db, n["node_id"], pool, after)
    changed = statements.refresh(db, [n["node_id"] for n, _, _ in rows])
    e = {k: v for k, v in rows[0][2].items() if k != "adopt"}
    db.event("host_session_pool_declared", actor=req.actor, reason=f"pool {pool}: {e['slots']} slots on "
             f"{', '.join(n['hostname'] for n, _, _ in rows)}; new statements for {', '.join(changed) or 'none'}")
    return {"pool": pool, **e, "nodes": [n["node_id"] for n, _, _ in rows],
            "adopted": [n["node_id"] for n, _, a in rows if a.get("adopt")], "statements": changed,
            "pending_signature": changed}


@_hs_err
def _hs_pool_remove_plan(db, req) -> list[dict]:
    """The members that declare the pool, every one's refusal checked first (members that do not declare it are left
    alone and named in the result)."""
    from . import hostsessions
    pool = _hs_pool_name(req)
    nodes = _hs_nodes(db, req.target)
    mine = [n for n in nodes if pool in (hostsessions.declared(db, n["node_id"]) or {})]
    if not mine:
        for n in nodes:
            hostsessions.check_declare(db, n)
        raise core.ApiError(404, "unknown_pool", f"no declared pool {pool} on {req.target} (a pool made on the node is "
                                                 "removed there: sudo oarbank-node host-session-pool remove)")
    refusals = []
    for n in mine:
        _hs_member(lambda: hostsessions.check_declare(db, n), n, refusals)
    _hs_refuse(mine, refusals)
    return mine


def _hs_pool_remove_impact(db, req):
    pool = _hs_pool_name(req)
    nodes = _hs_pool_remove_plan(db, req)
    from . import hostsessions
    lines = []
    for n in nodes:
        leased = _hs_leased(db, n["node_id"], pool)
        adopted = ((hostsessions.declared(db, n["node_id"]) or {}).get(pool) or {}).get("adopt")
        lines.append(f"{n['hostname']}: remove pool {pool}" + (f" ({leased} slots leased now: their jobs are killed "
                                                               "and requeued)" if leased else "")
                     + (" (adopted from the node: the accounts an administrator made are deleted too)" if adopted else ""))
    mine = {n["node_id"] for n in nodes}
    skipped = [n["hostname"] for n in _hs_nodes(db, req.target) if n["node_id"] not in mine]
    return {"pool": pool, "nodes": lines, **({"not declared on": ", ".join(skipped)} if skipped else {}),
            "means": "Root on each node kills what runs in the pool's accounts, wipes their homes and deletes the "
                     "accounts; jobs that need the pool there wait (HOST_SESSION_POOL_MISSING). Applying it restarts the "
                     "node's host-session helper: every host session running on that node ends and its attempt is "
                     "requeued (host_session_unavailable), in every pool.",
            "then": _hs_then(nodes)}


@handler("hostsessions.pool_remove", target_type="node", impact=_hs_pool_remove_impact, snapshot=_hs_pool_snap)
def _hs_pool_remove(db, req):
    """Take a declared pool off a node or every node of a group that declares it."""
    from . import hostsessions, statements
    pool = _hs_pool_name(req)
    nodes = _hs_pool_remove_plan(db, req)
    for n in nodes:
        hostsessions.set_declared(db, n["node_id"], pool, None)
    changed = statements.refresh(db, [n["node_id"] for n in nodes])
    db.event("host_session_pool_removed", actor=req.actor, reason=f"pool {pool} on "
             f"{', '.join(n['hostname'] for n in nodes)}; new statements for {', '.join(changed) or 'none'}")
    skipped = [n["node_id"] for n in _hs_nodes(db, req.target) if n["node_id"] not in {m["node_id"] for m in nodes}]
    return {"pool": pool, "nodes": [n["node_id"] for n in nodes], "not_declared": skipped, "statements": changed,
            "pending_signature": changed}


@_hs_err
def _hs_pool_adopt_plan(db, req) -> tuple[dict, dict]:
    """(node, the entry: the pool's current slots, modules and home limit, with `adopt: true`). The node's root job
    adopts a local pool only with that flag and an equal slot count."""
    from . import hostsessions
    pool = _hs_pool_name(req)
    n = _node(db, req.target)
    hostsessions.check_declare(db, n)
    p = hostsessions.node_pool(n, pool)
    if p is None:
        raise core.ApiError(404, "unknown_pool", f"{n['hostname']} reports no pool {pool}")
    dec = hostsessions.declared(db, n["node_id"]) or {}
    if (p.get("origin") or "local") != "local":
        raise core.ApiError(409, "pool_not_local", f"pool {pool} on {n['hostname']} is declared already "
                                                   "(oarbank host-session pool set to change it)")
    if (dec.get(pool) or {}).get("adopt"):
        raise core.ApiError(409, "pool_not_local", f"pool {pool} on {n['hostname']} is adopted already; the node applies "
                                                   "that once the owner signs its statement (oarbank node sign "
                                                   f"{n['hostname']})")
    if pool not in dec and len(dec) >= hostsessions.MAX_POOLS:
        raise core.ApiError(409, "too_many_pools", f"{n['hostname']} already has {len(dec)} declared pools; at most "
                                                   f"{hostsessions.MAX_POOLS}")
    slots, modules, home = p.get("slots"), p.get("modules") or None, p.get("home_max_gb")
    try:
        entry = hostsessions.check_pool_entry(pool, slots, modules, home, adopt=True)
    except hostsessions.HostSessionError as e:
        what = {"bad_pool_name": f"its name {pool!r}", "bad_slots": f"its {slots!r} slots",
                "bad_modules": f"its modules {modules!r}", "bad_home_max_gb": f"its home limit {home!r} GB"}.get(e.code)
        raise core.ApiError(409, e.code, f"pool {pool} on {n['hostname']} cannot be adopted as the node reports it: "
                                         f"{what or 'its entry'} is outside what a declared pool may have ({e.detail}); "
                                         "change it on the node first (sudo oarbank-node host-session-pool create)")
    return n, entry


def _hs_pool_adopt_impact(db, req):
    n, entry = _hs_pool_adopt_plan(db, req)
    return {"node": f"{n['hostname']} ({n['node_id']})", "pool": _hs_pool_name(req), "slots": entry["slots"],
            "modules": entry["modules"] or "any assigned module", "home_max_gb": entry["home_max_gb"],
            "means": "The pool an administrator made on the node becomes declared with its current size, marked "
                     "adopt in the node statement: root takes over its accounts as they are (only at that exact size) "
                     "and from then on it changes only from the coordinator. A later remove deletes those accounts and "
                     "their homes. Applying restarts the node's host-session helper: every host session running on "
                     "that node ends and its attempt is requeued.",
            "then": _hs_then([n])}


@handler("hostsessions.pool_adopt", target_type="node", impact=_hs_pool_adopt_impact, snapshot=_hs_pool_snap)
def _hs_pool_adopt(db, req):
    """Declare a pool the node made locally with its current slots, modules and home limit."""
    from . import hostsessions, statements
    n, entry = _hs_pool_adopt_plan(db, req)
    pool = _hs_pool_name(req)
    hostsessions.set_declared(db, n["node_id"], pool, entry)
    changed = statements.refresh(db, [n["node_id"]])
    db.event("host_session_pool_adopted", actor=req.actor, node_id=n["node_id"], reason=f"pool {pool}, "
             f"{entry['slots']} slots")
    return {"node": n["node_id"], "pool": pool, **entry, "statements": changed, "pending_signature": changed}


@handler("hostsessions.release_quarantine", target_type="node", snapshot=_hs_pool_snap)
@_hs_err
def _hs_release(db, req):
    """Ask root on the node to clean a pool's quarantined slots once (host_session_release: that pool's number rises)."""
    from . import hostsessions, statements
    pool = _hs_pool_name(req)
    n = _node(db, req.target)
    hostsessions.check_declare(db, n)
    if hostsessions.node_pool(n, pool) is None and pool not in (hostsessions.declared(db, n["node_id"]) or {}):
        raise core.ApiError(404, "unknown_pool", f"{n['hostname']} has no pool {pool}")
    k = hostsessions.bump_release(db, n["node_id"], pool)
    changed = statements.refresh(db, [n["node_id"]])
    db.event("host_session_release_requested", actor=req.actor, node_id=n["node_id"], reason=f"pool {pool}, release {k}")
    return {"node": n["node_id"], "pool": pool, "release": k, "quarantined": (hostsessions.node_pool(n, pool) or {})
            .get("quarantined", 0), "statements": changed, "pending_signature": changed}


# ------------------------------------------------------------------ inbound listeners (docs/design/inbound-listeners.md)

def _listener_req(db, req) -> tuple[dict, str, dict]:
    """(the target node, the listener key `<module>/<listener>`, the entry's fields)."""
    node = _node(db, req.target)
    p = dict(req.params or {})
    key = p.pop("key", None)
    if not isinstance(key, str) or not key:
        raise core.ApiError(400, "missing_key", "params.key: the listener as <module>/<listener>")
    return node, key.strip(), p


def _listener_err(fn):
    def run(*a, **kw):
        from . import listeners
        try:
            return fn(*a, **kw)
        except listeners.ListenerError as e:
            raise core.ApiError(e.status, e.code, e.detail)
    return run


def _listener_snap(db, req):
    from . import listeners
    n = db.one("SELECT node_id, listeners_disabled FROM nodes WHERE node_id=? OR hostname=?", (req.target, req.target))
    key = (req.params or {}).get("key")
    return {"fleet_disabled": bool(db.get_state(listeners.FLEET_DISABLED, False)),
            **({"node_disabled": bool(n["listeners_disabled"]),
                "entry": listeners.node_config(db, n["node_id"]).get(key) if key else None} if n else {})}


@_listener_err
def _configure_impact(db, r):
    from . import listeners
    node, key, p = _listener_req(db, r)
    entry, lst, ver = listeners.check_entry(db, node, key, p)
    res = listeners.resolve(entry, lst)
    limits = {k: getattr(lst, k) for k in listeners.LIMIT_KEYS}
    eff = {k: res["limits"].get(k, v) for k, v in limits.items()}
    lim = (f"at most {eff['max_conns']:g} connections, {eff['max_conns_per_ip']:g} per address, "
           f"{eff['new_conns_per_ip_per_s']:g} new a second per address, idle {eff['idle_timeout_s']:g} s"
           + (f", {eff['max_bytes_per_s']:g} bytes a second" if eff.get("max_bytes_per_s") else ""))
    lowered = ", ".join(f"{k} {res['limits'][k]:g} (module {limits[k]:g})" if limits[k] is not None
                        else f"{k} {res['limits'][k]:g} (module: none)" for k in res["limits"])
    approved = listeners.granted(db, node["node_id"], key)
    then = ("the node gets a new statement with this entry"
            + (f"; sign the node statement (oarbank node sign {node['hostname']}) before the node applies it" if _signing() else "")
            if approved else f"kept, but not in the node statement until the sandbox grants of {key.split('/')[0]} {ver} are "
                             f"approved (oarbank module approve {key.split('/')[0]}@{ver})")
    return {"node": f"{node['hostname']} ({node['node_id']})", "module": f"{key.split('/')[0]} {ver}", "listener": key,
            "external_port": res["external_port"] or "the internal port", "fallback": res["fallback"],
            "mapping": res["mapping"], "ipv6": res["ipv6"], "bind": res["bind"], "internal_port": res["internal_port"],
            "limits": lim, "limits_lowered": lowered or None, "allow": res["allow"] or "everyone",
            "replaces": listeners.describe_entry(key, listeners.resolve(listeners.node_config(db, node["node_id"])[key], lst))
            if key in listeners.node_config(db, node["node_id"]) else None,
            "then": then}


@handler("listeners.configure", target_type="node", impact=_configure_impact, snapshot=_listener_snap)
@_listener_err
def _listeners_configure(db, req):
    """Assign a module's inbound listener to a node, or change its entry (fields given as null return to their default;
    `limits` and `allow` replace what was set). The node's statement is rebuilt; in signing mode the owner signs it before
    the node applies it."""
    from . import listeners, statements
    node, key, p = _listener_req(db, req)
    entry, lst, ver = listeners.check_entry(db, node, key, p)
    listeners.set_entry(db, node["node_id"], key, entry)
    changed = statements.refresh(db, [node["node_id"]])
    res = listeners.resolve(entry, lst)
    db.event("listener_configured", actor=req.actor, node_id=node["node_id"], module=key.split("/")[0],
             reason=listeners.describe_entry(key, res)[:300])
    return {"node": node["node_id"], "key": key, "entry": res, "statements": changed,
            "in_statement": listeners.granted(db, node["node_id"], key)}


@handler("listeners.remove", target_type="node", snapshot=_listener_snap)
def _listeners_remove(db, req):
    """Remove a listener's entry from a node: the new statement no longer lists it, and the agent closes the listener
    and removes its router mapping once it applies it (a key that is not configured: nothing to do)."""
    from . import listeners, statements
    node, key, _ = _listener_req(db, req)
    if key not in listeners.node_config(db, node["node_id"]):
        return {"node": node["node_id"], "key": key, "removed": False, "statements": []}
    listeners.set_entry(db, node["node_id"], key, None)
    changed = statements.refresh(db, [node["node_id"]])
    db.event("listener_removed", actor=req.actor, node_id=node["node_id"], module=key.split("/")[0], reason=key)
    return {"node": node["node_id"], "key": key, "removed": True, "statements": changed}


def _kill_switch(on: bool):
    def apply(db, req):
        from . import listeners
        if req.target in (None, "", "fleet", "all"):
            db.set_state(listeners.FLEET_DISABLED, on)
            db.event("listeners_disabled" if on else "listeners_resumed", actor=req.actor, reason=f"fleet: {req.reason or ''}".strip())
            return {"scope": "fleet", "listeners_disabled": on}
        nid = _nid(db, req)
        db.x("UPDATE nodes SET listeners_disabled=? WHERE node_id=?", (1 if on else 0, nid))
        db.event("listeners_disabled" if on else "listeners_resumed", actor=req.actor, node_id=nid, reason=req.reason)
        return {"scope": "node", "node": nid, "listeners_disabled": on,
                "fleet_disabled": bool(db.get_state(listeners.FLEET_DISABLED, False))}
    return apply


HANDLERS["listeners.disable"] = Handler(target_type="node", apply=_kill_switch(True), snapshot=_listener_snap)


def _open_network_snap(db, req):
    from . import opennet
    n = db.one("SELECT node_id, open_network_disabled FROM nodes WHERE node_id=? OR hostname=?", (req.target, req.target))
    return {"fleet_disabled": bool(db.get_state(opennet.FLEET_DISABLED, False)),
            **({"node_disabled": bool(n["open_network_disabled"])} if n else {})}


def _open_network_switch(on: bool):
    """network.disable_open / network.resume_open (D70): the kill switch for a node, or the fleet (`fleet`, `all`)."""
    def apply(db, req):
        from . import opennet
        kind = "open_network_disabled" if on else "open_network_resumed"
        if req.target in (None, "", "fleet", "all"):
            db.set_state(opennet.FLEET_DISABLED, on)
            db.event(kind, actor=req.actor, reason=f"fleet: {req.reason or ''}".strip())
            return {"scope": "fleet", "open_network_disabled": on}
        nid = _nid(db, req)
        db.x("UPDATE nodes SET open_network_disabled=? WHERE node_id=?", (1 if on else 0, nid))
        db.event(kind, actor=req.actor, node_id=nid, reason=req.reason)
        return {"scope": "node", "node": nid, "open_network_disabled": on,
                "fleet_disabled": bool(db.get_state(opennet.FLEET_DISABLED, False))}
    return apply


HANDLERS["network.disable_open"] = Handler(target_type="node", apply=_open_network_switch(True), snapshot=_open_network_snap)
HANDLERS["network.resume_open"] = Handler(target_type="node", apply=_open_network_switch(False), snapshot=_open_network_snap)
HANDLERS["listeners.resume"] = Handler(target_type="node", apply=_kill_switch(False), snapshot=_listener_snap)


@handler("listeners.probe", target_type="node", snapshot=_node_snap)
@_listener_err
def _listeners_probe(db, req):
    """Check a listener from outside now (Check now): a dial-back probe by a fleet node on another network, at the
    external address the node's router reported; at most one a minute per listener."""
    from . import listeners
    node, key, _ = _listener_req(db, req)
    return listeners.schedule(db, node["node_id"], key)


def _origins_impact(db, r):
    from oarbank_sdk import origins as O
    from . import blobstore
    hosts = [h.strip().lower() for h in r.params.get("hosts") or [] if h.strip()]
    bad = [h for h in hosts if not re.fullmatch(r"(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)+(:[0-9]{1,5})?", h)]
    if bad:
        return {"refused": f"not host patterns: {bad}"}
    refused = sorted({d["dataset_id"] for d in db.q("SELECT dataset_id, files_json FROM datasets")
                      for f in json.loads(d["files_json"] or "[]") for o in f.get("origins") or [] if not O.allowed(o, hosts)})
    return {"before": blobstore.origin_policy(db), "after": hosts, "datasets_losing_origins": refused[:50],
            "then": "agents get only the admitted origins of each dataset; files left without one come from the coordinator"}


@handler("settings.origins.update", target_type="setting", impact=_origins_impact,
         snapshot=lambda db, r: {"dataset_origins": settings.fleet_value(db, "dataset_origins")}, versions=lambda db, r: ["setting:dataset_origins"])
def _origins(db, req):
    """The origin host policy (docs/design/datasets-media-checkpoints.md): host patterns dataset origins must match
    (`example.org`, `*.example.org`, with an optional `:port`); none admits every public https host. It applies when a
    dataset is registered and whenever its files are served or fetched, so tightening it takes effect at once."""
    from . import blobstore
    imp = _origins_impact(db, req)
    if imp.get("refused"):
        raise core.ApiError(400, "bad_origin_policy", imp["refused"])
    settings.write_fleet(db, blobstore.ORIGIN_SETTING, imp["after"], req.actor)
    db.event("settings_changed", actor=req.actor, reason=f"dataset_origins: {', '.join(imp['after']) or 'any host'}")
    return {"hosts": imp["after"]}


# ------------------------------------------------------------------ access (accounts, tokens, sign-in links)

def _access(fn):
    def run(db, req):
        from . import access
        try:
            return fn(db, req, access)
        except access.AccessError as e:
            raise core.ApiError(e.status, e.code, e.detail)
    return run


def _self_or_admin(req, name: str):
    if name != req.actor and req.role not in (None, "admin"):
        raise core.ApiError(403, "forbidden_role", f"only an admin acts on another account ({name})")


@handler("access.accounts.create", target_type="account",
         impact=lambda db, r: {"account": r.target, "role": r.params.get("role") or "admin",
                               "password": "set" if r.params.get("password") else "none (sign in with a link or a passkey)",
                               "then": "the TOTP seed is shown once: add it to an authenticator app"})
def _acct_create(db, req):
    def fn(db, req, A):
        out = A.create_account(db, req.target or req.params.get("name") or "", req.params.get("role") or "admin",
                               req.params.get("password") or None, req.actor)
        db.event("account_created", actor=req.actor, reason=f"{out['account']} ({out['role']})")
        return out
    return _access(fn)(db, req)


@handler("access.accounts.update", target_type="account",
         impact=lambda db, r: {"account": r.target, **{k: v for k, v in r.params.items() if k in ("role", "disabled")}})
def _acct_update(db, req):
    def fn(db, req, A):
        if not A.account(db, req.target or ""):
            raise A.AccessError("no_account", req.target or "", 404)
        if "role" in req.params:
            if req.params["role"] not in A.ROLES:
                raise A.AccessError("bad_role", f"one of {', '.join(A.ROLES)}", 400)
            if req.params["role"] != "admin" and A.account(db, req.target)["role"] == "admin" and db.one(
                    "SELECT COUNT(*) n FROM accounts WHERE role='admin' AND disabled=0 AND name!=?", (req.target,))["n"] == 0:
                raise A.AccessError("last_admin", "keep at least one enabled admin account", 409)
            db.x("UPDATE accounts SET role=? WHERE name=?", (req.params["role"], req.target))
        if "disabled" in req.params:
            A.set_disabled(db, req.target, bool(req.params["disabled"]))
        db.event("account_updated", actor=req.actor, reason=f"{req.target}: {sorted(req.params)}")
        return {"account": req.target, **{k: v for k, v in A.account(db, req.target).items() if k in ("role", "disabled")}}
    return _access(fn)(db, req)


@handler("access.accounts.reset_totp", target_type="account",
         impact=lambda db, r: {"account": r.target, "then": "its sessions end; the new seed is shown once"})
def _acct_totp(db, req):
    def fn(db, req, A):
        out = A.reset_totp(db, req.target or "")
        db.event("account_totp_reset", actor=req.actor, reason=req.target)
        return out
    return _access(fn)(db, req)


@handler("access.accounts.set_password", target_type="account")
def _acct_pw(db, req):
    def fn(db, req, A):
        name = req.target or req.actor
        _self_or_admin(req, name)
        A.set_password(db, name, req.params.get("password") or "")
        db.event("account_password_set", actor=req.actor, reason=name)
        return {"account": name, "password_set": True}
    return _access(fn)(db, req)


@handler("access.tokens.create", target_type="account",
         impact=lambda db, r: {"account": r.target or r.actor, "role": r.params.get("role") or "viewer",
                               "days": r.params.get("days") or 90, "label": r.params.get("label") or "",
                               "then": "the token is shown once"})
def _tok_create(db, req):
    def fn(db, req, A):
        name = req.target or req.actor
        _self_or_admin(req, name)
        out = A.new_token(db, name, req.params.get("label") or "", req.params.get("role") or "viewer",
                          float(req.params.get("days") or 90))
        db.event("token_created", actor=req.actor, reason=f"{out['token_id']} for {name} ({out['role']})")
        return out
    return _access(fn)(db, req)


@handler("access.tokens.revoke", target_type="token")
def _tok_revoke(db, req):
    def fn(db, req, A):
        row = db.one("SELECT account FROM access_tokens WHERE token_id=?", (req.target or "",))
        if not row:
            raise A.AccessError("no_token", req.target or "", 404)
        _self_or_admin(req, row["account"])
        A.revoke_token(db, req.target)
        db.event("token_revoked", actor=req.actor, reason=req.target)
        return {"revoked": req.target}
    return _access(fn)(db, req)


def _login_bases(db, req) -> list[str]:
    """The console addresses a sign-in link is printed for: the one asked for (`console`), else localhost and every
    address of `console_listen` (this machine's Tailscale addresses looked up here, outside the transaction)."""
    from . import config as C, consolelisten as L
    from .settings.store import fleet_value
    if req.params.get("console"):
        return [str(req.params["console"]).rstrip("/")]
    try:
        value = fleet_value(db, "console_listen")
        wants = L.normalize(value)
        hosts = L.link_hosts(wants, L.tailscale_ips() if L.TAILSCALE in wants or L.ALL in wants else None)
    except Exception:                                 # a bad stored value or no Tailscale CLI: localhost still works
        hosts = [L.LOOPBACK]
    bases = [f"http://{h}:{C.CONSOLE_PORT}" for h in hosts]
    try:
        name = L.magicdns_name(L.tailscale_status()) if fleet_value(db, "console_https") == L.HTTPS_TAILSCALE else None
    except Exception:
        name = None
    return bases[:1] + ([L.https_origin(name, L.CONSOLE_HTTPS_PORT)] if name else []) + bases[1:]


@handler("access.login_link", target_type="account", prepare=_login_bases)
def _login_link(db, req):
    def fn(db, req, A):
        name = req.target or req.params.get("account") or _default_account(db)
        if not name:
            raise A.AccessError("no_account", "create one first: oarbank account create <name>", 404)
        t = A.new_login_link(db, name)
        from . import config as C
        bases = req.prepared or [f"http://127.0.0.1:{C.CONSOLE_PORT}"]
        db.event("login_link_issued", actor=req.actor, reason=name)
        urls = [f"{b}/login/link?t={t}" for b in bases]
        return {"account": name, "url": urls[0], "urls": urls, "expires_in_s": A.LINK_TTL_S}
    return _access(fn)(db, req)


def _default_account(db) -> str | None:
    r = db.one("SELECT name FROM accounts WHERE role='admin' AND disabled=0 ORDER BY created_at LIMIT 1")
    return r["name"] if r else None


def _join_urls(db) -> list[str]:
    from . import config as C
    urls = [u for u in [db.get_state("coordinator_url")] + list(db.get_state("join_urls") or []) if u]
    return list(dict.fromkeys(u.rstrip("/") for u in urls)) or [f"https://{C.AGENT_BIND}:{C.AGENT_PORT}"]


def _join_params(r) -> dict:
    p = r.params
    uses = int(p.get("uses") or 1)
    approve = p.get("approve")
    return {"label": (p.get("label") or "").strip(), "ttl_s": float(p.get("ttl_s") or joincodes_default_ttl()),
            "uses": uses, "approve": (uses == 1) if approve in (None, "") else _truthy(approve),
            "system": _truthy(p.get("system")), "containers": _truthy(p.get("containers"))}


def _truthy(v) -> bool:
    return v is True or str(v).lower() in ("1", "true", "yes", "on")


def joincodes_default_ttl() -> float:
    from . import joincodes
    return joincodes.DEFAULT_TTL_S


def _join_impact(db, r):
    p = _join_params(r)
    then = ("a machine that joins with this code is approved at once" if p["approve"]
            else "machines that join with this code wait for your approval on the Fleet page")
    return {"urls": _join_urls(db), "expires_in_s": p["ttl_s"], "label": p["label"], "uses": p["uses"],
            "then": then + (" (single use)" if p["uses"] == 1 else f" (up to {p['uses']} machines)")}


@handler("nodes.join_code", target_type="node", impact=_join_impact)
def _join_code(db, req):
    from pathlib import Path
    from . import identity, joincodes, tlsca
    p = _join_params(req)
    try:
        t = tlsca.pins(Path(db.path).parent)
        pins = [x for x in (t.get("ca_spki_sha256"), t.get("ca_next_spki_sha256")) if x]
        out = joincodes.create(db, urls=_join_urls(db), pins=pins, cik=identity.key(Path(db.path).parent).public_b64, actor=req.actor, **p)
    except (joincodes.JoinError, FileNotFoundError) as e:
        raise core.ApiError(409 if isinstance(e, FileNotFoundError) else 400, "join_code", str(e))
    db.event("join_code_created", actor=req.actor, reason=out["label"] or "", join_code_id=out["id"], uses=out["uses"])
    return {**out, "command": "oarbank-node join"}


@handler("nodes.revoke_join_code", target_type="join_code",
         snapshot=lambda db, r: db.one("SELECT code_id, revoked_at, uses, max_uses FROM join_codes WHERE code_id=?", (r.target,)))
def _revoke_join_code(db, req):
    from . import joincodes
    try:
        out = joincodes.revoke(db, req.target or "", req.actor)
    except joincodes.JoinError as e:
        raise core.ApiError(404, "not_found", str(e))
    db.event("join_code_revoked", actor=req.actor, join_code_id=req.target)
    return out


def _user_code_enrollment(db, r):
    code = core.normalize_user_code(r.params.get("user_code") or r.target)
    return db.one("SELECT enrollment_id, hostname, peer_ip, status, user_code FROM enrollments WHERE user_code=? AND "
                  "status='pending' ORDER BY created_at DESC", (code,)) if code else None


@handler("nodes.admit_code", target_type="enrollment",
         impact=lambda db, r: _admit_impact(db, r, _user_code_enrollment(db, r)), tier=_admit_tier, name=_admit_name)
def _admit_code(db, req):
    adm = _admission_params(req)
    return _admission(lambda: core.admit_by_user_code(db, req.params.get("user_code") or req.target or "", req.actor, adm))


@handler("modules.cli_token", target_type="module", target=_module_name)
def _cli_token(db, req):
    """A one-hour token for `oarbank cli <module>`: the caller's role (at most operator), only that module's own
    operations and reads."""
    def fn(db, req, A):
        name = req.target or ""
        if not modstore_channel_current(db, name):
            raise A.AccessError("not_found", f"{name} has no current version", 404)
        account = req.actor if A.account(db, req.actor) else _default_account(db)
        if not account:
            raise A.AccessError("no_account", "create an account first: oarbank account create <name>", 404)
        role = "operator" if (req.role or "admin") in ("admin", "operator") else "viewer"
        out = A.new_token(db, account, f"cli {name}", role, 1 / 24, scope=f"module:{name}")
        db.event("token_created", actor=req.actor, reason=f"{out['token_id']} cli {name}")
        return out
    return _access(fn)(db, req)


def modstore_channel_current(db, name):
    from . import modstore
    return modstore.channel(db, name)["current"]


@handler("access.passkeys.remove", target_type="passkey")
def _pk_remove(db, req):
    def fn(db, req, A):
        row = db.one("SELECT account FROM passkeys WHERE credential_id=?", (req.target or "",))
        if not row:
            raise A.AccessError("no_passkey", req.target or "", 404)
        _self_or_admin(req, row["account"])
        db.x("DELETE FROM passkeys WHERE credential_id=?", (req.target,))
        db.event("passkey_removed", actor=req.actor, reason=f"{row['account']}: {req.target[:12]}")
        return {"removed": req.target}
    return _access(fn)(db, req)


# ------------------------------------------------------------------ module secrets (write-only)

SECRET_OP = "secrets.set"
SECRET_OPS = (SECRET_OP, "settings.secrets.set")      # the operations that take a value beside params


def _secret_scope(db, req) -> tuple[str, str, str]:
    """(module, secret name, scope) from target (the module) and params {name, node? | group?}; nothing else. The scope
    is '' (the module), a node id or `group:<id>` (modsecrets.scope_ref)."""
    from . import modsecrets
    extra = set(req.params) - {"name", "node", "group"}
    if extra:
        raise OpError(400, "bad_params", f"{req.op} takes params name, node and group only (the value goes beside params, "
                      f"as `secret`), not {sorted(extra)}")
    name = req.params.get("name")
    if not req.target or not isinstance(name, str) or not name:
        raise OpError(400, "bad_params", f"{req.op}: target is the module, params.name the secret")
    try:
        return req.target, name, modsecrets.scope_ref(db, req.params.get("node"), req.params.get("group"))
    except modsecrets.SecretError as e:
        raise OpError(e.status, e.code, e.detail)


def _secret_snap(db, req):
    from . import modsecrets
    module, name, node = _secret_scope(db, req)
    return {"secret": name, "scope": node or "module", **modsecrets.state(db, module, name, node)}


def _secret_scope_fields(db, scope: str) -> dict:
    from . import modsecrets
    if scope.startswith(modsecrets.GROUP_PREFIX):
        return {"node": None, "group": scope[len(modsecrets.GROUP_PREFIX):], "scope": modsecrets.scope_text(db, scope)}
    return {"node": scope or None, "group": None, "scope": modsecrets.scope_text(db, scope)}


@handler(SECRET_OP, target_type="module", target=_module_name, snapshot=_secret_snap)
def _secret_set(db, req):
    from . import modsecrets
    module, name, node = _secret_scope(db, req)
    if req.secret is None:
        raise OpError(400, "secret_required", "send the value as `secret`, beside params (never inside params)")
    try:
        out = modsecrets.put(db, module, name, node, req.secret, req.actor)
    except modsecrets.SecretError as e:
        raise OpError(e.status, e.code, e.detail)
    f = _secret_scope_fields(db, node)
    db.event("secret_set", actor=req.actor, node_id=f["node"], reason=f"{module}/{name} for {f['scope']} {out['fingerprint']}",
             module=module)
    return {"module": module, "name": name, **f, **out}


@handler("secrets.clear", target_type="module", target=_module_name, snapshot=_secret_snap)
def _secret_clear(db, req):
    from . import modsecrets
    module, name, node = _secret_scope(db, req)
    try:
        out = modsecrets.clear(db, module, name, node)
    except modsecrets.SecretError as e:
        raise OpError(e.status, e.code, e.detail)
    f = _secret_scope_fields(db, node)
    db.event("secret_cleared", actor=req.actor, node_id=f["node"], reason=f"{module}/{name} for {f['scope']}", module=module)
    return {"module": module, "name": name, **f, **out}


@handler("audit.verify", target_type="audit")
def _verify(db, req):
    out = audit.verify(db)
    if req.params.get("digests") is not None:          # an off-host copy to check this host's chain against
        ext = audit.verify_against(db, req.params["digests"])
        out = {**out, "off_host": ext, "ok": out["ok"] and ext["ok"]}
    return out


# ------------------------------------------------------------------ module operations (D23)



def apply_effects(db: DB, module: str, decl, effs: list[dict], actor: str = "system") -> list[dict]:
    """Apply a module operation's effects on the single writer (inside the caller's transaction); only the
    kinds the operation declares, only on what the module owns (oarbankd.effects)."""
    try:
        return effects.apply(db, module, set(decl.effects), effs, actor=actor)
    except effects.EffectError as e:
        raise OpError(e.status, e.code, e.detail)


def module_handler(module: str, decl) -> Handler:
    from . import modcalls
    from .modulehost import ModuleError, ModuleUnavailable
    info = modcalls.info(module)

    def validate(req):
        if not decl.params_schema:
            return
        import jsonschema
        schema = json.loads((info.path / decl.params_schema).read_text(encoding="utf-8"))
        try:
            jsonschema.validate(req.params, schema)
        except jsonschema.ValidationError as e:
            raise OpError(422, "invalid_params", f"{'/'.join(str(x) for x in e.absolute_path)}: {e.message}")

    def call(db, verb, params):
        try:
            return modcalls.host(db).call(module, verb, params)
        except ModuleUnavailable as e:
            raise OpError(503, "module_unavailable", str(e)[:300], headers={"Retry-After": str(max(1, int(e.retry_after)))})
        except ModuleError as e:
            raise OpError(502, "module_error", f"{e.code}: {e.message}"[:300])

    def impact(db, req):
        validate(req)
        if not decl.preview:
            return {"effects": list(decl.effects)}
        plan = call(db, "op.plan", {"verb": decl.verb, "target": req.target, "params": req.params, "actor": req.actor})
        return {"module_plan": plan, "effects": list(decl.effects)}

    def prepare(db, req):
        validate(req)
        plan = (req.plan_impact or {}).get("module_plan")
        res = call(db, "op.apply", {"verb": decl.verb, "target": req.target, "params": req.params, "actor": req.actor,
                                     **({"plan": plan} if plan else {})})
        if res.get("response") == "errors":
            raise OpError(422, "module_rejected", "; ".join(f"{e.get('path', '')} {e.get('message', '')}".strip()
                                                             for e in res.get("errors") or [])[:300],
                          extra={"errors": res.get("errors") or []})
        for e in res.get("effects") or []:                   # refuse undeclared effects before any write
            if e.get("kind") not in set(decl.effects):
                raise OpError(502, "undeclared_effect", f"{module} asked for {e.get('kind')!r}")
        return res

    def apply(db, req):
        res = req.prepared or {}
        if not req.target and (res.get("result") or {}).get("campaign_id"):
            req.target = res["result"]["campaign_id"]          # a creation is audited against what it created
        return {"response": res.get("response", "toast"), "message": res.get("message", ""),
                "effects": apply_effects(db, module, decl, res.get("effects") or [], actor=req.actor),
                "result": res.get("result") or {}}

    return Handler(target_type="module", apply=apply, prepare=prepare, impact=impact,
                   snapshot=lambda db, r: {"settings": effects.module_settings(db, module)})


def register_module(module: str) -> list[str]:
    """Register a catalogued module's operations (registry + handlers). Returns the op ids."""
    from . import modcalls
    decls = modcalls.info(module).manifest.operations
    ops_ = registry.register_module_operations(module, decls)
    for op, d in zip(ops_, decls):
        HANDLERS[op.id] = module_handler(module, d)
    return [o.id for o in ops_]


def _register_catalogue():
    from . import modcalls
    for name in modcalls.CATALOG:
        register_module(name)


_register_catalogue()


from . import workloads_ops as _workloads_ops  # noqa: E402,F401  (registers the workloads.* handlers)
from . import sites_ops  # noqa: E402,F401  (the site operations register their handlers: docs/design/sites.md)
