"""oarbankd core (job-agnostic): enrollment, sessions, per-module certification, resource-fitting
dispatch, fencing, acceptance, reaper. Job specifics are delegated to modules, out of process (oarbankd.modcalls).

Every function takes the DB and returns plain dicts, so the HTTP layer stays thin and the
logic is unit-testable. Invariants (see docs/verification.md):
  * a result is canonical only if its attempt's generation and certification are current,
    its effective mode matches the job's expected mode, and the job is not already done;
  * lease expiry and user/limit/sleep releases never count as job failures;
  * offline is derived from missed heartbeats, never from Tailscale alone.
"""
import json
import secrets
from dataclasses import dataclass
import subprocess
from pathlib import Path

from oarbank_sdk import platform as pf

from . import config as C
from . import clock
from .db import DB, jl
from . import agentbuilds, checkpoints, coordmove, cotenancy, datasets, fleetupdates, folders, identity, modcalls, modstore, owner, placement, platforms, predicates, releases, sites, statements, tools, workloads
from .failures import AGENT_JOB_FAULTS, declared_failure, declared_retryable, failure_summary
from .modcalls import ModuleError, ModuleUnavailable
from ..common import sha256_hex


class ApiError(Exception):
    def __init__(self, status: int, code: str, detail: str = "", headers: dict | None = None):
        super().__init__(f"{code}: {detail}")
        self.status, self.code, self.detail, self.headers = status, code, detail, headers or {}


AWAIT_MODULE_TTL = 600.0     # lease held for a completion waiting on a module fault (> the agent's 300 s backoff cap)


NON_FAILURE_RELEASES = {"preempt_memory", "preempt_protection", "user_cancel", "limit_mem", "limit_cpu", "limit_schedule",
                        "transient", "agent_stop", "preempt_site", "preempt_rtc", "host_session_unavailable"}
TRANSIENT_MAX = 5            # a job's transient failures are free up to here, and for TRANSIENT_S after the first one's start
TRANSIENT_S = 3600.0
HOST_FAILURES = {"doctor", "mode_mismatch", "oom", "no_metrics"}   # failures that implicate the host first


def now():
    return clock.now()


# ---------------------------------------------------------------- tailscale identity
def tailscale_whois(ip: str) -> dict | None:
    """Stable node id + login for a Tailscale peer address, via the local tailscaled."""
    if not ip or not (ip.startswith("100.") or ip.startswith("fd7a:")):
        return None
    cmd = [C.TAILSCALE] + (["--socket", C.TAILSCALE_SOCKET] if C.TAILSCALE_SOCKET else []) + \
          ["whois", "--json", ip]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        if out.returncode != 0:
            return None
        d = json.loads(out.stdout)
        node = d.get("Node") or {}
        prof = d.get("UserProfile") or {}
        return {"ts_node_id": node.get("StableID") or str(node.get("ID")),
                "ts_name": node.get("ComputedName") or node.get("Name"),
                "login": prof.get("LoginName"), "tags": node.get("Tags") or []}
    except Exception:
        return None


def tailscale_peers() -> list[dict]:
    """Discovery hint only: peers from `tailscale status --json` on an OS an agent runs on (spec/platforms.md)."""
    cmd = [C.TAILSCALE] + (["--socket", C.TAILSCALE_SOCKET] if C.TAILSCALE_SOCKET else []) + \
          ["status", "--json"]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        d = json.loads(out.stdout)
    except Exception:
        return []
    peers = list((d.get("Peer") or {}).values())
    me = (d.get("Self") or {}).get("UserID")
    if d.get("Self"):
        peers.append(d["Self"])
    res = []
    for p in peers:
        if (p.get("OS") or "").lower() not in ("macos", "linux", "windows"):
            continue
        # only the owner's own machines (or tagged dedicated nodes), not devices shared in by other users
        if me is not None and p.get("UserID") != me and not p.get("Tags"):
            continue
        res.append({"ts_node_id": p.get("ID"), "name": (p.get("DNSName") or "").split(".")[0],
                    "hostname": p.get("HostName"), "online": bool(p.get("Online")),
                    "last_seen": p.get("LastSeen"), "ips": p.get("TailscaleIPs") or [],
                    "relay": p.get("Relay"), "cur_addr": p.get("CurAddr")})
    return res


# ---------------------------------------------------------------- enrollment
USER_CODE_ALPHABET = "BCDFGHJKLMNPQRSTVWXZ"     # RFC 8628 section 6.1: no vowels, no look-alikes


def normalize_user_code(code: str | None) -> str | None:
    """A device code as `XXXX-XXXX`, or None when it is not one (8 letters of the RFC 8628 alphabet)."""
    s = "".join(ch for ch in (code or "").upper() if ch.isalnum())
    if len(s) != 8 or any(ch not in USER_CODE_ALPHABET for ch in s):
        return None
    return f"{s[:4]}-{s[4:]}"


def enroll(db: DB, hostname: str, facts: dict, peer_ip: str, csr: str, join: str | None = None,
           name: str | None = None, user_code: str | None = None) -> dict:
    """An enrollment request with the agent's CSR: approval issues a client certificate for the node's own key.

    `join` is a join code's `<id>.<secret>`: a single-use code (or one the owner set to approve automatically) approves
    at once; a multi-use code leaves the machine pending for the owner; a code the coordinator refuses ends the request
    (`join: refused`, `join_error`: unknown|expired|used|revoked), so the node reports why instead of waiting. `name` is
    the name the node asks for (a single-use code's label wins); `user_code` the device code it shows its person."""
    from cryptography import x509
    try:
        x509.load_pem_x509_csr(csr.encode())
    except ValueError:
        raise ApiError(400, "csr_required", "enrolling needs a PEM certificate request")
    name = (name or "").strip()[:63] or None
    user_code = normalize_user_code(user_code)
    who = tailscale_whois(peer_ip)
    ts_node_id = who["ts_node_id"] if who else None
    if ts_node_id and not join:
        existing = db.one("SELECT enrollment_id,status FROM enrollments WHERE ts_node_id=? "
                          "AND status='pending'", (ts_node_id,))
        if existing:
            return {"enrollment_id": existing["enrollment_id"], "status": "pending"}
    eid = "enr_" + secrets.token_hex(6)
    db.x("INSERT INTO enrollments(enrollment_id,hostname,facts_json,peer_ip,ts_node_id,status,created_at,csr_pem,"
         "requested_name,user_code) VALUES(?,?,?,?,?,'pending',?,?,?,?)",
         (eid, hostname, json.dumps(facts), peer_ip, ts_node_id, now(), csr, name, user_code))
    db.event("enroll_requested", actor=hostname, reason=peer_ip, enrollment_id=eid, ts=who)
    if not join:
        return {"enrollment_id": eid, "status": "pending"}
    from . import joincodes
    jc, refused = joincodes.redeem(db, join)
    if jc is None:
        db.x("UPDATE enrollments SET status='rejected', decided_at=?, decided_by='join_code' WHERE enrollment_id=?",
             (now(), eid))
        db.event("join_code_refused", actor=hostname, reason=f"{refused} (from {peer_ip})", enrollment_id=eid,
                 join_code_id=join.partition(".")[0][:16])
        return {"enrollment_id": eid, "status": "rejected", "join": "refused", "join_error": refused}
    db.x("UPDATE enrollments SET join_code_id=? WHERE enrollment_id=?", (jc["code_id"], eid))
    if not jc["approve"]:
        db.event("join_code_pending", actor=hostname, reason=peer_ip, enrollment_id=eid, join_code_id=jc["code_id"])
        return {"enrollment_id": eid, "status": "pending", "join": "pending_approval"}
    from . import nodeidentity
    ident = nodeidentity.of_enrollment(db, db.one("SELECT * FROM enrollments WHERE enrollment_id=?", (eid,)))
    if ident["ts_changed"] and jc["max_uses"] != 1:
        # a multi-use code admits machines, it does not move a node to another Tailscale device: the owner decides
        db.event("join_code_pending", actor=hostname, reason=f"re-enrolment of {ident['node_id']} from another Tailscale "
                 f"device ({peer_ip})", enrollment_id=eid, join_code_id=jc["code_id"])
        return {"enrollment_id": eid, "status": "pending", "join": "pending_approval"}
    label = jc["label"] if jc["max_uses"] == 1 else None
    approve_enrollment(db, eid, f"join:{jc['created_by']}", label=label)
    return {"enrollment_id": eid, "status": "approved", "join": "approved"}


def admit_by_user_code(db: DB, user_code: str, actor: str, admission: dict | None = None) -> dict:
    """Approve the pending enrollment whose node shows this device code (made within the last day)."""
    e = user_code_enrollment(db, user_code)
    return {"enrollment_id": e["enrollment_id"], **approve_enrollment(db, e["enrollment_id"], actor, admission=admission)}


def user_code_enrollment(r, user_code: str) -> dict:
    """The pending enrollment (made within the last day) whose node shows this device code, or ApiError."""
    code = normalize_user_code(user_code)
    if not code:
        raise ApiError(400, "bad_user_code", "a machine's code is 8 letters, like WDJB-MJHT")
    e = r.one("SELECT * FROM enrollments WHERE user_code=? AND status='pending' AND created_at>? "
              "ORDER BY created_at DESC", (code, now() - 86400))
    if not e:
        raise ApiError(404, "not_found", f"no machine is waiting with the code {code}")
    return e


def enroll_status(db: DB, eid: str) -> dict:
    with db.tx():
        e = db.one("SELECT * FROM enrollments WHERE enrollment_id=?", (eid,))
        if not e:
            raise ApiError(404, "not_found", eid)
        if e["status"] == "approved" and e["cert_json"]:
            cert = json.loads(e["cert_json"])
            db.x("UPDATE enrollments SET status='claimed', cert_json=NULL WHERE enrollment_id=?", (eid,))
            return {"status": "approved", "node_id": e["node_id"], "cert_pem": cert["cert_pem"], "ca_pem": cert["ca_pem"],
                    "cert_not_after": cert["not_after"]}
        return {"status": e["status"]}


def approve_enrollment(db: DB, eid: str, actor: str, label: str | None = None, admission: dict | None = None) -> dict:
    """Approve an enrollment: the node gets its client certificate. A request that proves a node's key (its CSR is
    signed by the key of the node's current or previous certificate), else one from the node's Tailscale device, keeps
    that node's id, settings and history, and re-pins it to the request's Tailscale device; a retired node is never kept
    this way, and the request makes a new node (nodeidentity.py). Its name
    is `label` (a join code's), else a label it already had, else the hostname it reported; a labelled node keeps its
    name when its agent reports another one (hello).

    `admission` (admission.parse) is what the node starts as: its state, module switches, settings, labels and groups,
    or the settings of the old node it replaces; a new node without them follows the fleet's onboarding policy. They
    are written in this transaction, before the enrollment is approved, so the agent never sees the node without
    them (admission.py)."""
    with db.tx():
        e = db.one("SELECT * FROM enrollments WHERE enrollment_id=?", (eid,))
        if not e or e["status"] != "pending":
            raise ApiError(409, "not_pending", eid)
        node_id, ident, adm = admit_node(db, e, actor, label, admission)
        from . import tlsca
        try:
            cert = tlsca.issue_client(Path(db.path).parent, e["csr_pem"], node_id)
        except tlsca.CAError as err:
            raise ApiError(400, "bad_csr", str(err))
        db.x("UPDATE nodes SET client_cert_fp=?, client_cert_prev_fp=NULL, client_cert_not_after=?, client_key_sha256=?,"
             " client_key_prev_sha256=NULL WHERE node_id=?",
             (cert["fingerprint"], cert["not_after"], cert["key_sha256"], node_id))
        db.x("UPDATE enrollments SET status='approved', node_id=?, decided_at=?, decided_by=?, cert_json=? WHERE enrollment_id=?",
             (node_id, now(), actor, json.dumps(cert), eid))
        db.event("enroll_approved", actor=actor, node_id=node_id, enrollment_id=eid,
                 reason=f"re-enrolment ({ident['via']})" if ident["node_id"] else
                 ("new node; looks like " + ", ".join(n["node_id"] for n in ident["lookalikes"])
                  + ("; the owner confirmed it is the same machine" if adm.get("carried_over") else ""))
                 if ident["lookalikes"] else None, **({"admission": adm} if adm else {}))
    releases.ensure(db, platforms.facts_platform(jl(e["facts_json"], {}))["platform"])
    return {"node_id": node_id, **({"admission": adm} if adm else {})}


def admit_node(db: DB, e: dict, actor: str, label: str | None = None, admission: dict | None = None) -> tuple:
    """The node an approval makes or keeps, with its admission options written (inside the caller's transaction; the
    approval, and its preview, which rolls back): (node_id, identity, what the options did)."""
    from . import admission as adm_mod, nodeidentity
    label = (label or "").strip() or e["requested_name"] or None
    facts = jl(e["facts_json"], {})
    # Re-enrolment of a known node (by its key, else its Tailscale device; never a retired node) keeps its node_id,
    # settings and history.
    ident = nodeidentity.of_enrollment(db, e)
    node_id = ident["node_id"] or "n_" + secrets.token_hex(4)
    if ident["node_id"]:
        db.x("UPDATE nodes SET lifecycle='enrolled', facts_json=?, hostname=COALESCE(?, label, ?), label=COALESCE(?, label),"
             " ts_ip=?, ts_node_id=COALESCE(?, ts_node_id), quarantine_reason=NULL, want_doctor=1 WHERE node_id=?",
             (json.dumps(facts), label, e["hostname"], label, e["peer_ip"], e["ts_node_id"], node_id))
        if ident["ts_changed"]:
            db.event("node_tailscale_repinned", actor=actor, node_id=node_id, enrollment_id=e["enrollment_id"],
                     reason=f"{ident['old_ts_node_id']} -> {e['ts_node_id']} (re-enrolment proved the node key)")
    else:
        # nothing of its settings is copied: it inherits the defaults, the fleet's and its groups' values (settings/),
        # unless the owner says it is the same machine as a node it looks like (admission.py)
        db.x("INSERT INTO nodes(node_id,ts_node_id,hostname,label,ts_ip,facts_json,lifecycle,desired_state,created_at)"
             " VALUES(?,?,?,?,?,?,'enrolled','active',?)",
             (node_id, e["ts_node_id"], label or e["hostname"], label, e["peer_ip"], json.dumps(facts), now()))
    db.x("UPDATE nodes SET platform=?, os=?, arch=?, os_version=? WHERE node_id=?", (*_platform_cols(facts), node_id))
    adm = adm_mod.apply(db, node_id, admission, ident, actor, e["enrollment_id"])
    from .settings import apply as settings_apply
    settings_apply.sync_nodes(db, [node_id])
    return node_id, ident, adm


def _platform_cols(facts: dict) -> tuple:
    fp = platforms.facts_platform(facts)
    return fp["platform"], fp["os"], fp["arch"], fp["os_version"]


def reject_enrollment(db: DB, eid: str, actor: str) -> dict:
    db.x("UPDATE enrollments SET status='rejected', decided_at=?, decided_by=? WHERE enrollment_id=? "
         "AND status='pending'", (now(), actor, eid))
    db.event("enroll_rejected", actor=actor, enrollment_id=eid)
    return {"ok": True}


def auth_cert(db: DB, der: bytes | None, peer_ip: str) -> dict:
    """mTLS (D29): the client certificate the TLS layer verified against the coordinator CA names the node, and its
    fingerprint is the node's current (or, while renewing, previous) certificate. Nothing secret is stored here."""
    from . import tlsca
    if not der:
        raise ApiError(401, "client_certificate_required", "this listener needs the node's client certificate")
    nid, fp = tlsca.node_of(der), tlsca.fingerprint(der)
    node = db.one("SELECT * FROM nodes WHERE node_id=? AND (client_cert_fp=? OR client_cert_prev_fp=?)", (nid, fp, fp)) \
        if nid else None
    if not node and nid and db.one("SELECT 1 FROM nodes WHERE node_id=? AND lifecycle='retired'", (nid,)):
        # retiring cleared the node's certificate: its agent learns it was retired (it stops and deletes what its modules
        # left) instead of asking to join again as a new machine
        raise ApiError(403, "node_retired", nid)
    if not node:
        raise ApiError(401, "unauthorized", "unknown or replaced client certificate")
    if fp == node["client_cert_fp"] and node["client_cert_prev_fp"]:     # the renewed certificate is in use: retire the old
        db.x("UPDATE nodes SET client_cert_prev_fp=NULL, client_key_prev_sha256=NULL WHERE node_id=?", (node["node_id"],))
    col = "client_key_sha256" if fp == node["client_cert_fp"] else "client_key_prev_sha256"
    if not node.get(col):
        # a certificate issued before the coordinator recorded keys: learn its key, so a re-enrolment can prove it
        db.x(f"UPDATE nodes SET {col}=? WHERE node_id=?", (tlsca.key_of_cert(der), node["node_id"]))
    return _node_checks(db, node, peer_ip)


def renew_cert(db: DB, node: dict, csr: str) -> dict:
    """A fresh client certificate for the node's (possibly new) key; the current one stays valid until the new one is
    first used."""
    from . import tlsca
    try:
        cert = tlsca.issue_client(Path(db.path).parent, csr, node["node_id"])
    except tlsca.CAError as e:
        raise ApiError(400, "bad_csr", str(e))
    db.x("UPDATE nodes SET client_cert_prev_fp=client_cert_fp, client_cert_fp=?, client_cert_not_after=?,"
         " client_key_prev_sha256=client_key_sha256, client_key_sha256=? WHERE node_id=?",
         (cert["fingerprint"], cert["not_after"], cert["key_sha256"], node["node_id"]))
    db.event("node_cert_renewed", node_id=node["node_id"], actor=node["hostname"], reason=cert["fingerprint"][:16])
    return {"cert_pem": cert["cert_pem"], "ca_pem": cert["ca_pem"], "cert_not_after": cert["not_after"]}


def _node_checks(db: DB, node: dict, peer_ip: str) -> dict:
    if node["lifecycle"] == "retired":
        raise ApiError(403, "node_retired", node["node_id"])
    if node["ts_node_id"] and peer_ip and peer_ip.startswith("100."):
        # A certificate presented from another Tailscale node: refuse (its key was copied off the node). The node's
        # own new address is re-pinned: a coordinator move installs the standby there.
        if peer_ip != node["ts_ip"]:
            who = tailscale_whois(peer_ip)
            if who and who["ts_node_id"] != node["ts_node_id"]:
                # `unauthorized` makes every agent version enroll again with a CSR for the same key, which proves the
                # node: the owner's approval then keeps its node_id and re-pins it to this device (nodeidentity.py)
                if not db.one("SELECT 1 FROM events WHERE kind='node_cert_other_device' AND node_id=? AND ts>?",
                              (node["node_id"], now() - 3600)):          # once an hour: a refused agent may retry
                    db.event("node_cert_other_device", node_id=node["node_id"], actor=node["hostname"],
                             reason=f"{node['ts_node_id']} -> {who['ts_node_id']} ({peer_ip})")
                raise ApiError(401, "unauthorized", "certificate/node mismatch: the certificate was presented from "
                               "another Tailscale device; a machine re-added to the tailnet enrolls again and keeps "
                               "its node once the owner approves")
            db.x("UPDATE nodes SET ts_ip=? WHERE node_id=?", (peer_ip, node["node_id"]))
            db.event("node_ip_repinned", node_id=node["node_id"],
                     reason=f"{node['ts_ip']} -> {peer_ip} (whois {'confirmed' if who else 'unavailable'})")
    return node


# ---------------------------------------------------------------- session
def _node_directives(db: DB, node: dict) -> dict:
    rid = releases.assigned(db, node)
    rel = db.one("SELECT release_id, sha256, statement, signature FROM releases WHERE release_id=?", (rid,)) if rid else None
    release = None
    if rel and node["release_id"] != rel["release_id"]:
        release = {"release_id": rel["release_id"], "url": f"/v1/releases/{rel['release_id']}.tar.gz",
                   "sha256": rel["sha256"]}
        if C.RELEASE_SIGNING:
            release.update(statement=rel["statement"], signature=rel["signature"])
    from .settings import apply as settings_apply
    from . import fleetupdates
    node_update = fleetupdates.directive(db, node)
    return {"now": now(), "desired_state": node["desired_state"], "lifecycle": node["lifecycle"],
            # the complete effective policy and caps, with the revision the agent reports back once it applied them
            **settings_apply.directive(db, node),
            "heartbeat_s": C.HEARTBEAT_S, "release": release,
            "release_pubkey": db.get_state("release_pubkey") if C.RELEASE_SIGNING else None,
            "prefetch": prefetch_for(db, node), "run_doctor": bool(node["want_doctor"]),
            "run_probe": bool(node.get("want_probe")), "send_processes": bool(node.get("want_processes")),
            # the whole package through the node's update runner (fleet updates); the agent-only self-update stands aside
            # while a node has one (docs/design/fleet-updates.md)
            "node_update": node_update, "agent_update": None if node_update else agentbuilds.directive(db, node),
            "coordinator": {"fleet_id": identity.fleet_id(db), "cik": identity.key(Path(db.path).parent).public_b64,
                            "epoch": identity.epoch(db)},
            "install_coordinator": jl(node.get("install_coordinator_json")),
            # the node's signed statement (folders and added tool paths), the tool paths chosen among what it found, and a
            # request to detect its host tools again (docs/design/host-tools.md)
            "statement": statements.directive(db, node["node_id"]),
            "tool_pins": tools.pins(db, node, modstore.enabled_names(db)),
            "detect_tools": bool(node.get("want_detect")),
            "renew_cert": bool(node.get("client_cert_fp") and (node.get("client_cert_not_after") or 0) - now() < _renew_within()),
            # harness runs and co-tenancy certificates (docs/design/gpu-cotenancy.md)
            **cotenancy.directives(db, node),
            # the node's site (shared internet line): its hold and lease terms, and the gateway salt (docs/design/sites.md)
            **sites.directives(db, node),
            **coordmove.directives(db), **owner.directives(db),
            # inbound listeners: the kill switch, dial-back probes, reachability, the observed address (listeners.py)
            **_listener_directives(db, node),
            # the open network kill switch (D70, opennet.py)
            **_open_network_directives(db, node),
            # what this node runs of the modules' workloads, with each seat's fence and lease (docs/design/workloads.md)
            "workloads": workloads.directives(db, node),
            # the modules the owner purged there (modcleanup.py)
            **_cleanup_directives(db, node)}


def _cleanup_directives(db: DB, node: dict) -> dict:
    from . import modcleanup
    return modcleanup.directives(db, node)


def _open_network_off(db: DB, node: dict) -> bool:
    """Open network is off on this node (D70): the owner's kill switch for it or the fleet, or its `open_network`
    setting (a managed policy may force it): open host sessions are not placed here (docs/design/host-sessions.md)."""
    from . import opennet
    from .settings.apply import flat_values
    return opennet.disabled(db, node) or flat_values(node).get("open_network") is False


def _open_network_directives(db: DB, node: dict) -> dict:
    from . import opennet
    return opennet.directives(db, node)


def _listener_directives(db: DB, node: dict) -> dict:
    from . import listeners
    return listeners.directives(db, node)


def _renew_within() -> float:
    from .tlsca import RENEW_WITHIN_S
    return RENEW_WITHIN_S


CLOCK_SKEW_S = 60.0          # a node clock further off than this is a node condition (CLOCK_SKEW)


def clock_offset(body: dict, t: float, prev: float | None) -> float | None:
    """The node's wall clock minus ours, from the `clock` it sent (protocol.md, "Clocks"); `prev` without one."""
    c = body.get("clock")
    return round(float(c) - t, 1) if isinstance(c, (int, float)) and not isinstance(c, bool) else prev


def hello(db: DB, node: dict, body: dict) -> dict:
    t = now()
    facts = dict(body.get("facts") or {})
    if isinstance(facts.get("host_session"), dict):
        from . import hostsessions
        facts["host_session"] = hostsessions.clean_facts(facts["host_session"])
    live = [int(a) for a in body.get("live_attempts") or []]
    if facts.get("platform"):
        releases.ensure(db, platforms.facts_platform(facts)["platform"])     # a platform the fleet has no release for yet
    with db.tx():
        if body.get("boot_id") and body.get("boot_id") != node.get("boot_id"):
            cotenancy.agent_restarted(db, node["node_id"])           # a harness run it held is gone with it
        db.x("UPDATE nodes SET agent_version=?, boot_id=?, facts_json=?, release_id=?, last_hello_at=?,"
             " last_heartbeat_at=?, ready_datasets_json=?, clock_offset_s=? WHERE node_id=?",
             (body.get("agent_version"), body.get("boot_id"), json.dumps(facts or jl(node["facts_json"], {})),
              body.get("release_id"), t, t, json.dumps(body.get("ready_datasets") or []),
              clock_offset(body, t, node.get("clock_offset_s")), node["node_id"]))
        if facts.get("platform"):
            cols = _platform_cols(facts)
            if node.get("platform") and cols[0] != node["platform"]:
                db.event("platform_changed", node_id=node["node_id"], reason=f"{node['platform']} -> {cols[0]}")
            db.x("UPDATE nodes SET platform=?, os=?, arch=?, os_version=? WHERE node_id=?", (*cols, node["node_id"]))
        # the name the node reports (a renamed machine, or OARBANK_NODE_NAME), unless its join code's label named it
        name = str(facts.get("hostname") or "").strip()[:63]
        if name and name != node["hostname"] and not node["label"]:
            db.x("UPDATE nodes SET hostname=? WHERE node_id=?", (name, node["node_id"]))
            db.event("node_renamed", node_id=node["node_id"], actor=name, reason=f"{node['hostname']} -> {name}")
        # Attempts the agent thinks are live but we don't: kill them.
        kill = []
        for aid in live:
            a = db.one("SELECT state,node_id FROM attempts WHERE attempt_id=?", (aid,))
            if not a or a["state"] != "live" or a["node_id"] != node["node_id"]:
                kill.append(aid)
            else:
                db.x("UPDATE attempts SET expires_at=? WHERE attempt_id=?", (t + C.LEASE_TTL, aid))
        # Attempts we think are live on this node but the agent doesn't know: it restarted.
        known = set(live)
        for a in db.q("SELECT attempt_id FROM attempts WHERE node_id=? AND state='live'", (node["node_id"],)):
            if a["attempt_id"] not in known:
                _end_attempt(db, a["attempt_id"], "released", "agent_restart", count_failure=False)
        node = db.one("SELECT * FROM nodes WHERE node_id=?", (node["node_id"],))
        agentbuilds.observe(db, node, body)
        fleetupdates.observe(db, node, body, heartbeat=False)
        _observe_identity(db, node, body)
        _observe_tools(db, node, body)
        wl_ack = workloads.observe(db, node, body)       # an adopted workload's report renews its lease below
        node = db.one("SELECT * FROM nodes WHERE node_id=?", (node["node_id"],))
        _lifecycle_step(db, node, facts)
        node = db.one("SELECT * FROM nodes WHERE node_id=?", (node["node_id"],))
    # the release in words: the id it runs, or why it runs none ("none yet (no module enabled)", "waiting for signature: r_…")
    rel = releases.node_release(db, node)
    db.event("hello", actor=node["hostname"], node_id=node["node_id"], reason=body.get("boot_id"),
             agent_version=body.get("agent_version"), release=rel["text"])
    run_pending_goldens(db, node["node_id"])
    d = _node_directives(db, node)
    d.update(node_id=node["node_id"], kill=kill)
    if wl_ack is not None:
        d["workload_reports_ack"] = wl_ack
    return d


def _observe_identity(db: DB, node: dict, body: dict):
    """Which coordinator key the agent pinned (shown beside oarbankd's own, for the owner to confirm once)."""
    mv = body.get("coordinator_move_state")
    if isinstance(mv, dict):
        db.x("UPDATE nodes SET coordinator_move_json=? WHERE node_id=?", (json.dumps(mv)[:4000], node["node_id"]))
    ic = body.get("coordinator_install")
    if isinstance(ic, dict) and ic.get("state") in ("installed", "failed"):
        db.x("UPDATE nodes SET install_coordinator_json=NULL WHERE node_id=?", (node["node_id"],))
        db.event(f"coordinator_install_{ic['state']}", node_id=node["node_id"], actor=node["hostname"],
                 reason=(ic.get("error") or "")[:300])
    fp = body.get("cik_pinned")
    if fp and fp != node.get("cik_pinned"):
        db.x("UPDATE nodes SET cik_pinned=? WHERE node_id=?", (fp, node["node_id"]))
        db.event("node_identity_pinned", node_id=node["node_id"], actor=node["hostname"], reason=fp[:16])


def _observe_tools(db: DB, node: dict, body: dict):
    """The host tools the agent detected (docs/design/host-tools.md): kept as the node's `tools_json`."""
    rep = body.get("tools")
    if not isinstance(rep, dict) or not isinstance(rep.get("tools"), dict):
        return
    keep = {"detected_at": rep.get("detected_at"), "native_arch": rep.get("native_arch"),
            "tools": {str(k)[:64]: [i for i in (v or [])[:64] if isinstance(i, dict)] for k, v in list(rep["tools"].items())[:64]}}
    text = json.dumps(keep)[:400_000]
    if text != node.get("tools_json"):
        db.x("UPDATE nodes SET tools_json=? WHERE node_id=?", (text, node["node_id"]))


def heartbeat(db: DB, node: dict, body: dict, peer_ip: str = "") -> dict:
    t = now()
    nid = node["node_id"]
    tel, cap = body.get("telemetry") or {}, body.get("capacity") or {}
    if isinstance(body.get("containers"), dict):         # the agent's container runtime (containers.py)
        cap = {**cap, "container_runtime": body["containers"]}
    with db.tx():
        was_offline = (node["last_heartbeat_at"] or 0) < t - C.OFFLINE_AFTER
        db.x("UPDATE nodes SET last_heartbeat_at=?, telemetry_json=?, capacity_json=?, ready_datasets_json=?, clock_offset_s=?"
             " WHERE node_id=?", (t, json.dumps(tel), json.dumps(cap),
                                  json.dumps(body.get("ready_datasets") or jl(node["ready_datasets_json"], [])),
                                  clock_offset(body, t, node.get("clock_offset_s")), nid))
        # an agent after 2.10.4 says which version it runs on every heartbeat, not only in its hello
        hv = body.get("agent_version")
        if isinstance(hv, str) and hv != node.get("agent_version") and fleetupdates.vkey(hv):
            db.x("UPDATE nodes SET agent_version=? WHERE node_id=?", (hv, nid))
            node = {**node, "agent_version": hv}
        last = db.one("SELECT MAX(ts) m FROM node_samples WHERE node_id=?", (nid,))
        if not last or not last["m"] or t - last["m"] >= C.SAMPLE_EVERY:
            busy = db.one("SELECT COUNT(*) n FROM attempts WHERE node_id=? AND state='live'", (nid,))["n"]
            db.x("INSERT OR REPLACE INTO node_samples VALUES(?,?,?,?,?)", (nid, t, json.dumps(tel), json.dumps(cap), busy))
            db.x("DELETE FROM node_samples WHERE node_id=? AND ts<?", (nid, t - 7 * 86400))
        for a in body.get("attempts") or []:
            row = db.one("SELECT * FROM attempts WHERE attempt_id=?", (int(a["attempt_id"]),))
            if not row or row["node_id"] != nid:
                continue
            if row["state"] != "live":
                if _still_unwanted(db, row):
                    _push(db, nid, "revoke", row["attempt_id"])      # said again until the node stops it: a reply can be lost
                continue
            progressed = (a.get("cpu_s", 0) > (row["cpu_s"] or 0) + 0.01 or
                          a.get("log_bytes", 0) > (row["log_bytes"] or 0) or a.get("phase") in ("staging", "paused", "checkpointing", "uploading")
                          or row["cpu_s"] is None)
            if a.get("phase") and a.get("phase") != row["phase"]:
                db.x("INSERT OR IGNORE INTO attempt_phases VALUES(?,?,?)", (row["attempt_id"], a["phase"], t))
            db.x("UPDATE attempts SET phase=?, cpu_s=?, log_bytes=?, rss_gb=?, expires_at=?, last_progress_at=?"
                 " WHERE attempt_id=?",
                 (a.get("phase"), a.get("cpu_s", 0), a.get("log_bytes", 0), a.get("rss_gb"),
                  # the node has it, quiet or not: a job in a container or a macOS guest shows no CPU time here, and one
                  # that hangs is its hard deadline's to end (stopped on the node, a failure of the job)
                  max(row["expires_at"], t + C.LEASE_TTL),
                  t if progressed else row["last_progress_at"], row["attempt_id"]))
        agentbuilds.observe(db, node, body)
        fleetupdates.observe(db, node, body, heartbeat=True)
        _observe_identity(db, node, body)
        if isinstance(body.get("processes"), list):
            db.x("UPDATE nodes SET processes_json=?, processes_at=?, want_processes=0 WHERE node_id=?",
                 (json.dumps(body["processes"][:200])[:400_000], t, nid))
        if body.get("doctor") is not None:
            db.x("UPDATE nodes SET doctor_json=?, doctor_at=?, want_doctor=0 WHERE node_id=?",
                 (json.dumps(body["doctor"]), t, nid))
        if isinstance(body.get("folders"), dict):           # the folders of the statement the agent applied (folders.py)
            db.x("UPDATE nodes SET folders_json=? WHERE node_id=?", (json.dumps(body["folders"])[:100_000], nid))
        _observe_tools(db, node, body)
        if "settings" in body:                              # the revision the agent applied, and keys it refused
            from .settings import apply as settings_apply
            settings_apply.observe(db, node, body.get("settings"))
        if isinstance(body.get("services"), list):          # the agent's service report (protocol.md, "Services")
            rep = {"services": [x for x in body["services"][:200] if isinstance(x, dict)],
                   "probes": [x for x in (body.get("probes") or [])[:200] if isinstance(x, dict)]}
            db.x("UPDATE nodes SET services_json=?, services_at=? WHERE node_id=?", (json.dumps(rep), t, nid))
        wl_ack = workloads.observe(db, node, body)       # workloads' state, seats given up, report events
        _observe_listeners(db, node, body, peer_ip)
        from . import modcleanup
        clean_ack = modcleanup.observe(db, node, body)   # what modules keep there, and what the node deleted
        node = db.one("SELECT * FROM nodes WHERE node_id=?", (nid,))
        _lifecycle_step(db, node, jl(node["facts_json"], {}))
        node = db.one("SELECT * FROM nodes WHERE node_id=?", (nid,))
        ack = _ingest_journal(db, nid, body.get("journal") or [])
        cotenancy.ingest(db, node, body.get("ab_runs"), tel)       # harness runs (docs/design/gpu-cotenancy.md)
        sites.observe(db, node, t)                                # its phases may hold its site (docs/design/sites.md)
        cancel, revoke = jl(node["pending_cancel_json"], []), jl(node["pending_revoke_json"], [])
        db.x("UPDATE nodes SET pending_cancel_json='[]', pending_revoke_json='[]' WHERE node_id=?", (nid,))
        recert = bool(node["want_recertify"])
        if recert:
            db.x("UPDATE nodes SET want_recertify=0 WHERE node_id=?", (nid,))
        if node.get("want_probe"):
            db.x("UPDATE nodes SET want_probe=0 WHERE node_id=?", (nid,))     # sent once, in this reply
        if node.get("want_detect"):
            db.x("UPDATE nodes SET want_detect=0 WHERE node_id=?", (nid,))    # sent once, in this reply
    if was_offline:
        db.event("node_online", node_id=nid, actor=node["hostname"])
    run_pending_goldens(db, nid)
    d = _node_directives(db, node)
    d.update(cancel=cancel, revoke=revoke, recertify=recert)
    from . import containers
    if containers.mode(node) == "on_demand":
        with db.tx():
            d["containers_wanted"] = containers.wanted(db, node, t)
    if ack is not None:
        d["journal_ack"] = ack
    if wl_ack is not None:
        d["workload_reports_ack"] = wl_ack
    if clean_ack is not None:
        d["module_cleanup_ack"] = clean_ack
    return d


def _observe_listeners(db: DB, node: dict, body: dict, peer_ip: str):
    """Inbound listeners (docs/design/inbound-listeners.md, "Protocol"): the agent's listeners, router mappings, network
    view, probe results and top talkers, and the node's public source address (listeners.ingest)."""
    from . import listeners
    listeners.ingest(db, node, body, peer_ip)


def _ingest_journal(db: DB, node_id: str, records: list) -> int | None:
    """Store the agent's protection decisions (idempotent on (node, seq)); returns the highest seq stored."""
    top = None
    for r in records[:500]:
        try:
            seq = int(r["seq"])
        except (KeyError, TypeError, ValueError):
            continue
        db.x("INSERT OR IGNORE INTO protection_decisions(node_id,seq,t,kind,reason,rule,record_json) VALUES(?,?,?,?,?,?,?)",
             (node_id, seq, r.get("t"), r.get("kind"), r.get("reason"), r.get("rule"), json.dumps(r)[:8000]))
        top = seq if top is None else max(top, seq)
    return top


# ---------------------------------------------------------------- lifecycle (per node x module)
def node_modules(node: dict) -> dict:
    return jl(node.get("modules_json"), {}) or {}


def _set_module_state(db: DB, node_id: str, module: str, **fields):
    row = db.one("SELECT modules_json FROM nodes WHERE node_id=?", (node_id,))
    ms = jl(row["modules_json"], {}) or {}
    cur = ms.get(module, {})
    cur.update(fields, at=now())
    ms[module] = cur
    db.x("UPDATE nodes SET modules_json=? WHERE node_id=?", (json.dumps(ms), node_id))
    return cur


def certified_modules(node: dict) -> list[str]:
    return [m for m, st in node_modules(node).items() if st.get("state") == "certified"]


def _lifecycle_step(db: DB, node: dict, facts: dict):
    """enrolled -> ready (current release installed); then per module: doctor ok -> certifying
    (golden jobs queued) -> certified. Re-certify a module on a release, platform or OS version change, when the node's
    containers setting turns off or back on (its goldens differ: containers.py), or every 6 h."""
    nid, lc = node["node_id"], node["lifecycle"]
    if lc in ("retired", "quarantined"):
        return
    rel_id = releases.assigned(db, node)
    comp = releases.composition_of(db, rel_id)
    if lc == "enrolled":
        if rel_id and node["release_id"] == rel_id:
            db.x("UPDATE nodes SET lifecycle='ready', want_doctor=1 WHERE node_id=?", (nid,))
            db.event("lifecycle", node_id=nid, reason="ready (release installed)")
        return
    doc = jl(node["doctor_json"]) or {}
    reports = doc.get("modules") or {}
    states = node_modules(node)
    off = modstore.disabled_names(db, node)
    # a node that is not active (paused, draining) gets no certification goldens: it was told to take no work, and a
    # node approved paused never runs one before its owner resumes it (admission.py)
    may_certify = node["desired_state"] == "active"
    for name in modcalls.enabled(db):
        rep, st = reports.get(name), states.get(name, {})
        s = st.get("state")
        if name in off:                   # turned off on this node: never certified or certifying here, no goldens
            if s not in (None, "disabled"):
                _module_off(db, nid, name)
            continue
        if rep is None:
            continue                      # agent hasn't doctored this module (yet)
        health = rep.get("health")
        if health == "undetected":        # the node cannot run it (runner protocol): never offered, no alert
            if s != "undetected":
                _set_module_state(db, nid, name, state="undetected", reason="doctor: undetected")
                _resolve_alert(db, f"doctor_failed:{name}", nid)
            continue
        if health != "healthy":
            if s != "doctor_failed":
                bad = [c["name"] for c in rep.get("checks", []) if not c.get("ok")]
                _set_module_state(db, nid, name, state="doctor_failed", reason=", ".join(bad))
                _alert(db, f"doctor_failed:{name}", nid, f"{node['hostname']}: {name} doctor failed: {', '.join(bad)}")
            continue
        if not may_certify:
            continue
        if s == "golden_failed" and node["release_id"] == rel_id and now() - (st.get("at") or 0) > C.RECERT_EVERY:
            _set_module_state(db, nid, name, golden_failures=0)
            queue_goldens(db, nid, name)
            continue
        if s in (None, "doctor_failed", "undetected", "revoked", "disabled") and node["release_id"] == rel_id:
            _resolve_alert(db, f"doctor_failed:{name}", nid)
            queue_goldens(db, nid, name)
            continue
        if s == "certified":
            reasons = []
            want = (comp.get(name) or {}).get("digest")
            if rel_id and node["release_id"] == rel_id and want and st.get("digest") != want:
                reasons.append("digest")
            fp = platforms.facts_platform(facts)
            if fp["platform"] and st.get("platform") and fp["platform"] != st["platform"]:
                reasons.append("platform")
            if fp["os_version"] and st.get("os_version") and fp["os_version"] != st["os_version"]:
                reasons.append("os_version")
            if st.get("certified_at") and now() - st["certified_at"] > C.RECERT_EVERY:
                reasons.append("periodic")
            from . import containers
            if bool(st.get("containers_off")) != (containers.mode(node) == "off"):
                reasons.append("containers")
            if reasons:
                db.event("recertify", node_id=nid, reason=f"{name}: {','.join(reasons)}", module=name)
                queue_goldens(db, nid, name)


def _module_off(db: DB, node_id: str, module: str):
    """The module is turned off on the node (its effective `[module] enabled`): it holds no certification there and
    runs no goldens. Turned on again, it re-certifies like a module that was never certified there."""
    _cancel_goldens(db, node_id, module, "module_disabled")
    _set_module_state(db, node_id, module, state="disabled", generation=-1, goldens_pending=False,
                      reason="turned off on this node")
    _end_superseded(db, node_id, module, -1, "module_disabled")
    for rule in ("certifying_stuck", "doctor_failed", "golden_failed", "no_golden"):
        _resolve_alert(db, f"{rule}:{module}", node_id)
    db.event("module_disabled_here", node_id=node_id, reason=module, module=module)


def _cancel_goldens(db: DB, node_id: str, module: str, why: str):
    for g in db.q("SELECT job_id FROM jobs WHERE target_node=? AND kind='golden' AND module=? AND state IN ('pending','leased')",
                  (node_id, module)):
        db.x("UPDATE jobs SET state='cancelled', generation=generation+1 WHERE job_id=?", (g["job_id"],))
        for a in db.q("SELECT attempt_id FROM attempts WHERE job_id=? AND state='live'", (g["job_id"],)):
            db.x("UPDATE attempts SET state='revoked', end_reason=?, ended_at=? WHERE attempt_id=?", (why, now(), a["attempt_id"]))
            _push(db, node_id, "revoke", a["attempt_id"])


def _golden_failed(db: DB, node_id: str, module: str, failures: int, reason: str):
    """Golden jobs keep failing on this node: stop retrying (TLA+ review F6). Retried automatically after
    RECERT_EVERY, or at once by a manual recertify."""
    _cancel_goldens(db, node_id, module, "golden_failed")
    _set_module_state(db, node_id, module, state="golden_failed", golden_failures=failures, generation=-1,
                      reason=f"{failures} golden failures (last: {reason})")
    _end_superseded(db, node_id, module, -1, "golden_failed")
    db.event("golden_failed", node_id=node_id, reason=f"{module}: {failures} failures, last {reason}", module=module)
    _alert(db, f"golden_failed:{module}", node_id,
           f"{module}: golden jobs failed {failures} times on this node (last: {reason}); not certified", priority="high")


def node_runs(db: DB, node: dict, module: str) -> str | None:
    """The version of a module a node runs: the one its installed release carries. A canary, pin or promotion reaches a
    node only with its release, so until the node installs it (and re-certifies on it) the node runs, and is certified
    on, the version before; the channel's version for the node (modstore.version_for_node) is the fallback for a
    release that does not name one."""
    v = (releases.composition_of(db, node.get("release_id")).get(module) or {}).get("version")
    return v or modstore.version_for_node(db, module, node["node_id"])


def _cert_exempt(module: str, version: str | None, stage: str | None) -> bool:
    """Does a job of this stage, run by this version of the module, need no certification (Manifest.certification_exempt)?"""
    try:
        man = modcalls.info_for(module, version).manifest
    except KeyError:
        i = modcalls.CATALOG.get(module)
        man = i.manifest if i else None
    return man is not None and man.certification_exempt(stage)


def _end_superseded(db: DB, node_id: str, module: str, generation: int, why: str):
    """A certification ended (a new generation passed its goldens, or the goldens failed): end the node's live attempts of
    the module granted under another one. complete() would refuse their results (release_invalid), so they stop now and
    their jobs return to the queue, uncharged. Re-certification itself ends nothing: the certification an attempt was
    granted under stands until this (or a revocation) ends it (S8), and a periodic check that passes on the same
    software confirms it (_certify). Golden jobs and stages that need no certification never depended on it."""
    for a in db.q("SELECT a.attempt_id, a.cert_generation, a.module_version, j.stage FROM attempts a "
                  "JOIN jobs j ON j.job_id=a.job_id WHERE a.node_id=? AND a.state='live' AND j.module=? AND j.kind!='golden'",
                  (node_id, module)):
        if a["cert_generation"] == generation or _cert_exempt(module, a["module_version"], a["stage"]):
            continue
        _end_attempt(db, a["attempt_id"], "revoked", why, count_failure=False)
        _push(db, node_id, "revoke", a["attempt_id"])


def queue_goldens(db: DB, node_id: str, module: str):
    """Start (re)certifying a module on a node. Runs inside the caller's transaction, so it only records
    the request (state certifying, goldens_pending); run_pending_goldens() asks the module for its golden
    set out of process after the commit and queues the jobs (module IPC never holds the write lock)."""
    _cancel_goldens(db, node_id, module, "superseded")      # a new set replaces any stale one (F6)
    prev = node_modules(db.one("SELECT modules_json FROM nodes WHERE node_id=?", (node_id,))).get(module, {})
    # whether the certification stood until now, so that passing again on the same software may confirm it (_certify);
    # after a failed doctor, a failed golden or a revocation it does not
    stood = prev.get("state") == "certified" or (prev.get("state") == "certifying" and bool(prev.get("stood")))
    _set_module_state(db, node_id, module, state="certifying", generation=prev.get("generation", 0), reason=None,
                      certifying_since=now(), goldens_pending=True, stood=stood)


def run_pending_goldens(db: DB, node_id: str | None = None) -> int:
    """Fetch and queue golden sets requested by queue_goldens. Call outside any transaction. A module
    fault leaves the request pending (retried by the next heartbeat or reap) and is never charged to the
    node (S15). Returns the number of golden sets queued."""
    n = 0
    rows = db.q("SELECT * FROM nodes WHERE node_id=?", (node_id,)) if node_id else \
        db.q("SELECT * FROM nodes WHERE lifecycle='ready'")
    for node in rows:
        if node["desired_state"] != "active":
            continue                      # paused or draining: a pending golden request waits (admission.py)
        off = modstore.disabled_names(db, node)
        for module, st in node_modules(node).items():
            if not (st.get("state") == "certifying" and st.get("goldens_pending")) or module in off:
                continue
            ver = node_runs(db, node, module)
            try:
                goldens = modcalls.goldens(db, module, node, ver)
            except (ModuleUnavailable, ModuleError) as e:
                db.event("module_fault", node_id=node["node_id"], reason=f"{module} golden.list: {e}", module=module)
                continue
            with db.tx():
                cur = node_modules(db.one("SELECT modules_json FROM nodes WHERE node_id=?", (node["node_id"],))).get(module, {})
                if not (cur.get("state") == "certifying" and cur.get("goldens_pending")
                        and cur.get("certifying_since") == st.get("certifying_since")):
                    continue                                  # superseded or cancelled meanwhile
                _insert_goldens(db, node["node_id"], module, goldens, ver)
                n += 1
    return n


def _insert_goldens(db: DB, node_id: str, module: str, goldens: list[dict], version: str | None = None):
    stamp = f"{node_id}:{now()}"
    try:
        mi = modcalls.info_for(module, version)
    except KeyError:
        mi = modcalls.info(module)
    for g in goldens:
        spec = {**g["payload"], "mounts": g.get("mounts") or {}, "expected": g["expected"]}
        key = sha256_hex(g["key"] + stamp)
        db.x("INSERT INTO jobs(job_key,dataset_id,kind,target_node,priority,state,spec_json,"
             "datasets_json,created_at,module,resources_json,name,stage,spec_version) VALUES(?,?, 'golden',?,1000,'pending',?,?,?,?,?,?,?,?)",
             (key, (g.get("datasets") or [None])[-1], node_id, json.dumps(spec), json.dumps(g.get("datasets") or []),
              now(), module, json.dumps(mi.stage_resources(g.get("stage"))), g["name"], g.get("stage"), g.get("spec_version") or 1))
    db.event("golden_queued", node_id=node_id, reason=module, n=len(goldens), module=module)
    _set_module_state(db, node_id, module, goldens_pending=False)
    if not goldens:
        # every module requires golden evidence before it gets work
        _set_module_state(db, node_id, module, state="doctor_failed", reason="no golden jobs configured")
        _alert(db, f"no_golden:{module}", node_id, f"{module} cannot be certified: no golden jobs configured")


def _certify(db: DB, node_id: str, module: str, note: str = ""):
    node = db.one("SELECT * FROM nodes WHERE node_id=?", (node_id,))
    fp = platforms.facts_platform(jl(node["facts_json"], {}))
    digest = (releases.composition_of(db, node["release_id"]).get(module) or {}).get("digest")
    from . import containers
    # with containers off the node certified only its stages that need none: turning them on certifies it again
    what = {"release": node["release_id"], "digest": digest, "platform": fp["platform"], "os_version": fp["os_version"],
            "containers_off": containers.mode(node) == "off"}
    prev = node_modules(node).get(module, {})
    # The goldens passed again on exactly what the standing certification covers (the periodic check): it is confirmed
    # under its own generation, and the attempts granted under it keep running and deliver. Anything else certified is
    # a new certification, which ends the attempts granted under the old one.
    if prev.get("stood") and (prev.get("generation") or 0) > 0 and all(k in prev and prev[k] == v for k, v in what.items()):
        gen = prev["generation"]
    else:
        gen = int(db.get_state("cert_counter", 0)) + 1
        db.set_state("cert_counter", gen)
    _set_module_state(db, node_id, module, state="certified", generation=gen, certified_at=now(), reason=None,
                      golden_failures=0, stood=False, **what)
    _end_superseded(db, node_id, module, gen, "certification_superseded")
    db.x("UPDATE nodes SET cert_os_version=? WHERE node_id=?", (fp["os_version"], node_id))
    db.x("UPDATE nodes SET breaker_failures=0 WHERE node_id=?", (node_id,))
    db.event("certified", node_id=node_id, reason=f"{module} generation {gen} {note}".strip(), module=module)
    _resolve_alert(db, f"certifying_stuck:{module}", node_id)
    _resolve_alert(db, f"golden_failed:{module}", node_id)  # the goldens pass now
    _resolve_alert(db, "breaker", node_id)                 # re-doctored and re-certified: recovered
    _resolve_alert(db, "quarantined", node_id)


def _golden_done(db: DB, node_id: str, module: str):
    pending = db.one("SELECT COUNT(*) n FROM jobs WHERE target_node=? AND kind='golden' AND module=? "
                     "AND state IN ('pending','leased')", (node_id, module))["n"]
    st = node_modules(db.one("SELECT modules_json FROM nodes WHERE node_id=?", (node_id,))).get(module, {})
    if not pending and st.get("state") == "certifying":
        _certify(db, node_id, module)


def _revoke_quiet(db: DB, node_id: str, module: str, reason: str):
    _set_module_state(db, node_id, module, state="revoked", reason=reason, generation=-1)
    for a in db.q("SELECT a.attempt_id FROM attempts a JOIN jobs j ON j.job_id=a.job_id WHERE a.node_id=? "
                  "AND a.state='live' AND j.module=?", (node_id, module)):
        _end_attempt(db, a["attempt_id"], "revoked", "module_revoked", count_failure=False)
        _push(db, node_id, "revoke", a["attempt_id"])
    db.event("module_revoked", node_id=node_id, reason=f"{module}: {reason}", module=module)


def revoke_module(db: DB, node_id: str, module: str, reason: str):
    _revoke_quiet(db, node_id, module, reason)
    _alert(db, f"revoked:{module}", node_id, f"{module} revoked on node: {reason}", priority="high")


def quarantine(db: DB, node_id: str, reason: str, actor="system"):
    db.x("UPDATE nodes SET lifecycle='quarantined', quarantine_reason=? WHERE node_id=?", (reason, node_id))
    for a in db.q("SELECT attempt_id FROM attempts WHERE node_id=? AND state='live'", (node_id,)):
        _end_attempt(db, a["attempt_id"], "revoked", "node_quarantined", count_failure=False)
        _push(db, node_id, "revoke", a["attempt_id"])
    db.event("quarantined", actor=actor, node_id=node_id, reason=reason)
    if "nondeterminism" in reason:
        invalidate_node_results(db, node_id, reason)
    _alert(db, "quarantined", node_id, f"node quarantined: {reason}", priority="high")


def clear_quarantine(db: DB, node_id: str, actor: str):
    db.x("UPDATE nodes SET lifecycle='enrolled', quarantine_reason=NULL, want_doctor=1, doctor_json=NULL,"
         " breaker_failures=0, modules_json='{}' WHERE node_id=?", (node_id,))
    db.event("quarantine_cleared", actor=actor, node_id=node_id)


def recertify(db: DB, node_id: str, actor: str):
    db.x("UPDATE nodes SET modules_json='{}', want_doctor=1, doctor_json=NULL WHERE node_id=?", (node_id,))
    db.event("recertify", actor=actor, node_id=node_id, reason="manual (all modules)")


def _still_unwanted(db: DB, a: dict) -> bool:
    """Whether an attempt that is over here, and that its node still runs, must stop there. One that merely expired (the
    node slept, or its heartbeats were lost) may still deliver, unless nothing would take its result any more."""
    if a["state"] in ("revoked", "killed"):
        return True
    if a["state"] != "expired":
        return False                            # completed, failed, released: the node ended it itself
    j = db.one("SELECT state, generation FROM jobs WHERE job_id=?", (a["job_id"],))
    return not j or j["state"] in ("cancelled", "quarantined", "failed") or j["generation"] != a["generation"]


def _push(db: DB, node_id: str, which: str, attempt_id: int):
    col = "pending_cancel_json" if which == "cancel" else "pending_revoke_json"
    row = db.one(f"SELECT {col} v FROM nodes WHERE node_id=?", (node_id,))
    lst = jl(row["v"], []) if row else []
    if attempt_id not in lst:
        lst.append(attempt_id)
    db.x(f"UPDATE nodes SET {col}=? WHERE node_id=?", (json.dumps(lst), node_id))


PREFETCH_TTL_S = 15.0
_PREFETCH_CACHE: dict = {}      # id(db) -> {"at", "rows"}


def prefetch_for(db: DB, node: dict) -> list[str]:
    """Datasets this node should stage: everything registered that open work it may run references."""
    mods = set(certified_modules(node)) | {m for m, st in node_modules(node).items() if st.get("state") == "certifying"}
    if not mods:
        return []
    t = now()
    cache = _PREFETCH_CACHE.setdefault(id(db), {"at": -1e18, "rows": []})
    if not (0 <= t - cache["at"] <= PREFETCH_TTL_S):
        # one fleet-wide scan per TTL instead of one per heartbeat (bench/README.md bottleneck 3)
        cache["rows"] = db.q("SELECT DISTINCT datasets_json, module FROM jobs WHERE state IN ('pending','leased') "
                                       "AND target_node IS NULL LIMIT 500")
        cache["at"] = t
    rows = cache["rows"] + db.q("SELECT DISTINCT datasets_json, module FROM jobs WHERE target_node=? AND "
                                          "state IN ('pending','leased')", (node["node_id"],))
    want = []
    for r in rows:
        if r["module"] not in mods:
            continue
        for d in jl(r["datasets_json"], []):
            if d not in want:
                want.append(d)
    if not want:
        return []
    # only registered datasets: a golden may name pinned datasets a bootstrap job has yet to bring
    have = {r["dataset_id"] for r in db.q(f"SELECT dataset_id FROM datasets WHERE dataset_id IN ({','.join('?' * len(want))})",
                                          want)}
    return [d for d in want if d in have]


# ---------------------------------------------------------------- dispatch
# ---------------------------------------------------------------- staged pipelines
def node_disabled_services(node: dict) -> list[str]:
    """Services the owner disabled on this node, as "<module>/<service>": each module's effective `services.disabled`."""
    from .settings.apply import node_values
    return list((node_values(node).get("policy") or {}).get("disabled_services") or [])


def node_limits(node: dict) -> dict:
    """The node's effective caps (null: uncapped), as the coordinator last computed them for its agent."""
    from .settings.apply import node_values
    return {k: v for k, v in (node_values(node).get("limits") or {}).items() if v is not None}


def expand_pipeline(db: DB, job_id: int) -> int | None:
    """Split a freshly created eval job into its module's stage chain head -> tail when the pipeline is
    split. The eval job keeps its key, spec, campaign and labels (so caches and module views are unchanged);
    it becomes the tail stage and waits for a head job (kind 'call', key `<key>:<head>`) that produces its input."""
    j = db.one("SELECT * FROM jobs WHERE job_id=?", (job_id,))
    if not j or j["kind"] != "eval" or j["state"] != "pending" or j["depends_on"] or j["stage"] \
            or not modcalls.split_enabled(db, j["module"]):
        return None                              # a job that names its stage runs exactly that stage, never the chain
    mi = modcalls.info(j["module"])
    head, tail = mi.chain
    cid = db.x("INSERT INTO jobs(job_key,campaign_id,labels_json,dataset_id,kind,priority,subpriority,state,spec_json,"
               "datasets_json,created_at,module,resources_json,stage,spec_version,platforms_json,group_key,images_json)"
               " VALUES(?,?,?,?,'call',?,?,'pending',?,?,?,?,?,?,?,?,?,?)",
               (j["job_key"] + ":" + head, j["campaign_id"], j["labels_json"], j["dataset_id"], j["priority"], j["subpriority"],
                j["spec_json"], j["datasets_json"], now(), j["module"], json.dumps(mi.stage_resources(head)), head,
                j["spec_version"], j["platforms_json"], j["group_key"], j["images_json"]))
    db.x("UPDATE jobs SET stage=?, depends_on=?, resources_json=? WHERE job_id=?",
         (tail, cid, json.dumps(mi.stage_resources(tail)), job_id))
    placement.assign(db, job_id)                 # head and tail: one unit, feasible for both stages (D33)
    hit = placement.cache_hit(db, db.one("SELECT * FROM jobs WHERE job_id=?", (cid,)))
    if hit:
        db.x("UPDATE jobs SET state='done', canonical_result_id=?, done_at=? WHERE job_id=?", (hit, now(), cid))
    return cid


def _dep_result(db: DB, j: dict) -> dict | None:
    """The canonical result of a job's dependency (the call feeding a score job)."""
    if not j["depends_on"]:
        return None
    r = db.one("SELECT r.* FROM jobs d JOIN results r ON r.result_id=d.canonical_result_id "
               "WHERE d.job_id=? AND d.state='done'", (j["depends_on"],))
    return r


def _requeue_dependents(db: DB, job_id: int, why: str) -> int:
    """A call's canonical result stopped being canonical (dispute, conviction, retry): every score job fed
    by it runs again once a new call result exists. Live score attempts on the old input are revoked."""
    n = 0
    for dj in db.q("SELECT * FROM jobs WHERE depends_on=? AND state IN ('pending','leased','done')", (job_id,)):
        for a in db.q("SELECT attempt_id, node_id FROM attempts WHERE job_id=? AND state='live'", (dj["job_id"],)):
            db.x("UPDATE attempts SET state='revoked', end_reason='input_invalidated', ended_at=? WHERE attempt_id=?",
                 (now(), a["attempt_id"]))
            _push(db, a["node_id"], "revoke", a["attempt_id"])
        db.x("UPDATE jobs SET state='pending', generation=generation+1, canonical_result_id=NULL, done_at=NULL "
             "WHERE job_id=?", (dj["job_id"],))
        db.x("UPDATE results SET canonical=0 WHERE job_id=?", (dj["job_id"],))
        n += 1
    if n:
        reopen_campaigns(db)
        db.event("dependents_requeued", job_id=job_id, reason=f"{n} score jobs: {why}")
    return n


def _pool_usage(db: DB, nid: str) -> dict:
    use: dict = {}
    for r in db.q("SELECT j.resources_json FROM attempts a JOIN jobs j ON j.job_id=a.job_id "
                  "WHERE a.node_id=? AND a.state='live'", (nid,)):
        for p, n in ((jl(r["resources_json"], {}) or {}).get("pools") or {}).items():
            use[p] = use.get(p, 0) + int(n)
    return use


def _gpu_usage(db: DB, nid: str, platform: str | None) -> int:
    return sum(1 for r in db.q("SELECT j.module, j.resources_json FROM attempts a JOIN jobs j ON j.job_id=a.job_id "
                               "WHERE a.node_id=? AND a.state='live'", (nid,))
               if modcalls.job_uses_gpu(r["module"], jl(r["resources_json"], {}), platform))


def _other_node_can_take(db: DB, j: dict, nid: str) -> bool:
    """Is there another ready node, certified for the job's module, that has neither failed this job
    nor is party to its dispute? (If not, this node may retry it despite having failed it before.)"""
    if j["target_node"]:
        return False          # a targeted job (golden) can only ever run on its target (TLA+ review F4)
    failed = {r["node_id"] for r in db.q("SELECT DISTINCT node_id FROM attempts WHERE job_id=? AND state='failed'",
                                          (j["job_id"],))}
    f = _job_facts(db, j)
    disputed = set(f["dispute"].get("nodes", []))
    res = jl(j["resources_json"], {})
    from . import hostsessions
    for n in db.q("SELECT node_id, platform, release_id, modules_json, capacity_json, settings_json, doctor_json, facts_json FROM nodes "
                  "WHERE lifecycle='ready' AND node_id!=?", (nid,)):
        if n["node_id"] in failed or n["node_id"] in disputed or not predicates.platform_fits(f, n["platform"]) \
                or predicates.retry_max(f, n["platform"]) <= j["exec_failures"]:
            continue
        # it must be able to run it at all: a call-only worker cannot take a score job (sim finding)
        if _module_serves(n, f) and _pools_fit(n, res) and hostsessions.guests_fit(db, n, j["module"], res) \
                and predicates.capabilities_fit(f, predicates.node_capabilities(n, j["module"])) \
                and predicates.gpu_apis_fit(f, n["platform"], predicates.node_gpu_apis(n)):
            return True
    return False


def _module_serves(node: dict, f: dict) -> bool:
    """Does the node's state for the job's module let it run the job (predicates.module_serves): certified, or, for a job
    of a stage that needs no certification, a node where the module's runner started (and, for a bootstrap job, whose
    agent applies the bootstrap grants). `node` carries modules_json, doctor_json, release_id and facts_json."""
    from . import modsandbox
    state = (jl(node["modules_json"], {}) or {}).get(f["module"], {}).get("state")
    return predicates.module_serves(f, state, modsandbox.bootstrap_enforced(node),
                                    bool(f.get("exempt")) and predicates.doctor_ran(node, f["module"]))


def runner_ready(node: dict, module: str) -> bool:
    """Whether the node runs the module's certification-exempt stages (docs/design/stage-gating.md): its runner started
    there (a doctor report for the current release) and the module is in one of predicates.RUNNER_STATES."""
    return node_modules(node).get(module, {}).get("state") in predicates.RUNNER_STATES and predicates.doctor_ran(node, module)


def node_view_for_claim(db: DB, node: dict, offered: set, ready: set, free_cpu: float, free_mem: float,
                        body: dict) -> predicates.NodeView:
    """Every node-level fact claim() decides on (read inside its transaction). explain builds the same."""
    from . import containers, hostsessions, modsandbox, modsecrets
    nid = node["node_id"]
    excluded = modsandbox.node_exclusions(db, node, set(offered))
    # a module excluded only for some of its stages (predicates.SPARED) stays offered: the module check decides per job
    runs = set(offered) - {m for m, code in excluded.items() if code not in predicates.SPARED}
    unset = {}
    for m in runs:
        names = list(modsecrets.declared(m))
        if names:
            unset[m] = set(modsecrets.missing_for(db, m, names, nid))
    from .settings.apply import node_values
    settings_unset = {m: set(v) for m, v in (node_values(node).get("settings_unset") or {}).items() if m in runs}
    rules_cache: dict = {}

    def campaign_rules(cid):
        """What a running campaign holds its jobs to on this node (read once per campaign, and only for campaigns that
        set a node-applied key)."""
        if cid not in rules_cache:
            if "snap" not in rules_cache:
                from .settings import resolve as V
                ids = {r["scope_id"] for r in db.q("SELECT DISTINCT scope_id FROM setting_values WHERE scope='campaign' "
                                                   "AND key IN ('jobs','run_on_battery','user_present_slots')")}
                rules_cache["snap"] = V.snapshot(db) if ids else None
                rules_cache["ids"] = ids
            snap = rules_cache["snap"]
            from .settings import resolve as V
            rules_cache[cid] = V.campaign_rules(snap, node, cid) if snap is not None and cid in rules_cache["ids"] else {}
        return rules_cache[cid]
    tel, cap = jl(node.get("telemetry_json"), {}) or {}, jl(node.get("capacity_json"), {}) or {}
    return predicates.NodeView(
        agent_min=fleetupdates.agent_min(db),
        secrets_unset=unset, settings_unset=settings_unset, campaign_rules=campaign_rules,
        on_battery=bool(tel.get("on_battery")), user_present=bool(cap.get("user_present")),
        node=node, states=node_modules(node), offered=runs, excluded=excluded, site=sites.claim_view(db, node),
        excluded_why=modsandbox.exclusion_reasons(db, node, excluded),
        capabilities={m: predicates.node_capabilities(node, m) for m in runs},
        gpu_apis=predicates.node_gpu_apis(node),
        bootstrap_grants=modsandbox.bootstrap_enforced(node),
        runner_ready={m for m in runs if runner_ready(node, m)},
        disabled=modstore.disabled_names(db, node),
        ready=set(ready), free_cpu=free_cpu, free_mem=free_mem,
        live=db.one("SELECT COUNT(*) n FROM attempts WHERE node_id=? AND state='live'", (nid,))["n"],
        limits=node_limits(node), fleet_state=db.get_state("fleet_state", "active"),
        current_release=releases.assigned(db, node), release_of=lambda: releases.node_release(db, node),
        pool_cap=_node_pools(node), pool_use=_pool_usage(db, nid),
        pool_startable=containers.startable(node), containers_mode=containers.mode(node), containers_start_s=containers.start_s(node),
        failed_here={r["job_id"] for r in db.q("SELECT DISTINCT job_id FROM attempts WHERE node_id=? AND state='failed'", (nid,))},
        pool_jobs_only=bool(body.get("pool_jobs_only")),
        open_network_off=_open_network_off(db, node),
        host_session_pools=lambda: hostsessions.pool_states(db, node),
        guest_images=lambda m: hostsessions.guest_images(db, node, m),
        gpu_cap=None if body.get("gpu_jobs") is None else int(body["gpu_jobs"]), gpu_use=_gpu_usage(db, nid, node.get("platform")),
        paused=frozenset(str(s) for s in body.get("paused") or ()), paused_by=body.get("paused_by"),
        # D71: the agent's full speed (an agent that does not say is never at full speed), the live attempts of each
        # exclusive class on the node
        full_speed=body.get("full_speed") is True, full_speed_why=body.get("full_speed_why")
        if "full_speed" in body else "the agent does not report full speed (older than 2.12)",
        exclusive_live=exclusive_live(db, nid))


def exclusive_live(db: DB, nid: str) -> dict:
    """{exclusive class: live attempts of run-to-completion stages with that class on the node} (D71)."""
    out: dict = {}
    for r in db.q("SELECT j.module, j.stage FROM attempts a JOIN jobs j ON j.job_id=a.job_id "
                  "WHERE a.node_id=? AND a.state='live'", (nid,)):
        rtc, cls = modcalls.stage_rtc(r["module"], r["stage"])
        if rtc and cls:
            out[cls] = out.get(cls, 0) + 1
    return out


def _job_facts(db: DB, j: dict, cache: dict | None = None, cmp: dict | None = None) -> dict:
    """Every job-level fact the predicates decide on (claim and explain alike). `cache`: claim's map of bindings and
    datasets for its candidate loop; `cmp`: a comparison class {scope, class} instead of the job's dispute's."""
    d = jl(j.get("dispute_json"), {}) or {}
    return {**j, "dispute": {**d, "scope": (cmp or {}).get("scope"), "class": (cmp or {}).get("class")} if cmp is not None else d,
            "stage_platforms": modcalls.stage_platforms(j["module"], j["stage"]), "retry": modcalls.stage_retry(j["module"], j["stage"]),
            "stage_capabilities": modcalls.stage_capabilities(j["module"], j["stage"]),
            "gpu_apis": modcalls.stage_gpu_apis(j["module"], j["stage"]),
            "secrets": modcalls.stage_secrets(j["module"], j["stage"]),
            "bootstrap": modcalls.stage_bootstrap(j["module"], j["stage"]),
            "host_session": modcalls.host_session_request(j["module"]),
            # run-to-completion (D71): full speed or not at all, optionally exclusive within a class on a node
            **dict(zip(("rtc", "exclusive"), modcalls.stage_rtc(j["module"], j["stage"]))),
            # golden jobs are certification itself: never exempt from it, whatever their stage
            "exempt": j["kind"] != "golden" and modcalls.stage_exempt(j["module"], j["stage"]),
            "placement": placement.facts(db, j, cache)}


def sent_stage(mi, stage: str | None) -> str | None:
    """The stage a job's envelope and result.evaluate name: the default stage stays absent, whether the job named it or
    not, so a runner sees one form for it."""
    return None if stage == mi.single_stage else stage


# spec keys that belong to the envelope (or the host) rather than the module's payload
ENVELOPE_KEYS = ("envelope", "schema", "module", "module_id", "module_version", "job_key", "protocol", "resources",
                 "datasets", "mounts", "inputs", "timeout_s", "stage")
HOST_KEYS = ("expected",)                 # a golden job's expected result, checked here, never shown to the runner


def envelope(db: DB, j: dict, version: str | None, resources: dict | None = None, dep_artifacts: list | None = None, *,
             platform: str | None) -> dict:
    """The SpecEnvelope for a job (runner protocol; oarbank_sdk.envelopes.SpecEnvelope) on a node of `platform`. Stored
    specs are flat (payload plus envelope fields, as modules enqueue them); this splits them and adds the stage's
    reserved resources and timeout on that platform and, for a tail stage, its head's artifacts as inputs."""
    spec = jl(j["spec_json"], {}) or {}
    try:
        mi = modcalls.info_for(j["module"], version)
    except KeyError:
        mi = modcalls.info(j["module"])
    datasets = list(jl(j["datasets_json"], []) or spec.get("datasets") or [])
    mounts = dict(spec.get("mounts") or {})
    inputs = {}
    for a in dep_artifacts or []:
        inputs[a["name"]] = {"dataset": a["dataset"], "mount": a["name"]}
        datasets.append(a["dataset"])
        mounts[a["dataset"]] = a["name"]
    res = resources if resources is not None else \
        modcalls.resources_on(jl(j["resources_json"], {}) or mi.stage_resources(j["stage"]), platform)
    return {"envelope": 1, "schema": f"{j['module']}/spec@{j['spec_version']}", "module_id": mi.manifest.module.id,
            "module_version": mi.version or mi.manifest.module.version, "job_key": j["job_key"], "stage": sent_stage(mi, j["stage"]),
            "protocol": 1, "datasets": datasets, "mounts": mounts, "platform": platform, "inputs": inputs, "resources": res,
            "timeout_s": spec.get("timeout_s") or mi.stage_timeout(j["stage"], platform),
            "payload": {k: v for k, v in spec.items() if k not in ENVELOPE_KEYS + HOST_KEYS}}


def _campaign_settings(db: DB, j: dict, cache: dict) -> dict:
    """A campaign's values of its module's own keys a job's runner gets over the node's (settings/resolve.campaign_values),
    read once per claim for the campaigns that set any."""
    key = ("campaign_settings", j["campaign_id"])
    if key not in cache:
        if not db.one("SELECT 1 FROM setting_values WHERE scope='campaign' AND scope_id=? AND module=?",
                      (j["campaign_id"], j["module"])):
            cache[key] = {}
        else:
            from .settings import resolve as V
            cache[key] = V.campaign_values(V.snapshot(db), j["campaign_id"], j["module"])
    return cache[key]


def claim(db: DB, node: dict, body: dict) -> dict:
    """Grant pending jobs whose module is certified here (or golden jobs of a doctor-passed module)
    and whose resources fit the node's free CPU and memory."""
    t = now()
    nid = node["node_id"]
    if not coordmove.accepting_leases(db):          # a coordinator move is draining or frozen: no new leases
        return {"grants": []}
    from . import coordself
    if not coordself.admitting(db):                 # a coordinator self-update runs (D58): probation may restore the db
        return {"grants": []}
    free_cpu = float(body.get("free_cpu") if body.get("free_cpu") is not None else body.get("free_slots") or 0)
    free_mem = float(body.get("free_mem_gb") if body.get("free_mem_gb") is not None else 1e9)
    offered = set(body.get("modules") or modcalls.enabled(db)) - modstore.disabled_names(db, node)
    from . import modsandbox
    offered -= modsandbox.node_excluded(db, node, offered)     # platform, OS version, sandbox or agent mismatch
    ready = set(body.get("ready_datasets") or [])
    grants = []
    if free_cpu <= 0 or node["desired_state"] != "active" or node["lifecycle"] != "ready":
        return {"grants": []}
    if db.get_state("fleet_state", "active") != "active":       # fleet.pause / fleet.halt (D14)
        return {"grants": []}
    if node["release_id"] != releases.assigned(db, node):
        return {"grants": []}
    def serving(node) -> set:
        """Modules some job may run on this node: certified, certifying or runner-ready (predicates.NodeView.serving)."""
        states = node_modules(node)
        return {m for m in offered if states.get(m, {}).get("state") in ("certified", "certifying") or runner_ready(node, m)}
    if not serving(node):
        return {"grants": []}
    with db.tx():
        # every node-level decision comes from a row read inside the transaction: the row auth read
        # may predate a quarantine, revoke or pause committed since (TLA+ finding F1)
        node = db.one("SELECT * FROM nodes WHERE node_id=?", (nid,))
        if node["desired_state"] != "active" or node["lifecycle"] != "ready":
            return {"grants": []}
        if not serving(node):
            return {"grants": []}
        nv = node_view_for_claim(db, node, offered, ready, free_cpu, free_mem, body)
        if not predicates.eligible(predicates.admission(nv, first_fail=True)):
            return {"grants": []}
        cands = db.q(
            "SELECT j.* FROM jobs j LEFT JOIN campaigns c ON c.campaign_id=j.campaign_id "
            "WHERE j.state='pending' AND j.not_before<=? AND (j.target_node IS NULL OR j.target_node=?) "
            "AND (j.depends_on IS NULL OR EXISTS (SELECT 1 FROM jobs d WHERE d.job_id=j.depends_on AND d.state='done')) "
            "AND (j.kind='golden' OR c.state='running' OR j.campaign_id IS NULL) "
            "AND (j.kind!='golden' OR j.target_node=?) "
            # walks the jobs_dispatch index instead of sorting every pending job (job priority already
            # includes the campaign's priority; bench/README.md bottleneck 2)
            "ORDER BY j.priority DESC, j.subpriority DESC, j.job_id ASC LIMIT 500", (t, nid, nid))
        per_campaign = {r["campaign_id"]: r["n"] for r in db.q(
            "SELECT j.campaign_id, COUNT(*) n FROM attempts a JOIN jobs j ON j.job_id=a.job_id "
            "WHERE a.state='live' GROUP BY j.campaign_id")}
        weights = {r["campaign_id"]: r["weight"] or 1 for r in db.q("SELECT campaign_id, weight FROM campaigns WHERE state='running'")}
        bindings: dict = {}               # units and datasets read in this transaction; first claims bind into it (D33)
        runs: dict = {}                   # {module: the version the node runs} (node_runs)
        cands.sort(key=lambda j: (-(j["priority"] or 0),
                                  per_campaign.get(j["campaign_id"], 0) / max(weights.get(j["campaign_id"], 1), 1e-6),
                                  -(j["subpriority"] or 0), j["job_id"]))
        for j in cands:
            if len(grants) >= nv.max_new or nv.free_cpu <= 0:
                break
            res = modcalls.resources_on(jl(j["resources_json"], {}) or {"cpu": 1, "mem_gb": 1.0}, node.get("platform"))
            arts_box = {}

            def dep_ok(j=j, arts_box=arts_box):
                dep = _dep_result(db, j)
                arts_box["arts"] = (jl(dep["result_json"], {}) or {}).get("artifacts") if dep else None
                return bool(arts_box["arts"])

            results = predicates.placement(
                _job_facts(db, j, bindings), nv, t, dep_done=True, campaign_state="running",
                other_can_take=lambda j=j: _other_node_can_take(db, j, nid), datasets=jl(j["datasets_json"], []),
                resources=res, dep_artifacts=dep_ok if j["depends_on"] else True, first_fail=True,
                gpu=modcalls.job_uses_gpu(j["module"], res, node.get("platform")))
            if not predicates.eligible(results):
                continue
            placement.bind_on_claim(db, j, node, bindings)
            need_cpu, need_mem = float(res.get("cpu", 1)), float(res.get("mem_gb", 1.0))
            # the version the node's release carries, which its certification is on: never a canary or promotion it has not
            # installed yet (the channel moves first, the node's release after it)
            if j["module"] not in runs:
                runs[j["module"]] = node_runs(db, node, j["module"])
            ver = runs[j["module"]]
            # the runner gets a SpecEnvelope: the module's payload plus what the stage reserves and its inputs
            spec = envelope(db, j, ver, res, arts_box.get("arts") if j["depends_on"] else None, platform=node.get("platform"))
            gen = nv.states.get(j["module"], {}).get("generation", 0)
            # the job's latest checkpoint of this generation: the attempt resumes from it, on whichever node it runs
            ckpt = checkpoints.for_job(db, j) if checkpoints.limits(j["module"], j["stage"], ver) else None
            if ckpt:
                spec["resume"] = checkpoints.resume_of(ckpt)
            aid = db.x("INSERT INTO attempts(job_id,node_id,generation,release_id,cert_generation,state,granted_at,"
                       "expires_at,hard_deadline,phase,last_progress_at,module_version,resume_json) "
                       "VALUES(?,?,?,?,?,'live',?,?,?,'staging',?,?,?)",
                       (j["job_id"], nid, j["generation"], node["release_id"], gen, t,
                        t + C.LEASE_TTL, t + max(600, spec.get("timeout_s") or 1800), t, ver,
                        json.dumps({"from_attempt": ckpt["attempt_id"], "node_id": ckpt["node_id"], "digest": ckpt["digest"]})
                        if ckpt else None))
            db.x("UPDATE jobs SET state='leased' WHERE job_id=?", (j["job_id"],))
            db.x("INSERT OR IGNORE INTO attempt_phases VALUES(?, 'granted', ?)", (aid, t))
            nv.free_cpu -= need_cpu
            nv.free_mem -= need_mem
            for p, k in (res.get("pools") or {}).items():
                nv.pool_use[p] = nv.pool_use.get(p, 0) + int(k)
            nv.gpu_use += modcalls.job_uses_gpu(j["module"], res, node.get("platform"))
            if nv.site and res.get("network") == "heavy":
                nv.site["heavy_running"] += 1                 # the site's budget of network-heavy jobs (sites.py)
            rtc, cls = modcalls.stage_rtc(j["module"], j["stage"])
            if rtc and cls:
                nv.exclusive_live[cls] = nv.exclusive_live.get(cls, 0) + 1    # D71: one per class, this claim's too
            nv.granted += 1
            per_campaign[j["campaign_id"]] = per_campaign.get(j["campaign_id"], 0) + 1
            grant = {"attempt_id": aid, "job_id": j["job_id"], "job_key": j["job_key"],
                     "generation": j["generation"], "kind": j["kind"], "module": j["module"],
                     "issued_at": t, "expires_at": t + C.LEASE_TTL,
                     "hard_deadline": t + max(600, spec.get("timeout_s") or 1800), "spec": spec}
            names = modcalls.stage_secrets(j["module"], j["stage"])
            if names:                       # only for the stage that lists them; never in spec.json, never stored
                from . import modsecrets
                grant["secrets"] = modsecrets.for_job(db, j["module"], names, nid)
            images = jl(j.get("images_json"), [])
            if images:
                grant["images"] = images
            if rtc:                         # D71: the agent releases it (preempt_rtc) instead of slowing it
                grant["run_to_completion"] = True
            if ckpt:                        # the job resumes from its checkpoint: the agent stages these files
                grant["checkpoint"] = {"files": jl(ckpt["files_json"], [])}
            over = _campaign_settings(db, j, cache=bindings) if j.get("campaign_id") else {}
            if over:                        # the campaign's values of the module's own keys, over the node's (its runners)
                grant["settings"] = over
            grants.append(grant)
    for g in grants:
        db.event("granted", node_id=nid, job_id=g["job_id"], attempt_id=g["attempt_id"], reason=g["module"], module=g["module"])
    return {"grants": grants}


# ---------------------------------------------------------------- attempt outcomes
def _end_attempt(db: DB, attempt_id: int, state: str, reason: str, count_failure: bool, failure: dict | None = None):
    """End an attempt and move its job on. `failure` (fail()): the runner's declared failure, kept on the job; with
    `final` set the job can never succeed and ends `failed` at once, whatever retries its stage has left."""
    a = db.one("SELECT * FROM attempts WHERE attempt_id=?", (attempt_id,))
    if not a:
        return None
    db.x("UPDATE attempts SET state=?, end_reason=?, ended_at=? WHERE attempt_id=?", (state, reason, now(), attempt_id))
    j = db.one("SELECT * FROM jobs WHERE job_id=?", (a["job_id"],))
    current = bool(j and a["generation"] == j["generation"] and j["state"] in ("pending", "leased"))
    if count_failure and failure and current:
        db.x("UPDATE jobs SET failure_json=? WHERE job_id=?", (json.dumps(failure), j["job_id"]))
    final = bool(count_failure and failure and failure.get("final") and current)
    if count_failure and j and j["kind"] == "golden":
        # a golden job only ever runs on one host, so the >=2-hosts job quarantine never applies; count
        # failures per (node, module) across golden sets instead (TLA+ review F6)
        st = node_modules(db.one("SELECT modules_json FROM nodes WHERE node_id=?", (a["node_id"],))).get(j["module"], {})
        gf = int(st.get("golden_failures") or 0) + 1
        # a golden the module's own runner says can never succeed fails certification here at once: retrying it cannot
        # pass, and ending it quietly would let a module skip its goldens (a host fault keeps the per-node count)
        if final and failure.get("fault") != "host":
            db.x("UPDATE jobs SET state='failed', generation=generation+1 WHERE job_id=?", (j["job_id"],))
            _golden_failed(db, a["node_id"], j["module"], gf, f"{failure.get('code') or reason}, which it declares "
                           "can never succeed")
            return a
        if gf >= C.MAX_GOLDEN_FAILURES:
            _golden_failed(db, a["node_id"], j["module"], gf, reason)
            return a
        _set_module_state(db, a["node_id"], j["module"], golden_failures=gf)
    if final and j["kind"] != "golden":
        _fail_job(db, j, failure)
        return a
    if j and j["state"] == "leased":
        others = db.one("SELECT COUNT(*) n FROM attempts WHERE job_id=? AND state='live'", (j["job_id"],))["n"]
        if not others:
            if count_failure and not counts_against_job(reason):
                # the host's fault (a missing dependency, a wrong mode): placed elsewhere (FAILED_HERE), its retries untouched
                db.x("UPDATE jobs SET state='pending' WHERE job_id=?", (j["job_id"],))
            elif count_failure:
                fails = j["exec_failures"] + 1
                if j["kind"] != "golden" and (reason == "transient_limit" or not _retry_possible(db, {**j, "exec_failures": fails})):
                    # stages[].retry spent on every node that could run it (golden failures count per node: _golden_failed),
                    # or a transient failure that does not pass
                    db.x("UPDATE jobs SET state='quarantined', exec_failures=? WHERE job_id=?", (fails, j["job_id"]))
                    db.event("job_quarantined", job_id=j["job_id"], campaign_id=j["campaign_id"], reason=reason)
                else:
                    backoff = min(600, 15 * 2 ** (fails - 1))
                    db.x("UPDATE jobs SET state='pending', exec_failures=?, not_before=? WHERE job_id=?",
                         (fails, now() + backoff, j["job_id"]))
            else:
                extra = ", expirations=expirations+1" if state == "expired" else ""
                db.x(f"UPDATE jobs SET state='pending'{extra} WHERE job_id=?", (j["job_id"],))
    return a


def _fail_job(db: DB, j: dict, failure: dict):
    """The runner declared that the job can never succeed (failure.json `fault: "job"`, or `retryable: false`): the job
    ends `failed` now instead of spending its stage's retry on other nodes. Any other live attempt of it is revoked."""
    db.x("UPDATE jobs SET state='failed', exec_failures=exec_failures+1, generation=generation+1 WHERE job_id=?",
         (j["job_id"],))
    for o in db.q("SELECT attempt_id, node_id FROM attempts WHERE job_id=? AND state='live'", (j["job_id"],)):
        db.x("UPDATE attempts SET state='revoked', end_reason='job_failed', ended_at=? WHERE attempt_id=?",
             (now(), o["attempt_id"]))
        _push(db, o["node_id"], "revoke", o["attempt_id"])
    db.event("job_failed", job_id=j["job_id"], campaign_id=j["campaign_id"], module=j["module"],
             reason=failure_summary(failure)[:300])


def counts_against_job(reason: str) -> bool:
    """Whether a failure with this end reason spends the job's retries: its reason code says (contracts/reason_codes.py,
    counts_against_job); a reason without a code (a runner's own) counts."""
    from ..contracts import reason_codes as RC
    rc = RC.REGISTRY.get(RC.WIRE.get(reason, ""))
    return rc is None or rc.counts_against_job is not False


def _retry_possible(db: DB, j: dict) -> bool:
    """Can any ready node that serves the job's module (_module_serves), able to run its stage, still try it: its stage's
    retry (stages[].retry.max_attempts, for that node's platform) above the job's failures."""
    f = _job_facts(db, j)
    res = jl(j["resources_json"], {})
    from . import hostsessions
    for n in db.q("SELECT node_id, platform, release_id, modules_json, capacity_json, settings_json, doctor_json, facts_json "
                  "FROM nodes WHERE lifecycle='ready'"
                  + (" AND node_id=?" if j["target_node"] else ""), (j["target_node"],) if j["target_node"] else ()):
        if (predicates.retry_max(f, n["platform"]) > j["exec_failures"] and predicates.platform_fits(f, n["platform"])
                and _module_serves(n, f) and _pools_fit(n, res) and hostsessions.guests_fit(db, n, j["module"], res)):
            return True
    return False


def release(db: DB, node: dict, attempt_id: int, reason: str) -> dict:
    with db.tx():
        a = db.one("SELECT * FROM attempts WHERE attempt_id=? AND node_id=?", (attempt_id, node["node_id"]))
        if not a or a["state"] != "live":
            return {"ok": True, "noop": True}
        _end_attempt(db, attempt_id, "released", reason, count_failure=reason not in NON_FAILURE_RELEASES)
    db.event("released", node_id=node["node_id"], attempt_id=attempt_id, job_id=a["job_id"], reason=reason)
    return {"ok": True}


def _transient(db: DB, node: dict, attempt_id: int, failure: dict) -> bool:
    """A failure the runner calls transient: the attempt is released and the job retried after a growing wait, unless the
    job has had TRANSIENT_MAX of them in this generation, the first started over TRANSIENT_S ago: then it does not pass
    on its own, and fail() ends the attempt `transient_limit`. Whether it was released."""
    with db.tx():
        a = db.one("SELECT * FROM attempts WHERE attempt_id=? AND node_id=?", (attempt_id, node["node_id"]))
        if not a or a["state"] != "live":
            return True
        p = db.one("SELECT COUNT(*) n, MIN(granted_at) first FROM attempts WHERE job_id=? AND generation=? AND "
                   "end_reason='transient'", (a["job_id"], a["generation"]))
        n = p["n"] + 1
        if n >= TRANSIENT_MAX and now() - (p["first"] or a["granted_at"]) >= TRANSIENT_S:
            return False
        _end_attempt(db, attempt_id, "released", "transient", count_failure=False)
        db.x("UPDATE jobs SET not_before=? WHERE job_id=? AND generation=? AND state='pending'",
             (now() + min(600, 15 * 2 ** (n - 1)), a["job_id"], a["generation"]))
    db.event("released", node_id=node["node_id"], attempt_id=attempt_id, job_id=a["job_id"], reason="transient",
             failure=failure_summary(failure)[:300], transient_failures=n)
    return True


def fail(db: DB, node: dict, attempt_id: int, body: dict) -> dict:
    """A failed attempt. `fault` and `retryable` come from the runner's failure.json (runner protocol, "Exit codes"):
    - `transient` (or `retryable: true` with no fault) is no failure at all: the attempt is released, the job retried; one
      that keeps coming back (_transient) quarantines the job, and never trips a node's breaker;
    - `host` implicates this node (re-doctor) and sends the job elsewhere without spending its retries;
    - `job` means the job can never succeed: it never trips this node's breaker and the job ends `failed` at once,
      not retried and not quarantined (unless `retryable: true`, which keeps the stage's retry);
    - `retryable: false` ends the job `failed` at once whoever is at fault.
    The failure's reason and detail are kept on the job (failure_json) for its views and the module's campaign.tick."""
    _record_images(db, node, attempt_id, body)
    fault = body.get("fault") if body.get("fault") in ("job", "host", "transient") else None
    retryable = declared_retryable(body)
    transient = fault == "transient" or (retryable is True and fault is None)
    reason = "transient_limit" if transient else body.get("reason") or "exit_nonzero"
    if fault == "host" and reason not in HOST_FAILURES:
        reason = "doctor"
    final = (retryable is False and not transient) or (retryable is None and fault == "job" and reason not in AGENT_JOB_FAULTS)
    code, detail = declared_failure(body)
    failure = {"reason": reason, "code": code, "detail": detail or (body.get("stderr_tail") or "")[-1000:],
               "fault": fault, "retryable": retryable, "final": final, "attempt_id": attempt_id,
               "node_id": node["node_id"], "at": now()}
    if transient and _transient(db, node, attempt_id, failure):
        return {"ok": True}
    tripped = False
    with db.tx():
        a = db.one("SELECT * FROM attempts WHERE attempt_id=? AND node_id=?", (attempt_id, node["node_id"]))
        if not a or a["state"] not in ("live", "expired"):
            return {"ok": True, "noop": True}
        j = db.one("SELECT module FROM jobs WHERE job_id=?", (a["job_id"],))
        # a job that already failed on another host is the job's fault (e.g. a parameter combination
        # that crashes the tool), not this host's: it must not trip the breaker on healthy nodes
        job_fault = transient or fault == "job" or (final and fault != "host") or (reason not in HOST_FAILURES and bool(db.one(
            "SELECT 1 FROM attempts WHERE job_id=? AND node_id!=? AND state='failed'", (a["job_id"], node["node_id"]))))
        _end_attempt(db, attempt_id, "failed", reason, count_failure=True, failure=failure)
        n = db.one("SELECT breaker_failures b FROM nodes WHERE node_id=?", (node["node_id"],))["b"] + (0 if job_fault else 1)
        db.x("UPDATE nodes SET breaker_failures=? WHERE node_id=?", (n, node["node_id"]))
        tripped = n >= C.BREAKER_K or reason in HOST_FAILURES
        mstate = node_modules(db.one("SELECT modules_json FROM nodes WHERE node_id=?", (node["node_id"],))).get(
            (j or {}).get("module"), {}).get("state")
        if mstate == "golden_failed":
            tripped = False       # already out of service with its own alert; re-doctor would restart the loop
            db.x("UPDATE nodes SET breaker_failures=0 WHERE node_id=?", (node["node_id"],))
        if tripped and j and j["module"]:
            # back to doctor for that module: revoke it (ending its other live attempts on this node,
            # found by the state machine) and ask the agent to re-run doctor
            _revoke_quiet(db, node["node_id"], j["module"], f"breaker: {reason}")
            db.x("UPDATE nodes SET want_doctor=1, breaker_failures=0 WHERE node_id=?", (node["node_id"],))
    db.event("attempt_failed", node_id=node["node_id"], attempt_id=attempt_id, job_id=a["job_id"],
             reason=reason + (f" ({code})" if code and code != reason else "")
             + (" (job fault: not retried)" if final else " (job fault: failed on another host too)" if job_fault else ""),
             exit_code=body.get("exit_code"), stderr_tail=(body.get("stderr_tail") or "")[-2000:])
    if tripped:
        db.event("breaker_tripped", node_id=node["node_id"], reason=reason)
        _alert(db, "breaker", node["node_id"], f"{node['hostname']}: {n} failures (last: {reason}) -> re-doctor")
    return {"ok": True}


def _requeue_cache_dependents(db: DB, result_ids, except_job=None) -> int:
    """Jobs in other campaigns that reused a result through the result cache stand or fall with it: when
    the result stops being canonical (retry, dispute), they run again (found by the Hypothesis machine)."""
    n = 0
    for rid in result_ids:
        for dj in db.q("SELECT job_id FROM jobs WHERE canonical_result_id=? AND state='done' "
                       "AND job_id IS NOT ?", (rid, except_job)):
            db.x("UPDATE jobs SET state='pending', generation=generation+1, canonical_result_id=NULL, done_at=NULL, "
                 "exec_failures=0, not_before=0 WHERE job_id=?", (dj["job_id"],))
            n += 1
    if n:
        reopen_campaigns(db)
    return n


def reopen_campaigns(db: DB):
    """A finished campaign whose jobs were requeued (dispute, conviction, retry) runs again: claim only
    serves running campaigns. The owning module sees the requeued jobs in its next tick."""
    db.x("UPDATE campaigns SET state='running', finished_at=NULL WHERE state='done' AND campaign_id IN "
         "(SELECT campaign_id FROM jobs WHERE state='pending' AND campaign_id IS NOT NULL)")


def _dispute_parties(j: dict) -> set:
    d = jl(j["dispute_json"], {}) or {}
    return set(d.get("nodes", [])) if d.get("results") else set()


CERTIFYING_GRACE_S = 1800.0


def _can_serve(st: dict) -> bool:
    """Will this module state be given non-golden work (soon)? Certified, or certifying recently: a node
    stuck certifying never is, so it must not keep a replica or a dispute waiting (TLA+ finding F5)."""
    if st.get("state") == "certified":
        return True
    return st.get("state") == "certifying" and now() - (st.get("certifying_since") or st.get("at") or 0) < CERTIFYING_GRACE_S


def _node_pools(node: dict):
    """Pools a node may be scheduled against: its report (none until its first heartbeat), except that pools provided
    only by services the owner disabled on the node are zero, whatever it reports (e.g. it can see a VM another agent
    on the same machine runs), and so are the agent's container pools where the owner set containers = off. A node never
    counts more macOS guests than macOS runs at once, whatever it reports."""
    from . import containers, hostsessions
    cap = (jl(node.get("capacity_json"), {}) or {}).get("pools") or {}
    if hostsessions.GUEST_POOL in cap:
        cap = {**cap, hostsessions.GUEST_POOL: min(int(cap[hostsessions.GUEST_POOL] or 0), hostsessions.MAX_GUESTS_LIVE)}
    off = modcalls.pools_of_disabled(node_disabled_services(node)) | containers.pools_off(node)
    return {**cap, **{p: 0 for p in off}} if off else cap


def _node_pools_possible(node: dict) -> dict:
    """The pools a node could run work against: _node_pools, and those a stopped on-demand container runtime offers once
    it starts (containers.startable). Placement's "could this node ever run it" (readiness, goldens, retries, replicas)
    counts them; claim grants only against _node_pools."""
    from . import containers
    pools = dict(_node_pools(node))
    for p, k in containers.startable(node).items():
        pools[p] = max(int(pools.get(p) or 0), k)
    return pools


def _pools_fit(node: dict, resources: dict | None) -> bool:
    """Could this node ever run a job with these resources? Its pools must hold what the job reserves or needs (a stopped
    on-demand container runtime's startable pools count: it starts for the work)."""
    res = resources or {}
    if not (res.get("pools") or res.get("needs_pools")):
        return True
    cap = _node_pools_possible(node)
    return all(int(cap.get(p, 0)) >= int(k) for p, k in (res.get("pools") or {}).items()) and \
        all(int(cap.get(p, 0)) > 0 for p in (res.get("needs_pools") or []))


def _eligible_nodes(db: DB, j: dict, exclude: set, cmp: dict | None = None) -> int:
    """Ready nodes that can serve the job's module (see _can_serve), fit its pools, hold its stage's capabilities and GPU
    APIs and run it where it may run (predicates.platform_fits: its stage, platforms, unit class and comparison class),
    outside `exclude`. `cmp`: the comparison class {scope, class} to use instead of the job's own dispute's (a replica
    about to be queued)."""
    from . import hostsessions
    res, f = jl(j["resources_json"], {}), _job_facts(db, j, cmp=cmp)
    return sum(1 for n in db.q("SELECT node_id, platform, modules_json, capacity_json, settings_json, doctor_json, facts_json FROM nodes "
                               "WHERE lifecycle='ready'")
               if n["node_id"] not in exclude and _can_serve((jl(n["modules_json"], {}) or {}).get(j["module"], {}))
               and _pools_fit(n, res) and hostsessions.guests_fit(db, n, j["module"], res)
               and predicates.capabilities_fit(f, predicates.node_capabilities(n, j["module"]))
               and predicates.gpu_apis_fit(f, n["platform"], predicates.node_gpu_apis(n))
               and predicates.platform_fits(f, n["platform"]))


def _scope_mix(module: str, version: str | None) -> str:
    """The mix a result compares within, from the module version that produced it (oarbank-sdk spec/manifest.md,
    `results.determinism_scope`: global, os, arch or platform; an unknown scope is the strictest)."""
    try:
        i = modcalls.info_for(module, version)
    except KeyError:
        try:
            i = modcalls.info(module)        # that version is no longer active: the current one decides
        except KeyError:
            return "any"
    return pf.scope_mix(i.manifest.results.determinism_scope)


def _cmp(*results: dict) -> dict | None:
    """The comparison class of results that are compared with each other: the strictest of their scopes, keyed by the
    first one's platform (results.platform: what it was produced on), or None when they compare globally."""
    mix = "any"
    for r in results:
        mix = pf.stricter(mix, _scope_mix(r["module"], r["module_version"]))
    if mix == "any" or not results[0]["platform"]:
        return None
    return {"scope": mix, "class": pf.class_key(results[0]["platform"], mix)}


def _comparable(a: dict, b: dict) -> bool:
    c = _cmp(a, b)
    return c is None or (bool(b["platform"]) and pf.class_key(b["platform"], c["scope"]) == c["class"])


def _register_artifacts(db: DB, res: dict, module: str | None = None) -> str | None:
    """Artifacts a stage uploaded (POST/PATCH /v1/uploads/<sha256>) become content-addressed datasets
    `art:<digest>` owned by the job's module; the result records each dataset id for the score stage. None, or a
    rejection reason."""
    for a in res["artifacts"]:
        files = a.get("files") or []
        if not a.get("name") or not files:
            return "bad_artifact"
        for f in files:
            if not db.one("SELECT 1 FROM blobs WHERE digest=?", (f.get("digest"),)):
                return "artifact_missing"
        did = "art:" + sha256_hex(json.dumps([module or ""] + sorted((f["path"], f["digest"]) for f in files)))[:24]
        db.x("INSERT OR IGNORE INTO datasets(dataset_id,kind,module,meta_json,files_json,created_at) VALUES(?,?,?,?,?,?)",
             (did, "artifact", module, json.dumps({"name": a["name"]}),
              json.dumps([{"path": f["path"], "digest": f["digest"], "size": f.get("size"), "origins": []} for f in files]), now()))
        a["dataset"] = did
    return None


def _maybe_replicate(db: DB, j: dict, node_id: str, cmp: dict | None, version: str | None, force: bool = False,
                     exclude: list | None = None):
    """Adaptive replication: re-run a deterministic sample of completed jobs on a different node,
    so a silently wrong node is caught statistically (a mismatch opens a quorum dispute). Never a job of a stage that
    does not compare (determinism none): two honest runs of it may differ. `force`: always (a result that resumed from
    another node's checkpoint, whose writer `exclude` names: the replica runs on a third node)."""
    if not modcalls.compares(j["module"], j["stage"], version):
        return
    from .settings import resolve as V
    # the module's rate when higher, and a running campaign's (which may only raise it) for that campaign's jobs
    rate = float(V.resolve(V.snapshot(db), None, "replica_rate", j["module"] or "", j.get("campaign_id"))["value"])
    if not force and (rate <= 0 or int(j["job_key"][:8], 16) / 0xFFFFFFFF >= rate):
        return
    if db.one("SELECT 1 FROM jobs WHERE kind='replica' AND job_key=?", (j["job_key"] + ":replica",)):
        return
    parties = [node_id, *(exclude or [])]
    if not _eligible_nodes(db, j, set(parties), cmp or {}):
        return                # nobody else could run it: it would sit pending forever (TLA+ finding F3)
    # a replica stays in its original's unit of work (D33) and compares within the original's class
    db.x("INSERT INTO jobs(job_key,dataset_id,kind,priority,state,spec_json,datasets_json,created_at,module,resources_json,"
         "dispute_json,name,stage,spec_version,placement_unit,platforms_json,group_key) "
         "VALUES(?,?,'replica',?,'pending',?,?,?,?,?,?,?,?,?,?,?,?)",
         (j["job_key"] + ":replica", j["dataset_id"], (j["priority"] or 0) - 1, j["spec_json"],
          j["datasets_json"], now(), j["module"], j["resources_json"],
          json.dumps({"nodes": parties, "replica_of": j["job_id"], **(cmp or {})}),
          f"replica of {j['job_id']}", j["stage"], j["spec_version"], j["placement_unit"], j["platforms_json"], j["group_key"]))
    db.event("replica_queued", job_id=j["job_id"], node_id=node_id)


def _check_replica(db: DB, rj: dict, rid: int, node_id: str, digest, value, post: list):
    """A replica finished: compare with the original job's canonical result; disagree -> dispute."""
    orig_id = (jl(rj["dispute_json"], {}) or {}).get("replica_of")
    oj = db.one("SELECT * FROM jobs WHERE job_id=?", (orig_id,)) if orig_id else None
    if not oj or oj["state"] != "done" or not oj["canonical_result_id"]:
        return
    can = db.one("SELECT * FROM results WHERE result_id=?", (oj["canonical_result_id"],))
    mine = db.one("SELECT module_version FROM results WHERE result_id=?", (rid,))
    if not (modcalls.compares(oj["module"], oj["stage"], can["module_version"])
            and modcalls.compares(rj["module"], rj["stage"], mine["module_version"])):
        db.event("replica_not_compared", job_id=oj["job_id"], node_id=node_id)   # the stage stopped comparing meanwhile
        return
    if not _differs(oj, can, value, digest):
        db.event("replica_match", job_id=oj["job_id"], node_id=node_id)
        return
    db.x("UPDATE results SET canonical=0, accepted=0, reason='disputed' WHERE result_id=?", (can["result_id"],))
    _requeue_cache_dependents(db, [can["result_id"]], oj["job_id"])
    _requeue_dependents(db, oj["job_id"], "replica disagrees with the call result")
    rd = jl(rj["dispute_json"], {}) or {}
    db.x("UPDATE jobs SET state='pending', generation=generation+1, canonical_result_id=NULL, done_at=NULL, dispute_json=? "
         "WHERE job_id=?", (json.dumps({"nodes": [can["node_id"], node_id], "results": [can["result_id"], rid],
                                        **{k: rd[k] for k in ("scope", "class") if rd.get(k)}}), oj["job_id"]))
    post.append(lambda: _alert(db, f"dispute:{oj['job_id']}", node_id,
                               f"replica of job {oj['job_id']} disagrees with the canonical result; tie-break queued"))


def invalidate_node_results(db: DB, node_id: str, reason: str):
    """A node convicted of nondeterminism: every canonical result it produced is recomputed elsewhere, and so is every one
    that resumed from a checkpoint it wrote (whose checkpoints are dropped)."""
    rows = db.q("SELECT j.job_id FROM jobs j JOIN results r ON r.result_id=j.canonical_result_id "
                "WHERE j.state='done' AND j.kind IN ('eval','call') AND r.node_id=?", (node_id,))
    rows += [{"job_id": jid} for jid in checkpoints.invalidate(db, node_id) if jid not in {r_["job_id"] for r_ in rows}]
    for r_ in rows:
        db.x("UPDATE jobs SET state='pending', generation=generation+1, canonical_result_id=NULL, done_at=NULL, "
             "exec_failures=0, not_before=0 WHERE job_id=?", (r_["job_id"],))
        db.x("UPDATE results SET canonical=0 WHERE job_id=?", (r_["job_id"],))
        _requeue_dependents(db, r_["job_id"], f"call result invalidated: {reason}")
    reopen_campaigns(db)
    db.event("results_invalidated", node_id=node_id, reason=f"{len(rows)} jobs requeued: {reason}")
    return len(rows)


def _differs(job, prior: dict, value, d_new) -> bool:
    """Do two results for the same job disagree? The module's digests decide when both exist (a measured
    value, e.g. a benchmark's throughput, may differ between honest runs); otherwise the values to 6 dp.
    d_new: the module's digest of the new result (from result.evaluate)."""
    if prior["digest"] and d_new:
        return prior["digest"] != d_new
    return prior["value"] is not None and value is not None and f"{prior['value']:.6f}" != f"{value:.6f}"


@dataclass
class _Evaluation:
    """The module's verdict on one completion, obtained before the write transaction."""
    job_id: int
    dep_result_id: int | None       # the call result a score stage was merged with (None: none/not staged)
    result: dict                    # what is stored: the merged result for score stages
    ok: bool
    reason: str
    value: float | None
    digest: str | None
    digest_version: int | None
    fields: dict
    golden_ok: bool | None
    problem: str | None = None      # why the payload is unfit for campaign.tick (result_invalid), or the pin check failed
    bootstrap: bool = False         # judged by the host's pin check (a bootstrap stage's job), not by the module
    pinned: tuple = ()              # a bootstrap job's datasets (oarbank-sdk PinnedDataset), registered when it is accepted
    exempt: bool = False            # its stage needs no certification (Manifest.certification_exempt): no certification fence


def _pre_evaluate(db: DB, attempt_id: int, res: dict) -> "_Evaluation | None":
    """Ask the module about a completion outside the DB lock. The verdict is a pure function of
    (module, spec, result, dependency result), so it stays valid unless the dependency changed, which the
    transaction re-checks. Raises ModuleUnavailable / ModuleError (module faults)."""
    a = db.one("SELECT a.job_id, a.module_version, n.platform FROM attempts a LEFT JOIN nodes n ON n.node_id=a.node_id "
               "WHERE a.attempt_id=?", (attempt_id,))
    j = db.one("SELECT * FROM jobs WHERE job_id=?", (a["job_id"],)) if a else None
    if not j:
        return None
    # judged by the version that ran it (still active), else by the current version
    ver = a["module_version"] if a["module_version"] and (j["module"], a["module_version"]) in modcalls.VERSIONS else None
    try:
        man = modcalls.info_for(j["module"], ver).manifest
    except KeyError:
        man = None                     # not in the catalogue: the module call below reports it unavailable
    if man is not None and man.is_bootstrap(j["stage"]):
        return _bootstrap_verdict(db, j["job_id"], man, res)
    dep_id, merged, arts = None, res, None
    dep = _dep_result(db, j) if j["depends_on"] else None
    if dep:
        dep_id = dep["result_id"]
        dres = jl(dep["result_json"], {}) or {}
        arts = dres.get("artifacts")
        head = modcalls.info_for(j["module"], ver).chain
        merged = modcalls.merge(db, j["module"], {head[0] if head else "head": dres, j["stage"]: res}, ver)
    spec = envelope(db, j, ver, None, arts, platform=a["platform"])
    v = modcalls.evaluate(db, j["module"], spec, merged, spec["stage"], ver)
    gok = None
    if j["kind"] == "golden":
        gok = modcalls.golden_ok(db, j["module"], (jl(j["spec_json"], {}) or {}).get("expected") or {}, merged, v.digest, ver)
    ok, reason, problem = v.ok, v.reason, None
    if ok and j["kind"] == "eval" and modcalls.tick_results(j["module"], ver):
        # campaign.tick delivers this payload: nothing invalid or oversized may become canonical (sdk-1.3.md, #3)
        problem = modcalls.payload_problem(j["module"], ver, (merged or {}).get("payload"))
        if problem:
            ok, reason = False, "result_invalid"
    return _Evaluation(j["job_id"], dep_id, merged, ok, reason, v.value, v.digest, v.digest_version, v.fields, gok, problem,
                       exempt=j["kind"] != "golden" and man is not None and man.certification_exempt(j["stage"]))


def _bootstrap_verdict(db: DB, job_id: int, man, res: dict) -> _Evaluation:
    """The host's verdict on a bootstrap job's result (docs/design/bootstrap-stages.md): no module code reads it. It must
    be exactly pinned datasets of the version that ran it (oarbank-sdk Manifest.bootstrap_problem), with every file a blob
    the coordinator holds at the size it measured on upload. What is stored is the envelope's identity, the empty
    payload and the artifacts; `effective` and `provenance` are dropped."""
    arts, missing = [], None
    for a in res.get("artifacts") or []:
        files = []
        for f in a.get("files") or []:
            b = db.one("SELECT size FROM blobs WHERE digest=?", (f.get("digest"),))
            if b is None:
                missing = missing or f"artifact {a.get('name')!r}: {f.get('path')} was never uploaded"
            files.append({"path": f.get("path"), "digest": f.get("digest"), "size": b["size"] if b else f.get("size")})
        arts.append({"name": a.get("name"), "files": files})
    stored = {k: res.get(k) for k in ("envelope", "schema", "module_version", "protocol")} | {"payload": {}, "artifacts": arts}
    if missing:
        return _Evaluation(job_id, None, stored, False, "artifact_missing", None, None, None, {}, None, missing, bootstrap=True)
    problem = man.bootstrap_problem(res.get("payload"), arts)
    if problem:
        return _Evaluation(job_id, None, stored, False, "pin_mismatch", None, None, None, {}, None, problem, bootstrap=True)
    return _Evaluation(job_id, None, stored, True, "ok", None, None, None, {}, None, bootstrap=True,
                       pinned=tuple(man.pin_of(a["files"]) for a in arts))


def _register_pinned(db: DB, module: str, pins, node_id: str, job_id: int, post: list):
    """Register a bootstrap job's pinned datasets, owned by its module, exactly as pinned. A dataset already registered
    with the same contents stays; one with other contents (an operator's registration, say) is never overwritten: the
    alert pinned_dataset_conflict:<id> names it."""
    for p in pins:
        files, meta = p.dataset_files(), dict(p.meta)
        ex = db.one("SELECT * FROM datasets WHERE dataset_id=?", (p.dataset_id,))
        if ex is None:
            db.x("INSERT INTO datasets(dataset_id,kind,module,meta_json,files_json,created_at,platform) VALUES(?,?,?,?,?,?,?)",
                 (p.dataset_id, p.kind, module, json.dumps(meta), json.dumps([{**f, "origins": []} for f in files]), now(),
                  p.platform))
            db.event("dataset_imported", actor="bootstrap", node_id=node_id, job_id=job_id, reason=p.dataset_id, module=module)
            continue
        if not datasets.holds_pin(ex, module, p):
            post.append(lambda p=p, ex=ex: _alert(
                db, f"pinned_dataset_conflict:{p.dataset_id}", f"module:{module}",
                f"{module}: bootstrap job {job_id} brought pinned dataset {p.dataset_id}, but a dataset of "
                f"{ex['module'] or 'the operator'} (kind {ex['kind']}) with other files is registered under that id; it was "
                "left as it is: delete it so the next bootstrap job registers the pinned one"))


def _await_module(db: DB, attempt_id: int, e: Exception):
    """A completion arrived while its module cannot evaluate it: keep the attempt's lease (and exempt it
    from the hard deadline) so the agent's outbox can redeliver it; charge nothing to anyone (S15)."""
    t = now()
    with db.tx():
        db.x("UPDATE attempts SET phase='awaiting_module', expires_at=MAX(expires_at, ?) WHERE attempt_id=? "
             "AND state IN ('live','expired')", (t + AWAIT_MODULE_TTL, attempt_id))
        db.event("module_fault", attempt_id=attempt_id, reason=str(e)[:300], module=getattr(e, "module", None))
    retry = getattr(e, "retry_after", 5.0)
    raise ApiError(503, "module_unavailable", str(e)[:300], headers={"Retry-After": str(max(1, int(retry)))})


def _record_images(db: DB, node: dict, attempt_id: int, body: dict):
    """The container set images the attempt ran (the agent's report, whatever the outcome): each digest's first run
    per module is recorded and audited (modimages.record_runs)."""
    if not body.get("images"):
        return
    a = db.one("SELECT j.module FROM attempts a JOIN jobs j ON j.job_id=a.job_id WHERE a.attempt_id=? AND a.node_id=?",
               (attempt_id, node["node_id"]))
    if a:
        from . import modimages
        with db.tx():
            modimages.record_runs(db, a["module"], node["node_id"], attempt_id, body["images"])


def complete(db: DB, node: dict, attempt_id: int, body: dict) -> dict:
    ik = body.get("idempotency_key") or f"att-{attempt_id}-complete"
    _record_images(db, node, attempt_id, body)
    res = body.get("result") or {}
    post = []
    prev = db.one("SELECT response_json FROM idempotency WHERE key=?", (ik,))    # cheap optimistic check
    if prev:
        return json.loads(prev["response_json"])
    t_received = now()
    if db.one("SELECT 1 FROM results WHERE attempt_id=?", (attempt_id,)) is None:
        try:
            ev = _pre_evaluate(db, attempt_id, res)
        except (ModuleUnavailable, ModuleError) as e:
            _await_module(db, attempt_id, e)
    else:
        ev = None                      # a duplicate: answered from the stored row below
    with db.tx():
        # idempotency check, fencing, acceptance, revocation/quarantine and the stored response all
        # commit atomically: a crash can never leave a half-applied completion behind.
        prev = db.one("SELECT response_json FROM idempotency WHERE key=?", (ik,))
        if prev:
            return json.loads(prev["response_json"])
        # one result per attempt: a re-report under a different key gets the original verdict
        # (found by the Hypothesis state machine: it used to crash on the UNIQUE constraint)
        dup = db.one("SELECT accepted, canonical, reason FROM results WHERE attempt_id=?", (attempt_id,))
        if dup:
            return {"accepted": bool(dup["accepted"]), "canonical": bool(dup["canonical"]),
                    "reason": dup["reason"], "duplicate": True}
        a = db.one("SELECT * FROM attempts WHERE attempt_id=?", (attempt_id,))
        if not a or a["node_id"] != node["node_id"]:
            raise ApiError(404, "lease_lost", str(attempt_id))
        j = db.one("SELECT * FROM jobs WHERE job_id=?", (a["job_id"],))
        node = db.one("SELECT * FROM nodes WHERE node_id=?", (node["node_id"],))
        spec = jl(j["spec_json"], {})
        mstate = node_modules(node).get(j["module"], {})
        reason, accepted, canonical = "ok", 1, 0
        if j["stage"]:
            spec["stage"] = j["stage"]
        stage_problem = None
        dep = _dep_result(db, j) if j["depends_on"] else None
        if ev is None or ev.job_id != j["job_id"] or ev.dep_result_id != (dep["result_id"] if dep else None):
            # the dependency changed between evaluation and commit (a demoted call): evaluate again
            raise ApiError(503, "reevaluate", "the stage input changed during evaluation", headers={"Retry-After": "1"})
        boot = ev.bootstrap
        if j["depends_on"]:
            # a tail-stage result stands on its head's result: same input, merged into one canonical result
            if not dep:
                stage_problem = "input_missing"
            elif ev.digest and dep["digest"] and ev.digest != dep["digest"]:
                stage_problem = "input_mismatch"
            res = ev.result
        elif boot:
            res = ev.result                     # only pinned datasets: no `art:` datasets, nothing else stored
        elif res.get("artifacts") is not None:
            stage_problem = _register_artifacts(db, res, j["module"])
        ok, why = ev.ok, ev.reason
        if stage_problem:
            ok, why = False, stage_problem
        if a["state"] not in ("live", "expired"):
            # failed / released / revoked attempts are closed; only a live or merely expired (e.g. slept)
            # attempt may deliver a result (found by the Hypothesis state machine)
            reason, accepted = "attempt_closed", 0
        elif j["state"] in ("cancelled", "quarantined", "failed"):
            # a settled job is not revived by a late result (TLA+ finding F2, stranded-dispute case)
            reason, accepted = {"cancelled": "job_cancelled", "quarantined": "job_quarantined", "failed": "job_failed"}[j["state"]], 0
        elif node["node_id"] in _dispute_parties(j):
            # a party to the job's dispute never casts the tie-break vote (TLA+ finding F2)
            reason, accepted = "dispute_party", 0
        elif node["lifecycle"] in ("quarantined", "retired"):
            # a late result from a node convicted in the meantime (e.g. it slept through the verdict)
            reason, accepted = {"quarantined": "node_quarantined", "retired": "node_retired"}[node["lifecycle"]], 0
        elif a["generation"] != j["generation"]:
            reason, accepted = "stale_generation", 0
        elif j["kind"] != "golden" and not (boot or ev.exempt) and a["cert_generation"] != mstate.get("generation"):
            # a result of a stage that needs no certification never depended on it: a bootstrap result's pins decide,
            # another's the module's verdict (a revocation ends its attempt)
            reason, accepted = "release_invalid", 0
        elif not ok:
            reason, accepted = why, 0
        value = ev.value if accepted else None
        db.x("INSERT OR IGNORE INTO attempt_phases VALUES(?, 'completion_received', ?)", (attempt_id, t_received))
        db.x("INSERT OR IGNORE INTO attempt_phases VALUES(?, 'verdict', ?)", (attempt_id, now()))
        # comparisons use what the result was produced on and by, not the node's or catalog's state at comparison time
        mine = {"node_id": node["node_id"], "platform": node.get("platform"), "module": j["module"],
                "module_version": a.get("module_version") or modcalls.version_of(j["module"])}
        rid = db.x("INSERT INTO results(job_key,job_id,attempt_id,node_id,accepted,canonical,reason,at,module,module_version,"
                   "value,digest,digest_version,fields_json,result_json,platform) VALUES(?,?,?,?,?,0,?,?,?,?,?,?,?,?,?,?)",
                   (j["job_key"], j["job_id"], attempt_id, node["node_id"], accepted, reason, now(), j["module"],
                    mine["module_version"], value, ev.digest, ev.digest_version, json.dumps(ev.fields), json.dumps(res), mine["platform"]))
        if accepted and j["kind"] == "golden" and j["state"] == "done":
            # a second late golden result (both attempts expired, both reported): the job is settled
            reason, accepted = "job_done", 0
            db.x("UPDATE results SET accepted=0, reason=? WHERE result_id=?", (reason, rid))
        elif accepted and j["kind"] == "golden":
            exp = spec.get("expected") or {}
            if not ev.golden_ok:
                reason, accepted = "golden_mismatch", 0
                db.x("UPDATE results SET accepted=0, reason=? WHERE result_id=?", (reason, rid))
                db.x("UPDATE jobs SET state='done', done_at=?, canonical_result_id=? WHERE job_id=?", (now(), rid, j["job_id"]))
                _end_attempt(db, attempt_id, "completed", "golden_mismatch", count_failure=False)
                got = {k: res.get(k) for k in exp}
                post.append(lambda: revoke_module(db, node["node_id"], j["module"],
                                                  f"golden {j['name']} mismatch: got {got}, want {exp}"))
            else:
                canonical = 1
        elif accepted and j["state"] == "done":
            can = db.one("SELECT * FROM results WHERE result_id=?", (j["canonical_result_id"],))
            accepted, reason = 0, "job_done"
            db.x("UPDATE results SET accepted=0, reason=? WHERE result_id=?", (reason, rid))
            if not (modcalls.compares(j["module"], j["stage"], mine["module_version"])
                    and (not can or modcalls.compares(j["module"], j["stage"], can["module_version"]))):
                pass                                    # a stage that does not compare: a late result is never compared
            elif can and can["node_id"] == node["node_id"] and _differs(j, can, value, ev.digest):
                # the same node gave two different answers for one job: it convicts itself
                reason = "self_inconsistent"
                db.x("UPDATE results SET reason=? WHERE result_id=?", (reason, rid))
                post.append(lambda: quarantine(db, node["node_id"],
                                               f"nondeterminism: two different results for job {j['job_id']}"))
            elif can and not _comparable(can, mine):
                db.event("replica_other_platform", node_id=node["node_id"], job_id=j["job_id"])   # not comparable
            elif can and _differs(j, can, value, ev.digest):
                # Replicas disagree. Don't blame whoever reported later: trust neither, exclude both
                # nodes and requeue for a tie-break on a third node (BOINC-style quorum).
                reason = "disputed"
                db.x("UPDATE results SET canonical=0, accepted=0, reason='disputed' WHERE result_id IN (?,?)",
                     (can["result_id"], rid))
                _requeue_cache_dependents(db, [can["result_id"]], j["job_id"])
                _requeue_dependents(db, j["job_id"], "call result disputed")
                # the generation bump fences every outstanding attempt, e.g. a party's older duplicate (F2)
                db.x("UPDATE jobs SET state='pending', generation=generation+1, canonical_result_id=NULL, done_at=NULL, "
                     "dispute_json=? WHERE job_id=?", (json.dumps({"nodes": [can["node_id"], node["node_id"]],
                                                     "results": [can["result_id"], rid],
                                                     **(_cmp(mine, can) or {})}),
                                                     j["job_id"]))
                post.append(lambda: _alert(db, f"dispute:{j['job_id']}", node["node_id"],
                                           f"job {j['job_id']} ({j['module']}): replicas disagree; tie-break queued"))
            else:
                db.event("replica_match", node_id=node["node_id"], job_id=j["job_id"])
        elif accepted:
            canonical = 1
        if canonical and (jl(j["dispute_json"], {}) or {}).get("results"):
            d = jl(j["dispute_json"], {})
            rows = [db.one("SELECT * FROM results WHERE result_id=?", (r_,)) for r_ in d.get("results", [])]
            agree = [r_ for r_ in rows if r_ and not _differs(j, r_, value, ev.digest)]
            disagree = [r_ for r_ in rows if r_ and _differs(j, r_, value, ev.digest)]
            if agree:
                # majority found: the disagreeing node(s) produced the wrong answer
                for r_ in disagree:
                    post.append(lambda nid_=r_["node_id"]: quarantine(db, nid_, f"nondeterminism: outvoted on job {j['job_id']}"))
                db.x("UPDATE jobs SET dispute_json=NULL WHERE job_id=?", (j["job_id"],))
                db.event("dispute_resolved", job_id=j["job_id"], node_id=node["node_id"],
                         reason=f"agrees with {[r_['node_id'] for r_ in agree]}, outvoted {[r_['node_id'] for r_ in disagree]}")
            else:
                # three-way disagreement: widen the dispute and ask yet another node
                canonical, accepted, reason = 0, 0, "disputed"
                db.x("UPDATE results SET accepted=0, reason='disputed' WHERE result_id=?", (rid,))
                d["nodes"].append(node["node_id"])
                d["results"].append(rid)
                ready_nodes = db.one("SELECT COUNT(*) n FROM nodes WHERE lifecycle='ready'")["n"]
                if len(set(d["nodes"])) >= ready_nodes:
                    db.x("UPDATE jobs SET state='quarantined', dispute_json=? WHERE job_id=?", (json.dumps(d), j["job_id"]))
                    db.event("job_quarantined", job_id=j["job_id"], reason="no replica majority")
                else:
                    db.x("UPDATE jobs SET dispute_json=? WHERE job_id=?", (json.dumps(d), j["job_id"]))
                if a["state"] == "live":
                    _end_attempt(db, attempt_id, "completed", "disputed", count_failure=False)
                if len(set(d["nodes"])) >= ready_nodes:
                    for o in db.q("SELECT attempt_id, node_id FROM attempts WHERE job_id=? AND state='live'", (j["job_id"],)):
                        db.x("UPDATE attempts SET state='revoked', end_reason='job_quarantined', ended_at=? WHERE attempt_id=?",
                             (now(), o["attempt_id"]))
                        _push(db, o["node_id"], "revoke", o["attempt_id"])
                else:
                    # still leased while another attempt runs; pending only when nothing else is live (S5)
                    still = db.one("SELECT COUNT(*) n FROM attempts WHERE job_id=? AND state='live'", (j["job_id"],))["n"]
                    db.x("UPDATE jobs SET state=? WHERE job_id=?", ("leased" if still else "pending", j["job_id"]))
        if canonical and boot:
            _register_pinned(db, j["module"], ev.pinned, node["node_id"], j["job_id"], post)
        if canonical:
            db.x("UPDATE results SET canonical=1 WHERE result_id=?", (rid,))
            db.x("UPDATE jobs SET state='done', done_at=?, canonical_result_id=? WHERE job_id=?", (now(), rid, j["job_id"]))
            db.x("UPDATE attempts SET state='completed', end_reason='ok', ended_at=? WHERE attempt_id=?", (now(), attempt_id))
            for o in db.q("SELECT attempt_id, node_id FROM attempts WHERE job_id=? AND state='live' AND attempt_id!=?",
                          (j["job_id"], attempt_id)):
                db.x("UPDATE attempts SET state='revoked', end_reason='lost_race', ended_at=? WHERE attempt_id=?",
                     (now(), o["attempt_id"]))
                _push(db, o["node_id"], "revoke", o["attempt_id"])
            db.x("UPDATE nodes SET breaker_failures=0 WHERE node_id=?", (node["node_id"],))
            placement.harden(db, j["placement_unit"], mine["platform"])        # the unit's first result fixes its class (D33)
            checkpoints.drop(db, [j["job_id"]], "the job is done")
            if j["kind"] == "call" or (j["kind"] == "eval" and not j["depends_on"]):
                # a result resumed from another node's checkpoint stands on that node too: always checked by a replica
                other = checkpoints.resumed_from_another_node(a)
                _maybe_replicate(db, j, node["node_id"], _cmp(mine), mine["module_version"], force=bool(other),
                                 exclude=[other] if other else [])
            elif j["kind"] == "replica":
                _check_replica(db, j, rid, node["node_id"], ev.digest, value, post)
        elif a["state"] == "live":
            # a wrong-mode run implicates the host and an invalid payload the job: failed attempts (consistent with
            # exec_failures); whether one spends the job's retries is its reason code's (counts_against_job)
            failed = reason in ("mode_mismatch", "result_invalid", "pin_mismatch")
            _end_attempt(db, attempt_id, "failed" if failed else "completed", reason, count_failure=failed)
        if reason in ("result_invalid", "pin_mismatch"):
            db.event(reason, node_id=node["node_id"], attempt_id=attempt_id, job_id=j["job_id"], reason=ev.problem)
        for fn in post:
            fn()
        if j["kind"] == "golden" and reason == "ok":
            _golden_done(db, node["node_id"], j["module"])
        db.event("completed", node_id=node["node_id"], attempt_id=attempt_id, job_id=j["job_id"], campaign_id=j["campaign_id"],
                 reason=reason, module=j["module"], value=value)
        resp = {"accepted": bool(accepted), "canonical": bool(canonical), "reason": reason}
        db.x("INSERT OR REPLACE INTO idempotency VALUES(?,?,?)", (ik, json.dumps(resp), now()))
    return resp


def append_log(attempt_id: int, node: dict, db: DB, text: bytes):
    a = db.one("SELECT node_id FROM attempts WHERE attempt_id=?", (attempt_id,))
    if not a or a["node_id"] != node["node_id"]:
        raise ApiError(404, "lease_lost", str(attempt_id))
    C.ATTEMPT_LOG_DIR.mkdir(parents=True, exist_ok=True)
    with open(C.ATTEMPT_LOG_DIR / f"{attempt_id}.log", "ab") as f:
        f.write(text[-65536:])


# ---------------------------------------------------------------- reaper + alerts
def _stranded_disputes(db: DB) -> list[dict]:
    """Pending disputed jobs that no node can ever tie-break: every ready node that is certified (or
    certifying) for the module is already party to the dispute. Waiting would never settle them."""
    out = []
    for j in db.q("SELECT * FROM jobs WHERE state='pending' AND dispute_json IS NOT NULL"):
        d = jl(j["dispute_json"], {}) or {}
        if not d.get("results"):
            continue
        if not _eligible_nodes(db, j, set(d.get("nodes", []))):
            out.append(j)
    return out


def _goldens_waiting(db: DB, node_id: str, module: str) -> str:
    """Why a node's goldens may not have run: the secrets their stages receive that have no value for the node, the
    unregistered datasets they name, and whether the module pins them (a bootstrap job brings those)."""
    from . import modsecrets
    goldens = db.q("SELECT datasets_json, stage FROM jobs WHERE target_node=? AND kind='golden' AND module=? "
                   "AND state='pending'", (node_id, module))
    unset = sorted(set(modsecrets.missing_for(db, module, sorted({n for j in goldens
                                                                  for n in modcalls.stage_secrets(module, j["stage"])}),
                                              node_id)))
    out = f"; its goldens wait for secrets {', '.join(unset)} (oarbank secret set)" if unset else ""
    missing = sorted({d for j in goldens for d in placement.unregistered(db, j)})
    if not missing:
        return out
    i = modcalls.CATALOG.get(module)
    pinned = [d for d in missing if i and i.manifest.datasets.pin(d)]
    out += f"; its goldens wait for unregistered datasets {', '.join(missing)}"
    if pinned:
        stages = [st.name for st in i.manifest.stages if st.bootstrap]
        out += f" ({', '.join(pinned)} pinned: a job of bootstrap stage {', '.join(stages)} brings them)"
    return out


def reap(db: DB):
    t = now()
    if (db.get_state("reaper_grace_until") or 0) > t:
        return                                  # just took over in a move: agents are still re-pointing to us
    with db.tx():
        for a in db.q("SELECT * FROM attempts WHERE state='live' AND expires_at<?", (t,)):
            _end_attempt(db, a["attempt_id"], "expired", "lease_expired", count_failure=False)
            db.event("expired", node_id=a["node_id"], attempt_id=a["attempt_id"], job_id=a["job_id"])
        for a in db.q("SELECT * FROM attempts WHERE state='live' AND hard_deadline<? "
                      "AND COALESCE(phase,'')!='awaiting_module'", (t,)):
            _end_attempt(db, a["attempt_id"], "killed", "timeout", count_failure=True)
            _push(db, a["node_id"], "revoke", a["attempt_id"])
            db.event("timeout", node_id=a["node_id"], attempt_id=a["attempt_id"], job_id=a["job_id"])
        for rj in db.q("SELECT * FROM jobs WHERE kind='replica' AND state='pending'"):
            rd = jl(rj["dispute_json"], {}) or {}
            if not _eligible_nodes(db, rj, set(rd.get("nodes", []))):
                db.x("UPDATE jobs SET state='cancelled', generation=generation+1 WHERE job_id=?", (rj["job_id"],))
                db.event("replica_dropped", job_id=rj["job_id"], reason="no other eligible node")
        # a score job whose call can never finish (cancelled / quarantined / failed) settles the same way (liveness)
        for dj in db.q("SELECT j.job_id, j.campaign_id, d.state dstate, d.failure_json dfailure FROM jobs j "
                       "JOIN jobs d ON d.job_id=j.depends_on "
                       "WHERE j.state='pending' AND d.state IN ('cancelled','quarantined','failed')"):
            # the call's failure is the evaluation's: its views and the module's campaign.tick show why
            db.x("UPDATE jobs SET state=?, generation=generation+1, failure_json=COALESCE(?, failure_json) "
                 "WHERE job_id=? AND state='pending'", (dj["dstate"], dj["dfailure"], dj["job_id"]))
            db.event("job_" + dj["dstate"], job_id=dj["job_id"], campaign_id=dj["campaign_id"], reason=f"its call job was {dj['dstate']}")
        checkpoints.reap(db)
        stranded = _stranded_disputes(db)
        for j in stranded:
            db.x("UPDATE jobs SET state='quarantined' WHERE job_id=? AND state='pending'", (j["job_id"],))
            db.event("job_quarantined", job_id=j["job_id"], campaign_id=j["campaign_id"],
                     reason="replicas disagree and no uninvolved node can break the tie")
        placed = placement.reap(db)
    for n in db.q("SELECT node_id, hostname, modules_json, capacity_json, settings_json FROM nodes WHERE lifecycle='ready'"):
        if not (jl(n["capacity_json"], {}) or {}).get("admit", True):
            continue          # yielding (user present, a protected app, schedule): not claiming, not stuck
        off = modstore.disabled_names(db, n)
        for mname, st in (jl(n["modules_json"], {}) or {}).items():
            if mname in off:
                _resolve_alert(db, f"certifying_stuck:{mname}", n["node_id"])   # off here: not stuck, never certifying
            elif st.get("state") == "certifying" and not _can_serve(st):
                # goldens that never finish (e.g. the Mac sleeps through every run) no longer block work (F5),
                # but the operator must hear about it (TLA+ review follow-up)
                _alert(db, f"certifying_stuck:{mname}", n["node_id"],
                       f"{n['hostname']}: {mname} has been certifying for over {int(CERTIFYING_GRACE_S // 60)} min"
                       + _goldens_waiting(db, n["node_id"], mname))
    run_pending_goldens(db)             # backstop: golden sets whose fetch failed or was interrupted
    for raise_, rule, subject, detail in placed:
        if raise_:
            _alert(db, rule, subject, detail, priority="high" if rule.startswith("placement_stranded") else "default")
        else:
            _resolve_alert(db, rule, subject)
    for j in stranded:
        _alert(db, f"dispute:{j['job_id']}", f"job:{j['job_id']}", f"job {j['job_id']} ({j['module']}): replicas disagree and no third "
               "node is available to break the tie; quarantined (retry it once another node is certified)")
    for n in db.q("SELECT * FROM nodes WHERE lifecycle NOT IN ('retired')"):
        hb = n["last_heartbeat_at"] or 0
        if hb and t - hb > C.OFFLINE_ALERT_AFTER:          # a sleeping Mac comes back within minutes (alerting.py)
            _alert(db, "node_offline", n["node_id"], f"{n['hostname']} offline for {int((t - hb) / 60)} min")
        elif hb and t - hb < C.OFFLINE_AFTER:
            _resolve_alert(db, "node_offline", n["node_id"])
    from . import alerting, listeners, protection
    listeners.tick(db, t)               # probes expire, statements follow module and grant changes, talkers age out
    protection.check_alerts(db, t)
    sites.tick(db, t)                   # unrenewed transfer leases expire; a silent node holds its site (sites.py)
    releases.note_awaiting(db)          # releases waiting for the owner's signature (a key pinned, a node gone, ...)
    alerting.promote_pending(db, t)


def _alert(db: DB, rule: str, subject: str, detail: str, priority="default"):
    """Open an alert under its rule's policy (coordinator/alerting.py): a rule with a pending period records the
    alert as pending and notifies only if it outlives it; repeated trips of one rule on one subject open a
    single `<rule>:flapping` alert instead of a stack of notifications."""
    from . import alerting, notify
    ex = db.one("SELECT * FROM alerts WHERE rule=? AND subject=? AND state IN ('open','pending')", (rule, subject))
    if ex:
        return
    pol, t = alerting.policy(rule), now()
    flap = pol.get("flap")
    if flap and alerting.trips(db, rule, subject, flap[1], t) + 1 >= flap[0]:
        frule = f"{rule}:flapping"
        db.x("INSERT INTO alerts(rule,subject,state,detail,opened_at,resolved_at,resolved_how) VALUES(?,?,'dismissed',?,?,?,?)",
             (rule, subject, detail, t, t, "collapsed into flapping"))
        if not db.one("SELECT 1 FROM alerts WHERE rule=? AND subject=? AND state='open'", (frule, subject)):
            n = alerting.trips(db, rule, subject, flap[1], t)
            fdetail = f"{detail} — {n} times in the last {int(flap[1] // 60)} min"
            db.x("INSERT INTO alerts(rule,subject,state,detail,opened_at,last_notified_at) VALUES(?,?,'open',?,?,?)",
                 (frule, subject, fdetail, t, t))
            db.event("alert_opened", reason=frule, node_id=subject if subject.startswith("n_") else None, detail=fdetail)
            notify.send(db, title=f"Oarbank: {frule}", message=fdetail, priority=priority)
        return
    if pol["pending_s"] > 0:
        db.x("INSERT INTO alerts(rule,subject,state,detail,opened_at) VALUES(?,?,'pending',?,?)", (rule, subject, detail, t))
        return
    db.x("INSERT INTO alerts(rule,subject,state,detail,opened_at,last_notified_at) VALUES(?,?,'open',?,?,?)",
         (rule, subject, detail, t, t))
    db.event("alert_opened", reason=rule, node_id=subject if subject.startswith("n_") else None, detail=detail)
    notify.send(db, title=f"Oarbank: {rule}", message=detail, priority=priority)


def _resolve_alert(db: DB, rule: str, subject: str):
    ex = db.one("SELECT * FROM alerts WHERE rule=? AND subject=? AND state IN ('open','pending')", (rule, subject))
    if not ex:
        return
    if ex["state"] == "pending":                   # cleared within its pending period: never notified
        db.x("UPDATE alerts SET state='dismissed', resolved_at=?, resolved_how='cleared while pending' WHERE alert_id=?",
             (now(), ex["alert_id"]))
        return
    db.x("UPDATE alerts SET state='resolved', resolved_at=?, resolved_how=COALESCE(resolved_how,'auto') WHERE alert_id=?",
         (now(), ex["alert_id"]))
    db.event("alert_resolved", reason=rule, detail=ex["detail"])


# ---------------------------------------------------------------- user controls
def set_campaign_state(db: DB, campaign_id: str, action: str, actor: str):
    """pause | resume | cancel (cancel also cancels the campaign's pending and leased jobs). Which states take which
    operation is the registry's (operations.CAMPAIGN_OPS), checked by the operation handlers."""
    if action not in ("pause", "resume", "cancel"):
        raise ApiError(400, "bad_action", action)
    c = db.one("SELECT state FROM campaigns WHERE campaign_id=?", (campaign_id,))
    if not c:
        raise ApiError(404, "not_found", campaign_id)
    with db.tx():
        db.x("UPDATE campaigns SET state=?, finished_at=? WHERE campaign_id=?",
             ({"pause": "paused", "resume": "running", "cancel": "cancelled"}[action], now() if action == "cancel" else None, campaign_id))
        if action == "cancel":
            for j in db.q("SELECT job_id FROM jobs WHERE campaign_id=? AND state IN ('pending','leased')", (campaign_id,)):
                cancel_job(db, j["job_id"], actor)
        db.event("campaign_" + action, actor=actor, campaign_id=campaign_id)


def retire_node(db: DB, node_id: str, actor: str, reason: str | None = None) -> int:
    """Retire a node (inside the caller's transaction): its certificate and key hashes go, so it is never adopted again;
    work pinned to it (a run_all job, its golden jobs) can never run anywhere else and is cancelled, or its campaign
    stays running for ever; its own secret values go with it. Returns the number of pinned jobs cancelled."""
    db.x("UPDATE nodes SET lifecycle='retired', client_cert_fp=NULL, client_cert_prev_fp=NULL, client_key_sha256=NULL,"
         " client_key_prev_sha256=NULL WHERE node_id=?", (node_id,))
    pinned = pinned_open(db, node_id)
    for jid in pinned:
        cancel_job(db, jid, actor)
    from . import modsecrets
    modsecrets.drop_node(db, node_id)
    db.event("node_retired", actor=actor, node_id=node_id,
             reason="; ".join(x for x in (reason, f"{len(pinned)} pinned jobs cancelled" if pinned else None) if x) or None)
    return len(pinned)


def pinned_open(db: DB, node_id: str) -> list[int]:
    """The node's open pinned jobs (pending or leased, targeted at it)."""
    return [r["job_id"] for r in db.q("SELECT job_id FROM jobs WHERE target_node=? AND state IN ('pending','leased')",
                                      (node_id,))]


def set_node_state(db: DB, node_id: str, desired: str, actor: str):
    if desired not in ("active", "paused", "draining"):
        raise ApiError(400, "bad_state", desired)
    db.x("UPDATE nodes SET desired_state=? WHERE node_id=?", (desired, node_id))
    db.event("node_state", actor=actor, node_id=node_id, reason=desired)


def retry_job(db: DB, job_id: int, actor: str):
    """Re-run a finished job as a new generation: the old canonical result is demoted, so there is
    never more than one canonical result per job."""
    with db.tx():
        own = [r["result_id"] for r in db.q("SELECT result_id FROM results WHERE job_id=? AND canonical=1", (job_id,))]
        n = db.x("UPDATE jobs SET state='pending', generation=generation+1, exec_failures=0, not_before=0, failure_json=NULL, "
                 "canonical_result_id=NULL, done_at=NULL WHERE job_id=? AND state IN ('failed','quarantined','cancelled','done')",
                 (job_id,))
        db.x("UPDATE results SET canonical=0 WHERE job_id=?", (job_id,))
        _requeue_cache_dependents(db, own, job_id)
        _requeue_dependents(db, job_id, "call retried")
    db.event("job_retry", actor=actor, job_id=job_id)


def cancel_job(db: DB, job_id: int, actor: str):
    with db.tx():
        db.x("UPDATE jobs SET state='cancelled', generation=generation+1 WHERE job_id=? AND state IN ('pending','leased')",
             (job_id,))
        for a in db.q("SELECT attempt_id,node_id FROM attempts WHERE job_id=? AND state='live'", (job_id,)):
            db.x("UPDATE attempts SET state='revoked', end_reason='user_cancel', ended_at=? WHERE attempt_id=?",
                 (now(), a["attempt_id"]))
            _push(db, a["node_id"], "cancel", a["attempt_id"])
    db.event("job_cancelled", actor=actor, job_id=job_id)
