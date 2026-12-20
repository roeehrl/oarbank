"""`oarbank coordinator sign` and `oarbank owner rescue-move`: the owner's check before signing a coordinator move
(`oarbank.coordinator-move/v1`, docs/design/coordinator-move.md).

In signing mode a node follows a move only with an owner signature on its statement: the signature tells every node to
take its work, releases and settings from the coordinator the statement names, and to send it their credentials. A
forged move hands the fleet to whoever holds the key it names. The coordinator builds the statement (coordmove.py,
`move_statement`; a rescue move is built here from the new coordinator's request) but never holds the owner key, so
this side trusts nothing from it beyond the bytes to sign:

- the statement is checked here: its `type`, that `fleet_id` is the fleet keys in this directory sign for (the pin in
  `node-statements.json`, cli/nodesign.py), that its epoch and issue time are above the last move signed from here,
  that its times make sense and it has not expired, and that it has no field this version does not know;
- the summary says where the fleet goes (the new coordinator's address, key fingerprint, tailnet identity), from where,
  when, and what changed since the move last signed here, with the statement's sha256;
- `--yes` never signs a move: at a terminal the owner answers `[y/N]`, a script passes `--expect-sha256` of the exact
  statement (for a rescue move, of the request file: its statement is made fresh on each run);
- the record (`coordinator-moves.json`, 0600, beside the key; never fetched from the coordinator) keeps the last move
  signed, written only once the coordinator took the signature (a rescue move: once its file is written).
"""
import base64
import binascii
import hashlib
import json
import time
from pathlib import Path

from .ownersign import SignRefused, confirm, load_private, parse, save_private, sha256

TYPE = "oarbank.coordinator-move/v1"
# every field coordmove.move_statement writes; anything else is refused (tests/test_move_sign.py keeps them equal)
KNOWN = {"type", "fleet_id", "move_id", "epoch", "from", "to", "issued_at", "not_before", "expires", "canary", "prev"}
FROM_KNOWN = {"url", "cik"}
TO_KNOWN = {"url", "cik", "ts_stable_node_id", "required_tag"}
# a rescue move (signing.rescue_move_statement) adds these: no old coordinator signs it, the new one's audit key rides along
RESCUE_KNOWN = KNOWN | {"rescue"}
RESCUE_TO_KNOWN = TO_KNOWN | {"audit_pubkey"}
RECORD = "coordinator-moves.json"


def record_path(key: Path) -> Path:
    return Path(key).parent / RECORD


def load_record(key: Path) -> dict:
    r = load_private(record_path(key), "signed coordinator moves")
    if r is None:
        return {"last": None}
    if r.get("last") is not None and not isinstance(r["last"], dict):
        raise SignRefused(f"{record_path(key)} is not a record of signed coordinator moves")
    return {"last": r.get("last")}


def fingerprint(pub_b64) -> str:
    """SHA-256 of the raw public key, hex: what `oarbank coordinator status` and the pairing show (identity.fingerprint)."""
    try:
        return hashlib.sha256(base64.b64decode(pub_b64, validate=True)).hexdigest()
    except (binascii.Error, TypeError, ValueError):
        return "(not a key)"


def _is_key(pub_b64) -> bool:
    try:
        return isinstance(pub_b64, str) and len(base64.b64decode(pub_b64, validate=True)) == 32
    except (binascii.Error, ValueError):
        return False


def _int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def check(s: dict, fleet: str | None, last: dict | None, rescue=False, now=None) -> list[str]:
    """Why this move must not be signed (empty: it may). `fleet`: the pinned fleet (None: none pinned yet); `last`: the
    record of the move last signed here."""
    why = []
    now = time.time() if now is None else now
    if s.get("type") != TYPE:
        why.append(f"type is {s.get('type')!r}, not {TYPE!r}")
    if rescue and s.get("rescue") is not True:
        why.append("it is not a rescue move")
    if not rescue and "rescue" in s:
        why.append("it is a rescue move: those are made where the owner key is (oarbank owner rescue-move), never "
                   "fetched from a coordinator")
    if not isinstance(s.get("fleet_id"), str) or not s["fleet_id"]:
        why.append("it names no fleet")
    elif fleet and s["fleet_id"] != fleet:
        why.append(f"it is for fleet {s['fleet_id']!r}; this key signs for fleet {fleet!r}")
    if not isinstance(s.get("move_id"), str) or not s["move_id"]:
        why.append("it has no move id")
    epoch, issued = s.get("epoch"), s.get("issued_at")
    if not _int(epoch) or epoch < 1:
        why.append(f"epoch {epoch!r} is not a positive whole number")
    if not _int(issued):
        why.append(f"issued_at {issued!r} is not a time")
    nb, exp = s.get("not_before"), s.get("expires")
    if not _int(nb) or not _int(exp) or (_int(issued) and nb < issued) or (_int(nb) and _int(exp) and exp <= nb):
        why.append(f"its times do not make sense (issued {issued!r}, not before {nb!r}, expires {exp!r})")
    elif exp <= now:
        why.append(f"it expired at {_when(exp)}")
    if last and _int(epoch) and _int(issued):
        le, li = last.get("epoch"), last.get("issued_at")
        if _int(le) and epoch < le:
            why.append(f"epoch {epoch} is below epoch {le} of the move you last signed here ({last.get('move_id')})")
        elif _int(le) and epoch == le and _int(li) and issued <= li:
            why.append(f"it is not newer than the move you last signed here for epoch {le} ({last.get('move_id')}, "
                       f"issued {_when(li)}): a replay or an older statement")
    for side, allowed in (("from", FROM_KNOWN), ("to", RESCUE_TO_KNOWN if rescue else TO_KNOWN)):
        d = s.get(side)
        if not isinstance(d, dict):
            why.append(f"{side} is not an object")
            continue
        if not _is_key(d.get("cik")):
            why.append(f"{side}.cik is not an Ed25519 public key")
        unknown = sorted(set(d) - allowed)
        if unknown:
            why.append(f"fields this version of oarbank does not know: {', '.join(f'{side}.{f}' for f in unknown)}")
    if isinstance(s.get("to"), dict) and (not isinstance(s["to"].get("url"), str) or not s["to"]["url"]):
        why.append("it names no address to move to")
    if not isinstance(s.get("canary", []), list):
        why.append("canary is not a list")
    unknown = sorted(set(s) - (RESCUE_KNOWN if rescue else KNOWN))
    if unknown:
        why.append(f"fields this version of oarbank does not know: {', '.join(unknown)}")
    return why


def _when(t) -> str:
    return time.strftime("%Y-%m-%d %H:%M %Z", time.localtime(t)) if _int(t) else repr(t)


def _span(seconds) -> str:
    s = int(seconds)
    return f"{s // 86400} d {s % 86400 // 3600} h" if s >= 86400 else f"{s // 3600} h {s % 3600 // 60} min" \
        if s >= 3600 else f"{s // 60} min"


def _side(d) -> dict:
    return d if isinstance(d, dict) else {}


def summary(s: dict, last: dict | None, digest: str, rescue=False) -> list[str]:
    """What signing `s` grants and what changed since `last`, the move last signed here (None: the first)."""
    to, fr = _side(s.get("to")), _side(s.get("from"))
    out = [f"{'RESCUE ' if rescue else ''}coordinator move {s.get('move_id')}: fleet {s.get('fleet_id')}, epoch "
           f"{s.get('epoch')} (the fleet's coordinator epoch becomes {s.get('epoch')})",
           f"  sha256 {digest}",
           "SIGNING THIS TELLS EVERY NODE TO FOLLOW THE FLEET TO THE COORDINATOR BELOW: nodes send it their credentials and",
           "take their work, releases and settings from it. A move you did not ask for hands the fleet to whoever holds its key.",
           f"  to    {to.get('url')}",
           f"        key fingerprint {fingerprint(to.get('cik'))}",
           "        (compare it on the target machine: `oarbank coordinator status` there, or the pairing line)",
           "        tailnet stable node id " + (f"{to['ts_stable_node_id']}: nodes check it with Tailscale before following"
                                                if to.get("ts_stable_node_id") else
                                                "none: nodes check only the key, not which machine holds it"),
           "        required tailnet tag " + (str(to["required_tag"]) if to.get("required_tag") else "none")]
    if "audit_pubkey" in to:
        out.append(f"        audit key fingerprint {fingerprint(to.get('audit_pubkey'))} (the audit chain continues under it)")
    out.append(f"  from  {fr.get('url') or '(the lost coordinator)'}, key fingerprint {fingerprint(fr.get('cik'))}")
    nb, issued, exp = s.get("not_before"), s.get("issued_at"), s.get("expires")
    if _int(nb) and _int(issued):
        out.append(f"  time lock: nodes follow from {_when(nb)} ({_span(nb - issued)} after it was issued, {_when(issued)})"
                   + (f"; the statement expires {_when(exp)}" if _int(exp) else ""))
    canary = s.get("canary") or []
    out.append("  canary nodes: " + (", ".join(map(str, canary)) if canary else "none (every node follows)"))
    out.append(f"  previous move statement: {s.get('prev') or 'none (no move committed before)'}")
    if rescue:
        out.append("  a rescue move needs no signature from the old coordinator: only yours and the new coordinator's")
    if not last:
        out.append("first coordinator move you sign with a key in this directory: nothing to compare it with")
        return out
    lto, lfr = _side(last.get("to")), _side(last.get("from"))
    out.append(f"since the move you last signed here ({last.get('move_id')}, epoch {last.get('epoch')}, to {lto.get('url')}, "
               f"key {fingerprint(lto.get('cik'))[:16]}, signed {_when(last.get('signed_at'))}):")
    if s.get("epoch") == last.get("epoch"):
        out.append(f"  ! the same epoch: a coordinator writes a new statement for an epoch only after the earlier one was "
                   f"cancelled; if {last.get('move_id')} is still pending, nodes could follow either")
    if fr.get("cik") == lto.get("cik"):
        out.append("  from is the coordinator your last signed move went to")
    elif fr.get("cik") == lfr.get("cik"):
        out.append("  from is the coordinator your last signed move left (that move did not commit)")
    else:
        out.append("  ! from is NOT a coordinator your last signed move named: another key or machine signed a move since")
    if to.get("cik") == lto.get("cik") and to.get("url") == lto.get("url"):
        out.append("  to is the same coordinator as your last signed move")
    else:
        out.append(f"  ~ to {lto.get('url')} ({fingerprint(lto.get('cik'))[:16]}) -> {to.get('url')} "
                   f"({fingerprint(to.get('cik'))[:16]})")
    if s.get("prev") and last.get("sha256"):
        out.append("  previous move statement: " + ("the move you last signed here" if s["prev"] == last["sha256"] else
                                                     "not the move you last signed here"))
    return out


def _record(key: Path, s: dict, stmt: str, digest: str) -> None:
    save_private(record_path(key), {"last": {"move_id": s["move_id"], "epoch": s["epoch"], "issued_at": s["issued_at"],
                                             "sha256": digest, "from": s.get("from"), "to": s.get("to"),
                                             "statement": stmt, "signed_at": int(time.time())}})
    from . import nodesign
    if not nodesign.pinned_fleet(key):
        nodesign.pin_fleet(key, s["fleet_id"])       # the first statement signed here pins the fleet, as node sign does


def _review(stmt: str, key: Path, rescue: bool, out) -> tuple[dict, str]:
    s = parse(stmt)
    from . import nodesign
    fleet, last = nodesign.pinned_fleet(key), load_record(key)["last"]
    digest = sha256(stmt)
    for line in summary(s, last, digest, rescue):
        out(line)
    why = check(s, fleet, last, rescue)
    if why:
        raise SignRefused("refusing to sign: " + "; ".join(why))
    return s, digest


def sign_move(key: Path, *, api, run_op, show=False, yes=False, expect_sha256=None, reason=None, out=print,
              isatty=None) -> dict | None:
    """Check, summarise, confirm, sign and submit the move waiting for the owner; record it once the coordinator took
    it. Returns the operation's response (None with `show`)."""
    from .. import signing
    st = api("GET", "/api/v1/coordinator")
    if not st.get("move") or st["move"].get("state") != "awaiting_owner":
        raise SignRefused("no move is waiting for the owner's signature")
    got = api("GET", "/api/v1/coordinator/statement")
    if got.get("state") != "awaiting_owner" or not got.get("statement"):
        raise SignRefused("no move is waiting for the owner's signature")
    stmt = got["statement"]
    s, digest = _review(stmt, Path(key), False, out)
    if not confirm(digest, question="sign this coordinator move?", show=show, yes=yes, expect_sha256=expect_sha256,
                   isatty=isatty, out=out,
                   show_hint=f"nothing signed (--show). To sign exactly this move: oarbank coordinator sign --owner-key "
                             f"{key} --expect-sha256 {digest}",
                   yes_refused=f"--yes alone never signs a coordinator move: answer at a terminal, or pass --expect-sha256 "
                               f"{digest} after reviewing it",
                   no_terminal=f"nobody at a terminal to confirm: pass --expect-sha256 {digest} after reviewing it"):
        return None
    sig = signing.sign(stmt, key)
    res = run_op("coordinator.sign_move", None, {"owner_sig": sig}, reason, True)    # exits when it is refused
    _record(Path(key), s, stmt, digest)
    return res


def sign_rescue(request_path: Path, out_path: Path, key: Path, *, stable_id=None, show=False, yes=False,
                expect_sha256=None, out=print, isatty=None) -> dict | None:
    """`oarbank owner rescue-move`: the same checks on the move made from the new coordinator's request; `--expect-sha256`
    names the request file (the statement gets a fresh id and times on each run). Writes the signed move, then records
    it. Returns the statement (None with `show`)."""
    from .. import signing
    raw = Path(request_path).read_text(encoding="utf-8")
    try:
        req = json.loads(raw)
        stmt = signing.rescue_move_statement(req, stable_id)
    except (ValueError, KeyError, TypeError) as e:
        raise SignRefused(f"{request_path} is not a rescue request (python -m oarbank.coordinator.rescue adopt): {e!r}")
    s, _ = _review(stmt, Path(key), True, out)
    req_digest = sha256(raw)
    out(f"  rescue request {request_path}: sha256 {req_digest}")
    if not confirm(req_digest, question="sign this rescue move?", show=show, yes=yes, expect_sha256=expect_sha256,
                   isatty=isatty, out=out, hash_name="the rescue request's sha256",
                   changed="it is not the request you reviewed (--show)",
                   show_hint=f"nothing signed (--show). To sign exactly this request: oarbank owner rescue-move --request "
                             f"{request_path} --out {out_path} --expect-sha256 {req_digest}",
                   yes_refused=f"--yes alone never signs a coordinator move: answer at a terminal, or pass --expect-sha256 "
                               f"{req_digest} (the request file's) after reviewing it",
                   no_terminal=f"nobody at a terminal to confirm: pass --expect-sha256 {req_digest} (the request file's) "
                               "after reviewing it"):
        return None
    sig = signing.sign(stmt, key)
    Path(out_path).write_text(json.dumps({"coordinator_move": {"statement": stmt, "signatures": {"owner": sig}}}, indent=1)
                              + "\n", encoding="utf-8", newline="\n")
    _record(Path(key), s, stmt, sha256(stmt))
    return s
