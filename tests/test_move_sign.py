"""`oarbank coordinator sign` and `oarbank owner rescue-move` on the owner's side (cli/movesign.py; docs/release-signing.md,
"Signing coordinator moves"): the move statement is checked (type, the pinned fleet, an epoch and issue time above the
last move signed here, sane times, no unknown field), summarised (where the fleet goes, the key fingerprint, what changed
since the last move signed here, its sha256), confirmed (`--yes` alone never signs a move, `--expect-sha256` does, a
wrong hash never), and recorded beside the key only after the coordinator took the signature. The other commands that
sign a hash the coordinator reports (agent and coordinator builds, module and fleet releases) show it and confirm too."""
import base64
import hashlib
import json
import os
import stat
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from oarbank import signing
from oarbank.cli import movesign, nodesign
from oarbank.coordinator import coordmove, identity

FLEET = "f_lab"
A_CIK = base64.b64encode(bytes([1]) * 32).decode()
B_CIK = base64.b64encode(bytes([2]) * 32).decode()
C_CIK = base64.b64encode(bytes([3]) * 32).decode()


def move(epoch=2, issued=None, to_url="https://100.64.0.9:7443", to_cik=B_CIK, from_cik=A_CIK, fleet=FLEET, prev=None,
         mid="mv_1", stable="nStable1", **extra) -> str:
    text = coordmove.move_statement(fleet, mid, epoch, "https://100.64.0.1:7443", from_cik, to_url, to_cik, stable,
                                    issued or time.time(), 86400, ["mini"], prev)
    if extra:
        d = json.loads(text)
        d.update(extra)
        text = identity.canonical(d)
    return text


class Coordinator:
    """The coordinator as the CLI sees it: GET /api/v1/coordinator, GET /api/v1/coordinator/statement, coordinator.sign_move."""

    def __init__(self, text: str, state="awaiting_owner", fail=False):
        self.text, self.state, self.fail, self.calls = text, state, fail, []

    def api(self, method, path, body=None, timeout=600):
        if path == "/api/v1/coordinator":
            return {"move": {"move_id": "mv_1", "state": self.state}, "fleet_id": FLEET}
        if path == "/api/v1/coordinator/statement":
            return {"statement": self.text, "state": self.state}
        return {"detail": "not found"}

    def run_op(self, op, target=None, params=None, reason=None, yes=False, **kw):
        if self.fail:
            raise SystemExit(f"{op}: 409 the signature is not from an owner key")
        self.calls.append((op, target, params))
        return {"result": {"state": "pending"}}


@pytest.fixture
def key(tmp_path):
    k = tmp_path / "keys" / "release-ed25519.key"
    signing.keygen(k)
    return k


def sign(c: Coordinator, key, lines=None, **kw):
    out = lines if lines is not None else []
    kw.setdefault("isatty", False)
    return movesign.sign_move(key, api=c.api, run_op=c.run_op, out=out.append, **kw)


def ok(c: Coordinator, key, **kw):
    return sign(c, key, expect_sha256=movesign.sha256(c.text), **kw)


def test_the_known_fields_are_what_the_coordinator_and_the_rescue_sign():
    d = json.loads(move())
    assert set(d) == movesign.KNOWN and set(d["from"]) == movesign.FROM_KNOWN and set(d["to"]) == movesign.TO_KNOWN
    assert movesign.TYPE == identity.MOVE_TYPE
    r = json.loads(signing.rescue_move_statement({"fleet_id": FLEET, "epoch": 3, "from_cik": A_CIK,
                                                  "to": {"url": "https://x:7443", "cik": B_CIK, "audit_pubkey": C_CIK}}))
    assert set(r) == movesign.RESCUE_KNOWN and set(r["to"]) == movesign.RESCUE_TO_KNOWN
    assert movesign.fingerprint(B_CIK) == identity.fingerprint(B_CIK)


def test_the_summary_says_where_the_fleet_goes_and_the_record_is_written_after_the_submit(key):
    c, lines = Coordinator(move()), []
    ok(c, key, lines=lines)
    out = "\n".join(lines)
    assert "coordinator move mv_1: fleet f_lab, epoch 2" in out and movesign.sha256(c.text) in out
    assert "TELLS EVERY NODE TO FOLLOW THE FLEET" in out
    assert "to    https://100.64.0.9:7443" in out and f"key fingerprint {identity.fingerprint(B_CIK)}" in out
    assert "tailnet stable node id nStable1: nodes check it" in out
    assert f"from  https://100.64.0.1:7443, key fingerprint {identity.fingerprint(A_CIK)}" in out
    assert "time lock: nodes follow from" in out and "(1 d 0 h after it was issued" in out
    assert "canary nodes: mini" in out and "first coordinator move you sign" in out
    (op, target, params), = c.calls
    assert op == "coordinator.sign_move"
    Ed25519PublicKey.from_public_bytes(base64.b64decode(signing.public_key_of(key))).verify(
        base64.b64decode(params["owner_sig"]), c.text.encode())
    p = movesign.record_path(key)
    assert p == key.parent / "coordinator-moves.json"
    assert os.name == "nt" or stat.S_IMODE(p.stat().st_mode) == 0o600      # Windows has no such mode
    last = json.loads(p.read_text())["last"]
    assert (last["move_id"], last["epoch"], last["statement"]) == ("mv_1", 2, c.text)
    assert nodesign.pinned_fleet(key) == FLEET, "the first statement signed here pins the fleet"


def test_nothing_is_recorded_when_the_coordinator_refuses_the_signature_or_with_show(key):
    with pytest.raises(SystemExit):
        ok(Coordinator(move(), fail=True), key)
    assert not movesign.record_path(key).exists()
    lines = []
    c = Coordinator(move())
    assert sign(c, key, lines=lines, show=True) is None
    assert f"--expect-sha256 {movesign.sha256(c.text)}" in lines[-1] and "nothing signed (--show)" in lines[-1]
    assert not c.calls and not movesign.record_path(key).exists()


def test_yes_alone_never_signs_a_move_and_only_the_exact_hash_does(key):
    c = Coordinator(move())
    for kw in ({"yes": True}, {"yes": True, "isatty": True}):
        with pytest.raises(movesign.SignRefused, match="--yes alone never signs a coordinator move") as e:
            sign(c, key, **kw)
        assert movesign.sha256(c.text) in str(e.value)
    with pytest.raises(movesign.SignRefused, match="nobody at a terminal"):
        sign(c, key)
    with pytest.raises(movesign.SignRefused, match="it changed since that hash was taken"):
        sign(c, key, expect_sha256="0" * 64, yes=True)
    assert not c.calls and not movesign.record_path(key).exists()
    sign(c, key, expect_sha256=movesign.sha256(c.text).upper())
    assert len(c.calls) == 1


def test_at_a_terminal_it_asks(key, monkeypatch):
    c = Coordinator(move())
    monkeypatch.setattr("builtins.input", lambda prompt: "n")
    with pytest.raises(movesign.SignRefused, match="not signed"):
        sign(c, key, isatty=True)
    monkeypatch.setattr("builtins.input", lambda prompt: "y")
    sign(c, key, isatty=True)
    assert len(c.calls) == 1


def test_another_fleet_type_or_an_unknown_field_is_refused(key):
    nodesign.pin_fleet(key, FLEET)
    now = time.time()
    for text, why in ((move(fleet="f_elsewhere"), "this key signs for fleet 'f_lab'"),
                      (move(type="oarbank.node/v1"), "type is 'oarbank.node/v1'"),
                      (move(rescue=True), "it is a rescue move"),
                      (move(admin_token="x"), "fields this version of oarbank does not know: admin_token"),
                      (move(to={"url": "https://e:7443", "cik": B_CIK, "ts_stable_node_id": None, "required_tag": None,
                                "proxy": "http://evil"}), "does not know: to.proxy"),
                      (move(to={"url": "https://e:7443", "cik": "abc"}), "to.cik is not an Ed25519 public key"),
                      (move(issued=now - 30 * 86400), "it expired at"),
                      (move(epoch=0), "epoch 0 is not a positive whole number")):
        c = Coordinator(text)
        with pytest.raises(movesign.SignRefused, match="refusing to sign") as e:
            ok(c, key)
        assert why in str(e.value) and not c.calls, why
    assert not movesign.record_path(key).exists()


def test_a_replayed_or_older_move_is_refused_and_a_newer_one_shows_what_changed(key):
    t = time.time()
    first = move(epoch=2, issued=t - 3600)
    ok(Coordinator(first), key)
    for text, why in ((first, "not newer than the move you last signed here for epoch 2"),
                      (move(epoch=2, issued=t - 7200, mid="mv_0"), "not newer than the move you last signed here"),
                      (move(epoch=1, issued=t), "epoch 1 is below epoch 2")):
        c = Coordinator(text)
        with pytest.raises(movesign.SignRefused, match="refusing to sign") as e:
            ok(c, key)
        assert why in str(e.value) and not c.calls, why
    # the move after it: from the coordinator the last one went to, prev its hash
    nxt, lines = move(epoch=3, issued=t, from_cik=B_CIK, to_cik=C_CIK, to_url="https://100.64.0.7:7443", mid="mv_2",
                      prev=movesign.sha256(first)), []
    ok(Coordinator(nxt), key, lines=lines)
    out = "\n".join(lines)
    assert "since the move you last signed here (mv_1, epoch 2, to https://100.64.0.9:7443" in out
    assert "from is the coordinator your last signed move went to" in out
    assert f"~ to https://100.64.0.9:7443 ({identity.fingerprint(B_CIK)[:16]}) -> https://100.64.0.7:7443" in out
    assert "previous move statement: the move you last signed here" in out
    # a move that does not start where the last one ended says so
    odd, lines = move(epoch=4, issued=t + 1, from_cik=A_CIK, mid="mv_3", prev="ab" * 32), []
    sign(Coordinator(odd), key, lines=lines, show=True)
    out = "\n".join(lines)
    assert "! from is NOT a coordinator your last signed move named" in out and "not the move you last signed here" in out
    assert json.loads(movesign.record_path(key).read_text())["last"]["epoch"] == 3


def test_a_cancelled_move_is_followed_by_a_newer_statement_for_the_same_epoch(key):
    t = time.time()
    ok(Coordinator(move(epoch=2, issued=t - 600)), key)
    again, lines = move(epoch=2, issued=t, mid="mv_again"), []
    ok(Coordinator(again), key, lines=lines)
    assert any("! the same epoch" in x for x in lines)


def test_no_move_waiting_signs_nothing(key):
    c = Coordinator(move(), state="pending")
    with pytest.raises(movesign.SignRefused, match="no move is waiting"):
        ok(c, key)
    assert not c.calls


def test_the_cli_routes_coordinator_sign_through_the_check(key, monkeypatch, capsys):
    from oarbank.cli import main as cli
    c = Coordinator(move())
    monkeypatch.setattr(cli, "api", c.api)
    monkeypatch.setattr(cli, "run_op", c.run_op)
    run = lambda *argv: cli.cmd_coordinator(cli.parser().parse_args(["coordinator", "sign", "--owner-key", str(key), *argv]))
    run("--show")
    assert "TELLS EVERY NODE TO FOLLOW THE FLEET" in capsys.readouterr().out and not c.calls
    run("--dry-run")
    with pytest.raises(SystemExit, match="oarbank coordinator sign: --yes alone never signs"):
        run("--yes")
    with pytest.raises(SystemExit, match="it changed since that hash was taken"):
        run("--expect-sha256", "1" * 64)
    assert not c.calls
    run("--expect-sha256", movesign.sha256(c.text))
    assert len(c.calls) == 1


def test_a_rescue_move_is_checked_and_shown_and_signs_only_the_reviewed_request(key, tmp_path):
    req = {"fleet_id": FLEET, "epoch": 3, "from_cik": A_CIK,
           "to": {"url": "https://100.64.0.5:7443", "cik": C_CIK, "audit_pubkey": B_CIK}}
    rp, out_path = tmp_path / "rescue-request.json", tmp_path / "move.json"
    rp.write_text(json.dumps(req))
    lines = []
    assert movesign.sign_rescue(rp, out_path, key, show=True, out=lines.append, isatty=False) is None
    text = "\n".join(lines)
    digest = hashlib.sha256(rp.read_bytes()).hexdigest()
    assert "RESCUE coordinator move" in text and "to    https://100.64.0.5:7443" in text and digest in text
    assert f"audit key fingerprint {identity.fingerprint(B_CIK)}" in text and "needs no signature from the old" in text
    assert not out_path.exists()
    with pytest.raises(movesign.SignRefused, match="--yes alone never signs"):
        movesign.sign_rescue(rp, out_path, key, yes=True, out=lines.append, isatty=False)
    with pytest.raises(movesign.SignRefused, match="not the request you reviewed"):
        movesign.sign_rescue(rp, out_path, key, expect_sha256="0" * 64, out=lines.append, isatty=False)
    assert not out_path.exists() and not movesign.record_path(key).exists()
    movesign.sign_rescue(rp, out_path, key, expect_sha256=digest, out=lines.append, isatty=False)
    mv = json.loads(out_path.read_text())["coordinator_move"]
    assert json.loads(mv["statement"])["rescue"] and json.loads(movesign.record_path(key).read_text())["last"]["epoch"] == 3
    # a rescue from an older copy of the home (a lower epoch than a move signed since) and another fleet are refused
    rp.write_text(json.dumps({**req, "epoch": 2}))
    with pytest.raises(movesign.SignRefused, match="epoch 2 is below epoch 3"):
        movesign.sign_rescue(rp, out_path, key, expect_sha256=hashlib.sha256(rp.read_bytes()).hexdigest(),
                             out=lines.append, isatty=False)
    rp.write_text(json.dumps({**req, "epoch": 4, "fleet_id": "f_other"}))
    with pytest.raises(movesign.SignRefused, match="this key signs for fleet 'f_lab'"):
        movesign.sign_rescue(rp, out_path, key, expect_sha256=hashlib.sha256(rp.read_bytes()).hexdigest(),
                             out=lines.append, isatty=False)


def test_owner_set_and_disable_refuse_a_coordinator_of_another_fleet(key, monkeypatch):
    from oarbank.cli import main as cli
    nodesign.pin_fleet(key, FLEET)
    monkeypatch.setattr(cli, "api", lambda m, p, *a, **k: {"fleet_id": "f_other"} if p == "/api/v1/coordinator" else {})
    monkeypatch.setattr(cli, "run_op", lambda *a, **k: pytest.fail("nothing is submitted"))
    for argv in (["owner", "set", "--key", str(key), "--backup-key", str(key.parent / "b.key")],
                 ["owner", "disable", "--key", str(key)]):
        with pytest.raises(SystemExit, match="this coordinator runs fleet f_other; the keys in .* sign for fleet f_lab"):
            cli.cmd_owner(cli.parser().parse_args(argv))
    assert not (key.parent / "b.key").exists()


def test_agent_sign_shows_the_build_it_vouches_for_and_confirms_it(key, monkeypatch, capsys):
    from oarbank.cli import main as cli
    sha = "ab" * 32
    calls = []
    builds = {"builds": [{"sha256": sha, "version": "2.13.0", "platforms": ["darwin-arm64"], "seq": None}], "channels": {}}
    monkeypatch.setattr(cli, "api", lambda m, p, *a, **k: {"release_signing": True} if p == "/api/v1/features" else builds)
    monkeypatch.setattr(cli, "run_op", lambda op, target=None, params=None, **k: calls.append((op, target, params)) or {})
    run = lambda *argv: cli.cmd_agent(cli.parser().parse_args(["agent", "sign", "2.13.0", "--key", str(key), *argv]))
    run("--show")
    out = capsys.readouterr().out
    assert f"sha256 {sha}" in out and "agent build 2.13.0 for darwin-arm64, seq 1" in out and not calls
    assert f"oarbank agent sign {sha} --expect-sha256 {sha}" in out
    with pytest.raises(SystemExit, match="nobody at a terminal"):
        run()
    with pytest.raises(SystemExit, match="the coordinator names another agent build"):
        run("--expect-sha256", "cd" * 32)
    assert not calls
    run("--expect-sha256", sha)
    (op, target, params), = calls
    assert (op, target) == ("agent.sign", sha) and json.loads(params["statement"])["agent_sha256"] == sha
    run("--yes")
    assert len(calls) == 2
