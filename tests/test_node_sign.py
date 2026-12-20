"""`oarbank node sign` on the owner's side (cli/nodesign.py; docs/release-signing.md, "Signing node statements"): the
statement is checked (type, node id, fleet, a rising seq, no unknown field), summarised against the one last signed
from this machine with host-session pools spelled out, confirmed (`--yes` never signs a pool change, `--expect-sha256`
does), and recorded beside the key only after the coordinator took the signature."""
import base64
import json
import os
import stat

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from oarbank import signing
from oarbank.cli import nodesign
from oarbank.coordinator import statements

NID, FLEET = "n_mini", "f_lab"


def stmt(seq=1, node_id=NID, fleet=FLEET, **fields) -> str:
    body = {"type": "oarbank.node/v1", "fleet_id": fleet, "node_id": node_id, "seq": seq, "folders": {}, "tools": [],
            "listeners": {}, "signed_at": 1, **fields}
    return json.dumps(body, sort_keys=True, separators=(",", ":"))


POOLS = {"ios": {"slots": 2, "modules": ["toy"], "home_max_gb": 20.0}}


class Fleet:
    """The coordinator as the CLI sees it: GET /api/v1/statements, GET /api/v1/nodes/<host>, nodes.sign_statement."""

    def __init__(self, text: str, fail=False):
        self.text, self.fail, self.calls = text, fail, []

    def api(self, method, path, body=None, timeout=600):
        if path == "/api/v1/statements":
            return {"statements": {NID: {"statement": self.text, "signature": None}}, "signing": True}
        if path == "/api/v1/nodes/mini":
            return {"node": {"node_id": NID, "hostname": "mini"}}
        return {"detail": "not found"}

    def run_op(self, op, target=None, params=None, reason=None, yes=False, **kw):
        if self.fail:
            raise SystemExit(f"{op}: 422 bad_statement_signature")
        self.calls.append((op, target, params))
        return {"result": {"node_id": target}}


@pytest.fixture
def key(tmp_path):
    k = tmp_path / "keys" / "release-ed25519.key"
    signing.keygen(k)
    return k


def sign(f: Fleet, key, target="mini", lines=None, **kw):
    out = lines if lines is not None else []
    kw.setdefault("isatty", False)
    return nodesign.sign_node(target, key, api=f.api, run_op=f.run_op, out=out.append, **kw)


def test_the_known_fields_are_the_statements_fields():
    assert nodesign.KNOWN == statements.SIGNED_FIELDS | {"fleet_id", "signed_at"}
    assert nodesign.TYPE == statements.TYPE


def test_a_first_signature_shows_everything_as_new_and_records_it_only_after_the_submit(key):
    text = stmt(folders={"data": {"access": "read", "path": "/srv/data"}}, host_sessions={"toy": {"pool": "ios"}})
    f, lines = Fleet(text), []
    sign(f, key, lines=lines, yes=True)
    out = "\n".join(lines)
    assert f"node {NID}" in out and "mini (n_mini)" in out and nodesign.sha256(text) in out
    assert "first statement you sign for this node: everything below is new" in out
    assert "+ data: read /srv/data" in out and "+ toy: pool ios" in out
    assert "pools are managed on the node" in out and "QUARANTINE RELEASES: none new" in out
    (op, target, params), = f.calls
    assert (op, target, params["statement"]) == ("nodes.sign_statement", NID, text)
    pub = signing.public_key_of(key)
    Ed25519PublicKey.from_public_bytes(base64.b64decode(pub)).verify(base64.b64decode(params["signature"]), text.encode())
    p = nodesign.record_path(key)
    assert p == key.parent / "node-statements.json"
    assert os.name == "nt" or stat.S_IMODE(p.stat().st_mode) == 0o600      # Windows has no such mode
    rec = json.loads(p.read_text())
    assert rec["fleet_id"] == FLEET and rec["nodes"][NID]["seq"] == 1 and rec["nodes"][NID]["statement"] == text


def test_nothing_is_recorded_when_the_coordinator_refuses_the_signature(key):
    with pytest.raises(SystemExit):
        sign(Fleet(stmt(), fail=True), key, yes=True)
    assert not nodesign.record_path(key).exists()


def test_a_statement_for_another_node_fleet_or_type_or_with_an_unknown_field_is_refused(key):
    for text, why in ((stmt(node_id="n_other"), "it is for node 'n_other', not 'n_mini'"),
                      (stmt(type="oarbank.fleet-release/v1"), "type is 'oarbank.fleet-release/v1'"),
                      (stmt(fleet=""), "it names no fleet"),
                      (stmt(seq=0), "seq 0 is not a positive whole number"),
                      (stmt(accounts={"root": True}), "fields this version of oarbank does not know: accounts")):
        f = Fleet(text)
        with pytest.raises(nodesign.SignRefused, match="refusing to sign") as e:
            sign(f, key, yes=True)
        assert why in str(e.value) and not f.calls, why
    nodesign.pin_fleet(key, FLEET)                       # oarbank owner set pins the fleet beside the key
    f = Fleet(stmt(fleet="f_elsewhere"))
    with pytest.raises(nodesign.SignRefused, match="this key signs for fleet 'f_lab'"):
        sign(f, key, yes=True)
    assert not f.calls


def test_a_seq_at_or_below_the_last_one_signed_here_is_refused(key):
    sign(Fleet(stmt(seq=5)), key, yes=True)
    for seq in (5, 4):
        f = Fleet(stmt(seq=seq, folders={"x": {"access": "write", "path": "/"}}))
        with pytest.raises(nodesign.SignRefused, match=f"seq {seq} is not above seq 5"):
            sign(f, key, yes=True)
        assert not f.calls
    sign(Fleet(stmt(seq=6)), key, yes=True)
    assert json.loads(nodesign.record_path(key).read_text())["nodes"][NID]["seq"] == 6


def test_the_summary_spells_out_pool_changes_against_the_last_signed_statement(key):
    sign(Fleet(stmt(seq=1, host_session_pools={**POOLS, "old": {"slots": 1, "modules": None, "home_max_gb": None},
                                               "big": {"slots": 4, "modules": None, "home_max_gb": None}})),
         key, expect_sha256=nodesign.sha256(stmt(seq=1, host_session_pools={
             **POOLS, "old": {"slots": 1, "modules": None, "home_max_gb": None},
             "big": {"slots": 4, "modules": None, "home_max_gb": None}})))
    new = {"ios": POOLS["ios"], "big": {"slots": 2, "modules": None, "home_max_gb": None},
           "ci": {"slots": 3, "modules": None, "home_max_gb": 50, "adopt": True},
           "web": {"slots": 1, "modules": ["a", "b"], "home_max_gb": None}}
    text = stmt(seq=2, host_session_pools=new, host_session_release={"ios": 1})
    lines = []
    sign(Fleet(text), key, lines=lines, show=True)
    out = "\n".join(lines)
    assert "changes since the statement you last signed for this node (seq 1)" in out
    assert "THIS SIGNATURE CHANGES THEM" in out
    assert "pool ios: 2 slot(s), modules toy, home limit 20 GB, unchanged" in out
    assert "- REMOVE pool old" in out and "root deletes its accounts and their homes" in out
    assert "~ RESIZE pool big: slots 4 -> 2" in out and "shrinking deletes the 2 highest-numbered account(s)" in out
    assert "+ ADOPT pool ci: 3 slot(s)" in out and "a later remove deletes them" in out
    assert "+ CREATE pool web: 1 slot(s), modules a, b, home limit the node default" in out
    assert "QUARANTINE RELEASES: pool ios (request 1)" in out
    assert "APPLYING THIS RESTARTS THE NODE'S HOST-SESSION HELPER" in out
    assert f"--expect-sha256 {nodesign.sha256(text)}" in out and "nothing signed (--show)" in out
    assert json.loads(nodesign.record_path(key).read_text())["nodes"][NID]["seq"] == 1, "--show records nothing"


def test_yes_signs_only_what_leaves_pools_alone_and_expect_sha256_signs_exactly_one_statement(key):
    sign(Fleet(stmt(seq=1, host_session_pools=POOLS)), key, expect_sha256=nodesign.sha256(stmt(seq=1, host_session_pools=POOLS)))
    # the same pools, another folder: --yes is enough
    f = Fleet(stmt(seq=2, host_session_pools=POOLS, folders={"d": {"access": "read", "path": "/d"}}))
    sign(f, key, yes=True)
    assert len(f.calls) == 1
    for change in ({"host_session_pools": {**POOLS, "x": {"slots": 1, "modules": None, "home_max_gb": None}}},
                   {"host_session_pools": POOLS, "host_session_release": {"ios": 1}}, {}):
        text = stmt(seq=3, **change)                    # {}: the pools field dropped is a change too
        f = Fleet(text)
        with pytest.raises(nodesign.SignRefused, match="--yes alone does not sign it") as e:
            sign(f, key, yes=True)
        assert nodesign.sha256(text) in str(e.value) and not f.calls
        with pytest.raises(nodesign.SignRefused, match="it changed since that hash was taken"):
            sign(f, key, expect_sha256="0" * 64)
        assert not f.calls
    text = stmt(seq=3, host_session_pools={})
    f = Fleet(text)
    sign(f, key, expect_sha256=nodesign.sha256(text).upper())
    assert len(f.calls) == 1


def test_a_first_signature_with_pools_needs_more_than_yes_and_nobody_at_a_terminal_is_refused(key):
    f = Fleet(stmt(host_session_pools=POOLS))
    with pytest.raises(nodesign.SignRefused, match="--yes alone"):
        sign(f, key, yes=True)
    with pytest.raises(nodesign.SignRefused, match="nobody at a terminal"):
        sign(f, key)
    assert not f.calls


def test_at_a_terminal_it_asks(key, monkeypatch):
    f = Fleet(stmt(host_session_pools=POOLS))
    monkeypatch.setattr("builtins.input", lambda prompt: "n")
    with pytest.raises(nodesign.SignRefused, match="not signed"):
        sign(f, key, isatty=True)
    monkeypatch.setattr("builtins.input", lambda prompt: "y")
    sign(f, key, isatty=True)
    assert len(f.calls) == 1


def test_the_cli_routes_node_sign_through_the_check(key, monkeypatch, capsys):
    from oarbank.cli import main as cli
    f = Fleet(stmt(host_session_pools=POOLS))
    monkeypatch.setattr(cli, "api", f.api)
    monkeypatch.setattr(cli, "run_op", f.run_op)
    run = lambda *argv: cli.cmd_node(cli.parser().parse_args(["node", "sign", "mini", "--key", str(key), *argv]))
    run("--show")
    assert "HOST-SESSION POOLS" in capsys.readouterr().out and not f.calls
    run("--dry-run")
    with pytest.raises(SystemExit, match="oarbank node sign mini: .*--yes alone"):
        run("--yes")
    run("--expect-sha256", nodesign.sha256(f.text))
    assert len(f.calls) == 1
