"""hostci runner (runner protocol 1): `build` runs Xcode's tools in the job's host session through the broker
(`host_session.run`, spec/sandbox.md "Host sessions") and reports what it saw; `eval` is the golden stage. Stdlib only:
the request is written as the SDK's client writes it."""
import argparse
import json
import os
import socket
import sys
from pathlib import Path


def write(path: Path, obj):
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj))
    os.replace(tmp, path)


def broker(req: dict, timeout: float = 600) -> dict:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(os.environ["OARBANK_BROKER"][len("unix:"):])
    s.sendall(json.dumps(req).encode() + b"\n")
    buf = b""
    while True:
        c = s.recv(65536)
        if not c:
            break
        buf += c
    s.close()
    return json.loads(buf.splitlines()[-1])


def session(argv, env=None, **kw) -> dict:
    return broker({"op": "host_session.run", "argv": argv, "cwd": ".", "env": {"CI": "true", **(env or {})}, "timeout_s": 300, **kw})


def build(ws: Path) -> dict:
    out = {"digest": "build", "status": broker({"op": "status"}).get("host_session")}
    r = session(["/usr/bin/xcrun", "simctl", "list", "runtimes"])
    out["simctl"] = {"exit": r.get("exit_code"), "runtimes": "== Runtimes ==" in r.get("stdout_tail", ""), "error": r.get("error")}
    r = session(["/usr/bin/xcodebuild", "-version"])
    out["xcodebuild"] = {"exit": r.get("exit_code"), "first": (r.get("stdout_tail") or "").split("\n")[0], "error": r.get("error")}
    r = session(["/bin/sh", "-c", 'sleep 300 >/dev/null 2>&1 & echo $! > bg.pid; env > env.txt; echo "$HOME" > home.txt; '
                                  'touch "$HOME/leftover"; mkdir -p "$CACHE" && touch "$CACHE/kept"'],
                env={"CACHE": os.path.join(os.environ["OARBANK_MODULE_DATA"], "cache")}, share=["data:cache"])
    out["background"] = {"exit": r.get("exit_code"), "error": r.get("error"), "detail": r.get("detail")}
    names = sorted(line.split("=", 1)[0] for line in (ws / "env.txt").read_text().splitlines() if "=" in line) \
        if (ws / "env.txt").exists() else []
    out["env_names"] = names
    out["bg_pid"] = int((ws / "bg.pid").read_text()) if (ws / "bg.pid").exists() else None
    out["home"] = (ws / "home.txt").read_text().strip() if (ws / "home.txt").exists() else None
    r = session(["/bin/cat", ".grants/settings.json"])
    out["grants_readable"] = r.get("exit_code") == 0
    r = session(["/bin/sleep", "30"], timeout_s=0.5)
    out["timeout"] = {"timed_out": r.get("timed_out"), "exit": r.get("exit_code")}
    out["cache_kept"] = (Path(os.environ["OARBANK_MODULE_DATA"]) / "cache" / "kept").exists()
    return out


def run(spec_path: Path, ws: Path, out: Path) -> int:
    env = json.loads(spec_path.read_text(encoding="utf-8"))
    res = {"envelope": 1, "schema": "hostci/result@1", "module_version": env.get("module_version", "1.0.0"), "protocol": 1}
    payload = env.get("payload") or {}
    if env.get("stage") == "build":
        report = build(ws)
        # the test reads what the stage saw from the node's module data directory (the result keeps only its digest)
        write(Path(os.environ["OARBANK_MODULE_DATA"]) / f"report-{payload.get('tag', '1')}.json", report)
        write(out, {**res, "payload": {"digest": "build"}})
        return 0
    write(out, {**res, "payload": {"digest": "hostci-golden-1" if payload.get("n") == 1 else f"n{payload.get('n')}"}})
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    for a in ("--spec", "--workdir", "--out"):
        r.add_argument(a, required=True)
    r.add_argument("--events")
    sub.add_parser("doctor").add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd == "doctor":
        print(json.dumps({"runner_protocol": {"supported": [1]}, "health": "healthy", "checks": []}))
        return 0
    return run(Path(a.spec), Path(a.workdir), Path(a.out))


if __name__ == "__main__":
    sys.exit(main())
