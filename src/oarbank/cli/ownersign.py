"""What every owner signature made by this CLI shares: the owner key lives on the owner's machine, the coordinator never
holds it, so nothing is signed before the owner has seen it here.

- `SignRefused`: why a signature was not made (the command exits with it);
- `sha256` / `parse`: the hash shown and checked, and the statement as an object;
- `load_private` / `save_private`: the local records beside the key (0600, never fetched from the coordinator):
  `node-statements.json` (cli/nodesign.py, which also pins the fleet) and `coordinator-moves.json` (cli/movesign.py);
- `confirm`: `--show` signs nothing, `--expect-sha256` signs exactly one hash (a wrong one is always refused), `--yes`
  signs without asking where the caller allows it, and otherwise the owner answers `[y/N]` at a terminal;
- `sign_build`: the same for the statements the CLI builds itself around a hash the coordinator reports (an agent build,
  a coordinator build, a module release, a fleet release): what the signature vouches for is printed with that hash.
"""
import hashlib
import json
import sys
from pathlib import Path


class SignRefused(Exception):
    pass


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def parse(stmt: str) -> dict:
    try:
        s = json.loads(stmt)
    except (TypeError, ValueError) as e:
        raise SignRefused(f"the statement is not JSON ({e})")
    if not isinstance(s, dict):
        raise SignRefused("the statement is not a JSON object")
    return s


def load_private(p: Path, what: str) -> dict | None:
    """A record beside the key (None: none yet); refused when others can read it or it is not a JSON object."""
    if not p.exists():
        return None
    from ..platform import files
    if not files.owner_only(p):
        raise SignRefused(f"{p} has {files.access(p)}; the record of {what} must be readable by its owner only")
    try:
        r = json.loads(p.read_text(encoding="utf-8"))
    except ValueError as e:
        raise SignRefused(f"{p} is not JSON ({e}): fix or remove it (the next signature then shows everything as new)")
    if not isinstance(r, dict):
        raise SignRefused(f"{p} is not a record of {what}")
    return r


def save_private(p: Path, rec: dict) -> None:
    from ..platform import files
    files.write_private(p, json.dumps(rec, indent=1, sort_keys=True) + "\n")


def confirm(digest: str, *, question: str, show_hint: str, show=False, yes=False, expect_sha256=None, isatty=None,
            out=print, yes_refused: str | None = None, no_terminal: str, hash_name="the statement's sha256",
            changed="it changed since that hash was taken; review it again (--show)") -> bool:
    """Whether to sign (False: `--show`, nothing to sign); SignRefused when the owner did not agree to exactly this."""
    if show:
        out(show_hint)
        return False
    if expect_sha256 is not None:
        if expect_sha256.strip().lower() != digest:
            raise SignRefused(f"{hash_name} is {digest}, not {expect_sha256.strip()}: {changed}")
        return True
    if yes and yes_refused:
        raise SignRefused(yes_refused)
    if yes:
        return True
    tty = sys.stdin.isatty() if isatty is None else isatty
    if not tty:
        raise SignRefused(no_terminal)
    if input(f"{question} [y/N] ").strip().lower() != "y":
        raise SignRefused("not signed")
    return True


def sign_build(lines: list[str], artifact_sha256: str, command: str, *, show=False, yes=False, expect_sha256=None,
               isatty=None, out=print, what="build") -> bool:
    """Print what the signature vouches for, then confirm it: `--expect-sha256` is the artifact's sha256 (the statement
    itself carries the signing time), the hash of the file you built or downloaded (`shasum -a 256 <file>`)."""
    for line in lines:
        out(line)
    return confirm(artifact_sha256, question=f"sign this {what}?", show=show, yes=yes, expect_sha256=expect_sha256,
                   isatty=isatty, out=out, hash_name=f"the {what}'s sha256",
                   changed=f"the coordinator names another {what} than the one you checked",
                   show_hint=f"nothing signed (--show). To sign exactly this {what}: {command} --expect-sha256 {artifact_sha256}",
                   no_terminal=f"nobody at a terminal to confirm: pass --expect-sha256 {artifact_sha256} after checking it "
                               "against your file, or --yes")
