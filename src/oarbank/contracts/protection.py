"""Node protection config schema 1 (PLAN D3, D3a-d, D20; docs/design/protection.md).

Owner-set only: a module can never declare or loosen protection. The central copy is the node policy's
"protection" section (edited in the console); the local copy is protection.json beside the agent's home on the
node. The agent unions both and the most restrictive setting wins on every dimension, so the two never conflict.

The action vocabulary contains only fleet-side verbs. There is no field that could name a protected
process as a target (S16 made structural).
"""
import re
import tomllib
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SCHEMA = 1
Mode = Literal["fleet_first", "moderate", "strict_yield"]
DEFAULT_MODE: Mode = "moderate"                 # D3a: a new node's mode until the owner sets one
Metric = Literal["cpu_stall", "ipc_ratio", "gpu_share", "pageins_rate", "progress_rate"]
Scope = Literal["all", "cpu", "gpu", "io"]
# reservation expressions: a number, or peak(<N>s).<metric> [* k] [+ c]
EXPR_RE = re.compile(r"^\s*(\d+(\.\d+)?|peak\(\d+s\)\.(cpu|footprint)(\s*\*\s*\d+(\.\d+)?)?(\s*\+\s*\d+(\.\d+)?)?)\s*$")
Pos = Annotated[float, Field(gt=0)]
NonNeg = Annotated[float, Field(ge=0)]


class _M(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)


# ------------------------------------------------------------------------------------------ node section

class MemoryGuard(_M):
    # Calibrated on 6,946 recorded node samples: 20/10 % stopped admission on a node in 34 % of samples without any
    # memory pressure.
    soft_free_pct: Annotated[float, Field(gt=0, lt=100)] = 12
    hard_free_pct: Annotated[float, Field(gt=0, lt=100)] = 8
    # The floors never ask for more free memory than this, GB, however large the RAM (with the in-use margin's 1 GB,
    # at most 4 GB is held back by default).
    soft_free_gb_max: NonNeg = 3
    hard_free_gb_max: NonNeg = 2
    swap_growth_soft_mb_min: NonNeg = 256
    swap_growth_hard_mb_min: NonNeg = 1024
    min_reclaim_gb: NonNeg = 2

    @model_validator(mode="after")
    def _order(self):
        if self.hard_free_pct >= self.soft_free_pct:
            raise ValueError("memory.hard_free_pct must be below soft_free_pct")
        if self.hard_free_gb_max > self.soft_free_gb_max:
            raise ValueError("memory.hard_free_gb_max must not be above soft_free_gb_max")
        return self


class OwnerStall(_M):
    max: Annotated[float, Field(gt=0, lt=1)] = 0.15


class Implicit(_M):
    frontmost_app: bool = True
    owner_stall: OwnerStall | None = Field(default_factory=OwnerStall)


class Cooldown(_M):
    base_s: Pos = 120
    backoff: Annotated[float, Field(ge=1)] = 2.0
    max_s: Pos = 3840
    window_s: Pos = 3600


class Timing(_M):
    enter_for_s: NonNeg = 4
    exit_after_s: NonNeg = 60
    cooldown: Cooldown = Field(default_factory=Cooldown)


class NodeSection(_M):
    mode: Mode = DEFAULT_MODE
    pause: bool = Field(False, description="Local brake: no fleet work at all (local file only needs no coordinator).")
    gpu_jobs: Literal["never", "when_no_gpu_protected", "certified", "always"] = Field("when_no_gpu_protected", description=(
        "Fleet GPU work beside a protected GPU group: never; only while none is active (default); certified: "
        "cooperative work up to a valid co-tenancy certificate's duty, else as when_no_gpu_protected (D50); always."))
    memory: MemoryGuard = Field(default_factory=MemoryGuard)
    implicit: Implicit = Field(default_factory=Implicit, description="moderate/strict_yield only.")
    defaults: Timing = Field(default_factory=Timing)
    max_pause_s: Annotated[float, Field(ge=10, le=600)] = Field(600, description=(
        "The longest a fleet job stays paused before it is released (a checkpointing runner checkpoints first)."))


# ------------------------------------------------------------------------------------------ rules

class Match(_M):
    """Strongest first: a code-signing requirement or team id survives updates and relocation."""
    requirement: str | None = Field(None, description="Code-signing requirement string (SecCodeCheckValidity).")
    team_id: str | None = Field(None, pattern=r"^[A-Z0-9]{10}$")
    identifier: str | None = None
    bundle_id: str | list[str] | None = None
    path_prefix: str | None = None
    path_contains: str | None = None
    argv_regex: str | None = None
    name: str | None = Field(None, max_length=255, description="The kernel's short name, weakest: p_comm on macOS (16 "
                             "characters), comm on Linux (15), the image file name on Windows.")

    @model_validator(mode="after")
    def _some(self):
        if not any(v for v in self.model_dump().values()):
            raise ValueError("match needs at least one key")
        if self.argv_regex:
            re.compile(self.argv_regex)
        return self


class GpuActive(_M):
    min_busy: Annotated[float, Field(gt=0, le=1)] = Field(
        0.05, description="GPU busy seconds per second of the group's processes, summed over the GPU's engines, over "
                          "the last sample interval. Usage that cannot be read counts as busy.")


class ActiveWhen(_M):
    """Any one trigger that holds activates the rule, after for_s."""
    frontmost: bool | None = None
    cpu_cores_gt: NonNeg | None = None
    footprint_gb_gt: NonNeg | None = None
    gpu_active: GpuActive | None = None
    for_s: NonNeg | None = None


class Reserve(_M):
    cpu: float | str | None = None
    mem_gb: float | str | None = None

    @field_validator("cpu", "mem_gb")
    @classmethod
    def _expr(cls, v):
        if isinstance(v, str) and not EXPR_RE.match(v):
            raise ValueError(f"reservation {v!r}: use a number or peak(<N>s).cpu|footprint [* k] [+ c]")
        return v


class CapFleet(_M):
    slots: Annotated[int, Field(ge=0)] | None = None
    cpu_cores: NonNeg | None = None
    threads: Annotated[int, Field(ge=1)] | None = None
    staging_mbps: NonNeg | None = None
    gpu_jobs: Annotated[int, Field(ge=0)] | None = None
    pools: dict[str, Annotated[int, Field(ge=0)]] = Field(
        default_factory=dict, description="With slots = 0: only jobs reserving these pools may start, up to the tokens.")


class LowerFleet(_M):
    to: Literal["background"] = Field("background", description="macOS background QoS, a CPU quota on Linux, the idle "
                                      "priority class with EcoQoS on Windows.")


class PauseFleet(_M):
    scope: Scope = "all"


class Evict(_M):
    scope: Scope = "all"


class OnExec(_M):
    """A process trigger: the phase is on while a matching owner process runs."""
    match: Match
    tree: Literal["self", "descendants", "same_team"] = "self"


class Source(_M):
    """An owner source (never a module's). A path or glob (`*` in the last component; the newest matching file is
    followed, and a new one is picked up); `~` is the person's home (a system install's session helper reads it)."""
    jsonl: str | None = None
    event: str | None = Field(None, description="The event type: lines whose event_key field equals it (progress: what "
                              "is counted; a field phase: the event carrying the field). No event counts every line.")
    event_key: str | None = Field(None, description="The JSON field naming a line's event type (a dotted path; default "
                                  "event).")
    enter: str | list[str] | None = None
    exit: str | list[str] | None = None
    enter_soon: str | list[str] | None = Field(None, description="An event announcing the phase: on from then (fleet "
                                               "work clears before it starts).")
    field: str | Annotated[list[Annotated[str, Field(min_length=1)]], Field(min_length=1)] | None = Field(
        None, description="A phase from a field of the event type: a dotted path, or a list of them (the first "
        "present on a line decides it; a line with none says nothing).")
    on: str | list[str] | None = Field(None, description="Field values meaning the phase is on.")
    soon: str | list[str] | None = Field(None, description="Field values announcing it (on from then).")
    log_regex: str | None = None
    path: str | None = None
    exec: list[str] | None = Field(None, min_length=1, description="Owner-written probe printing a number (never from a module).")
    on_exec: OnExec | None = None

    def is_phase(self) -> bool:
        """Whether this source names a phase (a during block's): events, a field, or a process trigger."""
        if self.on_exec is not None:
            return True
        if not self.jsonl:
            return False
        if self.field:
            return bool(self.on or self.soon)
        return bool((self.enter or self.enter_soon) and self.exit)


class Protect(_M):
    metric: Metric
    max: NonNeg | None = None
    max_slowdown: Annotated[float, Field(gt=0, lt=1)] | None = None
    window_s: Pos = 20
    source: Source | None = None

    @model_validator(mode="after")
    def _target(self):
        if (self.max is None) == (self.max_slowdown is None):
            raise ValueError("protect needs exactly one of max / max_slowdown")
        if self.metric == "progress_rate" and not self.source:
            raise ValueError("protect.metric = progress_rate needs a source")
        return self


class Actions(_M):
    reserve: Reserve | None = None
    cap_fleet: CapFleet | None = None
    lower_fleet: LowerFleet | None = None
    pause_fleet: PauseFleet | None = None
    protect: Protect | None = None
    evict: Evict | None = None

    def any(self) -> bool:
        return any(getattr(self, k) is not None for k in ACTION_KEYS)


ACTION_KEYS = ("reserve", "cap_fleet", "lower_fleet", "pause_fleet", "protect", "evict")


class During(Actions):
    """Phase-scoped extra actions while an owner-supplied source says a phase is on."""
    source: Source
    tags: list[Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]*$", max_length=32)]] = Field(
        default_factory=list, max_length=8, description="Owner labels reported with the phase (uplink: it uses the "
        "site's internet line); the coordinator aggregates them, the node acts on nothing but the actions.")

    @model_validator(mode="after")
    def _phase(self):
        if not self.source.is_phase():
            raise ValueError("a during source needs jsonl with enter and exit events, jsonl with field and on values, "
                             "or on_exec")
        return self


class Delegate(_M):
    """An owner's delegation of a process tree to host protection (docs/design/workloads.md): pause and lower only."""
    actions: list[Literal["pause", "lower"]] = Field(min_length=1, description="What protection may do (stop is not offered).")


def unspoofable(m: dict) -> bool:
    """A matcher a module cannot claim: a code-signing identity, or one executable's exact path."""
    p = m.get("path_prefix") or ""
    return bool(m.get("requirement") or (m.get("team_id") and m.get("identifier"))
                or (p and not p.endswith(("/", "\\"))))


class Rule(Actions):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]*$", max_length=64)
    match: Match
    tree: Literal["self", "descendants", "same_team"] = "self"
    active_when: Literal["present"] | ActiveWhen = "present"
    ignore: bool = Field(False, description="Only removes the processes from heuristic triggers; memory still counts.")
    enter_for_s: NonNeg | None = None
    exit_after_s: NonNeg | None = None
    during: list[During] = Field(default_factory=list)
    delegate: Delegate | None = Field(None, description=(
        "The matched tree is the owner's own work that protection may pause or lower as fleet work (with the node "
        "setting delegated_processes on); no other action goes with it."))
    immediate: bool = Field(False, description="The rule's during phases act at once, between ticks (the event path; "
                            "S25), with the phase's own exit as hysteresis, and while its group is present before it is "
                            "active.")

    @model_validator(mode="after")
    def _actions(self):
        if self.delegate is not None:
            if self.ignore or self.any() or self.during:
                raise ValueError(f"rule {self.id}: a delegate rule has no other action")
            if not unspoofable(self.match.model_dump(exclude_none=True)):
                raise ValueError(f"rule {self.id}: delegate needs a matcher a module cannot spoof: requirement, or team_id "
                                 "with identifier (macOS), or path_prefix naming one executable's exact path (Linux, Windows)")
            return self
        if self.ignore and (self.any() or self.during):
            raise ValueError(f"rule {self.id}: ignore cannot be combined with actions")
        if not self.ignore and not (self.any() or self.during):
            raise ValueError(f"rule {self.id}: needs at least one action (or ignore = true)")
        if self.tree == "same_team" and not (self.match.team_id or self.match.requirement):
            raise ValueError(f"rule {self.id}: tree = same_team needs a team_id or requirement matcher")
        return self


class ProtectionConfig(_M):
    schema_: Literal[1] = Field(1, alias="schema")
    node: NodeSection = Field(default_factory=NodeSection)
    rules: list[Rule] = Field(default_factory=list, alias="rule")

    @model_validator(mode="after")
    def _unique(self):
        ids = [r.id for r in self.rules]
        if len(ids) != len(set(ids)):
            raise ValueError("rule ids must be unique")
        return self


def load(path: str | Path) -> ProtectionConfig:
    return ProtectionConfig.model_validate(tomllib.loads(Path(path).read_text(encoding="utf-8")))


# ------------------------------------------------------------------------------------------ per OS

OS_TOKENS = ("darwin", "linux", "windows")
# the longest match.name that can match: p_comm keeps 16 characters, Linux's comm 15; a Windows image name is whole
NAME_LIMIT = {"darwin": 16, "linux": 15, "windows": 255}
NO_SIGNING = {"linux": "Linux executables carry no code-signing identity",
              "windows": "Windows signatures (Authenticode) carry no Team ID or signing identifier"}
SUPPORT_VECTORS = Path(__file__).parent / "fixtures" / "protection-support-vectors.json"


def refusals(config: dict, os: str) -> list[str]:
    """Why a (valid) protection section cannot run as written on a node of this OS: the agent's support.rs, held
    equal by shared vectors (fixtures/protection-support-vectors.json). Empty: it can. An unknown OS refuses
    nothing."""
    out = []
    rules = config.get("rule") or config.get("rules") or []
    # a delegation names the owner's processes by what a module cannot copy (support.rs, the same words)
    for r in [r for r in rules if r.get("delegate")]:
        m = r.get("match") or {}
        signed = bool(m.get("requirement") or (m.get("team_id") and m.get("identifier")))
        p = m.get("path_prefix") or ""
        path = bool(p) and not p.endswith(("/", "\\"))
        if os == "darwin" and not signed:
            out.append(f"rule {r.get('id')}: on macOS a delegation names a code-signing identity (requirement, or team_id "
                       "with identifier): a path can be copied")
        elif os in ("linux", "windows") and (not path or signed):
            out.append(f"rule {r.get('id')}: on {os} a delegation names one executable's exact path (path_prefix), and "
                       f"nothing else identifies it ({NO_SIGNING[os]})")
    for r in [r for r in rules if not r.get("delegate")]:
        rid, m = r.get("id"), r.get("match") or {}
        why = NO_SIGNING.get(os)
        if why:
            for key in ("requirement", "team_id", "identifier"):
                if m.get(key):
                    out.append(f"rule {rid}: match.{key} is a macOS code-signing identity, and {why} "
                               "(match on path_prefix, path_contains, name or argv_regex)")
            if m.get("bundle_id"):
                out.append(f"rule {rid}: match.bundle_id names a macOS app bundle, and {os} has none "
                           "(match on path_prefix, path_contains, name or argv_regex)")
        limit = NAME_LIMIT.get(os)
        if limit and m.get("name") and len(m["name"]) > limit:
            out.append(f"rule {rid}: match.name {m['name']!r} is longer than the {limit} characters {os} keeps of a "
                       "process's name, so it would never match")
        for n, d in enumerate(r.get("during") or []):
            em = ((d.get("source") or {}).get("on_exec") or {}).get("match") or {}
            if why:
                for key in ("requirement", "team_id", "identifier"):
                    if em.get(key):
                        out.append(f"rule {rid}: during[{n}].source.on_exec.match.{key} is a macOS code-signing identity, "
                                   f"and {why} (match on path_prefix, path_contains, name or argv_regex)")
        if (r.get("protect") or {}).get("metric") == "ipc_ratio" and os in NO_SIGNING:
            out.append(f"rule {rid}: protect.metric = ipc_ratio needs per-process instruction and cycle counters, which "
                       "only macOS gives an unprivileged agent (use progress_rate, cpu_stall or gpu_share)")
    return out
