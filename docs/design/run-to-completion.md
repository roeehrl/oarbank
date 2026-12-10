# Run-to-completion stages: full speed or not at all

Status: designed for **core 2.12** and **oarbank-sdk 1.9** (PLAN D71; invariant S33). Requested in
[oarbank-sdk#53](https://github.com/roeehrl/oarbank-sdk/issues/53) for the public CI module (tests with real
few-second deadlines).

## The problem

Host protection slows fleet work down when the owner needs the machine: it lowers a job (background QoS on macOS, a
background CPU quota on Linux, a low priority class on Windows), sends a cooperative runner a thread count or a GPU duty,
pauses it, and only then stops it. For most work a slow run is still a correct run. For some it is not: tests with real
deadlines (timeouts, network scheduling probes, media pipelines), benchmarks, anything whose result means something only
at full speed. A throttled run of such a job produces a wrong answer, not a slow one.

## The decision (D71)

A stage may declare that its jobs run at full speed or not at all:

```toml
[[stages]]
name = "integration"
run_to_completion = true            # admit only at full speed; never lowered, throttled or paused
exclusive = "timing"                # optional: never beside another job of class "timing" on the node
requires = { resources = { cpu = 2, mem_gb = 2 } }
```

- **Admission.** A job of such a stage is granted only by a node at **full speed** (below) and, with `exclusive`, only
  where no other live attempt of a stage with the same `exclusive` class runs (granted ones of the same claim count
  too). Otherwise it waits, and explain says why: `WAITING_FOR_FULL_SPEED` (with the node's own reason) or
  `EXCLUSIVE_CLASS_BUSY` (with the class and how many run there).
- **During the run.** Protection never lowers, throttles, duty-cycles or pauses it. Whenever protection would act on it
  (its tick would lower or pause it, send it a thread count or a GPU duty, cap the CPU fleet work may use, gate the GPU
  it uses; an immediate rule's fast path or the site's uplink hold would pause it), the agent **stops it and releases
  it** as `preempt_rtc`: requeued, never charged to the job (no retry used, no backoff) or to the node (no failure
  recorded), exactly like `preempt_site` and `preempt_protection`.
- **Owner protection still wins.** The flag changes only *how* fleet work yields (stop instead of slow), never *whether*
  it yields, nor how fast: the stop happens in the same tick (or event) that would have slowed it.

`exclusive` needs `run_to_completion`; it is a name (`[a-z][a-z0-9_]*`). Both need `requires.core >= 2.12`. A
bootstrap or cleanup stage cannot be run-to-completion (they are the core's own short runs, and a bootstrap job
already runs with the narrowest grants). Goldens of a run-to-completion stage are run-to-completion too: they run the
stage.

### Full speed

A node is at full speed when nothing in host protection limits or may act on fleet work there now. The agent computes
it with its capacity each tick and reports it with every claim (`full_speed`, `full_speed_why`):

| Not at full speed while | `full_speed_why` |
|---|---|
| the node does not admit work at all (desired state, local pause, schedule, memory cap, a rule's no-admit) | the capacity's own reason (`local_pause`, `outside_schedule`, `rule:<id>`, …) |
| the memory guard is above clear | `guard:memory` |
| any active protection constraint other than a reservation: a CPU or slot cap, a thread cap, a GPU job limit, a pause scope, pool-jobs-only, an evict | the binding source (`rule:<id>`, `l1:budget`, `protection:gpu`, …) |
| an active rule with a dynamic action (`protect`, `pause_fleet`, `lower_fleet`, a `during` block whose phase is on) | `rule:<id>` |
| the dynamic layer is above rung 0 or probing | `dynamic:rung<n>`, `dynamic:probe` |
| an A/B harness run is in progress on the node | `harness:<run>` |
| the thermal state is above nominal | `thermal` |

A rule that only *reserves* CPU or memory for a protected program does not by itself end full speed: a reservation
shapes how much the node admits, never what a running job gets, and the free capacity the node reports already leaves
it out. The coordinator adds one condition the agent cannot see: **the node's site is in an uplink hold**
(sites.md), which keeps every run-to-completion job off every member of the site, network-heavy or not, because a
hold that starts mid-run would release it.

An agent that does not report `full_speed` (older than 2.12) is never at full speed (fail safe; explain shows
"the agent does not report full speed").

### What the agent does during the run

- The protection controller marks each fleet job view `rtc`. It never makes a run-to-completion job a GPU duty unit,
  never probes it, never writes it a throttle document, and after the tick's plan is made it takes every
  run-to-completion attempt out of the lowered and paused sets and out of the throttle documents and releases it
  instead (`Eviction { reason: "preempt_rtc" }`), journaled as `attempt_rtc_stopped` (`RTC_STOP`) with what protection
  would have done (`lowered`, `paused`, `throttled`, `gpu_duty`, `gpu_gate`, `cpu_cap`). A job the tick already
  evicts for another reason (`preempt_memory`, `limit_mem`, `preempt_protection`) keeps that reason.
- A protection constraint that caps fleet CPU (a rule's `cap_fleet.cpu_cores`, a binding L1 budget, the strict-yield
  ramp) or threads, or that sets `gpu_jobs` to zero while the job uses the GPU, releases every running
  run-to-completion job: it would otherwise run under a quota or beside a GPU gate.
- The immediate-rule fast path (D51), between ticks, releases a run-to-completion job in scope instead of pausing it.
- The site hold (sites.md) releases a network-heavy run-to-completion job at once instead of pausing it.
- Every release goes through the existing stop path: the runner's stop (and its checkpoint-then-stop when it declares
  `checkpoint`), then the attempt ends `preempt_rtc`.

### Interactions

- **Workloads do not get it.** A workload never completes; its ladder (D45) already offers stop-and-hold instead of slow
  through `pause_tolerance_s = 0`, but it is throttled and lowered before it is paused. "Run to completion" has no
  meaning for a process that has no completion, and requeueing does not exist for a seat-based process. The SDK
  rejects the keys on a workload (they are stage keys); a full-speed workload mode can be designed when a module needs
  one.
- **Host sessions.** A host-session process (host-sessions.md) started for an attempt of a run-to-completion stage is
  part of that attempt and gets the same treatment: never lowered, throttled or paused; whatever would act on it (a
  pause or lowering of the attempt's uid, a site hold) releases the attempt as `preempt_rtc`, which cleans its slot like
  any release. It is still released, never exempt: owner protection wins. The agent's job state (`JobState.rtc`) and the
  protection view (`FleetJobView.rtc`) carry the flag, so the host-session code reads it there.
- **GPU duty governor (D50).** A run-to-completion GPU job is not a duty unit. While a rule gates the GPU, the node is
  not at full speed (no new admission), and a running one is released rather than given a duty.
- **Sites (D55).** Admission waits during an uplink hold; a hold starting mid-run releases network-heavy ones at once.
- **FastPause and immediate rules (D51).** Released between ticks, not paused.
- **A/B harness (D52).** The harness never selects a run-to-completion job as work under test (its arms pause, evict or
  duty work), and a node with a harness run in progress is not at full speed, so none starts there; one already running
  is left alone (it is background load to the run, like any work the selector does not match).
- **Memory guard.** Unchanged: its victim is stopped (`preempt_memory`), never slowed; a soft guard ends full speed.
- **`pause_tolerance_s`** is a workload key and does not apply. The node's longest pause (10 minutes) does not apply
  either: a run-to-completion job is never paused.
- **Checkpoints.** Allowed. A `preempt_rtc` release asks a checkpointing runner for a checkpoint before it stops, so
  the next attempt (on any node at full speed) resumes. Whether a resumed run is still valid is the module's call: a
  benchmark that measures one continuous run should not declare `checkpoint`.
- **Retries.** A `preempt_rtc` release does not count toward `retry.max_attempts`. A busy node can release the same job
  repeatedly; each release is visible (journal, attempt history), and the job goes to whichever node is at full speed
  first.

### Author guidance

Use it rarely: only for stages whose result is wrong, not merely slow, when the machine is shared. Such jobs wait for
idle machines, so they queue longer on a fleet of personal computers. Keep them short (a release loses the work since
the last checkpoint, or all of it), declare honest `resources` (the job gets exactly what it reserved, never more),
and use `exclusive` for jobs that disturb each other's timing (two latency tests on one node).

## Prior art

Run-to-completion is "Guaranteed or nothing" for a shared personal machine:

- Kubernetes gives Guaranteed pods (requests equal to limits) the last place in node-pressure eviction, and the CPU
  Manager's `static` policy gives "containers that are both part of a Guaranteed pod and have integer CPU requests"
  exclusive CPUs, out of the shared CFS pool
  ([QoS](https://kubernetes.io/docs/concepts/workloads/pods/pod-qos/),
  [CPU manager](https://kubernetes.io/docs/tasks/administer-cluster/cpu-management-policies/)). Its preemption is a
  graceful termination, never a slowdown
  ([priority and preemption](https://kubernetes.io/docs/concepts/scheduling-eviction/pod-priority-preemption/)).
- CFS bandwidth control throttles a group once its quota for the period is spent
  ([sched-bwc](https://docs.kernel.org/scheduler/sched-bwc.html)); quotas throttle even below the limit on bursty work
  ([kubernetes#67577](https://github.com/kubernetes/kubernetes/issues/67577)). That is exactly what a deadline test must
  never run under, so a CPU cap releases the job instead.
- Nomad reserves whole cores (`resources.cores`: "No task will be allowed to run on a CPU core reserved for another
  task") and preempts lower-priority allocations back into the plan queue
  ([CPU](https://developer.hashicorp.com/nomad/docs/concepts/cpu),
  [preemption](https://developer.hashicorp.com/nomad/docs/concepts/scheduling/preemption)).
- Borg separates latency-sensitive from batch tasks and priority bands; under CPU shortage the Borglet throttles,
  favouring latency-sensitive tasks, and kills under memory shortage
  ([Verma et al., EuroSys 2015](https://research.google.com/pubs/archive/43438.pdf)).

Oarbank cannot reserve cores on an owner's laptop, and the owner always wins, so it takes the other half: admit only
when nothing competes, and preempt (stop and requeue) instead of throttling.

## Wire and names

| Where | Name |
|---|---|
| Manifest stage keys | `run_to_completion` (bool), `exclusive` (class name) |
| Release entry stage | `run_to_completion: true`, `exclusive: "<class>"` (only when set) |
| Claim body (agent → coordinator) | `full_speed` (bool), `full_speed_why` (string or null) |
| Capacity (heartbeat, local status) | `full_speed`, `full_speed_why` |
| Explain reason codes | `WAITING_FOR_FULL_SPEED`, `EXCLUSIVE_CLASS_BUSY` |
| Attempt end reason | `preempt_rtc` (code `PREEMPT_RTC`), not charged |
| Decision journal | kind `attempt_rtc_stopped`, reason `RTC_STOP`, detail `{attempts, why}` |
| Invariant | S33 |

## Invariant S33

*A run-to-completion attempt is never in a lowered, throttled or paused state.* Checked from the decision journal: no
`attempt_lowered` or `attempt_paused` record, and no GPU duty record (`GPU_DUTY_*`), names an attempt whose job's
stage (at the attempt's module version) is run-to-completion; and every `attempt_rtc_stopped` record's attempts ended
(`preempt_rtc`, or an earlier end) within the S18 window. The controller's property test checks the same for every
generated tick.

TLA+ is not warranted. The property is local to one controller tick (a filter on its output) and to the agent's two
event paths, with no new protocol between processes. The race `OarbankFastPause` models (a fast pause against a tick
that read its sources earlier, which could resume it) cannot happen to a run-to-completion job: the fast path
*releases* it, which no later tick can undo. Admission reuses the claim predicates inside claim's transaction, whose
snapshot `OarbankLease` already models (`OarbankLease_h_claim_snapshot`). The controller tests, a property test over
random ticks and S33 over the journal cover it.

## Verification

- Protection crate: controller tests where each kind of action (lower, pause, throttle, GPU duty, GPU gate, CPU cap,
  harness) meets a run-to-completion job and becomes `preempt_rtc`; a property test over random inputs that no
  run-to-completion attempt is ever in `lowered`, `paused` or `throttle`; capacity tests for `full_speed`.
- Agent: the fast path and the site hold release a run-to-completion job instead of pausing it.
- Coordinator: claim and explain agree (the shared predicate) on `WAITING_FOR_FULL_SPEED` and `EXCLUSIVE_CLASS_BUSY`;
  an admission test that the job waits while the node reports a constraint and is granted once it clears; `preempt_rtc`
  is not charged; S33 catches a lowered or paused run-to-completion attempt.
- End to end (tests/rust): a run-to-completion job runs on a real agent; a synthetic protected process activates a
  `lower_fleet` rule mid-run; the job is released as `preempt_rtc` (never lowered: no `attempt_lowered` names it), and
  is granted again once the rule clears.

## Implementation status

Built on branch `rtc-netgrant` (core and SDK): the SDK keys, schemas, spec and lint; the protection controller's
release (`release_rtc`) and `full_speed_block`, the capacity's `full_speed`; the agent's claim body, job state, fast
path and site hold; the coordinator's predicates (claim and explain), grant flag, exclusive-class count, `preempt_rtc`
as a non-failure release, S33, the release entry's stage flags, and the console's node, module and job pages. Tested
by `rust/crates/oarbank-protection/tests/run_to_completion.rs` (each action, full speed, and a randomized property:
no run-to-completion attempt is ever lowered, paused or throttled and other work yields exactly as before), a certified
GPU duty test, the agent's fast-path and site-hold test, `tests/test_run_to_completion.py`, and the end-to-end
`tests/rust/test_agent_run_to_completion.py` (a lowering rule activates mid-run; the job is released, never lowered,
requeued uncharged, waits while the rule lasts and runs again after it). The end-to-end test runs the coordinator as
2.12.0 through a `sitecustomize` shim, since the core's version is bumped only when 2.12 is released.
