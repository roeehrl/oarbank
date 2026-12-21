# Host protection

A node runs fleet jobs beside its owner's own work. Protection decides, every few seconds, how much fleet work the
machine may run without harming that work (PLAN D3, D3a–D3d, D20). The owner sets it for the fleet, a group of nodes or
one node; modules can never declare or loosen it.

- **The contract** is `oarbank.contracts.protection` (schema 1, `schemas/protection-config-1.schema.json`), with a
  worked example in `src/oarbank/contracts/fixtures/protection-example.toml`.
- **The engine** is the agent's `oarbank-protection` crate: a pure decision core over process, meter and owner sources,
  with a native backend per OS (macOS, Linux and Windows).
- **The central copy** is on the settings chain (docs/design/settings.md, "Protection on the chain"): three settings,
  `protection.mode` (the most specific value wins; a fleet or group value may lock it), `protection.rules` (every
  scope's rules apply together: a rule only ever protects more) and `protection.node` (the rest of the node section:
  memory guard, timing, GPU jobs, longest pause). The coordinator assembles each node's effective section from the
  fleet's, its groups' and its own values, leaves out a rule its OS cannot run (and names it), and sends the result in
  the node's policy. **The local copy** is `protection.json` beside the agent's home on the node. The agent unions both,
  and the stricter setting wins on every dimension, so the two never conflict.
- **Editing**: the protection page of a node shows its effective rules with where each comes from and edits the node's
  own section; the fleet's section is on Settings, a group's on its page (`protection.rules.update` with a node,
  `fleet` or `group:<group>`; a T2 change with the per-node review and, for a node, the live matches). Rule ids are
  unique on a node: a change that would meet the same id from two scopes is refused. **Rolling out**: add rules to a
  small group first (a canary group), watch it, then promote them to the fleet (`settings.promote`: they join the
  fleet's rules and leave the group's in one change, so the canary nodes see no change). This replaces the per-node
  copy, canary and promote of earlier versions, which wrote the same section to every node.
- **History**: each change of a node's effective section appends a row to `protection_versions` (with the settings
  revision that made it); S18 judges a rule by the version in effect when it became active. A home whose nodes still
  held their own sections is converted once: what every node had in common became the fleet's, the rest stayed on each
  node (`protection.hoist`, the `protection_hoisted` event).

## Authority: only the fleet's own processes

The agent signals, lowers or pauses only processes in its spawn registry (a pid plus its start time, or a descendant of
one). Ending its own runners when it stops, or those an agent that was killed left behind, goes by the agent's
runner records, which hold the same identity (a pid and its start time) for every process of a runner
([architecture.md](architecture.md), "Stopping the agent"). The action vocabulary has no verb whose target is a protected process, and the schema no field that could name
one (S16). Unknown processes are never signalled; their memory always counts. A workload's container leader is a
member like a runner, and a workload's process that left its process group (macOS: found by its sandbox identity) is
signalled one at a time, its start time checked first, as a member of that workload ([workloads.md](workloads.md)).
The one widening is the owner's own: with the node setting `delegated_processes` on, an owner rule with `delegate`
names processes of the owner's that protection may pause and lower (never stop), one at a time, each by its pid and
start time, journaled with the rule (below, "Workloads and delegated processes"). S16 reads: the agent never signals
or reschedules a process outside its spawn registry or the owner's delegations.

## Whose processes

The owner's processes are those of the agent's own account (the personal scope runs as the person) and, for a system
install, of the people using the machine: on macOS every person's account (uid 501 and up), described by its session
helper where one reports (each GUI login runs one); on Linux every person with a logind session (in front or not, or
left closing with programs running), every account a session helper has reported for since the service started, and,
when logind cannot be asked, every person's account (uid 1000 to 60000); on Windows each person's own processes in
their session. A system install's agent runs as a service account that may not
read everything about another account's processes: on macOS their arguments, CPU time, footprint and scheduler
counters (rusage) and the app in front of their session; on Linux their executable path and open files (ptrace
access); on Windows their command line (a process handle); and on Linux and Windows their display and input. A
**session helper**, the agent's binary run as the person in their session (`oarbank-agent session-helper`: a
LaunchAgent loaded in every GUI login on macOS, a global systemd user unit on Linux, started by the elevated helper
service on Windows), reports those facts every two seconds over a local endpoint the agent serves
(`/Library/Application Support/Oarbank/run/session.sock`, `/run/oarbank/session.sock`, `\\.\pipe\oarbank-session`):
the person's processes with their paths and arguments, their resource use (macOS, read back as of one report ago and
interpolated between reports, so rates never jump with the reports' timing), their GPU use (Linux), the front app or
window (macOS, Windows) and the last input (Windows). The endpoint names the account or session that sent a report
(the Unix socket's peer credentials, the pipe client's session), the agent accepts claims only about processes of that
account or session that started when the claim says, and it forgets a helper ten seconds after its last report. A
process of a person whose helper reports is listed once the helper has described it, at most one report after it
started; until then it would match every rule whose facts only the helper can read. A helper can only describe its own
person's work. Without one (none connected, or its last report older than ten seconds), the person's processes are
still listed and evaluated fail-safe (below, "Without a session helper"); on Windows the system's own processes in that
person's session then count as the owner's too. When the person without a helper is the console's account, the front
app reads as unknown, which counts as in front and shows as a node condition. The macOS service reads the rest itself:
every account's processes and paths (`sysctl kern.proc`, libproc), code-signing identity where it may read the
executable, GPU time and the HID idle time.

### Session helpers across updates

A session helper runs the installed package's agent binary (launchd's LaunchAgent, the systemd user unit and the
Windows elevated helper all start the one beside the launcher), so it should run the package's version. That is not
always the service's own version: an agent-only channel build may be newer than the package. In 2.10.4 and earlier nothing
restarted helpers after an update. A Windows helper started on 10/11 survived both the 2.10.3 and the 2.10.4 package
updates and kept describing its person's processes with old code. Now:
- **Versions.** Every report carries the helper's `version`, and the heartbeat lists each connected helper beside the
  expected version.
- **A restart request.** The service asks a helper of another version, on that helper's own connection, to exit
  (`restart`). It asks again for the same version only after 10 minutes, since a helper started again from an unchanged
  binary would only churn. Its supervisor then starts the installed binary.
- **Packages replace old helpers.** A helper too old to say its version, or to understand the request, is replaced by
  the package install:
  - **macOS.** The pkg postinstall kickstarts the LaunchAgent in every GUI domain with a console login or a running
    helper. When that fails it ends the helper, and launchd starts it again.
  - **Linux.** The deb/rpm postinstall ends every running helper, and its user manager starts it again
    (`Restart=always`).
  - **Windows.** The MSI restarts the elevated helper. When it starts, it ends any session helper it did not start (the
    installed agent's executable in a person's session) before starting its own in each session.
- **The condition.** `PROTECTION_SESSION_HELPER_OUTDATED` names the helpers that are not current.

### Without a session helper

*Decision (protected programs have priority; protection fails safe).* A person's processes are never invisible because
their session helper is not connected, has stopped reporting, or cannot be served (`PROTECTION_SESSION_HELPER_UNAVAILABLE`).
Before this, the macOS service listed another account's processes only once its helper had described them, so a rule on
a program in a person's home matched none of them while the helper was down and the program was silently unprotected.
Now the service lists them from what it reads itself and every rule evaluates them fail-safe; the helper's report, once
it comes, replaces this fallback for the processes it describes.

- **What is read.** macOS: pid, parent, start time, uid and short name from `sysctl kern.proc` (one `KERN_PROC_ALL`
  call a tick, as cheap as the per-account calls it replaces), the executable's path from `proc_pidpath`, and CPU time
  and footprint from `proc_pid_rusage` where it answers (it does not for another account's process unless the service
  is root). Linux: everything but the executable's path, which stays unreadable without the helper. Windows: everything
  but the command line. Nothing new is sampled: the tick's cadence (2 s) is unchanged.
- **Matching.** A key whose fact is unreadable counts as holding, as for any unreadable fact: arguments, a code-signing
  identity Security cannot read (an executable in a person's home the service account may not read, as opposed to
  unsigned code, which never matches), a bundle id whose `Info.plist` it may not read, and on Linux the path. Such a
  process takes part from its second sighting, as every unreadable one does. `tree = "descendants"` follows the parent
  pids the kernel reports, so a matched program's whole tree is protected.
- **Activity.** A `cpu_cores_gt` or `footprint_gb_gt` threshold over a group with a process whose use cannot be read
  counts as exceeded; an unknown front app counts as in front and unreadable GPU use as busy, as before. Caps, pauses,
  lowering and GPU holds of such a rule therefore apply while any matched process runs.
- **Reservations stay bounded.** A rule's reserve expression is evaluated as usual over the group's history, where a
  process whose use cannot be read counts at its last reading: the footprint its helper last reported (kept by the
  service while the process runs) and its last measured CPU rate. A process never measured counts at 1 GB and one core
  (`UNMEASURED_FOOTPRINT_GB`, `UNMEASURED_CPU_CORES`), at most 8 GB and 4 cores a rule's group
  (`UNMEASURED_GROUP_*`): an argument key matches every such process of the person, and the stand-ins must not grow
  with them. So `peak(300s).footprint + 2` over a helperless trainer measured at 12 GB before its helper went reserves
  14 GB plus at most 8 for its unmeasured processes, and over one never measured at most 10 GB. The memory floors,
  which read system-wide memory and need no helper, still catch what the estimate misses.
- **Shown.** A rule's report counts the processes it holds this way (`without_helper`), the console, explain and
  `oarbank protection show` list `PROTECTION_WITHOUT_HELPER` ("rule ...: n processes evaluated without session helper
  (fail-safe)") while it is above 0, and `PROTECTION_SESSION_HELPER_UNAVAILABLE` says the same of a service that cannot
  serve its helpers at all.
- **Trade-off.** A rule keyed on arguments (`argv_regex`, a `path_contains` marker that sits in an argument) holds
  every process of a person without a helper, so it is active whenever that person runs anything: protection
  over-applies rather than misses the program. Keying such a rule on the path, where the path carries the marker,
  keeps it precise without the helper.
- **Per OS.** macOS: as above. Linux had the same gap for a person whose session was not in front (switched away on
  the seat), left closing after logout, or whose helper had gone, and for everyone when logind could not be asked:
  those accounts are now the owner's too. Windows already listed every process of a session without a helper as the
  owner's; its processes are now marked and reported the same way.

## Module services

A running module service is fleet work, like a job: its processes are in the fleet's pids, so they never match an owner
rule and never count as the owner's work (a GPU-resident model server cannot make a `gpu_active` rule fire). Its
`reserves_host_memory` reservation is charged to capacity, and a job reserving a pool of a GPU service (`services[].gpu`)
is a GPU job. Protection may stop only a `yieldable` service, and it releases the attempts using it with the same
reason, so they are requeued without a charge ([service-endpoints.md](service-endpoints.md)):

- at the memory hard floor the victim is the largest footprint among jobs and yieldable services (journaled as
  `MEMORY_HARD_FLOOR_SERVICE`); the soft floor then keeps an idle yieldable service from starting again;
- a rule's `evict` stops every yieldable service with the jobs;
- while GPU work may not run (`gpu_jobs` is 0: the owner's `never`, a protected process using the GPU, a rule's GPU cap
  or pause), every yieldable GPU service stops.

A stopped service is held down for as long as its cause lasts (`services_held` in the telemetry); each stop is journaled
as `service_stopped` (`PROTECTION_SERVICE_STOP`).

## Workloads and delegated processes

A workload ([workloads.md](workloads.md)) is fleet work like a job: its processes are in the fleet's pids and its
declared `resources` (cores and memory) count against capacity while it runs. It enters the dynamic controller with a
stable id of its own, never as an attempt, and the pause probe never pauses it. Its ladder:

1. it does not start while the combined constraint admits no work, or pauses work of its kind (a GPU workload while GPU
   work may not run), or the memory guard is not clear;
2. while the CPU budget (or a rule's core or thread cap) binds it is throttled: its share as the control document's
   `threads` (`cooperative_throttle`) and, on Linux and Windows, as a hard CPU cap on its container;
3. it is lowered as jobs are;
4. it is paused where a job would be, only if it can be (`freeze_ok`: its container is frozen, its members outside the
   group included; `cooperative_pause`: through the control document) and its `pause_tolerance_s` is above 0; one that
   cannot be paused is lowered instead;
5. paused continuously for its tolerance (or the pause ceiling), it is stopped and held while it would still be paused
   (`WORKLOAD_PAUSE_TOLERANCE`); the memory guard's victim (by footprint, among jobs, yieldable services and workloads:
   `MEMORY_HARD_FLOOR_WORKLOAD`) is held until the guard is clear; a rule's `evict` holds every workload while it lasts;
   a GPU workload that cannot be paused is held while GPU work may not run. A hold is no failure: once the cause clears
   it starts again after its `restart.backoff_initial_s`.

Each change is journaled with the workload's key (`WORKLOAD_PAUSE`, `WORKLOAD_RESUME`, `WORKLOAD_LOWER`,
`WORKLOAD_RESTORE`, `WORKLOAD_THROTTLE`, `WORKLOAD_HOLD`, `WORKLOAD_RELEASE`), and every signal goes through the
registry (`actuation` records carry `workload`). While protection holds a workload paused its health check waits.

**Delegated processes.** An owner rule `{"id": ..., "match": ..., "tree": ..., "delegate": {"actions": ["pause",
"lower"]}}` carries no other action and protects nothing: the processes it names are the owner's own work that
protection may treat as pausable, lowerable fleet work, with the node setting `delegated_processes` on (off by
default; a machine's managed policy can force it off). Its matcher must be one a module cannot spoof, refused per OS
otherwise: on macOS a code-signing identity (`requirement`, or `team_id` with `identifier`), on Linux and Windows
`path_prefix` naming one executable's exact path, which must also be trusted at every match (Linux: the file and every
directory above it owned by root and writable by no one else; Windows: under Program Files or the Windows folder). An
unreadable fact never delegates a process. Delegated processes are left out of every other rule's group and of the
owner's load; the dynamic layer pauses and lowers them as it does pausable jobs; one paused for the pause ceiling is
resumed and lowered instead until the pause would end (`DELEGATE_PAUSE_LIMIT`), since it may not be stopped. The agent
acts on one process at a time (`DELEGATE_PAUSE`, `DELEGATE_RESUME`, `DELEGATE_LOWER`, `DELEGATE_RESTORE`), its start time
checked first, and resumes and restores everything it paused or lowered when it stops. A system install's agent
cannot signal another account's processes: those actions fail and are journaled (the person's session helper relays
them where it can; see workloads.md, Implementation status).

## Modes

A node's mode selects a controller profile. It changes thresholds and triggers, never authority; owner rules bind in
every mode, and the node's pause switch (`desired_state`) stays separate.

| | `fleet_first` | `moderate` (new nodes) | `strict_yield` |
|---|---|---|---|
| Meaning | Fleet jobs are the most important work here | Use spare capacity, back off when the owner's work shows harm | Fleet work is a scavenger |
| Triggers | Owner rules and the system guards | Also the implicit owner-stall signal | Also user presence and any active protected process |
| Admission | Up to allocatable (capacity minus the OS reserve, service and rule reservations, and what is allocated) | Same, with the fleet CPU budget grown by AIMD only while every protected metric is healthy | Only after the user has been idle for 15 min with nothing protected active, ramping one slot a minute |
| Throttling | Only what a rule demands | Lower, then caps (cooperative throttle) | None: straight to pause |
| Eviction | Memory guard and a rule's `evict` | Also a job paused longer than 10 min | Same as `moderate` |

## Rules

A rule has a matcher, a tree scope, an activity condition, actions and timing.

- **Matchers:** code-signing identity (Team ID and signing identifier, or a designated requirement), bundle id, path
  prefix or substring, and an argv pattern. A signature survives updates and relocation; a path does not; argv is the
  only way to tell one interpreter's script from another's. A key whose fact the agent cannot read (another account's
  path, arguments, code-signing identity or bundle id) counts as holding, so a failed lookup never leaves a process unprotected; a rule's report counts
  the processes it matched that way (`unreadable`). Such a process takes part from its second sighting on (the next
  tick): an owner's process whose facts fail to read is nearly always one exiting between the listing and the read,
  and on a busy machine those would otherwise switch every such rule on every few ticks. Identity is read once per
  process and program: an exec keeps the pid and start time, so a new path or short name reads the process again, and
  the arguments of a process seen for the first time are read once more on its next sighting (a child listed between
  its fork and its exec still carries its parent's arguments, and an argv rule would miss the app it becomes). The console's process picker
  writes the matcher from the processes a node reports, and its preview uses a Python matcher held equal to the
  agent's by shared test vectors (`fixtures/protection-match-vectors.json`).
- **Trees:** `self`, `descendants` (pid and parent tracking) or `same_team` (helpers signed by the same team).
- **Activity:** `present`, or thresholds on CPU cores (`cpu_cores_gt`), footprint (`footprint_gb_gt`) or GPU activity
  (`gpu_active = { min_busy = 0.05 }`), or `frontmost` (true: the app in front is one of the group's processes; false:
  the group runs but is not in front), held `for_s`; any one that holds activates the rule. A front app that cannot be
  read counts as in front either way, never looser; with nothing in front (nobody at the machine's desktop) no group is
  in front. macOS asks `lsappinfo` in the console's session (the system service through that account's session helper;
  at the login window nothing is in front); Linux takes the session logind has in front on the seat: an X11 session's
  active window (EWMH `_NET_ACTIVE_WINDOW` and its `_NET_WM_PID`, read with the session's Xauthority cookie), a text
  console's foreground process group; a Wayland compositor tells no other program which window is in front, so there it
  is unknown. Windows takes the console's session from WTS (locked: nothing in front) and its foreground window, which
  only a process in that session may ask for (a packaged app's frame is resolved to the app inside it). The session
  manager refuses WTS to the system service's virtual account, so the service asks the elevated helper, which reads
  the same session list as LocalSystem (`{"op": "sessions"}` on its pipe); without either the front and presence are
  unknown.
- **GPU activity** is the group's GPU busy seconds per second over the last sample interval, summed over its processes
  and the GPU's engines (so two busy engines can pass 1); `min_busy` defaults to 0.05. Each OS reads accumulated GPU
  time per process: macOS from the AGX driver's user clients in the IORegistry, Linux from the DRM `fdinfo` of every GPU
  file a process holds (`drm-engine-*` nanoseconds, or `drm-cycles-*` over `drm-total-cycles-*` on xe; amdgpu, i915, xe,
  msm, panfrost and the other drivers that write usage stats) and, for NVIDIA's proprietary driver, which writes none,
  from NVML (`libnvidia-ml.so.1`, opened at run time: each GPU's compute and graphics processes, and their SM
  utilization over the driver's last sample period, averaged over the samples since the previous reading and accumulated
  over the interval), Windows from the raw `GPU Engine` performance counters (running time in 100 ns per process,
  adapter and engine). Usage that cannot be read counts as busy, never looser: the first reading after start (no
  baseline yet), a missing source, a process holding a GPU that reports no per-client counters (NVIDIA's `/dev/nvidia*`
  where NVML does not load, a GPU older than Maxwell that keeps no per-process utilization, AMD's `/dev/kfd`, a kernel
  before 5.19) and another user's process whose open files the agent cannot read.
- **Actions** (fleet-side only): `reserve` (cores and memory, as expressions over measured peaks such as
  `peak(300s).footprint + 2`), `cap_fleet` (slots, cores, threads, staging bandwidth, GPU jobs), `lower_fleet` (fleet
  jobs to background scheduling: macOS background QoS, low priority on the efficiency cores; on Linux a CPU quota of a
  tenth of a core on the job's cgroup, since the agent's cgroup and the owner's are scheduled apart and no class an
  unprivileged agent can set yields to the owner; on Windows the Job Object's idle priority class with EcoQoS; where it
  cannot be done, Linux without a delegated cgroup, a pausable job is paused instead), `pause_fleet` (in scope `all`,
  `cpu`, `gpu` or `io`; while the rule is active the node also takes none of the work it pauses: capacity's `paused`
  names the scopes and the claim carries them, so the coordinator grants no job there that the rule would pause at
  once and release after the longest pause, only to grant it to the same node again; explain shows such a job, or the
  node, as `PROTECTION_ACTIVE`; `all` and `io` stop admission altogether, and `gpu`, `all` and `io` hold GPU jobs at 0
  whatever `gpu_jobs` says), `protect` (keep a metric of the
  protected group within a target: `cpu_stall`, `ipc_ratio`, `gpu_share`, `pageins_rate`, or `progress_rate` read from
  an owner-supplied source), and `evict`. `during` adds actions while an owner-supplied source says a phase is on:
  events or a field of one event type in a JSONL file (the newest file of a glob; `field` is a dotted path or a list
  of them, the first present on a line deciding), or a process trigger (`on_exec`);
  `tags` label a phase for coordinator-side aggregation: `uplink` holds network-heavy fleet work on every node of the
  node's site while the phase is on ([sites.md](sites.md)). A rule marked `immediate` has its phases act between ticks
  ([gpu-cotenancy.md](gpu-cotenancy.md)). `ignore` only removes processes from the heuristic triggers.
- **Owner sources** are watched, not polled (kqueue, inotify, a 250 ms poll on Windows), with a rotation- and
  truncation-safe tail. `~` is the person's home: in a system install, sources in a person's home are read by that
  person's session helper and relayed as counts and phase states, never contents. An unreadable progress source is a
  violation and an unreadable phase counts as on; both are node conditions (`PROTECTION_SOURCE_UNREADABLE`,
  `PROTECTION_SOURCE_NEEDS_HELPER`). Details and the case of nobody being logged in: [gpu-cotenancy.md](gpu-cotenancy.md).
- **Precedence:** every active rule, the mode profile and the guards each yield a constraint; the combined constraint
  takes the minimum of every ceiling, the OR of every pause and lower, and reservations summed over distinct processes
  (a process matched twice is reserved once, at its largest reservation).

## On each OS

Every rule field and trigger works on macOS, Linux and Windows, except what an OS cannot have: the config refuses
that there, with the reason, never leaving it silently inert. The coordinator checks the rules against the node's OS
when they are written (a promotion skips the nodes that cannot run them and says why), the agent against its own
(`support.rs`, the coordinator's `contracts.protection.refusals`, held equal by shared vectors in
`fixtures/protection-support-vectors.json`).

- Code-signing identity (`requirement`, `team_id`, `identifier`, and with it `tree = same_team`) and `bundle_id` are
  macOS's: Linux executables carry no signature, and Windows Authenticode carries no Team ID or signing identifier.
- `protect.metric = ipc_ratio` needs per-process instruction and cycle counters, which only macOS gives an
  unprivileged agent.
- `name` is the kernel's short name: 16 characters on macOS (p_comm), 15 on Linux (comm); on Windows it is the
  whole image file name.

What depends on the moment rather than the OS the agent reports, and the console and explain show it as a node
condition while the fail-safe default applies: a front app that cannot be read (`PROTECTION_FRONT_UNKNOWN`: a Wayland
desktop), presence that cannot be read (`PROTECTION_PRESENCE_UNKNOWN`: counts as someone present; on Linux, where
presence is a desktop session or a local text session with a terminal that has had input, only when logind cannot be
asked or such a session's input time cannot be read, never because of ssh or a user manager; on macOS when the HID
idle time cannot be read, or `screensharingd` runs and its connections cannot be read), processes matched
only because their path, arguments or identity were unreadable (`PROTECTION_UNREADABLE`), an `ipc_ratio` rule whose processes
have no instruction or cycle counters (`PROTECTION_NO_IPC_COUNTERS`: a virtual machine; the metric is unknown, so the
budget does not grow on it), and a node that cannot lower its jobs (`PROTECTION_NO_LOWERING`: pausable jobs are paused
instead). A system install's service that cannot serve its session helpers (`PROTECTION_SESSION_HELPER_UNAVAILABLE`:
the socket's directory missing and not the service account's to make, or the pipe's name taken) reads no other
account's process arguments (on macOS nor their resource use), and evaluates their processes without session helper
(fail-safe; `PROTECTION_WITHOUT_HELPER` per rule, "Without a session helper" above); the agent makes the socket's
directory when it may and tries again every 15 s, the macOS package's upgrade and `sudo oarbank-node service refresh
--system` make the directory, and `oarbank-node doctor` fails its `helpers` row meanwhile.

## Capacity

Every tick the agent turns the node's hardware, its policy, the owner's caps and protection's combined constraint into
what the node may still take (`CapacityModel::compute`; the heartbeat's `capacity`, docs/protocol.md):

```text
cores       = perf + eff/2                       (physical cores; SMT threads never count)
cpu         = cores − protection.reserved_cpu; ×0.75 at thermal fair, 0 at serious+; ≤ user_present_slots while present
reserve     = ram − os_reserve − services − protection reservations − (someone present: user_reserve)
in_use      = available + fleet resident − margin          margin = min(soft_free_pct × ram, soft_free_gb_max) + 1 GB
host_budget = min(reserve, in_use, cap.mem_gb − services)  (mem_binding: reserve | in_use | cap)
mem_gb_free = host_budget − Σ running jobs' resources.mem_gb
slots       = min(cpu, max_slots, floor(host_budget / job_mem_gb), cap.jobs, cap.cpu_cores / threads, protection.slots)
paused      = the pause_fleet scopes of the active rules (no work of theirs is granted; all or io: admit = false)
```

`max_slots` caps the CPU slots (`cpu_slots = min(cpu, max_slots, cap.cpu_cores, protection.cpu_cores)`), the budget
each running job's `resources.cpu` is drawn from (`free_cpu = cpu_slots − Σ running cpu`), so it bounds cores, not jobs:
`max_slots 1` keeps every stage declaring `cpu = 2` off the node. `cap.jobs` is what limits the number of jobs.

- **Never more memory than the machine has.** The reserves alone ignore what the owner's apps use: a 64 GB Mac with
  46 GB in use offered 50 GB to jobs. The in-use bound starts from the memory available now, RAM minus what the host
  signals count as used: on macOS app memory (internal minus purgeable pages), wired and compressed, so free, file
  cache (inactive and speculative pages) and purgeable pages count as available (Activity Monitor's Memory Used); on
  Linux `MemAvailable`; on Windows `ullAvailPhys` (free, zeroed and standby pages). It adds back the part of the
  fleet jobs' reservations they already hold (Σ min(footprint, `resources.mem_gb`): in use, yet charged to the budget
  through their reservations, so never counted twice and never credited past a reservation), and keeps the memory
  guard's soft floor plus 1 GB free, since the guard stops admission below its floor anyway (8.7 GB on 64 GB). The
  node policy's `mem_in_use_bound` (on by default) switches the bound off, leaving the reserves and the guard.
  `capacity` names the bound that set the budget (`mem_binding`) beside both bounds (`mem_budget_reserve_gb`,
  `mem_budget_in_use_gb`) and `mem_in_use_gb`, the memory everything but the fleet's jobs uses. Placement reads only
  `mem_gb_free`, the same figure the console shows. When memory on the in-use bound holds the slots under the cores,
  `binding_limit` is `memory_in_use`.
- **Cores mean the same on every OS.** Facts report physical cores by class (`perf_cores`, `eff_cores`) beside the
  logical processors: macOS each of `hw.nperflevels` performance levels' `hw.perflevelN.physicalcpu`, classed by its
  name `hw.perflevelN.name` and never by its position (only `Efficiency` is an efficiency core; `Performance`, the M5
  Pro and M5 Max's `Super`, a macOS VM's `Standard`, and a name not known yet, which the agent logs, are performance
  cores; facts list the levels by name as `cpu.levels`), or an Intel Mac's `hw.physicalcpu`; Linux the distinct
  `topology/core_cpus_list` sets of the online CPUs, classed by Intel hybrid's `cpu_core` and `cpu_atom` thread lists
  or by Arm's `cpu_capacity` (under 60 % of the largest is an efficiency core), while AMD's compact cores (Zen 4c, 5c)
  run the same instructions at lower clocks and count as performance cores; Windows one `RelationProcessorCore` record
  per core from GetLogicalProcessorInformationEx, the highest `EfficiencyClass` being the performance cores. A CPU
  without classes has only performance cores (`eff_cores` 0); only facts without core counts fall back to logical
  processors.
- **Someone present** means input within `user_idle_s` (300 s), or presence that cannot be read. A logged-in
  session with no recent input is nobody (a headless Mac logged in at the console), and ssh never
  counts, with or without a terminal. On macOS a connected Screen Sharing viewer counts too, even without input,
  unless the node policy's `screen_sharing_present` is off: an established TCP connection of `screensharingd`, read
  from `netstat -anv -p tcp`; the daemon running is not enough, since it can stay running and listening after the
  viewer leaves. Windows' Remote Desktop sessions and Linux's remote desktops are sessions with their own input time.
  The agent's `presence` telemetry names the signal ("hid", "screen sharing: 1 viewer connected", "logind: session 7
  (gdm-password, x11, seat0)", "wts: session 1 (ada)", or "unknown: …").
- **Why.** The console's node cards and node page, `oarbank node show` and `oarbank fleet` print one line from the
  reported capacity: "2 slots while someone is using this Mac: keyboard or mouse input 12 s ago (14 when idle) ·
  9.2 GB free for jobs (apps and the system use 46 GB)", naming the signal that counts someone present where it
  names the person (their slots, or the memory kept for them), or what holds the node back and how to allow it ("no new jobs: on battery (allow it in
  settings: Run jobs on battery)"); `coordinator/nodepolicy.py`.
- **Settings.** The why line cites the settings it rests on with their value and source ("Run jobs on battery: off ·
  Default"), each linked to its Explain row on the node's Settings tab, which labels every setting and shows where its
  value comes from ("Default · 64 GB RAM", "Fleet", "This node"); Override and Reset to inherited write and delete the
  node's own value through `settings.apply` (`oarbank settings set|reset <key> --node <node>`). The model:
  [settings.md](settings.md).

## Sites: protection beyond one node

A rule acts on its own node only. Nodes that share one internet line slow each other's large transfers, so an owner's
program that uploads on one machine can be hurt by fleet transfers on another. A **site** ([sites.md](sites.md), PLAN
D55) groups such nodes: while any member's phase tagged `uplink` is on (or cannot be read, or its node stops reporting),
the agent's bulk transfers and network-heavy jobs pause on every member, and outside such phases the site's uplink
budget limits them. On the node itself the agent holds its own transfers the moment its watcher sees the phase begin,
at a site or not. The node's `staging_mbps` cap and a rule's `cap_fleet.staging_mbps` now pace those transfers (0 holds
them); before sites the agent computed them but nothing enforced them.

## Run-to-completion work: stop instead of slow

Some fleet work is wrong, not merely slow, when it is slowed: deadline tests, benchmarks. A stage marked
`run_to_completion` ([run-to-completion.md](run-to-completion.md), PLAN D71) changes only how its jobs yield, never
whether: such a job is admitted only while the node is at **full speed** (the capacity's `full_speed`: the node admits,
nothing beyond a reservation constrains fleet work, no rule acts on it, the guard is clear, the dynamic layer is at rung
0 and not probing, no A/B run is in progress, thermal state nominal), and once it runs the controller never lowers,
pauses, throttles or duty-cycles it. After each tick's plan is made, every run-to-completion attempt is taken out of the
lowered and paused sets and the throttle documents, and if protection would have acted on it (or a CPU or thread cap
below what fleet work may use, or a GPU gate while it uses the GPU, holds) it is released instead (`preempt_rtc`,
journaled `attempt_rtc_stopped` / `RTC_STOP`). It is never a GPU duty unit, never probed and never work under an A/B
test. The immediate fast path and the site hold release it too. S33 checks from the journal that no pause, lowering or
duty record ever names one.

## The controller

One pure decision function over signals, configuration and its own state, on the agent's two-second loop:

- **L0, the guard**, needs no rule. Memory is budgeted before admission; the soft floor stops admitting, the hard floor
  evicts the largest-footprint job in the lowest band, one at a time, until free memory has recovered by the reclaim
  margin. Swap growth counts, because the kernel's pressure level can read normal with swap nearly full, but only
  while free memory is under 2.5 times the soft floor (30 %): with more free, growing swap is the kernel's
  housekeeping (Linux swaps idle pages out to keep file cache; Windows writes modified pages to its paging file ahead
  of need). Windows' swap is what its paging files hold (`SystemPageFileInformation`, Win32_PageFileUsage's figure),
  never the commit charge beyond physical use, which grows whenever programs commit memory they have not touched; the
  commit charge counts as pressure against its limit instead (90 % warning, 97 % critical), where allocations start
  failing. Thermal and battery gates pause or stop admission.
- **L2, the fast throttle**, activates a rule after `enter_for_s` and releases it after `exit_after_s`; a protected
  metric over twice its target for two samples lowers fleet jobs at once, restored after 30 s clean.
- **L1, the resize loop**, runs AIMD on the fleet CPU budget each interval: one core up while every metric is in its
  grow zone (harm under half the target), halved on a violation, everything in scope taken back with a growth lockout
  on harm over twice the target or a guard. One actuator changes per interval, and a growth step that causes a violation
  is reverted.
- **The ladder:** stop admitting (with an exponential cooldown), cap, lower, pause, evict. Memory pressure skips to
  eviction (a paused job still holds its memory); GPU harm skips lowering (background QoS does not throttle the GPU).
  Evicting a job whose runner keeps portable checkpoints asks it for a checkpoint first (`{stop, checkpoint}` in its
  control document, within `runner.checkpoint_grace_s`), so the job resumes on any node instead of starting over.
- **Measured harm:** while a `protect` rule is active in `moderate`, a pause probe stops the pausable CPU fleet jobs for
  a few seconds every ten minutes and compares the protected metric paused and running; windows with no fleet job
  running are kept as free baselines. GPU work is measured by the paired on/off harness instead (6 s is shorter than one
  step of many GPU trainers), whose passing runs are co-tenancy certificates; the probe is suspended while a harness
  run measures ([gpu-cotenancy.md](gpu-cotenancy.md)).
- **GPU work beside a protected GPU group:** `gpu_jobs` = `never`, `when_no_gpu_protected` (default: paused while a
  gating group is active: a group using more than 5 % of the GPU's time whose rule protects `gpu_share` or
  `progress_rate`), `certified` (cooperative GPU work runs at the duty governor's budget, never above a valid
  certificate's `gpu_duty`, and is paused, then stopped, when its measured GPU time exceeds its duty; D50,
  [gpu-cotenancy.md](gpu-cotenancy.md#the-duty-governor-d50)) or `always`.
- **The growth gate:** the budget grows only on a validated signal: `progress_rate` for any group, or `ipc_ratio` for a
  group that is not GPU-bound. Otherwise it holds (`L1_HOLD_UNVALIDATED`). Implicit signals only veto.
- **Implicit signals count only what the fleet adds.** The frontmost-app and owner-stall signals read `cpu_stall` over
  whole groups of owner processes, measured per process (a process that starts or exits between samples adds
  nothing), and the owner's own work stalls too: a busy VM, a machine still booting. Their smoothed value counts only
  above the owner's own level, learned while no fleet job runs; while fleet work runs that level only falls, to at most
  half the target above the smoothed value. With no fleet job running they hold nothing back, so a new node starts at
  its full budget and takes work.
- **Bandwidth classes:** a module declares its runner's `bandwidth_class`. When the harm is only to GPU-bound groups,
  `low` jobs get no dynamic rung and `high` jobs are lowered as soon as the budget shrinks.
- **Failure defaults favour the owner:** a stale signal counts as a violation of every metric that uses it, a failed
  identity lookup counts as a match, presence that cannot be read counts as someone present, a missing private meter
  blocks growth but never the memory guard, and a restarted agent admits nothing until it has adopted its running jobs
  and evaluated every rule.

### Why the growth gate exists

Measured on an Apple Silicon machine without efficiency cores, with GPU training loops as the protected work: one CPU
memory-streaming thread slowed a GPU training step by 18–20 %, four by about 35 %, saturating near 40 %, because the
GPU already drew most of the chip's memory bandwidth. A compute-only fleet job did no measurable harm; a memory-heavy
CPU job cost 0–3 % at one worker and 9–12 % at five. Background QoS kept only 7–37 % of fleet throughput there, so lowering is
close to pausing on such chips. No CPU-side proxy (`cpu_stall`, `gpu_share`, system bandwidth) tracked the harm to a GPU
trainer; for a CPU-bound protected process `ipc_ratio` did (r = 0.97, full sign agreement).

## Defaults

| Default | Value |
|---|---|
| Sample period | 2 s |
| Unmeasured process without its session helper | 1 GB and 1 core; at most 8 GB and 4 cores a rule's group |
| Rule enter / exit | 4 s / 60 s |
| Resume cooldown | 120 s × 2^(activations in the last hour), at most 3,840 s |
| L1 interval and step | 60 s; +1 core, ×0.5 on a violation |
| Violation lockout; revert lockout | 5 min; 30 s |
| L2 restore | after 30 s clean |
| Longest pause before eviction | 10 min; `[node] max_pause_s` sets less (10 to 600 s) |
| Pause probe | 6 s every 10 min, only while a `protect` rule is active |
| `strict_yield` admission | after 15 min idle, one slot a minute |
| Memory floors | soft 12 % free (at most 3 GB) or swap +256 MB/min; hard 8 % free (at most 2 GB) or swap +1 GB/min (swap growth only under 30 % free); reclaim 2 GB. The GB caps (`soft_free_gb_max`, `hard_free_gb_max`, 2.13.8) keep a percentage of a large RAM from holding back memory the machine does not need: 12 % of 128 GB was 15 GB |
| Capacity's in-use margin | the soft floor plus 1 GB: at most 4 GB with the defaults |
| Implicit owner stall (`moderate`, `strict_yield`) | `cpu_stall` at most 0.15 above the owner's own level |
| Implicit signal smoothing | weight 0.1 a sample (about 20 s) |
| `protect` window | 20 s |
| GPU fleet jobs | `when_no_gpu_protected` |
| Owner source re-scan; Windows poll | 250 ms |
| Harness | windows 300 s, washout 60 s, 12 blocks, pilot 3, margin 2 %, cap 8 h |
| Certificate validity | 14 days (or until the hardware, OS major, agent or protected program changes) |
| Eviction grace | the runner's `stop_grace_s`; `checkpoint_grace_s` when it checkpoints first |
| Flapping alert (coordinator) | more than 12 lower or pause escalations per node-hour |
| Probe-harm alert (coordinator) | a probe showing the protected process losing over 25 % |

The rule timings and the stall target are judgement values; the memory floors and the growth gate come from the
measurements above.

## Invariants

| ID | Invariant |
|---|---|
| S16 | The agent never signals or changes the scheduling of a process outside its spawn registry. |
| S17 | Admitted declared memory plus measured footprint plus reservations never exceeds the host budget, and nothing is admitted while a memory floor is active. |
| S18 | After a rule becomes active, the fleet meets its constraint within `enter_for_s` plus two samples (pause, lower, cap) or one L1 interval (reserve). |
| S19 | Worse, stale or missing signals never yield a larger fleet allowance. |
| S25 | For a rule marked `immediate`, a phase the event path saw begin is paused first by the event path, within 100 ms of the source event. |
| S33 | A run-to-completion attempt is never lowered, throttled or paused: protection acting on it releases it (`preempt_rtc`). |

The coordinator checks S16, S18, S25 and S33 from the decision journals the agents ship in their heartbeats
(`protection_decisions`), shows them on the node's decision timeline, and alerts on flapping and probe harm.
