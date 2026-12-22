# Host sessions: a stage's tool runs as a pooled local account, outside the sandbox

Status: built for macOS, ships in **core 2.12.0** and **oarbank-sdk 1.9.0** (PLAN D64-D69; invariant S32); Linux and
Windows answer `host_session_unsupported`.
Decisions D64–D69 ([PLAN.md](PLAN.md)), invariant S32 ([verification.md](../verification.md)). The request is SDK issue
#52; the first user is a CI module whose `macos` lane runs `xcodebuild`, `xcrun simctl` and Virtualization-framework
VM tools.

## The problem

Some build and test tools cannot run inside the module sandbox. On macOS, Seatbelt denies what Xcode's `xcodebuild`,
`simctl` and the Simulator, and VM tools built on Apple's Virtualization framework need: a user's launchd domain, the
Mach and XPC services its per-user agents provide (CoreSimulatorService runs as an XPC service in the user's
`user/<uid>` domain), and a writable home with caches of its own. Loosening the sandbox for them would loosen it for
every module. Today a module has no supported way to run them, so Apple-platform CI, UI tests and VM-based tests
cannot be modules.

## What a host session is

A **host session** is a dedicated, non-admin, hidden local account from a **pool** the owner provisions on a node, one
account per **slot**. A stage that the owner granted host sessions to holds one slot for its whole attempt. Its runner
stays in the sandbox as today and asks the agent, through its broker, to run commands in the session. Each command runs
as the slot's account, outside the module sandbox, in that account's launchd user domain, with a fresh home, sharing
the job's work directory (and the module-data paths the runner names). When the attempt ends, however it ends, every
process of the account is killed, its home and per-user temporary directories are wiped, every share is revoked, and the
slot returns to the pool.

This is the highest trust a module can get on a node: the commands run with an ordinary user's rights on the Mac.
The pool's accounts protect the owner's own accounts and files from the module (they cannot read another account's home
or anything the account has no POSIX or ACL right to), and their network can be limited per account (below); nothing
else is confined.

## Decisions

- **D64, host sessions.** A module version may request `[sandbox].host_session = { pool, network }`; a stage that uses
  it reserves the core-provided pool `host_session` (`requires.pools = { host_session = 1 }`). A slot is used only when
  all of these hold, each checked by the coordinator (placement, with a reason code) and again by the agent (a refusal):
  1. the version's requests, `host_session` included, are approved by digest (`modules.approve`); the approval reads
     **HIGHEST TRUST** and says what it means;
  2. the owner assigned host sessions of that module to the node: the node's **owner-signed statement** lists
     `host_sessions: {"<module>": {"pool": "<pool>"}}` (operation `hostsessions.assign`, T2; `hostsessions.unassign`,
     T1);
  3. the node has a pool of that name (an administrator made it on the node, `oarbank-node host-session-pool create`),
     its root helper is running, and the pool's own `modules` list, when set, names the module;
  4. no kill switch: the node setting `host_sessions` (default on; off at the fleet or node scope stops every session at
     once) is on, and the machine's managed policy does not forbid them (`host_sessions = false`, tighten-only);
  5. the network the module asked for can be enforced for the pool's accounts on that node (D66).

  A compromised coordinator cannot give a module a host session: it cannot sign a statement in signing mode, cannot
  create accounts on a node, and cannot override the managed-policy key. A compromised agent cannot run anything as an
  account outside the pools an administrator made, or share a directory outside the agent's own work and module-data
  directories (the root helper checks both).
- **D65, the root helper.** The agent runs as its own unprivileged account (`_oarbank`) in a system install and cannot
  start processes as another account, signal them or read their resource use (protection.md, "Without a session
  helper"). A **root helper**, `oarbank-launcher host-session-helper` (LaunchDaemon `dev.codonic.oarbank.agent.hostsession`,
  installed with the first pool and removed with the last), does those few things and nothing else, over a Unix socket
  only the agent's account and root may use (`/var/run/oarbank-hostsession.sock`, peer uid checked). It owns the slot
  state machine; every lease lives exactly as long as the agent's connection that holds it, so an agent that crashes or
  stops releases its slots with no watchdog of its own, and a helper that restarts cleans every slot before it leases
  one. A personal install (the launcher in a person's GUI session) has no root helper and answers
  `host_session_unsupported`.
  The issue proposed "the launcher (which runs as root in a system install)"; it does not: the system install's
  LaunchDaemon runs the launcher and the agent as `_oarbank` (`svc_launchd.rs`, `--user`), so the helper is a root job
  of its own, as the update runner (D57) and the Windows elevated helper are.
- **D66, network per account.** A host-session process runs outside the sandbox, so the agent's proxy variables alone
  would be advisory. `network` is enforced per account uid in the packet filter:
  - macOS: pf rules in the anchor `com.apple/oarbank.hostsession` (the stock `/etc/pf.conf` evaluates `com.apple/*`, so
    nothing of the owner's is edited), pf enabled with a reference token (`pfctl -E`, released with `pfctl -X`), one
    `user <uid>` block per slot: `none` blocks every TCP and UDP socket of the account with a reset; `allowlist` passes
    only TCP to `127.0.0.1:<the attempt's proxy port>` and blocks the rest, and the agent's per-attempt egress proxy
    enforces the module's `sandbox.net.allow` exactly as for its runner; `open` blocks link-local, and loopback except its ephemeral ports (49152–65535, where a listener bound to port 0 lands; 2.13.10): a session reaches its own such listeners, and so would reach any of the host's on those ports, since pf sees loopback only on the way out and by the sender's uid. Services on fixed ports stay out of reach.
  - The helper proves enforcement before it offers a mode, by difference: at start it listens on a loopback port of
    its own and has a free slot's account connect to it twice, first without a rule (the control: it must connect and
    the listener must see it) and then under that account's `none` rule (it must not connect and the listener must see
    nothing). Both hold only when pf matches the account's sockets by uid, so the mode is enforced; anything else (the
    control failing, the rule not blocking, pf refusing to load) and the node reports the modes unenforced, and a
    stage asking for one waits with `HOST_SESSION_NETWORK_UNENFORCED` instead of running open. Never silently open.
    The proof does not ask for a reset: until 2.13.3 it connected to a TEST-NET address and required `ECONNREFUSED`
    within a second, but macOS 27 drops a blocked connection without one (it times out), so every Mac on it offered
    no mode at all. The helper's log has one line per proof, with the reason when it fails.
  - `open` is the **open network grant** of [open-network.md](open-network.md) (D70), one family for every surface:
    the approval's request key `network_open` lists `host_session` (beside `containers`, which a module asks for with
    `[sandbox.net] open = ["containers"]`; `modsandbox.open_scopes` reads both), one approval line reads "OPEN NETWORK
    (any address, not filtered by the agent) for: …", and the Modules page shows `full trust: open:host_session`.
    The same owner controls stop it: the kill switch `network.disable_open` / `network.resume_open` (heartbeat
    `open_network_disabled`) and the `open_network` setting, which a managed policy may force off. While open network
    is off a node is not given an open session (`HOST_SESSION_OPEN_NETWORK_OFF`), the agent refuses to lease one, and an
    open session already running is ended as a container with open network is: the agent kills every process of the
    slot through the helper, and its command (and any later one) answers `network_disabled`.
  - Disclosed limits (the approval and the owner page say them): pf attributes only TCP and UDP sockets to users, so an
    account's unprivileged ICMP (`ping`) is not filtered; a virtual machine the account starts (Virtualization
    framework NAT) sends from the host's own network stack, not the account's sockets, so a VM's traffic is not filtered
    either. Apple calls pf "not API" (TN3165); the start-up proof above is what keeps that honest. A Network Extension
    content filter (per flow, audit token to uid) is the supported mechanism and is out of scope: it needs a system
    extension the owner approves.
  - Linux (later): `nftables` `meta skuid` in an `oarbank_hostsession` table; Windows (later): WFP's
    `FWPM_CONDITION_ALE_USER_ID`.
- **D67, the slot lifecycle and cleanup.** A slot is `free`, `leased` (one attempt, one agent connection), `cleaning` or
  `quarantined`. Cleaning, after an exit, timeout, stop, release, agent stop or restart, agent crash or helper start:
  1. kill every process of the account: a child of the helper drops to the account's uid and calls `kill(-1, SIGKILL)`,
     which the kernel delivers to every process of that uid except the caller (`man 2 kill`), repeated until
     `proc_listpids(PROC_UID_ONLY)` and `PROC_RUID_ONLY` find none (at most 50 rounds). Running as the uid is what makes
     it safe: such a signal cannot reach any other account's process, whatever pid recycling does, so there is no pid
     list to race;
  2. `launchctl bootout user/<uid>` (best effort: the domain's jobs are gone with step 1);
  3. revoke the shares: remove the account's ACL entries from the work directory and shared data paths, and give back to
     the agent's account every file the session created there (only entries whose owner is the account, never through a
     symlink, never across a mount: a hard link to someone else's file keeps its owner);
  4. wipe, **as the account** (a child at its uid, so a planted symlink can only lead it where the account could already
     write): the home's contents, the account's `DARWIN_USER_TEMP_DIR` and `DARWIN_USER_CACHE_DIR`, and its entries in
     `/tmp`, `/private/var/tmp` and `/Users/Shared`; then root recreates the home (0700, the account's); when the account's wipe
     left something (per-user daemons' files it cannot remove), root makes a pass over the same directories, and a
     directory that holds nothing and that the system refuses to remove even for root (`~/Library/Preferences`,
     `$TMPDIR/TemporaryItems`, `$TMPDIR/com.apple.trustd`) may stay (2.13.6); where macOS refuses even the listing, the link count says it holds nothing (2.13.7); a directory the system seals against the account too (it may neither list nor create in it: `~/Library/ContainerManager` after an Xcode build) stays, since no job put anything there (2.13.8). What root's pass is still refused goes to `oarbank-hostsession-wipe` (2.13.11): macOS guards some per-user directories against every program without Full Disk Access, root's too, and an Xcode build can leave something in one. That access can only be granted by an MDM's privacy profile or in System Settings, and it is granted to this program alone (by its path and signature). The helper starts it as a program responsible for itself, so neither the helper, the agent nor a session holds or inherits the access; it runs only as root, starts nothing, and accepts only paths inside a slot account's own home or per-user directory, reached through no link. Root's pass then runs again and judges the result. Without the grant the slot is quarantined as before;
  5. the pf rules of the slot are removed.
  Any step that fails leaves the slot `quarantined` (reported, never leased) and the helper retries it every 5 minutes;
  `oarbank-node host-session-pool list` shows why. The model test (`host_session::model`) walks random interleavings of
  acquire, run, agent loss, helper restart and cleanup failure and checks that a slot is never leased twice, never
  leased dirty and never lost.
- **D68, what the session sees and shares.** The session gets: the account's fresh home; the work directory shared
  read-write (an inherited ACL entry for the account and one for the agent's account, so files either creates stay
  usable by the other), **except** the work directory's `.grants/` (the module's secrets, tools and settings files stay
  0700 the agent's) and any file with more than one hard link (a link could name a file outside the directory); and, per
  run, `share` entries `data:<path>` inside the module's data directory (the container broker's mount rules: a
  PortablePath, no symlink out, created when missing) so caches such as git mirrors, rustup, cargo and npm persist
  across jobs. **Reaching the shared directories (2.13.4):** the agent's home is 0700 its account's, so the grants above
  were not enough on a real install: the session's account, started in its work directory, could not name it (`getcwd`
  failed, `$PWD` was empty) and could not reach a shared data directory at all. For the lease, the account gets the
  right to pass through (`search` only: no listing, not inherited) the home and each directory between it and a share
  (`work`; `modules-data` and the module's data directory), removed with the share. Passing through reaches whatever
  in those directories is open to others, so the agent keeps `cache`, every job's work directory and every module's
  data directory owner-only (at start and before each lease), and the helper refuses a lease, naming the entry, while
  anything in the home, `work` or `modules-data` other than `versions` (the installed binaries) has a group or other
  permission bit. A module's own data directory is not looked into: its session may read what the module left open
  there. The environment is exactly what the runner passes in `env` plus `HOME`, `USER`, `LOGNAME`, `TMPDIR` (the
  account's own), a default `PATH` and `LANG`; never the runner's environment or a secrets file. The home is bounded:
  the helper measures it every 30 s and ends the run when it exceeds the pool's `home_max_gb` (default 50), and it is
  wiped after every attempt. APFS has no per-user quotas; a per-slot APFS volume with `-quota` as the home is the hard
  bound an owner may add by hand (owner page).
- **D69, protection and accounting.** A host session's processes are the attempt's processes. The agent lists them by
  uid (`kern.proc`, readable by any account) and adds them to the fleet's pids, so host protection never mistakes them
  for the owner's programs; the helper reports their footprint and CPU time, which count towards the attempt's memory
  (and the memory guard) and its accounting. Pause, resume and lowering reach them through the helper: it stops and
  continues every process of the uid (`kill(-1, SIGSTOP|SIGCONT)` at the uid, as in D67) and lowers them
  (`setpriority(PRIO_USER, uid, 20)` and background QoS per process). Eviction, a memory-guard preemption, a cap or a
  site hold releases the attempt, which cleans the slot. A run-to-completion stage (D71) is never paused, lowered or
  throttled: whatever would do it releases the attempt instead (`preempt_rtc`, charged to nobody), so its host
  session is never stopped or lowered either (the agent forwards a pause or a lowering only for an attempt that is not
  `JobState.rtc`) and ends, cleaned, with the released attempt. GPU duty (D50) does not apply: a host session is not a
  cooperative GPU unit.

## The manifest (SDK)

```toml
[sandbox]
net = { mode = "egress-allowlist", allow = ["github.com", "*.githubusercontent.com"] }
host_session = { pool = "macos-ci", network = "allowlist" }     # network: none (default), allowlist, open

[[stages]]
name = "macos"
requires.pools = { host_session = 1 }
```

Rules (errors in `oarbank-sdk check`, at install and in the catalogue):
1. `host_session.pool` matches `^[a-z][a-z0-9-]{0,31}$`; the release carries the request, never account names.
2. `network = "allowlist"` needs `sandbox.net.mode = "egress-allowlist"`: the same `allow` list applies, through the
   agent's proxy.
3. A stage reserving `host_session` reserves exactly one token and the module requests `sandbox.host_session`; a
   module requesting it has at least one such stage. `host_session` is never in `needs_pools`.
4. Bootstrap and cleanup stages never reserve it (they reserve no pools already).
5. `sandbox.host_session` needs `requires.core >= 2.12`.

The coordinator turns a stage's `host_session` reservation into the node pool `host_session:<pool>` when it stores the
job's resources, so claim, explain and the agent count tokens of the right pool with the generic pool code.

## The broker verb

The runner's broker (`OARBANK_BROKER`; the container broker's endpoint, now started for a job whose stage reserves a
host session as well) gains `host_session.run`:

| Field | Meaning |
|---|---|
| `argv` | the command, a non-empty list of strings; `argv[0]` is looked up in the session's `PATH` |
| `cwd` | a PortablePath inside the work directory (default `.`) |
| `env` | `{name: value}` strings, names `^[A-Za-z_][A-Za-z0-9_]*$`; `HOME`, `USER`, `LOGNAME`, `TMPDIR` are the session's |
| `timeout_s` | default 3600, at most the attempt's own deadline |
| `stdin` | an optional string (at most 512 KiB) written to the command's standard input, then closed |
| `share` | optional `data:<path>` entries (mount-source syntax) shared read-write for the rest of the attempt |
| `stream` | `true`: before the answer, the connection carries `{"event": "started", "pid", "account"}` and `{"event": "output", "stream": "stdout"|"stderr", "text"}` lines |

Answer: `{ok: true, exit_code, signal, timed_out, pid, account, duration_s, stdout_path, stderr_path, stdout_tail,
stderr_tail, shared: {"data:<path>": "<absolute path>"}}`. A command that ran out of time is `ok: true, timed_out:
true, exit_code: null` (it ran; the session's processes were killed and the slot stays the attempt's). Refusals
`{ok: false, error, detail}`: `host_session_not_granted` (the module, stage or node has no grant), `host_session_unsupported`
(this platform or install), `host_session_unavailable` (the helper or the slot is gone), `bad_request`, `bad_cwd`,
`bad_share`, `cancelled`. Runs of one attempt are serialized, in the one slot; what a run leaves behind (a booted
simulator, a background process) lives until the attempt ends. The output files are `broker/hs-<n>.stdout|.stderr`,
created by the agent as with `container.run`.

`status` gains `host_session: {available, pool, accounts, free, network, account?, reason?}`: `available` is whether
this attempt holds a slot it can run in, `accounts` the pool's size on this node and `free` its free slots now.

## The node side

**Provisioning** (an administrator, once per pool, on the node; from 2.13 the owner can declare pools in the signed
node statement instead, applied by root's `dev.codonic.oarbank.agent.pools` job: [host-session-pools.md](host-session-pools.md),
D72):

```sh
sudo oarbank-node host-session-pool create macos-ci --slots 2 [--home-max-gb 50] [--modules ci] [--dry-run]
oarbank-node host-session-pool list
sudo oarbank-node host-session-pool remove macos-ci [--force]
```

The registry records each pool's `origin`: `local` (made here, the default for a registry from before 2.13) or
`declared` (made by the reconciler from the statement). The reconciler never touches a `local` pool unless the owner
adopts it explicitly (`"adopt": true` in its declared entry, from `oarbank host-session pool adopt`) at its exact size;
a manual `remove` of a `declared` pool is refused without `--force` (the coordinator removes it: `oarbank host-session
pool remove`). Root's reconciler pins the node id it applies statements for; `sudo oarbank-node host-session-pool
repin` clears it after a legitimate re-join (`oarbank-node leave` as root does too).

`create` makes `--slots` accounts `obhs-<pool>-<n>` with `dscl` (uids from 600 up, never one the registry has retired,
a group of their own with the same id, shell
`/usr/bin/false`, `IsHidden 1`, no password, `AuthenticationAuthority ;DisabledTags;SecureToken;` so no account takes a
Secure Token or a FileVault unlock), their homes under `/Users`, records the pool in the root-owned registry
`/Library/Application Support/Oarbank/host-sessions/pools.json` (0600 root), installs and loads the helper's
LaunchDaemon and prints each command with `--dry-run`. `remove` drains the pool (leased slots are killed and cleaned),
deletes the accounts, their groups and homes, and unloads the helper with the last pool. A deleted slot's id is
recorded as retired in the registry (`retired`) and never given to another account, of this pool or any other: an
account with a reused id would own every file the old one left outside its home (`/private/tmp`, `/Users/Shared`, ...).
Nothing else on the Mac changes. Xcode's own first-run steps (`xcodebuild -runFirstLaunch`, the licence) stay the owner's, once per Mac.

**Launch.** For each run the helper starts `/bin/launchctl asuser <uid> <launcher> host-session-exec …`, which moves
into the account's bootstrap namespace and audit session (`man launchctl`: `asuser` "adopts" the Mach bootstrap
namespace, exception server and audit session, and does not change credentials), then the shim drops to the account
(`initgroups`, `setgid`, `setuid`, checked irreversible), changes to `cwd` and executes `argv` with exactly the session's
environment, in a process group of its own. That is the documented way for a root daemon to run a command so that
per-user XPC services (CoreSimulatorService) resolve (Scripting OS X, "Running a command as another user";
TN2083 "Daemons and Agents"). Apple DTS prefers starting work in the right context (a job bootstrapped into
`user/<uid>`) to switching; a `launchctl bootstrap user/<uid>` one-shot job is the fallback if `asuser` stops working,
noted here and not built.

**Headless, and what needs a GUI session.** `xcodebuild` builds, `xcrun simctl list|create|boot|delete` and unit tests
against a booted simulator need the account's user domain, not a GUI login: CoreSimulatorService runs in `user/<uid>`
(observed with `launchctl print user/<uid>` on macOS 27), and a user domain "may exist independently of a logged-in
user" (`man launchctl`). What does need an Aqua (GUI) session: Simulator.app's window, UI tests (XCUITest drives the
simulator's UI and Apple's own documentation says simulator testing needs an Aqua session), screen capture (TCC
ScreenCapture, which no profile can grant), and probably Virtualization-framework VMs of macOS guests since macOS 15
(they need an unlocked login keychain; DTS: Virtualization "is not daemon-safe"). A GUI session needs a login: only one
account per Mac can auto-login (`sysadminctl -autologin set -userName`), and no public API creates an Aqua session for
another account. So: N GUI-capable slots need N machines or VMs, not N accounts; an owner who wants one GUI slot sets
that pool's single account to auto-login (owner page) and the pool then reports `gui: true`. Code signing with a keychain
needs the job to create and unlock a temporary keychain in the session's home (`security create-keychain`, `unlock-keychain`,
`set-key-partition-list`); the session has no login keychain password.

**Facts and doctor.** The node's facts carry `host_session: {supported, helper, reason?, assigned: [modules], pools:
[{name, slots, quarantined, network: [modes proved], modules, home_max_gb}]}`; the agent asks the helper every 10 s on
its protection tick, sends the facts again when they change, and offers the pool `host_session:<pool>` with one token
per slot that is not quarantined (none while `host_sessions` is off or the helper does not answer). How many slots are
free now is never a fact: the coordinator counts the attempts that hold one. `oarbank-node doctor` prints a
`host_session` row with each pool's free slots and proved network modes, failing on a quarantined slot.

## The coordinator

- `modsandbox.requests` carries `host_session: {pool, network}` and, for `open`, `host_session` in D70's `network_open`;
  `describe` reads "HIGHEST TRUST: runs commands OUTSIDE the sandbox as a local account of pool <pool> on nodes the owner
  assigns (network: …)". The console marks such a version with a **highest trust** chip, and the approval's impact
  preview has `host_session` and `trust: "highest"`.
- The release's module entry carries `sandbox.host_session`.
- The node statement carries `host_sessions` (`statements.py`; a statement issued before has none and stands for none).
- Settings: `host_sessions` (Network section; boolean, default on, wire `policy`, tighten towards off, managed).
- Placement (`predicates.pool_checks`), for a pool `host_session:<pool>`, first fail wins: `HOST_SESSION_DISABLED` (the
  setting is off), `HOST_SESSION_NOT_ASSIGNED` (no statement entry for the module and pool, or not yet applied),
  `HOST_SESSION_UNSUPPORTED` (the node reports none: another OS, a personal install, an agent before 2.12),
  `HOST_SESSION_POOL_MISSING` (no such pool on the node, or the helper is not running; a pool the owner declared and
  the node has not made yet says why instead, host-session-pools.md),
  `HOST_SESSION_NETWORK_UNENFORCED`, `HOST_SESSION_OPEN_NETWORK_OFF` (an open session while D70's kill switch or the
  `open_network` setting is off), then `HOST_SESSION_BUSY` (every slot is held: the job waits). Explain shows each.
- An attempt the agent cannot give a slot (a race with cleaning, a helper that stopped) is released with
  `host_session_unavailable` (`HOST_SESSION_UNAVAILABLE`, requeued, charged to nobody).
- Operations `hostsessions.assign` and `hostsessions.unassign`; CLI `oarbank host-session assign|unassign|list`; the
  node page shows the pools, their slots and network modes, and the modules assigned.
- Since 2.13 the owner can also declare the pools themselves (`hostsessions.pool_set`, `pool_remove`, `pool_adopt`,
  `release_quarantine`; `oarbank host-session pool set|remove|adopt|release|list`): the node statement's
  `host_session_pools` and `host_session_release`, applied by root on the node, with each pool's state (pending
  signature, applying, applied, failed, forbidden, local) and the explain codes `HOST_SESSION_POOL_APPLYING`,
  `HOST_SESSION_POOL_FAILED`, `HOST_SESSION_POOLS_FORBIDDEN`, `HOST_SESSION_POOLS_UNSIGNED`
  ([host-session-pools.md](host-session-pools.md), D72).

## Threat model

| Threat | What stops it |
|---|---|
| A module reads the owner's files or another module's | The account is a separate, non-admin user: no access to other homes (0700) or the agent's state (0700 `_oarbank`); only the job's work directory and the data paths it shares are granted, by ACL, for the attempt |
| A module reads its own secrets through the session | The secrets file is in `.grants/` (0700 the agent's), excluded from the share; the session's environment is only what the runner passes |
| A module persists (launch agents, cron, login items, files outside home) | Every process of the uid is killed at the end; home and per-user temporary directories are wiped; the account has no password and no shell, so nobody logs in as it; files it left in other world-writable places it could reach (beyond `/tmp`, `/private/var/tmp`, `/Users/Shared`) remain, owned by an account that never runs anything again outside a session |
| A module escalates to root | Out of scope beyond the OS's own: a non-admin account, no sudo; a local privilege escalation in macOS is as much a risk as for any user account. Highest trust says this |
| A module talks to the owner's local services | pf blocks the account's loopback and link-local traffic in every mode, except the attempt's proxy port in `allowlist` and loopback's ephemeral ports (49152–65535) in `open`: a host service listening on one of those is reachable from an `open` session (accepted 22 Dec 2026, so that tests reach their own listeners without a race) |
| Network egress beyond the grant | pf per uid, proven at start; ICMP and VM NAT traffic are not filtered (disclosed) |
| A compromised agent | Can lease only accounts an administrator pooled, run as them and share only its own directories; it cannot add accounts, change the registry (root's) or touch other uids |
| A compromised coordinator | Cannot sign statements (signing mode), cannot create pools, cannot override the managed key |
| Slot leaks into the next job | D67's cleanup; a failed cleanup quarantines the slot; S32 |

## Platforms

macOS: fully, as above (macOS 15 floor, as the sandbox). Linux: dedicated accounts with a systemd user scope and
`nftables` `meta skuid` are a natural fit and are designed for; not built, the agent reports `supported: false`,
`reason: "not built for linux yet"`. Windows: a per-slot local account with a Job Object and WFP user conditions; not
built, same answer. Both compile and the broker refuses with `host_session_unsupported`.

## Verification

- SDK: manifest rules; the broker client; a conformance check (`host_session`) that, for a module requesting host
  sessions, runs `host_session.run` with `["/usr/bin/true"]` through a node's broker where one is offered and skips
  cleanly elsewhere.
- Rust: the slot state machine's model test; the helper protocol against a fake OS backend (lease, run, stream, stdin,
  timeout, background process killed at release, agent connection lost, helper restart cleans, quarantine and retry);
  the broker's validation; the pf rule text; the plist; the account plan of `create --dry-run`.
- Python: approvals, statements, settings, every placement reason code and explain, the CLI.
- End to end without root (CI and this repository's suite, `tests/rust/test_agent_host_session.py`): a real
  coordinator, the real agent and the real helper in its unprivileged test mode (`OARBANK_HOST_SESSION_TEST_DIR`: the
  slot is the test's own account, commands start without `asuser`, only the process groups the helper started are
  signalled, nothing is shared, filtered or chowned; refused as root) run `xcrun simctl list` and `xcodebuild -version`
  through `host_session.run`; a background process started in the session is gone after the attempt, the home is wiped,
  the shared cache stays, a timeout is reported, the session's environment holds nothing of the runner's, the job
  waited with `HOST_SESSION_NOT_ASSIGNED` until the owner assigned the module, and the helper's journal shows one
  lease. Secrets cannot be private to the same account: that is the real-account test's.
- End to end with real accounts (`OARBANK_TEST_HOST_SESSION_ROOT=1`, root, a pool `e2e` of one slot made first; meant
  for a throwaway macOS VM): the test stops the node's helper and runs one of its own on that slot
  (`OARBANK_HOST_SESSION_DIR`: its own registry, journal and socket), acting as the agent: `simctl` and `xcodebuild`
  answer as the slot's account, the `.grants` file is unreadable, `id -un` is the slot, `network = none` refuses a
  connection, a background process is killed at release, the home is empty afterwards and another account's process is
  untouched. Lume is not installed on the development Mac, so this has not run yet (below).
- S32: no slot is leased to two attempts at once, and no slot is leased before its cleaning finished (helper journal).

### What the owner verifies on a real node

1. `sudo oarbank-node host-session-pool create e2e --slots 1`, then `oarbank-node doctor` shows `host_session: running,
   pool e2e 1/1 free, network none allowlist open`.
2. `sudo OARBANK_TEST_HOST_SESSION_ROOT=1 uv run --extra dev pytest -q -p no:cacheprovider tests/rust/test_agent_host_session.py -k real_accounts`
   (in a throwaway VM: it stops the node's helper while it runs).
3. Whether `launchctl asuser` reaches CoreSimulatorService for an account that never logged in (the test's `simctl
   list`), and whether pf's `user` rules match on that macOS version (the helper's start-up proof, in its log).
4. From the pool's account (`sudo launchctl asuser <uid> sudo -u <account> ...`, as the helper runs it): one
   Virtualization-framework start (`lume run <vm>`, or any `VZVirtualMachine` start) and one `xcrun simctl boot <device>`
   followed by `xcodebuild test` against that simulator. Note for each whether it works headless or needs the account
   logged in: that decides whether a VM lane needs an auto-login (`gui: true`) slot.
5. `sudo oarbank-node host-session-pool remove e2e`.
