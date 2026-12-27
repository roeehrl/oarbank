# Changelog

What changed in each Oarbank release, for the people who run a fleet. The module SDK has its own changelog in
[roeehrl/oarbank-sdk](https://github.com/roeehrl/oarbank-sdk/blob/main/CHANGELOG.md); the documentation is at
[docs.codonic.dev/oarbank](https://docs.codonic.dev/oarbank).

## 2.14.5 (2026-12-27)

One fix, in the coordinator; the node packages change only their version.

- **A job that keeps failing as "transient" is no longer retried without end.** A failure its runner calls transient
  (exit 75) costs the job nothing and was retried at once, however often it came back: a job that timed out after two
  hours each time held its node for a day while others waited. Each retry now waits longer, from 15 seconds to 10 minutes,
  and from the fifth such failure, once an hour has passed since the first of those runs started, the job is quarantined
  with the runner's own reason (`TRANSIENT_LIMIT`). `oarbank job retry` starts the count again. A golden job's count towards
  its node's three.

## 2.14.4 (2026-12-26)

One fix, in the coordinator; the node packages change only their version.

- **A job that hangs no longer blocks its node without end.** After 60 seconds without CPU time or output the
  coordinator gave a job up and queued it again, but did not tell the node, which went on running it: the next job
  waited behind it, `oarbank explain` did not say why, and the job was granted again without limit. A job now stays the
  node's while the node reports it, and its own time limit ends it: it is stopped on the node and counts as a failed
  attempt, so the stage's retry applies. This also ends the early requeue of healthy jobs that were only quiet, such as
  work in a container or a macOS guest, whose CPU time the node does not see. A node that goes silent still loses its
  jobs after 60 seconds.
- **A node is told to stop an attempt until it has.** The order was sent once, so a lost reply left a cancelled or timed
  out job running.
- **`oarbank explain` names what a waiting job waits for:** the jobs running on the nodes that could take it, for how
  long, and how long each has shown no CPU time or output.

## 2.14.3 (2026-12-26)

- **A workload restarted by hand is restarted once.** The agent did not record which restart it had carried out, so
  after an owner's restart of a workload every later start of the agent, each node update among them, restarted the
  workload again.
- **`oarbank-uninstall` on macOS reads its arguments first.** `--dry-run` removed the app, the jobs and the programs
  all the same, and any other argument, `--help` too, started the removal. `--dry-run` now prints what would be done and
  changes nothing, `--help` prints the usage, and an unknown argument is refused.
- **`oarbank-uninstall --purge` leaves nothing of the node behind.** The host-session helper's state and the `_oarbank`
  service account stayed. The state is kept while a host-session pool is still on the Mac.

## 2.14.2 (2026-12-25)

2.14.1 with one fix; 2.14.0 and 2.14.1 were not published.

- **`sudo oarbank-node macos-guest build` builds images.** In 2.14.0 and 2.14.1 every build ended after a second with
  "The virtual machine failed to start". macOS gives a virtual machine its identity key only when the program that
  starts it is a system job's own process, and the build ran as a child of that process. It is now the process itself.
  A build that dies in its first moments is also reported at once, as killed.

## 2.14.1 (2026-12-24)

2.14.0 with three fixes found while installing it; 2.14.0 was not published.

- **A coordinator upgrade on macOS waits for the old service to end.** The installer tried to start the new one, tried
  once more a second later, and gave up, which left the Mac without a coordinator when the old one took longer to close
  its database. It now tries for two minutes.
- **A workload keeps its network when the agent restarts.** A workload outlives the agent, but its egress proxy came
  back on another port, so after every node update a workload with an allow list had no network and still showed as
  running. The next agent takes the same port over, or starts the workload again when it cannot.
- **A host-session pool recovers from a failed network proof.** The helper proves its packet filter when it starts. A
  dropped connection could look like one that got through, and the pool then offered no network mode, so no job, until
  the helper's next start. The proof now checks that the connection has a peer, is repeated every few minutes while a
  pool offers no mode, and never runs while a session is on, since it replaces the sessions' rules for a moment.

## 2.14.0 (2026-12-23)

Mac app tests and UI tests in host sessions. Uses oarbank-sdk 1.10.

- **macOS guests** ([design](docs/design/macos-guests.md)). A command of a host session can run in a fresh macOS virtual
  machine with a desktop of its own, which Mac tests hosted by an app, Mac UI tests and simulator UI tests need. A module
  names the images it may use (`host_session = { …, guests = ["xcode"] }`) and picks one per command
  (`host_session.run(…, guest="xcode")`), so a job builds in its session and tests in the guest. The guest is a clone,
  deleted with the session. `guest_only = true` gives up commands on the Mac itself. Apple silicon and macOS 27 or
  later; at most two guests run on a Mac at once.
- **Images are built on the Mac that uses them**, unattended: `sudo oarbank-node macos-guest build xcode --runtime ios`,
  from Apple's restore image and the Mac's own Xcode. `list` and `remove` manage them.
- **A guest's network is exact.** With `none` it has no network device; with `allowlist` its only way out is the job's
  egress proxy.
- **The coordinator** sends such a job only to a node that has its images (`MACOS_GUEST_IMAGE_MISSING` says which lack
  one), names the images in the approval, and shows each node's images in the console and `oarbank host-session list`.
- **A killed job's work directory is removed.** Its files were still the session account's when the agent tried, and it
  did not try again before its next start, so the directory stayed and filled the disk.
- **The node's process list** no longer shows a host session's processes as the owner's programs.
- **The node's uninstaller** leaves the coordinator's programs alone on a Mac that runs both.

## 2.13.13 (2026-12-23)

A release for 2.13, for the coordinator.

- **The periodic check of a module's certification no longer ends running jobs.** Every six hours a node runs a
  module's golden jobs again. When they passed, the coordinator issued a new certification even if nothing had
  changed, and ended every job started under the old one, so a long job lost its work. A check that passes on the same
  release, module digest, platform, OS version and container setting now confirms the certification: running jobs go
  on and their results count. A failed check, a failed doctor, a new release and a manual re-certification end or
  replace it as before.

## 2.13.12 (2026-12-22)

2.13.11 with one of its tests corrected; the programs are the same. The test checked macOS paths on Windows too, which
stopped 2.13.11's Linux and Windows packages from being built, so 2.13.11 was not published.

## 2.13.11 (2026-12-22)

A release for 2.13, for nodes on macOS that run host sessions.

- **A host-session slot is cleaned even where macOS guards the account's directories.** An Xcode build can leave
  something in a directory macOS lets no program without Full Disk Access read, root's included, and the slot was then
  quarantined. A new program, `/Library/Oarbank/bin/oarbank-hostsession-wipe`, empties exactly what the cleanup was
  refused. Give it Full Disk Access with a privacy (PPPC) profile from an MDM: `SystemPolicyAllFiles` for that path,
  signed as `dev.codonic.oarbank-hostsession-wipe` by team `J9WSQUD2PU`. Only that program gets the access: it runs only
  as root and only on a slot account's own directories, and the helper, the agent and the sessions do not inherit it.
  Without the grant nothing changes.

## 2.13.10 (2026-12-22)

A release for 2.13, for the node's launcher.

- **A host session in `open` network mode reaches its own loopback listeners.** `open` blocked all loopback, so a
  test that listens on 127.0.0.1 and dials itself failed inside a session. pf on macOS sees loopback traffic only on
  the way out and by the sender's account, so it cannot tell the session's own listeners from the host's; `open` now
  passes loopback to the ephemeral ports (49152–65535), where a listener bound to port 0 lands, and still blocks
  loopback's other ports and link-local. A service of the host's that listens on an ephemeral loopback port is
  reachable from an `open` session. `none` and `allowlist` are unchanged.

## 2.13.9 (2026-12-22)

A fix release for 2.13, for the node's launcher.

- **A busy host-session job no longer loses its lease.** The helper reported a session's CPU time as the highest sum
  of its live processes, so the figure stopped growing once compilers began to exit, and the coordinator, which renews
  an attempt's lease only while its CPU time grows, expired a job that was compiling flat out and granted a second
  copy. The helper now counts the CPU time of the session's processes that have exited too, so the figure grows for as
  long as the session works.

## 2.13.8 (2026-12-21)

A fix release for 2.13, for the node's launcher and agent. 2.13.2 to 2.13.7 were tagged but not published; their fixes are below
and in this release.

- **A host-session slot is clean again after a job that used TLS.** Per-user system daemons leave things in the slot
  account's home and temporary directory that the account itself cannot remove (a keychain, `~/Library/Preferences`,
  `$TMPDIR/TemporaryItems`, `$TMPDIR/com.apple.trustd`), so the wipe failed and the slot was quarantined after its
  first job that used git over HTTPS. When the account's own wipe leaves something, root now makes a pass over the
  home and the account's temporary and cache directories: it removes everything it can, the account's own locked
  entries included. macOS refuses to remove a few of these directories even for root running as a service; such a
  directory may stay once it holds nothing. Anything else that stays, and any directory root cannot read, still
  quarantines the slot. Slots quarantined for this reason are cleaned when the helper restarts with the upgrade.
  macOS refuses a service even the listing of one of them (`$TMPDIR/TemporaryItems`); there the directory's link
  count tells that it holds nothing. (2.13.5 let only flagged directories stay and 2.13.6 needed to list each one, so
  a slot could remain quarantined.) After an Xcode build the system also keeps `~/Library/ContainerManager` and
  `~/Library/Caches/com.apple.containermanagerd`, sealed against root and the account alike: the account can
  neither list nor create anything there, so no job wrote into them; root's pass checks that seal with the account
  and lets such a directory stay.
- **Large machines no longer hold back a percentage of their RAM.** The memory guard's floors and the in-use margin
  were percentages (soft 12 %, hard 8 %, margin = soft floor + 1 GB), so a 128 GB Mac kept about 16 GB back from jobs.
  The floors are now capped at 3 GB (soft) and 2 GB (hard), so the margin is at most 4 GB; machines up to 25 GB keep
  their percentages. The caps are the protection settings `memory.soft_free_gb_max` and `memory.hard_free_gb_max`.
- **A slot is not quarantined because its job's work directory was deleted during cleanup.** The agent deletes an
  attempt's work directory when the attempt ends, while the helper is still handing the directory's entries back to
  the agent's account. An entry that is already gone is no longer counted as a failure.

## 2.13.4 (2026-12-20)

A fix release for 2.13, for the node (launcher and agent). 2.13.2 and 2.13.3 were tagged but not published; their fixes
are below and in this release.

- **A host session reaches its work directory and its shared data by path.** The agent's home is owner-only, so a
  session's account, started in the work directory, could not name it (`getcwd` failed and `$PWD` was empty) and could
  not reach a shared data directory at all. For the lease, the account now may pass through (not list) the home and the
  directories between it and a share, removed with the share. So that this opens nothing else, the agent keeps `cache`,
  every job's work directory and every module's data directory owner-only on macOS, and the helper refuses a lease,
  naming the entry, while anything else in the home, `work` or `modules-data` is open to other accounts.
- **The package upgrade restarts the host-session helper.** It kept running the old launcher until its next start, so
  2.13.3's network proof took effect only after a restart (the 2.13.3 note below said otherwise).

## 2.13.3 (2026-12-20)

A fix release for 2.13. Only the node's launcher changes; 2.13.2 was tagged but not published, and its fix is below.

- **Host sessions get their network modes on macOS 27.** The helper proved its per-account pf rule by connecting, as
  the slot's account, to a TEST-NET address and requiring a reset within a second. macOS 27 drops a blocked connection
  without a reset, so the proof failed although the rule blocked, every pool offered no network mode, and a stage
  asking for one waited with `HOST_SESSION_NETWORK_UNENFORCED`. The proof is now by difference: the account connects
  to a loopback listener of the helper's without a rule (it must connect) and under its own `none` rule (it must not,
  and the listener must see nothing). The helper's log has one line per proof, with the reason when it fails. The
  helper proves at start: the package upgrade restarts it.

## 2.13.2 (2026-12-20)

A fix release for 2.13. Only the coordinator changes; the agent and launcher are rebuilt at the new version.

- **A job that sizes itself keeps the pools its stage reserves.** `jobs.enqueue` took an item's `resources` in place of
  the stage's, so a module that passed only `cpu` and `mem_gb` lost the stage's pools: the job was granted without them
  and its runner got no container broker and no host session (it ended at once and was retried). A module could not
  name a host-session pool itself either, since only the stage's reservation was renamed to the module's account pool.
  An item's values are now laid over the stage's: the stage's `pools`, `needs_pools` and `network` stay unless the item
  names its own, and an item's `host_session` is renamed like the stage's. Jobs enqueued before the upgrade keep what
  they stored: cancel and enqueue them again.

## 2.13.1 (2026-12-20)

Module SDK: **oarbank-sdk 1.9.0**, unchanged.

### Fixed

- **A machine moved to another coordinator trusts the new fleet's owner keys.** `sudo oarbank-node leave` cleared the
  node's identity but not root's update trust (`update/trust.json` in the system data folder: the owner keys fleet
  updates and declared host-session pools are verified against), and `update-trust --from-agent` pins only when
  nothing is pinned. A machine that left one coordinator and joined another kept the old fleet's keys, so root refused
  every pool statement of the new fleet (`HOST_SESSION_POOLS_BAD_SIGNATURE`) and would refuse its signed releases,
  with nothing saying why. Now `oarbank-node leave` at system scope, run as root or an administrator, clears the trust,
  a pending pin and the agent's `available` marker once the node is removed (macOS, Linux and Windows), and says so in
  one line; `join --force` to another coordinator does the same, and the join then pins the new fleet's keys. A leave
  whose removal fails keeps the trust; a personal node never touches it. Root still never takes new keys from the
  agent's file while a trust is pinned.
- **A trust pinned to another fleet is named.** When the pinned trust's fleet differs from the fleet the agent belongs
  to (or the one a pool statement names), the pools job's refusal, the update runner's refusal of a release, `oarbank-node
  join` and `update-trust --from-agent` name both fleets and the repair. New: `sudo oarbank-launcher update-trust
  --show [--json]` prints the pinned trust beside the agent's fleet and exits 1 on a mismatch, and `sudo oarbank-node
  doctor` has an `update` row that fails on one.
- **`oarbank module ready` counts a module's host-session pool.** A stage reserves the core pool `host_session` and a
  node offers the module's account pool as `host_session:<pool>`; the readiness report looked for the core name, so
  every node read "no host_session pool" whatever pools it had, while jobs placed all the same. It now looks for the
  module's own pool, and where that is missing it names the pool and the commands that declare and assign it.

**If you already moved machines between coordinators** on 2.13.0 or earlier, repair each once. Either pin the new
fleet's keys, which keeps the node's identity: `sudo /Library/Oarbank/bin/oarbank-launcher update-trust --keys K1,K2
--fleet <fleet id> --owner-version N` on macOS (`sudo oarbank-launcher update-trust ...` on Linux, `oarbank-node
update-trust ...` in an elevated prompt on Windows), with the keys and version `oarbank owner show` prints for the new
coordinator and the fleet id `update-trust --show` names for the agent. Or, once on 2.13.1, `sudo oarbank-node leave`
and join again with a new code. `update-trust --show` (as root; on macOS by the full path above) says whether a
machine needs it.

## 2.13.0 (2026-12-20)

Module SDK: **oarbank-sdk 1.9.0**, unchanged. Agents and the coordinator update together; a 2.12 agent ignores declared
pools.

### Added

- **Host-session pools from the coordinator** ([design](docs/design/host-session-pools.md), D72). An owner declares a
  node's pools (slots, the modules that may use them, a home size) in the owner-signed node statement instead of running
  `sudo oarbank-node host-session-pool create` on each Mac: `oarbank host-session pool set|remove|adopt|release|list`,
  the operations `hostsessions.pool_set`, `pool_remove`, `pool_adopt` and `release_quarantine`, and Add pool, Resize,
  Remove, Release quarantine and Manage from here on the node page's Host sessions card. On the Mac a new root job,
  `dev.codonic.oarbank.agent.pools`, verifies the statement against the owner keys in root's update trust, checks the
  node, fleet and seq, and creates, resizes and removes only declared pools, within 8 slots per pool and 4 pools per
  node. A pool made by hand stays local until it is adopted (`pool adopt`, which declares it at its current size and
  marks it adopted; `pool set` on its name is refused). Root pins the node's id at the first statement it applies and
  refuses any other; `oarbank-node leave` clears the pin, and so does `sudo oarbank-node host-session-pool repin`
  after a re-join. Root reads the agent's request as untrusted input and writes nothing in the agent's home. Each pool shows its
  declared and actual slots and its state (pending signature, applying, applied, failed, forbidden), and explain says
  `HOST_SESSION_POOL_APPLYING` or `HOST_SESSION_POOL_FAILED` for a declared pool that is not there yet. It needs signing
  mode; the managed setting `host_session_pools = local` keeps a machine's pools local. **Applying a pool change
  restarts the node's helper: every running host session on that node ends and its job is requeued.**
- **A field phase source reads several fields.** In a protection rule's `jsonl` source, `field` may be a list of dotted
  paths; the first one present on a line decides the phase, and a line with none says nothing (for example
  `field = ["response.phase", "response.error_dict.actual_status"]`, for a program that writes its phase elsewhere on
  an error). A single path works as before.

### Changed

- **`oarbank node sign` checks and shows what it signs.** It checks the statement on the owner's machine (type, node
  id, fleet, a seq above the last one signed there, no unknown fields), prints what the signature grants and what
  changed since the last statement signed, with host-session pools and quarantine releases spelled out, and the
  statement's sha256, and keeps a record in `node-statements.json` beside the key. A change to host-session pools is
  never signed by `--yes` alone: confirm at a terminal or pass `--expect-sha256 <hex>`. `--show` signs nothing.
- **`oarbank coordinator sign` checks and shows the move it signs**, and so does every other owner signature. Before
  signing a move it checks the type, the pinned fleet, an epoch and issue time above the last move signed there, the
  times and unknown fields; it shows the new coordinator's address, key fingerprint and tailnet identity, what changed
  since the last move signed, and the sha256, and records the move in `coordinator-moves.json` beside the key. It asks
  at a terminal; `--yes` alone never signs a move, so a script passes `--expect-sha256`. `owner rescue-move` works the
  same way, with the hash of the request file. **`agent sign`, `coordinator-build sign`, `release sign` and
  `update sign` now show the hash they vouch for and confirm: without a terminal they need `--yes` or
  `--expect-sha256`** (`--show` signs nothing). `owner set` and `owner disable` refuse a coordinator of another fleet.
- **`containers` defaults to `on_demand`.** The container VM (Colima on macOS, the WSL session on Windows) starts with
  the first job that needs it and stops when idle, instead of holding its memory all the time. Set
  `containers = always` to keep it running. Linux has no VM and is unchanged.
- **`scripts/package-macos.sh` signs as Codonic Dev LLC (`J9WSQUD2PU`) by default**, the signer of the published
  packages since 2.12; `OARBANK_TEAM_ID` still overrides it.

### Fixed

- **A host session's account is wiped between leases.** The launcher took every `--home` on its command line for the
  agent's home, including the account home the root helper passes to `host-session-wipe`, so the wipe stopped at
  "--home is required" and a new pool's slots went to quarantine at their first clean (the helper's retries failed
  the same way). From a `host-session-*` subcommand on, every argument is now the subcommand's own. A slot already
  quarantined by this is cleaned by the helper's next retry, within 5 minutes of the new agent starting.
- **Root never follows a link in the service account's directories.** `oarbank-node join` at system scope ran
  `chown -R` over the agent home and the status directory; it now hands them to the account without following links
  or entering another filesystem, and skips and names any hard-linked file that is not the account's. Root's update
  runner wrote and chowned its result through a link the account could plant, which could overwrite a system file and
  hand it over; it, `leave`, the managed-policy job, the launcher's install and the Linux package's upgrade step now
  write through descriptors opened without following links.
- **A deleted host-session slot's uid is never given to another account**: it is retired in the pool registry, so no
  new account owns files an old one left outside its home.
- **The macOS package no longer changes ownership inside the agent's home as root.** An upgrade ran the launcher's
  install as root and then chowned `versions` and `current` to the node's account, which owns that home and could
  have swapped either for a link. The install now runs as the node's account.
- **`oarbank node state <node> <state> --module-on|--module-off <module>` applies the module switches**; it ignored
  them. The approval options given to any other `oarbank node` action are refused with the command to use.
- **`oarbank host-session assign|unassign` reach their operations**; the CLI called names that were not registered.

## 2.12.1 (2026-12-15)

A fix release for 2.12.0. Module SDK: **oarbank-sdk 1.9.0**, unchanged. Coming from 2.11, read the
[2.12.0](#2120-2026-12-11) section as well.

### Fixed

- **A Mac joins from an MDM profile.** The node's managed-policy job (`dev.codonic.oarbank.agent.policy`), which
  launchd runs as root with no `HOME`, stopped at "HOME is not set" before it read the profile, so a Mac given a
  `JoinCode` by MDM never joined. The system service's home never needed `HOME`; the launcher now reads it only for
  the personal scope.
- **`oarbank-node leave` stays left on a Mac.** It wrote "unjoined" while the agent it had just stopped was still
  exiting, and the agent's last status write could put the old coordinator back. Removing the service now waits for
  the agent's process to end (at most its stop timeout) before `leave` writes the status.
- **The coordinator's setup says where it is waiting for an administrator, and no longer looks disconnected while it
  waits.** Started from Terminal on a Mac, setup asked for the administrator password with a bare sudo `Password:` prompt
  in the terminal, while the browser page said nothing about it; the page's setup service could not answer while it
  waited, so after 30 seconds the tab said it had disconnected and the form stopped working. Setup now asks with the
  Mac's administrator dialog whenever the person who started it is at the Mac's screen (sudo only over SSH, with a
  prompt that says what the password is for), the page says where to look ("enter your password in the dialog your
  computer shows", or "in the terminal where you ran oarbank-setup"), and the page keeps answering while the services
  start. A tab that does lose its setup service says so, keeps its form and retries, and recovers by itself when the
  service answers again.
- **`sudo oarbank-setup` is refused.** Run through sudo, setup made root the would-be owner: its signing keys and
  journal were written root-owned into the person's home, and nobody was added to the coordinator's owners' group, so
  `oarbank` needed a token. It now stops at once and says to run it as yourself; it asks for an administrator itself.
  The macOS package's hint when it cannot refresh the services no longer says `sudo oarbank-setup`.

## 2.12.0 (2026-12-11)

Module SDK: **oarbank-sdk 1.9.0**, which adds host sessions, run-to-completion stages and open network for containers
(each needs `requires.core >= 2.12`). This release lets a module run Xcode, the Simulator and VM tools on a Mac as a
pooled local account you make and assign, lets a stage run at full speed or not at all, and makes a container's
network a grant of its own that you approve and can turn off. **One change takes something away on purpose: read
Upgrade notes before you update.** Coming from 2.11.0, the [2.11.1](#2111-2026-10-17) fixes are included.

### New

- **Host sessions: a module runs Xcode, the Simulator and VM tools on a Mac** (docs/design/host-sessions.md). A
  module version may ask for `[sandbox].host_session = {pool, network}`; its stages that reserve the `host_session`
  pool run commands, through the broker's `host_session.run`, as a dedicated, hidden, non-admin account of a pool an
  administrator makes on the node (`sudo oarbank-node host-session-pool create <pool> --slots N`), outside the module
  sandbox, in that account's launchd user domain, headless. A root helper (a LaunchDaemon installed with the first
  pool) starts and cleans the accounts; the agent stays unprivileged. It is the highest-trust grant: approved by
  digest (the approval reads HIGHEST TRUST), assigned per node in the signed node statement (`oarbank host-session
  assign <node> <module>`, the node page's Host sessions card), stopped by the `host_sessions` setting, which a
  machine's managed policy can force off. The session's network is filtered per account in pf (`none`, the module's
  allow list through the agent's proxy, or `open`, a separate open network approval) and proved at start; a mode a
  node cannot enforce is refused. At the end of every attempt every process of the account is killed, its home is
  wiped and the slot returns to the pool (invariant S32). Placement waits with `HOST_SESSION_BUSY` while every slot is
  in use and names every other reason (`HOST_SESSION_NOT_ASSIGNED`, `HOST_SESSION_POOL_MISSING`,
  `HOST_SESSION_NETWORK_UNENFORCED`, `HOST_SESSION_DISABLED`, `HOST_SESSION_OPEN_NETWORK_OFF`,
  `HOST_SESSION_UNSUPPORTED`); `oarbank host-session list` and `oarbank-node doctor` show the pools. macOS system
  installs only; Linux and Windows nodes answer `host_session_unsupported`.
- **Run-to-completion stages** (SDK 1.9 `stages[].run_to_completion`, optional `exclusive`;
  docs/design/run-to-completion.md). For work whose result is wrong, not merely late, when the machine is shared
  (tests with real deadlines, benchmarks). Such a job is granted only by a node at full speed (nothing in host
  protection acting on fleet work, the memory guard clear, no A/B run, its site holding no uplink phase) and never
  beside another job of its exclusive class, and explain says why it waits (`WAITING_FOR_FULL_SPEED`,
  `EXCLUSIVE_CLASS_BUSY`). While it runs, protection never lowers, throttles, duty-cycles or pauses it: whatever would
  releases it as `preempt_rtc` (requeued, never charged). Your protection still wins; only the way such a job yields
  changes. The node page shows whether the node is at full speed and why not; the module and job pages mark such
  stages; invariant S33 checks the decision journal.
- **Open network as a grant you approve and can turn off** (docs/design/open-network.md). A module version asks for
  it with `[sandbox.net] open = ["containers"]` (and a host session with `network = "open"`). The approval shows one
  OPEN NETWORK line for every surface that asks for it, with a full-trust mark on the Modules page. You can turn it
  off for a node or the fleet at once (`oarbank open-network disable|resume --node N | --all`, `status`; the node
  page's Network card), and per machine with the `open_network` setting, which managed policy (MDM, the ADMX
  template, `/etc/oarbank/policy.json`) may force off. Then requests are refused with `network_disabled` and
  containers and host sessions running with open network are stopped.

### Security

- **Containers no longer get network without an explicit grant.** Up to 2.11 a module whose network mode was not
  `none` could also run its containers on the container runtime's bridge network, which is broader than the module's
  own network mode and is not filtered by the agent's allowlist proxy. From 2.12 a container has no network unless its
  module version asks for open container networking and you approve it, shown as full trust, whatever the module's
  network mode; `egress-any` does not imply it. This is a hardening: approve the grant only for modules you trust with
  any address, your local network included.

### Upgrade notes

- **Modules that used container network need a new version and your approval.** An `egress-allowlist` or
  `egress-any` module whose containers ran with network now gets `network_not_granted` for those runs on 2.12 nodes;
  its other work is unchanged. Before you update, find such modules (their runner asks the broker for
  `network = true`; `oarbank-sdk check` warns about them) and ask their authors for a version that declares
  `open = ["containers"]` under `[sandbox.net]` and `requires.core = ">=2.12,<3"`. Install it after the update and
  approve its grants: open container networking is full trust (it reaches the node's local network and, on macOS, the
  Mac's loopback services through the container VM). A module that needs only a few hosts can fetch them in its
  runner, through its allowlist, and mount them into the container instead.
- **Host sessions need a pool on the node.** Nothing runs in a host session until an administrator makes a pool on
  the Mac, once: `sudo oarbank-node host-session-pool create <pool> --slots N` (`--dry-run` prints every command;
  `--home-max-gb`, `--modules`). Then approve the module version and assign it to the node
  (`oarbank host-session assign <node> <module>`; with release signing, `oarbank node sign <node>`).
  `sudo oarbank-node host-session-pool remove <pool>` takes a pool away.
- **Run-to-completion and host sessions need the 2.12 agent.** A run-to-completion job is never granted to an agent
  older than 2.12 (it reports no `full_speed`), and an older agent reports no host-session pools.
- **New settings:** `open_network` and `host_sessions` (both on by default; a machine's managed policy may force
  either off; ADMX policies included).

### Fixed

- **Fleet updates install on Fedora 45 and later.** rpm 6 refuses a package with no OpenPGP signature, and the
  agent's rpm carries none, so the update runner's `rpm -U` failed ("does not verify: no signature"). The runner now
  passes `--nosignature`: it has already checked its copy of the package against the release's manifest, as it does
  for a deb. The install script, which uses `dnf install`, was not affected; install by hand with `dnf install` or
  `rpm -i --nosignature`.
- **A Linux node with an Intel or AMD GPU and no CDI spec passes its GPU into containers.** The agent gave a GPU
  job's containers the GPU only through a CDI spec (`/etc/cdi`, `/var/run/cdi`), which stock Docker and Podman with an
  Intel or AMD GPU do not have, so such a node offered no `gpu` pool and `containers doctor --probe --gpu` said "this
  runtime passes no GPU through" (issue #13). Without a CDI spec, a host with a DRM render node that is not NVIDIA's
  now runs those containers with `--device /dev/dri`, and `--device /dev/kfd` when it exists, and reports
  `containers.gpu = "device:/dev/dri"` with `vulkan` (a render node) and `rocm` (`/dev/kfd`) as its containers' GPU
  APIs. A CDI spec is still preferred, and an NVIDIA GPU still needs one (the NVIDIA Container Toolkit's), since its
  render node alone gives a container no Vulkan. The doctor's `gpu_device` check, the GPU APIs' evidence and the node
  page name the mechanism used.
- **A sandboxed module with the GPU grant reaches Vulkan and OpenCL on a Linux host.** On an Intel GPU, a module's
  doctor found "no Vulkan GPU device" and "no OpenCL platform (-1001)" where `oarbank-agent gpu-apis` found both, so
  the `gpuinfo` module stayed `undetected` (issue #13). The Linux sandbox let the module open the render nodes but not
  read the GPU's sysfs files, which libdrm (and so Mesa's Vulkan drivers) and the Intel compute runtime read to
  identify the device, and they skipped it. With the GPU grant the sandbox now also allows reading `/sys/class/drm` and
  the sysfs directory of each GPU device node's device, and nothing else under `/sys`; without the grant nothing
  changes.
- **The real-agent GPU placement test fails at once when the GPU module will not certify.** On a host whose GPU APIs
  fit the `gpuinfo` module, `tests/rust/test_gpu_apis.py` waited four minutes for the module to be certified, whatever
  its state, and ended with "timed out". It now stops as soon as the module is `undetected`, `doctor_failed` or
  `golden_failed`, and says why: the module's state and reason, its doctor's checks, the coordinator's explanation and
  how the node's containers get the GPU.


### Known limitations

Built and tested with the real agent, the real coordinator and simulations; the owner verifies these on real systems
before relying on them:

- **Host sessions with real accounts.** The end-to-end suite runs the real helper in its unprivileged test mode, as the
  test's own account. The test with real pool accounts, root and pf (`OARBANK_TEST_HOST_SESSION_ROOT=1`,
  `tests/rust/test_agent_host_session.py -k real_accounts`) is meant for a throwaway macOS VM and has not run yet: it
  checks that `launchctl asuser` reaches CoreSimulatorService for an account that never logged in, that the module's
  secrets are unreadable to the session, and that `network = none` holds
  (docs/design/host-sessions.md, "What the owner verifies on a real node").
- **GUI work needs a logged-in session.** Sessions are headless. The Simulator's window, UI tests and screen capture
  need an Aqua session, which only an account set to log in automatically has (one per Mac), and
  Virtualization-framework VMs of macOS guests probably need one too.
- **pf per-account filtering is not verified on every macOS version.** The helper proves the filter at start and
  refuses a network mode it cannot prove (`HOST_SESSION_NETWORK_UNENFORCED`), but whether pf's `user` rules match on
  each macOS version is for the owner to see in the helper's log on real nodes. ICMP and a VM's own NAT traffic are
  not filtered.
- **Open network on a real runtime.** The broker's refusals and the kill switch are tested with a fake runtime; the
  live test against Colima or a Linux engine (`OARBANK_LIVE_COLIMA=1` / `OARBANK_LIVE_ENGINE=1`, `--ignored`) has not
  run yet.
- **Not in this release:** a container network that follows the module's own allowlist through the agent's proxy
  (designed, not built: until then, fetch what a container needs in the runner and mount it), and host sessions on
  Linux and Windows.

## 2.11.1 (2026-10-17)

A fix release for 2.11.0. Module SDK: **oarbank-sdk 1.8.0**, unchanged. Coming from 2.10, read the
[2.11.0](#2110-2026-10-15) section as well.

### Fixed

- **A Mac node whose update trust was pinned before a package install has its update runner again.** The macOS pkg
  made the update runner's state directory owner-only on every install, and `update-trust --from-agent`, finding the
  trust pinned already, left it so. The agent, which reads the trust's marker in that directory, then reported no
  update trust, and `oarbank update plan` skipped the node ("no update runner on it") while `update-trust` said the
  trust was pinned. Nodes pinned after their install were not affected. The pkg now leaves the directory traversable,
  and `update-trust --from-agent` with a trust pinned already, as well as every start of the update runner, sets the
  directory's modes and writes the marker again, so installing this release's pkg repairs an affected node. An agent
  that cannot read the directory now says so, with the command that repairs it, instead of "no update trust is
  pinned"; for an older Mac agent the plan names both causes and the fix.
- **A Windows node's fleet update is no longer recorded as failed after it installed.** The MSI installed the release,
  and its setup and the restarted launcher made the release's agent current and started it. The update runner then
  installed that agent again, and Windows refuses to replace the file of a running program, so the step failed with
  "the package's agent could not be made current: Access is denied. (os error 5)". The node ran the new release, but
  the rollout counted a failure against the ring and the runner tried to roll the node back. An agent build that is
  already installed is no longer written again, and a `current` that already names the release's agent counts as
  success. Renames that Windows refuses for a moment, while another process such as an antivirus scan has the file
  open, are retried for up to 30 s.
- **A node set to `containers = off` or `on_demand` no longer starts its container VM when the agent starts.** An
  agent with no kept `containers` mode (the first start after upgrading to 2.11.0, or a new node) took the default,
  `always`, and started its Colima VM (or WSL containers session) before the coordinator's first answer. It now starts
  nothing until that answer says the mode, and an `always` node then starts its runtime at once. A stop asked while the
  runtime is still starting (`off` arriving, the on-demand idle stop, a resize) now wins: the start stops the VM it
  brought up. Before, the VM came up anyway and kept running while the node reported containers `disabled`.
- **`oarbank` on the PATH is the running coordinator's CLI after a coordinator self-update.** The macOS pkg linked
  `/usr/local/bin/oarbank` and `oarbank-setup` into Oarbank Coordinator.app, and the deb and rpm linked `/usr/bin/oarbank`
  and `oarbank-setup` into `/opt/oarbank/coordinator`. A self-update installs its build under
  `/Library/Oarbank/Coordinator` (`/opt/oarbank/coordinator-builds` on Linux) and never changes the package, so after
  the fleet update to 2.11.0 the services ran 2.11.0 while `oarbank` was still 2.10.4 and refused the new options, such
  as `oarbank node approve --state paused` ("unrecognized arguments"). The commands on the PATH now run the build the
  services run (`current` there, which the self-update moves and a rollback moves back), and the package's own before
  setup, as the Windows MSI's `oarbank.cmd` already did. A coordinator installed from an earlier package gets this
  with its next package install; until then, run `/Library/Oarbank/Coordinator/current/bin/oarbank`
  (`/opt/oarbank/coordinator-builds/current/bin/oarbank` on Linux).

## 2.11.0 (2026-10-15)

Module SDK: **oarbank-sdk 1.8.0**, which adds the cleanup stage (`stages[].cleanup`, `requires.core >= 2.11`). This
release says when a node runs its container VM and sizes it as set, approves a machine with what it starts as, deletes
what a module left on a node once it leaves, and fixes certification around running work, empty releases, update
trust on fresh nodes, session helpers across updates and retired nodes. Read **Changes on upgrade** below. Coming
from 2.10.3 or earlier, read the [2.10.4](#2104-2026-10-14) section as well.

### New

- **Say when a node runs its container VM: `containers` = `always`, `on_demand` or `off`.** Since 2.9 every node
  whose release has a module with sandbox containers started its Colima VM (or WSL containers session) and kept it,
  whether or not it ever got container work, holding 8 GB or more on small machines. The node, group or fleet setting
  `containers` (Settings → Containers; `oarbank settings set containers on_demand --node mini`) now decides. `always`
  is the default and keeps the old behaviour. `on_demand`, recommended where container work is occasional, keeps the
  runtime stopped until container work waits for the node: the coordinator tells one stopped node to start when the
  fleet's running runtimes have no room for the waiting work, and the agent stops it again after
  `containers_idle_stop_s` (600 s) without container work. A stopped VM holds no memory. `off` never runs it: the
  node reports its runtime `disabled`, takes no container work (its jobs explain `CONTAINERS_DISABLED` with the fix)
  and certifies only the stages that need no containers. A machine's managed policy may set it, tighten-only. On Linux,
  where the host's engine is not a VM, `on_demand` runs as `always`. Agents older than 2.11 ignore the setting, but
  the coordinator still keeps container work off a node set to `off`.
- **Approve a machine with what it starts as.** `oarbank node approve` and `approve-code` take `--state paused`,
  `--module-off <module>` (and `--module-on`), `--set key=value` (`<module>:key=value` for a module's own setting),
  `--labels` and `--groups`; the console's waiting card has **Approve with options…** with a review. They are written in
  the same step that creates the node and issues its certificate, so a machine that must run no work is never granted a
  job or a certification golden before you can pause it. A paused node, and a module turned off on a node, get no
  certification goldens.
- **The same machine, reinstalled.** For a waiting machine that looks like a known node but cannot prove it is,
  `--adopt-settings-from <old node>` (console: "This is the same machine: carry over its settings and retire the old
  record") carries the old node's settings, state, module switches, protection, update hold and pin, labels and groups
  over and retires the old record, in one audited step. You type the old node's name to confirm; it is refused while the
  old node is online and for a request that proves a node's key.
- **Safer onboarding.** The fleet settings `new_node_state` (`active` or `paused`) and `new_node_modules` (`all` or
  `none`) set what every new node starts as, a join code's automatic approvals included.
- **When a module leaves a node, what it put there goes.** A module's processes write only to its data directory, their
  work directories, the dataset cache and the container runtime, so the node deletes all of it without the module's
  help: its data directory, the cached datasets no other module there uses, and the container images it pulled that no
  other module uses. A module turned off on the node goes after the new setting `module_retention_days` (fleet, group
  or node; 7 days by default, 0 at once), and turning it back on in that time keeps everything. A module no longer in
  the node's release, or on a retired node, goes after at most a day. Before it deletes, the node runs the module's
  cleanup stage, if it declares one (oarbank-sdk 1.8, `stages[].cleanup`), so the module can release state outside the
  node; a failure is reported and the deletion goes ahead.
- **`oarbank module purge <module> --node N | --all`** deletes it at once (T2, previewed; `--yes` skips the question). It
  is refused on a node where the module is enabled; `--all` purges it where it is turned off. The node page has a
  **Delete now** button for each module leaving it.
- **Per-module disk use.** `oarbank node show` and the node page list what each module keeps on the node (its data
  directory, cached datasets and images) and, for a module that is leaving, when its data goes and why. `oarbank explain
  node` names `MODULE_DATA_SCHEDULED`, `MODULE_CLEANUP_FAILED` and `DISK_CACHE_OVER_CAP`; each deletion is a
  `module_data_deleted` event.
- **The dataset cache is collected and capped.** The node records which modules use each cached dataset. A dataset
  goes with the last module that used it, and one no module used (a prefetch, a cache from before this release) once
  it was not used for the retention, at least a day. `disk_gb`, declared before and enforced now, caps the cache: above
  it the least recently used datasets that no job on the node holds or waits for go first.
- **`oarbank-uninstall --purge` and `oarbank-node leave` remove the container images** the node's modules pulled into
  an engine outside the node's home (Docker on Linux) before they delete the home.

### Fixed

- **A node's installed package is its floor; an older agent-only channel build no longer takes it back.** After the
  2.10.3 to 2.10.4 fleet update, nodes running 2.10.4 were sent back to the 2.10.3 build promoted earlier on the
  agent-only channel, and then sat staged for 2.10.4 without a go. A channel build older than the node's installed
  package, or the fleet release it last installed, is now never assigned. Starting a rollout retires older channel
  builds, and canary, promotion and rollback refuse them. The launcher refuses an older staged build. `oarbank agent
  list`, the Agent page and `oarbank node show` show the running build beside the package floor, and say when a channel
  build is superseded or a node runs below its package.
- **Session helpers restart onto the installed agent after an update.** A session helper could survive package updates
  and keep describing its person's processes to host protection with old code. A helper now reports its version, and
  the agent asks one of another version to exit so its supervisor starts the installed binary. Helpers too old for that
  are replaced by the package install itself: the macOS, deb and rpm postinstalls, and the Windows elevated helper.
  The heartbeat lists each helper's version, and the node shows `PROTECTION_SESSION_HELPER_OUTDATED` while one is not
  current.
- **`vm_mem_gb` and `vm_cpus` size the container VM.** The owner's settings never reached Colima, the WSL containers
  session or the Linux engine's budget, so every runtime got the RAM-based default (8 GB on a 24 GB Mac, whatever was
  set). The agent now makes its runtime at the configured size, within half the host's memory and its processors, and
  restarts an idle VM at the new size when the settings change or when it finds the VM running at another size. The
  `containers` pool follows the size (2 GB gives none). The node's line shows the configured size beside the running one.
- **A machine whose node was retired joins as a new machine.** A machine that enrolled again from a retired node's
  Tailscale device (reinstalled, with a new key) was taken for a re-enrolment of that node. The waiting card said
  "re-enrolment of" the retired node and that it proved the node's key, and approving it brought the retired record
  back, with its old settings. A join code that approves automatically did this with no one looking. A retired node is
  now never what a request is, by its key or by its Tailscale device, and is no lookalike: the request is a new node
  under the fleet's onboarding policy. `--adopt-settings-from` a retired node is refused (`adopt_refused`, "is
  retired") instead of answering that there is no such node. Naming the old node by its host name now finds that
  node, not the new node being approved under the same name. The waiting card says whether a re-enrolment proves the
  node's key or comes from its Tailscale device. A request already waiting is judged again when it is shown and
  approved, so it needs nothing after the upgrade.
- **A platform no module runs on no longer waits for the owner's signature.** With release signing on, a platform
  none of the enabled modules runs on (a Windows PC when the only module is macOS-only) got a release with no module
  that waited for the owner to sign it: its nodes never became ready, the console showed "1 release waiting for your
  signature" and the `release_awaiting_owner` alert opened, and every module change built that empty release again for
  another signature. The signature exists so nodes run only code the owner approved, and an empty release carries
  none, so it now needs no signature: oarbankd makes it current at once and its nodes are ready with no module. The
  agent installs an unsigned release only after checking it holds no module, no tool definition and no other file, and
  still refuses any release with module code that is not signed. After the upgrade, empty releases still waiting are
  retired, replaced and their alerts resolved; there is nothing to sign. Agents older than this change refuse the
  unsigned empty release until they update.
- **A freshly installed node pins its update trust when it joins.** The package pinned the fleet's owner keys at
  install time, before a fresh node had joined and had any, so `oarbank update plan` showed "no update trust is
  pinned" for it. Upgraded nodes were not affected. Joining as an administrator now leaves the pin pending: with
  `oarbank-node join`, the join window, a management profile or policy, or a join code given to the package. Root's
  update runner then pins the agent's owner keys as soon as it has them, and `oarbank-node join` reports it. Nodes that
  joined with 2.10.3 or 2.10.4 get their trust at their next package install, or with the command the plan now shows:
  `sudo /Library/Oarbank/bin/oarbank-launcher update-trust --from-agent` on macOS,
  `sudo oarbank-launcher update-trust --from-agent` on Linux, and `oarbank-node update-trust --from-agent` in an
  elevated prompt on Windows. Before, the plan showed `update-trust` without `--from-agent`, which only prints usage.
- **The coordinator pins its own update trust after a migration or an upgrade.** A coordinator moved from per-user to
  the system service by the 2.10.3 pkg could miss its update trust, and `oarbank update start` stopped with "no update
  trust on this machine". The pkg's (and deb's and rpm's) postinstall now pins it from the coordinator's owner keys
  once the services run. A home with no owner keys yet leaves the pin pending, and the runner pins it at the first
  update request. The refusal names the runnable command, `sudo "<build>/bin/oarbank-coordupdate" trust --from-home`
  (on macOS the build is inside Oarbank Coordinator.app), instead of a bare `coordupdate`.
- **A rollout halted by a refused coordinator update can go on.** `oarbank update resume` now sends the coordinator a
  new update request when its update was refused or failed (no update trust, a request no runner took), instead of
  reporting the old refusal again. `oarbank update coordinator <version>` and `oarbank update start` also supersede a
  rollout halted in its coordinator ring before any node was told to install, so it no longer needs a rollback.
- **The Windows Group Policy template zip is the same file for both architectures.** The x64 and arm64 jobs each
  built `oarbank-agent-<version>-windows-admx.zip` with different bytes, so the published zip matched only one of the
  two `SHA256SUMS-agent-*-windows-*` files (2.10.3 and 2.10.4). It is now written reproducibly: fixed order, time and
  attributes, and stored entries.
- **A coordinator update is no longer refused while a module re-certifies around running work.** When a canary (or a
  promotion, a platform or OS change, or the periodic re-certification) reached a node, that node's module went to
  `certifying` while the jobs it had been granted on the previous version kept running, as designed. The S8 invariant
  counted those jobs as running uncertified, so `oarbank update start` refused the update ("the new build's self-test
  failed ... S8 attempt ... state=certifying") and the console raised an invariant alert. The certification a job was
  granted under now stands until a new one passes its goldens or the goldens fail. Jobs still running at that point
  are stopped and queued again, uncharged; their results were refused anyway. A job granted while the node was
  certifying, or one recording a version its node's release did not carry, is still a violation. A claim in the moment
  between starting a canary and building its release was granted the canary's version while the node still ran, and
  was certified on, the previous one; it is now granted the version its release carries.
- **A module turned off on a node no longer certifies there.** After a promotion or canary, a module turned off for
  one node (`oarbank settings set enabled false --module <name> --node <node>`) still went to `certifying` there,
  queued golden jobs for it and raised `certifying_stuck` after 30 minutes. It is now shown as `disabled` on that
  node, with no goldens and no alert; an open `certifying_stuck` alert for it resolves. Turned on again, it
  re-certifies.
- **A retired node's agent learns it was retired.** Retiring clears the node's certificate, so its agent was refused as
  an unknown certificate, asked to join again as a new machine and kept its router mappings. The coordinator now
  answers `node_retired`: the agent stops its jobs, services, workloads and listeners (releasing its router mappings),
  deletes what its modules left after a day, and waits; `oarbank-node status` shows `E_RETIRED`.
- **A module turned off on a node runs nothing there either.** Its services stopped, but its doctor, its probes and its
  services' fingerprints still ran: module code on a node where the owner had turned it off. They run again once it is
  turned on.

### Changes on upgrade

- A node's dataset cache from before this release has no record of which module used each dataset: a dataset no job
  uses within the retention (7 days by default) is deleted, and staged again when a job needs it.
- A module with a cleanup stage needs `requires.core >= 2.11`.
- A node whose agent is older than this release deletes nothing and refuses `module_retention_days` (its Settings tab
  says so) until it is updated.

## 2.10.4 (2026-10-14)

A fix release for 2.10.3. Module SDK: **oarbank-sdk 1.7.0**, unchanged; its runner protocol now spells out how a
runner's `fault` and `retryable` combine, which this release acts on. Coming from 2.8 or earlier, read the
[2.10.3](#2103-2026-10-13) and [2.9.0](#290-shipped-in-2103) sections as well.

### Fixed

- **A machine re-added to the tailnet keeps its node.** Applying a tag in the Tailscale admin console makes a machine a
  new Tailscale device. The coordinator refused the node's certificate from there, and approving the agent's new
  enrollment made a second node with fleet defaults. The paused state, per-node module switches, caps, protection,
  labels and groups stayed on the old, offline record. The new enrollment's CSR is signed with the node's existing key,
  and the coordinator now recognises it. Approving it keeps the node id, settings and history, and moves the node to
  the new device. A machine that cannot prove a node's key but has a known node's host name still becomes a new node.
  The approval preview, `oarbank status` and the console say so and offer to retire the old record.
- **Module readiness no longer fails when a node's container runtime is missing pieces.** The readiness API and
  `oarbank module ready` returned an error for modules that need the `containers` pool; they now name each missing
  piece with the fix the agent reported.
- **Missing container prerequisites are re-checked, and stale Colima instances recover.** A runtime piece installed
  after the agent started is picked up within a minute, on a doctor run or on Re-detect, without a restart. A Colima
  instance left broken by a killed VM is force-stopped and started again, a bounded number of times, and a failed start
  is retried with a backoff instead of on every protection tick. A stopping agent stops its VMs.
- **Probes and services run again when a module's tool grants change.** A probe that ran before its host tool was
  resolved no longer stays `undetected` until its period ends.
- **A job whose runner declares it can never succeed ends at once.** `fault: "job"` (or exit 2 with `failure.json`) or
  `retryable: false` now fails the job immediately: it is not retried on other nodes and not quarantined.
  `fault: "job"` with `retryable: true` spends one of the stage's retries, as `fault: "job"` did before. The failure's
  reason, code and detail are kept and shown by `oarbank job show`, Explain, the campaign summary and the console, and
  modules receive them in `campaign.tick` and `host.jobs.query`. A golden job that ends this way fails the module's
  certification on that node.
- **Protected processes are evaluated fail-safe without a session helper.** On macOS a person's processes are listed
  and matched even when their session helper is not connected; facts that cannot be read count as holding, and usage
  that cannot be measured counts within bounded reservations. Linux covers inactive sessions and accounts whose helper
  went away the same way.
- **Session helpers are served after an upgrade.** The agent makes the helpers' socket directory when it is missing,
  keeps retrying to serve them, and reports when they are not served (`PROTECTION_SESSION_HELPER_UNAVAILABLE`, and a
  failing `helpers` row in `oarbank-node doctor`). The macOS package makes the directory on upgrade.
- **Presence counts what a person is actually doing.** On macOS a Screen Sharing viewer counts only while one is
  connected, not whenever the daemon runs. On Linux ssh logins are ignored, as on macOS. The why line names the signal
  that counted someone present.
- **Apple silicon cores are classed by level name.** Chips whose levels are named "Super" and "Performance" (with no
  efficiency cores) were given half their capacity for the second level; they now get full slots, and the why line and
  console name each level.
- **`max_slots` is described as a CPU-slot budget,** not a job count, and settings warn when it is below an enabled
  stage's `resources.cpu`. `jobs` limits how many jobs run at once.
- **The macOS node and coordinator apps' settings window has a right margin.**

### New

- **Open the console from another device.** `console_listen` (Settings → Access) chooses where the console listens:
  `localhost`, `tailscale`, IP addresses or `all`. `console_https` set to `tailscale` serves the console over https on
  the machine's tailnet name through `tailscale serve`, so passkeys work from other devices.
- **An account menu in the console header,** with clearer password and sign-in help on the Access page.

### Changes on upgrade

- Nodes that already re-enrolled as a second record before this release stay two records: set the new node's settings
  again, then retire the old one.
- On Macs whose CPU levels are named "Super" and "Performance", the node's slot count rises and its co-tenancy
  certificates are earned again once, since their hardware string changes.
- A setting of `max_slots 1` meant to run one job at a time should become `jobs 1`.

## 2.10.3 (2026-10-13)

2.10.0, 2.10.1 and 2.10.2 were not published. 2.10.2's macOS listener check connected immediately after
a simulated router reboot, before the fake gateway had restored its TCP forwarder. The check now waits up to
60 seconds for the exact service reply; a mapping that never recovers still fails the release checks.

2.10.1's release checks found a port-mapping failure: a listener that moved
back to an address it had mapped from before asked PCP with a new nonce, was refused, and NAT-PMP made a second
mapping beside the first. A listener now takes over what the journal holds for it whenever its address or settings
change, not only after a restart. A search of a million random runs then found four more rare ways one listener
could end up with two router mappings, or a mapping the node forgot. A releasing lease is renewed when its listener
is wanted again. A lost mapping is asked for again at its port. A renewal is journaled before it is sent. Each case
is a deterministic test now.

2.10.0 itself was not published because macOS fleet-update acceptance uncovered two failures. The acceptance script now
waits for the update runner's first result instead of exiting on an absent file. The updater gives macOS package tools a
`.pkg` filename for its verified cached package, so the system installer accepts it; digest and signature verification
still apply to those same bytes. Regression tests cover polling under `errexit` and `pipefail`, and package metadata
reads through the verified cache path.

The changes below ship in 2.10.3, including the 2.9.0 upgrade steps.

Module SDK: **oarbank-sdk 1.7.0**. This release lets fleet work earn beside the people who use the machines: modules
can accept connections from the internet, run long-lived daemons that are the work itself, and share a GPU with a
protected program at a measured, certified level. It also updates the whole fleet from the coordinator, with one click:
every node's full package and the coordinator itself, ring by ring, with automatic rollback. 2.9.0 was not published on
its own, so if you run 2.8, read the [2.9.0 section](#290-shipped-in-2103) as well: its upgrade steps apply.

### What's new

**Fleet updates: every node's whole package, and the coordinator, from one place.** Before 2.10 the coordinator could
replace only the agent binary on a node; the launcher, helpers, node app, service definitions and Python runtime
changed only when someone installed the node package on each machine, and the coordinator could not update itself
([docs/design/fleet-updates.md](docs/design/fleet-updates.md), D56–D62).

- **One signed fleet release per version.** `oarbank-fleet-<version>.json` (written by CI beside the release assets)
  lists every package, agent binary and coordinator build with its sha256. Import it with its assets (`oarbank update
  import <dir>`, `oarbank update fetch <version>`, or the console's Updates page), and in signing mode sign it once
  (`oarbank update sign <version>`).
- **Full node package updates on macOS, Linux and Windows.** The agent downloads and verifies the package, lets running
  jobs finish, and hands it to a root update runner that runs outside the agent's service (`oarbank-launcher
  update-run`, started by a launchd job, a systemd path unit, or the Windows helper as a detached copy). The runner
  verifies its own copy against owner keys pinned by root, installs it with the OS's tool (`installer`, `msiexec`,
  `dpkg`, `rpm`, or a tarball), and keeps the new version only once its agent has confirmed itself; otherwise it
  reinstalls the previous package.
- **The coordinator updates itself, with a safety net.** It snapshots its database and runs the new build's
  migrations on a copy first; a root runner then stops the services, keeps its own copy of the database, installs the
  new build beside the old one and starts it on probation (`GET /v1/health`). If it is not healthy within five minutes
  the old version and the database copy come back by themselves.
- **Rollouts in rings.** `oarbank update start <version>` (or **Update fleet** on the Updates page, with a preview of
  every ring) updates the coordinator first, then the `canary`, `early` and `broad` rings (`update_ring`), a node or
  two at a time (`max_unavailable`), each ring baked before the next. A failure halts the rollout and rolls back the
  nodes it moved; `pause`, `resume`, `halt`, `rollback` and `skip` are one click or command away. A node updates only
  while it is online, inside its `update_window`, not held or pinned elsewhere, with no protected phase on, and never
  ahead of the coordinator.
- **Policy.** `update_auto` (`notify` by default; `on` starts a rollout when a signed release is ready), holds and
  pins with a reason and an expiry (`oarbank update hold|pin`), and managed policy that may hold a machine or turn
  automatic updates off for it. The menu bar and tray say "Updating to …" and "Update failed: back on …".
- Invariants S29–S31 (`oarbank verify`) and the TLA+ model `specs/OarbankRollout.tla` check the slot rule, the ring
  order, the coordinator-first rule and the eligibility of every update.

**Inbound listeners and port mapping.** A module can accept TCP connections from the internet without ever holding a
socket: the node's agent owns the listener and relays each connection to the module's endpoint service or workload.

- A listener opens only when the module version's `[sandbox].net.inbound` grant is approved, you assign it to the node
  (`oarbank listener set <node> <module>/<listener>`, operation `listeners.configure`; in signing mode the node applies
  it only after `oarbank node sign <node>`), the module runs there, and no kill switch or managed policy forbids it.
  A compromised coordinator cannot open a port.
- The agent maps its own ports on the router with PCP, NAT-PMP or UPnP IGD (v1 and v2): short leases renewed early, a
  journal written before every request, every mapping verified, and re-mapping after a router reboot, a new public
  address, a network change or sleep. It never maps a port below 1024 or for another address, and never deletes a
  mapping it did not make. Forwarding the port by hand (`mapping = "manual"`) and machines with a public address
  (`mapping = "none"`) are first-class.
- Reachability is proven by a dial-back from outside: another node of the fleet on a different network, or an
  endpoint you run (`oarbank-agent probe-endpoint`, setting `listener_probe_endpoint`). The node page's **Network**
  card says in words what the router, the firewall and the probe found: `DOUBLE_NAT` (with the bridge-mode fix),
  `CGNAT`, `NO_MAPPING_PROTOCOL`, `PORT_TAKEN`, `MAPPED_UNREACHABLE`, `FIREWALL_BLOCKED`.
- `oarbank listener list|show|mappings|set|remove|probe`, and `oarbank listener disable --node <node> | --all` as the
  kill switch (`resume` undoes it). Node settings `inbound_listeners` (managed policies can force it off),
  `listener_port_range` and `listener_probe_endpoint`. Alerts `listener_unreachable` and `listener_saturated`.
  Invariant S24: every listener and mapping a node reports has an approved grant, an assignment and the statement the
  node applied.
- macOS: the node package adds the agent to the Application Firewall's allowed list when the firewall is on
  (`oarbank-agent firewall status|allow`); the Windows helper adds the listener's firewall rule. Uninstalling a node,
  and retiring an online one, releases its router mappings (`oarbank-agent portmap status|release-all`).

**Workloads: long-running daemons that are the work.** A module can declare `[[workloads]]`, such as a node of a
peer-to-peer network or a public inference server. You assign one to nodes (`oarbank workload assign
<module>/<workload> --node <node>`, previewed with the secrets it receives, the listeners it opens and the protection
rules that act on it); the agent runs it in the module sandbox in a process container of its own, restarts it with
backoff and withdraws it after repeated failures (alert `workload_withdrawn` with the last error and log tail).

- **One seat per identity.** A workload that runs under one identity per node holds a coordinator seat lease with a
  fence, named by the keyed fingerprints of the secrets it receives, so two nodes given the same key never run it at
  once (invariant S26). Leases last 30 minutes and are renewed with every heartbeat; workloads survive an agent restart
  by adoption and a coordinator outage until their lease runs out.
- **Protection treats a workload as fleet work** with its own ladder: no new seats, throttle, lower, pause up to the
  workload's declared tolerance, then stop and hold while the cause lasts.
- The module page's **Workloads** tab and the node page's **Workloads** card show each assignment, its seat, lease,
  state, last error and log tail; `oarbank workload list|assign|unassign|restart|logs`. Node setting `workloads`
  (managed policies can force it off). Containment: macOS sandbox identity, a Linux cgroup (a node without a delegated
  cgroup is not offered workloads), a Windows Job Object.

**Delegated processes.** Behind the node setting `delegated_processes` (off by default, and a managed policy can force
it off), an owner protection rule can mark the owner's own programs `delegate = {actions = ["pause", "lower"]}`, so
protection pauses and lowers them for a protected process the way it does fleet work. Only matchers a module cannot
spoof count (a code-signing identity on macOS, a trusted exact path on Linux and Windows); they are never stopped, and
every action is journaled. On a system install the person's session helper acts on the person's processes.

**Co-tenancy you can measure.** Protection reacts faster and can prove that fleet work does not slow a protected
program down.

- **Event-driven owner sources.** Progress and phase sources (JSONL events, log lines, field phases, process triggers)
  are watched, not polled, and follow the newest of a program's rotating files. A rule marked `immediate = true` pauses
  fleet work within milliseconds of a phase starting, between the two-second ticks (invariant S25). An unreadable phase
  counts as on, never looser (`PROTECTION_SOURCE_UNREADABLE`).
- **Sources in a person's home now work on a system install.** `~/...` and `/Users/<name>/...` sources are read by
  that person's session helper, which sends counts and phase states, never file contents. With nobody logged in such a
  source is unreadable and the node says so (`PROTECTION_SOURCE_NEEDS_HELPER`).
- **The paired on/off harness** (`oarbank protection ab start <node> --rule <id> [--work cpu|gpu|all|<module>]`)
  measures what given fleet work costs the protected program in randomised ON and OFF blocks and decides at your margin
  (default 2 %): no slowdown shown, slowdown, or inconclusive, with the blocks still needed. Confounded blocks (a
  restart, sleep, a power change) are dropped and repeated; a guard aborts a run that harms. The run's page draws the
  blocks and states the result in words.
- **Co-tenancy certificates.** A run that shows no slowdown becomes a certificate for that node, rule and fleet
  configuration, valid 14 days and bound to the hardware, OS, agent version and the protected program's signature
  (`oarbank protection certificates`; the protection page's **Co-tenancy** card). `oarbank protection ab sweep` finds
  the highest GPU duty that passes.
- **GPU duty governor** under the new `gpu_jobs = "certified"`: cooperative GPU work (jobs and workloads that declare
  `cooperative_throttle`) runs beside a protected GPU program at a budget an AIMD loop sets on the program's own
  progress, never above the certificate, and each unit's measured GPU time is checked against its `gpu_duty`: a unit
  over its duty is paused, then stopped and not trusted for an hour (`GPU_DUTY_EXCEEDED`, `GPU_DUTY_UNVERIFIED`).
  `oarbank protection duty [<node>]` and the protection page's **GPU duty** card show the budget, its baseline and each
  unit's asked and measured duty. Without a valid certificate `certified` behaves as `when_no_gpu_protected`
  (`GPU_NOT_CERTIFIED`). Invariant S28 checks it from the journal.
- **A GPU-using `progress_rate` rule now holds GPU work back** like a `gpu_share` rule (D3d), except under
  `gpu_jobs = always`.

**Sites: nodes that share one internet line** (`oarbank sites`, the console's **Sites** page). While a protected process
at a site is in a phase its rule tags `uplink`, the agents' transfers (staging, uploads, checkpoints) and network-heavy
jobs and workloads (`resources.network = "heavy"`) pause on every node of the site within 5 s; outside such phases a
per-site budget limits transfers and network-heavy work at once. Sites are suggested from keyed network fingerprints,
never stored addresses. Explain names `SITE_UPLINK_BUSY` and `SITE_UPLINK_BUDGET`; invariant S27 checks the leases. A
node's `staging_mbps` cap is now enforced.

**Module SDK 1.7.0.** Inbound listeners in the manifest (`sandbox.net.inbound`, `services[].listeners`) with the
`publicecho` reference module; `[[workloads]]`, the workload protocol, `oarbank_sdk.workload.Supervisor` and
`examples/workload`; `oarbank_sdk.duty` to hold a GPU duty, conformance duty specs, and `examples/llmserve`, which runs
language-model batches on MLX or llama.cpp that hold their duty; network-heavy stages. Modules that use any of these
need `requires.core >= 2.10`.

**Also in this release.**

- New reason codes: listeners (`LISTENER_UNAVAILABLE`, `PORT_TAKEN`, `DOUBLE_NAT`, `CGNAT`, `NO_MAPPING_PROTOCOL`,
  `MAPPED_UNREACHABLE`, `FIREWALL_BLOCKED`), workloads (`WORKLOAD_*`), delegation (`DELEGATE_*`), co-tenancy
  (`AB_*`, `GPU_NOT_CERTIFIED`, `GPU_DUTY_*`, `PROTECTION_PHASE_ON|OFF`, `PROTECTION_SOURCE_UNREADABLE`,
  `PROTECTION_SOURCE_NEEDS_HELPER`), sites (`SITE_*`, `TRANSFER_PAUSED`, `TRANSFER_RESUMED`, `PREEMPT_SITE`) and
  `MEMORY_HARD_FLOOR_WORKLOAD`.
- The managed policy templates (the macOS profile keys, the Windows ADMX, Linux `policy.json`) gain `workloads`,
  `delegated_processes` and `inbound_listeners`.
- `oarbank verify` checks the new invariants S24 to S28 with the others.

### What changes when you upgrade

- **A node package install now makes the package's agent current**, on macOS and Linux as on Windows: the package is
  the unit an update moves, so a manual install and a fleet update can no longer disagree about the agent's version.
- **Installing 2.10 pins update trust on each machine** (`oarbank-launcher update-trust --from-agent` in the node
  package, `python -m oarbank.coordupdate trust --from-home` in the coordinator's): the owner keys the node or the
  coordinator already trusts become root's trust for later updates. A node that joins after its package was installed
  needs `sudo oarbank-launcher update-trust --from-agent` once.
- **The coordinator's database gains its new tables by itself** on the first start of 2.10 (from a 2.8 or 2.9 home);
  nothing is converted or removed.
- **Nodes need the 2.10 agent** for listeners, workloads, delegated processes, event-driven sources, harness runs,
  the GPU duty and site holds. Older agents keep running jobs as before: the console says "agent ... is older than this
  coordinator", a listener assignment is refused (`agent_unsupported`), a workload assigned to it does not start
  until it runs the 2.10 agent, and the Sites page shows such a node as "not reported (update its agent)".
- **A GPU trainer protected by its progress now holds fleet GPU work back.** Before, only `gpu_share` rules did, so a
  rule with `protect.metric = "progress_rate"` on a GPU-using program let fleet GPU work run beside it. Under the default
  `gpu_jobs = "when_no_gpu_protected"` that work now waits; to run it alongside, earn a certificate and set
  `gpu_jobs = "certified"`.
- **Sources in a person's home are read for real on a system install.** Before 2.10 such a source could never be read
  and held fleet work back for good; now it is read while the person is logged in and still holds fleet work back
  while nobody is.
- **`staging_mbps` is enforced.** A node cap that was set but had no effect now limits its transfers.
- **Modules built with SDK 1.7** that declare inbound listeners, workloads, duty specs or network-heavy stages need core
  2.10 (`requires.core >= 2.10`); an older coordinator refuses them.
- **The macOS node package edits the Application Firewall's list**: when the firewall is on, the agent is added as
  allowed, so the first inbound connection does not wait on a prompt.

### Upgrade steps

Upgrade the coordinator first, then the nodes. Running jobs continue; nodes reconnect by themselves. This is the last
release you install machine by machine: from 2.10 on, import the next release and start a rollout from the Updates
page (or `oarbank update start <version>`).

- **Coordinator:** install `oarbank-coordinator-2.10.3-<os>-<arch>` (macOS pkg, deb or rpm, Windows MSI) over the old
  one. From 2.8, the 2.9.0 steps below apply (the macOS and Linux coordinator moves to a system service once).
- **Nodes:** let the coordinator update the agents (`oarbank agent upload`, `sign`, `canary --node <node>`, `promote`),
  or install the 2.10.3 node package over the old one. Nothing needs to rejoin.
- **To use the new features:** approve the module versions that ask for them, then assign listeners (`oarbank listener
  set`, and `oarbank node sign` in signing mode) and workloads (`oarbank workload assign`); group nodes on one line into
  sites from the Sites page's suggestions; for GPU co-tenancy, give the protected program a `progress_rate` rule, run
  `oarbank protection ab sweep`, then set the node's `gpu_jobs = "certified"`.

### Known limitations

Built and tested against simulations and fakes; the owner verifies these on real systems before relying on them:

- **Fleet updates on real machines.** The update runner, the rollout and the rollback run end to end in CI with a
  tarball install on Linux, and the deb and rpm, MSI and pkg updates have CI jobs on GitHub's runners. Still to see on
  the owner's machines: a signed and notarized pkg through the runner with the team pin, a coordinator self-update on a
  copy of the live coordinator including a forced probation failure, and a Windows node's MSI update through the
  helper. After a coordinator self-update on Windows, a later manual MSI install does not move the `current` junction.

- **Port mapping on real routers.** Every test talks to fake PCP, NAT-PMP and UPnP gateways on loopback. Still to see
  on real networks: a single NAT with UPnP (map, renew, router reboot, network change, sleep, uninstall leaving nothing
  behind on the router's own page), NAT-PMP and PCP routers, a double NAT and a CGNAT line, a dial-back between two
  networks, and IPv6 pinholes ([docs/design/inbound-listeners.md](docs/design/inbound-listeners.md#what-remains-to-verify-on-real-routers)).
- **Firewalls.** The macOS Application Firewall was checked with an ad hoc–signed agent only: a Developer ID–signed
  agent with "allow downloaded signed software", and whether the allowance follows the agent across self-updates, are
  not yet measured; nor is the Windows Defender Firewall rule the helper adds.
- **Real GPU backends.** `examples/llmserve` conforms in CI with its CPU stand-in; MLX and llama.cpp with a real model
  are for the owner to run.
- **A real protected program.** The harness, certificates and the duty governor ran against synthetic protected
  processes and a simulated plant. The first certificate comes from a run against a real protected program in a window
  the owner frees for it ([docs/design/gpu-cotenancy.md](docs/design/gpu-cotenancy.md#running-the-first-measurement-against-a-real-protected-program)).
- **Linux and Windows** gateway fingerprints (sites), workload containment (cgroups, Job Objects) and delegation are
  compiled and unit-tested on the development Mac and first exercised on those systems in CI.
- Not in this release: container workloads, UDP listeners, a relay node for nodes that cannot be reached, stopping a
  delegated process, and multi-node (gang) jobs. On Windows delegated processes are matched by trusted path only, and
  only in the agent's own session. Releases, agent updates and container image pulls are not held by a site.

## 2.9.0 (shipped in 2.10.3)

Module SDK: **oarbank-sdk 1.6.0**. Read [What changes when you upgrade](#what-changes-when-you-upgrade) before you
install it: the macOS and Linux coordinator moves to a system service, settings move to a new model by themselves, and
a few old commands are gone.

### What's new

**One settings model for the whole fleet.** Every owner setting now lives in one place and resolves the same way on the
console, the CLI and the agent: a value for the fleet, a group of nodes or one node, the most specific one winning.

- **Groups and labels.** Make node groups by OS, architecture, label, host name, battery or RAM, or by listing members;
  give nodes labels; rank groups when a node is in several. The console's Groups page previews the members live.
- **Locks.** A fleet or group value can be locked so no narrower scope (and no campaign) overrides it.
- **Bulk changes and canaries.** Change many nodes at once, or try a value on one group first and **Promote to fleet**
  when it holds (`oarbank settings promote`).
- **Campaign overrides.** A campaign can override the settings its module marks as overridable, while it runs and only
  for its own jobs; safety settings can only be tightened.
- **Settings as code.** `oarbank settings export` and `oarbank settings import` (with `--dry-run`) round-trip a scope's
  settings as one reviewable file.
- **Reports.** `oarbank settings shadowed` lists values that change nothing; `oarbank settings drift` lists nodes not
  yet running their latest settings, and machines whose managed policy tightens a setting.
- **Managed settings (MDM).** A machine's management profile can set the `Settings` dictionary (macOS
  `dev.codonic.oarbank.agent`, the Windows ADMX template, Linux `/etc/oarbank/policy.json`). It can only make a
  setting stricter, never looser, and the console shows which machines it binds on.
- **Secrets and protection on the same chain.** Protection's mode (lockable) and rules (combined across every scope)
  are settings like the others. The ntfy token is a write-only secret.
- **Explained everywhere.** Every value shows where it comes from, its default with the reason, and **Reset**.
  `oarbank settings get | set | reset | explain | overrides | schema` cover all of it from the terminal.

**Host tools by version.** A module asks for a tool by name and version (`{ id = "jdk", version = ">=17" }`) and each
node detects what it has: a JDK from its `release` file without running it, other tools through a version command in
the sandbox. Admins define more tools and search paths, pin a path per node or per module, and **Re-detect** after
installing one. A job that needs a tool a node lacks waits with `TOOL_NOT_FOUND`, `TOOL_VERSION_UNMET` or
`TOOL_REFUSED` and the exact install command for that OS. `oarbank tools` shows the fleet's matrix.

**Module settings.** Modules declare their own settings with a type, default, limits, help text and scope (fleet or per
node). They appear on the module's Settings tab and in each node's Settings, are validated on every write, and a module
can mark one required: its work waits with `SETTINGS_NOT_SET` until you set it.

**The coordinator runs as a system service on macOS and Linux.** It starts at boot, with nobody logged in, as its own
account (`_oarbankd` on macOS, `oarbankd` on Linux), with its home in `/Library/Application Support/Oarbank/coordinator`
or `/var/lib/oarbank/coordinator`. People in the owners' group (`_oarbankadmin`, `oarbank-admin`) use the `oarbank` CLI
without a token. Owner signing keys stay with the person. A coordinator move installs its standby the same way.

**Menu bar and tray.** Oarbank Node and Oarbank Coordinator have their own icons, one item per Mac, and no Quit that
sounds like stopping the service. System Settings, Login Items, Allow in the Background lists the background jobs
under the app they belong to. The managed policy `ShowStatusIcon` hides or pins the icon on every account.

**Nodes stop their jobs cleanly.** When the agent is stopped or restarted (an upgrade, a reboot, `launchctl`,
`systemctl`, the Windows service manager) it asks every job to stop as a release does (checkpointing first), releases
each attempt as `AGENT_STOPPED` (requeued, charged to no one), and only then exits. The service definitions give it
60 seconds. An agent that is killed leaves no job processes behind: a watchdog and the next agent end them.

**Protection.**

- A pause rule now keeps its work off the node while it is active (`paused` and `paused_by` in the node's capacity,
  `PROTECTION_ACTIVE` in Explain), so a released job is not granted straight back.
- A process whose path or arguments cannot be read matches a rule only from its second sighting, and a process that
  execs is identified by its new program.

**Getting a module running.** Each module gets a readiness checklist ("Getting this module running": release,
signature, host tools per OS, nodes per stage and why the others can't, certification, first operations). Releases
waiting for the owner's signature show a banner, an alert and the exact `oarbank release sign … --promote` command;
the release list shows platform, status and contents.

**Stages that need no certification.** A bootstrap stage, or a stage that compares nothing and needs no capability or
pool, now runs before the module is certified on a node. A failed doctor check named after a capability withdraws only
that capability, so one missing dependency no longer blocks every stage. Explain names each reason with its nodes by
platform, and doctor failures keep their detail.

**Containers on macOS.** Mac nodes report their container runtime (absent, starting, ready, missing with the fix,
failed), start their own Colima VM (Apple Virtualization with Rosetta for amd64 images, sized from capacity) as soon as
a release needs containers, and offer container work only while it is ready. Container GPU APIs are reported only when
the runtime and krunkit are both there.

**Also in this release.**

- macOS: Oarbank Node asks for administrator rights as itself, through a small root helper, instead of a script prompt.
- macOS: module code can load third-party native wheels (numpy, pysam) under the Developer ID signature.
- Windows: container support installs after the MSI finishes, through a one-time SYSTEM task, so a WSL update can no
  longer break the install.
- The coordinator's `oarbank` CLI is on the PATH on macOS, Linux and Windows.
- The piped one-line installer never prompts for a join code.
- Honest capacity: "GB free for jobs" counts what the machine's own apps use, cores are physical cores, and the
  Windows memory guard reads the paging files.
- The console shows progress for every wait, lays out on any width, and versions its scripts so a browser never runs
  an old one after an upgrade.
- `oarbank-agent policy` shows a managed join code as `(set)`.
- New reason codes: `AGENT_STOPPED`, `CAMPAIGN_SETTING_HOLDS`, `NO_RELEASE`, `RELEASE_UNSIGNED`, `SETTINGS_NOT_SET`,
  `TOOL_NOT_FOUND`, `TOOL_REFUSED`, `TOOL_VERSION_UNMET` (`TOOL_UNAVAILABLE` is gone).

### What changes when you upgrade

- **The macOS and Linux coordinator moves to a system service, once.** On macOS, double-clicking the 2.9.0 pkg while
  you are logged in exports the coordinator's keys from your Keychain, copies its home (an APFS clone), starts the
  daemons, checks that they serve the same fleet and removes the old LaunchAgents. If the package cannot reach your
  Keychain (nobody logged in, ssh, MDM), the coordinator keeps running as before and Oarbank Coordinator offers **Move
  the coordinator to a system service…** (or run `oarbank coordinator migrate`). On Linux the package moves it at once.
  Every step is recorded in `coordinator-migration.json`; any failure removes the system services and restarts the old
  coordinator on its untouched home. The old home stays, renamed `coordinator.migrated-<time>`, until you delete it.
- **Settings move by themselves.** The first 2.9 coordinator converts the old per-node policies, caps, module settings
  and protection sections into the new store, keeping only real choices (values that differ from what a node would
  inherit). Anything it cannot keep is named in the `settings_migrated` event.
- **Removed, with their replacements:**
  - `oarbank node policy` and `oarbank node limits`: use `oarbank settings get | set | reset | explain`.
  - The operations `settings.update` (use `settings.apply`), `modules.set_pipeline` (the setting `[module] pipeline`),
    `protection.rules.canary` and `protection.rules.restore` (a canary is a group value, then **Promote to fleet**).
  - The tool registry (`settings.tools.update`) and its `trust` setting: tools are fleet definitions with versions.
    Old registry entries become definitions automatically.
- **Modules that asked for a registry id** such as `java17` cannot be converted: their jobs wait with `TOOL_NOT_FOUND`
  and the readiness checklist says they need a new module version that asks for `{ id = "jdk", version = ">=17" }`.
  Approve the new version once.
- **Modules built with SDK 1.6** that use a tool version or architecture, or node, required or campaign settings, need
  core 2.9 (`requires.core >= 2.9`); an older coordinator refuses them.
- **Node packages render the agent's service again.** Upgrading a node by package (pkg, deb or rpm) rewrites its
  launchd job or systemd unit with the new settings (the 60 s stop time) and restarts it; a Windows MSI upgrade
  recreates the service. Nodes still update their agent through the coordinator as before.

### Upgrade steps

Upgrade the coordinator first, then the nodes. Running jobs continue; nodes reconnect by themselves.

- **macOS coordinator:** log in as the person who runs it and double-click `oarbank-coordinator-2.9.0-macos-arm64.pkg`.
  When it finishes, Oarbank Coordinator's status should read *system*. If it offers **Move the coordinator to a system
  service…**, click it (macOS asks for an administrator once). Check with `oarbank coordinator status`.
- **Linux coordinator:** `sudo apt install ./oarbank-coordinator-2.9.0-linux-<arch>.deb` (or `sudo dnf install` the
  rpm). The package migrates the per-user coordinator; log out and back in so your account's new `oarbank-admin`
  membership applies to the CLI.
- **Windows coordinator:** run `oarbank-coordinator-2.9.0-windows-<arch>.msi`. It stays a Windows service, as before.
- **Nodes:** let the coordinator update the agents (`oarbank agent upload`, `sign`, `canary --node <node>`, `promote`),
  or install the 2.9.0 node package over the old one (macOS pkg, `apt`/`dnf`, MSI), which also renders the service
  definition again. Nothing needs to rejoin.
- **Modules:** open each module's readiness checklist. Publish a new version of any module that asked for a tool
  registry id, and set any settings a module marks required.

### Known limitations

Not yet verified on real systems (see [docs/design/coordinator-system-service.md](docs/design/coordinator-system-service.md)
and [docs/design/macos-containers.md](docs/design/macos-containers.md)):

- The system-service coordinator under Developer ID signing (Allow in the Background lists unsigned builds as "Unknown
  Developer"), FileVault's unlock path, the administrator prompt from the setup wizard and the app, group membership
  for a wizard that is already running, Linux's pkexec prompt, the deb and rpm as built by nFPM, and Intel Macs.
- Containers on macOS under the system account, end to end: the Colima VM starting from the LaunchDaemon, amd64 images
  through Rosetta in that VM, the VM surviving an agent restart, and krunkit's GPU profile. If the VM cannot start
  there, the documented fallback is a VM in a logged-in person's session.
- Oarbank never installs a missing host tool itself; it shows the install command and a **Re-detect**.
- On Windows the agent gets its 60 s on a service stop or restart, but a system shutdown gives services only the time
  Windows allows.

## 2.8.0 (2026-10-10)

Install, then join: node packages ask nothing; paste the join code into Oarbank Node or run
`sudo oarbank-node join`, and the console's **Add machine…** shows what to run on each system. See the
[release page](https://github.com/roeehrl/oarbank/releases/tag/v2.8.0).
