# Host-session pools from the coordinator (2.13)

Status: **2.13**, built: the coordinator (operations, statement fields, states, explain, CLI, console), the agent's
request and the node's root side ("The node side, as built" below). Extends [host-sessions.md](host-sessions.md) (D64–D69). Decision **D72**
below.

## The problem

Every part of a host session is driven from the coordinator except the accounts themselves. An owner assigns a
module to a node's pool, turns sessions off fleet-wide, sees each pool's slots, quarantined slots and proved network
modes on the node page, and reads every refusal in explain. Making, resizing and removing a pool, and getting a slot
out of quarantine, happen only on the Mac, as root: `sudo oarbank-node host-session-pool create|remove`. With seven
Macs that is seven SSH sessions with sudo, or an MDM script per change, and nothing in the console says which pool a
node should have, only which it has.

D64 put pool creation on the node on purpose: a compromised coordinator must not be able to create local accounts.
This design keeps that guarantee and moves the decision to one place.

## What exists today

| | From the coordinator | Only on the node (root) |
|---|---|---|
| Assign or unassign a module to a pool | `oarbank host-session assign/unassign`, owner-signed statement | |
| Kill switch | the `host_sessions` setting (fleet, group, node) and the managed policy | |
| See pools, slots, quarantine, network | `oarbank host-session list`, node page, explain | `oarbank-node host-session-pool list`, doctor |
| Create, resize, remove a pool | | `sudo oarbank-node host-session-pool create/remove` |
| Release a quarantined slot | | none: only the helper's own retry every 5 minutes |

## Decision

**D72, pools are declared in the owner-signed node statement and applied by root.**

- The node statement (`oarbank.node/v1`, `statements.py`) gains a signed field `host_session_pools`:
  `{"<pool>": {"slots": N, "modules": [..] | null, "home_max_gb": G | null[, "adopt": true]}}` (`adopt`: the pool an
  administrator made on the node is taken over, see "The coordinator"), plus `host_session_release`:
  `{"<pool>": seq}` (a request to clean every quarantined slot of the pool once, identified by a rising number so a
  replayed statement cannot repeat it). A statement without these fields stands for "pools are managed on the node",
  so today's pools keep working and nothing is removed by an upgrade.
- **Root applies it, not the agent.** The agent (`_oarbank`) only copies the signed statement and its signature to
  a root-watched path, `/Library/Application Support/Oarbank/agent/host-sessions/request.json`. A new launchd
  `WatchPaths` job, `dev.codonic.oarbank.agent.pools` (`oarbank-launcher host-session-reconcile --once`, root,
  installed with every system agent), reads it and:
  1. verifies the signature against the **owner keys pinned in the update runner's root-owned trust**
     (`/Library/Application Support/Oarbank/update/trust.json`, D57), never against anything the agent or the
     coordinator supplies, and refuses a seq below the last one it applied (its own root-owned journal; the same seq
     again changes nothing, "The node side, as built");
  2. checks the node id in the statement against the node id root pinned in that journal at the first statement it
     applied (the agent's `agent.json` is trusted only until then);
  3. reconciles the registry to the declared pools with the existing `create` / `remove` code (`pool.rs`):
     missing pools are made, a pool with more slots declared gains accounts `obhs-<pool>-<n+1>…`, a pool with fewer
     drains and deletes its highest-numbered slots (leased ones are killed and cleaned first, as `remove` does
     today), undeclared pools that this job created are removed; pools an administrator made by hand
     (`origin: "local"` in the registry) are never touched unless the owner adopts one explicitly;
  4. applies `host_session_release` by asking the helper to clean the pool's quarantined slots now;
  5. writes the outcome (applied seq, per pool `ok` or the error) to a world-readable `result.json` the agent
     reports in its facts.
- **Signing mode is required.** In a fleet without owner signing there is no key root can check, so the job
  refuses declarations (`HOST_SESSION_POOLS_UNSIGNED`) and pools stay node-managed. The managed policy can also
  forbid declared pools on a Mac (`host_session_pools = "local"`, tighten-only), for an administrator who wants the
  accounts decided only on the machine.
- **Bounds root enforces whatever the statement says:** at most 8 slots per pool and 4 pools per node, account
  names only `obhs-<pool>-<n>` with uids from the existing 600-up range, `home_max_gb` above 0, at most 4096 and at
  most the volume's free space, module names of at most 64 characters, pool names by `valid_pool_name`. The job never changes an account it did not create (registry origin), never
  gives one a password, Secure Token or shell, and never touches any other account.

What a compromised party can do afterwards:

| Who | Can | Cannot |
|---|---|---|
| Coordinator without the owner key | Propose a pool change, which waits unsigned | Create, resize or remove an account |
| Agent (`_oarbank`) | Copy or withhold the signed request | Forge or replay a statement, or switch the node id to replay another node's; make root follow a link or touch a path in its home; reach accounts outside the pools |
| Someone with the owner key | Declare up to 4×8 hidden, passwordless, shell-less accounts per node | Escalate those accounts; touch other accounts |

The owner key already lets its holder install signed agent builds that run as root, so declaring bounded accounts
adds no power that key did not have.

## The node side, as built

- **Job.** `oarbank-launcher host-session-reconcile --once [--agent-home P] [--state P] [--update-state P] [--dry-run]`
  (`host_session/reconcile.rs`), LaunchDaemon `dev.codonic.oarbank.agent.pools` (root, `RunAtLoad`, `WatchPaths` on
  the request, `StartInterval` 300, log `host-sessions/reconcile.log`), installed, loaded and removed with every system
  agent package like the update runner's job. `--state` is the host-sessions directory (registry, journal, result),
  `--update-state` the update runner's (its `trust.json`). macOS only: elsewhere the command says it is not built for
  the platform (exit 2). Exit 0 applied or nothing to apply, 1 refused or a pool failed, 77 without root (except
  `--dry-run`).
- **No root writes in the agent's home.** The agent's account owns its home and could replace any path in it with a
  link, so root (the job, the postinstall, `service install`) never creates, chowns or chmods anything there. The agent
  makes `<agent home>/host-sessions/` itself on its first write. (`oarbank-node join` at system scope hands the home
  and the status directory to the account, and root's update runner writes the agent's versions and spool files there,
  but never by path: no link is followed, files are created new, and a file of someone else's with other hard links is
  never handed over; launcher `rootfs.rs`.) launchd may not watch a file whose directory does not
  exist yet, so the job also runs every 5 minutes (`StartInterval`) and at load; a run with nothing new costs a few
  reads.
- **Request.** `<agent home>/host-sessions/request.json`, `{"format": 1, "statement": "<signed text>", "signature":
  "<base64>"}`. Root reads it, and `agent.json`, without following a link in the home (the directory and the file
  opened `O_NOFOLLOW`), without blocking (`O_NONBLOCK`: a FIFO is refused, never waited on), only as a regular file
  with one link (no other file hard-linked in) and at most 256 KiB; anything else is `HOST_SESSION_POOLS_BAD_REQUEST`.
  The agent makes the directory itself (0700); root makes nothing there. The file is 0600, written through a
  rename only when its content changes.
- **Checks, in order**, each a whole-statement refusal in `result.json`'s `error` as `"CODE: message"`, nothing changed:
  the request's shape (`HOST_SESSION_POOLS_BAD_REQUEST`); the managed policy (`HOST_SESSION_POOLS_FORBIDDEN`: the
  key `host_session_pools = "local"` at the top of the `dev.codonic.oarbank.agent` domain or in its `Settings`); root's
  trust (`HOST_SESSION_POOLS_UNSIGNED`: none, `unsigned`, no keys, no fleet id, the file or the `update/` directory
  not root's alone or writable by group or others, the file a link, or no signature yet); the signature by any pinned
  owner key (`HOST_SESSION_POOLS_BAD_SIGNATURE`). Until the signature verified the result carries nothing of the
  statement (its `seq` is null) but its fleet id, and only when it is a plain id (letters, digits and `._:-`, at most
  128) that differs from the trust's: the refusal then says the trust is pinned to another fleet, names both and gives
  the repair (`sudo oarbank-node leave` and join again, or `update-trust --keys ... --fleet <new fleet>`); so it does
  when the statement names the trust's fleet but the agent's `agent.json` names another. Then `type` (`BAD_REQUEST`);
  the fleet against the trust's `fleet_id`, which a trust must carry for declared pools (`HOST_SESSION_POOLS_WRONG_FLEET`,
  both fleets and the repair named); the node id (`HOST_SESSION_POOLS_WRONG_NODE`, below);
  the seq (`HOST_SESSION_POOLS_REPLAY`); more than 4 pools or a `host_session_pools` that is not an object
  (`HOST_SESSION_POOLS_BOUNDS`).
- **Node id pin.** The first statement root applies pins its node id in root's journal; until then the statement's
  node id must equal `node_id` in the agent's `agent.json` (also `WRONG_NODE` when the node has not joined). Once
  pinned, `agent.json` is not consulted: a statement for any other node id is `HOST_SESSION_POOLS_WRONG_NODE`, so a
  compromised agent cannot switch ids to replay another node's old statement. Only root clears the pin:
  `oarbank-node leave` run as root (which also clears root's update trust, so the next join pins the new fleet's owner
  keys: [fleet updates](fleet-updates.md), "Trust"), and `sudo oarbank-node host-session-pool repin` for an administrator after a
  legitimate re-join under a new node id. Clearing it keeps the old id's last seq among the journal's `retired` ids,
  so a statement of that id at or below it is `REPLAY` even before the next pin.
- **Seq rule.** One machine-wide high-water seq for the pinned node: a seq below it is `REPLAY`; the same seq again is
  a no-op that repeats the last result, unless a pool failed in that run. A failed seq runs again only when the request
  changed (another signature or text) or once a delay recorded in the journal is over: 5 minutes after the first
  failure, doubling with each further one, at most 6 hours. A higher seq always runs.
- **Journal.** `host-sessions/declared.json` (0600 root, format 2): the pinned `node_id`, its `seq`, the last release
  number per pool, that run's result, the failed seq's backoff (`retry`: failures, next time, the request's sha256) and
  the `retired` ids with their last seq.
- **Reconcile.** Removals and shrinks first, then adoptions and updates, then creates and grows. Grow names the next
  numbers after the pool's highest; shrink deletes the highest-numbered slots. The registry is saved after every
  account change.
- **Idempotent accounts.** Every slot is recorded in the registry's `pending` list (`{pool, op: create|delete, slot}`)
  before its account changes; the helper never serves a pending slot. A creation refuses a name whose account or group
  already exists (a pre-existing account is never adopted or deleted); one that fails halfway deletes what it made
  again. A deletion takes the slot out of its pool first and skips what is already gone (user record, group, home), and
  leaves alone an account or group of another id than the slot's. Each run starts by finishing what is pending
  (creations rolled back, deletions completed), so a crash or a failure never wedges a pool; a record that still fails
  stays and is reported (`HOST_SESSION_POOL_FAILED` in `error`).
- **Retired ids.** A slot's uid and gid are recorded in the registry's `retired` list (sorted, absent while empty) when
  the slot is deleted: with its pending `delete` record, before its account changes (shrink, remove, and a manual
  `host-session-pool remove`), and when a creation is rolled back, at once or by the next run (something may have run
  as the id). No new slot of any pool is given a retired id, nor one the registry or the directory service still
  names; ids run from 600 to 59999, ample for every slot a node will ever make. So no later account owns a file an old
  one left outside its home (`/private/tmp`, `/Users/Shared`, ...).
- **Slot homes.** A home is deleted only when the slot's name is `obhs-<pool>-<n>` of its pool, its home is exactly
  `/Users/<slot>` (test mode: `D/homes/<slot>`) and it is a real directory, not a link; otherwise the deletion fails.
- **Helper guarantees.** The helper is stopped only before a slot is deleted (every lease on the node ends: the agent's
  attempts get `host_session_unavailable` and are requeued), and (re)started once at the end of a run that stopped it
  or changed the registry (its job removed with the last pool). A step that fails before changing anything (a taken
  account name) leaves it serving, and the backoff keeps a failing seq from restarting it every poll. At the end of
  every run, while the registry has pools and the helper's job is not loaded (a crash between a stop and a start, an
  earlier failed start), it is started. A start that fails is the run's error, `HOST_SESSION_POOL_FAILED: helper did not
  start: ...` (after any refusal), and is tried again by the next run.
- **Adoption** is explicit: a declared pool entry adopts a `local` pool of its name only when it carries `"adopt":
  true` (set by the coordinator's `pool_adopt` and kept in the entry) and its `slots` equals that pool's current number
  of slots (origin becomes `declared`, `modules` and `home_max_gb` take the declared values, no account changes).
  Without the flag a name clash with a `local` pool is `HOST_SESSION_POOL_LOCAL`, whatever its size; with it and another
  size, too. `adopt` on a pool that is already `declared` is accepted and ignored.
- **Per-pool errors** (`pools.<name>.error`, the pool left as it is, not removed): `HOST_SESSION_POOL_INVALID` (bad
  name, `slots` not a whole number 1-8, `modules` not a list of module names of at most 64 characters or null,
  `home_max_gb` not above 0 or above 4096, `adopt` not a boolean, or a new or changed `home_max_gb` above the GB free on
  the homes' volume), `HOST_SESSION_POOL_LOCAL`, `HOST_SESSION_POOL_FAILED` (an account command failed, or a release
  the helper did not take). `pools` lists every declared pool, every declared pool this run removed and every pool whose
  release failed, with its actual `slots`.
- **Release.** `host_session_release: {"<pool>": n}`: for each n above the journal's for that pool, root asks the
  helper (`{"op": "retry_quarantine", pool}`, root only) to clean the pool's quarantined slots now. Any pool, `local`
  included: it only cleans again sooner than the 5-minute retry. A helper that does not answer has none to release, and
  a helper this run (re)started cleans every slot at its start: both count as done. A release the helper refused or
  failed is not recorded (the next run asks again) and fails its pool in the result.
- **Result.** `host-sessions/result.json` (0644, the directory 0711), written atomically on every run; with no request
  it repeats the journal's last result, else `{"seq": null, "error": null, "pools": {}}`.
- **On the node.** `oarbank-node host-session-pool list` shows each pool's `origin`, unfinished slots and the last
  result; its `--json` adds `declared` (the result). The helper's `status` carries `origin` per pool. A manual `remove`
  of a declared pool is refused, naming `oarbank host-session pool remove <node> <pool>`, unless `--force` (the next
  statement makes it again while it is declared). Manual `create` and `remove` of `local` pools are unchanged.
  `sudo oarbank-node host-session-pool repin` clears the node id pin.
- **Test mode.** With `OARBANK_HOST_SESSION_TEST_DIR=D` (refused to root) the registry, journal and result are in D,
  the agent home D/agent, the trust D/update/trust.json (which must be the test account's and not writable by others),
  the policy D/policy.json; a slot is the test's own account with its home under D/homes, and the test runs its own
  helper.
- **Known limits, accepted for 2.13.** Root learns the owner keys it trusts from the agent's `agent.json` at install or
  join (D57, trust on first use), so on a Mac whose update trust is not pinned yet, a compromised agent account could
  have root pin a key of its own and then sign declarations itself. A Mac whose trust is pinned is not affected. This
  is the update design's rule and applies to agent updates the same way; 2.13 does not tighten it.

## The coordinator

- **Storage.** `hostsessions.py` keeps the owner's declarations per node (state `host_session_pools`: `{node_id: {pool:
  {slots, modules, home_max_gb[, adopt]}}}`) and the release counters (`host_session_release`: `{node_id: {pool: n}}`, kept
  after a pool goes so a re-made pool never reuses a number). `statements.content` puts `host_session_pools` in the
  node statement once the node has any declaration (`{}` after the last pool is removed: the node removes the pools it
  made) and `host_session_release` once a release was asked; both are optional signed fields (`SIGNED_FIELDS`).
- **Bounds**, as root checks them (`check_pool_entry`; every refusal names the offending value): pool names
  `^[a-z][a-z0-9-]{0,31}$`, `slots` a whole number 1–8, module names `[A-Za-z0-9][A-Za-z0-9._+-]*` of at most 64
  characters, `home_max_gb` above 0 and at most 4096; at most 4 declared pools a node.
- **Operations** (registry `contracts/operations.py`, handlers `ops.py`; each rebuilds the statement with a rising seq,
  which the owner signs with `oarbank node sign <node>` / `nodes.sign_statement`; the result's `pending_signature`
  lists the nodes whose statement waits):
  - `hostsessions.pool_set` (T2): target a node or a group (every member; statements stay per node), params `pool`,
    `slots`, `modules` (list or null: any assigned module), `home_max_gb` (number or null: the node's default). A
    name the node reports as a pool made there (`origin: "local"`) is always refused (`pool_is_local`, naming `oarbank
    host-session pool adopt`): a declaration never takes over an administrator's accounts silently. A pool adopted
    before keeps its `adopt` flag when resized or changed.
  - `hostsessions.pool_remove` (T2): node or group, param `pool`; refused (`unknown_pool`) where nothing declares it.
    On a group it removes the pool from the members that declare it (the result's `not_declared` names the others).
    The preview names leased slots (their jobs are killed and requeued) and adopted pools (the accounts an
    administrator made are deleted too).
  - `hostsessions.pool_adopt` (T2): node, param `pool`; a pool the node reports with `origin: "local"` becomes declared
    with its current slots, modules and home limit and `"adopt": true` in its entry. The flag stays in the entry for
    the life of the declaration: root adopts a local pool only with it and an equal slot count, and ignores it on a
    pool it already manages. Refused: `pool_not_local` (the node reports it declared, or it is adopted already and
    waits for the signature), `unknown_pool` (the node reports none), and the bound the node's pool breaks (`bad_slots`,
    `bad_modules`, `bad_home_max_gb`, `bad_pool_name`, naming the node's value: change it on the node first).
  - `hostsessions.release_quarantine` (T1): node, param `pool` (reported or declared); bumps that pool's number.
  - Every one refuses `HOST_SESSION_POOLS_UNSIGNED` in a fleet without owner signing and
    `HOST_SESSION_POOLS_FORBIDDEN` on a node that keeps pools local.
  - **Group targets** change every member or none: each member is checked before anything is declared, and a refusal
    names every member that refused and why (`nothing declared on any member: 1 of 3 refused: mini2: ...`).
- **Signing.** `oarbank node sign <node>` checks the statement on the owner's machine (type, node id, fleet, a seq
  above the last one signed there, no unknown field), prints what it grants and what changed since the statement last
  signed for the node, with pools and releases spelled out, and its sha256, and keeps a local record beside the key
  (docs/release-signing.md, "Signing node statements"). A change to `host_session_pools` or `host_session_release` is
  never signed by `--yes` alone: a terminal answers, or `--expect-sha256 <hex>`; `--show` signs nothing. A pool is
  `applied` only once `statements.sign` verified the owner's signature on the statement that declares it and the
  node's root job reported that seq.
- **Setting** `host_session_pools` (Network section, advanced): `declared` (default) or `local`, wire `policy`, managed
  and tighten-only towards `local`, so a machine's managed policy (MDM profile, ADMX) can keep its pools local.
- **States.** The agent reports `host_session.pools[].origin` (`local` | `declared`; missing: local) and, once the root
  job ran, `host_session.declared = {seq, applied_at, error, pools: {<pool>: {ok, error, slots}}}`; when it withholds
  the request (the effective `host_session_pools` setting is `local`, the owner's or a machine's managed policy
  tightening it; or the fleet does not sign) it sets `error` to `HOST_SESSION_POOLS_FORBIDDEN: …` or `HOST_SESSION_POOLS_UNSIGNED: …` and `seq` to
  null. `hostsessions.pool_rows` gives each pool `{name, origin, declared, actual, state, error}`, `state` one of
  `local` (made on the node, not declared), `pending signature` (the statement that declares it is unsigned),
  `applying` (signed, `declared.seq` below its seq), `applied`, `failed` (the pool's or the statement's error, or
  `HOST_SESSION_POOLS_UNSIGNED: …`), `forbidden` (the setting is `local` or the agent withheld it for that).
- **API.** The operations through `POST /api/v1/ops/<op>` (console: `POST /do/<op>`). `GET /api/v1/host-sessions[?node=]`
  returns `{signing, nodes: [{node_id, hostname, enabled, report, summary, managed: "node"|"coordinator",
  pools_forbidden, releases, pools: [pool rows], assignments}]}`; the console's node card reads the same
  `hostsessions.node_doc`.
- **CLI.** `oarbank host-session pool set <node|group> <pool> --slots N [--modules m1,m2] [--home-max-gb G]`,
  `pool remove <node|group> <pool>`, `pool adopt <node> <pool>`, `pool release <node> <pool>`, `pool list [<node>]`
  (`declared 2, actual 1` and the state per pool, `declared 2 (adopt)` for an adopted one; `--json` for the
  document). `--reason`, `--yes`, `--json` as elsewhere; T2 previews and asks. Then `oarbank node sign <node>
  [--show] [--yes] [--expect-sha256 <hex>]`.
- **Explain.** When a job needs `host_session:<pool>` on a node that lacks the pool and the owner declared it, placement
  says why instead of `HOST_SESSION_POOL_MISSING`: `HOST_SESSION_POOL_APPLYING` (pending signature or applying),
  `HOST_SESSION_POOL_FAILED` (with the error), `HOST_SESSION_POOLS_FORBIDDEN` or `HOST_SESSION_POOLS_UNSIGNED`.
- Console: the node page's Host sessions card gets Add pool, Resize, Remove, Adopt and Release quarantine, and shows
  each pool's state and error.

## Other platforms

Host sessions are macOS-only today (host-sessions.md, "Platforms"). The statement fields are platform-neutral; a
Linux or Windows reconciler comes with host sessions on those platforms.

## Verification

- Unit (Rust, no root, built): signature, foreign key and tampering, no trust, unsigned, no fleet id, a trust or its
  directory writable by others or a link; node, fleet and type; replayed and lower seqs, the same seq; the node id pin,
  a switched `agent.json` refused, unpin and switching back; no unverified seq in the result; a linked request, request
  directory or `agent.json`, a FIFO, a hard link and an oversized request refused; the managed policy; the plan
  (create, grow, shrink, update, remove, adopt only with the flag at the exact size, leave `local` pools alone); bounds;
  a failed pool rolled back, reported and tried again after a growing delay or a changed request; pending slots
  finished by the next run, a failed rollback kept, an existing account never taken over; a slot home only at its own
  path, never through a link; missing account records skipped; the helper started at the end of a run while pools
  exist, a failed start reported; a release the helper did not take not recorded; `--dry-run` changes nothing;
  releases once per rising number; the helper's `retry_quarantine`; the command in test mode (result 0644, journal
  0600).
- Only as root on a real Mac: `dscl` creation and deletion (partial records, a group left without its user), `launchctl
  print/bootstrap` of the helper, launchd's `WatchPaths` on a request whose directory appears later.
- End to end without root (`tests/rust/test_agent_host_session_pools.py`): a coordinator in signing mode, the agent,
  and the helper and `host-session-reconcile --once` in test mode on one directory (agent home D/agent, trust
  D/update/trust.json, policy D/policy.json; the test runs the reconciler where launchd's WatchPaths would and restarts
  the helper after it). It declares a pool, signs, and follows the state from `pending signature` through `applying` to
  `applied`; resizes; releases a slot quarantined by an unusable home; refuses a tampered and a replayed request, an
  unsigned trust and a managed policy of `local`; adopts a pool made on the node; removes the declared pool; and sees
  the agent withhold the request once the coordinator's setting is `local`. The account commands, launchd and the
  root-only check of the trust file's owner are not covered there (the owner check on a real Mac below).
- The coordinator's operations, statements and CLI in the Python suite; the console card renders the real node document
  (`tests/test_console_host_pools.py`).
- Owner check on a real Mac: declare a pool of 1 slot, sign, see it appear in `oarbank-node host-session-pool list`
  with `origin: declared`; resize to 2; quarantine a slot by hand (break its home's permissions), release it from the
  coordinator; remove the pool; check `dscl . -list /Users` has no `obhs-` accounts left.

## Rollout

1. 2.13 agents and coordinator; nothing changes until an owner declares a pool.
2. Existing pools stay `local`. Adopting one (`pool adopt <node> <pool>`, T2, signed) declares it with its current
   size and `adopt: true`, so the coordinator manages it from then on; declaring a pool of that name with `pool set`
   is refused.

## Out of scope

- Xcode installation and its first-run steps on a node: still the owner's, once per Mac (or a separate MDM-delivered
  package).
- GUI-capable slots (auto-login): still set by hand on the Mac (host-sessions.md, "Headless").
