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
     coordinator supplies, and refuses a seq at or below the last one it applied (its own root-owned journal);
  2. checks the node id in the statement against the node's own identity;
  3. reconciles the registry to the declared pools with the existing `create` / `remove` code (`pool.rs`):
     missing pools are made, a pool with more slots declared gains accounts `obhs-<pool>-<n+1>…`, a pool with fewer
     drains and deletes its highest-numbered slots (leased ones are killed and cleaned first, as `remove` does
     today), undeclared pools that this job created are removed; pools an administrator made by hand
     (`origin: "local"` in the registry) are never touched;
  4. applies `host_session_release` by asking the helper to clean the pool's quarantined slots now;
  5. writes the outcome (applied seq, per pool `ok` or the error) to a world-readable `result.json` the agent
     reports in its facts.
- **Signing mode is required.** In a fleet without owner signing there is no key root can check, so the job
  refuses declarations (`HOST_SESSION_POOLS_UNSIGNED`) and pools stay node-managed. The managed policy can also
  forbid declared pools on a Mac (`host_session_pools = "local"`, tighten-only), for an administrator who wants the
  accounts decided only on the machine.
- **Bounds root enforces whatever the statement says:** at most 8 slots per pool and 4 pools per node, account
  names only `obhs-<pool>-<n>` with uids from the existing 600-up range, `home_max_gb` at most the volume's free
  space, pool names by `valid_pool_name`. The job never changes an account it did not create (registry origin), never
  gives one a password, Secure Token or shell, and never touches any other account.

What a compromised party can do afterwards:

| Who | Can | Cannot |
|---|---|---|
| Coordinator without the owner key | Propose a pool change, which waits unsigned | Create, resize or remove an account |
| Agent (`_oarbank`) | Copy or withhold the signed request | Forge or replay a statement; reach accounts outside the pools |
| Someone with the owner key | Declare up to 4×8 hidden, passwordless, shell-less accounts per node | Escalate those accounts; touch other accounts |

The owner key already lets its holder install signed agent builds that run as root, so declaring bounded accounts
adds no power that key did not have.

## The node side, as built

- **Job.** `oarbank-launcher host-session-reconcile --once [--agent-home P] [--state P] [--update-state P] [--dry-run]`
  (`host_session/reconcile.rs`), LaunchDaemon `dev.codonic.oarbank.agent.pools` (root, `RunAtLoad`, `WatchPaths` on
  the request, log `host-sessions/reconcile.log`), installed, loaded and removed with every system agent package like
  the update runner's job. `--state` is the host-sessions directory (registry, journal, result), `--update-state` the
  update runner's (its `trust.json`). macOS only: elsewhere the command says it is not built for the platform (exit 2).
  Exit 0 applied or nothing to apply, 1 refused or a pool failed, 77 without root (except `--dry-run`).
- **Request.** `<agent home>/host-sessions/request.json`, `{"format": 1, "statement": "<signed text>", "signature":
  "<base64>"}`. The postinstall and `service install` make the directory (the agent's account's, 0700) so launchd
  watches the file in it.
- **Checks, in order**, each a whole-statement refusal in `result.json`'s `error` as `"CODE: message"`, nothing changed:
  the request's shape (`HOST_SESSION_POOLS_BAD_REQUEST`); the managed policy (`HOST_SESSION_POOLS_FORBIDDEN`: the
  key `host_session_pools = "local"` at the top of the `dev.codonic.oarbank.agent` domain or in its `Settings`); root's
  trust (`HOST_SESSION_POOLS_UNSIGNED`: none, `unsigned`, no keys, not root's alone, or no signature yet); the
  signature by any pinned owner key (`HOST_SESSION_POOLS_BAD_SIGNATURE`); `type` (`BAD_REQUEST`); the node id against
  `node_id` in the agent's `agent.json` (`HOST_SESSION_POOLS_WRONG_NODE`, also when the node has not joined); the fleet
  against the trust's `fleet_id` when it has one (`HOST_SESSION_POOLS_WRONG_FLEET`); the seq
  (`HOST_SESSION_POOLS_REPLAY` below the last applied); more than 4 pools or a `host_session_pools` that is not an
  object (`HOST_SESSION_POOLS_BOUNDS`).
- **Journal.** `host-sessions/declared.json` (0600 root): per node id, the last seq applied, the last release number
  per pool and that run's result. Per node id so a re-join starts its own seqs, and switching the agent's node id back
  and forth never lets an old seq in. The same seq again is a no-op that writes the same result, unless a pool failed
  in that run: then the reconcile runs again (it plans nothing for what converged; releases are not repeated).
- **Reconcile.** Removals and shrinks first, then adoptions and updates, then creates and grows. Grow names the next
  numbers after the pool's highest; shrink deletes the highest-numbered slots. The helper is stopped before the first
  change (every lease on the node ends: the agent's attempts get `host_session_unavailable` and are requeued) and started
  again on the new registry after the last (its job removed with the last pool); a run that changes nothing leaves it
  alone. The registry is saved after every account change, so a failure leaves it naming exactly the accounts that
  exist; the next run (the same seq included) tries again.
- **Adoption** is exact: a declared pool whose name is a `local` pool's and whose `slots` equals that pool's current
  number of slots adopts it (origin becomes `declared`, `modules` and `home_max_gb` take the declared values, no
  account changes). Any other size is `HOST_SESSION_POOL_LOCAL` for that pool, which is left alone. There is no separate
  adopt field: the coordinator's `pool adopt` declares the pool at its current size.
- **Per-pool errors** (`pools.<name>.error`, the pool left as it is, not removed): `HOST_SESSION_POOL_INVALID` (bad
  name, `slots` not a whole number 1-8, `modules` not a list of module names or null, `home_max_gb` not above 0, or a
  new or changed `home_max_gb` above the GB free on the homes' volume), `HOST_SESSION_POOL_LOCAL`,
  `HOST_SESSION_POOL_FAILED` (an account command failed). `pools` lists every declared pool and every declared pool
  this run removed, with its actual `slots`.
- **Release.** `host_session_release: {"<pool>": n}`: for each n above the journal's for that pool, root asks the
  helper (`{"op": "retry_quarantine", pool}`, root only) to clean the pool's quarantined slots now. Any pool, `local`
  included: it only cleans again sooner than the 5-minute retry. A helper that does not answer has none to release (its
  start cleans every slot).
- **Result.** `host-sessions/result.json` (0644, the directory 0711), written atomically on every run; with no request
  it repeats the last result of this node's journal, else `{"seq": null, "error": null, "pools": {}}`.
- **On the node.** `oarbank-node host-session-pool list` shows each pool's `origin` and the last result; its `--json`
  adds `declared` (the result). The helper's `status` carries `origin` per pool. A manual `remove` of a declared pool is
  refused, naming `oarbank host-session pool remove <node> <pool>`, unless `--force` (the next statement makes it again
  while it is declared). Manual `create` and `remove` of `local` pools are unchanged.
- **Test mode.** With `OARBANK_HOST_SESSION_TEST_DIR=D` (refused to root) the registry, journal and result are in D,
  the agent home D/agent, the trust D/update/trust.json, the policy D/policy.json; a slot is the test's own account with
  its home under D/homes, and the test runs its own helper.
- **Trust of the node id.** The node id comes from the agent's own `agent.json`: a compromised agent could hand root
  another node's statement of the same fleet. It is still owner-signed and bounded, and the per-node journal stops it
  replaying an old one of this node.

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
  the request it sets `error` to `HOST_SESSION_POOLS_FORBIDDEN: …` or `HOST_SESSION_POOLS_UNSIGNED: …` and `seq` to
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

- Unit (Rust, no root, built): signature, foreign key and tampering, no trust and unsigned, node, fleet and type,
  replayed and lower seqs, the same seq, the per-node journal, the managed policy; the plan (create, grow, shrink,
  update, remove, adopt at the exact size, leave `local` pools alone, a colliding size refused); bounds; a failed pool
  kept as made and tried again; `--dry-run` changes nothing; releases once per rising number; the helper's
  `retry_quarantine`; the command in test mode (result 0644, journal 0600).
- End to end without root: the helper's test mode with a fake registry; the coordinator's operations, statements and
  CLI in the Python suite.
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
