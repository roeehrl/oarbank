# Host-session pools from the coordinator (2.13)

Status: **2.13**; the coordinator's side (operations, statement fields, states, explain, CLI) is built. Extends [host-sessions.md](host-sessions.md) (D64–D69). Decision **D72**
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
  `{"<pool>": {"slots": N, "modules": [..] | null, "home_max_gb": G | null}}`, plus `host_session_release`:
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

## The coordinator

- **Storage.** `hostsessions.py` keeps the owner's declarations per node (state `host_session_pools`: `{node_id: {pool:
  {slots, modules, home_max_gb}}}`) and the release counters (`host_session_release`: `{node_id: {pool: n}}`, kept
  after a pool goes so a re-made pool never reuses a number). `statements.content` puts `host_session_pools` in the
  node statement once the node has any declaration (`{}` after the last pool is removed: the node removes the pools it
  made) and `host_session_release` once a release was asked; both are optional signed fields (`SIGNED_FIELDS`).
- **Operations** (registry `contracts/operations.py`, handlers `ops.py`; each rebuilds the statement with a rising seq,
  which the owner signs with `oarbank node sign <node>` / `nodes.sign_statement`; the result's `pending_signature`
  lists the nodes whose statement waits):
  - `hostsessions.pool_set` (T2): target a node or a group (every member; statements stay per node), params `pool`
    (the manifest's pool-name rule, `^[a-z][a-z0-9-]{0,31}$`), `slots` (1–8), `modules` (list or null: any assigned
    module), `home_max_gb` (number or null: the node's default). At most 4 declared pools a node. A pool made on the
    node with another slot count is refused (`pool_is_local`: adopt it first); one with the same count is adopted by
    the node.
  - `hostsessions.pool_remove` (T2): node or group, param `pool`; refused (`unknown_pool`) where nothing declares it.
    The preview names leased slots (their jobs are killed and requeued).
  - `hostsessions.pool_adopt` (T2): node, param `pool`; a pool the node reports with `origin: "local"` becomes declared
    with its current slots, modules and home limit (`pool_not_local` for a declared one, `unknown_pool` for none).
  - `hostsessions.release_quarantine` (T1): node, param `pool` (reported or declared); bumps that pool's number.
  - Every one refuses `HOST_SESSION_POOLS_UNSIGNED` in a fleet without owner signing and
    `HOST_SESSION_POOLS_FORBIDDEN` on a node that keeps pools local.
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
  (`declared 2, actual 1` and the state per pool; `--json` for the document). `--reason`, `--yes`, `--json` as
  elsewhere; T2 previews and asks.
- **Explain.** When a job needs `host_session:<pool>` on a node that lacks the pool and the owner declared it, placement
  says why instead of `HOST_SESSION_POOL_MISSING`: `HOST_SESSION_POOL_APPLYING` (pending signature or applying),
  `HOST_SESSION_POOL_FAILED` (with the error), `HOST_SESSION_POOLS_FORBIDDEN` or `HOST_SESSION_POOLS_UNSIGNED`.
- Console: the node page's Host sessions card gets Add pool, Resize, Remove, Adopt and Release quarantine, and shows
  each pool's state and error.

## Other platforms

Host sessions are macOS-only today (host-sessions.md, "Platforms"). The statement fields are platform-neutral; a
Linux or Windows reconciler comes with host sessions on those platforms.

## Verification

- Unit (Rust, no root): signature and seq checks against a test trust; the reconcile plan (create, grow, shrink,
  remove, leave `local` pools alone) printed as `--dry-run`; bounds refusals; replayed and lower seq refused.
- End to end without root: the helper's test mode with a fake registry; the coordinator's operations, statements and
  CLI in the Python suite.
- Owner check on a real Mac: declare a pool of 1 slot, sign, see it appear in `oarbank-node host-session-pool list`
  with `origin: declared`; resize to 2; quarantine a slot by hand (break its home's permissions), release it from the
  coordinator; remove the pool; check `dscl . -list /Users` has no `obhs-` accounts left.

## Rollout

1. 2.13 agents and coordinator; nothing changes until an owner declares a pool.
2. Existing pools (gurus-mm's `oarbank-ci`) stay `local`. Adopting one (`pool adopt <node> <pool>`, T2, signed) marks
   it declared with its current size, so the coordinator manages it from then on.

## Out of scope

- Xcode installation and its first-run steps on a node: still the owner's, once per Mac (or a separate MDM-delivered
  package).
- GUI-capable slots (auto-login): still set by hand on the Mac (host-sessions.md, "Headless").
