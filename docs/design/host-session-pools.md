# Host-session pools from the coordinator (2.13, proposed)

Status: **proposed for 2.13**, not built. Extends [host-sessions.md](host-sessions.md) (D64–D69). Decision **D72**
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

- Operations: `hostsessions.pool_set` (T2: create or resize), `hostsessions.pool_remove` (T2, typed confirmation
  when slots are leased), `hostsessions.release_quarantine` (T1). Each rebuilds the node statement with a rising seq,
  which the owner signs as today (`oarbank node sign <node>`); the console asks for the signature in the same flow.
- CLI: `oarbank host-session pool set <node|group> <pool> --slots N [--modules m1,m2] [--home-max-gb G]`,
  `pool remove <node|group> <pool>`, `pool release <node> <pool>`, and `pool list` showing declared next to actual
  (`declared 2, actual 1, pending signature` / `applied seq 14` / `failed: <error>`).
- A group target declares the pool on every member; the statement stays per node (paths and accounts are per node).
- Console: the node page's Host sessions card gets Add pool, Resize, Remove and Release quarantine; a pool whose
  declared and actual state differ shows why (unsigned, applying, refused by policy, failed with the root job's
  error).
- Reason codes: `HOST_SESSION_POOLS_UNSIGNED`, `HOST_SESSION_POOLS_FORBIDDEN` (managed policy), `HOST_SESSION_POOL_APPLYING`,
  `HOST_SESSION_POOL_FAILED`.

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
