# Node enrollment: installed, then joined

Status: implemented in 2.8.0. Research and rationale: the enrollment UX study (installer argument channels per OS,
vendor practice, installer UX guidance). This document is the contract the agent, launcher, packages, join window,
console and docs follow.

## Principles

1. **A package installs; it never needs the join code.** Every package installs the programs and exits 0 whatever the
   network does. Joining is a separate step with one engine (`oarbank-node join`) that every channel feeds.
2. **No hand-made files.** Nothing tells a person to `mkdir` or `tee` into a system folder. `/Library/Oarbank/etc` and
   `/etc/oarbank/join-code` are gone.
3. **The code never sits on a command line a person types.** It comes from a hidden prompt, stdin, a file, a package
   variable (Linux `apt`/`dnf`, Windows MSI properties, both seen only by root/administrators), managed policy, or the
   join window.
4. **Verify before sending.** The node checks the code offline (format, check digits, expiry), then the network (DNS,
   TCP, TLS with the pinned CA key, the coordinator identity key, clock), and only then sends the secret.
5. **A code that merely arrives is confirmed.** A deep link or a file is shown with the coordinator's address and
   fingerprint and joins only after the person confirms. Joining the wrong coordinator hands it the machine.
6. **One status, everywhere.** The agent writes a status document; the join window, the menu bar/tray app,
   `oarbank-node status` and installers read it. Errors carry stable codes.

## Join code format (OB2)

`OB2-` + Crockford base32 (alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, upper case, no padding) of:

| Field | Size | Meaning |
|---|---|---|
| version | 1 | `2` |
| flags | 1 | bit 0 approved at once; bit 1 system service (macOS default scope); bit 2 container jobs; bit 3 multi-use |
| expires | 4 | Unix minutes, big-endian (the coordinator's record is authoritative; this lets a node say "expired" offline) |
| cik | 32 | The coordinator identity key (raw Ed25519 public key): pinned before the first identity proof |
| pins | 1 + 32·n | SHA-256 of the TLS CA SubjectPublicKeyInfo; the first is current, a second is the CA's successor |
| urls | 1 + Σ(1 + len) | Coordinator agent URLs, UTF-8, each at most 255 bytes |
| id | 8 | The code's id (lookup, listing, revocation) |
| secret | 16 | Bearer secret; the coordinator stores only its SHA-256 |
| crc | 4 | CRC-32 (IEEE) of every byte above, big-endian |

Parsing strips whitespace and dashes after the prefix, folds case, maps `I`/`L` to `1` and `O` to `0`, and refuses a
code whose CRC does not match ("copy it again from the console"). A one-URL code is about 200 characters: it is pasted,
never typed. Codec: `oarbank.coordinator.joincodes` (Python) and `oarbank_core::joincode` (Rust), tested against the
shared vectors in `src/oarbank/contracts/vectors/joincode.json`.

The enrollment request carries `join: "<id hex>.<secret hex>"`.

## Code types

| | Single-use (default) | Multi-use |
|---|---|---|
| For | one machine, attended or over SSH | MDM, images, config management |
| Uses | 1 | 2–10000, required |
| Lifetime | 4 h default, 10 min – 7 d | required, up to 30 d |
| Approval | at once | pending (console approval) unless the owner ticks "approve automatically" |

Revoking or expiring a code never removes a node that already joined. Failed redemptions (unknown, expired, used up,
revoked) are recorded as `join_code_refused` events with the source address.

Operations: `nodes.join_code {label, ttl_s, uses, approve, system, containers}`, `nodes.join_codes` (list, with each
code's enrollments), `nodes.revoke_join_code {target: code id}`, `nodes.admit_code {user_code}` (device code, below).
`nodes.admit` and `nodes.admit_code` take the admission options ([Admission](#admission-what-a-node-starts-as)).
CLI: `oarbank join-code [--label] [--ttl] [--uses N] [--approve|--no-approve] [--system] [--containers]`,
`oarbank join-codes`, `oarbank join-code revoke <id>`, `oarbank node approve-code <CODE>`.

## Device code (no paste available)

`oarbank-node join --coordinator https://host:7443` enrolls without a code. The node shows the coordinator's
fingerprint (first 16 hex of the CA key hash) and an 8-letter code from the RFC 8628 alphabet
`BCDFGHJKLMNPQRSTVWXZ` (`WDJB-MJHT`). The owner checks the fingerprint the console shows and enters the code under
Fleet, "Approve a machine by its code"; that approves the pending enrollment with that code.

## Re-enrolment: a node is its key

A node is the P-256 key its agent generated (D29, D25). The Tailscale binding (protocol.md, "Credentials") is an extra
that refuses a certificate presented from another tailnet device, so a key copied off a node is useless elsewhere. A
machine re-added to the tailnet (an admin applies a tag, the device logs in again) is a new Tailscale device with a new
StableID and address, and the binding refuses its certificate in the same way. The agent then keeps its key and
enrolls again (`unauthorized`: every agent version does this).

- **Proof.** The new request's CSR is signed by the node's key. When its public key is the one the node's current (or,
  while renewing, previous) certificate was issued for, the request proves that node. The coordinator records each
  node's key hash beside its certificate fingerprint at issue and renewal, and learns it from the certificate on the
  first request of a node enrolled before it did. Retiring a node clears it, so a retired node is never adopted.
- **Approval keeps the node.** The owner approves as before. The approval keeps the node's id, its node-scoped
  settings (paused, per-node module switches, caps, protection, labels, groups) and its history. It re-pins the node
  to the new Tailscale device (`node_tailscale_repinned`) and replaces its certificate, so the old one stops working.
  The preview says "re-enrolment of <node>" and, when the device changed, "approve only if this machine was re-added
  to the tailnet". A copied key on another machine looks the same to the coordinator, so this step is never
  automatic. A multi-use join code that approves automatically leaves the request pending; a single-use code, made by
  the owner for one machine, approves it.
- **A lookalike is a new node.** A request that proves no node but reports a known node's host name belongs to a
  machine that lost its key (reinstalled, or another machine with that name). Approving it makes a new node. The
  preview, `oarbank status` and the console's waiting card warn that the old node's settings will NOT apply, say
  whether the hardware facts match too, and offer retiring the old record (`nodes.retire`), or declaring it the same
  machine ([below](#the-same-machine)).
- **A retired node is closed.** No request is a retired node. Its key hashes are cleared, so no CSR proves it. It
  keeps the Tailscale StableID it last had, but a request from that device is not matched to it (a request from a
  live node's own device, without its key, is still that node's re-enrolment). It is not offered as a lookalike, and
  its settings cannot be carried over. A machine whose record was retired and that enrolls again, from the same
  device or another, is a new node under the fleet's onboarding policy, and the preview and the waiting card show it
  as one. A join code that approves automatically admits it as a new node too.

## Admission: what a node starts as

Approving a machine used to make a node that was `active` with the fleet's defaults, and the owner could pause it or
turn modules off only once it existed. In that window it could be granted jobs and certification goldens, so a machine
that must run no work at all could not be approved safely. An approval now carries what the node starts as, written in
the transaction that creates the node and issues its certificate (`coordinator/admission.py`):

| Option (`params`) | CLI (`oarbank node approve <eid>`, `approve-code <CODE>`) | Effect |
|---|---|---|
| `state`: `active`, `paused`, `draining` | `--state paused` | The node's desired state from the start |
| `modules`: `{module: false \| true}` | `--module-off <m>`, `--module-on <m>` | The node's own `[module] enabled` |
| `settings`: `[{key, value, module}]` | `--set key=value`, `--set <module>:key=value` | Node-scoped settings, checked by the settings registry and `settings.apply`'s plan (scopes, locks, cross-checks) |
| `labels`: `[label]` | `--labels a,b` | The node's owner labels |
| `groups`: `[group]` | `--groups g1,g2` | Owner groups that list the node (explicit members) |
| `adopt_settings_from`: node | `--adopt-settings-from <old node>` | [The same machine](#the-same-machine) |

- **Atomic.** The options are written after the node row and before the certificate is stored on the enrollment, in
  one transaction. The agent fetches its certificate only once that commits, so no session, claim or golden can see the
  node without them. A refused option (an unknown key, a value the registry refuses, a lock, an unknown group or
  module, a module that is not installed) refuses the approval: no node, no certificate, the request stays pending.
- **Preview.** The approval's preview runs the same code in a transaction it rolls back. It shows what the node starts
  as (`starts`), the modules off there, the settings it sets as `settings.apply` words them, labels and groups, and
  refuses what the approval would refuse.
- **No work.** A paused (or draining) node is never granted a job, and no certification golden is made for it
  (`_lifecycle_step` queues goldens only on an active node, and `run_pending_goldens` leaves a pending request waiting).
  A module off on a node is never certified there (its state there is `disabled`: no golden, no alert). Resuming the
  node, or turning the module on, certifies it as usual.
- **Onboarding policy.** A new node with no choice of its own follows the fleet settings `new_node_state` (`active` or
  `paused`) and `new_node_modules` (`all` or `none`: every installed module off on the node, except one a lock holds
  on). They apply to every approval that makes a new node, a join code's automatic one included. An approval's own
  options win; a re-enrolled node (it proved its key) keeps its own settings, and options given for it change it.
- **Console.** Each waiting card has **Approve with options…**: the state, each module (runs/off), the node's own
  settings (one `key=value` per line), labels and groups. **Review…** shows the preview before anything changes.

### The same machine

A lookalike (above) is a new node, and the owner may know it is the old machine, reinstalled. `adopt_settings_from`
(console: "This is the same machine: carry over its settings and retire the old record") is that statement, made
explicitly by the owner. In the approval's transaction it copies the old node's node-scoped settings (module switches,
caps, protection, update hold and pin, and every other key), its desired state, owner labels, explicit group
memberships, module version pins, site and owner-given name to the new node, retires the old node (its certificate and
key hashes cleared, pinned jobs cancelled, its own secret values dropped) and records `node_adopted`. Explicit options
in the same approval apply on top. The fleet's onboarding policy does not apply.

It is never automatic and carries no credential: the new node keeps its own key and certificate, and secrets set for
the old node are not copied. It is refused (409 `adopt_refused`) for a request that proves a node's key (the copied-key
case of [Re-enrolment](#re-enrolment-a-node-is-its-key) stays as it is: that request keeps the node, or is rejected),
for a node the request does not look like, for an old node that is still online (a machine that runs it cannot be
the one asking), and for a retired node (its record is closed; naming one is refused, not ignored). The old node may
be named by its id or its name. Because it retires a node, the approval is T3, like `nodes.retire`: the owner types
the old node's name.

## The node's states and status document

The agent writes `status/node.json` beside its home (and a `joined` marker file there while it holds a certificate) (`<data root>/status/node.json`; readable by everyone, no secrets):

```json
{"format": 1, "state": "unjoined|checking|joining|pending|joined|connected|error",
 "coordinator": "https://host:7443", "fingerprint": "9f2c41ab…", "node_id": "n_…", "name": "build-07",
 "enrollment_id": "enr_…", "user_code": "WDJB-MJHT", "key_fingerprint": "sha256:…", "code_expires_at": 1790000000,
 "managed_by": "Example Corp", "error": {"code": "E_TLS_PIN_MISMATCH", "message": "…"},
 "update": {"state": "draining|installing|confirming|done|rolled_back|failed|…", "version": "2.10.0", "error": null,
            "at": 1790000000},
 "session_helpers": {"at": "/Library/Application Support/Oarbank/run/session.sock", "serving": true, "error": null},
 "updated_at": 1790000000}
```

`update` is there while a whole-package update has something to say (docs/design/fleet-updates.md, D62): its state
as the agent reports it, `version` the release it goes to (on `rolled_back`, `failed` and `refused`: the version the
node is back on), the runner's reason and when. The menu bar and tray show "Updating to <version>…" from `draining` to
`confirming`, and "Update failed: back on <version>" for a day after a rollback.

`session_helpers` is a system install's: whether its agent serves the people's session helpers, and why not.
`oarbank-node doctor` fails its `helpers` row while it does not.

A service started without a coordinator and without a code waits (`unjoined`) and looks every 5 s for a staged code
(`state/join-code`) and for managed policy. A staged code is redeemed with backoff until it expires; a code the
coordinator refuses, or a pin mismatch, ends the attempt with an error and deletes the code (`E_*` below).

### Error codes

| Code | Meaning | Retry |
|---|---|---|
| `E_CODE_FORMAT` | not a complete OB2 code (prefix, check digits) | no |
| `E_CODE_EXPIRED` | expired (offline or by the coordinator) | no |
| `E_CODE_USED` | already used / no uses left | no |
| `E_CODE_REVOKED` | revoked by the owner | no |
| `E_CODE_UNKNOWN` | the coordinator does not know it (another coordinator?) | no |
| `E_DNS` | the coordinator's name does not resolve | yes |
| `E_TCP` | no answer on the port (firewall, coordinator down) | yes |
| `E_TLS_PIN_MISMATCH` | the server's CA key is not the one the code names (TLS-inspecting proxy, wrong coordinator) | no |
| `E_IDENTITY` | the coordinator's identity key or proof is not the one the code names | no |
| `E_CLOCK_SKEW` | this computer's clock is more than 5 minutes off | after fixing |
| `E_NOT_ACTIVE` | the coordinator is a standby or handed off | yes |
| `E_APPROVAL_DENIED` | the owner rejected this machine | no |
| `E_RETIRED` | the owner retired this node: leave, then join again (docs/protocol.md, "Module cleanup") | no |
| `E_ALREADY_JOINED` | joined to another coordinator (`--force` leaves it first) | — |
| `E_PRIVILEGE` | a system install needs root / an administrator | — |

## `oarbank-node`

The node's command-line front end (the launcher binary under a second name: a symlink on macOS and Linux, a copy on
Windows, on PATH: `/usr/local/bin/oarbank-node`, `/usr/bin/oarbank-node`, `C:\Program Files\Oarbank\oarbank-node.exe`).
The coordinator's own CLI keeps the name `oarbank`; the node CLI is `oarbank-node` so one machine can run both.

```text
oarbank-node join [--code-stdin | --code-file PATH | --coordinator URL] [--scope system|personal]
                  [--containers] [--name NAME] [--wait SECONDS | --no-wait] [--no-input] [--json] [--force]
                  [--progress-file PATH]
oarbank-node status [--json] [--follow]
oarbank-node check  [--code-stdin | --code-file PATH] [--json]      the checks, nothing sent or written
oarbank-node leave
oarbank-node doctor [--json]
```

With no code source on a terminal, `join` prompts with hidden input; `--no-input` fails instead. There is no
`--code <value>` flag. `--scope` exists on macOS (default: system when run as root, else personal); Linux and Windows
always install the system service. `--containers` installs Windows' container prerequisites (waiting for any other
Windows installation to finish first). `--progress-file` writes
the check rows and states as JSON lines (the join window runs `join` elevated and reads them).

Exit codes: 0 joined (or already joined to this coordinator), 2 usage or a malformed code, 3 pending approval
(`--no-wait` or the wait ran out), 4 code expired/used/revoked/unknown, 5 pin or identity mismatch, 6 network
unreachable (retryable), 7 joined to another coordinator, 8 needs root/administrator.

Under the hood `join` runs `oarbank-agent check` (the network checks), then the install plan (`setup`) with the code
staged in `state/join-code` (0600, the service account's), then follows the status document.

## Channels

| Channel | macOS | Linux | Windows |
|---|---|---|---|
| Attended GUI | the pkg opens **Oarbank Node** (menu bar) at the join window after a double-click install | the **Oarbank Node** app entry opens the join window | the MSI's last page opens **Oarbank Node** (tray) at the join window; or paste the code on the MSI's join page |
| SSH / script | `sudo installer -pkg … -target /` then `sudo oarbank-node join` (prompt or `--code-stdin`) | `sudo OARBANK_JOIN_CODE=… apt install ./….deb`, or install then `sudo oarbank-node join` | `msiexec /i … /qn JOINCODEFILE=…` or `JOINCODE=…` |
| One-liner | `curl -fsSL https://github.com/roeehrl/oarbank/releases/latest/download/oarbank-install.sh \| sudo sh` installs and verifies; with `OARBANK_JOIN_CODE` (the console's command) it also joins, otherwise run `sudo oarbank-node join` afterwards (it never prompts: see below) | same | `irm https://github.com/roeehrl/oarbank/releases/latest/download/oarbank-install.ps1 \| iex` (asks for the code with `Read-Host -AsSecureString` when it has none) |
| MDM / policy | profile, domain `dev.codonic.oarbank.agent` | `/etc/oarbank/policy.json` | `HKLM\SOFTWARE\Policies\Codonic\Oarbank\Agent` (ADMX template in the release) |
| Deep link | `oarbank://join?code=…` → join window, confirmation first | same (`x-scheme-handler/oarbank`) | same (`HKCR\oarbank`) |

The one-liner never prompts for the code when its standard input is not a terminal (piped, as above). sudo 1.9.14 and
later (`use_pty`) runs the command on a pseudo-terminal of its own and puts the person's terminal in raw mode only when
sudo's own standard input is a terminal; piped from curl it is not, so the person's terminal keeps echoing, and a prompt
that turns echo off on sudo's pseudo-terminal would show the pasted code. Without `OARBANK_JOIN_CODE`,
`OARBANK_JOIN_CODE_FILE` or `OARBANK_COORDINATOR` it installs, prints `Installed. Join this computer with: sudo
oarbank-node join`, and exits 0; run as a file (`sudo sh oarbank-install.sh`, standard input the terminal) it runs
`oarbank-node join` there. `OARBANK_COORDINATOR` may still ask the device-code fingerprint question (y/N, nothing secret)
on the terminal. `oarbank-node join`'s own prompt reads the terminal back after turning echo off and says the code will
show when the terminal did not take it; it cannot see a terminal beyond sudo's, which is why the one-liner does not
prompt.

### Managed policy keys

| Key | Type | Meaning |
|---|---|---|
| `JoinCode` | string | A code (usually multi-use, pending); honoured only while the node has not joined |
| `Coordinator` | string | Join by URL instead (device code/pending approval) |
| `Containers` | boolean (Windows DWORD) | Install container prerequisites (Windows) |
| `Name` | string | The node's name when the code has no label |
| `AllowUserJoin` | boolean | `false` hides Join and Leave in the app |
| `ManagedByOrganizationName` | string | Shown in the app and status |
| `ShowStatusIcon` | boolean (Windows DWORD) | `false` hides Oarbank Node's menu bar (macOS) or notification-area (Windows) icon on every account and keeps it from opening at login; `true` keeps it shown. Set either way, the app's setting is greyed out ("Managed by …"). No effect on Linux (no node tray) or on the node itself. 2.9 and later |
| `Settings` | dictionary (Windows: the `Settings` subkey) | Settings keys that tighten what the coordinator sends on this machine, never loosen it: the registry's `managed` keys (docs/design/settings.md, "Managed on this machine"; docs/install.md, "MDM"). 2.9 and later |

A managed node is always the system service. Values are never logged. On macOS a root launchd job (`dev.codonic.oarbank.agent.policy`, `WatchPaths` on the
managed-preferences file) applies policy, so a profile delivered before or after the pkg both work. On Linux and
Windows the waiting service reads policy every 5 s.

### Linux package variables

`OARBANK_JOIN_CODE`, `OARBANK_JOIN_CODE_FILE`, `OARBANK_COORDINATOR`, `OARBANK_NAME`, `OARBANK_CONTAINERS` (apt and dnf
pass the environment to package scripts; sudo needs SETENV, which an `ALL` rule grants). The postinstall installs the
waiting service, stages the code, and exits 0.

### Windows MSI properties

`JOINCODE` (Secure, Hidden), `JOINCODEFILE`, `COORDINATOR`, `CONTAINERS`, `NAME`, `NOLAUNCH`. The join page's field is a
password control (never logged). A code that is not valid (a wrong paste) installs the node waiting, with a warning
in the installer's log, rather than failing the install. An installed node ignores them on repair and upgrade, except
`CONTAINERS=1`. Intune: a Win32 app with
`msiexec /i oarbank-agent-<v>-windows-x64.msi /qn JOINCODE=…` and the file detection rule
`%ProgramData%\Oarbank\status\joined` (the agent writes it once the node has joined, and removes it when it leaves).

**Container support never runs inside the MSI.** `CONTAINERS=1` (the property, the join page's "Run container jobs"
box) and a code made for container jobs (flag bit 2; `setup --containers-later`, which only the MSI passes) ask for
the WSL components the container runtime needs (docs/design/windows-containers.md). The WSL package is itself a
Windows Installer package, and Windows Installer runs one installation at a time: installing it from a custom action
is a nested installation, which Microsoft deprecates ("Concurrent Installations": hard to service, and they share the outer
installation's user interface and logging), and on a real PC it failed the agent's install with error 2755 (1622: the log) and
status 1603 although the node had joined. A bootstrapper (a WiX Burn bundle that chains the WSL package before the MSI)
would install it outside, but WSL's own installer picks the package (Windows Update, else its GitHub release) at run
time and may need a restart in between, and the bundle would be a second artifact for every deployment channel. So the
MSI's deferred action (`ScheduleContainers`, LocalSystem, `Return="ignore"`) runs `oarbank-launcher container-support
schedule`, which only registers the task `\OarbankContainerSupport`:

| | |
|---|---|
| Runs as | LocalSystem, highest privileges, on battery too, one run at a time, at most 2 h |
| When | the installer logs that it installed or reconfigured the Oarbank agent (Application log, MsiInstaller event 1033 or 1035 with the product's name: the installation has ended), and 1 min after every start of Windows |
| Does | `oarbank-launcher container-support run`: `oarbank-agent containers install --wait 1800` (which waits until no installation holds the `Global\_MSIExecute` mutex and exits 1618 if one still does), records the outcome, deletes the task once it is `done` or `failed` |
| Records | `HKLM\SOFTWARE\Codonic\Oarbank\ContainerSupport`: `State` (`scheduled`, `installing`, `waiting`, `restart`, `done`, `failed`), `Detail`, `Attempts`, `Updated`; administrators and SYSTEM write it, everyone reads it (the status directory lets every user create files, which a LocalSystem task must not write through) |
| Restart | exit 3010 records `restart` and keeps the task: the run after the next start of Windows finds nothing missing and records `done` |
| Gives up | after 5 runs that still need a restart or found another installation running: `failed` |
| Again | `"C:\Program Files\Oarbank\oarbank-launcher.exe" container-support run` as an administrator runs it now and records the outcome (`container-support status` prints the record) |
| Goes | a first install or upgrade that rolls back cancels it (`RollbackContainers`); uninstalling ends and deletes it and the record (`CancelContainers`); a node whose agent is gone deletes it at its next run |

The MSI exits 0 (3010 when Windows Installer itself asks for a restart) whatever WSL makes of it. Oarbank Node shows a line while it is not done ("Installing container
support…", "Restart Windows to finish container support", "Container support failed: …"); `oarbank-node status` and
`doctor` print the same line (`container_support` in `--json`). `oarbank-node join --containers` (and a code made for
container jobs, unless `--no-containers`) runs `oarbank-agent containers install --wait 600` itself, outside any
installer, records the outcome the same way, and leaves the task behind only when Windows must restart or another
installation kept running.

## Join window

One page served by the bundled runtime on 127.0.0.1 (the coordinator setup wizard's hardened pattern: exact Host and
Origin, a capability in the URL fragment, strict CSP), opened in the default browser by the menu bar/tray app, the
desktop entry, or a deep link. States: Join (code field, Paste, offline summary, options) → Confirm (only for codes
that arrived by link or file) → checks (rows with plain-language errors and codes, Retry, Copy diagnostics) →
administrator approval (the OS's own prompt) → Waiting for approval (user code, key fingerprint) → Ready.
When the node has joined, the page shows its status and Leave (unless policy forbids).

## Console

Fleet → **Add machine…**: name, options (system service, container jobs), one machine or many (uses, lifetime,
approve automatically). The result shows the code once with Copy, an **Open in Oarbank Node** deep link, per-OS tabs
(download, attended steps, command line with the code filled in), an MDM tab (`.mobileconfig`, Intune command,
`policy.json`, Ansible), and live status of the code's enrollments (waiting → pending with Approve/Decline → joined).
Outstanding codes are listed with uses left and Revoke. **Approve a machine by its code** takes a device code.

### Join window: files and launch contract

Source: `deploy/node/join-window.py` and `deploy/node/join-window.html` (standard library only; run by the node
package's bundled runtime). Installed at:

| OS | Join window | Runtime Python | Launcher (`oarbank-node`) |
|---|---|---|---|
| macOS | `/Library/Oarbank/share/join/` | `/Library/Oarbank/bin/runtime/bin/python3` | `/Library/Oarbank/bin/oarbank-launcher` (symlink `/usr/local/bin/oarbank-node`) |
| Linux | `/usr/lib/oarbank/join/` | `/usr/lib/oarbank/runtime/bin/python3` | `/usr/lib/oarbank/oarbank-launcher` (symlink `/usr/bin/oarbank-node`) |
| Windows | `[INSTALLFOLDER]join\` | `[INSTALLFOLDER]runtime\python.exe` (`pythonw.exe` from the tray) | `[INSTALLFOLDER]oarbank-node.exe` |

`python -I join-window.py [--launcher PATH] [--elevator PATH] [--link URL | --code-file PATH] [--no-browser]` serves the page on
127.0.0.1 (a random port), prints `Open this private link on this computer: http://127.0.0.1:<port>/#<capability>` on
stdout and opens it in the default browser unless `--no-browser`. A second launch while one is open reopens the open
one (a private `join.active.json` in the user's temporary directory, as the coordinator setup wizard does).
`--link oarbank://join?code=…` and `--code-file` prefill the code and show the confirmation screen first. The page
checks the code unprivileged (`oarbank-node check --code-stdin --json`), then runs `oarbank-node join --no-input
--no-wait --progress-file P` with the code on standard input (macOS, `--code-stdin`) or in a file (`--code-file F`:
Linux, Windows) and the OS's own elevation (macOS: personal scope unelevated, system scope through Oarbank Node.app's
`--elevate`, below; Linux: `pkexec` with the polkit actions `dev.codonic.oarbank.node.join` and `.leave`
(`/usr/share/polkit-1/actions/dev.codonic.oarbank.node.policy`), whose messages and icon replace pkexec's generic
prompt; Windows: UAC) and follows the status document. `--elevator` names the app's executable (the app passes its
own; default `/Applications/Oarbank Node.app/Contents/MacOS/Oarbank Node`).

A bare or empty `--link` means no link (the desktop entry's `--link %u` opened from the menu); a second launch with a
link hands its code to the open window. An explicit `--launcher` must exist; without one the window looks at
`OARBANK_NODE_LAUNCHER`, the package layout beside the script, then `oarbank-node` on PATH. The code file and the
progress file live in a 0700 directory of the user's (`oarbank-join-<uid>` in the temporary directory, with the lock and
`join.active.json`); the code file goes as soon as the launcher exits, and the window stays open until it has. Without
`pkexec` Linux asks for `sudo oarbank-node join` in a terminal, and without Oarbank Node.app so does macOS (there is no
`osascript` fallback). A dismissed prompt is exit 126 on macOS and Linux, 1223 on Windows: the page says nothing
changed. The page's API (all `POST`, JSON, with the capability
in `X-Oarbank-Join`): `/state`, `/check {code}`, `/join {code, scope, containers, name}`, `/progress {offset}`, `/leave`,
`/prefill {code, source}`, `/ping`, `/close`. Policy reaches the page only as `AllowUserJoin` and
`ManagedByOrganizationName`, and `AllowUserJoin: false` refuses `/join` and `/leave`.

Native front ends: macOS **Oarbank Node.app** (`/Applications`, menu bar; registers `oarbank://`), Windows **Oarbank
Node** tray app (`[INSTALLFOLDER]Oarbank Node.exe`, Start menu, registers `oarbank://`), Linux desktop entry
`dev.codonic.oarbank.node.desktop` (registers `x-scheme-handler/oarbank`). Each shows the status document (state,
coordinator, errors), offers **Join this machine…** while not joined (hidden when policy `AllowUserJoin` is false) and
**Status…** once joining started, and runs the join window for both (a node does not know its console's address).
How they appear, start and leave is [Menu bar and tray](#menu-bar-and-tray).

## Menu bar and tray

The node is a service with a lifetime of its own: on macOS a LaunchDaemon (`dev.codonic.oarbank.agent`, a personal
install's LaunchAgent), on Windows the service `dev.codonic.oarbank.agent`, on Linux a systemd unit. It starts with the
computer, before anyone signs in, and no front end starts or stops it. The front ends are views of it, and say so: there
is no "Quit Oarbank Node", whose name reads as stopping the node. The coordinator's macOS app (Oarbank Coordinator) has
the same model; both share `deploy/macos/shared/MenuBar.swift`. Practice followed: Apple's HIG on menu bar extras (an
optional, user-removable item; a template image; a menu, not a window, as the main interface) and `SMAppService`;
Tailscale, Docker Desktop and 1Password, whose menu bar apps open at login through a login item, keep their daemons
separate, and say what keeps running when the app quits.

**One setting: "Show Oarbank Node in the menu bar"** (Windows: "in the notification area").

| | macOS | Windows |
|---|---|---|
| On | the item is shown; the app's login item is registered (`SMAppService.mainApp`), so it opens at login | the icon is shown; this user's `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` value `OarbankNode` starts it at sign-in |
| Off | the app unregisters its login item and quits | the Run value goes and the app exits |
| Source of truth | macOS: removing the app from System Settings, Login Items, Open at Login turns the setting off too | the Run value (Startup Apps can disable it) |
| Default | on: the app's first launch registers it (an attended install opens the app; an MDM or command-line install starts nothing) | on: a start from the Start menu or the installer's last page registers it |
| Turned off by | **Hide from Menu Bar** (⌘Q; the menu shows "This Mac's node keeps running" under it and asks first) or the setting in the window | **Hide from notification area** ("This PC's node keeps running" under it; asks first) |
| Back on | open Oarbank Node from Applications or Spotlight: with no item to show it opens its window, where the setting is | start Oarbank Node from the Start menu |
| Managed | `ShowStatusIcon`: the login item follows the policy, the setting is greyed out with "Managed by <org>" (and Hide is disabled while it forces the item on) | `ShowStatusIcon`: 0 never shows the icon (a Start-menu start only opens the join window); 1 hides nothing |

**The window** (`--settings`, Settings… ⌘, in the menu, or any launch with no item to show) has two labelled sections:

- **This Mac's node**: the service in plain words ("Running as a system service — starts with the Mac, before anyone
  signs in, and keeps running when this app quits"; a personal install's: "…for your account — starts when you sign
  in…"), the node's state from the status document (Connected to <coordinator>, Not joined, Waiting for approval…),
  "Managed by <org>", **Join this Mac…** or **Status…** (the join window), and **Open Console** on a Mac that also runs
  the coordinator (it asks Oarbank Coordinator to open its web app; elsewhere a node does not know its console's
  address).
- **Menu bar**: the setting and one line on what it does.

**Open Login Items… is only a fix**, offered in two cases: macOS reports the app's login item `.requiresApproval`, or
System Settings, Login Items, **Allow in the Background** has switched the node off. The second is detected with
`SMAppService.statusForLegacyPlist(at:)` on each of the node's launchd property lists (`.requiresApproval` there means
the person switched it off, and launchd then starts none of them): the window replaces the service line with "The node
is turned off in Login Items → Allow in the Background. Turn Oarbank Node back on there." and the button, and the menu
shows **Turned off in Login Items…**.

**Allow in the Background names the app.** Every launchd job the node installs carries `AssociatedBundleIdentifiers`
= `dev.codonic.oarbank.node` (the policy and helper daemons in the pkg, the agent's LaunchDaemon or LaunchAgent and the
session helper the launcher writes, `svc_launchd.rs`), and the coordinator's oarbankd and console daemons carry
`dev.codonic.oarbank.coordinator` (`install-oarbankd.sh`, which a coordinator move's standby also uses). System
Settings then lists them under the app's name and icon instead of the signing team's ("BlueGuru LLC"), so switching
that entry off visibly means switching off the node. Apple requires the job's program and the app to be signed by the
same team for the association to hold (Developer ID builds are; ad-hoc test builds fall back to the old listing). The
coordinator's programs are shell launchers inside its app: whether macOS attributes those (unsigned) scripts to the app
is to be checked on a signed install. A managed profile's `com.apple.servicemanagement` rule (`LabelPrefix`
`dev.codonic.oarbank`) still pre-approves them all.

**One item per Mac.** Where Oarbank Coordinator is installed (Launch Services knows it, or it is running), it is the
Mac's one Oarbank item: its menu gains a **This Mac's Node** section (the node's state and detail, **Turned off in
Login Items…** when that applies, **Join this Mac…** while not joined and allowed, **Oarbank Node…** for the node's
window), and Oarbank Node shows no item, unregisters its own login item at launch and greys its setting out with "On
this Mac, Oarbank Coordinator's menu bar item shows this node." Opening Oarbank Node there opens its window (nothing
opens it at login). The coordinator's menu opens the node app with `--join` (the join window) or plainly (a reopen:
its window). Chosen over a shared defaults key or a distributed notification because installation is what decides,
it needs no protocol between the apps, and nothing flickers at login (the node never races the coordinator for the
menu bar). A test build with a suffixed bundle identifier (`dev.codonic.oarbank.node.preview`) pairs only with the
coordinator of the same suffix.

**Glyphs**: one oar for the node, the logo's three oars for the coordinator (deploy/icons/README.md), 18 pt template
images at @1x and @2x.

**Linux** has no node tray: the desktop entry `dev.codonic.oarbank.node.desktop` opens the join window when chosen
from the applications menu and never starts at login, which is the hidden state of the model above. `ShowStatusIcon`
has nothing to hide there.

### macOS elevation

The system-service join and leave need root. `osascript -e 'do shell script … with administrator privileges'`, which
2.8.0 used, is out: macOS 27 words its prompt "Allow administrator access for a script started by python3.12? … Apple
could not verify this script is free of malware", the very prompt a person should refuse, and it runs a shell command
line as root for whoever asked. `AuthorizationExecuteWithPrivileges` is deprecated since 10.7 and checks nothing about
what it runs; a setuid tool is ruled out the same way (Apple DTS, "BSD Privilege Escalation on macOS",
developer.apple.com/forums/thread/708765). `SMAppService.daemon` (macOS 13) does not bootstrap a daemon "until an admin
approves the LaunchDaemon in System Preferences" (`SMAppService.register()`): a detour through Login Items in the
middle of joining, while the pkg already runs as root and can install a daemon outright (the installer-package route
the same DTS note calls "by far the easiest"). So:

- **The helper** `/Library/Oarbank/bin/oarbank-node-helper` (Swift, `deploy/macos/node/NodeHelper.swift` with
  `Elevation.swift`), the LaunchDaemon `dev.codonic.oarbank.agent.helper` (Mach service of the same name, no RunAtLoad,
  exits after a minute idle). It lives with the programs in `/Library/Oarbank` (root's alone), not in the app bundle,
  which any administrator can move or replace in `/Applications` without a prompt. It accepts an XPC connection only
  from a process whose code signature satisfies a requirement compiled in at package time
  (`xpc_connection_set_peer_code_signing_requirement`, macOS 12+, checked on the peer's audit token): `anchor apple
  generic and identifier "dev.codonic.oarbank.node" and` the Developer ID intermediate and leaf markers `and certificate
  leaf[subject.OU] = "J9WSQUD2PU"` (`OARBANK_TEAM_ID`, the default since the 2.12 signer change); an ad-hoc test
  package pins its own app's cdhash instead (`identifier "dev.codonic.oarbank.node" and cdhash H"…"`), which only
  that build satisfies, but an ad-hoc app has no hardened runtime, so a local process able to start it with an
  injected library passes too (the administrator still authenticates). `package-macos.sh` checks the app it ships
  satisfies the requirement (`codesign -R`).
- **Two authorization rights**, registered by the postinstall (`oarbank-node-helper register-rights`, i.e.
  `AuthorizationRightSet` as root) and removed by `oarbank-uninstall`: `dev.codonic.oarbank.node.join` ("Oarbank Node
  wants to join this Mac to an Oarbank fleet.") and `dev.codonic.oarbank.node.leave` ("Oarbank Node wants to make this
  Mac leave its Oarbank fleet."): class user, group admin, timeout 0, not shared, so an administrator authenticates for
  each request and no credential cached by another prompt serves. One right per operation, so the prompt says which,
  and a site can allow or deny each with `security authorizationdb`.
- **The request.** The join window runs `Oarbank Node --elevate join --code-stdin --no-input --no-wait --progress-file P
  --scope system [--name N]` (or `--elevate leave --progress-file P`) with the code on standard input. The app opens P
  itself, as the person (`O_NOFOLLOW`, a regular file of theirs), makes an empty AuthorizationRef, and sends `{op, auth:
  its external form, progress: the open descriptor, code, name}`. The helper checks every field again (exactly the
  operation's keys, the name rule, a printable code of at most 4096 bytes, the descriptor a regular single-link file of
  the caller's uid open for writing, the launcher root's and not writable by others), then asks for the operation's
  right on the client's AuthorizationRef with interaction (`AuthorizationCopyRights`, extend rights, the prompt and the
  app's icon in the environment). The system prompt names the AuthorizationRef's creator, Oarbank Node, with its icon,
  and shows no unverified-script warning. Only then it runs `oarbank-launcher join --scope system --code-stdin
  --no-input --no-wait --progress-file /dev/fd/3 [--containers] [--name N]` (or `leave --progress-file /dev/fd/3`)
  with an argv it builds itself, the code on the launcher's standard input, the app's descriptor as fd 3, nothing else
  inherited, launchd's kind of environment, an hour at most. Root never opens a path a request named, and nothing a
  request sends reaches an argv but a checked name.
- **The answer.** The helper replies `ok` with the launcher's exit code, `cancelled`, `denied` or `refused`; the app
  exits with the launcher's code, 126 for a dismissed prompt, 8 (`E_PRIVILEGE`) for someone who is not an administrator,
  1 when the helper is missing or refused, and writes a `result` line to the progress file for those so the page shows
  why. Progress itself keeps flowing through the file the launcher writes.

The menu bar app never handles a code; `--elevate` relays the one on its standard input and exits. What can only be
seen on a Mac with the package installed: the XPC round trip, the prompt's wording and icon, and the code signature
check of a notarized build.
