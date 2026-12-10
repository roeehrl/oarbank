# Open network grants: containers (and host sessions) with open egress

Status: designed for **core 2.12** and **oarbank-sdk 1.9** (PLAN D70). This document defines the grant family; the
container broker is its first user, and host-session processes (docs/design/host-sessions.md, a sibling design) are
the second.

## The problem

A module's own processes reach the network only as its `[sandbox].net.mode` allows: `none`, an `egress-allowlist`
through the agent's proxy, or the full-trust `egress-any`. The container broker did not follow that rule. Up to core
2.11, `container.run` with `network = true` was allowed for any module whose mode was not `none`, and the container
then ran on the runtime's bridge network (`--network bridge`): **open egress** that never passes the agent's proxy.

- An `egress-allowlist` module approved for `api.example.com` could start a container that reaches any address.
- A container on a bridge network reaches more than any `net.mode` grants: the node's local network (the bridge NATs
  through the host or VM), and on macOS the host's own loopback services through the Colima VM's host gateway
  (`host.lima.internal` is the Mac's 127.0.0.1). `egress-any` promises public addresses only, never loopback, link-local
  or private ones (spec/sandbox.md, "Network rules, whatever the mode").

So container networking was a grant nobody approved, and wider than the widest grant the approval screen showed.

## The decision (D70)

Open networking is a grant of its own, **approved separately and shown as full trust**, for the module's scopes that
ask for it:

```toml
[sandbox.net]
mode  = "egress-allowlist"          # the module's own processes: unchanged
allow = ["api.example.com"]
open  = ["containers"]              # full trust: the module's containers get open networking
```

- `sandbox.net.open` is a list of **scopes**. Scope `containers` (core 2.12): `container.run` may ask for
  `network = true`, and such a container runs on the runtime's bridge network. An unknown scope is an error (the list is
  closed, unlike `mode`: a grant a core does not understand must never be approved by accident). Host sessions ask for
  the same grant through their own declaration (`network = "open"`, below), not through this list.
- The grant is independent of `mode`. `mode` governs the module's own processes; `open` governs the listed scopes. A
  module may be `none` or `egress-allowlist` for its runner and still have open container networking: the approval
  shows both.
- **Without the grant, a container has no network**, whatever `mode` is: `network = true` is refused with
  `network_not_granted`, whose detail names the missing grant (`[sandbox.net] open = ["containers"]`) and says that an
  egress allowlist applies to the module's own processes only.
- **`egress-any` does not imply it.** `egress-any` is full trust for *public* addresses. A bridge network also reaches
  the node's LAN and, on macOS, the Mac's loopback services; giving that to every `egress-any` module would widen a grant
  the owner approved with narrower words. One grant, one meaning: every module that wants networked containers says so,
  and the approval names it. (The owner's brief expected "likely yes"; this design chooses no for that reason. The cost
  is one manifest line and one approval for an `egress-any` module that runs networked containers.)
- **Approval.** The open network grant is one request key of the module version's sandbox requests,
  `network_open: [<surface>...]` (sorted; `containers`, and `host_session` for a host session that declares
  `network = "open"`), present only when some surface asks for it, so a version that asks for none keeps its digest. It
  is approved per module version by digest like every other grant (modsandbox.requests). The approval reads, in one
  line for every surface: *"OPEN NETWORK (any address, not filtered by the agent) for: containers (containers also
  reach this computer's local network and, through the container VM, its loopback services); full trust"*. The
  approval's impact preview has `open_network` and `full_trust` (`open:containers`), and the Modules page marks the
  version with a **full trust** chip, as `egress-any`.
- **Kill switch.** `network.disable_open` (T0, for a node or the fleet; reversed by `network.resume_open`, T1) turns
  open networking off at the next heartbeat: the broker refuses `network = true` with `network_disabled`, and a
  container already running with open networking is stopped (its `container.run` answers `network_disabled`). The CLI is
  `oarbank open-network disable --node <node> | --all` and `oarbank open-network resume …`; the node page shows the
  state.
- **Managed policy.** The node setting `open_network` (default on; tighten-only, `managed`: a machine's managed policy
  may force it off and nothing above can turn it back on) refuses open networking on that machine whatever the module's
  grant: `network_disabled`. It is the same shape as `inbound_listeners` (D47).
- **Bootstrap and cleanup runs** never get containers, so they never get `open` either (`for_bootstrap`, `for_cleanup`
  drop it).

### What the agent does

`container.run` with `network = true` is allowed only when all of these hold: the module's release entry lists
`containers` in `sandbox.net.open` (the release carries only approved grants), the node's policy has `open_network` on,
and no kill switch is engaged for the node or the fleet. Otherwise:

| Refusal | When |
|---|---|
| `network_not_granted` | the module version has no `open = ["containers"]` grant (any `mode`) |
| `network_disabled` | the grant exists, but the owner turned open networking off here: the kill switch (`network.disable_open`) or the `open_network` setting (possibly forced by managed policy) |

A container started with open networking carries the label `oarbank.network=open`. While it runs, the broker watches
the switch; when it turns off, the container is stopped like a timed-out one and the answer is `network_disabled`.

## Why not route containers through the allowlist proxy (yet)

The preferred fix would give an `egress-allowlist` module's containers the module's own allowlist: a container network
whose only route out is the agent's proxy, with `HTTP(S)_PROXY` injected and every direct route blocked. It is not
built in 2.12, because no design for it is both enforced and portable across the three runtimes today:

| Runtime | What enforcement would need | Why not now |
|---|---|---|
| macOS, Colima (docker in an agent-owned VM) | An internal network (`docker network create --internal`) for the job's containers, and a relay *inside the VM* on that network's gateway that forwards only to the agent's proxy (the VM reaches the Mac's loopback at `host.lima.internal`). | The relay is a process in the VM the agent would have to own and keep alive (or a sidecar image it ships and signs). An internal network still reaches its gateway and anything listening there (Docker's documentation), so the relay is the only thing that may listen on it. |
| Linux, Docker Engine | An internal bridge per attempt; the agent's proxy bound on that bridge's gateway address. | Feasible: containers on an internal network have no default route but reach the gateway. The agent account binding the gateway address of a network it created is unprivileged. Needs a per-attempt network and cleanup by label. |
| Linux, rootless Podman (pasta) | pasta's network has no "only this host and port" mode; `--map-host-loopback` maps the host's whole loopback, `--no-map-gw` is the default. An internal Podman network lives in the rootless network namespace, so the host's proxy is not on it. | Needs a relay in the rootless namespace (a sidecar container on the internal network and on pasta), i.e. an image the agent ships and signs. |
| Windows, WSLc | The session has no host networking; its VM reaches the host only through WSL's own NAT or mirrored mode. | Needs a relay inside the session VM, as on macOS. |

The common shape is the dual-homed proxy (app containers only on an internal network, a proxy attached to both) that
Compose users build by hand, plus an agent-owned relay or sidecar where the runtime cannot reach the agent's own proxy.
It is recorded as **future work, a `proxied` container network** (`container.run` with `network = "allowlist"`): the
module's `allow` list, enforced by the agent's proxy for its containers, with no grant beyond the module's allowlist.
Until then the safe behaviour is the refusal above. Prior art:

- Docker: `network create --internal` gives containers no external connectivity, but "a container can still reach the
  gateway IP" ([docs](https://docs.docker.com/reference/cli/docker/network/create/)); the client's `proxies` setting
  only sets `HTTP_PROXY` and friends on new containers and enforces nothing
  ([docs](https://docs.docker.com/engine/cli/proxy/)). Enforcement must be a route, never an environment variable.
- Podman: pasta is the rootless default since 5.0; `--no-map-gw` is the default "to avoid direct access from container
  to host using the gateway address", `--map-host-loopback` maps the host's loopback
  ([podman-run](https://docs.podman.io/en/stable/markdown/podman-run.1.html),
  [passt](https://passt.top/builds/latest/web/passt.1.html)); `--network none` gives a namespace with no interfaces;
  internal bridge networks get no default route ([podman-network-create](https://docs.podman.io/en/latest/markdown/podman-network-create.1.html)).
- Kubernetes: a pod is egress-isolated once a NetworkPolicy with `Egress` selects it, and "forcing … traffic to go
  through a common gateway" is listed as something NetworkPolicy cannot do
  ([docs](https://kubernetes.io/docs/concepts/services-networking/network-policies/)); Istio says it "cannot securely
  enforce that all egress traffic actually flows through the egress gateways" without such a policy
  ([docs](https://istio.io/latest/docs/tasks/traffic-management/egress/egress-gateway/)). Cilium's egress gateway
  routes chosen CIDRs through gateway nodes ([docs](https://docs.cilium.io/en/stable/network/egress-gateway/egress-gateway/)).
  The lesson Oarbank follows: a proxy is a control only together with a deny of every other route.
- gVisor runs its own netstack and `--network=none` leaves only its loopback
  ([docs](https://gvisor.dev/docs/user_guide/networking/)); Kata bridges the pod's interface into the VM, so egress
  policy stays a host-side matter ([architecture](https://github.com/kata-containers/kata-containers/blob/main/docs/design/architecture/networking.md)).
- CI: GitHub-hosted runners describe no egress restriction
  ([docs](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)); restricting it takes a tool
  such as StepSecurity Harden-Runner's `egress-policy: block` with `allowed-endpoints`
  ([docs](https://docs.stepsecurity.io/harden-runner)). Buildkite's security checklist recommends least-privilege
  egress rules and warns that proxy variables alone do not force traffic through the proxy
  ([docs](https://buildkite.com/docs/platform/security/checklist)). Docker Desktop's air-gapped containers route
  container egress through a proxy or PAC on listed ports only (Docker Business;
  [docs](https://docs.docker.com/enterprise/security/hardened-desktop/air-gapped-containers/)).

## Host sessions use the same family

A host-session process (host-sessions.md) declares `network = "allowlist" | "open" | "none"` in its own
`[sandbox].host_session` table. `allowlist` uses the module's `allow` list through the agent's proxy; `none` is no
network; **`open` is the same grant**: it adds `host_session` to the version's `network_open` request (the sibling design
names the same key), is approved, shown and switched exactly as above: the same approval line ("OPEN NETWORK (any
address, not filtered by the agent) for: host sessions"), the same kill switch (`network.disable_open` turns open
networking off for host sessions too), the same `open_network` setting and managed key, and `network_disabled` when it
is off. The surfaces share one request key, one switch and one setting so that an owner has one place to see and stop
open networking on a node. (An earlier draft spelled the container grant `[sandbox] containers.network = "open"`; that
cannot be written, since `[sandbox].containers` is already the list of approved images, so the container surface is
`[sandbox.net] open = ["containers"]`.)

## After upgrading (no backward compatibility, but what changes)

Core 2.12 is not compatible with how 2.11 treated container networking, on purpose:

- An `egress-allowlist` (or `egress-any`) module whose containers used `network = true` gets
  `network_not_granted` after the upgrade: its containers now run with no network unless asked for differently. Jobs
  that need networked containers fail with the module's own error (the broker answer is the job's, not the node's).
- **How the owner fixes it:** the module author adds `open = ["containers"]` under `[sandbox.net]` and raises
  `requires.core` to `>=2.12` (the SDK's check says so); the owner installs that version and approves its grants,
  which now show open container networking as full trust. Until then, the module runs everything except networked
  containers.
- A module that only needs a few hosts from its containers should wait for the proxied container network (above) or
  fetch those inputs in its runner (through the allowlist) and mount them into the container.
- Nothing else changes: containers with `network = false` (the default), modules with `mode = "none"`, and every
  other grant behave as before.

## Verification

- Agent unit tests: the broker refuses `network = true` without the grant for each `mode` (`none`, `egress-allowlist`,
  `egress-any`), allows it with the grant, refuses with `network_disabled` under the switch and the setting; the run's
  argument shape is `--network none` unless granted and allowed.
- An end-to-end test on the fake runtime: an allowlist module's broker refuses networked runs, and a container run
  through the broker cannot reach a non-allowlisted local test server (the fake runtime honours `--network none` by
  refusing every connection the container would make), while the agent's proxy still serves the module's own process
  for its allowlisted (local) host.
- With a real runtime (macOS Colima, Linux Podman or Docker; gated on its presence like the other container tests): a
  container without the grant cannot connect to a local test server; with the grant it can.
- SDK: the model and schema accept `open = ["containers"]`, reject unknown or repeated scopes and `containers` for a
  module that declares no containers, require `requires.core >= 2.12`, and `oarbank-sdk check` warns when a module's
  containers would have no network (a network mode other than `none` without the grant) and flags the grant as full
  trust.

## Implementation status

Built on branch `rtc-netgrant` (core) and `rtc-netgrant` (SDK): the SDK model, schemas, spec and lint; the coordinator's
request key, approval text and full-trust marks, release entry, kill switch (operations, CLI `oarbank open-network`,
`GET /api/v1/open-network`, the node page's Network card), the `open_network` setting (settings table, ADMX policy);
the agent's broker refusals (`network_not_granted`, `network_disabled`), the `oarbank.network=open` label, and the
switch stopping a running container. Tested by the broker's unit tests (a fake runtime that honours `--network none`
and local test servers), the coordinator's tests and a live test gated on a real runtime
(`live_a_container_without_the_open_grant_reaches_no_local_server`: `OARBANK_LIVE_COLIMA=1` on macOS,
`OARBANK_LIVE_ENGINE=1` on Linux, with `--ignored`), which was not run on the development machine. The proxied
container network is not built.
