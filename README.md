<p align="center">
  <img src="docs/assets/logo.svg" width="96" height="96" alt="Oarbank logo: three oars dipping into blue water">
</p>

<h1 align="center">Oarbank</h1>

<p align="center"><a href="README.md">English</a> | <a href="README.zh-CN.md">简体中文</a> | <a href="README.ja.md">日本語</a></p>

<p align="center"><b>Spread batch jobs across the computers you already own.</b><br>
A self-hosted job queue for your Macs, Linux machines and Windows PCs: one coordinator, a node on every computer,
the owner's own work first, every job in the operating system's sandbox.</p>

<p align="center"><sub><b>Source-available, not open source:</b> free for personal and noncommercial use under
<a href="LICENSE.md">PolyForm Strict 1.0.0</a>; commercial use needs a licence (<a href="#licence">see below</a>).
The <a href="https://github.com/roeehrl/oarbank-sdk">module SDK</a> is open source under Apache-2.0.</sub></p>

<p align="center">
  <a href="https://github.com/roeehrl/oarbank/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/roeehrl/oarbank/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE.md"><img alt="Licence: PolyForm Strict 1.0.0 (source-available)" src="https://img.shields.io/badge/licence-PolyForm%20Strict%201.0.0-blue"></a>
  <a href="https://github.com/roeehrl/oarbank-sdk"><img alt="SDK: Apache-2.0" src="https://img.shields.io/badge/SDK-Apache--2.0-green"></a>
  <img alt="Platforms: macOS, Linux, Windows" src="https://img.shields.io/badge/nodes-macOS%20%C2%B7%20Linux%20%C2%B7%20Windows-555">
</p>

<p align="center">
  <a href="https://docs.codonic.dev/oarbank/">Docs</a> ·
  <a href="https://docs.codonic.dev/oarbank/get-started">Get started</a> ·
  <a href="https://docs.codonic.dev/oarbank/concepts/how-oarbank-works">How it works</a> ·
  <a href="https://docs.codonic.dev/oarbank/build/tutorial">Build a module</a> ·
  <a href="https://docs.codonic.dev/oarbank/operate/troubleshooting">Troubleshooting</a> ·
  <a href="https://codonic.dev/apps/oarbank">Product page</a>
</p>

<p align="center">
  <a href="https://codonic.dev/apps/oarbank">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-fleet-dark.png">
      <img src="docs/assets/hero-fleet-light.png" width="800" alt="The Oarbank console's Fleet page: three nodes, Studio on macOS, Workstation on Windows and build-box on Linux, all active and certified for the bench and toy modules. Workstation and build-box are busy with a 90-job bench sweep; Studio's user is present, so Studio takes no fleet work.">
    </picture>
  </a>
  <br>
  <sub>The console with a made-up demo fleet. <a href="https://codonic.dev/apps/oarbank#inside">Watch the 20-second clip on codonic.dev</a>.</sub>
</p>

> **Release 2.13.13**, a fix release for 2.13, is out: the periodic certification check no longer ends running jobs, a host-session slot can be cleaned where macOS guards an account's folders, an `open` host session reaches its own loopback listeners, a busy host-session job keeps its lease, a host-session slot is clean again after a job that used TLS or Xcode, a large machine holds back at most 4 GB of memory from jobs,
> a session reaches its work and shared data directories by
> path and gets its network modes on macOS 27 (2.13.3), a job that
> sets its own cpu and memory keeps the pools its stage reserves (2.13.2), and `oarbank-node leave` (2.13.1) clears root's update trust, so a
> machine moved to another coordinator trusts the new fleet's owner keys ([changelog](CHANGELOG.md) if you already moved
> one). In 2.13 you declare a Mac's host-session pools (the pooled local accounts a module runs Xcode,
> the Simulator and VM tools in) from the console or the CLI, signed with your owner key and applied on the Mac by a
> root job, with no per-Mac setup; the container VM starts on demand by default, so an idle Mac keeps its memory; and a
> protection rule's log phase can read several fields. It also fixes host-session accounts being quarantined at their
> first clean in 2.12. **Read the [changelog](CHANGELOG.md) before you upgrade:** the `containers` default changed, and
> since 2.12 containers of modules without the open network grant get no network.
> Installers (macOS pkg for Apple silicon and Intel, deb and rpm, Windows MSI), one-line installers and native
> coordinator installers are on the [release page](https://github.com/roeehrl/oarbank/releases/tag/v2.13.13). [Get
> started](https://docs.codonic.dev/oarbank/get-started) walks through the setup.

## What it does

- **Runs one queue on all your computers.** A coordinator on a Mac, a Linux machine or a Windows PC hands jobs to nodes on macOS
  (Apple silicon and Intel), Linux (x86_64 and arm64, systemd, glibc 2.39+) and Windows 10 and 11 (x64 and ARM64). A job goes to a node with
  the CPU, memory and tools it needs; a node that sleeps or leaves gives its work back.
- **Keeps each computer's own work first.** Every node has a memory guard and per-node caps on cores, memory, jobs and
  hours, all off until you set them. Nodes also take fewer jobs while someone is at the computer, follow rules for the
  apps and processes you name, and back off on battery, and on macOS and Linux when hot.
- **Sandboxes every job.** Seatbelt on macOS, Landlock and seccomp on Linux, AppContainers on Windows. A job reads its
  own inputs, writes its own folder, and reaches only the network hosts, host tools, GPU and containers you approved for
  that module version.
- **Certifies nodes before their results count.** A node runs each module's doctor and golden jobs (jobs with known
  answers) first. Replicas on other nodes catch one that drifts, and a node that went quiet can't hand in a stale answer.
- **Runs any kind of batch work as a module.** Parameter sweeps, simulations, renders, benchmarks, test matrices. A
  module is a bundle built with the open-source [Oarbank SDK](https://github.com/roeehrl/oarbank-sdk) (Apache-2.0), with
  its own console pages.
- **Runs long-lived work too.** A module workload is a daemon you assign to nodes, with one seat per identity, and it
  can accept connections from the internet: the node opens the router port itself and checks it from outside.
- **Answers to you only.** Nodes join with a join code that pins your coordinator's keys, and talk to it over mutual TLS. Releases,
  agent updates and coordinator moves need your signature as the owner, and every change is an audited operation.

### Start a campaign; its jobs spread to every node

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/campaign-dark.png">
  <img src="docs/assets/campaign-light.png" width="800" alt="A finished bench campaign in the console: three jobs, one each from Workstation (windows-arm64), Studio (darwin-arm64) and build-box (linux-arm64), with its history from campaign_created to campaign_done.">
</picture>

A campaign is a set of jobs you start together, from the console or with `oarbank`. The coordinator leases each job to
a certified node with room for it and records who ran what.

### Name the apps that matter; fleet work steps aside

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/protection-dark.png">
  <img src="docs/assets/protection-light.png" width="800" alt="Protection on Studio: the fleet_first, moderate and strict_yield modes, and a rule named writing that pauses all fleet work while TextEdit is the frontmost app.">
</picture>

Host protection is set by the owner, per node, and modules can never loosen it. It only ever acts on the fleet's own
jobs (reserve, cap, lower, pause, evict); nothing in it can signal one of your processes. It runs on macOS, Linux and
Windows: rules match your processes by path, name or arguments (and on macOS by code-signing identity or app bundle),
trigger on their CPU, memory or GPU use or on the app in front, and step fleet work aside while someone uses the
machine.

### Install a module, approve its grants, certify it on one node, then promote

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/modules-dark.png">
  <img src="docs/assets/modules-light.png" width="800" alt="The Modules page: bench 2.3.0 and toy 0.1.0 ready, the lifecycle (bundles by digest, nothing enabled on install, canary then promote, rollback keeps the previous version), and each module's integrity check.">
</picture>

Nothing is enabled on install. You review a bundle's sandbox grants, try it on one node (canary), then promote it to
the fleet; a rollback keeps the previous version.

### Modules bring their own console pages

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/module-page-dark.png">
  <img src="docs/assets/module-page-light.png" width="800" alt="The toy module's own page in the console: 21 results and a table of checked sums, each computed by the module and checked against n(n-1)/2.">
</picture>

The SDK's UI contract lets a module add pages, panels and actions to the console without touching the core. `toy`,
the reference module above, sums integers and checks each answer.

## Install

Download the packages for your computers from the [2.13.13 release](https://github.com/roeehrl/oarbank/releases/tag/v2.13.13), check the
[Requirements](https://docs.codonic.dev/oarbank/operate/requirements), and follow
[Get started](https://docs.codonic.dev/oarbank/get-started) or [docs/install.md](docs/install.md). To build the
packages yourself: `scripts/package-macos.sh`, `scripts/package-linux.sh`, `scripts/package-windows.ps1` for agents;
`build-coordinator` followed by `package-coordinator` for the coordinator (see [docs/install.md](docs/install.md)).

Install the coordinator package (`.pkg`, `.deb`/`.rpm`, or `.msi`) for your platform. Open **Oarbank Coordinator**
from Applications or your application menu (**Oarbank Coordinator** in Windows Start). Click its menu bar or tray icon and choose **Open web app**. Its browser wizard asks for the address your nodes will reach,
your administrator name and password. Scan the displayed QR code with your authenticator, then enter its current six-digit code. If you reopen pending setup, your address and account are saved; enter the original password to continue. It creates and pins your primary and backup
owner signing keys. Installing the package alone does not configure or start a fleet.

After setup, open the console and choose **Add machine…** on the Fleet page. It makes a join code and shows, for each
operating system, the installer to download and what to run. The coordinator needs its own node too if you want it
to execute jobs.

Install the node package on each computer (the macOS pkg, the deb or rpm, or the Windows MSI); it asks nothing. Then
paste the code into **Oarbank Node**, which opens after a desktop install, or run `sudo oarbank-node join` over SSH.
MDM, Intune and Ansible deployments give the code through managed policy instead. The node checks that the code's
coordinator is really yours, joins, installs its release, runs each module's doctor and golden jobs, and takes work.

**With an AI agent.** The [Oarbank skill](https://github.com/roeehrl/oarbank-sdk/tree/main/skills/oarbank) lets
Claude Code, Codex and other coding agents help you install, run, troubleshoot and build modules, reading the current
docs and asking before they change anything: `npx skills add roeehrl/oarbank-sdk --skill oarbank -g`, or the
`oarbank@codonic` plugin. Every agent's steps are in
[Use Oarbank with an AI agent](https://docs.codonic.dev/oarbank/get-started#use-oarbank-with-an-ai-agent).

## How it works

| Piece | Runs on | What it does |
|---|---|---|
| `oarbankd` | the coordinator | state (SQLite), leases and fencing, dispatch, certification with golden jobs, campaigns, the module store, the internal CA for agents' mutual TLS, the admin API with its hash-chained audit log, accounts (password + TOTP, passkeys, tokens), alerts |
| `oarbank-console` | the coordinator | the browser console, a read-only process; every change is an operation forwarded to `oarbankd` |
| `oarbank-agent` (Rust) | every node | enrollment, releases, sandboxed doctors and jobs, host protection, module services, the container broker, following coordinator moves |
| `oarbank-launcher` (Rust) | every node | runs the agent under the service manager and owns which version runs (side-by-side updates, rollback) |
| `oarbank` | anywhere | the command line over the admin API |

Nodes ask the coordinator for work; the coordinator never reaches into a node. Agents update themselves through your
coordinator, one node first, and a build that doesn't come up healthy within ten minutes rolls back on its own. The
coordinator itself can move to another of your computers: the new one installs a standby from a build you signed,
takes over after a time lock you choose, and every node verifies the move and follows it.

More: [How Oarbank works](https://docs.codonic.dev/oarbank/concepts/how-oarbank-works) ·
[docs/design/architecture.md](docs/design/architecture.md) (including [what is not built yet](docs/design/architecture.md#not-built-yet)) ·
[docs/protocol.md](docs/protocol.md) · [docs/release-signing.md](docs/release-signing.md) ·
[docs/verification.md](docs/verification.md)

## How it treats your data

- **No Codonic service in the path, no account, no telemetry, no crash reporting.** Oarbank runs on your computers
  and your network: a LAN, Tailscale, ZeroTier or any VPN.
- **Your data stays where you run it.** The coordinator keeps its database, accounts, module store, results and logs
  on its own computer; each node keeps its keys, caches and job folders on itself.
- **Nodes send only what scheduling needs** to your coordinator: hardware facts, load, host protection's decisions and
  job results. The coordinator announces itself on the local network so nodes can find it; you can turn that off.
- **The internet only where you point it:** the hosts and container images you approved for a module (used from
  inside its sandbox), dataset origins you register, a rescue location for coordinator moves, and a notification
  server if you turn notifications on.

## Why not …?

| | Good at | Why you might pick Oarbank instead |
|---|---|---|
| **GNU parallel / ssh loops** | Zero setup; perfect for a one-off batch on machines you're not using | No scheduling around each machine's own load, no retries or result checks across machines, no Windows nodes |
| **Ray** | Python-native distributed computing, from a laptop to big clusters | Cluster-first: no host protection for machines people work on, and your code is written against Ray. Oarbank runs existing programs as modules |
| **HTCondor / BOINC** | Proven cycle scavenging for campuses and volunteer computing, at very large scale | Built for institutions; heavier to set up and run for a handful of personal machines |
| **Slurm / Nomad** | Data-centre and server scheduling | Assume dedicated servers; no notion of "someone is using this computer right now" |
| **Celery / RQ** | Task queues inside your own application | You run the broker and the workers and write the tasks; no sandbox and no node certification |
| **Cloud batch** (AWS Batch and friends) | Elastic capacity on demand | Costs money per hour, and your data leaves your machines |

Oarbank is a good fit for **2 to about 20 mixed computers** you own and use, running work that splits into independent
jobs. If you already run a cluster scheduler on dedicated servers, keep it.

## FAQ

**Can I install it today?** Yes: the [2.13.13 release](https://github.com/roeehrl/oarbank/releases/tag/v2.13.13) has the installers for macOS, Linux and Windows.
[Get started](https://docs.codonic.dev/oarbank/get-started) has the requirements and the steps.

**What do I need?** Two or more computers that can reach one another: a Mac, a Linux machine or a Windows PC for the
coordinator (it can be a node too), and Macs, Linux machines or Windows PCs as nodes.

**Will it slow my computer down?** It is built not to: the memory guard stops taking jobs when free memory runs low and
evicts the fleet's jobs if it keeps falling, and caps limit cores, memory, jobs and hours. It also yields to the person
at the computer and to the apps you name, on macOS, Linux and Windows.

**Can a job read my files?** No. Every job runs in the operating system's sandbox and reads only its inputs and its
module, and writes only its own folders. Network hosts, host tools, the GPU and containers are grants you approve per
module version. Containers run on the agent's own runtime (a Colima VM on macOS, rootless Podman on Linux, a WSL
containers session on Windows) and see only the job's folders.

**What happens if a node goes offline mid-job?** Its lease runs out and the coordinator gives the job to another
node. An answer from the lost lease is not counted.

**Is it open source?** No. The core is source-available under PolyForm Strict 1.0.0: you can read all of it, run it
and audit it, but not sell it, change it or redistribute it outside a contribution. The
[SDK](https://github.com/roeehrl/oarbank-sdk) is open source under Apache-2.0, so anyone can build, change and share
modules.

**Who can use it for free?** Anyone for personal use (hobby projects, home labs, study, research for public knowledge)
with no anticipated commercial application, and charities, schools and universities, public research organisations
and government bodies, whatever their funding. See [the licence](LICENSE.md) for the exact terms.

**Can my company use it?** Yes, with a commercial licence from Codonic: write to support@codonic.dev.

## Contributing

Issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first: it grants the permission to fork
and change the code for the purpose of contributing, and you sign the
[Contributor License Agreement](CLA.md) once, with a comment on your first pull request (you keep the copyright in
your work). Open an issue before anything
larger than a small fix. Security problems go to the [Security tab](https://github.com/roeehrl/oarbank/security/advisories/new) or support@codonic.dev, not to a public issue: see [SECURITY.md](SECURITY.md).

```bash
uv sync --extra dev
uv run pytest --ignore=tests/rust            # coordinator: unit, HTTP, console, protection, modules, simulation
(cd rust && cargo test --workspace)          # agent, launcher and protection crates
uv run pytest tests/rust                     # the agent end to end against real oarbankd processes
```

New kinds of work belong in modules, not in the core: start with the SDK's
[tutorial](https://docs.codonic.dev/oarbank/build/tutorial) and check your module with `oarbank-sdk conform`.

## Licence

Oarbank's core is **source-available** under the [PolyForm Strict License 1.0.0](LICENSE.md): free for personal and
noncommercial use. Commercial use needs a licence from Codonic: write to support@codonic.dev. The
[module SDK](https://github.com/roeehrl/oarbank-sdk) is open source under the **Apache License 2.0**.

Oarbank and the Oarbank logo are trademarks of Codonic Dev, LLC. macOS, Windows and other product names are trademarks
of their owners and are named only to describe compatibility.

