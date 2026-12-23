# macOS guests: a stage's commands run in a fresh macOS virtual machine

Status: **proposed**, not built. Decisions D73–D77 below take effect when the owner approves them. Aimed at core 2.14
and oarbank-sdk 1.10.

## The problem

A host session ([host-sessions.md](host-sessions.md)) builds Apple software and runs unit tests, but it has no
graphical login, so two kinds of test cannot run in one:

- a Mac test hosted by its app, or any `xcodebuild test` on the Mac: macOS loads the service Xcode's test runner needs
  (`com.apple.testmanagerd`) only in a graphical session (`LimitLoadToSessionType`: `Aqua`, `LoginWindow`);
- a Mac UI test (XCUITest): it needs the same, and Automation Mode, which macOS turns on without a person only after an
  administrator has authenticated on that machine once. No MDM payload, restriction or command does it.

Giving the pool's accounts a graphical login was tried and dropped: a second login through Screen Sharing works, but
Setup Assistant holds the session until someone goes through it (Find My of the whole Mac among its steps), macOS then
names the wrong account as the console user, which host protection reads, and Automation Mode stays a password on every
Mac.

## What was proven (macOS 27.0.1 host, macOS 27.3.1 guest, Apple silicon)

- In a clone of one image, an app-hosted Mac test, a Mac UI test, an app-hosted iPad test and an iPad UI test passed,
  with Automation Mode enabled once, in the image.
- From a real host-session lease, whose account never logged in, a clone started without a login keychain, answered
  after 8 s and passed both Mac tests; 34 s from lease to result. The clone itself took no measurable time or space
  (APFS).
- The account that runs a guest must own the guest's files.

## Decisions

- **D73, a macOS guest is a grant of its own.** A module may request `[sandbox].macos_guest = { image, network }`; a
  stage that uses it reserves `macos_guest` (`requires.pools = { macos_guest = 1 }`) and declares its memory and cores
  like any other. The runner asks the agent, through its broker, to run commands **in the guest** and never gets a
  command on the host. That is less trust than a host session, not more: the module's commands have a whole Mac of
  their own, which is deleted, and none of the owner's. A module may hold both grants (build in a host session, test in
  a guest). The checks are those of D64: approval by digest, the owner-signed node statement, a pool on the node, the
  kill switch and the managed policy.
- **D74, who runs it.** A guest runs as a slot account of a host-session pool, through the root helper, and holds that
  slot for its attempt. What runs there is one signed program of ours, `oarbank-macos-guest`, with Apple's
  `com.apple.security.virtualization` entitlement and nothing of the module's. It uses Virtualization.framework
  directly; no third-party VM tool is bundled. Ending the lease ends the guest: the helper kills the account's
  processes and wipes its home, where the clone lives (D67). No new cleanup is needed.
- **D75, the network, exact in every mode.** pf cannot see a guest's NAT traffic by account (D66), so the mode is
  decided by what hardware the guest has:
  - `none`: no network device. There is nothing to filter.
  - `allowlist`: no network device either. The guest's system proxy is a port on its own loopback, forwarded over the
    virtio socket to the attempt's egress proxy, which enforces `sandbox.net.allow` as for the runner. A program that
    ignores the system proxy reaches nothing.
  - `open`: a NAT device; the open network grant (D70), its approval line and its kill switch.

  Commands, output and files use the virtio socket in every mode, never SSH or the network.
- **D76, images are built on the Mac that uses them.** `sudo oarbank-node macos-guest build <name>` makes an image from
  Apple's own restore image and the Mac's installed Xcode, with the simulator runtimes named, one auto-login account
  with a random password, Automation Mode enabled and our guest agent installed. It is stored root-owned and read-only
  under `/Library/Application Support/Oarbank/guests/<name>/<digest>` and the node reports name, digest, macOS and
  Xcode versions. Images are never uploaded, copied between Macs or published: they hold Apple's software. A stage names
  an image, not a digest; the result records the digest. A new build replaces the image for later attempts, and an old
  one goes when no attempt uses it.
- **D77, limits.** At most two guests run on a Mac at once, which the framework enforces; the node offers
  `min(2, slots)` tokens of the pool. A guest's memory is the attempt's declared memory and counts in full from
  its start. A guest is not paused or lowered: a stage that uses one is run-to-completion (D71).

## For a module

```toml
[sandbox]
net = { mode = "egress-allowlist", allow = ["github.com"] }
macos_guest = { image = "xcode", network = "none" }       # network: none (default), allowlist, open

[[stages]]
name = "mac-ui-tests"
run_to_completion = true
requires.pools = { macos_guest = 1 }
```

The broker verb `macos_guest.run` takes `argv`, `cwd`, `env`, `timeout_s`, `stdin` and `stream` and answers like
`host_session.run`. Commands run in the guest's graphical session, as its user. The guest starts with the first run
and lasts until the attempt ends. The job's work directory is mounted read-only in the guest, without `.grants/`; the
guest works on its own disk, and what a command leaves in `$OARBANK_OUT` is copied back to the work directory after
each run. Names in it are untrusted: absolute paths, `..` and links are refused.

## To prove before building the rest

Each is a small experiment. A failure changes the design.

1. `oarbank-macos-guest`, using the framework directly, starts a guest from a lease (the proof above used Tart).
2. A guest with no network device passes the Mac and iPad UI tests, commanded over the virtio socket.
3. With `allowlist`, Swift Package Manager and `xcodebuild` fetch an allowed host through the system proxy, and a
   direct connection fails.
4. The guest's memory shows up under the slot's account, so the memory guard and accounting see it.
5. An image builds with nobody at the screen. The open point is Automation Mode: enabling it in the pilot's guest
   asked for no password, for a reason not yet known; Apple says 27.3 asks in the graphical session.
6. The iPad tests run from a lease, and how much memory they need (8 GB was tight in the pilot).

## Failure and abuse

| What could go wrong | What stops it |
|---|---|
| A module escapes the network mode | no device in `none` and `allowlist`; the module cannot run its own VM, having no host command |
| A module changes the image | the image is root's and read-only; an attempt writes its own clone |
| One job sees another's data | a clone per attempt, deleted with the slot's home |
| A guest outlives its job | the helper kills every process of the account and quarantines the slot if one stays |
| Guest output overwrites host files | copied by the agent into the work directory only, links and escaping names refused |
| The Mac runs out of memory | full reservation at the start, two guests at most, the memory guard ends the attempt |
| macOS or Xcode is updated | the image keeps its versions, which each result records; the node says when they differ from the host's |

## Verification

A new invariant: a guest runs only under a live attempt holding a slot, and no clone outlives its attempt. Model-tested
with the slot machine of D67 (agent loss, helper restart, failed cleanup). On a real Mac: each network mode from inside
the guest, the kill switch while a guest runs, two guests at once and a third refused, and the four sample tests.

## Order of work

1. The six proofs.
2. The guest program, the guest agent and the image build.
3. Helper, agent and broker; the coordinator's grant, placement and reason codes; the console and CLI.
4. SDK 1.10, docs, and the CI module's own change to use it, made by its owner.

Not included: Intel Macs, Linux or Windows guests, guests shared between attempts, and images fetched from a registry.
