# macOS guests: a host session's commands run in a fresh macOS virtual machine

Status: approved on 23 Dec 2026, being built for core 2.14 and oarbank-sdk 1.10. Decisions D73–D77.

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

## What was proven

On a macOS 27.0.1 host (Apple silicon) with macOS 27.3.1 guests, each from a real host-session lease whose account never
logged in, with a small program of our own on Virtualization.framework:

- **Tests.** With no network device, an app-hosted Mac test and a Mac UI test passed in 32 s from start to result, an
  app-hosted iPad test and an iPad UI test in 72 s, with 8 GB. The clone takes no measurable time (APFS); the guest
  answers after 12 s. A simulator's first start in an image is slow (minutes) and made a UI test fail, so the image
  build warms it.
- **`allowlist`.** With a network device that leads nowhere, the system proxy and the proxy variables set, `git`, Swift
  Package Manager, `xcodebuild` and an app's own `URLSession` reached an allowed host through the attempt's proxy; every
  other host was refused, and a direct connection failed. Without the device, `URLSession` reports itself offline.
- **Memory.** The guest's process runs under the slot's account and its footprint is reported: 9 to 10 GB for an 8 GB
  guest.
- **An image with nobody at the screen.** Download, install and account in 10 minutes. Automation Mode asks for a
  password in a window in general, but not on the guest's first start, right after macOS made its account; set then, it
  carries into every clone.
- **No shared folder.** macOS counts a virtiofs mount as a network volume and asks a person before a program may read
  one. In a guest nobody watches, the first access waits for ever, and only an MDM profile in the guest could answer
  beforehand. The work directory is copied instead (D74).
- The account that runs a guest must own its files, and a clone counts in full against the slot's `home_max_gb`.

## Decisions

- **D73, a guest is an option of a host session.** A module names the images it may use, `host_session = { pool,
  network, guests = ["xcode"] }`, and picks one per command: `host_session.run(…, guest="xcode")`. Commands of one
  attempt may run on the slot's account and in its guest, so a job builds in the session and tests in the guest with the
  same work directory. Everything a host session needs (D64) holds unchanged: approval by digest, the owner-signed
  assignment, the pool, the kill switch, the managed policy. `guest_only = true` gives up commands on the host: the
  agent refuses a run without `guest`, and the approval says so. It is the lowest trust of the three.
- **D74, one program of ours runs it.** `/Library/Oarbank/bin/oarbank-macos-guest`, signed, with the
  `com.apple.security.virtualization` entitlement, started by the agent through the helper's ordinary `run`, as the
  slot's account. Its first `exec` clones the image into the session's home and starts the guest, which stays for the
  attempt; each `exec` runs one command and has its output and exit status. Ending the lease kills the account's
  processes and wipes its home (D67), so the guest and its clone end with it. The helper learns nothing about guests but
  one rule: the clone's unchanged size does not count against `home_max_gb`. Before each command, `exec` brings a copy of
  the work directory on the guest's own disk up to date over the virtio socket: it lists the directory, the guest
  answers what it lacks or no longer has as it was sent, and only that is read and sent. The guest's disk, and with it
  the slot's home, grows by the size of the copy.
- **D75, the network is the guest's hardware.** `none`: no network device. `allowlist`: a device whose every frame ends
  in our program, which answers only the lookup of a made-up router, so that macOS considers itself connected; the
  system proxy and the proxy variables name a port on the guest's loopback, forwarded over the virtio socket to the
  attempt's egress proxy. `open`: a NAT device, under the open network grant (D70). Commands, output and files never use
  the network. With `guest_only` this is exact; without it, the limits D66 discloses for the account still apply.
- **D76, images are built on the Mac that uses them.** `sudo oarbank-node macos-guest build <name>` makes one from
  Apple's restore image and the Mac's Xcode, with named simulator runtimes, each warmed by one start of a device of
  each kind it has (an iPhone and an iPad). Root-owned, under `/Library/Oarbank/guests/<name>/`. They are never
  uploaded or copied between Macs: they hold Apple's software. The result records the image's build id and its macOS
  and Xcode versions.
- **D77, limits.** The framework runs at most two macOS guests at once: a node with an image offers the pool
  `macos_guest` with two tokens, and a stage that uses a guest reserves one beside its host session. The stage's
  declared memory includes the guest and 2 GB for what runs it. A guest cannot be paused, so its stage is
  run-to-completion (D71). Apple silicon and macOS 27 or later.

## The contract

**Manifest** (SDK 1.10; `requires.core >= 2.14` when used):

```toml
[sandbox]
net = { mode = "egress-allowlist", allow = ["github.com"] }
host_session = { pool = "macos-ci", network = "allowlist", guests = ["xcode"], guest_only = false }

[[stages]]
name = "macos"
run_to_completion = true
requires.pools = { host_session = 1, macos_guest = 1 }
```

`guests`: up to 4 distinct names, `^[a-z][a-z0-9-]{0,31}$`, default none; `guest_only` needs `guests`. A stage reserves
`macos_guest` as exactly 1 and only together with `host_session` and `run_to_completion`, and only when the module names
`guests`. `macos_guest` is a core pool: never in `needs_pools`, never in a bootstrap or cleanup stage.

**Broker**, `host_session.run` gains `guest`: an image name from `guests`. Then:
- `argv` runs in the guest's graphical session as its user, looked up in the guest's `PATH`;
- `$OARBANK_WORK` is a copy of the work directory, made the same as the host's before each command: contents, permission
  bits, modification times, links as links, code signatures. A command may write in it; nothing comes back from there,
  and the next command finds the host's state again. Never copied: `.grants/`, `guest-out/`, `broker/` and `.guest-*` at
  its top, sockets, pipes, devices, and what the session's account cannot read, which is named on standard error;
- a command starts in `$OARBANK_SCRATCH`, a directory that lasts for the attempt, or, with `cwd` (a PortablePath), in that
  directory of `$OARBANK_WORK`;
- files left in `$OARBANK_OUT` are copied, after the command, to `guest-out/` in the work directory. Absolute paths,
  `..`, links and special files are refused and named in the answer's `out_refused`;
- `env`, `timeout_s`, `stdin`, `stream` as before; `share` is refused (`bad_share`).

The answer gains `guest: {image, build, macos, xcode}` and `out: [paths]`. New errors: `guest_not_granted` (the image is
not in the request, or the stage holds no `macos_guest`), `guest_required` (`guest_only`), `guest_image_missing`,
`guest_unavailable` (it did not start, or ended). `status.host_session` gains `guests: [{image, build, macos, xcode}]`
and `guest_only`.

**Node facts.** `host_session` gains `guests: [{name, build, macos, xcode, runtimes: [..], built_at, bytes}]`, read from
each image's `image.json`; a node with any image whose files are complete offers the pool `macos_guest: 2`.

**Coordinator.** Placement: a job of a stage that reserves `macos_guest` needs a node that has every image the module's
version names; otherwise `MACOS_GUEST_IMAGE_MISSING` (which image, which nodes lack it). The approval line of the host
session names the images, and with `guest_only` reads "in fresh macOS virtual machines only". The node page and
`oarbank host-session list` show the images.

**`oarbank-macos-guest`** (what the agent runs through the helper, as the slot's account):

```
oarbank-macos-guest exec --image-dir DIR --memory-gb N --cpus N --network none|allowlist|open [--proxy-port P]
                         --work DIR [--cwd REL] [--timeout-s N] [--env-file F] [--out DIR --out-report F] -- ARGV...
```

It starts the guest if none runs for this account (the clone and a control socket in `$HOME/.oarbank-guest/`), runs
one command, and relays stdin, stdout and stderr. `--env-file` is a JSON object, never on the command line. `--out`
and `--out-report` go together. The report, `{"exit_code"?, "signal"?, "timed_out", "out": [names], "out_refused":
[names]}`, exists exactly when the command ran, whatever its status, so its absence with exit 125 means the guest is
unavailable and a command's own 125 is not mistaken for it. A command past `--timeout-s` (counted from its start, not
the guest's) is ended, the program exits 124 with `timed_out`, and the guest stays. One attempt has one guest: another
image is refused, and a guest that ended is not started again, which would silently lose `$OARBANK_SCRATCH`. The copy
of the work directory comes before that time starts. An image whose agent speaks another protocol than the program is
refused with 125 and "rebuild the image". A *host* command that runs out of time ends the whole session (D67), its
guest included.

**An image directory** holds `image.json` (`{"contract": 1, "name", "build", "macos", "macos_build", "xcode",
"runtimes", "built_at", "hardwareModel", "machineIdentifier", "bytes"}`), `disk.img` and `nvram.bin`. Files 0644, the
directory 0755, root's; written beside and renamed into place, `image.json` last.

**Administrator commands** (`sudo oarbank-node macos-guest …`): `build <name> [--xcode PATH] [--runtime ios|watchos|…]…
[--ipsw PATH] [--disk-gb N]`, `list [--json]`, `remove <name>`.

## Failure and abuse

| What could go wrong | What stops it |
|---|---|
| A guest escapes the network mode | no route out of the guest in `none` and `allowlist`: it has no device, or one that ends in our program |
| A module changes the image | the image is root's and read-only; an attempt writes its own clone |
| A guest changes the host's work directory | it has a copy, from which nothing comes back |
| One job sees another's data | a clone per attempt, deleted with the slot's home |
| A guest outlives its job | the helper kills every process of the account and quarantines the slot if one stays |
| Guest output overwrites host files | copied into `guest-out/` of the work directory only, links, special files and escaping names refused |
| The Mac runs out of memory | full reservation at the start, two guests at most, the memory guard ends the attempt |
| macOS or Xcode is updated | the image keeps its versions, which each result records; the node says when they differ from the host's |

## Verification

A new invariant: a guest runs only under a live attempt holding a slot, and no clone outlives its attempt. Model-tested
with the slot machine of D67 (agent loss, helper restart, failed cleanup). On a real Mac: each network mode from inside
the guest, the kill switch while a guest runs, two guests at once and a third refused, and the four sample tests.

## Not included

Intel Macs, Linux or Windows guests, guests shared between attempts, a paused guest, and images fetched from anywhere.
