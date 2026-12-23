//! `oarbank-node` (docs/design/node-enrollment.md, "oarbank-node"): the node's own command line, the launcher under a
//! second name. `join` reads a code from a hidden prompt, standard input or a file (never from the command line), runs
//! the agent's checks, stages the code for the service through the install plan, and follows the status document until
//! the node joined, waits for approval, or failed with a stable code. `check`, `status`, `leave` and `doctor` read the
//! same document; `policy-apply` is what macOS's managed-policy job runs.

use crate::container_support;
use crate::setup::{self, SetupOpts};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const USAGE: &str = "usage: oarbank-node join [--code-stdin | --code-file PATH | --coordinator URL] [--scope system|personal]
                         [--containers] [--name NAME] [--wait SECONDS | --no-wait] [--no-input] [--json] [--force]
       oarbank-node check [--code-stdin | --code-file PATH | --coordinator URL] [--json]
       oarbank-node status [--json] [--follow]
       oarbank-node leave
       oarbank-node doctor [--json]
       oarbank-node host-session-pool create <pool> --slots N [--home-max-gb G] [--modules m1,m2] [--dry-run]
       oarbank-node host-session-pool list [--json] | remove <pool> [--force] [--dry-run] | repin
       oarbank-node macos-guest build <name> [--xcode PATH] [--runtime ios|watchos|tvos|visionos]... [--ipsw PATH] [--disk-gb N]
       oarbank-node macos-guest list [--json] | remove <name>
       (pools the coordinator declares, origin declared, are applied by root's job: oarbank-launcher host-session-reconcile --once [--dry-run])";

/// A directory removed when this is dropped: on every way out of its scope, an error or a panic included.
struct RemovedOnDrop(PathBuf);

/// A new directory `<temp>/<prefix>-<pid>-<n>`, made here (never one that existed: `mkdir`, not `mkdir -p`) and
/// owner-only from its creation.
fn private_temp_dir(prefix: &str) -> Result<PathBuf> {
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    let base = std::env::temp_dir();
    for n in 0..100 {
        let d = base.join(format!("{prefix}-{}-{n}", std::process::id()));
        match b.create(&d) {
            Ok(()) => return Ok(d),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| d.display().to_string()),
        }
    }
    bail!("no free name for a private directory in {}", base.display())
}

impl Drop for RemovedOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A failure with its status code and exit code (node-enrollment.md, "Error codes").
struct Fail {
    code: String,
    message: String,
    exit: i32,
}

fn fail(code: &str, message: impl Into<String>, exit: i32) -> Fail {
    Fail { code: code.into(), message: message.into(), exit }
}

fn exit_for(code: &str) -> i32 {
    match code {
        "E_CODE_FORMAT" => 2,
        "E_CODE_EXPIRED" | "E_CODE_USED" | "E_CODE_REVOKED" | "E_CODE_UNKNOWN" | "E_APPROVAL_DENIED" => 4,
        "E_TLS_PIN_MISMATCH" | "E_IDENTITY" => 5,
        "E_DNS" | "E_TCP" | "E_NOT_ACTIVE" | "E_CLOCK_SKEW" => 6,
        "E_ALREADY_JOINED" => 7,
        "E_PRIVILEGE" => 8,
        _ => 1,
    }
}

/// Where rows, states and the result go: the terminal (text or JSON lines) and the join window's progress file.
struct Out {
    json: bool,
    progress: Option<std::fs::File>,
}

impl Out {
    fn emit(&mut self, v: Value, text: &str) {
        if self.json {
            println!("{v}");
        } else if !text.is_empty() {
            println!("{text}");
        }
        if let Some(f) = &mut self.progress {
            let _ = writeln!(f, "{v}");
            let _ = f.flush();
        }
    }
    fn row(&mut self, r: &Value) {
        let t = format!("  {:<5} {:<9} {}", if r["ok"] == true { "ok" } else { "FAIL" }, r["row"].as_str().unwrap_or(""),
                        r["detail"].as_str().unwrap_or(""));
        self.emit(json!({"type": "row", "row": r["row"], "ok": r["ok"], "detail": r["detail"]}), &t);
    }
    fn state(&mut self, s: &Value, text: &str) {
        self.emit(json!({"type": "state", "status": s}), text);
    }
    fn done(&mut self, r: Result<Value, Fail>) -> i32 {
        match r {
            Ok(v) => {
                let text = v["message"].as_str().unwrap_or("").to_string();
                self.emit(json!({"type": "result", "ok": true, "exit": 0, "detail": v}), &text);
                0
            }
            Err(f) => {
                self.emit(json!({"type": "result", "ok": false, "exit": f.exit, "code": f.code, "message": f.message}), "");
                if !self.json {
                    eprintln!("{} ({})", f.message, f.code);
                }
                f.exit
            }
        }
    }
}

struct Opts {
    rest: Vec<String>,
}

impl Opts {
    fn has(&self, f: &str) -> bool {
        self.rest.iter().any(|o| o == f)
    }
    fn val(&self, f: &str) -> Option<String> {
        self.rest.iter().position(|o| o == f).and_then(|i| self.rest.get(i + 1)).cloned()
    }
}

fn agent_bin() -> Result<PathBuf> {
    let me = std::fs::canonicalize(std::env::current_exe()?)?;
    Ok(me.with_file_name(format!("oarbank-agent{}", std::env::consts::EXE_SUFFIX)))
}

/// The scope this machine's node uses: macOS has two (the console user's agent, or the system service); Linux and
/// Windows install the system service.
fn default_scope(o: &Opts, code_system: bool) -> String {
    if let Some(s) = o.val("--scope") {
        return s;
    }
    if !cfg!(target_os = "macos") {
        return "system".into();
    }
    if setup::privileged() && (code_system || installed_scope().as_deref() != Some("personal")) {
        "system".into()
    } else {
        "personal".into()
    }
}

/// The scope a node is installed in, if any (macOS: a LaunchDaemon is the system service).
fn installed_scope() -> Option<String> {
    if !cfg!(target_os = "macos") {
        return Some("system".into());
    }
    if Path::new(&format!("/Library/LaunchDaemons/{}.plist", crate::LABEL)).exists() {
        return Some("system".into());
    }
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    home.join(format!("Library/LaunchAgents/{}.plist", crate::LABEL)).exists().then(|| "personal".into())
}

fn read_status(home: &Path) -> Value {
    std::fs::read(setup::status_file(home)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null)
}

fn joined_to(home: &Path) -> Option<String> {
    let st = read_status(home);
    let cfg: Value = std::fs::read(home.join("agent.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null);
    let has_cert = home.join("keys").join("node.pem").exists();
    let joined = matches!(st["state"].as_str(), Some("joined" | "connected" | "offline")) || has_cert;
    joined.then(|| cfg["coordinator"].as_str().or(st["coordinator"].as_str()).unwrap_or("").to_string())
}

/// The code, from a file, standard input, or a hidden prompt on the terminal.
fn read_code(o: &Opts) -> Result<String, Fail> {
    if let Some(f) = o.val("--code-file") {
        return std::fs::read_to_string(&f).map(|s| s.trim().to_string())
            .map_err(|e| fail("E_CODE_FORMAT", format!("reading {f}: {e}"), 2));
    }
    if o.has("--code-stdin") || (!std::io::stdin().is_terminal() && !o.has("--no-input")) {
        let mut s = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut s).map_err(|e| fail("E_CODE_FORMAT", e.to_string(), 2))?;
        return Ok(s.trim().to_string());
    }
    if o.has("--no-input") {
        return Err(fail("E_CODE_FORMAT", "no join code: give --code-stdin or --code-file (--no-input never prompts)", 2));
    }
    prompt_hidden().map(|s| s.trim().to_string()).map_err(|e| fail("E_CODE_FORMAT", e.to_string(), 2))
}

const PROMPT_HIDDEN: &str = "Join code (input hidden): ";
const PROMPT_SHOWN: &str = "Join code (this terminal cannot hide it; it shows as you paste): ";

/// The code from the terminal with its echo off, checked: when the terminal does not take it, the prompt says the code
/// will show rather than claim it is hidden.
///
/// The echo turned off is the one of this process's terminal. That hides the code when the terminal is the person's,
/// or a pseudo-terminal whose relay puts the person's terminal in raw mode: sudo with use_pty (the default since
/// 1.9.14) does so when its own standard input is the terminal, as in `sudo oarbank-node join`. It cannot reach a
/// terminal further out, and nothing here can tell: under `curl ... | sudo sh` sudo's standard input is the pipe, so it
/// leaves the person's terminal echoing while the command runs on sudo's pseudo-terminal, and a hidden prompt there
/// shows the paste. That case does not reach this prompt by itself: read_code prompts only when standard input is a
/// terminal, and a piped script's standard input is the pipe; oarbank-install.sh, piped, never asks for the code.
#[cfg(unix)]
fn prompt_hidden() -> std::io::Result<String> {
    use std::os::fd::AsRawFd;
    let tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    let fd = tty.as_raw_fd();
    let old = echo_off(fd);
    let mut w = &tty;
    let _ = write!(w, "{}", if old.is_some() { PROMPT_HIDDEN } else { PROMPT_SHOWN });
    let _ = w.flush();
    let mut line = String::new();
    let r = std::io::BufReader::new(&tty).read_line(&mut line);
    if let Some(old) = old {
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &old) };
    }
    r.map(|_| line)
}

/// Echo off on the terminal `fd` (a newline still echoes): the settings to restore, or None when the terminal did not
/// take it (read back, not assumed) and typed input would show.
#[cfg(unix)]
fn echo_off(fd: std::os::fd::RawFd) -> Option<libc::termios> {
    let mut old: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut old) } != 0 {
        return None;
    }
    let mut new = old;
    new.c_lflag &= !libc::ECHO;
    new.c_lflag |= libc::ECHONL;
    let mut now: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &new) } != 0
        || unsafe { libc::tcgetattr(fd, &mut now) } != 0
        || now.c_lflag & libc::ECHO != 0
    {
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &old) };
        return None;
    }
    Some(old)
}

#[cfg(windows)]
fn prompt_hidden() -> std::io::Result<String> {
    use windows_sys::Win32::System::Console::{GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE};
    let h = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    let mut mode = 0u32;
    let mut now = 0u32;
    let hidden = unsafe { GetConsoleMode(h, &mut mode) } != 0
        && unsafe { SetConsoleMode(h, mode & !ENABLE_ECHO_INPUT) } != 0
        && unsafe { GetConsoleMode(h, &mut now) } != 0
        && now & ENABLE_ECHO_INPUT == 0;
    eprint!("{}", if hidden { PROMPT_HIDDEN } else { PROMPT_SHOWN });
    let mut line = String::new();
    let r = std::io::stdin().read_line(&mut line);
    if hidden {
        unsafe { SetConsoleMode(h, mode) };
        eprintln!();
    }
    r.map(|_| line)
}

/// Run the agent's checks (`oarbank-agent check --json`), relaying each row; Ok: the result's detail.
fn run_check(code: Option<&str>, coordinator: Option<&str>, out: &mut Out) -> Result<Value, Fail> {
    let agent = agent_bin().map_err(|e| fail("E_LOCAL", e.to_string(), 1))?;
    let mut cmd = Command::new(&agent);
    cmd.arg("check").arg("--json").stdout(Stdio::piped()).stderr(Stdio::inherit());
    match coordinator {
        Some(url) if code.is_none() => { cmd.args(["--coordinator", url]); }
        _ => { cmd.arg("--code-stdin").stdin(Stdio::piped()); }
    }
    let mut child = cmd.spawn().map_err(|e| fail("E_LOCAL", format!("starting {}: {e}", agent.display()), 1))?;
    if let (Some(c), Some(mut stdin)) = (code, child.stdin.take()) {
        let _ = stdin.write_all(c.as_bytes());
    }
    let mut result = Value::Null;
    for line in std::io::BufReader::new(child.stdout.take().unwrap()).lines().map_while(|l| l.ok()) {
        let Ok(v) = serde_json::from_str::<Value>(&line) else { continue };
        if v.get("row").is_some() {
            out.row(&v);
        } else if v.get("result").is_some() {
            result = v;
        }
    }
    let _ = child.wait();
    if result["result"] == "ok" {
        Ok(result["detail"].clone())
    } else {
        let c = result["code"].as_str().unwrap_or("E_LOCAL");
        Err(fail(c, result["message"].as_str().unwrap_or("the checks did not finish"), exit_for(c)))
    }
}

pub fn main(explicit_home: Option<&Path>, rest: &[String]) -> Result<i32> {
    let o = Opts { rest: rest.to_vec() };
    let mut out = Out { json: o.has("--json"), progress: None };
    if let Some(p) = o.val("--progress-file") {
        out.progress = Some(std::fs::OpenOptions::new().create(true).append(true).open(&p).with_context(|| format!("opening {p}"))?);
    }
    match rest.first().map(String::as_str) {
        Some("join") => Ok(join(explicit_home, &o, &mut out)),
        Some("check") => {
            let r = (|| {
                let coordinator = o.val("--coordinator");
                let code = if coordinator.is_some() && !o.has("--code-stdin") && o.val("--code-file").is_none() { None } else { Some(read_code(&o)?) };
                run_check(code.as_deref(), coordinator.as_deref(), &mut out).map(|d| json!({"message": "All checks passed.", "check": d}))
            })();
            Ok(out.done(r))
        }
        Some("status") => status(explicit_home, &o),
        Some("leave") => Ok({
            let r = leave(explicit_home);
            out.done(r)
        }),
        Some("doctor") => doctor(explicit_home, &o),
        Some("policy-apply") => policy_apply(explicit_home),
        _ => {
            eprintln!("{USAGE}");
            Ok(2)
        }
    }
}

fn join(explicit_home: Option<&Path>, o: &Opts, out: &mut Out) -> i32 {
    let r = join_inner(explicit_home, o, out);
    out.done(r)
}

fn join_inner(explicit_home: Option<&Path>, o: &Opts, out: &mut Out) -> Result<Value, Fail> {
    let coordinator = o.val("--coordinator");
    let code = if coordinator.is_some() { None } else { Some(read_code(o)?) };
    let decoded = code.as_deref().map(oarbank_core::joincode::decode).transpose()
        .map_err(|e| fail("E_CODE_FORMAT", e.to_string(), 2))?;
    let scope = default_scope(o, decoded.as_ref().is_some_and(|c| c.system()));
    if scope == "system" && !setup::privileged() {
        return Err(fail("E_PRIVILEGE", if cfg!(windows) { "Joining needs an administrator: run it from an elevated prompt." }
                                        else { "Joining as a system service needs root: run it with sudo." }, 8));
    }
    let home = setup::scope_home(&scope, explicit_home).map_err(|e| fail("E_LOCAL", e.to_string(), 1))?;
    // a node that has joined: the same coordinator again is done (configuration management re-runs), another needs
    // --force, which leaves only after the new coordinator passed its checks
    let current = joined_to(&home);
    if let Some(cur) = &current {
        let cur = cur.trim_end_matches('/');
        let same = decoded.as_ref().map(|c| c.urls.iter().any(|u| u.trim_end_matches('/') == cur)).unwrap_or(false)
            || coordinator.as_deref().is_some_and(|u| u.trim_end_matches('/') == cur);
        if same && !o.has("--force") {
            let mut r = json!({"message": format!("This machine has already joined {cur}."), "coordinator": cur, "already": true});
            // a node that joined before its update trust was pinned (2.10.3/2.10.4's fresh installs): pinned now
            if scope == "system" {
                let line = pin_update_trust(&home, Duration::ZERO);
                r["update_trust"] = json!(line.0);
                r["message"] = json!(format!("{}\n{}", r["message"].as_str().unwrap_or(""), line.1));
            }
            return Ok(r);
        }
        if !o.has("--force") {
            return Err(fail("E_ALREADY_JOINED", format!("This machine belongs to {cur}. Leave that fleet first (oarbank-node leave), or join with --force."), 7));
        }
    }
    // the offline checks and the network checks, before anything is written
    let detail = run_check(code.as_deref(), coordinator.as_deref(), out)?;
    if let Some(cur) = &current {
        // root's update trust goes with the old fleet (leave_scope), so the join below pins the new fleet's keys
        for l in leave_scope(explicit_home, &scope).map_err(|e| fail("E_LOCAL", format!("leaving {cur}: {e:#}"), 1))? {
            out.state(&json!({"state": "left", "detail": l}), &format!("  ...   left      {l}"));
        }
    }
    // device code: the person compares the fingerprint with the console before anything is sent
    if code.is_none() && std::io::stdin().is_terminal() && !o.has("--no-input") && !o.has("--json") {
        println!("Coordinator certificate authority: sha256:{}…\nCheck that the console (Fleet, Add machine) shows the same fingerprint.",
                 detail["fingerprint"].as_str().unwrap_or("?"));
        print!("Continue? [y/N] ");
        let _ = std::io::stdout().flush();
        let mut a = String::new();
        let _ = std::io::stdin().read_line(&mut a);
        if !a.trim().eq_ignore_ascii_case("y") {
            return Err(fail("E_CANCELLED", "Cancelled.", 1));
        }
    }
    // Windows: container jobs need WSL components, installed now while elevated. Never inside another installation
    // (the WSL package is a Windows Installer package): the agent waits for one that runs, and if it still runs, or
    // Windows must restart, the container support task finishes the job (container_support.rs)
    let containers = o.has("--containers") || (detail["containers"] == true && !o.has("--no-containers"));
    let mut restart = false;
    if cfg!(windows) && containers {
        if let Ok(agent) = agent_bin() {
            out.state(&json!({"state": "containers"}), "  ...   containers  installing the WSL components container jobs need");
            let (code, output) = match Command::new(agent).args(["containers", "install", "--wait", "600"]).output() {
                Ok(r) => (r.status.code(), format!("{}\n{}", String::from_utf8_lossy(&r.stdout), String::from_utf8_lossy(&r.stderr))),
                Err(e) => (Some(1), e.to_string()),
            };
            let (state, why) = container_support::outcome(code, &output, 1);
            if !container_support::final_state(state) {
                let _ = container_support::schedule();
            }
            container_support::record(state, &why, 1);
            restart = state == "restart";
            // a restart is said with the result; anything else that is not done, now
            if let (false, Some(l)) = (restart, container_support::line(state, &why)) {
                out.state(&json!({"state": "containers", "container_support": state, "detail": why}), &format!("  !     containers  {l}"));
            }
        }
    }
    let since = now();
    run_setup(explicit_home, &scope, code.as_deref(), coordinator.as_deref(), o.val("--name").as_deref())?;
    if o.has("--no-wait") {
        return Ok(json!({"message": "The code is staged; the service joins in a moment. Follow it with: oarbank-node status --follow",
                         "staged": true, "restart": restart}));
    }
    let wait_s: u64 = o.val("--wait").and_then(|w| w.parse().ok()).unwrap_or(180);
    let mut joined = follow(&home, since, Duration::from_secs(wait_s), out, restart)?;
    if scope == "system" {
        let line = pin_update_trust(&home, Duration::from_secs(TRUST_WAIT_S));
        joined["update_trust"] = json!(line.0);
        joined["message"] = json!(format!("{}\n{}", joined["message"].as_str().unwrap_or(""), line.1));
    }
    Ok(joined)
}

/// How long a joined `oarbank-node join` waits for the agent's owner keys: the first directive after joining brings them.
const TRUST_WAIT_S: u64 = 60;

/// A system node that joined: root's update trust, pinned from the owner keys the agent pinned (docs/design/fleet-updates.md,
/// "Trust"), once it has them. Setup left the pin pending and started the runner, which pins too; this says how it
/// went: (pinned, already, pending or failed; the line for the person).
fn pin_update_trust(home: &Path, wait: Duration) -> (&'static str, String) {
    use crate::update::{self, FromAgent};
    let state = home.parent().unwrap_or(home).join("update");
    let started = Instant::now();
    loop {
        match update::pin_from_agent(home, &state, "oarbank-node join") {
            Ok(FromAgent::Pinned(t) | FromAgent::Already(t)) if t.mode == oarbank_core::fleet::Mode::Signed => {
                // a trust pinned before (never replaced from the agent's file): the fleet it names, against the one the
                // agent joined, once the agent has its owner keys
                let agent = update::agent_fleet(home);
                if agent.is_none() && !update::agent_has_keys(home) && started.elapsed() < wait {
                    std::thread::sleep(Duration::from_millis(500));
                    continue;
                }
                if let Some(m) = oarbank_core::fleet::fleet_mismatch(t.fleet_id.as_deref(), agent.as_deref(), "this node's agent belongs to") {
                    return ("mismatch", format!("Update trust: {m}"));
                }
                return ("pinned", format!("Update trust: owner key set version {}{}; fleet updates can install here.", t.owner_version,
                                          t.fleet_id.as_deref().map(|f| format!(" of {f}")).unwrap_or_default()));
            }
            Ok(FromAgent::Pinned(_) | FromAgent::Already(_)) => return ("already", "Update trust: unsigned (pinned earlier).".into()),
            Ok(FromAgent::NotYet) if started.elapsed() < wait => std::thread::sleep(Duration::from_millis(500)),
            Ok(FromAgent::NotYet) => {
                return ("pending", format!("Update trust: the agent has no owner keys yet; the update runner pins them when it has \
                                            (or pin them with: {}).", update::TRUST_REMEDY));
            }
            Err(e) => return ("failed", format!("Update trust could not be pinned ({e:#}); pin it with: {}", update::TRUST_REMEDY)),
        }
    }
}

/// The install plan in a child process (`setup --join-code-stdin`): its own output (paths, the service manager's
/// commands) is detail a person running `join` does not need, and would break `--json`.
fn run_setup(explicit_home: Option<&Path>, scope: &str, code: Option<&str>, coordinator: Option<&str>, name: Option<&str>) -> Result<(), Fail> {
    let me = std::env::current_exe().map_err(|e| fail("E_LOCAL", e.to_string(), 1))?;
    let mut cmd = Command::new(me);
    if let Some(h) = explicit_home {
        cmd.arg("--home").arg(h);
    }
    cmd.args(["setup", "--scope", scope]);
    if code.is_some() {
        cmd.arg("--join-code-stdin");
    }
    if let Some(u) = coordinator {
        cmd.args(["--coordinator", u]);
    }
    if let Some(n) = name {
        cmd.args(["--name", n]);
    }
    let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn()
        .map_err(|e| fail("E_LOCAL", e.to_string(), 1))?;
    if let (Some(c), Some(mut stdin)) = (code, child.stdin.take()) {
        let _ = stdin.write_all(c.as_bytes());
    }
    let o = child.wait_with_output().map_err(|e| fail("E_LOCAL", e.to_string(), 1))?;
    if !o.status.success() {
        return Err(fail("E_LOCAL", format!("installing the service failed: {}", String::from_utf8_lossy(&o.stderr).trim()), 1));
    }
    Ok(())
}

/// Follow the status document from `since` until joined (Ok), a final error, or `wait` (pending: exit 3).
fn follow(home: &Path, since: f64, wait: Duration, out: &mut Out, restart: bool) -> Result<Value, Fail> {
    let started = Instant::now();
    let mut last = String::new();
    loop {
        let st = read_status(home);
        let fresh = st["updated_at"].as_f64().is_some_and(|t| t >= since - 1.0);
        let state = if fresh { st["state"].as_str().unwrap_or("") } else { "" };
        if !state.is_empty() && state != last {
            let text = match state {
                "joining" => format!("  ...   joining   {}", st["coordinator"].as_str().unwrap_or("")),
                "pending" => {
                    let mut t = format!("  ...   approval  waiting: ask an admin to approve this machine on the console's Fleet page (key {})",
                                        st["key_fingerprint"].as_str().unwrap_or("?"));
                    if let Some(c) = st["user_code"].as_str() {
                        t += &format!("\n                  its code: {c} (Fleet, Approve a machine by its code)");
                    }
                    t
                }
                _ => String::new(),
            };
            out.state(&st, &text);
            last = state.to_string();
        }
        match state {
            "joined" | "connected" => {
                let mut m = format!("Joined {} as {}. Follow it with: oarbank-node status --follow",
                                    st["coordinator"].as_str().unwrap_or(""), st["node_id"].as_str().unwrap_or("?"));
                if restart {
                    m += "\nRestart Windows to finish installing container support.";
                }
                return Ok(json!({"message": m, "status": st, "restart": restart}));
            }
            "error" if st["retrying"] != true => {
                let c = st["error"]["code"].as_str().unwrap_or("E_LOCAL");
                return Err(fail(c, st["error"]["message"].as_str().unwrap_or("joining failed"), exit_for(c)));
            }
            _ => {}
        }
        if started.elapsed() > wait {
            return if state == "pending" {
                Err(fail("E_PENDING", "Still waiting for approval; the node joins as soon as an admin approves it.", 3))
            } else {
                let c = st["error"]["code"].as_str().unwrap_or("E_TCP");
                Err(fail(c, st["error"]["message"].as_str().unwrap_or("The service has not joined yet; it keeps trying. Check: oarbank-node status"), 6))
            };
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

fn homes(explicit_home: Option<&Path>) -> Vec<(String, PathBuf)> {
    let scopes: &[&str] = if cfg!(target_os = "macos") { &["system", "personal"] } else { &["system"] };
    scopes.iter().filter_map(|s| setup::scope_home(s, explicit_home).ok().map(|h| (s.to_string(), h))).collect()
}

fn status(explicit_home: Option<&Path>, o: &Opts) -> Result<i32> {
    let mut last = String::new();
    loop {
        let found: Vec<(String, Value)> = homes(explicit_home).into_iter().map(|(s, h)| (s, read_status(&h)))
            .filter(|(_, v)| !v.is_null()).collect();
        let (scope, st) = found.into_iter().next().unwrap_or(("".into(), json!({"state": "not installed"})));
        let support = container_support::read();
        let text = if o.has("--json") {
            let mut v = json!({"scope": scope, "status": st});
            if let Some(r) = &support {
                v["container_support"] = r.json();
            }
            v.to_string()
        } else {
            let mut t = describe(&scope, &st);
            if let Some(l) = support.as_ref().and_then(|r| container_support::line(&r.state, &r.detail)) {
                t += &format!("\n  {l}");
            }
            t
        };
        if text != last {
            println!("{text}");
            last = text;
        }
        if !o.has("--follow") {
            return Ok(match st["state"].as_str() { Some("joined" | "connected") => 0, Some("pending") => 3, Some("error") => 1, _ => 1 });
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn describe(scope: &str, st: &Value) -> String {
    let s = |k: &str| st[k].as_str().unwrap_or("").to_string();
    let mut t = match s("state").as_str() {
        "connected" => format!("Connected to {} as {}", s("coordinator"), s("node_id")),
        "joined" => format!("Joined {} as {} (connecting)", s("coordinator"), s("node_id")),
        "offline" => format!("Joined {} as {}, but offline", s("coordinator"), s("node_id")),
        "pending" => format!("Waiting for approval on {} (key {}{})", s("coordinator"), s("key_fingerprint"),
                             st["user_code"].as_str().map(|c| format!(", machine code {c}")).unwrap_or_default()),
        "joining" => format!("Joining {}", s("coordinator")),
        "unjoined" => "Installed, not joined. Join with: sudo oarbank-node join".to_string(),
        "error" => "Joining failed".to_string(),
        other => other.to_string(),
    };
    if let Some(e) = st["error"].as_object() {
        t += &format!("\n  {} ({})", e.get("message").and_then(Value::as_str).unwrap_or(""), e.get("code").and_then(Value::as_str).unwrap_or(""));
    }
    if !scope.is_empty() && cfg!(target_os = "macos") {
        t += &format!("\n  scope: {}", if scope == "system" { "system service" } else { "this user" });
    }
    if let Some(m) = st["managed_by"].as_str() {
        t += &format!("\n  managed by {m}");
    }
    t
}

/// Forget the coordinator: the service stops and the node's identity, caches and logs go. Linux and Windows then start
/// the waiting service again, as the package left it; macOS chooses its scope at the next join.
fn leave(explicit_home: Option<&Path>) -> Result<Value, Fail> {
    let scope = installed_scope().unwrap_or_else(|| "system".into());
    if scope == "system" && !setup::privileged() {
        return Err(fail("E_PRIVILEGE", "Leaving needs root (sudo) or an administrator.", 8));
    }
    let lines = leave_scope(explicit_home, &scope).map_err(|e| fail("E_LOCAL", format!("{e:#}"), 1))?;
    let mut m = "This machine left its fleet. Join again with: sudo oarbank-node join".to_string();
    for l in lines {
        m = format!("{m}\n{l}");
    }
    Ok(json!({"message": m}))
}

/// Leave the scope's fleet. The lines to tell the person (root's update trust cleared, or why not).
fn leave_scope(explicit_home: Option<&Path>, scope: &str) -> Result<Vec<String>> {
    let home = setup::scope_home(scope, explicit_home)?;
    let status = setup::status_file(&home);
    let removed = setup::remove(explicit_home, &["remove".into(), "--scope".into(), scope.into(), "--purge".into()]);
    // root's host-session pools job (D72) pinned the node id it applies statements for: the node is leaving, so the
    // next join's id is pinned afresh (root only: the pin is in root's own journal)
    if cfg!(target_os = "macos") && scope == "system" && setup::privileged() {
        let journal = crate::host_session::reconcile::Where::from_args(&[]).journal;
        match crate::host_session::reconcile::unpin(&journal) {
            Ok(Some(n)) => eprintln!("host-session pools: node {n} unpinned"),
            Ok(None) => {}
            Err(e) => eprintln!("host-session pools: the pinned node id could not be cleared ({e:#}): sudo oarbank-node host-session-pool repin"),
        }
    }
    // root's update trust (D57) names the fleet being left: cleared, so the next administrator's join or install pins
    // the new fleet's owner keys as a first pin (root only, at system scope: a personal node never owns it)
    let lines: Vec<String> = forget_update_trust(&home, scope, setup::privileged(), removed.map_err(|e| format!("{e:#}"))).into_iter().collect();
    if let Some(d) = status.parent() {
        let _ = std::fs::remove_file(d.join("joined"));
    }
    let _ = setup::write_status(&status, &serde_json::to_vec_pretty(&json!({"format": 1, "state": "unjoined", "updated_at": now()}))?);
    if !cfg!(target_os = "macos") {
        setup::setup_with(explicit_home, &SetupOpts { scope: scope.into(), ..Default::default() })?;
    }
    Ok(lines)
}

/// Root's update trust when a node leaves (docs/design/fleet-updates.md, "Trust"): cleared at system scope by root,
/// only once the node's service and identity are gone (`removed`): a leave that failed before that keeps the node's
/// trust with the node, as it was. The line for the person, if any.
fn forget_update_trust(home: &Path, scope: &str, root: bool, removed: Result<(), String>) -> Option<String> {
    if scope != "system" || !root {
        return None;
    }
    if let Err(e) = removed {
        return Some(format!("Update trust: kept, because the node could not be removed ({e}); run sudo oarbank-node leave again"));
    }
    match crate::update::forget(&home.parent().unwrap_or(home).join("update")) {
        Ok(Some(t)) => Some(format!("Update trust: cleared ({}); the next join pins the new fleet's owner keys.",
                                    match (t.mode, t.fleet_id.as_deref().and_then(oarbank_core::fleet::printable_fleet)) {
                                        (oarbank_core::fleet::Mode::Unsigned, _) => "it was unsigned".to_string(),
                                        (_, Some(f)) => format!("it was pinned to fleet {f}"),
                                        (_, None) => "it was pinned with no fleet id".to_string(),
                                    })),
        Ok(None) => None,
        Err(e) => Some(format!("Update trust: could not be cleared ({e:#}): the old fleet's owner keys stay pinned and the next \
                                join does not replace them. Re-pin: {}", oarbank_core::fleet::repin_remedy(None))),
    }
}

/// A system install's session helpers, as its agent last wrote them in the status document: whether they are served,
/// and else why not (protection rules may then miss other accounts' processes).
fn helpers_row(st: &Value) -> Option<Value> {
    let h = st.get("session_helpers").filter(|h| h.is_object())?;
    let at = h["at"].as_str().unwrap_or("");
    Some(if h["serving"] == true {
        json!({"row": "helpers", "ok": true, "detail": format!("session helpers served at {at}")})
    } else {
        json!({"row": "helpers", "ok": false, "detail": format!(
            "session helpers cannot be served ({}): protection rules may not match other accounts' processes; the agent \
             tries again every 15 s", h["error"].as_str().unwrap_or("not served"))})
    })
}

/// The doctor's `host_session` row (docs/design/host-sessions.md, "Facts and doctor"): the root helper, each pool's
/// slots and the network modes it proved. Informational: a node without host sessions is healthy; a helper that a pool
/// needs and that does not answer, or a quarantined slot, fails the row.
pub fn host_session_row(st: &Value) -> Option<Value> {
    let h = st.get("host_session").filter(|h| h.is_object())?;
    if h["supported"] != true {
        return Some(json!({"row": "host_session", "ok": true, "detail": format!("unsupported: {}", h["reason"].as_str().unwrap_or(""))}));
    }
    let pools = h["pools"].as_array().cloned().unwrap_or_default();
    if h["helper"] != "running" {
        return Some(json!({"row": "host_session", "ok": true, "detail": format!("no root helper ({}): no pool on this node",
                                                                              h["helper"].as_str().unwrap_or("absent"))}));
    }
    let off = if h["enabled"] == false { " (host_sessions is off: no pool is offered)" } else { "" };
    let mut ok = true;
    let parts: Vec<String> = pools.iter().map(|p| {
        let q = p["quarantined"].as_i64().unwrap_or(0);
        ok &= q == 0;
        let net: Vec<&str> = p["network"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
        format!("pool {} {}/{} free{}, network {}", p["name"].as_str().unwrap_or("?"), p["free"].as_i64().unwrap_or(0),
                p["slots"].as_i64().unwrap_or(0), if q > 0 { format!(", {q} quarantined") } else { String::new() },
                if net.is_empty() { "none proved".to_string() } else { net.join(" ") })
    }).collect();
    // macOS guests (docs/design/macos-guests.md): the images ready here; without their program none is offered
    let images: Vec<String> = h["guests"].as_array().into_iter().flatten().map(|g| {
        let xcode = g["xcode"].as_str().map(|x| format!(", Xcode {x}")).unwrap_or_default();
        format!("{} (macOS {}{xcode})", g["name"].as_str().unwrap_or("?"), g["macos"].as_str().unwrap_or("?"))
    }).collect();
    let guests = match (images.is_empty(), h["guest_program"] == true) {
        (true, _) => String::new(),
        (false, true) => format!("; macOS guests {}", images.join(", ")),
        (false, false) => format!("; macOS guests {}, none offered: oarbank-macos-guest is not installed", images.join(", ")),
    };
    Some(json!({"row": "host_session", "ok": ok,
                "detail": format!("running: {}{off}{guests}", if parts.is_empty() { "no pools".into() } else { parts.join("; ") })}))
}

/// The doctor's `update` row at system scope: root's update trust beside the fleet the agent belongs to, failing when
/// they differ (the machine moved coordinators without leaving). None when the trust cannot be read (not root).
fn update_trust_row(home: &Path) -> Option<Value> {
    let r = crate::update::trust_report(home, &home.parent().unwrap_or(home).join("update")).ok()?;
    Some(match r["mismatch"].as_str() {
        Some(m) => json!({"row": "update", "ok": false, "detail": m}),
        None => {
            let lines = crate::update::describe_trust(&r);
            let agent = lines.iter().find(|l| l.starts_with("agent: ")).cloned().unwrap_or_default();
            json!({"row": "update", "ok": true, "detail": format!("{}; {agent}", lines[0])})
        }
    })
}

fn doctor(explicit_home: Option<&Path>, o: &Opts) -> Result<i32> {
    let mut report = json!({});
    let mut ok = true;
    for (scope, home) in homes(explicit_home) {
        let st = read_status(&home);
        if st.is_null() {
            continue;
        }
        report["scope"] = json!(scope);
        report["status"] = st.clone();
        if let Some(url) = st["coordinator"].as_str() {
            let mut rows = vec![];
            let agent = agent_bin()?;
            let o2 = Command::new(&agent).args(["check", "--json", "--coordinator", url]).output();
            if let Ok(o2) = o2 {
                for l in String::from_utf8_lossy(&o2.stdout).lines() {
                    if let Ok(v) = serde_json::from_str::<Value>(l) {
                        if v.get("row").is_some() {
                            rows.push(v);
                        } else if v["result"] != "ok" && v.get("result").is_some() {
                            ok = false;
                            report["check_error"] = v;
                        }
                    }
                }
            }
            report["checks"] = json!(rows);
        }
        if let Some(row) = host_session_row(&st) {
            ok &= row["ok"] == true;
            match report["checks"].as_array_mut() {
                Some(rows) => rows.push(row),
                None => report["checks"] = json!([row]),
            }
        }
        if let Some(row) = (scope == "system").then(|| update_trust_row(&home)).flatten() {
            ok &= row["ok"] == true;
            match report["checks"].as_array_mut() {
                Some(rows) => rows.push(row),
                None => report["checks"] = json!([row]),
            }
        }
        if let Some(row) = helpers_row(&st) {
            ok &= row["ok"] == true;
            match report["checks"].as_array_mut() {
                Some(rows) => rows.push(row),
                None => report["checks"] = json!([row]),
            }
        }
        break;
    }
    if let Ok(agent) = agent_bin() {
        if let Ok(c) = Command::new(agent).args(["containers", "doctor"]).output() {
            report["containers"] = serde_json::from_slice(&c.stdout).unwrap_or(Value::Null);
        }
    }
    let support = container_support::read();
    if let Some(r) = &support {
        report["container_support"] = r.json();
    }
    if o.has("--json") {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("{}", describe(report["scope"].as_str().unwrap_or(""), &report["status"]));
        for r in report["checks"].as_array().cloned().unwrap_or_default() {
            println!("  {:<5} {:<9} {}", if r["ok"] == true { "ok" } else { "FAIL" }, r["row"].as_str().unwrap_or(""), r["detail"].as_str().unwrap_or(""));
        }
        if let Some(c) = report["containers"]["state"].as_str() {
            println!("  containers: {c}");
        }
        if let Some(l) = support.as_ref().and_then(|r| container_support::line(&r.state, &r.detail)) {
            println!("  {l}");
        }
    }
    Ok(if ok { 0 } else { 1 })
}

/// macOS's managed-policy job (`dev.codonic.oarbank.agent.policy`, run by launchd when the managed-preferences file
/// changes and at boot): join with the profile's code or address unless the node has joined. A code that failed for
/// good is remembered (by its hash) so a profile that stays in place is not retried at every boot.
fn policy_apply(explicit_home: Option<&Path>) -> Result<i32> {
    let agent = agent_bin()?;
    let out = Command::new(&agent).args(["policy", "--with-join-code"]).output()?;
    let pol: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    let code = pol["JoinCode"].as_str().map(str::trim).filter(|c| !c.is_empty()).map(str::to_string);
    let coordinator = pol["Coordinator"].as_str().map(str::trim).filter(|c| !c.is_empty()).map(str::to_string);
    if code.is_none() && coordinator.is_none() {
        return Ok(0);
    }
    let home = setup::scope_home("system", explicit_home)?;
    if homes(explicit_home).iter().any(|(_, h)| joined_to(h).is_some()) {
        return Ok(0);
    }
    let marker = setup::status_file(&home).with_file_name("policy-failed");
    let digest = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(code.clone().or(coordinator.clone()).unwrap_or_default().as_bytes()))
    };
    if std::fs::read_to_string(&marker).map(|m| m.trim() == digest).unwrap_or(false) {
        return Ok(0);
    }
    let mut out = Out { json: true, progress: None };
    let mut rest: Vec<String> = vec!["join".into(), "--scope".into(), "system".into(), "--no-input".into(), "--no-wait".into()];
    if let Some(u) = &coordinator {
        if code.is_none() {
            rest.extend(["--coordinator".into(), u.clone()]);
        }
    }
    if let Some(n) = pol["Name"].as_str() {
        rest.extend(["--name".into(), n.into()]);
    }
    let o = Opts { rest };
    let r = match &code {
        Some(c) => {
            // root's own new directory, owner-only from its creation: the temporary directory is everyone's, and a
            // name someone else made first (a link, a directory of theirs) is never used
            let dir = private_temp_dir("oarbank-policy")?;
            let _dir_goes = RemovedOnDrop(dir.clone());           // with the code in it, on every way out
            let f = dir.join("code");
            std::fs::OpenOptions::new().write(true).create_new(true).open(&f)?.write_all(c.as_bytes())?;
            let mut o2 = Opts { rest: o.rest.clone() };
            o2.rest.extend(["--code-file".into(), f.display().to_string()]);
            join(explicit_home, &o2, &mut out)
        }
        None => join(explicit_home, &o, &mut out),
    };
    if matches!(r, 2 | 4 | 5) {
        let _ = std::fs::create_dir_all(marker.parent().unwrap());
        let _ = setup::write_status(&marker, digest.as_bytes());
    }
    Ok(r)
}

#[cfg(all(test, unix))]
mod tests {
    use super::echo_off;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    /// A pseudo-terminal pair (no controlling terminal taken): (master, slave).
    fn pty() -> (OwnedFd, OwnedFd) {
        unsafe {
            let m = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
            assert!(m >= 0, "posix_openpt");
            assert!(libc::grantpt(m) == 0 && libc::unlockpt(m) == 0);
            let name = std::ffi::CStr::from_ptr(libc::ptsname(m)).to_owned();
            let s = libc::open(name.as_ptr(), libc::O_RDWR | libc::O_NOCTTY);
            assert!(s >= 0, "opening {name:?}");
            (OwnedFd::from_raw_fd(m), OwnedFd::from_raw_fd(s))
        }
    }

    fn lflag(fd: i32) -> libc::tcflag_t {
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::tcgetattr(fd, &mut t) }, 0);
        t.c_lflag
    }

    #[test]
    fn echo_off_turns_echo_off_on_a_terminal_and_gives_back_what_to_restore() {
        let (_m, s) = pty();
        let fd = s.as_raw_fd();
        assert_ne!(lflag(fd) & libc::ECHO, 0, "a new pseudo-terminal echoes");
        let old = echo_off(fd).expect("a pseudo-terminal takes echo off");
        assert_eq!(lflag(fd) & libc::ECHO, 0);
        assert_ne!(lflag(fd) & libc::ECHONL, 0);
        assert_eq!(unsafe { libc::tcsetattr(fd, libc::TCSANOW, &old) }, 0);
        assert_ne!(lflag(fd) & libc::ECHO, 0);
    }

    #[test]
    fn echo_off_is_none_where_input_cannot_be_hidden() {
        let f = std::fs::File::open("/dev/null").unwrap();
        assert!(echo_off(f.as_raw_fd()).is_none());
    }

    /// `oarbank-node doctor` says whether the system service serves its session helpers, from the status document, and
    /// fails while it does not: rules may then miss other accounts' processes.
    #[test]
    fn the_doctor_reports_host_session_pools_and_fails_on_a_quarantined_slot() {
        use serde_json::json;
        assert!(super::host_session_row(&json!({})).is_none());
        let r = super::host_session_row(&json!({"host_session": {"supported": false, "reason": "not built for linux yet"}})).unwrap();
        assert_eq!((r["ok"].as_bool(), r["detail"].as_str()), (Some(true), Some("unsupported: not built for linux yet")));
        let st = json!({"host_session": {"supported": true, "helper": "running", "enabled": true, "pools": [
            {"name": "macos-ci", "slots": 2, "free": 1, "quarantined": 0, "network": ["none", "allowlist", "open"]}]}});
        let r = super::host_session_row(&st).unwrap();
        assert_eq!(r["detail"], "running: pool macos-ci 1/2 free, network none allowlist open");
        // the macOS guest images, and why none is offered while their program is missing
        let mut g = st.clone();
        g["host_session"]["guests"] = json!([{"name": "xcode", "macos": "27.3.1", "xcode": "27.2"}, {"name": "plain", "macos": "27.3.1", "xcode": null}]);
        g["host_session"]["guest_program"] = json!(true);
        assert!(super::host_session_row(&g).unwrap()["detail"].as_str().unwrap()
            .ends_with("open; macOS guests xcode (macOS 27.3.1, Xcode 27.2), plain (macOS 27.3.1)"));
        g["host_session"]["guest_program"] = json!(false);
        assert!(super::host_session_row(&g).unwrap()["detail"].as_str().unwrap().contains("none offered: oarbank-macos-guest is not installed"));
        let mut bad = st.clone();
        bad["host_session"]["pools"][0]["quarantined"] = json!(1);
        assert_eq!(super::host_session_row(&bad).unwrap()["ok"], false);
    }

    #[test]
    fn doctor_fails_while_the_session_helpers_are_not_served() {
        use serde_json::json;
        assert!(super::helpers_row(&json!({"state": "connected"})).is_none(), "a personal install serves none");
        let down = super::helpers_row(&json!({"session_helpers": {"at": "/x/run/session.sock", "serving": false,
                                                                  "error": "cannot create /x/run: Permission denied"}})).unwrap();
        assert_eq!((down["row"].as_str(), down["ok"].as_bool()), (Some("helpers"), Some(false)));
        let detail = down["detail"].as_str().unwrap();
        assert!(detail.contains("cannot create /x/run: Permission denied") && detail.contains("may not match"), "{detail}");
        let up = super::helpers_row(&json!({"session_helpers": {"at": "/x/run/session.sock", "serving": true}})).unwrap();
        assert_eq!(up["ok"], true);
        assert!(up["detail"].as_str().unwrap().ends_with("/x/run/session.sock"));
    }
}

#[cfg(test)]
mod leave_tests {
    use super::forget_update_trust;
    use crate::update;
    use oarbank_core::fleet::{Spool, Trust};

    /// `leave` at system scope as root clears root's update trust once the node is removed; a removal that failed keeps
    /// it with the node, and a personal node (or one not run as root) never touches it.
    #[test]
    fn leave_clears_roots_update_trust_only_at_system_scope_as_root_after_the_node_is_removed() {
        let tmp = tempfile::Builder::new().prefix("oarbank-node-leave-").tempdir().unwrap();
        let (home, state) = (tmp.path().join("agent"), tmp.path().join("update"));
        let k = "O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik=".to_string();
        let pinned = || Spool::new(&home, &state).read_trust().and_then(|t| t.fleet_id);
        update::pin(&state, &Trust::signed(Some("fleet_a".into()), 1, vec![k.clone()], 0.0, "test")).unwrap();
        // a personal node, and a system node's leave run without root: nothing said, nothing cleared
        assert_eq!(forget_update_trust(&home, "personal", true, Ok(())), None);
        assert_eq!(forget_update_trust(&home, "system", false, Ok(())), None);
        assert_eq!(pinned().as_deref(), Some("fleet_a"));
        // the removal failed halfway (the service would not unload): the node may still be joined, its trust stays
        let l = forget_update_trust(&home, "system", true, Err("launchctl bootout: 5: Input/output error".into())).unwrap();
        assert!(l.starts_with("Update trust: kept, because the node could not be removed (launchctl bootout"), "{l}");
        assert_eq!(pinned().as_deref(), Some("fleet_a"));
        assert!(state.join("available").exists());
        // removed: cleared, said in one line
        let l = forget_update_trust(&home, "system", true, Ok(())).unwrap();
        assert_eq!(l, "Update trust: cleared (it was pinned to fleet fleet_a); the next join pins the new fleet's owner keys.");
        assert_eq!(pinned(), None);
        assert!(!state.join("trust.json").exists() && !state.join("available").exists());
        // nothing pinned: nothing to say
        assert_eq!(forget_update_trust(&home, "system", true, Ok(())), None);
        // the next join's pin is a first pin of the new fleet
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(home.join("agent.json"), serde_json::json!({"coordinator_trust": {"owner_keys": [k], "owner_version": 1,
                                                                                        "fleet_id": "fleet_b"}}).to_string()).unwrap();
        assert!(matches!(update::pin_from_agent(&home, &state, "test").unwrap(), update::FromAgent::Pinned(_)));
        assert_eq!(pinned().as_deref(), Some("fleet_b"));
    }

    /// `oarbank-node doctor`'s `update` row: the pinned fleet beside the agent's, failing when they differ.
    #[test]
    fn the_doctor_shows_the_pinned_fleet_beside_the_agents() {
        let tmp = tempfile::Builder::new().prefix("oarbank-node-doctor-").tempdir().unwrap();
        let (home, state) = (tmp.path().join("agent"), tmp.path().join("update"));
        std::fs::create_dir_all(&home).unwrap();
        let agent = |f: &str| std::fs::write(home.join("agent.json"), serde_json::json!({"coordinator_trust": {"fleet_id": f}}).to_string()).unwrap();
        update::pin(&state, &Trust::signed(Some("fleet_a".into()), 2, vec!["k".into()], 0.0, "test")).unwrap();
        agent("fleet_a");
        let r = super::update_trust_row(&home).unwrap();
        assert_eq!((r["row"].as_str(), r["ok"].as_bool()), (Some("update"), Some(true)));
        assert_eq!(r["detail"], "update trust: owner key set version 2 of fleet fleet_a; agent: fleet fleet_a");
        agent("fleet_b");
        let r = super::update_trust_row(&home).unwrap();
        assert_eq!(r["ok"], false);
        assert!(r["detail"].as_str().unwrap().starts_with("the update trust is pinned to fleet fleet_a, but this node's agent belongs to fleet fleet_b"));
    }

    /// A trust that cannot be removed: the line says the old keys stay and how to re-pin.
    #[cfg(unix)]
    #[test]
    fn a_trust_that_cannot_be_cleared_is_said_with_the_repair() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return; // root removes it anyway
        }
        let tmp = tempfile::Builder::new().prefix("oarbank-node-leave-ro-").tempdir().unwrap();
        let (home, state) = (tmp.path().join("agent"), tmp.path().join("update"));
        update::pin(&state, &Trust::signed(Some("fleet_a".into()), 1, vec!["k".into()], 0.0, "test")).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o500)).unwrap();
        let l = forget_update_trust(&home, "system", true, Ok(()));
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let l = l.unwrap();
        assert!(l.starts_with("Update trust: could not be cleared") && l.contains("update-trust --keys"), "{l}");
        assert!(state.join("trust.json").exists() && state.join("available").exists(), "nothing removed: the marker still matches the trust");
    }
}
