//! `setup` and `remove`: the declarative install plan (deploy/install-plan.json; docs/design/architecture.md,
//! "Packaging and CI") rendered for this OS. The plan names the scopes (personal: the user's LaunchAgent; system: a
//! LaunchDaemon run as a dedicated account), the home and its directories with their modes, where a join code goes, and
//! what a purge removes. Installers (the pkg's postinstall, MDM) and people run the same command; `--dry-run` prints
//! every step.

use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const PLAN: &str = include_str!("../../../../deploy/install-plan.json");

pub struct Step {
    dry: bool,
}

impl Step {
    fn run(&self, what: &str, f: impl FnOnce() -> Result<()>) -> Result<()> {
        if self.dry {
            println!("{what}");
            return Ok(());
        }
        f().with_context(|| what.to_string())
    }
}

pub fn plan() -> Value {
    serde_json::from_str(PLAN).expect("the embedded install plan is JSON")
}

fn user_data() -> Result<PathBuf> {
    if cfg!(windows) {
        return std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("Oarbank")).context("LOCALAPPDATA is not set");
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).context("HOME is not set")?;
    Ok(if cfg!(target_os = "macos") { home.join("Library/Application Support/Oarbank") } else {
        std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).unwrap_or_else(|| home.join(".local/share")).join("oarbank")
    })
}

pub(crate) fn system_data() -> PathBuf {
    if cfg!(windows) {
        return std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData")).join("Oarbank");
    }
    PathBuf::from(if cfg!(target_os = "macos") { "/Library/Application Support/Oarbank" } else { "/var/lib/oarbank" })
}

/// Whether this process may install a system service: root on Unix, an elevated administrator on Windows.
pub fn privileged() -> bool {
    #[cfg(unix)]
    return unsafe { libc::geteuid() } == 0;
    #[cfg(windows)]
    return unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() } != 0;
}

/// The scope's home from the plan, unless `--home` named one.
pub fn scope_home(scope: &str, explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(h) = explicit {
        return Ok(h.to_path_buf());
    }
    let p = plan();
    let tpl = p["scopes"][scope]["home"].as_str().with_context(|| format!("unknown scope {scope:?} (personal or system)"))?;
    expand_home(tpl, user_data)
}

/// A scope's home from its template. The person's data folder (from HOME) is read only where the template is in it:
/// launchd runs the root policy job with no HOME, and the system scope's home never needs one.
fn expand_home(tpl: &str, user: impl FnOnce() -> Result<PathBuf>) -> Result<PathBuf> {
    let mut s = tpl.replace("{system_data}", &system_data().display().to_string());
    if s.contains("{user_data}") {
        s = s.replace("{user_data}", &user()?.display().to_string());
    }
    Ok(PathBuf::from(s))
}

fn flag(opts: &[String], name: &str) -> Option<String> {
    opts.iter().position(|o| o == name).and_then(|i| opts.get(i + 1)).cloned()
}

#[cfg(not(unix))]
fn chmod(_p: &Path, _mode: u32) -> Result<()> {
    Ok(())                                  // profile and ProgramData ACLs; the system scope adds its account below
}

fn sh(argv: &[&str]) -> Result<String> {
    let o = Command::new(argv[0]).args(&argv[1..]).output()?;
    if !o.status.success() {
        bail!("{}: {}", argv.join(" "), String::from_utf8_lossy(&o.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&o.stdout).to_string())
}

/// The dedicated account a system install runs as: hidden, no shell, its home the system data directory.
fn ensure_account(name: &str, home: &Path, st: &Step) -> Result<()> {
    if !cfg!(target_os = "macos") {
        return st.run(&format!("useradd --system --home-dir {} --shell /usr/sbin/nologin {name}", home.display()), || {
            if sh(&["id", "-u", name]).is_err() {
                sh(&["useradd", "--system", "--home-dir", &home.display().to_string(), "--shell", "/usr/sbin/nologin", name])?;
            }
            Ok(())
        });
    }
    if !st.dry && sh(&["/usr/bin/dscl", ".", "-read", &format!("/Users/{name}")]).is_ok() {
        return Ok(());
    }
    // a free id below 500 (system accounts), from the existing ones
    let uid = if st.dry { 450 } else {
        let used: Vec<i64> = sh(&["/usr/bin/dscl", ".", "-list", "/Users", "UniqueID"])?.lines()
            .filter_map(|l| l.split_whitespace().nth(1)?.parse().ok()).collect();
        (400..500).rev().find(|u| !used.contains(u)).context("no free system user id below 500")?
    };
    let u = format!("/Users/{name}");
    let g = format!("/Groups/{name}");
    let steps: Vec<Vec<String>> = vec![
        vec!["-create".into(), g.clone()],
        vec!["-create".into(), g.clone(), "PrimaryGroupID".into(), uid.to_string()],
        vec!["-create".into(), u.clone()],
        vec!["-create".into(), u.clone(), "UniqueID".into(), uid.to_string()],
        vec!["-create".into(), u.clone(), "PrimaryGroupID".into(), uid.to_string()],
        vec!["-create".into(), u.clone(), "UserShell".into(), "/usr/bin/false".into()],
        vec!["-create".into(), u.clone(), "NFSHomeDirectory".into(), home.display().to_string()],
        vec!["-create".into(), u.clone(), "RealName".into(), "Oarbank agent".into()],
        vec!["-create".into(), u.clone(), "IsHidden".into(), "1".into()],
    ];
    for s in steps {
        let mut argv = vec!["/usr/bin/dscl", "."];
        argv.extend(s.iter().map(String::as_str));
        st.run(&argv.join(" "), || sh(&argv).map(|_| ()))?;
    }
    Ok(())
}

/// A path the plan names (`/`-separated, relative to the home) in this OS's spelling.
fn plan_path(home: &Path, rel: &str) -> PathBuf {
    rel.split('/').filter(|c| !c.is_empty()).fold(home.to_path_buf(), |p, c| p.join(c))
}

/// Where the agent keeps its status document (node-enrollment.md): `status/node.json` in the scope's data directory,
/// beside the (private) home, readable by everyone.
pub fn status_file(home: &Path) -> PathBuf {
    home.parent().unwrap_or(home).join("status").join("node.json")
}

/// Write a file of the status directory as root (`oarbank-node leave`, the managed-policy job): the directory is the
/// account's at system scope, which could have put a link where the file was, so it is replaced by a new file (never
/// written through a link), owned as the directory is and readable by everyone.
pub fn write_status(p: &Path, data: &[u8]) -> Result<()> {
    let (dir, name) = (p.parent().context("a status file's directory")?, p.file_name().context("a status file's name")?);
    #[cfg(unix)]
    crate::rootfs::replace_in(dir, &name.to_string_lossy(), data, 0o644)?;
    #[cfg(not(unix))]
    {
        let _ = (dir, name);
        std::fs::write(p, data)?;
    }
    Ok(())
}

/// What `setup` needs, from flags or from `oarbank-node join`.
#[derive(Default)]
pub struct SetupOpts {
    pub scope: String,
    pub code: Option<String>,
    pub coordinator: Option<String>,
    pub name: Option<String>,
    pub agent: Option<PathBuf>,
    pub no_service: bool,
    pub dry: bool,
}

/// `setup [--scope personal|system] [--join-code-file F | --join-code-stdin | --join-code C] [--coordinator URL]
/// [--name NAME] [--agent PATH] [--no-service] [--dry-run] [--or-wait] [--containers-later]`. Without a code or a coordinator the service starts and
/// waits for one (`oarbank-node join` stages it later, or managed policy names it). `--no-service` lays out the home and
/// prints the agent arguments without loading a service (image builds, tests). `--join-code` is for the Windows
/// installer's elevated custom action, whose command line only administrators can read.
pub fn setup(explicit_home: Option<&Path>, opts: &[String]) -> Result<()> {
    // `--or-wait` (the Windows installer): a code that cannot be read or is not a valid code leaves the node installed
    // and waiting, with a warning, instead of failing the whole install (a person pasted a wrong code on its join page)
    let or_wait = opts.iter().any(|o| o == "--or-wait");
    let code = match (flag(opts, "--join-code"), flag(opts, "--join-code-file"), opts.iter().any(|o| o == "--join-code-stdin")) {
        (Some(c), _, _) => Some(c),
        (None, Some(f), _) => match std::fs::read_to_string(&f) {
            Ok(c) => Some(c),
            Err(e) if or_wait => {
                eprintln!("warning: reading {f}: {e}; the node is installed and waits for a code (oarbank-node join)");
                None
            }
            Err(e) => return Err(anyhow::anyhow!("reading {f}: {e}")),
        },
        (None, None, true) => {
            let mut s = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)?;
            Some(s)
        }
        _ => None,
    };
    let code = match code.map(|c| c.trim().to_string()) {
        Some(c) if or_wait && oarbank_core::joincode::decode(&c).is_err() => {
            eprintln!("warning: that is not a valid join code; the node is installed and waits for a code (oarbank-node join)");
            None
        }
        c => c,
    };
    let wants_containers = code.as_deref().and_then(|c| oarbank_core::joincode::decode(c).ok()).is_some_and(|c| c.containers());
    let o = SetupOpts { scope: flag(opts, "--scope").unwrap_or_else(|| "personal".into()), code,
                        coordinator: flag(opts, "--coordinator"), name: flag(opts, "--name"), agent: flag(opts, "--agent").map(PathBuf::from),
                        no_service: opts.iter().any(|o| o == "--no-service"), dry: opts.iter().any(|o| o == "--dry-run") };
    setup_with(explicit_home, &o)?;
    // `--containers-later` (the Windows installer): a code that asks for container jobs gets container support once the
    // installer has finished, never inside it (container_support.rs). `oarbank-node join` installs it itself.
    if cfg!(windows) && wants_containers && opts.iter().any(|o| o == "--containers-later") && !o.dry {
        if let Err(e) = crate::container_support::schedule() {
            eprintln!("warning: container support could not be scheduled: {e:#}; run `oarbank-agent containers install` as an administrator");
        }
    }
    Ok(())
}

/// The install plan for `o`; returns the home.
pub fn setup_with(explicit_home: Option<&Path>, o: &SetupOpts) -> Result<PathBuf> {
    let st = Step { dry: o.dry };
    let scope = o.scope.clone();
    let p = plan();
    let sc = &p["scopes"][&scope];
    if sc.is_null() {
        bail!("unknown scope {scope:?} (personal or system)");
    }
    let system = sc["service"] == "system";
    if system && !st.dry && !privileged() {
        bail!("a system install needs root (sudo) or an elevated administrator");
    }
    if let Some(c) = &o.code {
        oarbank_core::joincode::decode(c).map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    let home = scope_home(&scope, explicit_home)?;
    // the dedicated account, per OS (Windows: the service's virtual account, nothing to create)
    let os = if cfg!(target_os = "macos") { "darwin" } else if cfg!(windows) { "windows" } else { "linux" };
    let account = sc["account"].as_str().or_else(|| sc["account"][os].as_str());
    if let (true, Some(a), false) = (system, account, cfg!(windows)) {
        ensure_account(a, home.parent().unwrap_or(&home), &st)?;
    }
    for d in p["dirs"].as_array().cloned().unwrap_or_default() {
        let rel = d["path"].as_str().unwrap_or("");
        let mode = u32::from_str_radix(d["mode"].as_str().unwrap_or("0700").trim_start_matches('0'), 8).unwrap_or(0o700);
        st.run(&format!("mkdir -m {mode:o} {}", plan_path(&home, rel).display()), || make_dir(&home, rel, mode))?;
    }
    let status = status_file(&home);
    let status_dir = status.parent().unwrap().to_path_buf();
    st.run(&format!("mkdir -m 755 {}", status_dir.display()), || {
        make_dir(status_dir.parent().unwrap_or(&status_dir), "status", 0o755)
    })?;
    let me = std::fs::canonicalize(std::env::current_exe()?)?;
    let agent = o.agent.clone().unwrap_or_else(|| me.with_file_name(format!("oarbank-agent{}", std::env::consts::EXE_SUFFIX)));
    st.run(&format!("install {} as the current version", agent.display()), || {
        crate::install(&crate::Home(home.clone()), &agent).map(|rel| println!("current -> {rel}"))
    })?;
    let jc = &p["join_code"];
    let join_rel = jc["to"].as_str().unwrap_or("state/join-code");
    let join_to = plan_path(&home, join_rel);
    if let Some(code) = &o.code {
        st.run(&format!("stage the join code in {} (0600)", join_to.display()), || {
            write_owner_only(&home, join_rel, code.as_bytes())
        })?;
    }
    // the agent always knows where a code is staged, where to report, and to read managed policy while not joined
    let mut agent_args: Vec<String> = vec!["--join-file".into(), join_to.display().to_string(),
                                           "--status-file".into(), status.display().to_string(), "--policy".into()];
    if let Some(url) = &o.coordinator {
        agent_args.extend(["--coordinator".into(), url.clone()]);
    }
    if let Some(n) = o.name.as_ref().filter(|n| !n.trim().is_empty()) {
        agent_args.extend(["--name".into(), n.trim().to_string()]);
    }
    // Windows names no account: the service's virtual account gets the home when the service is created (svc_windows.rs)
    if let (true, Some(a)) = (system, account) {
        // on a re-join the tree is the account's already, and it could have planted links in it: links are never
        // followed, nor another filesystem entered, and a file of someone else's with other hard links is skipped
        for top in [&home, &status_dir] {
            st.run(&format!("chown -R {a}:{a} {} (no link followed; another filesystem, and others' files with other hard \
                             links, skipped)", top.display()), || hand_over(top, a))?;
        }
        if cfg!(target_os = "linux") {
            // rootless containers need the account's runtime directory, which only lingering keeps without a login
            st.run(&format!("loginctl enable-linger {a}"), || { let _ = sh(&["loginctl", "enable-linger", a]); Ok(()) })?;
        }
    }
    // a system node told what to join (a code or an address, from an administrator: `oarbank-node join`, the join
    // window, managed policy, the package's own variables): root's update runner pins the owner keys the agent pins
    // when it joins (docs/design/fleet-updates.md, "Trust"); the package's own pin ran before the node had any
    let joining = system && (o.code.is_some() || o.coordinator.is_some());
    if joining {
        st.run("leave the update trust's pin pending", || {
            if let Err(e) = crate::update::arm(&home, &home.parent().unwrap_or(&home).join("update"), "joining as an administrator") {
                eprintln!("warning: the update trust's pin could not be left pending: {e:#}; pin it once joined with: \
                           {}", crate::update::TRUST_REMEDY);
            }
            Ok(())
        })?;
    }
    // OARBANK_SETUP_NO_SERVICE: the same without loading a service, for `oarbank-node join` in tests and image builds
    if o.no_service || std::env::var_os("OARBANK_SETUP_NO_SERVICE").is_some() {
        println!("agent arguments: run {}", agent_args.join(" "));
        return Ok(home);
    }
    let mut svc: Vec<String> = vec!["service".into(), "install".into(), "--label".into(), p["label"].as_str().unwrap_or(crate::LABEL).into()];
    if system {
        svc.push("--system".into());
        if let (Some(a), false) = (account, cfg!(windows)) {          // Windows: the service's virtual account
            svc.extend(["--user".into(), a.into()]);
        }
    }
    if st.dry {
        svc.push("--dry-run".into());
    }
    svc.push("--".into());
    svc.extend(agent_args);
    crate::service(&crate::Home(home.clone()), &svc)?;
    // the runner, started now, pins as soon as the agent has joined and has the owner keys
    if joining && !st.dry && explicit_home.is_none() {
        crate::update::kick_runner();
    }
    Ok(home)
}

/// The plan directory `rel` (`/`-separated, "" the home itself) of `home`, with `mode`. Below `home` no link is
/// followed (rootfs.rs): at system scope the account owns the home and could have put a link where a directory was,
/// so the directory is opened `O_NOFOLLOW` and its mode set through it.
#[cfg(unix)]
fn make_dir(home: &Path, rel: &str, mode: u32) -> Result<()> {
    use std::os::fd::AsRawFd;
    std::fs::create_dir_all(home)?;                     // the home and its parents: root's, or the person's own
    let fd = crate::rootfs::open_below(home, rel, Some(mode)).with_context(|| plan_path(home, rel).display().to_string())?;
    Ok(crate::rootfs::fchmod(fd.as_raw_fd(), mode)?)
}

#[cfg(not(unix))]
fn make_dir(home: &Path, rel: &str, mode: u32) -> Result<()> {
    let dir = plan_path(home, rel);
    std::fs::create_dir_all(&dir)?;
    chmod(&dir, mode)
}

/// A system account's uid and gid.
#[cfg(unix)]
fn account_ids(name: &str) -> Result<(u32, u32)> {
    let c = std::ffi::CString::new(name)?;
    // SAFETY: a NUL-terminated name; the entry is read before any other getpw* call.
    let pw = unsafe { libc::getpwnam(c.as_ptr()) };
    if pw.is_null() {
        bail!("no account {name:?}");
    }
    Ok(unsafe { ((*pw).pw_uid, (*pw).pw_gid) })
}

/// Hand the tree at `top` to the account (rootfs::chown_tree): its top a real directory in a directory only root
/// writes; what cannot be handed over safely is named and left as it is, so a planted link neither blocks a re-join
/// nor is ever chowned.
#[cfg(unix)]
fn hand_over(top: &Path, account: &str) -> Result<()> {
    let ids = account_ids(account)?;
    let w = crate::rootfs::chown_tree(top, ids, 0, &mut crate::rootfs::fchown_to(ids))
        .with_context(|| format!("{} is not handed to {account}", top.display()))?;
    for (p, why) in &w.skipped {
        eprintln!("warning: {} left as it is, not handed to {account}: {why}", p.display());
    }
    Ok(())
}

#[cfg(not(unix))]
fn hand_over(top: &Path, account: &str) -> Result<()> {
    sh(&["chown", "-R", &format!("{account}:{account}"), &top.display().to_string()]).map(|_| ())
}

/// Write `data` owner-only from the first byte to `rel` (`/`-separated) in `home` (the staged join code): never
/// through a link (rootfs.rs), whatever had the name replaced.
#[cfg(unix)]
fn write_owner_only(home: &Path, rel: &str, data: &[u8]) -> Result<()> {
    use std::os::fd::AsRawFd;
    let (dir, name) = rel.rsplit_once('/').unwrap_or(("", rel));
    let fd = crate::rootfs::open_below(home, dir, Some(0o700)).with_context(|| plan_path(home, dir).display().to_string())?;
    Ok(crate::rootfs::write_new_at(fd.as_raw_fd(), std::ffi::OsStr::new(name), data, 0o600, None)?)
}

#[cfg(not(unix))]
fn write_owner_only(home: &Path, rel: &str, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let p = plan_path(home, rel);
    let _ = std::fs::remove_file(&p);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    o.open(&p)?.write_all(data)?;
    Ok(())
}

/// `remove [--scope personal|system] [--purge] [--dry-run]`: unload and delete the service; `--purge` also deletes
/// what the plan lists (the agent's home: its keys, certificate, caches and logs).
pub fn remove(explicit_home: Option<&Path>, opts: &[String]) -> Result<()> {
    let st = Step { dry: opts.iter().any(|o| o == "--dry-run") };
    let scope = flag(opts, "--scope").unwrap_or_else(|| "personal".into());
    let p = plan();
    let home = scope_home(&scope, explicit_home)?;
    let mut svc: Vec<String> = vec!["service".into(), "uninstall".into(), "--label".into(), p["label"].as_str().unwrap_or(crate::LABEL).into()];
    if p["scopes"][&scope]["service"] == "system" {
        svc.push("--system".into());
    }
    if st.dry {
        svc.push("--dry-run".into());
    }
    crate::service(&crate::Home(home.clone()), &svc)?;
    // workloads outlive a stopped agent (the next one adopts them): a removed node ends them (docs/design/workloads.md)
    let agent = crate::Home(home.clone()).current_bin();
    if agent.exists() || st.dry {
        st.run(&format!("{} --home {} stop-workloads", agent.display(), home.display()), || {
            let out = std::process::Command::new(&agent).arg("--home").arg(&home).arg("stop-workloads").output()?;
            if !out.status.success() {
                eprintln!("stop-workloads: {}", String::from_utf8_lossy(&out.stderr).trim());
            }
            Ok(())
        })?;
    }
    // router port mappings of inbound listeners: the stopped agent released them; whatever its journal still holds
    // (a crash, a router that did not answer) is deleted now, its own mappings only (docs/design/inbound-listeners.md)
    {
        let agent = crate::Home(home.clone()).current_bin();
        if (agent.exists() && home.join("state").join("portmaps.json").exists()) || st.dry {
            st.run(&format!("{} --home {} portmap release-all", agent.display(), home.display()), || {
                let out = std::process::Command::new(&agent).arg("--home").arg(&home).args(["portmap", "release-all"]).output()?;
                if !out.status.success() {
                    eprintln!("portmap release-all: some router mappings stay until their lease runs out: {}",
                              String::from_utf8_lossy(&out.stdout).trim());
                }
                Ok(())
            })?;
        }
    }
    // Windows: the agent's WSL containers session and its storage (up to the session's disk cap) go with the node; its
    // images are a cache, never the node's identity (docs/design/windows-containers.md, "Packaging")
    if cfg!(windows) {
        if agent.exists() || st.dry {
            st.run(&format!("{} --home {} containers remove", agent.display(), home.display()), || {
                let out = std::process::Command::new(&agent).arg("--home").arg(&home).args(["containers", "remove"]).output()?;
                if !out.status.success() {
                    eprintln!("containers remove: {}", String::from_utf8_lossy(&out.stderr).trim());
                }
                Ok(())
            })?;
        }
    }
    if opts.iter().any(|o| o == "--purge") {
        // the container images the node's modules pulled: a Linux host's engine keeps them outside the home
        let agent = crate::Home(home.clone()).current_bin();
        if (agent.exists() && home.join("state").join("module-cleanup.json").exists()) || st.dry {
            st.run(&format!("{} --home {} remove-images", agent.display(), home.display()), || {
                let out = std::process::Command::new(&agent).arg("--home").arg(&home).arg("remove-images").output()?;
                print!("{}", String::from_utf8_lossy(&out.stdout));
                Ok(())
            })?;
        }
        for rel in p["purge"].as_array().cloned().unwrap_or_default() {
            let path = plan_path(&home, rel.as_str().unwrap_or("-"));
            if path.exists() || st.dry {
                st.run(&format!("rm -r {}", path.display()), || Ok(std::fs::remove_dir_all(&path)?))?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_system_scope_home_needs_no_home_variable() {
        // launchd starts the managed-policy job as root with no HOME: the system scope must still resolve
        let p = super::plan();
        let no_home = || -> anyhow::Result<std::path::PathBuf> { anyhow::bail!("HOME is not set") };
        let system = super::expand_home(p["scopes"]["system"]["home"].as_str().unwrap(), no_home).unwrap();
        assert!(system.starts_with(super::system_data()), "{system:?}");
        assert!(super::expand_home(p["scopes"]["personal"]["home"].as_str().unwrap(), no_home).is_err(),
                "the personal scope still says HOME is missing");
    }

    #[test]
    fn the_plan_parses_and_names_both_scopes() {
        let p = super::plan();
        assert_eq!(p["format"], 1);
        assert!(p["scopes"]["personal"]["home"].as_str().unwrap().contains("{user_data}"));
        assert_eq!(p["scopes"]["system"]["account"]["darwin"], "_oarbank");
        assert_eq!(p["scopes"]["system"]["account"]["linux"], "oarbank");
    }
}
