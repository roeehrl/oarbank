//! `oarbank-node host-session-pool create|list|remove` (docs/design/host-sessions.md, "The node side"): an
//! administrator's pool of dedicated accounts, one per slot, and the root helper's LaunchDaemon.
//!
//! Each account is `obhs-<pool>-<n>`: a uid and a group of its own from 600 up, shell `/usr/bin/false`, hidden, no
//! password (`*`) and Secure Token disabled, so nobody logs in as it and it never takes part in FileVault; its home is
//! under /Users, 0700. `--dry-run` prints every command and changes nothing.

use super::{valid_pool_name, Origin, Pool, Registry, Slot, HOME_MAX_GB, LABEL, REGISTRY};
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const USAGE: &str = "usage: oarbank-node host-session-pool create <pool> --slots N [--home-max-gb G] [--modules m1,m2] [--dry-run]
       oarbank-node host-session-pool list [--json]
       oarbank-node host-session-pool remove <pool> [--force] [--dry-run]
       oarbank-node host-session-pool repin
       (a pool the coordinator declared, origin declared, is changed there: oarbank host-session pool set|remove)";
pub const AGENT_ACCOUNT: &str = "_oarbank";
pub const AGENT_HOME: &str = "/Library/Application Support/Oarbank/agent";
pub const FIRST_ID: u32 = 600;
const PLIST_DIR: &str = "/Library/LaunchDaemons";
const LOG: &str = "/Library/Application Support/Oarbank/host-sessions/helper.log";

fn flag(opts: &[String], name: &str) -> Option<String> {
    opts.iter().position(|o| o == name).and_then(|i| opts.get(i + 1)).cloned()
}

pub fn slot_name(pool: &str, i: usize) -> String {
    format!("obhs-{pool}-{i}")
}

/// The dscl steps that make one slot's account and group (D68: no password, no shell, hidden, no Secure Token).
pub fn account_steps(name: &str, uid: u32, gid: u32, pool: &str, i: usize) -> Vec<Vec<String>> {
    let (u, g) = (format!("/Users/{name}"), format!("/Groups/{name}"));
    let v = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    vec![
        v(&["-create", &g]), v(&["-create", &g, "PrimaryGroupID", &gid.to_string()]),
        v(&["-create", &g, "RealName", &format!("Oarbank host session {pool} {i}")]),
        v(&["-create", &u]), v(&["-create", &u, "UniqueID", &uid.to_string()]), v(&["-create", &u, "PrimaryGroupID", &gid.to_string()]),
        v(&["-create", &u, "UserShell", "/usr/bin/false"]), v(&["-create", &u, "NFSHomeDirectory", &format!("/Users/{name}")]),
        v(&["-create", &u, "RealName", &format!("Oarbank host session {pool} {i}")]), v(&["-create", &u, "IsHidden", "1"]),
        v(&["-create", &u, "Password", "*"]), v(&["-create", &u, "AuthenticationAuthority", ";DisabledTags;SecureToken;"]),
    ]
}

/// The helper's LaunchDaemon (D65): root, kept alive, its own log, listed under Oarbank Node in Login Items.
pub fn plist(launcher: &Path) -> String {
    format!(r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!--
  The host-session root helper (docs/design/host-sessions.md, D65), installed by `oarbank-node host-session-pool create`
  with the first pool and removed with the last. It serves only the agent's account, on /var/run/oarbank-hostsession.sock.
-->
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{}</string>
        <string>host-session-helper</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>Umask</key>
    <integer>18</integer>
    <key>StandardOutPath</key>
    <string>{LOG}</string>
    <key>StandardErrorPath</key>
    <string>{LOG}</string>
    <key>AssociatedBundleIdentifiers</key>
    <array>
        <string>dev.codonic.oarbank.node</string>
    </array>
    <key>ProcessType</key>
    <string>Standard</string>
</dict>
</plist>
"#, xml(&launcher.display().to_string()))
}

fn xml(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// The first `n` ids from FIRST_ID that no account or group uses (the same number for both, so uid = gid). `used` must
/// include the registry's ids (`Registry::ids`), retired ones included: a deleted slot's id is never given again.
pub fn free_ids(used: &[u32], n: usize) -> Vec<u32> {
    (FIRST_ID..60000).filter(|i| !used.contains(i)).take(n).collect()
}

pub(super) struct Plan {
    pub dry: bool,
}

impl Plan {
    pub fn run(&self, argv: &[&str]) -> Result<()> {
        if self.dry {
            println!("{}", argv.iter().map(|a| if a.contains(' ') { format!("'{a}'") } else { a.to_string() }).collect::<Vec<_>>().join(" "));
            return Ok(());
        }
        let o = Command::new(argv[0]).args(&argv[1..]).output().with_context(|| argv[0].to_string())?;
        if !o.status.success() {
            bail!("{}: {}", argv.join(" "), String::from_utf8_lossy(&o.stderr).trim());
        }
        Ok(())
    }
}

#[cfg(unix)]
pub(super) fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

#[cfg(not(unix))]
pub(super) fn is_root() -> bool {
    false
}

pub(super) fn used_ids() -> Result<Vec<u32>> {
    let mut used = vec![];
    for (path, key) in [("/Users", "UniqueID"), ("/Groups", "PrimaryGroupID")] {
        let o = Command::new("/usr/bin/dscl").args([".", "-list", path, key]).output()?;
        used.extend(String::from_utf8_lossy(&o.stdout).lines().filter_map(|l| l.split_whitespace().last()?.parse::<u32>().ok()));
    }
    Ok(used)
}

#[cfg(unix)]
pub(super) fn account(name: &str) -> Option<(u32, u32)> {
    let c = std::ffi::CString::new(name).ok()?;
    let pw = unsafe { libc::getpwnam(c.as_ptr()) };
    (!pw.is_null()).then(|| unsafe { ((*pw).pw_uid, (*pw).pw_gid) })
}

#[cfg(not(unix))]
pub(super) fn account(_name: &str) -> Option<(u32, u32)> {
    None
}

/// Whether a group of this name exists.
#[cfg(unix)]
pub(super) fn group_exists(name: &str) -> bool {
    let Ok(c) = std::ffi::CString::new(name) else { return false };
    !unsafe { libc::getgrnam(c.as_ptr()) }.is_null()
}

#[cfg(not(unix))]
pub(super) fn group_exists(_name: &str) -> bool {
    false
}

/// Whether a slot's name is taken on this machine: an account or a group of that name exists.
pub(super) fn taken(name: &str) -> bool {
    account(name).is_some() || group_exists(name)
}

fn registry_path() -> PathBuf {
    super::Paths::from_env().registry
}

pub fn main(rest: &[String]) -> Result<i32> {
    if !cfg!(target_os = "macos") {
        eprintln!("host sessions are built for macOS only (host_session_unsupported)");
        return Ok(2);
    }
    let action = rest.first().map(String::as_str);
    let dry = rest.iter().any(|a| a == "--dry-run");
    if matches!(action, Some("create" | "remove" | "repin")) && !dry && !is_root() {
        eprintln!("this changes accounts and a LaunchDaemon: run it with sudo (or --dry-run to see the commands)");
        return Ok(77);
    }
    match action {
        Some("create") => create(rest, Plan { dry }),
        Some("remove") => remove(rest, Plan { dry }),
        Some("list") => list(rest),
        Some("repin") => repin(),
        _ => {
            eprintln!("{USAGE}");
            Ok(2)
        }
    }
}

fn create(rest: &[String], plan: Plan) -> Result<i32> {
    let name = rest.get(1).filter(|n| !n.starts_with("--")).context("host-session-pool create <pool> --slots N")?.clone();
    if !valid_pool_name(&name) {
        bail!("{name:?} is not a pool name (^[a-z][a-z0-9-]{{0,31}}$, as a module's sandbox.host_session.pool)");
    }
    let slots: usize = flag(rest, "--slots").and_then(|n| n.parse().ok()).filter(|n| (1..=32).contains(n))
        .context("--slots N, from 1 to 32")?;
    let home_max_gb: f64 = flag(rest, "--home-max-gb").map(|g| g.parse()).transpose()?.unwrap_or(HOME_MAX_GB);
    let modules: Vec<String> = flag(rest, "--modules").map(|m| m.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
        .unwrap_or_default();
    let reg_path = registry_path();
    let mut reg = match Registry::load(&reg_path) {
        Ok(r) => r,
        Err(_) if !reg_path.exists() => {
            let agent = flag(rest, "--agent-account").unwrap_or_else(|| AGENT_ACCOUNT.into());
            let (uid, gid) = account(&agent).with_context(|| format!("no account {agent}: is this a system install of the node?"))?;
            Registry { version: 1, agent_account: agent, agent_uid: uid, agent_gid: gid,
                       agent_home: flag(rest, "--agent-home").map(PathBuf::from).unwrap_or_else(|| AGENT_HOME.into()), pools: vec![],
                       pending: vec![], retired: vec![] }
        }
        Err(e) => return Err(e),
    };
    if reg.pool(&name).is_some() {
        bail!("pool {name} exists (remove it first to change its size)");
    }
    let mut used = if plan.dry { vec![] } else { used_ids()? };
    used.extend(reg.ids());
    let ids = free_ids(&used, slots);
    let mut pool = Pool { name: name.clone(), slots: vec![], home_max_gb, modules, origin: Origin::Local };
    for (i, id) in ids.iter().enumerate() {
        pool.slots.push(make_slot(&plan, &name, i + 1, *id)?);
    }
    reg.pools.push(pool);
    if plan.dry {
        println!("# write {} with pool {name} ({slots} slots)", reg_path.display());
    } else {
        reg.save(&reg_path)?;
    }
    install_helper(&plan)?;
    println!("pool {name}: {slots} slots; the helper cleans them and proves the network, then the node reports them");
    Ok(0)
}

/// Make slot `i` of `pool` with uid and gid `id`: its account and group (D68), and its home, 0700.
pub(super) fn make_slot(plan: &Plan, pool: &str, i: usize, id: u32) -> Result<Slot> {
    let n = slot_name(pool, i);
    if taken(&n) {
        bail!("an account or group {n} exists already and this node did not make it: it is never taken over (delete it, or pick another pool name)");
    }
    for s in account_steps(&n, id, id, pool, i) {
        let mut argv = vec!["/usr/bin/dscl", "."];
        argv.extend(s.iter().map(String::as_str));
        plan.run(&argv)?;
    }
    let home = PathBuf::from(format!("/Users/{n}"));
    if std::fs::symlink_metadata(&home).is_ok_and(|m| !m.is_dir()) {
        bail!("{} exists and is not a directory: the slot's home is never made through it", home.display());
    }
    plan.run(&["/bin/mkdir", "-p", &home.display().to_string()])?;
    plan.run(&["/usr/sbin/chown", &format!("{id}:{id}"), &home.display().to_string()])?;
    plan.run(&["/bin/chmod", "700", &home.display().to_string()])?;
    Ok(Slot { name: n, uid: id, gid: id, home })
}

/// What the directory service holds for a slot's account or group: nothing, a record without its id (a creation cut
/// short), or the record with its id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DsId {
    Missing,
    NoId,
    Id(u32),
}

/// `dscl . -read <path> <key>`'s answer as a DsId (an error for anything else).
pub fn parse_ds_id(ok: bool, out: &str, err: &str, key: &str) -> Result<DsId> {
    if out.contains("No such key") || err.contains("No such key") {
        return Ok(DsId::NoId);
    }
    if !ok {
        if err.contains("eDSRecordNotFound") || err.contains("-14136") {
            return Ok(DsId::Missing);
        }
        bail!("dscl -read {key}: {}", err.trim());
    }
    Ok(out.lines().find_map(|l| l.strip_prefix(&format!("{key}:"))?.trim().parse().ok()).map(DsId::Id).unwrap_or(DsId::NoId))
}

fn ds_id(path: &str, key: &str) -> Result<DsId> {
    let o = Command::new("/usr/bin/dscl").args([".", "-read", path, key]).output().context("/usr/bin/dscl")?;
    parse_ds_id(o.status.success(), &String::from_utf8_lossy(&o.stdout), &String::from_utf8_lossy(&o.stderr), key)
}

/// Whether to delete a slot's account or group record: one already gone is skipped (a retry after a partial delete),
/// one of another id is not this slot's (never deleted), a record without an id is the slot's creation cut short.
pub fn ours(what: &str, found: DsId, want: u32) -> bool {
    match found {
        DsId::Missing => false,
        DsId::NoId => true,
        DsId::Id(id) if id == want => true,
        DsId::Id(id) => {
            eprintln!("warning: {what} has id {id}, not the slot's {want}: not this node's, left alone");
            false
        }
    }
}

/// The checks before a slot's home is deleted: the slot is `obhs-<pool>-<n>` of its pool, its home exactly
/// `<homes>/<slot>` (homes: /Users, or the test mode's directory) and a real directory, not a link. Ok(false): there
/// is no home (a retry, or a creation cut short).
pub fn check_home(pool: &str, s: &Slot, homes: &Path) -> Result<bool> {
    let n = s.name.strip_prefix(&format!("obhs-{pool}-")).and_then(|n| n.parse::<usize>().ok());
    if !valid_pool_name(pool) || !n.is_some_and(|n| n >= 1 && slot_name(pool, n) == s.name) {
        bail!("{} is not a slot of pool {pool}: its home is not deleted", s.name);
    }
    if s.home != homes.join(&s.name) {
        bail!("slot {}'s home {} is not {}: it is not deleted", s.name, s.home.display(), homes.join(&s.name).display());
    }
    match std::fs::symlink_metadata(&s.home) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| s.home.display().to_string()),
        Ok(m) if m.file_type().is_symlink() => bail!("slot {}'s home {} is a symbolic link: it is not deleted", s.name, s.home.display()),
        Ok(m) if !m.is_dir() => bail!("slot {}'s home {} is not a directory: it is not deleted", s.name, s.home.display()),
        Ok(_) => Ok(true),
    }
}

/// Delete a slot of `pool` (the helper stopped first, so it holds no lease): every process of its account killed, the
/// account, its group and its home deleted. A part already gone is skipped, so a retry after a failure or a crash
/// finishes the job; an account or group of another id is not this slot's and is left alone.
pub(super) fn delete_slot(plan: &Plan, pool: &str, s: &Slot) -> Result<()> {
    let home = check_home(pool, s, Path::new("/Users"))?;
    let user = format!("/Users/{}", s.name);
    let group = format!("/Groups/{}", s.name);
    let user_ours = ours(&user, ds_id(&user, "UniqueID")?, s.uid);
    #[cfg(target_os = "macos")]
    if !plan.dry && user_ours {
        use super::os::HostOs;
        let os = super::os::MacOs::new();
        if let Err(e) = os.kill_all(s) {
            eprintln!("warning: {}: {e}", s.name);
        }
    }
    if user_ours {
        plan.run(&["/usr/bin/dscl", ".", "-delete", &user])?;
    }
    if ours(&group, ds_id(&group, "PrimaryGroupID")?, s.gid) {
        plan.run(&["/usr/bin/dscl", ".", "-delete", &group])?;
    }
    if home {
        plan.run(&["/bin/rm", "-rf", "--", &s.home.display().to_string()])?;
    }
    Ok(())
}

/// Stop the helper: its leases end (the agent's attempts get `host_session_unavailable` and are requeued); its next
/// start cleans every slot.
pub(super) fn stop_helper(plan: &Plan) {
    let _ = plan.run(&["/bin/launchctl", "bootout", &format!("system/{LABEL}")]);
}

/// Whether launchd has the helper's job loaded (it keeps a loaded helper running: KeepAlive).
pub(super) fn helper_loaded() -> bool {
    Command::new("/bin/launchctl").args(["print", &format!("system/{LABEL}")]).output().is_ok_and(|o| o.status.success())
}

/// The helper's LaunchDaemon removed (the last pool went).
pub(super) fn remove_helper(plan: &Plan) -> Result<()> {
    let p = PathBuf::from(PLIST_DIR).join(format!("{LABEL}.plist"));
    plan.run(&["/bin/rm", "-f", &p.display().to_string()])
}

/// Write the helper's LaunchDaemon and (re)start it: it reads the registry only at its start.
pub(super) fn install_helper(plan: &Plan) -> Result<()> {
    let exe = std::fs::canonicalize(std::env::current_exe()?)?;
    let p = PathBuf::from(PLIST_DIR).join(format!("{LABEL}.plist"));
    if plan.dry {
        println!("# write {}\n{}", p.display(), plist(&exe));
    } else {
        std::fs::create_dir_all(Path::new(LOG).parent().unwrap())?;
        std::fs::write(&p, plist(&exe))?;
    }
    let _ = plan.run(&["/bin/launchctl", "bootout", &format!("system/{LABEL}")]);
    plan.run(&["/bin/launchctl", "bootstrap", "system", &p.display().to_string()])
}

/// Why a manual `remove` of a pool the coordinator declared is refused (without `--force`).
pub fn declared_refusal(name: &str) -> String {
    format!("pool {name} was declared by the coordinator (origin declared): remove it there with `oarbank host-session pool \
             remove <node> {name}`, or pass --force (the coordinator's next node statement makes it again while it declares it)")
}

/// Take a pool whose accounts were deleted out of the registry, its slots' ids retired: they are never given to another
/// account (which would own every file the old ones left outside their homes).
pub(super) fn drop_pool(reg: &mut Registry, name: &str) {
    for s in reg.pool(name).map(|p| p.slots.clone()).unwrap_or_default() {
        reg.retire(&s);
    }
    reg.pools.retain(|p| p.name != name);
}

fn remove(rest: &[String], plan: Plan) -> Result<i32> {
    let name = rest.get(1).filter(|n| !n.starts_with("--")).context("host-session-pool remove <pool>")?.clone();
    let reg_path = registry_path();
    let mut reg = Registry::load(&reg_path)?;
    let pool = reg.pool(&name).cloned().with_context(|| format!("no pool {name}"))?;
    if pool.origin == Origin::Declared && !rest.iter().any(|a| a == "--force") {
        bail!("{}", declared_refusal(&name));
    }
    // the helper stops first: its leases end; then every process of the pool's accounts is killed here
    stop_helper(&plan);
    for s in &pool.slots {
        delete_slot(&plan, &name, s)?;
    }
    drop_pool(&mut reg, &name);
    if plan.dry {
        println!("# write {} without pool {name}, its ids retired", reg_path.display());
    } else {
        reg.save(&reg_path)?;
    }
    if reg.pools.is_empty() {
        remove_helper(&plan)?;
    } else {
        install_helper(&plan)?;
    }
    println!("pool {name} removed");
    Ok(0)
}

/// `repin`: forget the node id root's reconciler pinned (D72), for an administrator after a legitimate re-join under
/// a new node id; the next statement it applies pins the node again. `oarbank-node leave` does the same.
fn repin() -> Result<i32> {
    let w = super::reconcile::Where::from_args(&[]);
    match super::reconcile::unpin(&w.journal)? {
        Some(n) => println!("host-session pools: node {n} unpinned; the next owner-signed statement for this Mac's node id pins it"),
        None => println!("host-session pools: no node pinned"),
    }
    Ok(0)
}

fn list(rest: &[String]) -> Result<i32> {
    let reg_path = registry_path();
    let reg = match Registry::load(&reg_path) {
        Ok(r) => r,
        Err(_) if !reg_path.exists() => {
            println!("no host-session pools on this node");
            return Ok(0);
        }
        Err(e) => {
            eprintln!("{e:#} (the registry is root's: run it with sudo)");
            return Ok(77);
        }
    };
    let status = helper_status();
    if rest.iter().any(|a| a == "--json") {
        println!("{}", serde_json::to_string_pretty(&serde_json::json!({"registry": reg, "helper": status,
                                                                         "declared": super::reconcile::last_result()}))?);
        return Ok(0);
    }
    println!("helper: {}", status.as_ref().map(|_| "running".to_string()).unwrap_or_else(|| "not running".into()));
    for p in &reg.pools {
        let st = status.as_ref().and_then(|s| s["pools"].as_array()?.iter().find(|x| x["name"] == p.name.as_str()).cloned());
        println!("{}: {} slots, origin {}, home at most {} GB{}", p.name, p.slots.len(), p.origin.name(), p.home_max_gb,
                 if p.modules.is_empty() { String::new() } else { format!(", modules {}", p.modules.join(", ")) });
        if let Some(st) = st {
            println!("  free {} leased {} cleaning {} quarantined {}; network {}", st["free"], st["leased"], st["cleaning"],
                     st["quarantined"], st["network"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(" ")).unwrap_or_default());
            for q in st["quarantine"].as_array().cloned().unwrap_or_default() {
                println!("  quarantined {}: {}", q["slot"].as_str().unwrap_or(""), q["why"].as_str().unwrap_or(""));
            }
        }
        for s in &p.slots {
            println!("  {} uid {} home {}", s.name, s.uid, s.home.display());
        }
    }
    for p in &reg.pending {
        println!("unfinished: {:?} of {} (pool {}); root's reconciler finishes it at its next run", p.op, p.slot.name, p.pool);
    }
    // S32 over the helper's journal (D67): no slot leased twice at once, none leased before its cleaning finished
    let journal = super::Paths::from_env().journal;
    if let Ok(text) = std::fs::read_to_string(&journal) {
        let ts: Vec<super::machine::Transition> = text.lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter_map(|v| serde_json::from_value(v["transition"].clone()).ok()).collect();
        match super::machine::check_s32(&ts) {
            Ok(()) => println!("S32: {} slot transitions journaled, none leased twice or dirty", ts.len()),
            Err(e) => println!("S32 VIOLATED: {e}"),
        }
    }
    // what root's reconciler last did with the coordinator's declaration (D72)
    if let Some(r) = super::reconcile::last_result() {
        match r["error"].as_str() {
            Some(e) => println!("declared pools: statement seq {} refused: {e}", r["seq"]),
            None => println!("declared pools: statement seq {} applied", r["seq"]),
        }
        for (name, p) in r["pools"].as_object().cloned().unwrap_or_default() {
            if let Some(e) = p["error"].as_str() {
                println!("  {name}: failed: {e}");
            }
        }
    }
    let _ = REGISTRY;
    Ok(0)
}

/// The helper's status (root may ask it), or None when it does not answer.
#[cfg(unix)]
pub fn helper_status() -> Option<serde_json::Value> {
    use std::io::{BufRead, BufReader, Write};
    let mut s = std::os::unix::net::UnixStream::connect(super::Paths::from_env().socket).ok()?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(5))).ok()?;
    s.write_all(b"{\"op\":\"status\"}\n").ok()?;
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line).ok()?;
    serde_json::from_str(&line).ok().filter(|v: &serde_json::Value| v["ok"] == true)
}

#[cfg(not(unix))]
pub fn helper_status() -> Option<serde_json::Value> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_account_is_hidden_shell_less_password_less_and_takes_no_secure_token() {
        let steps = account_steps("obhs-ci-1", 601, 601, "ci", 1);
        let has = |want: &[&str]| steps.iter().any(|s| s.iter().map(String::as_str).collect::<Vec<_>>() == want);
        assert!(has(&["-create", "/Users/obhs-ci-1", "UniqueID", "601"]));
        assert!(has(&["-create", "/Users/obhs-ci-1", "UserShell", "/usr/bin/false"]));
        assert!(has(&["-create", "/Users/obhs-ci-1", "IsHidden", "1"]));
        assert!(has(&["-create", "/Users/obhs-ci-1", "Password", "*"]));
        assert!(has(&["-create", "/Users/obhs-ci-1", "AuthenticationAuthority", ";DisabledTags;SecureToken;"]));
        assert!(has(&["-create", "/Groups/obhs-ci-1", "PrimaryGroupID", "601"]));
        assert!(!steps.iter().flatten().any(|s| s.contains("admin")), "never an administrator");
        assert_eq!(slot_name("macos-ci", 2), "obhs-macos-ci-2");
        assert_eq!(free_ids(&[600, 601, 603], 3), vec![602, 604, 605]);
    }

    #[test]
    fn the_helpers_daemon_runs_the_helper_as_root_kept_alive() {
        let p = plist(Path::new("/Library/Oarbank/bin/oarbank-launcher"));
        assert!(p.contains("<string>dev.codonic.oarbank.agent.hostsession</string>"));
        assert!(p.contains("<string>/Library/Oarbank/bin/oarbank-launcher</string>\n        <string>host-session-helper</string>"));
        assert!(p.contains("<key>KeepAlive</key>\n    <true/>") && !p.contains("UserName"), "root, kept alive");
    }

    #[test]
    fn create_refuses_bad_names_and_sizes_before_touching_anything() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(create(&s(&["create", "Bad_Name", "--slots", "2"]), Plan { dry: true }).unwrap_err().to_string().contains("not a pool name"));
        assert!(create(&s(&["create", "ci", "--slots", "0"]), Plan { dry: true }).unwrap_err().to_string().contains("--slots"));
        assert!(create(&s(&["create", "ci"]), Plan { dry: true }).is_err());
    }

    #[test]
    fn a_declared_pool_is_removed_by_the_coordinator_unless_forced() {
        let t = tempfile::Builder::new().prefix("obhs-rm-").tempdir().unwrap();
        let reg = Registry { version: 1, agent_account: "me".into(), agent_uid: 1, agent_gid: 1, agent_home: t.path().into(),
                             pools: vec![Pool { name: "ci".into(), slots: vec![], home_max_gb: 50.0, modules: vec![], origin: Origin::Declared }],
                             pending: vec![], retired: vec![] };
        reg.save(&t.path().join("pools.json")).unwrap();
        // the registry's directory, as the test mode names it
        let _g = super::super::TEST_ENV.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var(super::super::TEST_DIR_ENV, t.path());
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let e = remove(&s(&["remove", "ci", "--dry-run"]), Plan { dry: true }).unwrap_err().to_string();
        assert!(e.contains("oarbank host-session pool remove <node> ci") && e.contains("--force"), "{e}");
        assert_eq!(remove(&s(&["remove", "ci", "--force", "--dry-run"]), Plan { dry: true }).unwrap(), 0);
        std::env::remove_var(super::super::TEST_DIR_ENV);
    }

    #[test]
    fn a_removed_pools_ids_are_retired_and_never_given_again() {
        let slot = |n: usize, id: u32| Slot { name: slot_name("ci", n), uid: id, gid: id, home: format!("/Users/obhs-ci-{n}").into() };
        let mut reg = Registry { version: 1, agent_account: "me".into(), agent_uid: 1, agent_gid: 1, agent_home: "/a".into(),
                                 pools: vec![Pool { name: "ci".into(), slots: vec![slot(1, 600), slot(2, 601)], home_max_gb: 50.0,
                                                    modules: vec![], origin: Origin::Local },
                                             Pool { name: "vm".into(), slots: vec![slot(1, 602)], home_max_gb: 50.0,
                                                    modules: vec![], origin: Origin::Local }],
                                 pending: vec![], retired: vec![] };
        drop_pool(&mut reg, "ci");
        assert_eq!(reg.retired, vec![600, 601]);
        assert_eq!(reg.pools.len(), 1);
        // the next pool made (the directory service no longer lists 600 and 601) skips them
        let used: Vec<u32> = reg.ids().collect();
        assert_eq!(free_ids(&used, 2), vec![603, 604]);
    }
}
