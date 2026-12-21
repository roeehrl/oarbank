//! What runs as a slot's account (docs/design/host-sessions.md, D65 and D67): the shim that drops root for the account
//! and executes a command, and the three small jobs the helper starts at the account's uid so that they can only ever
//! reach what that account can: the kill sweep, the wipe and the network proof. Each refuses to run as root.

use anyhow::{bail, Result};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn flag(opts: &[String], name: &str) -> Option<String> {
    opts.iter().position(|o| o == name).and_then(|i| opts.get(i + 1)).cloned()
}

#[cfg(unix)]
fn ids() -> (u32, u32) {
    unsafe { (libc::getuid(), libc::geteuid()) }
}

#[cfg(not(unix))]
fn ids() -> (u32, u32) {
    (0, 0)
}

/// Refuse to act as root, and act only as the uid the helper meant (`--as <uid>`): a sweep or a wipe at the wrong uid
/// would reach someone else.
fn as_account(rest: &[String]) -> Result<u32> {
    let want: u32 = flag(rest, "--as").and_then(|u| u.parse().ok()).ok_or_else(|| anyhow::anyhow!("--as <uid> is required"))?;
    let (uid, euid) = ids();
    if uid == 0 || euid == 0 || want == 0 {
        bail!("refusing to run as root");
    }
    if uid != want || euid != want {
        bail!("running as uid {uid}/{euid}, not {want}");
    }
    Ok(want)
}

/// `host-session-exec --uid U --gid G --user NAME --cwd DIR -- argv...`: started by `launchctl asuser U` as root,
/// in the account's bootstrap namespace and audit session; drops to the account for good and executes argv with the
/// environment it was given. Exit 127 when it cannot.
pub fn exec_main(rest: &[String]) -> Result<i32> {
    let split = rest.iter().position(|a| a == "--").unwrap_or(rest.len());
    let (opts, argv) = (&rest[..split], rest.get(split + 1..).unwrap_or(&[]));
    if argv.is_empty() {
        eprintln!("host-session-exec: no command");
        return Ok(127);
    }
    let uid: u32 = flag(opts, "--uid").and_then(|u| u.parse().ok()).unwrap_or(0);
    let gid: u32 = flag(opts, "--gid").and_then(|u| u.parse().ok()).unwrap_or(0);
    let user = flag(opts, "--user").unwrap_or_default();
    let cwd = flag(opts, "--cwd").map(PathBuf::from);
    if uid == 0 || gid == 0 || user.is_empty() {
        eprintln!("host-session-exec: refusing to run a command as root");
        return Ok(127);
    }
    #[cfg(unix)]
    {
        if let Err(e) = drop_to(uid, gid, &user) {
            eprintln!("host-session-exec: {e}");
            return Ok(127);
        }
        if let Some(c) = &cwd {
            if let Err(e) = std::env::set_current_dir(c) {
                eprintln!("host-session-exec: cd {}: {e}", c.display());
                return Ok(127);
            }
        }
        unsafe { libc::umask(0o022) };
        use std::os::unix::process::CommandExt;
        let e = std::process::Command::new(&argv[0]).args(&argv[1..]).exec();
        eprintln!("host-session-exec: {}: {e}", argv[0]);
        Ok(127)
    }
    #[cfg(not(unix))]
    {
        let _ = (cwd, gid);
        eprintln!("host-session-exec: host sessions are not built for this platform");
        Ok(127)
    }
}

/// Become the account for good: its groups, gid and uid, then check that root cannot be regained.
#[cfg(unix)]
pub fn drop_to(uid: u32, gid: u32, user: &str) -> Result<()> {
    let (cur, _) = ids();
    if cur == uid {
        return Ok(());                                  // already the account (test mode runs as its own account)
    }
    let name = std::ffi::CString::new(user)?;
    unsafe {
        if libc::initgroups(name.as_ptr(), gid as _) != 0 {
            bail!("initgroups({user}): {}", std::io::Error::last_os_error());
        }
        if libc::setgid(gid) != 0 {
            bail!("setgid({gid}): {}", std::io::Error::last_os_error());
        }
        if libc::setuid(uid) != 0 {
            bail!("setuid({uid}): {}", std::io::Error::last_os_error());
        }
        if libc::setuid(0) == 0 || libc::getuid() != uid || libc::geteuid() != uid {
            bail!("the account's uid did not stick");
        }
    }
    Ok(())
}

/// `host-session-sweep --as <uid> --signal KILL|STOP|CONT`: at the account's uid, signal every process of that uid but
/// this one (`kill(-1, sig)`, man 2 kill): the kernel cannot deliver it to anyone else's process.
pub fn sweep_main(rest: &[String]) -> Result<i32> {
    let uid = match as_account(rest) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("host-session-sweep: {e}");
            return Ok(2);
        }
    };
    #[cfg(unix)]
    {
        let sig = match flag(rest, "--signal").as_deref() {
            Some("KILL") | None => libc::SIGKILL,
            Some("STOP") => libc::SIGSTOP,
            Some("CONT") => libc::SIGCONT,
            Some(s) => {
                eprintln!("host-session-sweep: unknown signal {s}");
                return Ok(2);
            }
        };
        let r = unsafe { libc::kill(-1, sig) };
        let e = std::io::Error::last_os_error();
        // ESRCH: no process of the uid but this one
        if r != 0 && e.raw_os_error() != Some(libc::ESRCH) {
            eprintln!("host-session-sweep: kill(-1) as {uid}: {e}");
            return Ok(1);
        }
        Ok(0)
    }
    #[cfg(not(unix))]
    {
        let _ = uid;
        Ok(2)
    }
}

/// Remove everything inside `dir` (not `dir` itself) without following a symlink out of it; Err lists what stayed.
pub fn empty_dir(dir: &Path) -> Result<(), String> {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    let mut left = vec![];
    for e in rd.flatten() {
        let p = e.path();
        let r = match std::fs::symlink_metadata(&p) {
            Ok(m) if m.is_dir() => std::fs::remove_dir_all(&p),
            Ok(_) => std::fs::remove_file(&p),
            Err(e) => Err(e),
        };
        if let Err(err) = r {
            if err.kind() != std::io::ErrorKind::NotFound {
                left.push(format!("{}: {err}", p.display()));
            }
        }
    }
    if left.is_empty() { Ok(()) } else { Err(left.join("; ")) }
}

/// The account's per-user temporary and cache directories (macOS `confstr`), created by the call when missing.
#[cfg(target_os = "macos")]
pub fn darwin_user_dirs() -> Vec<PathBuf> {
    const CS_DARWIN_USER_CACHE_DIR: libc::c_int = 65538;
    [libc::_CS_DARWIN_USER_TEMP_DIR, CS_DARWIN_USER_CACHE_DIR].iter().filter_map(|&name| {
        let mut buf = vec![0u8; 1024];
        let n = unsafe { libc::confstr(name, buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
        (n > 1 && n <= buf.len()).then(|| PathBuf::from(String::from_utf8_lossy(&buf[..n - 1]).to_string()))
    }).collect()
}

#[cfg(not(target_os = "macos"))]
pub fn darwin_user_dirs() -> Vec<PathBuf> {
    vec![]
}

/// `host-session-dirs --as <uid>`: at the account's uid, print its per-user temporary and cache directories, one a
/// line (only the account can ask the system for them). Root checks each before it touches it (os.rs wipe).
pub fn dirs_main(rest: &[String]) -> Result<i32> {
    if let Err(e) = as_account(rest) {
        eprintln!("host-session-dirs: {e}");
        return Ok(2);
    }
    for d in darwin_user_dirs() {
        println!("{}", d.display());
    }
    Ok(0)
}

/// Whether what stayed after root's pass is nothing of the account's: a directory that holds nothing (or only
/// directories that stay the same way) and that the system refuses to remove even for root, with the account's own
/// file flags cleared. Per-user daemons make them and macOS guards them by path or by a system flag
/// (`~/Library/Preferences`, `$TMPDIR/TemporaryItems`, `$TMPDIR/com.apple.trustd`). The account cannot make a
/// directory root is refused, so nothing but these fixed names passes through to the next session.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn stays_harmlessly(is_dir: bool, holds_nothing: bool, refused_to_root: bool) -> bool {
    is_dir && holds_nothing && refused_to_root
}

/// Whether a directory with this link count holds nothing: on the Mac's filesystems a directory's count is two plus
/// its entries, files included.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn holds_nothing(nlink: u64) -> bool {
    nlink == 2
}

/// Clear the flags an account can set on its own entries (`uchg`, `uappnd`, ...), which would refuse root's removal.
#[cfg(target_os = "macos")]
fn clear_user_flags(p: &Path, flags: u32) {
    use std::os::unix::ffi::OsStrExt;
    if flags & 0xffff != 0 {
        if let Ok(c) = std::ffi::CString::new(p.as_os_str().as_bytes()) {
            unsafe { libc::lchflags(c.as_ptr(), flags & !0xffff) };
        }
    }
}

/// Root's pass over `dir` after the account's own wipe left something (macOS): remove every entry, depth first and
/// never through a symlink; a directory that will not go stays only if `stays_harmlessly`. What still stayed, named.
#[cfg(target_os = "macos")]
pub fn root_empty(dir: &Path, sealed: &dyn Fn(&Path) -> bool) -> Vec<String> {
    use std::os::macos::fs::MetadataExt;
    let mut left = vec![];
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return left,
        // macOS refuses a service even the listing of some of these directories, but not their link count, which
        // is two plus the entries they hold: one that holds nothing is left to the caller's removal
        Err(_) if std::fs::symlink_metadata(dir).is_ok_and(|m| holds_nothing(m.st_nlink())) => return left,
        // one the system keeps for its own daemons (`~/Library/ContainerManager` after an Xcode build) is refused to
        // the account as well: what the account can neither list nor write in, no job of it put anything into, and
        // no later one reads; it stays with whatever the system keeps there
        Err(err) if err.raw_os_error() == Some(libc::EPERM) && sealed(dir) => return left,
        // a directory root may not read and that holds something never stays
        Err(err) => return vec![format!("{}: {err}", dir.display())],
    };
    for e in rd.flatten() {
        let p = e.path();
        let Ok(m) = std::fs::symlink_metadata(&p) else { continue };
        clear_user_flags(&p, m.st_flags());
        if !m.is_dir() {
            match std::fs::remove_file(&p) {
                Err(err) if err.kind() != std::io::ErrorKind::NotFound => left.push(format!("{}: {err}", p.display())),
                _ => {}
            }
            continue;
        }
        let inner = root_empty(&p, sealed);
        if !inner.is_empty() {
            left.extend(inner);
            continue;
        }
        match std::fs::remove_dir(&p) {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                // everything in it is gone or stays harmlessly itself (then it is "not empty"); refused is EPERM
                let refused = matches!(err.raw_os_error(), Some(libc::EPERM) | Some(libc::ENOTEMPTY));
                if !stays_harmlessly(true, true, refused) {
                    left.push(format!("{}: {err}", p.display()));
                }
            }
            _ => {}
        }
    }
    left
}

/// The shared world-writable places an account may have left entries in.
pub const SHARED_DIRS: &[&str] = &["/tmp", "/private/var/tmp", "/Users/Shared"];

/// `host-session-wipe --as <uid> --home H [--shared yes]`: at the account's uid, empty its home, its per-user temporary and cache
/// directories, and remove its own entries in the shared world-writable places. Exit 1 naming what stayed.
pub fn wipe_main(rest: &[String]) -> Result<i32> {
    let uid = match as_account(rest) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("host-session-wipe: {e}");
            return Ok(2);
        }
    };
    let Some(home) = flag(rest, "--home").map(PathBuf::from) else {
        eprintln!("host-session-wipe: --home is required");
        return Ok(2);
    };
    let mut left = vec![];
    for d in std::iter::once(home).chain(darwin_user_dirs()) {
        if let Err(e) = empty_dir(&d) {
            left.push(e);
        }
    }
    if flag(rest, "--shared").as_deref() == Some("yes") {
        #[cfg(unix)]
        for d in SHARED_DIRS {
            use std::os::unix::fs::MetadataExt;
            for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
                let p = e.path();
                if std::fs::symlink_metadata(&p).is_ok_and(|m| m.uid() == uid) {
                    let r = if std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()) { std::fs::remove_dir_all(&p) } else { std::fs::remove_file(&p) };
                    if let Err(err) = r {
                        left.push(format!("{}: {err}", p.display()));
                    }
                }
            }
        }
    }
    if left.is_empty() {
        Ok(0)
    } else {
        eprintln!("host-session-wipe: left {}", left.join("; "));
        Ok(1)
    }
}

/// Whether, at the account's uid, `dir` is sealed against it: it may neither list the directory nor create in it.
pub fn sealed_to_me(dir: &Path) -> bool {
    let perm = |e: &std::io::Error| e.raw_os_error() == Some(libc::EPERM) || e.kind() == std::io::ErrorKind::PermissionDenied;
    let unlistable = std::fs::read_dir(dir).err().is_some_and(|e| perm(&e));
    let probe = dir.join(".oarbank-seal-probe");
    let uncreatable = match std::fs::OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            false
        }
        Err(e) => perm(&e),
    };
    unlistable && uncreatable
}

/// `host-session-sealed --as <uid> --path P`: exit 0 when P is sealed against the account (sealed_to_me), 1 when not,
/// 2 when it cannot say.
pub fn sealed_main(rest: &[String]) -> Result<i32> {
    if let Err(e) = as_account(rest) {
        eprintln!("host-session-sealed: {e}");
        return Ok(2);
    }
    let Some(p) = flag(rest, "--path").map(PathBuf::from) else {
        eprintln!("host-session-sealed: --path is required");
        return Ok(2);
    };
    Ok(if sealed_to_me(&p) { 0 } else { 1 })
}

/// `host-session-probe --as <uid> --connect ADDR`: at the account's uid, connect to ADDR, a listener of the helper's
/// on loopback. Exit 0 when it connects, 1 when it does not (refused or timed out), 2 when it cannot try. The helper
/// runs it twice, without and with the account's rule (pf::proved).
pub fn probe_main(rest: &[String]) -> Result<i32> {
    if let Err(e) = as_account(rest) {
        eprintln!("host-session-probe: {e}");
        return Ok(2);
    }
    let addr: std::net::SocketAddr = match flag(rest, "--connect").map(|a| a.parse()) {
        Some(Ok(a)) => a,
        Some(Err(e)) => {
            eprintln!("host-session-probe: {e}");
            return Ok(2);
        }
        None => {
            eprintln!("host-session-probe: --connect <address> is required");
            return Ok(2);
        }
    };
    let t0 = Instant::now();
    match std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(1000)) {
        Ok(_) => Ok(0),
        Err(e) => {
            eprintln!("host-session-probe: {addr}: {e} after {} ms", t0.elapsed().as_millis());
            Ok(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_jobs_at_the_accounts_uid_refuse_another_uid_and_root() {
        let me = ids().0;
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        // the wrong uid: refused before anything is signalled
        assert_eq!(sweep_main(&s(&["--as", &(me + 1).to_string(), "--signal", "STOP"])).unwrap(), 2);
        assert_eq!(sweep_main(&s(&["--signal", "KILL"])).unwrap(), 2);
        assert_eq!(sweep_main(&s(&["--as", "0"])).unwrap(), 2);
        assert_eq!(wipe_main(&s(&["--as", &(me + 1).to_string(), "--home", "/nonexistent"])).unwrap(), 2);
        assert_eq!(probe_main(&s(&["--as", &(me + 1).to_string()])).unwrap(), 2);
        assert_eq!(dirs_main(&s(&["--as", &(me + 1).to_string()])).unwrap(), 2);
        // what may stay after a wipe: only a directory that holds nothing and that root itself is refused
        assert!(stays_harmlessly(true, true, true));
        assert!(!stays_harmlessly(true, false, true), "not while it holds anything");
        assert!(!stays_harmlessly(true, true, false), "not when the removal failed for another reason");
        assert!(!stays_harmlessly(false, true, true));
        assert!(holds_nothing(2) && !holds_nothing(3) && !holds_nothing(1));
        // a directory the account may list or write in is not sealed against it
        {
            let t = tempfile::tempdir().unwrap();
            assert!(!sealed_to_me(t.path()));
            assert!(std::fs::read_dir(t.path()).unwrap().next().is_none(), "the probe leaves nothing");
            assert_eq!(sealed_main(&s(&["--as", &(me + 1).to_string(), "--path", "/"])).unwrap(), 2);
        }
        #[cfg(target_os = "macos")]
        {
            // root's pass removes what it can, the account's own locked entries included, and names nothing
            use std::os::unix::ffi::OsStrExt;
            let t = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(t.path().join("a/b")).unwrap();
            std::fs::write(t.path().join("a/b/f"), b"x").unwrap();
            let locked = t.path().join("a/locked");
            std::fs::write(&locked, b"x").unwrap();
            let c = std::ffi::CString::new(locked.as_os_str().as_bytes()).unwrap();
            assert_eq!(unsafe { libc::lchflags(c.as_ptr(), 0x2) }, 0, "uchg");
            std::os::unix::fs::symlink("/usr", t.path().join("link")).unwrap();
            // the count this relies on: two for an empty directory, one more for each entry
            use std::os::macos::fs::MetadataExt;
            assert_eq!(std::fs::metadata(t.path().join("a/b")).unwrap().st_nlink(), 3);
            std::fs::create_dir(t.path().join("e")).unwrap();
            assert!(holds_nothing(std::fs::metadata(t.path().join("e")).unwrap().st_nlink()));
            assert_eq!(root_empty(t.path(), &|_| false), Vec::<String>::new());
            assert!(std::fs::read_dir(t.path()).unwrap().next().is_none());
            assert!(std::path::Path::new("/usr/bin").exists());
        }
        if me != 0 {
            // the probe says whether it connected: to a listener yes, to a closed port no; no address, no try
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap().to_string();
            assert_eq!(probe_main(&s(&["--as", &me.to_string(), "--connect", &addr])).unwrap(), 0);
            drop(l);
            assert_eq!(probe_main(&s(&["--as", &me.to_string(), "--connect", &addr])).unwrap(), 1);
            assert_eq!(probe_main(&s(&["--as", &me.to_string()])).unwrap(), 2);
        }
        // the shim never runs a command as root
        assert_eq!(exec_main(&s(&["--uid", "0", "--gid", "0", "--user", "root", "--", "/usr/bin/true"])).unwrap(), 127);
        assert_eq!(exec_main(&s(&["--uid", "601"])).unwrap(), 127);
    }

    #[test]
    fn emptying_a_home_never_follows_a_link_out_of_it() {
        let t = tempfile::Builder::new().prefix("obhs-wipe-").tempdir().unwrap();
        let (home, outside) = (t.path().join("home"), t.path().join("outside"));
        std::fs::create_dir_all(home.join("Library/Developer/CoreSimulator")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("keep"), b"x").unwrap();
        std::fs::write(home.join("Library/Developer/CoreSimulator/device.plist"), b"x").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, home.join("link")).unwrap();
            std::os::unix::fs::symlink(&outside, home.join("Library/deep-link")).unwrap();
        }
        empty_dir(&home).unwrap();
        assert!(home.is_dir() && std::fs::read_dir(&home).unwrap().next().is_none(), "the home is empty");
        assert!(outside.join("keep").exists(), "nothing outside it went");
        assert!(empty_dir(&t.path().join("missing")).is_ok());
    }
}
