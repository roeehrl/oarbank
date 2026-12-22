//! `oarbank-hostsession-wipe --uid U <path>...`: as root, empty what a host session left that the helper itself was
//! refused (docs/design/host-sessions.md, D67). macOS guards some per-user directories (`$TMPDIR/TemporaryItems`,
//! `~/Library/ContainerManager`) against every program without Full Disk Access, root's too. That access is granted to
//! this program alone, by an MDM's privacy profile, and the helper starts it as a program of its own (os.rs), so the
//! helper, the agent and the sessions never hold it. It starts nothing, reads no contents, and touches only paths
//! inside a slot account's own directories. Without the grant it changes nothing the helper could not.
//! Exit 0 when all is empty, 1 naming what stayed, 2 when refused.

#[path = "../host_session/empty.rs"]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod empty;

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("oarbank-hostsession-wipe: only on macOS");
    std::process::exit(2);
}

#[cfg(target_os = "macos")]
fn main() {
    std::process::exit(match run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        Ok(left) if left.is_empty() => 0,
        Ok(left) => {
            for (p, e) in left {
                eprintln!("oarbank-hostsession-wipe: left {}: {e}", p.display());
            }
            1
        }
        Err(e) => {
            eprintln!("oarbank-hostsession-wipe: {e}");
            2
        }
    });
}

#[cfg(target_os = "macos")]
fn run(args: &[String]) -> Result<Vec<(std::path::PathBuf, String)>, String> {
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    // only root: a session that starts this program itself gets nothing from its access
    if unsafe { libc::getuid() != 0 || libc::geteuid() != 0 } {
        return Err("only root may run this".into());
    }
    let uid: u32 = match args {
        [flag, uid, _, ..] if flag == "--uid" => uid.parse().map_err(|_| "bad --uid".to_string())?,
        _ => return Err("usage: oarbank-hostsession-wipe --uid <uid> <path>...".into()),
    };
    let pw = unsafe { libc::getpwuid(uid) };
    if pw.is_null() {
        return Err(format!("no account with uid {uid}"));
    }
    let text = |p| unsafe { std::ffi::CStr::from_ptr(p) }.to_string_lossy().to_string();
    let (name, home) = unsafe { (text((*pw).pw_name), PathBuf::from(text((*pw).pw_dir))) };
    let owner = |p: &Path| std::fs::symlink_metadata(p).ok().filter(|m| m.is_dir()).map(|m| m.uid());
    let paths: Vec<PathBuf> = args[2..].iter().map(PathBuf::from).collect();
    for p in &paths {
        empty::may_empty(p, &name, uid, &home, &owner, &|d| std::fs::canonicalize(d).ok())?;
    }
    let mut left = vec![];
    for p in paths {
        match std::fs::symlink_metadata(&p) {
            Ok(m) if m.is_dir() => left.extend(empty::root_empty(&p, &|_| false)),
            Ok(_) => {
                if let Err(e) = std::fs::remove_file(&p) {
                    left.push((p, e.to_string()));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => left.push((p, e.to_string())),
        }
    }
    Ok(left)
}
