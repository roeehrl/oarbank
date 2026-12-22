//! Root's emptying of a slot's directories after a session (docs/design/host-sessions.md, D67), shared by the helper
//! (os.rs, `wipe`) and by `oarbank-hostsession-wipe` (src/bin), the one program that may hold Full Disk Access. That
//! program compiles this file on its own, so it uses nothing else of the launcher's.

use std::path::{Component, Path, PathBuf};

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
pub fn root_empty(dir: &Path, sealed: &dyn Fn(&Path) -> bool) -> Vec<(PathBuf, String)> {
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
        Err(err) => return vec![(dir.to_path_buf(), err.to_string())],
    };
    for e in rd.flatten() {
        let p = e.path();
        let Ok(m) = std::fs::symlink_metadata(&p) else { continue };
        clear_user_flags(&p, m.st_flags());
        if !m.is_dir() {
            match std::fs::remove_file(&p) {
                Err(err) if err.kind() != std::io::ErrorKind::NotFound => left.push((p, err.to_string())),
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
                    left.push((p, err.to_string()));
                }
            }
            _ => {}
        }
    }
    left
}

/// Whether `oarbank-hostsession-wipe` may empty `path` for the slot account `name` (`uid`, home `home`): only what lies
/// inside that account's own home, or inside its own per-user directory under /private/var/folders, reached through no
/// symlink. `owner` is the owner of an existing directory, `real` the path with its links resolved.
#[allow(dead_code)] // the helper compiles this file too and does not call it
pub fn may_empty(path: &Path, name: &str, uid: u32, home: &Path, owner: &dyn Fn(&Path) -> Option<u32>,
                 real: &dyn Fn(&Path) -> Option<PathBuf>) -> Result<(), String> {
    let no = |why: &str| Err(format!("{}: {why}", path.display()));
    if uid == 0 || !name.starts_with("obhs-") || home != Path::new("/Users").join(name) {
        return no("not a host-session account's");
    }
    if !path.is_absolute() || path.components().any(|c| !matches!(c, Component::RootDir | Component::Normal(_))) {
        return no("not a plain absolute path");
    }
    let base = if path.starts_with(home) {
        home.to_path_buf()
    } else if path.starts_with("/private/var/folders") {
        path.components().take(6).collect() // /, private, var, folders, xx, yyyy
    } else {
        return no("outside the account's directories");
    };
    if path == base {
        return no("not inside the account's directories");
    }
    if owner(&base) != Some(uid) {
        return no("in a directory that is not the account's");
    }
    match path.parent() {
        Some(d) if real(d).as_deref() == Some(d) => Ok(()),
        _ => no("reached through a link"),
    }
}

#[cfg(all(test, unix))] // the paths are macOS's: not absolute on Windows
mod tests {
    use super::*;

    #[test]
    fn only_the_slot_accounts_own_directories_may_be_emptied() {
        let home = Path::new("/Users/obhs-ci-1");
        let owner = |p: &Path| match p.to_str().unwrap() {
            "/Users/obhs-ci-1" | "/private/var/folders/1f/abc" => Some(601),
            "/private/var/folders/zz/other" => Some(501),
            _ => Some(0),
        };
        let real = |p: &Path| Some(if p.ends_with("linked") { PathBuf::from("/etc") } else { p.to_path_buf() });
        let ok = |p: &str| may_empty(Path::new(p), "obhs-ci-1", 601, home, &owner, &real).is_ok();
        assert!(ok("/private/var/folders/1f/abc/T/TemporaryItems"));
        assert!(ok("/Users/obhs-ci-1/Library/Preferences"));
        for p in ["/Users/obhs-ci-1", "/private/var/folders/1f/abc", "/private/var/folders/1f", "/private/var/folders",
                  "/private/var/folders/zz/other/T/x", "/Users/someone/Library", "/Users/obhs-ci-10/x", "/etc/x",
                  "/Users/obhs-ci-1/../someone/x", "Library/x", "/Users/obhs-ci-1/linked/x"] {
            assert!(!ok(p), "{p}");
        }
        let as_account = |name: &str, uid, home: &str| may_empty(Path::new("/Users/obhs-ci-1/x"), name, uid, Path::new(home), &owner, &real);
        assert!(as_account("someone", 601, "/Users/obhs-ci-1").is_err());
        assert!(as_account("obhs-ci-1", 0, "/Users/obhs-ci-1").is_err());
        assert!(as_account("obhs-ci-1", 601, "/Users").is_err());
    }
}
