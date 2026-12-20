//! Root's file operations in directories the node's service account owns: the agent's home, the status directory and
//! the update spool (`_oarbank` on macOS, `oarbank` on Linux). That account could replace any path in them with a
//! symbolic link, or a hard link to a root-owned file on the same volume (macOS does not restrict hard links to files
//! one owns), so root never resolves a path below such a directory: every component is opened `O_NOFOLLOW` relative to
//! the directory above it, files are created `O_EXCL` (never through a link, never an existing inode), and ownership
//! and modes are changed through the descriptor of what was checked, never by path.
//!
//! - `open_below` / `write_new_at` / `replace_at` / `unlink_at`: create and replace files below a trusted directory.
//! - `chown_tree`: hand a tree to the account (`oarbank-node join` at system scope). Its top must be a real directory
//!   whose parent is root's and not writable by group or others; below it links are never followed, another
//!   filesystem is never entered, and a file the account does not own that has other hard links is never handed over
//!   (skipped and reported: a planted link must not block a re-join, and must never be chowned).

use std::ffi::{CStr, CString, OsStr};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

fn cvt(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
}

fn cstr(s: &OsStr) -> io::Result<CString> {
    CString::new(s.as_bytes()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a NUL in a path"))
}

/// One path component: no separator, not `.` or `..`.
fn component(name: &OsStr) -> io::Result<CString> {
    let b = name.as_bytes();
    if b.is_empty() || b == b"." || b == b".." || b.contains(&b'/') {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{name:?} is not a single path component")));
    }
    cstr(name)
}

const DIR_FLAGS: libc::c_int = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

/// A directory by its path, following links on the way (the path itself is trusted: root's own, or the home whose
/// parent is root's).
pub fn open_dir(path: &Path) -> io::Result<OwnedFd> {
    let c = cstr(path.as_os_str())?;
    let fd = cvt(unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) })?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The directory `name` in `dir`, never through a link; made with `mode` first when missing and `mode` is given.
pub fn open_dir_at(dir: RawFd, name: &OsStr, mode: Option<u32>) -> io::Result<OwnedFd> {
    let c = component(name)?;
    let open = || cvt(unsafe { libc::openat(dir, c.as_ptr(), DIR_FLAGS) });
    let fd = match (open(), mode) {
        (Err(e), Some(m)) if e.kind() == io::ErrorKind::NotFound => {
            match cvt(unsafe { libc::mkdirat(dir, c.as_ptr(), m as libc::mode_t) }) {
                Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
                _ => {}
            }
            open()?
        }
        (r, _) => r?,
    };
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The directory `rel` (`/`-separated) below the trusted directory `base`: every component of `rel` opened without
/// following a link, each made with `mode` when missing and `mode` is given. `rel` empty: `base` itself.
pub fn open_below(base: &Path, rel: &str, mode: Option<u32>) -> io::Result<OwnedFd> {
    let mut fd = open_dir(base)?;
    for c in rel.split('/').filter(|c| !c.is_empty()) {
        fd = open_dir_at(fd.as_raw_fd(), OsStr::new(c), mode)?;
    }
    Ok(fd)
}

/// `name` in `dir` removed, a link itself and never what it names; nothing when it is missing.
pub fn unlink_at(dir: RawFd, name: &OsStr) -> io::Result<()> {
    let c = component(name)?;
    match cvt(unsafe { libc::unlinkat(dir, c.as_ptr(), 0) }) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r.map(|_| ()),
    }
}

/// Write `data` to a new file `name` in `dir` with `mode` (and `owner`'s uid and gid), from the first byte: whatever
/// had that name (a file, a link) is removed first, and the file is created `O_EXCL | O_NOFOLLOW`, so a link put
/// there meanwhile fails the call rather than being followed.
pub fn write_new_at(dir: RawFd, name: &OsStr, data: &[u8], mode: u32, owner: Option<(u32, u32)>) -> io::Result<()> {
    use std::io::Write;
    unlink_at(dir, name)?;
    let c = component(name)?;
    let fd = cvt(unsafe {
        libc::openat(dir, c.as_ptr(), libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                     mode as libc::c_uint)
    })?;
    let mut f = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    cvt(unsafe { libc::fchmod(f.as_raw_fd(), mode as libc::mode_t) })?;          // the umask took bits off
    if let Some((uid, gid)) = owner {
        cvt(unsafe { libc::fchown(f.as_raw_fd(), uid, gid) })?;
    }
    f.write_all(data)?;
    f.sync_all()
}

/// Replace `name` in `dir` atomically with a new file (`write_new_at` on `.<name>.tmp`, renamed over it in `dir`).
pub fn replace_at(dir: RawFd, name: &OsStr, data: &[u8], mode: u32, owner: Option<(u32, u32)>) -> io::Result<()> {
    let mut tmp = std::ffi::OsString::from(".");
    tmp.push(name);
    tmp.push(".tmp");
    write_new_at(dir, &tmp, data, mode, owner)?;
    let (t, n) = (component(&tmp)?, component(name)?);
    if let Err(e) = cvt(unsafe { libc::renameat(dir, t.as_ptr(), dir, n.as_ptr()) }) {
        let _ = unlink_at(dir, &tmp);
        return Err(e);
    }
    Ok(())
}

/// Replace `name` in the directory `dir` with a new file of `mode`, owned as `dir` is (root writing the account's file
/// in a directory the account owns, as the status directory): `replace_at`. `dir` itself is trusted (its parent is
/// root's, so only root could swap it).
pub fn replace_in(dir: &Path, name: &str, data: &[u8], mode: u32) -> io::Result<()> {
    let fd = open_dir(dir)?;
    let m = fstat(fd.as_raw_fd())?;
    replace_at(fd.as_raw_fd(), OsStr::new(name), data, mode, Some((m.uid, m.gid)))
}

/// `dir` opened without following a link at its last component (its parent is trusted: the agent's home, whose
/// parent is root's); made with `mode` when missing and `mode` is given.
fn open_child(dir: &Path, mode: Option<u32>) -> io::Result<OwnedFd> {
    let bad = || io::Error::new(io::ErrorKind::InvalidInput, format!("{} has no parent", dir.display()));
    let (parent, name) = (dir.parent().ok_or_else(bad)?, dir.file_name().ok_or_else(bad)?);
    let p = open_dir(parent)?;
    open_dir_at(p.as_raw_fd(), name, mode)
}

/// The update runner's `SpoolFs::replace`: `name` in the agent's spool `dir` replaced by a new file, owned as the
/// spool is (the agent's account), never written through a link.
pub fn spool_replace(dir: &Path, name: &str, data: &[u8]) -> io::Result<()> {
    let fd = open_child(dir, Some(0o755))?;
    let m = fstat(fd.as_raw_fd())?;
    replace_at(fd.as_raw_fd(), OsStr::new(name), data, 0o644, Some((m.uid, m.gid)))
}

/// The update runner's `SpoolFs::remove`: `name` removed from the agent's spool `dir` (a link itself, never its
/// target), or renamed to `aside` there when it cannot be (a directory).
pub fn spool_remove(dir: &Path, name: &str, aside: &str) -> io::Result<()> {
    let fd = match open_child(dir, None) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        r => r?,
    };
    match unlink_at(fd.as_raw_fd(), OsStr::new(name)) {
        Err(e) => {
            let (n, a) = (component(OsStr::new(name))?, component(OsStr::new(aside))?);
            cvt(unsafe { libc::renameat(fd.as_raw_fd(), n.as_ptr(), fd.as_raw_fd(), a.as_ptr()) }).map(|_| ()).map_err(|_| e)
        }
        ok => ok,
    }
}

/// The bytes of the regular file `name` in `dir` (never through a link, at most `max`); None when it is missing, is
/// not a regular file or is larger.
pub fn read_at(dir: RawFd, name: &OsStr, max: u64) -> io::Result<Option<Vec<u8>>> {
    use std::io::Read;
    let c = component(name)?;
    let fd = match cvt(unsafe { libc::openat(dir, c.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC) }) {
        Ok(fd) => fd,
        Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ELOOP) => return Ok(None),
        Err(e) => return Err(e),
    };
    let f = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    if !f.metadata()?.is_file() {
        return Ok(None);
    }
    let mut out = vec![];
    f.take(max + 1).read_to_end(&mut out)?;
    Ok((out.len() as u64 <= max).then_some(out))
}

/// Set `fd`'s mode (an opened directory or file: never a path).
pub fn fchmod(fd: RawFd, mode: u32) -> io::Result<()> {
    cvt(unsafe { libc::fchmod(fd, mode as libc::mode_t) }).map(|_| ())
}

/// What an entry is, from its own metadata (never a link's target).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Dir,
    File,
    Link,
    /// a FIFO, a socket, a device
    Special,
}

impl Kind {
    fn of(mode: u32) -> Kind {
        match mode & libc::S_IFMT as u32 {
            m if m == libc::S_IFDIR as u32 => Kind::Dir,
            m if m == libc::S_IFREG as u32 => Kind::File,
            m if m == libc::S_IFLNK as u32 => Kind::Link,
            _ => Kind::Special,
        }
    }
}

/// An entry's metadata, as `chown_tree` decides on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Meta {
    pub kind: Kind,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u64,
    pub dev: u64,
    pub ino: u64,
}

impl Meta {
    #[allow(clippy::unnecessary_cast)]                  // the fields' types differ between macOS and Linux
    fn of(st: &libc::stat) -> Meta {
        Meta { kind: Kind::of(st.st_mode as u32), uid: st.st_uid, gid: st.st_gid, nlink: st.st_nlink as u64, dev: st.st_dev as u64,
               ino: st.st_ino as u64 }
    }
}

fn fstat(fd: RawFd) -> io::Result<Meta> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    cvt(unsafe { libc::fstat(fd, &mut st) })?;
    Ok(Meta::of(&st))
}

fn lstat_at(dir: RawFd, name: &CStr) -> io::Result<Meta> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    cvt(unsafe { libc::fstatat(dir, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) })?;
    Ok(Meta::of(&st))
}

/// Why `chown_tree` left an entry as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Skip {
    /// a file the account does not own with other hard links: it may be a root file linked in
    HardLinked(u64),
    /// on another filesystem than the tree's top (a mount): never entered
    OtherFilesystem,
    /// a FIFO, socket or device the account does not own
    Special,
    /// it changed between the look and the open (replaced meanwhile)
    Changed,
    /// it could not be read or changed
    Error(String),
}

impl std::fmt::Display for Skip {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Skip::HardLinked(n) => write!(f, "not the account's and hard-linked ({n} links): it may be another file linked in"),
            Skip::OtherFilesystem => write!(f, "on another filesystem"),
            Skip::Special => write!(f, "a FIFO, socket or device that is not the account's"),
            Skip::Changed => write!(f, "it changed while it was looked at"),
            Skip::Error(e) => write!(f, "{e}"),
        }
    }
}

/// What to do with an entry of the tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Act {
    /// the account's already (uid and gid): nothing to change
    Keep,
    /// hand it to the account
    Chown,
    /// a symbolic link: never followed, never changed
    Link,
    Skip(Skip),
}

/// The rule for one entry (`m` from the entry itself, never a link's target) of a tree on device `top_dev` handed to
/// `account` (uid, gid).
pub fn decide(m: &Meta, top_dev: u64, account: (u32, u32)) -> Act {
    if m.kind == Kind::Link {
        return Act::Link;
    }
    if m.dev != top_dev {
        return Act::Skip(Skip::OtherFilesystem);
    }
    if (m.uid, m.gid) == account {
        return Act::Keep;
    }
    // the account's inode, another group: changing the group gives it nothing it could not do itself
    if m.uid == account.0 {
        return Act::Chown;
    }
    match m.kind {
        Kind::Special => Act::Skip(Skip::Special),
        Kind::File if m.nlink > 1 => Act::Skip(Skip::HardLinked(m.nlink)),
        _ => Act::Chown,
    }
}

/// What `chown_tree` did.
#[derive(Debug, Default)]
pub struct Walk {
    pub changed: usize,
    pub kept: usize,
    pub links: usize,
    pub skipped: Vec<(PathBuf, Skip)>,
}

/// Check `top` before a tree is handed over: a real directory (not a link), whose parent is owned by `trusted` (root)
/// and not writable by group or others, so nobody else can swap it; its descriptor.
pub fn check_top(top: &Path, trusted: u32) -> io::Result<OwnedFd> {
    use std::os::unix::fs::MetadataExt;
    let bad = |why: String| io::Error::new(io::ErrorKind::PermissionDenied, format!("{}: {why}", top.display()));
    let parent = top.parent().filter(|p| !p.as_os_str().is_empty()).ok_or_else(|| bad("has no parent".into()))?;
    let pm = std::fs::metadata(parent)?;
    if pm.uid() != trusted || pm.mode() & 0o022 != 0 {
        return Err(bad(format!("its parent {} is not root's alone (owner {}, mode {:o})", parent.display(), pm.uid(), pm.mode() & 0o7777)));
    }
    let m = std::fs::symlink_metadata(top)?;
    if m.file_type().is_symlink() || !m.is_dir() {
        return Err(bad("is not a directory (a link?)".into()));
    }
    let pfd = open_dir(parent)?;
    let name = top.file_name().ok_or_else(|| bad("has no name".into()))?;
    let fd = open_dir_at(pfd.as_raw_fd(), name, None)?;
    let got = fstat(fd.as_raw_fd())?;
    if (got.dev, got.ino) != (m.dev(), m.ino()) {
        return Err(bad("changed while it was checked".into()));
    }
    Ok(fd)
}

/// Hand the tree at `top` to `account` (uid, gid) with `chown` (production: `fchown` on the entry's own descriptor),
/// after `check_top(top, trusted)`. Fails only when the top is refused; anything below it that cannot be handed over
/// safely is skipped and listed.
pub fn chown_tree(top: &Path, account: (u32, u32), trusted: u32, chown: &mut dyn FnMut(RawFd, &Path) -> io::Result<()>)
                  -> io::Result<Walk> {
    let fd = check_top(top, trusted)?;
    let m = fstat(fd.as_raw_fd())?;
    let mut w = Walk::default();
    match decide(&m, m.dev, account) {
        Act::Keep => w.kept += 1,
        _ => {
            chown(fd.as_raw_fd(), top)?;
            w.changed += 1;
        }
    }
    walk_dir(&fd, top, m.dev, account, chown, &mut w);
    Ok(w)
}

/// The names in the directory `fd` (not `.` and `..`).
fn names(fd: &OwnedFd) -> io::Result<Vec<CString>> {
    let dup = cvt(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) })?;
    let d = unsafe { libc::fdopendir(dup) };
    if d.is_null() {
        let e = io::Error::last_os_error();
        unsafe { libc::close(dup) };
        return Err(e);
    }
    let mut out = vec![];
    loop {
        let e = unsafe { libc::readdir(d) };
        if e.is_null() {
            break;
        }
        let n = unsafe { CStr::from_ptr((*e).d_name.as_ptr()) };
        if n.to_bytes() != b"." && n.to_bytes() != b".." {
            out.push(n.to_owned());
        }
    }
    unsafe { libc::closedir(d) };
    Ok(out)
}

fn walk_dir(dir: &OwnedFd, path: &Path, top_dev: u64, account: (u32, u32), chown: &mut dyn FnMut(RawFd, &Path) -> io::Result<()>,
            w: &mut Walk) {
    let list = match names(dir) {
        Ok(l) => l,
        Err(e) => {
            w.skipped.push((path.to_path_buf(), Skip::Error(format!("listing it: {e}"))));
            return;
        }
    };
    for name in list {
        let p = path.join(OsStr::from_bytes(name.to_bytes()));
        let looked = match lstat_at(dir.as_raw_fd(), &name) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                w.skipped.push((p, Skip::Error(e.to_string())));
                continue;
            }
        };
        match decide(&looked, top_dev, account) {
            Act::Link => {
                w.links += 1;
                continue;
            }
            Act::Skip(s) => {
                w.skipped.push((p, s));
                continue;
            }
            Act::Keep if looked.kind != Kind::Dir => {
                w.kept += 1;
                continue;
            }
            _ => {}
        }
        // only a directory or a regular file is opened (a device's open may act), never through a link, never waiting
        // (a FIFO swapped in); the decision is made again on what was opened, and the change made through it
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC
            | if looked.kind == Kind::Dir { libc::O_DIRECTORY } else { 0 };
        let fd = match cvt(unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) }) {
            Ok(fd) => unsafe { OwnedFd::from_raw_fd(fd) },
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) || e.raw_os_error() == Some(libc::ENOTDIR) => {
                w.skipped.push((p, Skip::Changed));
                continue;
            }
            Err(e) => {
                w.skipped.push((p, Skip::Error(e.to_string())));
                continue;
            }
        };
        let m = match fstat(fd.as_raw_fd()) {
            Ok(m) if (m.dev, m.ino, m.kind) == (looked.dev, looked.ino, looked.kind) => m,
            Ok(_) => {
                w.skipped.push((p, Skip::Changed));
                continue;
            }
            Err(e) => {
                w.skipped.push((p, Skip::Error(e.to_string())));
                continue;
            }
        };
        match decide(&m, top_dev, account) {
            Act::Keep => w.kept += 1,
            Act::Chown => match chown(fd.as_raw_fd(), &p) {
                Ok(()) => w.changed += 1,
                Err(e) => {
                    w.skipped.push((p.clone(), Skip::Error(e.to_string())));
                    continue;
                }
            },
            Act::Skip(s) => {
                w.skipped.push((p, s));
                continue;
            }
            Act::Link => continue,
        }
        if m.kind == Kind::Dir {
            walk_dir(&fd, &p, top_dev, account, chown, w);
        }
    }
}

/// The production `chown` of `chown_tree`: the entry's own descriptor handed to `account`.
pub fn fchown_to(account: (u32, u32)) -> impl FnMut(RawFd, &Path) -> io::Result<()> {
    move |fd, _| cvt(unsafe { libc::fchown(fd, account.0, account.1) }).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn me() -> (u32, u32) {
        unsafe { (libc::getuid(), libc::getgid()) }
    }

    fn meta(kind: Kind, uid: u32, nlink: u64, dev: u64) -> Meta {
        Meta { kind, uid, gid: uid, nlink, dev, ino: 1 }
    }

    #[test]
    fn the_rule_never_hands_over_a_foreign_hard_link_a_link_or_another_filesystem() {
        let acct = (450, 450);
        assert_eq!(decide(&meta(Kind::File, 0, 1, 7), 7, acct), Act::Chown, "root's file made by setup");
        assert_eq!(decide(&meta(Kind::File, 0, 2, 7), 7, acct), Act::Skip(Skip::HardLinked(2)), "a root file linked in");
        assert_eq!(decide(&meta(Kind::File, 450, 3, 7), 7, acct), Act::Keep, "the account's own, however many links");
        assert_eq!(decide(&Meta { gid: 0, ..meta(Kind::File, 450, 3, 7) }, 7, acct), Act::Chown, "its own inode, group fixed");
        assert_eq!(decide(&meta(Kind::Dir, 0, 5, 7), 7, acct), Act::Chown, "a directory's links are its subdirectories");
        assert_eq!(decide(&meta(Kind::Dir, 0, 2, 8), 7, acct), Act::Skip(Skip::OtherFilesystem));
        assert_eq!(decide(&meta(Kind::File, 450, 1, 8), 7, acct), Act::Skip(Skip::OtherFilesystem));
        assert_eq!(decide(&meta(Kind::Link, 0, 1, 7), 7, acct), Act::Link);
        assert_eq!(decide(&meta(Kind::Link, 0, 1, 8), 7, acct), Act::Link);
        assert_eq!(decide(&meta(Kind::Special, 0, 1, 7), 7, acct), Act::Skip(Skip::Special));
        assert_eq!(decide(&meta(Kind::Special, 450, 1, 7), 7, acct), Act::Keep);
    }

    /// A tree under a private parent: `top` with a file, a subdirectory, a link out of the tree, a file hard-linked
    /// to one outside, and a FIFO.
    fn tree() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let t = tempfile::Builder::new().prefix("obrootfs-").tempdir().unwrap();
        std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let outside = t.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("secret"), b"root's").unwrap();
        let top = t.path().join("agent");
        std::fs::create_dir_all(top.join("state/deep")).unwrap();
        std::fs::write(top.join("state/deep/f"), b"x").unwrap();
        std::fs::write(top.join("agent.json"), b"{}").unwrap();
        std::os::unix::fs::symlink(&outside, top.join("state/out")).unwrap();
        std::os::unix::fs::symlink(outside.join("secret"), top.join("link-to-secret")).unwrap();
        std::fs::hard_link(outside.join("secret"), top.join("state/hard")).unwrap();
        let c = CString::new(top.join("fifo").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        (t, top, outside)
    }

    #[test]
    fn a_tree_is_handed_over_without_following_links_or_hard_links() {
        let (_t, top, outside) = tree();
        let (uid, _) = me();
        // the account is someone else: every entry here is foreign to it
        let acct = (uid.wrapping_add(4242), 4242);
        let mut changed = vec![];
        let w = chown_tree(&top, acct, uid, &mut |_, p| { changed.push(p.to_path_buf()); Ok(()) }).unwrap();
        let rel: std::collections::BTreeSet<String> =
            changed.iter().map(|p| p.strip_prefix(&top).unwrap().display().to_string()).collect();
        assert_eq!(rel, ["", "agent.json", "state", "state/deep", "state/deep/f"].iter().map(|s| s.to_string()).collect(),
                   "the top, its files and directories; never the link targets: {w:?}");
        assert!(!changed.iter().any(|p| p.starts_with(&outside)));
        assert_eq!(w.links, 2);
        let skipped: Vec<(String, Skip)> = w.skipped.iter().map(|(p, s)| (p.strip_prefix(&top).unwrap().display().to_string(), s.clone())).collect();
        assert!(skipped.contains(&("state/hard".into(), Skip::HardLinked(2))), "{skipped:?}");
        assert!(skipped.contains(&("fifo".into(), Skip::Special)), "{skipped:?}");
        assert_eq!(skipped.len(), 2, "{skipped:?}");
    }

    #[test]
    fn what_the_account_owns_already_is_left_as_it_is() {
        let (_t, top, _) = tree();
        let (uid, gid) = me();
        let mut changed = 0;
        let w = chown_tree(&top, (uid, gid), uid, &mut |_, _| { changed += 1; Ok(()) }).unwrap();
        assert_eq!(changed, 0);
        assert!(w.skipped.is_empty(), "the account's own hard link and FIFO need nothing: {w:?}");
        // the real fchown to oneself works through the descriptors (no root needed)
        let w = chown_tree(&top, (uid, gid), uid, &mut fchown_to((uid, gid))).unwrap();
        assert_eq!(w.changed, 0);
    }

    #[test]
    fn the_top_must_be_a_real_directory_under_a_parent_only_root_writes() {
        let (t, top, outside) = tree();
        let (uid, gid) = me();
        let mut never = |_: RawFd, p: &Path| -> io::Result<()> { panic!("changed {}", p.display()) };
        // a link as the top
        let link = t.path().join("agent-link");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let e = chown_tree(&link, (uid, gid), uid, &mut never).unwrap_err();
        assert!(e.to_string().contains("not a directory"), "{e}");
        // a parent someone else owns (here: not the trusted account)
        let e = chown_tree(&top, (uid, gid), uid.wrapping_add(1), &mut never).unwrap_err();
        assert!(e.to_string().contains("not root's alone"), "{e}");
        // a parent others may write to
        std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let e = chown_tree(&top, (uid, gid), uid, &mut never).unwrap_err();
        assert!(e.to_string().contains("not root's alone"), "{e}");
        std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(chown_tree(&top, (uid, gid), uid, &mut never).is_err(), "group-writable too");
    }

    #[test]
    fn files_are_created_below_a_directory_without_following_links() {
        let (t, top, outside) = tree();
        // a component that is a link is refused, not followed
        let e = open_below(&top, "state/out", Some(0o700)).unwrap_err();
        assert!(e.raw_os_error() == Some(libc::ELOOP) || e.raw_os_error() == Some(libc::ENOTDIR), "{e}");
        let fd = open_below(&top, "state/new/sub", Some(0o700)).unwrap();
        assert!(top.join("state/new/sub").is_dir());
        // a link planted where a file is written is replaced, its target untouched
        std::os::unix::fs::symlink(outside.join("secret"), top.join("state/new/sub/code")).unwrap();
        write_new_at(fd.as_raw_fd(), OsStr::new("code"), b"c0de", 0o600, None).unwrap();
        assert_eq!(std::fs::read(outside.join("secret")).unwrap(), b"root's");
        let m = std::fs::symlink_metadata(top.join("state/new/sub/code")).unwrap();
        assert!(m.is_file() && m.permissions().mode() & 0o777 == 0o600);
        // the same through a temporary name, and a planted temporary link
        std::os::unix::fs::symlink(outside.join("secret"), top.join("state/new/sub/.doc.tmp")).unwrap();
        replace_at(fd.as_raw_fd(), OsStr::new("doc"), b"{}", 0o644, Some(me())).unwrap();
        assert_eq!(std::fs::read(outside.join("secret")).unwrap(), b"root's");
        assert_eq!(std::fs::read(top.join("state/new/sub/doc")).unwrap(), b"{}");
        assert!(!top.join("state/new/sub/.doc.tmp").exists());
        // reading never follows a link
        let st = open_below(&top, "", None).unwrap();
        assert_eq!(read_at(st.as_raw_fd(), OsStr::new("link-to-secret"), 100).unwrap(), None);
        assert_eq!(read_at(st.as_raw_fd(), OsStr::new("agent.json"), 100).unwrap().as_deref(), Some(&b"{}"[..]));
        assert!(component(OsStr::new("../x")).is_err() && component(OsStr::new("..")).is_err());
        drop(t);
    }

    #[test]
    fn the_spool_is_changed_without_following_a_link() {
        let (_t, top, outside) = tree();
        let spool = top.join("updates");
        std::fs::create_dir(&spool).unwrap();
        // a planted temporary name, and the result itself a link: replaced, the target untouched
        std::os::unix::fs::symlink(outside.join("secret"), spool.join(".result.json.tmp")).unwrap();
        std::os::unix::fs::symlink(outside.join("secret"), spool.join("result.json")).unwrap();
        spool_replace(&spool, "result.json", b"{\"state\": \"done\"}").unwrap();
        assert_eq!(std::fs::read(outside.join("secret")).unwrap(), b"root's");
        assert!(std::fs::symlink_metadata(spool.join("result.json")).unwrap().is_file());
        // the request a link: the link goes, never its target
        std::os::unix::fs::symlink(outside.join("secret"), spool.join("request.json")).unwrap();
        spool_remove(&spool, "request.json", "request.rejected-1.json").unwrap();
        assert!(outside.join("secret").exists() && std::fs::symlink_metadata(spool.join("request.json")).is_err());
        // a directory is set aside; nothing there is fine
        std::fs::create_dir(spool.join("request.json")).unwrap();
        spool_remove(&spool, "request.json", "request.rejected-2.json").unwrap();
        assert!(spool.join("request.rejected-2.json").is_dir());
        spool_remove(&spool, "request.json", "x").unwrap();
        // the spool itself a link: refused, nothing written through it
        std::fs::remove_dir_all(&spool).unwrap();
        std::os::unix::fs::symlink(&outside, &spool).unwrap();
        assert!(spool_replace(&spool, "result.json", b"{}").is_err());
        assert!(!outside.join("result.json").exists());
    }
}
