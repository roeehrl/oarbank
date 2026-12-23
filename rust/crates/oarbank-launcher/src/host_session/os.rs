//! What the helper does to the OS for a slot (docs/design/host-sessions.md, D65-D69), behind one trait so the slot
//! machine and the protocol are tested without root:
//!
//! - `MacOs` (root, macOS): commands start through `launchctl asuser <uid>` and the shim; every process of the account
//!   is signalled from a child at the account's uid (`host-session-sweep`, `kill(-1)`); lowering is
//!   `setpriority(PRIO_USER)`; usage is `proc_pid_rusage` of the uid's processes; shares are ACL entries for the account
//!   (added with `chmod -h +a`, removed by uid through the ACL API) and created files are given back to the agent's
//!   account; the wipe runs at the account's uid (`host-session-wipe`); the network is pf (pf.rs).
//! - `TestOs` (an unprivileged helper in test mode, refused as root): the slot is the test's own account; commands start
//!   directly, each in a process group of its own, and only those groups are ever signalled; nothing is shared,
//!   filtered or chowned.

use super::pf::Net;
use super::{Registry, Slot};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// One command to start in a slot.
#[derive(Debug, Clone)]
pub struct RunSpec {
    pub argv: Vec<String>,
    pub cwd: PathBuf,
    pub env: Vec<(String, String)>,
}

/// The account's processes now.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Usage {
    pub pids: Vec<i32>,
    pub footprint_bytes: u64,
    /// CPU seconds of the processes alive now (see `CpuMeter` for the session's total).
    pub cpu_s: f64,
    /// Each live process's CPU seconds.
    pub per_pid: Vec<(i32, f64)>,
}

/// The CPU time a session has used, counting processes that have exited: the live processes' sum falls whenever a
/// compiler exits, and the coordinator renews an attempt's lease only while its CPU time grows. Monotonic.
#[derive(Debug, Default)]
pub struct CpuMeter {
    last: std::collections::HashMap<i32, f64>,
    gone: f64,
}

impl CpuMeter {
    pub fn total(&mut self, per_pid: &[(i32, f64)]) -> f64 {
        let now: std::collections::HashMap<i32, f64> = per_pid.iter().copied().collect();
        // exited processes keep what they used; a pid whose time went down is a new process under a reused pid
        for (pid, was) in self.last.iter() {
            match now.get(pid) {
                Some(cur) if *cur >= *was => {}
                _ => self.gone += *was,
            }
        }
        self.last = now;
        self.gone + self.last.values().sum::<f64>()
    }
}

pub trait HostOs: Send + Sync {
    /// The account exists as the registry says.
    fn check_account(&self, slot: &Slot) -> Result<(), String>;
    /// Start a command as the account, stdin, stdout and stderr piped, in a process group of its own.
    fn spawn(&self, slot: &Slot, spec: &RunSpec) -> std::io::Result<Child>;
    /// Kill every process of the account; Err when some survive.
    fn kill_all(&self, slot: &Slot) -> Result<(), String>;
    /// Stop (`true`) or continue every process of the account.
    fn signal_all(&self, slot: &Slot, stop: bool) -> Result<(), String>;
    /// Lower (`true`) or restore every process of the account.
    fn set_background(&self, slot: &Slot, on: bool) -> Result<(), String>;
    fn usage(&self, slot: &Slot) -> Usage;
    /// Let the account read and write `root` (the work directory with `skip_grants`, or a shared data directory).
    fn share(&self, slot: &Slot, root: &Path, skip_grants: bool, reg: &Registry) -> Result<(), String>;
    /// Take that back: the account's ACL entries removed, the files it created given to the agent's account.
    fn unshare(&self, slot: &Slot, root: &Path, reg: &Registry) -> Result<(), String>;
    /// Wipe the home and per-user directories (at the account's uid) and recreate the home.
    fn wipe(&self, slot: &Slot) -> Result<(), String>;
    fn home_bytes(&self, slot: &Slot) -> u64;
    /// Replace every slot's network rules with these (uid -> network).
    fn net_set(&self, rules: &BTreeMap<u32, Net>) -> Result<(), String>;
    /// Prove the per-uid filter on this slot (D66): true when a blocked connection is refused by a local reset.
    fn prove_network(&self, slot: &Slot) -> bool;
    /// The network modes this slot's pool may offer: all three once the filter is proved, none otherwise.
    fn network_modes(&self, slot: &Slot) -> Vec<String> {
        super::pf::modes_from_proof(self.prove_network(slot))
    }
}

// ------------------------------------------------------------------ the filesystem walk the shares use

/// Every entry under `root` (itself first), never through a symlink and never across a mount; with `skip_grants`, the
/// top-level `.grants` (the module's secrets, tools and settings) is left out.
pub fn walk(root: &Path, skip_grants: bool) -> Vec<(PathBuf, std::fs::Metadata)> {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    let Ok(top) = std::fs::symlink_metadata(root) else { return vec![] };
    #[cfg(unix)]
    let dev = top.dev();
    let mut out = vec![(root.to_path_buf(), top)];
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if skip_grants && d == root && e.file_name() == ".grants" {
                continue;
            }
            let Ok(m) = std::fs::symlink_metadata(&p) else { continue };
            #[cfg(unix)]
            if m.dev() != dev {
                continue;
            }
            if m.is_dir() {
                stack.push(p.clone());
            }
            out.push((p, m));
        }
    }
    out
}

/// What a share grants on each entry: directories (inherited by what is created in them) and files. Regular files with
/// more than one link are left out (a link could name a file outside the directory), and so are symlinks (an ACL on a
/// link is meaningless) and entries neither the agent's account nor the slot's owns.
#[cfg(unix)]
pub fn share_targets(entries: &[(PathBuf, std::fs::Metadata)], owners: &[u32]) -> (Vec<PathBuf>, Vec<PathBuf>) {
    use std::os::unix::fs::MetadataExt;
    let (mut dirs, mut files) = (vec![], vec![]);
    for (p, m) in entries {
        if !owners.contains(&m.uid()) || m.file_type().is_symlink() {
            continue;
        }
        if m.is_dir() {
            dirs.push(p.clone());
        } else if m.is_file() && m.nlink() == 1 {
            files.push(p.clone());
        }
    }
    (dirs, files)
}

pub const DIR_ACE: &str = "list,add_file,search,delete,add_subdirectory,delete_child,readattr,writeattr,readextattr,writeextattr,readsecurity,file_inherit,directory_inherit";
pub const FILE_ACE: &str = "read,write,append,delete,execute,readattr,writeattr,readextattr,writeextattr,readsecurity";

/// The right to pass through a directory by name, and nothing else: no listing, not inherited.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub const PASS_ACE: &str = "search";

/// The directories a slot's account must pass through to reach `root` by its absolute path: the agent's home and
/// everything between it and `root` (`root` itself left out). The home is 0700 the agent's, so without this the
/// account, started in its work directory, cannot name it (`getcwd` fails) and cannot reach a shared data directory
/// at all. Both paths are resolved already (helper.rs inside_agent).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn pass_through(home: &Path, root: &Path) -> Result<Vec<PathBuf>, String> {
    let rel = root.strip_prefix(home).map_err(|_| format!("{} is not inside the agent's home", root.display()))?;
    let mut out = vec![home.to_path_buf()];
    let mut p = home.to_path_buf();
    let parts: Vec<_> = rel.components().collect();
    for c in &parts[..parts.len().saturating_sub(1)] {
        p.push(c);
        out.push(p.clone());
    }
    Ok(out)
}

/// What passing through the agent's home, its `work` and its `modules-data` would open to a session's account: any
/// entry of theirs that is not a symlink and has a group or other permission bit (another module's data, another
/// job's work directory, the dataset cache). `versions` in the home is left out: the installed agent's binaries, the
/// same for everybody. The agent keeps the rest owner-only (paths.rs close_to_others); a lease is refused while
/// something is not, naming it. A module's own data directory is not looked into: its session may read what the
/// module left open there.
#[cfg(unix)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn open_to_others(home: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    for (dir, skip) in [(home.to_path_buf(), Some("versions")), (home.join("work"), None), (home.join("modules-data"), None)] {
        for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            if skip.is_some_and(|s| e.file_name() == s) {
                continue;
            }
            let Ok(m) = std::fs::symlink_metadata(e.path()) else { continue };
            if !m.file_type().is_symlink() && m.mode() & 0o077 != 0 {
                return Some(e.path());
            }
        }
    }
    None
}

/// `chmod -h +a "user:<name> allow <perms>"` on many paths at once (500 a call).
pub fn chmod_add(name: &str, perms: &str, paths: &[PathBuf]) -> Result<(), String> {
    for chunk in paths.chunks(500) {
        let o = Command::new("/bin/chmod").arg("-h").arg("+a").arg(format!("user:{name} allow {perms}")).args(chunk)
            .output().map_err(|e| format!("chmod: {e}"))?;
        if !o.status.success() {
            return Err(format!("chmod +a: {}", String::from_utf8_lossy(&o.stderr).trim()));
        }
    }
    Ok(())
}

/// The ACL API (macOS): remove every entry whose qualifier is `uid`, and ask whether one exists.
#[cfg(target_os = "macos")]
pub mod acl {
    use libc::{c_char, c_int, c_void};
    use std::path::Path;

    const ACL_TYPE_EXTENDED: c_int = 0x0000_0100;
    const ACL_FIRST_ENTRY: c_int = 0;
    const ACL_NEXT_ENTRY: c_int = -1;
    const ID_TYPE_UID: c_int = 0;

    extern "C" {
        fn acl_get_link_np(path: *const c_char, t: c_int) -> *mut c_void;
        fn acl_set_link_np(path: *const c_char, t: c_int, acl: *mut c_void) -> c_int;
        fn acl_get_entry(acl: *mut c_void, id: c_int, e: *mut *mut c_void) -> c_int;
        fn acl_get_qualifier(e: *mut c_void) -> *mut c_void;
        fn acl_delete_entry(acl: *mut c_void, e: *mut c_void) -> c_int;
        fn acl_free(p: *mut c_void) -> c_int;
        fn mbr_uuid_to_id(uu: *const u8, id: *mut u32, id_type: *mut c_int) -> c_int;
    }

    fn cpath(p: &Path) -> std::io::Result<std::ffi::CString> {
        Ok(std::ffi::CString::new(p.as_os_str().as_encoded_bytes())?)
    }

    /// The first entry of `acl` naming `uid`.
    unsafe fn find(acl: *mut c_void, uid: u32) -> Option<*mut c_void> {
        let mut e: *mut c_void = std::ptr::null_mut();
        let mut id = ACL_FIRST_ENTRY;
        while acl_get_entry(acl, id, &mut e) == 0 {
            id = ACL_NEXT_ENTRY;
            let q = acl_get_qualifier(e);
            if q.is_null() {
                continue;
            }
            let (mut who, mut kind) = (0u32, -1 as c_int);
            let ok = mbr_uuid_to_id(q as *const u8, &mut who, &mut kind) == 0;
            acl_free(q);
            if ok && kind == ID_TYPE_UID && who == uid {
                return Some(e);
            }
        }
        None
    }

    /// Whether `path` (not through a link) has an entry for `uid`.
    pub fn has(path: &Path, uid: u32) -> bool {
        let Ok(c) = cpath(path) else { return false };
        unsafe {
            let acl = acl_get_link_np(c.as_ptr(), ACL_TYPE_EXTENDED);
            if acl.is_null() {
                return false;
            }
            let found = find(acl, uid).is_some();
            acl_free(acl);
            found
        }
    }

    /// Remove every entry for `uid` from `path` (not through a link): whether any was there.
    pub fn remove(path: &Path, uid: u32) -> std::io::Result<bool> {
        let c = cpath(path)?;
        unsafe {
            let acl = acl_get_link_np(c.as_ptr(), ACL_TYPE_EXTENDED);
            if acl.is_null() {
                return Ok(false);                    // no ACL at all
            }
            let mut removed = false;
            while let Some(e) = find(acl, uid) {
                if acl_delete_entry(acl, e) != 0 {
                    let err = std::io::Error::last_os_error();
                    acl_free(acl);
                    return Err(err);
                }
                removed = true;
            }
            let r = if removed && acl_set_link_np(c.as_ptr(), ACL_TYPE_EXTENDED, acl) != 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(removed)
            };
            acl_free(acl);
            r
        }
    }
}

// ------------------------------------------------------------------ processes by uid (macOS)

#[cfg(target_os = "macos")]
pub fn uid_pids(uid: u32) -> Vec<i32> {
    const PROC_UID_ONLY: u32 = 4;
    const PROC_RUID_ONLY: u32 = 5;
    let mut out = vec![];
    for kind in [PROC_UID_ONLY, PROC_RUID_ONLY] {
        let mut buf = vec![0i32; 4096];
        let n = unsafe { libc::proc_listpids(kind, uid, buf.as_mut_ptr() as *mut libc::c_void, (buf.len() * 4) as libc::c_int) };
        if n > 0 {
            for p in &buf[..(n as usize / 4).min(buf.len())] {
                if *p > 0 && !out.contains(p) {
                    out.push(*p);
                }
            }
        }
    }
    out
}

#[cfg(not(target_os = "macos"))]
pub fn uid_pids(_uid: u32) -> Vec<i32> {
    vec![]
}

/// Footprint and CPU seconds of these processes (those that answer).
#[cfg(target_os = "macos")]
#[allow(deprecated)]                                  // mach_timebase_info: rusage times are in mach units
pub fn usage_of(pids: &[i32]) -> Usage {
    let mut tb = libc::mach_timebase_info { numer: 0, denom: 0 };
    unsafe { libc::mach_timebase_info(&mut tb) };
    let scale = if tb.denom > 0 { tb.numer as f64 / tb.denom as f64 } else { 1.0 };
    let mut u = Usage { pids: pids.to_vec(), ..Default::default() };
    for &pid in pids {
        let mut ri: libc::rusage_info_v2 = unsafe { std::mem::zeroed() };
        let r = unsafe { libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V2, &mut ri as *mut _ as *mut libc::rusage_info_t) };
        if r == 0 {
            let cpu = (ri.ri_user_time + ri.ri_system_time) as f64 * scale / 1e9;
            u.footprint_bytes += ri.ri_phys_footprint;
            u.cpu_s += cpu;
            u.per_pid.push((pid, cpu));
        }
    }
    u
}

#[cfg(not(target_os = "macos"))]
pub fn usage_of(pids: &[i32]) -> Usage {
    Usage { pids: pids.to_vec(), ..Default::default() }
}

/// The pids of a process group (macOS: proc_listpids PROC_PGRP_ONLY).
#[cfg(target_os = "macos")]
pub fn group_pids(pgid: i32) -> Vec<i32> {
    const PROC_PGRP_ONLY: u32 = 2;
    let mut buf = vec![0i32; 1024];
    let n = unsafe { libc::proc_listpids(PROC_PGRP_ONLY, pgid as u32, buf.as_mut_ptr() as *mut libc::c_void, (buf.len() * 4) as libc::c_int) };
    if n <= 0 { vec![] } else { buf[..(n as usize / 4).min(buf.len())].iter().copied().filter(|p| *p > 0).collect() }
}

#[cfg(not(target_os = "macos"))]
pub fn group_pids(_pgid: i32) -> Vec<i32> {
    vec![]
}

fn allocated(m: &std::fs::Metadata) -> u64 {
    #[cfg(unix)]
    return std::os::unix::fs::MetadataExt::blocks(m) * 512;
    #[cfg(not(unix))]
    m.len()
}

/// The images an administrator built (macos_guest.rs): root's, one directory each, below directories that are all root's.
pub const GUEST_IMAGES: &str = "/Library/Oarbank/guests";

/// The disk of a slot's macOS guest, below its home (deploy/macos/guest/Control.swift makes it).
pub const GUEST_DISK: &str = ".oarbank-guest/disk.img";

/// What a slot's home counts against its bound: what its files occupy, except that the guest's disk, a clone of an
/// image installed in `images`, counts only as far as it is no longer that image's (docs/design/macos-guests.md, D74).
/// The unchanged part occupies nothing: the file system stores it once, in the image.
fn home_bytes_in(home: &Path, images: &Path) -> u64 {
    let disk = home.join(GUEST_DISK);
    walk(home, false).iter().map(|(p, m)| {
        #[cfg(target_os = "macos")]
        if *p == disk {
            return clone::changed_bytes(p, m, images).unwrap_or_else(|| allocated(m));
        }
        let _ = (&disk, p, images);
        allocated(m)
    }).sum()
}

/// APFS clones: whether a file is one of an installed image's disk, and how much of it is its own.
#[cfg(target_os = "macos")]
mod clone {
    use std::fs::{File, Metadata, OpenOptions};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::os::unix::io::AsRawFd;
    use std::path::Path;

    fn open(p: &Path) -> Option<File> {
        // the account may put anything there: neither a link is followed nor a pipe waited for
        let f = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(p).ok()?;
        f.metadata().ok()?.is_file().then_some(f)
    }

    /// The bytes of `file` (seen as `m`) that are not the image's: None when it is no clone of an image in `images`,
    /// so that any other file of that name counts in full.
    pub fn changed_bytes(file: &Path, m: &Metadata, images: &Path) -> Option<u64> {
        let f = open(file)?;
        let now = f.metadata().ok()?;
        if (now.dev(), now.ino()) != (m.dev(), m.ino()) {
            return None;
        }
        // every directory in there, a replaced image that a guest still runs from included
        let image = std::fs::read_dir(images).ok()?.flatten().filter_map(|e| open(&e.path().join("disk.img")))
            .find(|i| i.metadata().is_ok_and(|x| x.dev() == now.dev()) && shares_blocks(&f, i))?;
        // its own blocks, and never less than what it occupies beyond the image: blocks it shares with another file
        // than the image are not the image's
        let beyond = super::allocated(&now).saturating_sub(super::allocated(&image.metadata().ok()?));
        Some(private_bytes(&f)?.max(beyond).min(super::allocated(&now)))
    }

    /// What would be freed if the file were deleted (getattrlist(2), ATTR_CMNEXT_PRIVATESIZE).
    fn private_bytes(f: &File) -> Option<u64> {
        const ATTR_CMNEXT_PRIVATESIZE: u32 = 0x8;
        const FSOPT_ATTR_CMN_EXTENDED: u32 = 0x20;
        #[repr(C, packed(4))]
        struct Answer {
            length: u32,
            private: i64,
        }
        let mut want: libc::attrlist = unsafe { std::mem::zeroed() };
        want.bitmapcount = libc::ATTR_BIT_MAP_COUNT;
        want.forkattr = ATTR_CMNEXT_PRIVATESIZE;
        let mut a = Answer { length: 0, private: -1 };
        let r = unsafe {
            libc::fgetattrlist(f.as_raw_fd(), &mut want as *mut _ as *mut libc::c_void, &mut a as *mut _ as *mut libc::c_void,
                               std::mem::size_of::<Answer>(), FSOPT_ATTR_CMN_EXTENDED)
        };
        let private = a.private;
        (r == 0 && a.length as usize == std::mem::size_of::<Answer>()).then(|| u64::try_from(private).ok()).flatten()
    }

    /// Whether some block of the image is also the file's, at the same place: looked for at 256 places over the image's
    /// data. A guest rewrites little of its system, so a clone shares nearly all of them; a file made any other way
    /// has blocks of its own everywhere.
    fn shares_blocks(f: &File, image: &File) -> bool {
        let size = image.metadata().map(|m| m.len() as i64).unwrap_or(0);
        (0..256).any(|i| {
            let at = unsafe { libc::lseek(image.as_raw_fd(), size / 256 * i, libc::SEEK_DATA) };
            at >= 0 && device_offset(image, at).is_some_and(|d| device_offset(f, at) == Some(d))
        })
    }

    /// Where the block at `at` lies on the device (fcntl(2), F_LOG2PHYS_EXT).
    fn device_offset(f: &File, at: i64) -> Option<i64> {
        let mut l = libc::log2phys { l2p_flags: 0, l2p_contigbytes: 1, l2p_devoffset: at };
        let r = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_LOG2PHYS_EXT, &mut l) };
        let d = l.l2p_devoffset;
        (r >= 0 && d > 0).then_some(d)
    }
}

// ------------------------------------------------------------------ macOS, as root

#[cfg(target_os = "macos")]
pub struct MacOs {
    exe: PathBuf,
    pf_token: Mutex<Option<String>>,
}

#[cfg(target_os = "macos")]
impl MacOs {
    pub fn new() -> MacOs {
        MacOs { exe: std::env::current_exe().unwrap_or_else(|_| "/Library/Oarbank/bin/oarbank-launcher".into()), pf_token: Mutex::new(None) }
    }

    /// One of the launcher's own jobs at the account's uid (sweep, wipe, probe): its exit code and stderr.
    /// The account's per-user temporary and cache directories, as it reports them, kept only when each is what the
    /// system makes: resolved, under /private/var/folders, a directory of the account's own. What a process of the
    /// account prints is not trusted further than that.
    fn user_dirs(&self, slot: &Slot) -> Vec<PathBuf> {
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::process::CommandExt;
        let Ok(o) = Command::new(&self.exe).args(["host-session-dirs", "--as", &slot.uid.to_string()]).env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin").env("HOME", &slot.home)
            .uid(slot.uid).gid(slot.gid).current_dir("/").stdin(Stdio::null()).output() else { return vec![] };
        String::from_utf8_lossy(&o.stdout).lines().filter_map(|l| {
            let p = std::fs::canonicalize(l.trim()).ok()?;
            let m = std::fs::symlink_metadata(&p).ok()?;
            (p.starts_with("/private/var/folders") && m.is_dir() && m.uid() == slot.uid).then_some(p)
        }).collect()
    }

    fn as_account(&self, slot: &Slot, args: &[&str]) -> Result<(i32, String), String> {
        use std::os::unix::process::CommandExt;
        let o = Command::new(&self.exe).args(args).args(["--as", &slot.uid.to_string()]).env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin").env("HOME", &slot.home)
            .uid(slot.uid).gid(slot.gid).current_dir("/").stdin(Stdio::null()).output()
            .map_err(|e| format!("{}: {e}", args[0]))?;
        Ok((o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stderr).trim().to_string()))
    }

    fn sweep(&self, slot: &Slot, sig: &str) -> Result<(), String> {
        match self.as_account(slot, &["host-session-sweep", "--signal", sig])? {
            (0, _) => Ok(()),
            (_, e) => Err(e),
        }
    }
}

/// Run `tool --uid <uid> <paths>` as root and as a program responsible for itself: macOS judges a child's access to
/// guarded directories by the program responsible for it, by default its parent, so only this way does the tool act
/// under its own Full Disk Access, and nothing else the helper starts does. `Command` has no such attribute, hence
/// posix_spawn; the call is looked up, not linked, so a system without it only loses the tool.
#[cfg(target_os = "macos")]
fn run_on_its_own(tool: &Path, uid: u32, paths: &[&Path]) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = |b: &[u8]| CString::new(b).map_err(|e| e.to_string());
    let exe = c(tool.as_os_str().as_bytes())?;
    let mut args = vec![exe.clone(), c(b"--uid")?, c(uid.to_string().as_bytes())?];
    for p in paths {
        args.push(c(p.as_os_str().as_bytes())?);
    }
    let mut argv: Vec<*mut libc::c_char> = args.iter().map(|a| a.as_ptr() as *mut _).collect();
    argv.push(std::ptr::null_mut());
    let env = [std::ptr::null_mut::<libc::c_char>()];
    let sym = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"responsibility_spawnattrs_setdisclaim".as_ptr()) };
    if sym.is_null() {
        return Err("this macOS cannot start a program responsible for itself".into());
    }
    let disclaim: unsafe extern "C" fn(*mut libc::posix_spawnattr_t, libc::c_int) -> libc::c_int = unsafe { std::mem::transmute(sym) };
    let mut pid: libc::pid_t = 0;
    let err = |what: &str, n: i32| format!("{what}: {}", std::io::Error::from_raw_os_error(n));
    unsafe {
        let mut attr: libc::posix_spawnattr_t = std::mem::zeroed();
        let n = libc::posix_spawnattr_init(&mut attr);
        if n != 0 {
            return Err(err("posix_spawnattr_init", n));
        }
        let mut n = disclaim(&mut attr, 1);
        if n == 0 {
            n = libc::posix_spawn(&mut pid, exe.as_ptr(), std::ptr::null(), &attr, argv.as_ptr(), env.as_ptr());
        }
        libc::posix_spawnattr_destroy(&mut attr);
        if n != 0 {
            return Err(err("start", n));
        }
    }
    let mut st = 0;
    while unsafe { libc::waitpid(pid, &mut st, 0) } < 0 {
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return Err(format!("waitpid: {e}"));
        }
    }
    if libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0 { Ok(()) } else { Err(format!("ended with status {st:#x}")) }
}

#[cfg(target_os = "macos")]
impl HostOs for MacOs {
    fn check_account(&self, slot: &Slot) -> Result<(), String> {
        let c = std::ffi::CString::new(slot.name.as_str()).map_err(|e| e.to_string())?;
        let pw = unsafe { libc::getpwnam(c.as_ptr()) };
        if pw.is_null() {
            return Err(format!("no account {}", slot.name));
        }
        let (uid, gid) = unsafe { ((*pw).pw_uid, (*pw).pw_gid) };
        if uid != slot.uid || gid != slot.gid || uid == 0 {
            return Err(format!("account {} is uid {uid} gid {gid}, the registry says {} {}", slot.name, slot.uid, slot.gid));
        }
        Ok(())
    }

    fn spawn(&self, slot: &Slot, spec: &RunSpec) -> std::io::Result<Child> {
        use std::os::unix::process::CommandExt;
        Command::new("/bin/launchctl").arg("asuser").arg(slot.uid.to_string()).arg(&self.exe).arg("host-session-exec")
            .args(["--uid", &slot.uid.to_string(), "--gid", &slot.gid.to_string(), "--user", &slot.name])
            .arg("--cwd").arg(&spec.cwd).arg("--").args(&spec.argv)
            .env_clear().envs(spec.env.iter().map(|(k, v)| (k, v))).current_dir("/")
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).process_group(0).spawn()
    }

    fn kill_all(&self, slot: &Slot) -> Result<(), String> {
        let _ = Command::new("/bin/launchctl").args(["bootout", &format!("user/{}", slot.uid)]).output();
        let mut last = String::new();
        for _ in 0..50 {
            let swept = self.sweep(slot, "KILL");
            std::thread::sleep(Duration::from_millis(50));
            let left = uid_pids(slot.uid);
            if left.is_empty() {
                return Ok(());
            }
            last = format!("{} processes of {} still run: {left:?}{}", left.len(), slot.name,
                           swept.err().map(|e| format!(" ({e})")).unwrap_or_default());
        }
        Err(last)
    }

    fn signal_all(&self, slot: &Slot, stop: bool) -> Result<(), String> {
        self.sweep(slot, if stop { "STOP" } else { "CONT" })
    }

    fn set_background(&self, slot: &Slot, on: bool) -> Result<(), String> {
        const PRIO_USER: libc::c_int = 2;
        if unsafe { libc::setpriority(PRIO_USER, slot.uid as libc::id_t, if on { 20 } else { 0 }) } != 0 {
            return Err(format!("setpriority: {}", std::io::Error::last_os_error()));
        }
        Ok(())
    }

    fn usage(&self, slot: &Slot) -> Usage {
        usage_of(&uid_pids(slot.uid))
    }

    fn share(&self, slot: &Slot, root: &Path, skip_grants: bool, reg: &Registry) -> Result<(), String> {
        // the way to it first: nothing else in the home, work/ or modules-data/ may be open to the account
        let home = std::fs::canonicalize(&reg.agent_home).map_err(|e| format!("{}: {e}", reg.agent_home.display()))?;
        let through = pass_through(&home, root)?;
        if let Some(p) = open_to_others(&home) {
            return Err(format!("{} is open to other accounts: the session's account would reach it", p.display()));
        }
        let need: Vec<PathBuf> = through.into_iter().filter(|p| !acl::has(p, slot.uid)).collect();
        chmod_add(&slot.name, PASS_ACE, &need)?;
        let entries = walk(root, skip_grants);
        let (dirs, files) = share_targets(&entries, &[reg.agent_uid, slot.uid]);
        chmod_add(&slot.name, DIR_ACE, &dirs)?;
        chmod_add(&slot.name, FILE_ACE, &files)?;
        // what the session creates stays usable by the agent's account
        if !acl::has(root, reg.agent_uid) {
            chmod_add(&reg.agent_account, DIR_ACE, &[root.to_path_buf()])?;
        }
        Ok(())
    }

    fn unshare(&self, slot: &Slot, root: &Path, reg: &Registry) -> Result<(), String> {
        use std::os::unix::fs::MetadataExt;
        let mut errs = vec![];
        // the way to it: a lease's shares all end together, so its account passes through nothing afterwards
        if let Ok(home) = std::fs::canonicalize(&reg.agent_home) {
            for p in pass_through(&home, root).unwrap_or_default() {
                if let Err(e) = acl::remove(&p, slot.uid) {
                    errs.push(format!("acl {}: {e}", p.display()));
                }
            }
        }
        // the agent deletes an attempt's work directory when the attempt ends, so entries may go while this walks
        // them: one that is gone needs nothing handed back
        let gone = |e: &std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
        for (p, m) in walk(root, false) {
            if m.uid() == slot.uid {
                if let Err(e) = std::os::unix::fs::lchown(&p, Some(reg.agent_uid), Some(reg.agent_gid)) {
                    if !gone(&e) {
                        errs.push(format!("chown {}: {e}", p.display()));
                    }
                }
            }
            if !m.file_type().is_symlink() {
                if let Err(e) = acl::remove(&p, slot.uid) {
                    if !gone(&e) {
                        errs.push(format!("acl {}: {e}", p.display()));
                    }
                }
            }
        }
        if errs.is_empty() { Ok(()) } else { Err(errs.into_iter().take(5).collect::<Vec<_>>().join("; ")) }
    }

    fn wipe(&self, slot: &Slot) -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt;
        let home = slot.home.display().to_string();
        let mut r = match self.as_account(slot, &["host-session-wipe", "--home", &home, "--shared", "yes"]) {
            Ok((0, _)) => Ok(()),
            Ok((_, e)) => Err(e),
            Err(e) => Err(e),
        };
        if r.is_err() {
            // what the account could not remove itself (per-user daemons' protected directories, a keychain): root's
            // pass over the home and the account's temporary and cache directories. Every process of the account is
            // dead by now (clean), so nothing races it.
            let dirs: Vec<PathBuf> = std::iter::once(slot.home.clone()).chain(self.user_dirs(slot)).collect();
            let sealed = |p: &Path| {
                let path = p.display().to_string();
                matches!(self.as_account(slot, &["host-session-sealed", "--path", &path]), Ok((0, _)))
            };
            let pass = || dirs.iter().flat_map(|d| super::empty::root_empty(d, &sealed)).collect::<Vec<_>>();
            let mut left = pass();
            if !left.is_empty() {
                // what macOS refuses root without Full Disk Access: the one program that may hold it empties exactly
                // those paths, and this pass then judges the result as before
                let tool = self.exe.with_file_name("oarbank-hostsession-wipe");
                if tool.exists() {
                    let paths: Vec<&Path> = left.iter().map(|(p, _)| p.as_path()).collect();
                    if let Err(e) = run_on_its_own(&tool, slot.uid, &paths) {
                        eprintln!("oarbank host-session-helper: {}: {e}", tool.display());
                    }
                    left = pass();
                }
            }
            r = if left.is_empty() {
                Ok(())
            } else {
                Err(format!("wipe: left {}", left.iter().map(|(p, e)| format!("{}: {e}", p.display())).collect::<Vec<_>>().join("; ")))
            };
        }
        std::fs::create_dir_all(&slot.home).map_err(|e| format!("{home}: {e}"))?;
        std::os::unix::fs::chown(&slot.home, Some(slot.uid), Some(slot.gid)).map_err(|e| format!("{home}: {e}"))?;
        std::fs::set_permissions(&slot.home, std::fs::Permissions::from_mode(0o700)).map_err(|e| format!("{home}: {e}"))?;
        r
    }

    fn home_bytes(&self, slot: &Slot) -> u64 {
        home_bytes_in(&slot.home, Path::new(GUEST_IMAGES))
    }

    fn net_set(&self, rules: &BTreeMap<u32, Net>) -> Result<(), String> {
        let mut tok = self.pf_token.lock().unwrap();
        if !rules.is_empty() && tok.is_none() {
            *tok = Some(super::pf::pfctl::enable()?);
        }
        super::pf::pfctl::load(&super::pf::rules(rules))?;
        if rules.is_empty() {
            if let Some(t) = tok.take() {
                super::pf::pfctl::release(&t);
            }
        }
        Ok(())
    }

    fn prove_network(&self, slot: &Slot) -> bool {
        // by difference (D66, pf::proved): a listener of the helper's on loopback, which the account reaches without
        // a rule and must not reach under its own `none` rule. Nothing rests on a reset, which macOS 27 does not
        // deliver for a blocked connection.
        let r = (|| -> Result<(), String> {
            let l = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| format!("listen on loopback: {e}"))?;
            l.set_nonblocking(true).map_err(|e| format!("listen on loopback: {e}"))?;
            let addr = l.local_addr().map_err(|e| format!("listen on loopback: {e}"))?.to_string();
            let seen = || {
                let mut n = 0;
                while l.accept().is_ok() {
                    n += 1;
                }
                n
            };
            let probe = || self.as_account(slot, &["host-session-probe", "--connect", &addr]).map(|(code, _)| code == 0);
            let control = probe()?;
            let control_seen = seen();
            let mut one = BTreeMap::new();
            one.insert(slot.uid, Net::None);
            self.net_set(&one)?;
            let blocked = probe();
            let blocked_seen = seen();
            let _ = self.net_set(&BTreeMap::new());
            super::pf::proved(control, control_seen, blocked?, blocked_seen)
        })();
        match &r {
            Ok(()) => eprintln!("host-session helper: network proof on {}: the account's pf rule blocks it", slot.name),
            Err(e) => eprintln!("host-session helper: network proof on {} failed, no network mode is offered: {e}", slot.name),
        }
        r.is_ok()
    }
}

// ------------------------------------------------------------------ test mode: the test's own account

/// An unprivileged helper's OS (D65, "Verification"): never root. Each command runs in a process group of its own,
/// and only the groups it started are signalled.
pub struct TestOs {
    groups: Mutex<HashMap<String, Vec<i32>>>,
    network: Vec<String>,
}

impl TestOs {
    pub fn new(network: Vec<String>) -> Result<TestOs, String> {
        #[cfg(unix)]
        if unsafe { libc::geteuid() } == 0 {
            return Err("test mode is refused to root".into());
        }
        Ok(TestOs { groups: Mutex::new(HashMap::new()), network })
    }

    fn live_groups(&self, slot: &Slot) -> Vec<i32> {
        let mut g = self.groups.lock().unwrap();
        let v = g.entry(slot.name.clone()).or_default();
        v.retain(|pg| group_alive(*pg));
        v.clone()
    }
}

#[cfg(unix)]
fn group_alive(pg: i32) -> bool {
    unsafe { libc::kill(-pg, 0) == 0 }
}

#[cfg(not(unix))]
fn group_alive(_pg: i32) -> bool {
    false
}

impl HostOs for TestOs {
    fn check_account(&self, slot: &Slot) -> Result<(), String> {
        #[cfg(unix)]
        if slot.uid != unsafe { libc::getuid() } {
            return Err(format!("test mode: slot {} is uid {}, not this account", slot.name, slot.uid));
        }
        Ok(())
    }

    fn spawn(&self, slot: &Slot, spec: &RunSpec) -> std::io::Result<Child> {
        let mut c = Command::new(&spec.argv[0]);
        c.args(&spec.argv[1..]).env_clear().envs(spec.env.iter().map(|(k, v)| (k, v))).current_dir(&spec.cwd)
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut c, 0);
        let child = c.spawn()?;
        self.groups.lock().unwrap().entry(slot.name.clone()).or_default().push(child.id() as i32);
        Ok(child)
    }

    fn kill_all(&self, slot: &Slot) -> Result<(), String> {
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            let live = self.live_groups(slot);
            if live.is_empty() {
                return Ok(());
            }
            #[cfg(unix)]
            for pg in &live {
                unsafe { libc::kill(-pg, libc::SIGKILL) };
            }
            if Instant::now() > until {
                return Err(format!("process groups {live:?} survive"));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn signal_all(&self, slot: &Slot, stop: bool) -> Result<(), String> {
        #[cfg(unix)]
        for pg in self.live_groups(slot) {
            unsafe { libc::kill(-pg, if stop { libc::SIGSTOP } else { libc::SIGCONT }) };
        }
        let _ = stop;
        Ok(())
    }

    fn set_background(&self, slot: &Slot, on: bool) -> Result<(), String> {
        #[cfg(unix)]
        for pg in self.live_groups(slot) {
            unsafe { libc::setpriority(libc::PRIO_PGRP, pg as libc::id_t, if on { 20 } else { 0 }) };
        }
        let _ = on;
        Ok(())
    }

    fn usage(&self, slot: &Slot) -> Usage {
        let pids: Vec<i32> = self.live_groups(slot).into_iter().flat_map(group_pids).collect();
        usage_of(&pids)
    }

    fn share(&self, _: &Slot, _: &Path, _: bool, _: &Registry) -> Result<(), String> {
        Ok(())
    }

    fn unshare(&self, _: &Slot, _: &Path, _: &Registry) -> Result<(), String> {
        Ok(())
    }

    fn wipe(&self, slot: &Slot) -> Result<(), String> {
        std::fs::create_dir_all(&slot.home).map_err(|e| e.to_string())?;
        super::exec::empty_dir(&slot.home)
    }

    fn home_bytes(&self, slot: &Slot) -> u64 {
        home_bytes_in(&slot.home, Path::new(GUEST_IMAGES))
    }

    fn net_set(&self, _: &BTreeMap<u32, Net>) -> Result<(), String> {
        Ok(())
    }

    fn prove_network(&self, _: &Slot) -> bool {
        !self.network.is_empty()
    }

    /// What the test asked for (OARBANK_HOST_SESSION_TEST_NETWORK): a test helper enforces none of them.
    fn network_modes(&self, _: &Slot) -> Vec<String> {
        self.network.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_way_to_a_share_is_the_home_and_what_lies_between() {
        let home = Path::new("/h/agent");
        assert_eq!(pass_through(home, Path::new("/h/agent/work/17")).unwrap(), [PathBuf::from("/h/agent"), PathBuf::from("/h/agent/work")]);
        assert_eq!(pass_through(home, Path::new("/h/agent/modules-data/ci/cache")).unwrap(),
                   [PathBuf::from("/h/agent"), PathBuf::from("/h/agent/modules-data"), PathBuf::from("/h/agent/modules-data/ci")]);
        assert!(pass_through(home, Path::new("/h/other/work/17")).is_err());
        assert!(!PASS_ACE.contains("list") && !PASS_ACE.contains("inherit"), "passing through lists nothing and is not inherited");
    }

    #[cfg(unix)]
    #[test]
    fn a_lease_is_refused_while_something_beside_the_way_is_open_to_others() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::Builder::new().prefix("obhs-pass-").tempdir().unwrap();
        let home = t.path();
        let mode = |p: &Path, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        for d in ["work/17", "work/18", "modules-data/a", "modules-data/b/cache", "versions", "keys", "cache"] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        for d in ["work", "work/17", "work/18", "modules-data", "modules-data/a", "modules-data/b", "keys", "cache"] {
            mode(&home.join(d), 0o700);
        }
        mode(&home.join("versions"), 0o755);                       // the installed binaries: everybody's
        mode(&home.join("modules-data/b/cache"), 0o755);           // inside a module's own data: not looked into
        std::os::unix::fs::symlink("versions", home.join("current")).unwrap();
        assert_eq!(open_to_others(home), None);
        for open in ["work/18", "modules-data/a", "cache"] {
            mode(&home.join(open), 0o755);
            assert_eq!(open_to_others(home), Some(home.join(open)), "{open}");
            mode(&home.join(open), 0o700);
        }
        std::fs::write(home.join("agent.json"), b"{}").unwrap();
        mode(&home.join("agent.json"), 0o644);
        assert_eq!(open_to_others(home), Some(home.join("agent.json")));
    }

    #[test]
    fn a_share_covers_the_work_directory_but_its_grants_and_linked_files() {
        let t = tempfile::Builder::new().prefix("obhs-share-").tempdir().unwrap();
        let w = t.path().join("work");
        std::fs::create_dir_all(w.join(".grants")).unwrap();
        std::fs::create_dir_all(w.join("src/sub")).unwrap();
        std::fs::write(w.join(".grants/secrets.json"), b"{}").unwrap();
        std::fs::write(w.join("src/a.swift"), b"x").unwrap();
        std::fs::write(w.join("src/sub/b"), b"x").unwrap();
        std::fs::write(t.path().join("outside"), b"x").unwrap();
        #[cfg(unix)]
        {
            std::fs::hard_link(t.path().join("outside"), w.join("src/linked")).unwrap();
            std::os::unix::fs::symlink(t.path(), w.join("src/up")).unwrap();
        }
        let entries = walk(&w, true);
        assert!(entries.iter().all(|(p, _)| !p.starts_with(w.join(".grants"))), "the grants are never shared");
        assert!(entries.iter().all(|(p, _)| !p.starts_with(w.join("src/up")) || *p == w.join("src/up")), "a link is not followed");
        #[cfg(unix)]
        {
            let me = unsafe { libc::getuid() };
            let (dirs, files) = share_targets(&entries, &[me]);
            assert_eq!(dirs, [w.clone(), w.join("src"), w.join("src/sub")].iter().filter(|d| dirs.contains(d)).cloned().collect::<Vec<_>>());
            assert_eq!(dirs.len(), 3);
            let mut f = files.clone();
            f.sort();
            assert_eq!(f, vec![w.join("src/a.swift"), w.join("src/sub/b")], "no multiply linked file, no link");
            assert!(share_targets(&entries, &[me + 1]).0.is_empty(), "another owner's entries are never touched");
        }
        assert!(walk(&w, false).iter().any(|(p, _)| p.ends_with(".grants/secrets.json")));
    }

    /// The ACL entries of a share are removed by uid (macOS; the entry names `nobody`, so no privilege is needed).
    #[cfg(target_os = "macos")]
    #[test]
    fn an_accounts_acl_entries_are_removed_by_uid_and_only_its() {
        let t = tempfile::Builder::new().prefix("obhs-acl-").tempdir().unwrap();
        let d = t.path().join("d");
        std::fs::create_dir(&d).unwrap();
        std::fs::write(d.join("f"), b"x").unwrap();
        let nobody = unsafe { libc::getpwnam(c"nobody".as_ptr()) };
        assert!(!nobody.is_null());
        let uid = unsafe { (*nobody).pw_uid };
        chmod_add("nobody", DIR_ACE, &[d.clone()]).unwrap();
        chmod_add("nobody", FILE_ACE, &[d.join("f")]).unwrap();
        chmod_add("daemon", FILE_ACE, &[d.join("f")]).unwrap();
        assert!(acl::has(&d, uid) && acl::has(&d.join("f"), uid));
        assert!(acl::remove(&d.join("f"), uid).unwrap() && acl::remove(&d, uid).unwrap());
        assert!(!acl::has(&d, uid) && !acl::has(&d.join("f"), uid));
        let daemon = unsafe { (*libc::getpwnam(c"daemon".as_ptr())).pw_uid };
        assert!(acl::has(&d.join("f"), daemon), "another account's entry stays");
        assert!(!acl::remove(&d, uid).unwrap(), "nothing left to remove");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_processes_of_a_uid_are_listed_and_measured() {
        let me = unsafe { libc::getuid() };
        let pids = uid_pids(me);
        assert!(pids.contains(&(std::process::id() as i32)), "this test's own process is listed by its uid");
        let u = usage_of(&[std::process::id() as i32]);
        assert!(u.footprint_bytes > 0 && u.cpu_s >= 0.0, "{u:?}");
    }

    /// A guest's disk counts only as far as it left its image; a file that is no clone of one counts in full.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_guests_unchanged_disk_does_not_fill_its_home() {
        use std::io::{Seek, SeekFrom, Write};
        const MB: u64 = 1 << 20;
        let t = tempfile::Builder::new().prefix("obhs-clone-").tempdir().unwrap();
        let (home, images) = (t.path().join("home"), t.path().join("guests"));
        let disk = home.join(GUEST_DISK);
        std::fs::create_dir_all(disk.parent().unwrap()).unwrap();
        std::fs::create_dir_all(images.join("xcode")).unwrap();
        let write = |p: &Path, at: u64, mb: u64, byte: u8| {
            let mut f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(p).unwrap();
            f.seek(SeekFrom::Start(at * MB)).unwrap();
            f.write_all(&vec![byte; (mb * MB) as usize]).unwrap();
            f.sync_all().unwrap();
        };
        let clone = |a: &Path, b: &Path| {
            let _ = std::fs::remove_file(b);
            let c = |p: &Path| std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).unwrap();
            assert_eq!(unsafe { libc::clonefile(c(a).as_ptr(), c(b).as_ptr(), 0) }, 0, "{}", std::io::Error::last_os_error());
        };
        let image = images.join("xcode/disk.img");
        write(&image, 0, 32, 1);
        std::fs::OpenOptions::new().write(true).open(&image).unwrap().set_len(256 * MB).unwrap();
        let used = || home_bytes_in(&home, &images);

        clone(&image, &disk);
        assert!(used() < MB, "an unchanged clone: {}", used());
        write(&disk, 4, 3, 2);                    // over what was the image's
        write(&disk, 100, 5, 2);                  // where the image has nothing
        assert!((8 * MB..9 * MB).contains(&used()), "what it changed and added: {}", used());
        write(&home.join("other"), 0, 2, 3);
        assert!((10 * MB..11 * MB).contains(&used()), "beside the rest of the home: {}", used());
        std::fs::remove_file(home.join("other")).unwrap();
        // the guest's own blocks do not vanish by cloning them again
        clone(&disk, &home.join("twin"));
        assert!(used() >= 40 * MB, "a second copy counts in full: {}", used());
        std::fs::remove_file(home.join("twin")).unwrap();
        // the same bytes written, not cloned
        std::fs::remove_file(&disk).unwrap();
        write(&disk, 0, 32, 1);
        assert!(used() >= 32 * MB, "a file that is no clone: {}", used());
        clone(&disk, &t.path().join("elsewhere"));
        assert!(used() >= 32 * MB, "a clone of something else: {}", used());
        // and nothing is measured through a link or a pipe
        std::fs::remove_file(&disk).unwrap();
        std::os::unix::fs::symlink(&image, &disk).unwrap();
        assert!(used() < MB);
        clone(&image, &t.path().join("c"));
        std::fs::remove_file(&disk).unwrap();
        std::fs::rename(t.path().join("c"), &disk).unwrap();
        std::fs::remove_dir_all(images.join("xcode")).unwrap();
        assert!(used() >= 32 * MB, "a clone whose image is gone: {}", used());
    }

    #[test]
    fn the_session_cpu_counts_processes_that_exited() {
        let mut m = CpuMeter::default();
        assert_eq!(m.total(&[(10, 5.0), (11, 1.0)]), 6.0);
        assert_eq!(m.total(&[(10, 9.0), (11, 2.0)]), 11.0);
        // 10 exits (a compiler done): its 9 s stay counted
        assert_eq!(m.total(&[(11, 3.0), (12, 0.5)]), 12.5);
        // 11 again with less time: a reused pid, a new process; the old one's 3 s stay
        assert_eq!(m.total(&[(11, 0.2), (12, 1.0)]), 13.2);
        assert_eq!(m.total(&[]), 13.2);
    }
}
