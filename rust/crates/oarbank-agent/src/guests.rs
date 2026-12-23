//! macOS guests, the agent's side (docs/design/macos-guests.md; PLAN D73-D77): a host session's command may run in a
//! fresh macOS virtual machine instead of on the slot's account. The agent does two things for it and starts nothing
//! itself:
//!
//! - it reads which images an administrator built on this node (`Node::images`: the `host_session` facts, the pool
//!   `macos_guest`, the broker's `status`);
//! - it hands `oarbank-macos-guest` its files for one command and takes back what the command left (`Staging`). The
//!   program runs through the root helper's ordinary `run`, as the slot's account, so its lease, its cleanup and its
//!   accounting are the host session's (hostsession.rs).

use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};

/// Where an administrator's `macos-guest build` leaves the images, root's.
pub const DIR: &str = "/Library/Application Support/Oarbank/guests";
/// The program that clones an image, runs the guest and executes commands in it.
pub const PROGRAM: &str = "/Library/Oarbank/bin/oarbank-macos-guest";
/// Tests: a directory holding `guests/<name>/` and the program `oarbank-macos-guest`, both the test's own account's.
pub const TEST_DIR_ENV: &str = "OARBANK_MACOS_GUEST_TEST_DIR";
pub const POOL: &str = "macos_guest";
/// Virtualization.framework runs at most two macOS guests at once on a Mac, whatever its size (D77).
const TOKENS: i64 = 2;
const CONTRACT: i64 = 1;
const MAX_JSON: u64 = 1 << 20;
/// Of a stage's declared memory: what runs the guest (D77), and the least a macOS guest starts with.
const OVERHEAD_GB: f64 = 2.0;
const MIN_GB: f64 = 4.0;
/// How long after a command's own time the helper ends the whole session, which no guest survives. The program keeps the
/// command's time itself, from the command's start, and the guest stays; so this leaves it room for the guest's start
/// (240 s), for a late command's end (10 s) and for the copy of its files (30 minutes), and only catches one that hangs.
pub const BACKSTOP_S: f64 = 240.0 + 10.0 + 1800.0;
/// Where a guest command's files land in the work directory.
#[cfg_attr(not(unix), allow(dead_code))]
pub const OUT_DIR: &str = "guest-out";

/// One image, as its `image.json` describes it.
#[derive(Debug, Clone, PartialEq)]
pub struct Image {
    pub name: String,
    pub dir: PathBuf,
    build: String,
    macos: String,
    xcode: Option<String>,
    runtimes: Vec<String>,
    /// Seconds since 1970.
    built_at: Option<i64>,
    bytes: u64,
}

impl Image {
    /// The facts' entry.
    pub fn fact(&self) -> Value {
        json!({"name": self.name, "build": self.build, "macos": self.macos, "xcode": self.xcode, "runtimes": self.runtimes,
               "built_at": self.built_at, "bytes": self.bytes})
    }

    /// What a command's answer and `status` say of it.
    pub fn brief(&self) -> Value {
        json!({"image": self.name, "build": self.build, "macos": self.macos, "xcode": self.xcode})
    }
}

/// `^[a-z][a-z0-9-]{0,31}$`
pub fn is_name(s: &str) -> bool {
    s.len() <= 32 && s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// This node's images and program, and the account both must belong to.
#[derive(Debug, Clone)]
pub struct Node {
    pub dir: PathBuf,
    pub program: PathBuf,
    owner: u32,
}

impl Default for Node {
    fn default() -> Node {
        match std::env::var_os(TEST_DIR_ENV) {
            Some(d) => Node::at(Path::new(&d)),
            None => Node { dir: DIR.into(), program: PROGRAM.into(), owner: 0 },
        }
    }
}

impl Node {
    /// A test's own directory (`TEST_DIR_ENV`).
    pub fn at(d: &Path) -> Node {
        Node { dir: d.join("guests"), program: d.join("oarbank-macos-guest"), owner: crate::sys::uid() }
    }

    /// Root's (the test's own in a test) and writable by nobody else: another account that could change an image or the
    /// program would choose what runs in every later attempt.
    #[cfg(unix)]
    fn ours(&self, m: &std::fs::Metadata) -> bool {
        use std::os::unix::fs::MetadataExt;
        m.uid() == self.owner && m.mode() & 0o022 == 0
    }

    #[cfg(not(unix))]
    fn ours(&self, _: &std::fs::Metadata) -> bool {
        let _ = self.owner;
        false
    }

    /// Whether the guest program is installed.
    pub fn program_ready(&self) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&self.program).is_ok_and(|m| m.is_file() && self.ours(&m) && m.mode() & 0o111 != 0)
        }
        #[cfg(not(unix))]
        false
    }

    /// The images that are ready, by name. Anything else in the directory (the builder's `.lock`, `.build-<name>` and
    /// `.old-<name>-<pid>`, junk) is passed over: the inventory never fails.
    pub fn images(&self) -> Vec<Image> {
        if !std::fs::symlink_metadata(&self.dir).is_ok_and(|m| m.is_dir() && self.ours(&m)) {
            return vec![];
        }
        let mut out: Vec<Image> = std::fs::read_dir(&self.dir).into_iter().flatten().flatten()
            .filter_map(|e| self.read(e.file_name().to_str()?)).collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// One image: None unless it is complete, this contract's and root's (`image.json` is written last, so a directory
    /// that has one was finished).
    pub fn image(&self, name: &str) -> Option<Image> {
        std::fs::symlink_metadata(&self.dir).is_ok_and(|m| m.is_dir() && self.ours(&m)).then(|| self.read(name)).flatten()
    }

    fn read(&self, name: &str) -> Option<Image> {
        if !is_name(name) {
            return None;
        }
        let dir = self.dir.join(name);
        let entry = |p: &Path| std::fs::symlink_metadata(p).ok().filter(|m| self.ours(m));
        entry(&dir).filter(|m| m.is_dir())?;
        for f in ["disk.img", "nvram.bin"] {
            entry(&dir.join(f)).filter(|m| m.is_file() && m.len() > 0)?;
        }
        let meta = dir.join("image.json");
        entry(&meta).filter(|m| m.is_file() && m.len() <= MAX_JSON)?;
        let v: Value = serde_json::from_slice(&std::fs::read(&meta).ok()?).ok()?;
        if v["contract"].as_i64() != Some(CONTRACT) || v["name"].as_str() != Some(name) {
            return None;
        }
        let text = |x: &Value| x.as_str().filter(|s| !s.is_empty() && s.len() <= 200).map(str::to_string);
        Some(Image {
            name: name.into(), dir, build: text(&v["build"])?, macos: text(&v["macos"])?, xcode: text(&v["xcode"]),
            runtimes: v["runtimes"].as_array().into_iter().flatten().filter_map(text).take(32).collect(),
            built_at: v["built_at"].as_i64(),
            bytes: v["bytes"].as_u64().unwrap_or(0),
        })
    }
}

/// The pool this node offers: two tokens with an image and the program, nothing otherwise.
pub fn pool(images: &[Image], program: bool) -> Option<(String, i64)> {
    (program && !images.is_empty()).then(|| (POOL.to_string(), TOKENS))
}

/// A guest's memory in whole GB: the stage's declared memory without what runs the guest.
pub fn memory_gb(declared: f64) -> Result<i64, String> {
    let gb = declared - OVERHEAD_GB;
    if gb >= MIN_GB {
        return Ok(gb.floor() as i64);
    }
    Err(format!("the stage declares mem_gb = {declared}: a macOS guest needs at least {} ({MIN_GB} for the guest and \
                 {OVERHEAD_GB} for what runs it)", MIN_GB + OVERHEAD_GB))
}

/// A guest's CPUs: the stage's declared cores, and never fewer than macOS needs.
pub fn cpus(declared: f64) -> i64 {
    (declared.floor() as i64).max(2)
}

/// What the program reports (`--out-report`): there is a report exactly when the command ran in the guest, and it, not
/// the program's own exit status, says how the command ended.
#[derive(Debug, Default, PartialEq)]
pub struct Report {
    pub exit_code: Option<i64>,
    pub signal: Option<i64>,
    pub timed_out: bool,
    /// What the program itself refused to copy.
    pub refused: Vec<String>,
}

/// The files of a guest command, in the work directory.
#[derive(Debug, Default, PartialEq)]
pub struct Collected {
    /// Relative to the work directory: `guest-out/<path>`.
    pub out: Vec<String>,
    /// As the guest named them, relative to its `$OARBANK_OUT`.
    pub refused: Vec<String>,
}

/// The session variables a command never sets, in a guest as on the host: there they are the guest's own user's.
pub fn command_env(env: &Map<String, Value>) -> Map<String, Value> {
    let own = ["HOME", "USER", "LOGNAME", "TMPDIR"];
    env.iter().filter(|(k, _)| !own.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect()
}

#[cfg(unix)]
pub use staging::Staging;

#[cfg(not(unix))]
pub struct Staging {
    pub env: PathBuf,
    pub out: PathBuf,
    pub report: PathBuf,
}

/// Never reached: a host session is not leased on this platform.
#[cfg(not(unix))]
impl Staging {
    pub fn create(_: &Path, _: u64, _: &Map<String, Value>) -> std::io::Result<Staging> {
        Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
    }
    pub fn read_report(&self) -> Option<Report> {
        None
    }
    pub fn collect(&self, _: Report) -> Collected {
        Collected::default()
    }
}

/// One command's directory in the work directory: the environment for the program, the directory it copies the guest's
/// files to and its report.
///
/// The module's runner (sandboxed, yet the agent's own account) and the slot's account may both write in the work
/// directory at any moment, and the agent is not sandboxed: a path of it that is looked up twice may lead somewhere else
/// the second time. So everything here goes through directory descriptors opened without following a link, and never
/// through a path.
#[cfg(unix)]
mod staging {
    use super::*;
    use std::ffi::{CStr, CString, OsStr};
    use std::fs::File;
    use std::io::{Error, ErrorKind, Read, Result, Write};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, IntoRawFd};

    /// Bounds on what one command may leave: past them the rest is refused, and named so.
    const MAX_FILES: usize = 50_000;
    const MAX_DEPTH: usize = 64;
    const MAX_REFUSED: usize = 1_000;
    /// The report names every file the program copied.
    const MAX_REPORT: u64 = 64 << 20;

    fn check(r: libc::c_int) -> Result<libc::c_int> {
        if r < 0 { Err(Error::last_os_error()) } else { Ok(r) }
    }

    fn open_at(dir: &File, name: &CStr, flags: libc::c_int, mode: libc::c_uint) -> Result<File> {
        let fd = check(unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags | libc::O_NOFOLLOW | libc::O_CLOEXEC, mode) })?;
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn dir_at(dir: &File, name: &CStr) -> Result<File> {
        open_at(dir, name, libc::O_RDONLY | libc::O_DIRECTORY, 0)
    }

    /// The directory `name` of `dir`, made when missing; a link or a file in its place is an error.
    fn make_dir_at(dir: &File, name: &CStr) -> Result<File> {
        match check(unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o700) }) {
            Err(e) if e.kind() != ErrorKind::AlreadyExists => Err(e),
            _ => dir_at(dir, name),
        }
    }

    fn stat_at(dir: &File, name: &CStr) -> Result<libc::stat> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        check(unsafe { libc::fstatat(dir.as_raw_fd(), name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) })?;
        Ok(st)
    }

    /// A plain file with one name: a second one could be another file of the account's, outside this directory.
    fn plain(st: &libc::stat) -> bool {
        st.st_mode & libc::S_IFMT == libc::S_IFREG && st.st_nlink == 1
    }

    /// The entries of an open directory, sorted.
    fn names(dir: &File) -> Result<Vec<CString>> {
        let fd = dir_at(dir, c".")?.into_raw_fd();
        let d = unsafe { libc::fdopendir(fd) };
        if d.is_null() {
            let e = Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(e);
        }
        let mut out = vec![];
        loop {
            let e = unsafe { libc::readdir(d) };
            if e.is_null() {
                break;
            }
            let n = unsafe { CStr::from_ptr((*e).d_name.as_ptr()) };
            if n != c"." && n != c".." {
                out.push(n.to_owned());
            }
            if out.len() > MAX_FILES {
                break;                                  // `collect` stops at the same bound and says so
            }
        }
        unsafe { libc::closedir(d) };
        out.sort();
        Ok(out)
    }

    /// A name for people: no control characters, bounded.
    fn shown(s: &str) -> String {
        s.chars().take(500).map(|c| if c.is_control() { '?' } else { c }).collect()
    }

    pub struct Staging {
        pub env: PathBuf,
        pub out: PathBuf,
        pub report: PathBuf,
        work: File,
        dir: File,
        /// The whole directory goes with this, however the command ended.
        _gone: crate::fsutil::RemovedOnDrop,
    }

    struct Walk<'a> {
        work: &'a File,
        done: Collected,
        full: bool,
    }

    impl Staging {
        /// Directly in the work directory `work`, so that what is made here inherits its ACL entries for the slot's
        /// account and the agent's: mode 0700 and 0600 keep everybody else out. `.grants/` has no such entry.
        pub fn create(work: &Path, n: u64, env: &Map<String, Value>) -> Result<Staging> {
            let name = format!(".guest-{n}-{}", hex::encode(rand::random::<[u8; 8]>()));
            let path = work.join(&name);
            let c = CString::new(work.as_os_str().as_bytes())?;
            let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            let fd = check(unsafe { libc::open(c.as_ptr(), flags) })?;
            let work = unsafe { File::from_raw_fd(fd) };
            let name = CString::new(name)?;
            check(unsafe { libc::mkdirat(work.as_raw_fd(), name.as_ptr(), 0o700) })?;
            let gone = crate::fsutil::RemovedOnDrop(path.clone());
            let dir = dir_at(&work, &name)?;
            check(unsafe { libc::mkdirat(dir.as_raw_fd(), c"out".as_ptr(), 0o700) })?;
            open_at(&dir, c"env.json", libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL, 0o600)?
                .write_all(&serde_json::to_vec(env)?)?;
            Ok(Staging { env: path.join("env.json"), out: path.join("out"), report: path.join("report.json"),
                         work, dir, _gone: gone })
        }

        /// The program's report: None when it wrote none, or nothing usable.
        pub fn read_report(&self) -> Option<Report> {
            // O_NONBLOCK: a fifo in its place must not hold the agent
            let f = open_at(&self.dir, c"report.json", libc::O_RDONLY | libc::O_NONBLOCK, 0).ok()?;
            if !f.metadata().ok()?.is_file() {
                return None;
            }
            let mut b = vec![];
            f.take(MAX_REPORT).read_to_end(&mut b).ok()?;
            let v: Value = serde_json::from_slice(&b).ok().filter(Value::is_object)?;
            Some(Report { exit_code: v["exit_code"].as_i64(), signal: v["signal"].as_i64(), timed_out: v["timed_out"] == true,
                          refused: v["out_refused"].as_array().into_iter().flatten().filter_map(Value::as_str).take(MAX_REFUSED)
                              .map(shown).collect() })
        }

        /// Move the command's files to `guest-out/`, replacing those an earlier command left under the same name. What
        /// is taken is decided by what lies in the directory, never by a name the report gives: plain files only.
        pub fn collect(&self, report: Report) -> Collected {
            let mut w = Walk { work: &self.work, done: Collected { out: vec![], refused: report.refused }, full: false };
            match dir_at(&self.dir, c"out") {
                Ok(d) => w.dir(&d, &mut vec![]),
                Err(_) => w.refuse(".".into()),
            }
            w.done
        }
    }

    impl Walk<'_> {
        fn refuse(&mut self, name: String) {
            let r = &mut self.done.refused;
            if r.len() < MAX_REFUSED && !r.contains(&name) {
                r.push(name);
            }
        }

        fn dir(&mut self, src: &File, at: &mut Vec<CString>) {
            let rel = |at: &[CString], n: &CStr| at.iter().map(|c| c.as_c_str()).chain([n]).map(|c| c.to_string_lossy())
                .collect::<Vec<_>>().join("/");
            let mut dst: Option<File> = None;
            for n in names(src).unwrap_or_default() {
                if self.full {
                    return;
                }
                let name = rel(at, &n);
                if self.done.out.len() >= MAX_FILES {
                    self.full = true;
                    let why = format!("{} and what follows: a command leaves at most {MAX_FILES} files", shown(&name));
                    self.done.refused.push(why);
                    return;
                }
                let readable = n.to_str().is_ok_and(|s| !s.contains(char::is_control));
                let Ok(st) = stat_at(src, &n) else { continue };
                if readable && st.st_mode & libc::S_IFMT == libc::S_IFDIR && at.len() < MAX_DEPTH {
                    match dir_at(src, &n) {
                        Ok(d) => {
                            at.push(n);
                            self.dir(&d, at);
                            at.pop();
                        }
                        Err(_) => self.refuse(shown(&name)),   // swapped for a link since it was looked at
                    }
                    continue;
                }
                if !readable || !plain(&st) {
                    self.refuse(shown(&name));
                    continue;
                }
                if dst.is_none() {
                    dst = self.target(at).ok();
                }
                match dst.as_ref().map(|d| take(src, d, &n)) {
                    Some(Ok(())) => self.done.out.push(format!("{OUT_DIR}/{name}")),
                    _ => self.refuse(shown(&name)),
                }
            }
        }

        /// The directory of `guest-out/` for the files of `at`, each step made or opened without following a link.
        fn target(&self, at: &[CString]) -> Result<File> {
            let mut d = make_dir_at(self.work, &CString::new(OsStr::new(OUT_DIR).as_bytes())?)?;
            for c in at {
                d = make_dir_at(&d, c)?;
            }
            Ok(d)
        }
    }

    /// Move one plain file. It may have been swapped between the look and the move, and a rename moves a link as such:
    /// so what arrived is looked at again, and goes when it is not a plain file.
    fn take(src: &File, dst: &File, n: &CStr) -> Result<()> {
        check(unsafe { libc::renameat(src.as_raw_fd(), n.as_ptr(), dst.as_raw_fd(), n.as_ptr()) })?;
        if stat_at(dst, n).is_ok_and(|st| plain(&st)) {
            return Ok(());
        }
        unsafe { libc::unlinkat(dst.as_raw_fd(), n.as_ptr(), 0) };
        Err(Error::other("not a plain file"))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn put(p: &Path, text: &str) {
        std::fs::write(p, text).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    fn meta(name: &str) -> Value {
        json!({"contract": 1, "name": name, "build": "b1", "macos": "27.3.1", "macos_build": "26D1", "xcode": "27.2",
               "runtimes": ["iOS 27.2", 7], "built_at": 1700000000, "hardwareModel": "x", "machineIdentifier": "y", "bytes": 42})
    }

    fn make(n: &Node, name: &str, meta: &str) -> PathBuf {
        let d = n.dir.join(name);
        std::fs::create_dir_all(&d).unwrap();
        for p in [&n.dir, &d] {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        put(&d.join("disk.img"), "disk");
        put(&d.join("nvram.bin"), "nvram");
        put(&d.join("image.json"), meta);
        d
    }

    #[test]
    fn only_complete_images_nobody_else_can_change_are_ready_and_the_pool_needs_the_program() {
        let t = crate::scratch("guests");
        let n = Node::at(t.path());
        assert!(n.images().is_empty() && !n.program_ready(), "no directory: no images");
        make(&n, "xcode", &meta("xcode").to_string());
        make(&n, "old", &meta("old").to_string());
        let names = |n: &Node| n.images().into_iter().map(|i| i.name).collect::<Vec<_>>();
        assert_eq!(names(&n), ["old", "xcode"]);
        assert_eq!(n.image("xcode").unwrap().fact(), json!({"name": "xcode", "build": "b1", "macos": "27.3.1", "xcode": "27.2",
            "runtimes": ["iOS 27.2"], "built_at": 1700000000, "bytes": 42}));
        assert_eq!(n.image("xcode").unwrap().brief(), json!({"image": "xcode", "build": "b1", "macos": "27.3.1", "xcode": "27.2"}));
        // junk of every kind beside them: passed over
        make(&n, "garbled", "{not json");
        make(&n, "list", "[1]");
        make(&n, "renamed", &meta("other").to_string());
        make(&n, "Upper", &meta("Upper").to_string());
        let mut v2 = meta("future");
        v2["contract"] = json!(2);
        make(&n, "future", &v2.to_string());
        let mut nameless = meta("nobuild");
        nameless["build"] = json!({"x": 1});
        make(&n, "nobuild", &nameless.to_string());
        for (name, gone) in [("nodisk", "disk.img"), ("nonvram", "nvram.bin"), ("building", "image.json")] {
            std::fs::remove_file(make(&n, name, &meta(name).to_string()).join(gone)).unwrap();
        }
        put(&n.dir.join("file"), "x");
        // what the builder keeps beside them, complete or not
        put(&n.dir.join(".lock"), "");
        for name in [".build-xcode", ".old-xcode-123"] {
            make(&n, name, &meta(name).to_string());
        }
        // what another account could change, or that leads elsewhere
        let open = |p: PathBuf| std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o777)).unwrap();
        open(make(&n, "opendir", &meta("opendir").to_string()));
        open(make(&n, "opendisk", &meta("opendisk").to_string()).join("disk.img"));
        std::os::unix::fs::symlink(n.dir.join("xcode"), n.dir.join("link")).unwrap();
        assert_eq!(names(&n), ["old", "xcode"]);
        assert!(n.image("../guests/xcode").is_none() && n.image("link").is_none());
        // another owner than root (or the test) counts for nothing
        assert!(Node { owner: n.owner + 1, ..n.clone() }.images().is_empty());

        assert_eq!(pool(&n.images(), n.program_ready()), None, "images without the program offer nothing");
        put(&n.program, "#!/bin/sh\n");
        assert!(!n.program_ready(), "not executable");
        std::fs::set_permissions(&n.program, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(pool(&n.images(), n.program_ready()), Some(("macos_guest".to_string(), 2)));
        assert_eq!(pool(&[], true), None);
        open(n.dir.clone());
        assert!(n.images().is_empty() && n.image("xcode").is_none(), "a directory others may write in holds nothing to trust");
    }

    #[test]
    fn a_guests_size_follows_the_stage() {
        assert_eq!((memory_gb(10.0), memory_gb(6.0), memory_gb(7.9)), (Ok(8), Ok(4), Ok(5)));
        assert!(memory_gb(5.9).unwrap_err().contains("needs at least 6"));
        assert_eq!((cpus(0.5), cpus(2.0), cpus(6.7)), (2, 2, 6));
    }

    /// The slot's account reaches a command's files by the work directory's inherited ACL entries alone (os.rs
    /// `DIR_ACE`): what is made for it must inherit them, whatever its mode says to everybody else.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_commands_files_inherit_the_slots_acl_entry() {
        let t = crate::scratch("guest-acl");
        let ace = "user:nobody allow list,add_file,search,delete,add_subdirectory,delete_child,readattr,writeattr,readextattr,\
                   writeextattr,readsecurity,file_inherit,directory_inherit";
        assert!(std::process::Command::new("/bin/chmod").arg("+a").arg(ace).arg(t.path()).status().unwrap().success());
        let s = Staging::create(t.path(), 1, &Map::new()).unwrap();
        for p in [&s.env, &s.out] {
            let o = std::process::Command::new("/bin/ls").arg("-lde").arg(p).output().unwrap();
            let l = String::from_utf8_lossy(&o.stdout).to_string();
            assert!(l.contains("user:nobody inherited allow"), "{l}");
            assert_eq!(std::fs::metadata(p).unwrap().permissions().mode() & 0o077, 0, "{l}");
        }
        let dir = s.env.parent().unwrap().to_path_buf();
        drop(s);
        assert!(!dir.exists());
    }
}
