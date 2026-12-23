//! `oarbank-node macos-guest build|list|remove` (docs/design/macos-guests.md, D76): an administrator's images of macOS
//! guests for host sessions. The work of a build is `oarbank-macos-guest`'s, beside this program
//! (deploy/macos/guest/Build.swift); here are the checks before it, and the images' directory:
//!
//! The directory is `/Library/Oarbank/guests`: beside the programs, where every directory above it is root's. The
//! node's other data lies in a directory of the agent's own account, which could put something else in its place while
//! root writes there.
//!
//! - `<images>/<name>/`: `disk.img`, `nvram.bin`, and `image.json`, there only when the rest is complete;
//! - `<images>/.build-<name>`, `.old-<name>-<pid>`: being built, and replaced or removed (its facts are then
//!   `retired.json`); `.job`: the running build's job (guest_job.rs). No image can have such a name.
//!
//! A guest holds a shared lock on its image's facts for as long as it runs. An image is deleted only under the
//! exclusive one: without it, the guest's clone would count in full against its session's home (host_session/os.rs).

use crate::guest_job;
use crate::host_session::os::GUEST_IMAGES;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const USAGE: &str = "usage: sudo oarbank-node macos-guest build <name> [--xcode PATH] [--runtime ios|watchos|tvos|visionos]...
                                         [--ipsw PATH] [--disk-gb N]
       oarbank-node macos-guest list [--json]
       sudo oarbank-node macos-guest remove <name>";

/// The service a system install of the node has: only there do host sessions, and so guests, exist.
const SYSTEM_JOB: &str = "/Library/LaunchDaemons/dev.codonic.oarbank.agent.plist";

/// An image as the node reports it, from its `image.json` (whose hardware identity is the guest program's business).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct Image {
    name: String,
    build: String,
    macos: String,
    xcode: String,
    runtimes: Vec<String>,
    built_at: i64,
    bytes: u64,
}

/// What of this Mac decides whether it can have images.
struct Mac {
    apple_silicon: bool,
    macos: u32,
    system_install: bool,
    root: bool,
}

impl Mac {
    fn this() -> Mac {
        // the processor's, not this program's: an Intel build runs on Apple silicon too
        let sysctl = |k: &str| Command::new("/usr/sbin/sysctl").args(["-n", k]).output().ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
        Mac {
            apple_silicon: sysctl("hw.optional.arm64") == "1",
            macos: sysctl("kern.osproductversion").split('.').next().and_then(|m| m.parse().ok()).unwrap_or(0),
            system_install: Path::new(SYSTEM_JOB).exists(),
            root: unsafe { libc::geteuid() } == 0,
        }
    }

    /// Why no image can be built here.
    fn refusal(&self) -> Option<&'static str> {
        if !self.apple_silicon {
            Some("macOS guests need a Mac with Apple silicon")
        } else if self.macos < 27 {
            Some("macOS guests need macOS 27 or later on this Mac")
        } else if !self.system_install {
            Some("macOS guests are for host sessions, which need a system install of the node (sudo oarbank-node join --scope system)")
        } else if !self.root {
            Some("building an image needs an administrator: sudo oarbank-node macos-guest build ...")
        } else {
            None
        }
    }
}

/// An image's name (the manifest's `sandbox.host_session.guests`): as a pool's, `^[a-z][a-z0-9-]{0,31}$`.
fn valid_name(n: &str) -> Result<()> {
    if !crate::host_session::valid_pool_name(n) {
        bail!("{n:?} is not an image name (^[a-z][a-z0-9-]{{0,31}}$, as a module's sandbox.host_session.guests)");
    }
    Ok(())
}

pub fn main(rest: &[String]) -> Result<i32> {
    let images = Path::new(GUEST_IMAGES);
    match rest.first().map(String::as_str) {
        Some("build") => build(&rest[1..], images),
        Some("build-job") => guest_job::job_main(&rest[1..]),
        Some("list") => list(&rest[1..], images),
        Some("remove") => {
            let [name] = &rest[1..] else { bail!("{USAGE}") };
            valid_name(name)?;
            if unsafe { libc::geteuid() } != 0 {
                bail!("removing an image needs an administrator: sudo oarbank-node macos-guest remove {name}");
            }
            if images.exists() {
                roots_alone(images, 0)?;
            }
            remove(name, images)?;
            println!("image {name} removed");
            Ok(0)
        }
        _ => {
            eprintln!("{USAGE}");
            Ok(2)
        }
    }
}

// ------------------------------------------------------------------ build

/// The arguments of `oarbank-macos-guest build` for the administrator's; `selected` is the Xcode the Mac uses.
fn build_args(rest: &[String], images: &Path, selected: impl Fn() -> Result<PathBuf>) -> Result<Vec<String>> {
    let name = rest.first().filter(|n| !n.starts_with("--")).with_context(|| USAGE.to_string())?;
    valid_name(name)?;
    let (mut xcode, mut ipsw, mut disk, mut runtimes) = (None, None, None, vec![]);
    let mut it = rest[1..].iter();
    while let Some(flag) = it.next() {
        let Some(v) = it.next() else { bail!("{flag} needs a value\n{USAGE}") };
        let once = match flag.as_str() {
            "--xcode" => xcode.replace(v),
            "--ipsw" => ipsw.replace(v),
            "--disk-gb" => disk.replace(v),
            "--runtime" => {
                if !["ios", "watchos", "tvos", "visionos"].contains(&v.as_str()) {
                    bail!("--runtime is ios, watchos, tvos or visionos, not {v:?}");
                }
                runtimes.push(v.clone());
                None
            }
            _ => bail!("unknown argument {flag}\n{USAGE}"),
        };
        if once.is_some() {
            bail!("{flag} is given twice");
        }
    }
    let real = |p: &str| std::fs::canonicalize(p).with_context(|| p.to_string());
    let xcode = match xcode {
        Some(x) => real(x)?,
        None => selected()?,
    };
    if !xcode.join("Contents/Developer/usr/bin/xcodebuild").is_file() {
        bail!("{} is not an Xcode (--xcode /Applications/Xcode.app)", xcode.display());
    }
    let mut out: Vec<String> = ["build", "--name", name, "--guests-dir"].map(String::from).to_vec();
    out.extend([images.display().to_string(), "--xcode".into(), xcode.display().to_string()]);
    for r in runtimes {
        out.extend(["--runtime".into(), r]);
    }
    if let Some(p) = ipsw {
        out.extend(["--ipsw".into(), real(p)?.display().to_string()]);
    }
    if let Some(g) = disk {
        if !g.parse::<u32>().is_ok_and(|g| (60..=4096).contains(&g)) {
            bail!("--disk-gb is a whole number from 60 to 4096, not {g:?}");
        }
        out.extend(["--disk-gb".into(), g.clone()]);
    }
    Ok(out)
}

/// The Xcode `xcode-select` names.
fn selected_xcode() -> Result<PathBuf> {
    let o = Command::new("/usr/bin/xcode-select").arg("-p").output().context("xcode-select")?;
    let dev = PathBuf::from(String::from_utf8_lossy(&o.stdout).trim());
    match dev.strip_suffix_dirs("Contents/Developer") {
        Some(x) => Ok(std::fs::canonicalize(x)?),
        None => bail!("this Mac has no Xcode selected ({}): install it, or name it with --xcode", dev.display()),
    }
}

trait StripSuffix {
    fn strip_suffix_dirs(&self, suffix: &str) -> Option<PathBuf>;
}

impl StripSuffix for PathBuf {
    fn strip_suffix_dirs(&self, suffix: &str) -> Option<PathBuf> {
        self.ends_with(suffix).then(|| self.ancestors().nth(Path::new(suffix).components().count()).map(Path::to_path_buf)).flatten()
    }
}

fn build(rest: &[String], images: &Path) -> Result<i32> {
    if let Some(why) = Mac::this().refusal() {
        bail!("{why}");
    }
    let args = build_args(rest, images, selected_xcode)?;
    let program = std::fs::canonicalize(std::env::current_exe()?)?.with_file_name("oarbank-macos-guest");
    if !program.is_file() {
        bail!("{} is missing: install the node's package again", program.display());
    }
    images_dir(images, 0)?;
    let argv: Vec<String> = std::iter::once(program.display().to_string()).chain(args).collect();
    guest_job::watch_signals();
    let ended = || guest_job::signalled().or_else(|| guest_job::hung_up(2).then_some(libc::SIGHUP));
    guest_job::run(images, &program.with_file_name("oarbank-launcher"), &argv, &guest_job::System, &ended, &mut |b| {
        let _ = std::io::stderr().write_all(b);                      // a reader that is gone is `ended`'s to notice
    })
}

/// Refuse `dir` unless it is a real directory of `owner`'s that nobody else may write in: root is about to.
fn roots_alone(dir: &Path, owner: u32) -> Result<()> {
    let m = std::fs::symlink_metadata(dir).with_context(|| dir.display().to_string())?;
    if !m.is_dir() || m.uid() != owner || m.mode() & 0o022 != 0 {
        bail!("{} is not a directory of root's that only root may write in: images of guests are not kept there", dir.display());
    }
    Ok(())
}

/// The images' directory, made when missing: root:wheel 0755 whatever root's umask is, in a parent just as safe.
fn images_dir(images: &Path, owner: u32) -> Result<()> {
    roots_alone(images.parent().context("the images' directory has a parent")?, owner)?;
    match std::fs::DirBuilder::new().mode(0o755).create(images) {
        Ok(()) => {
            std::os::unix::fs::chown(images, Some(owner), (owner == 0).then_some(0))?;
            std::fs::set_permissions(images, std::fs::Permissions::from_mode(0o755))?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e).with_context(|| images.display().to_string()),
    }
    roots_alone(images, owner)
}

// ------------------------------------------------------------------ list

/// The images in the directory: each complete one, and the names of those that are not.
fn images_in(images: &Path) -> (Vec<Image>, Vec<String>) {
    let (mut good, mut bad) = (vec![], vec![]);
    let mut names: Vec<String> = std::fs::read_dir(images).into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| valid_name(n).is_ok()).collect();
    names.sort();
    for n in names {
        match image(&images.join(&n), &n) {
            Some(i) => good.push(i),
            None => bad.push(n),
        }
    }
    (good, bad)
}

fn image(dir: &Path, name: &str) -> Option<Image> {
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("image.json")).ok()?).ok()?;
    let files = ["disk.img", "nvram.bin"].iter().all(|f| std::fs::symlink_metadata(dir.join(f)).is_ok_and(|m| m.is_file() && m.len() > 0));
    let i: Image = serde_json::from_value(v.clone()).ok()?;
    (files && v["contract"] == 1 && i.name == name).then_some(i)
}

fn list(rest: &[String], images: &Path) -> Result<i32> {
    let json = match rest {
        [] => false,
        [j] if j == "--json" => true,
        _ => bail!("{USAGE}"),
    };
    let (good, bad) = images_in(images);
    if json {
        println!("{}", serde_json::to_string(&good)?);
        return Ok(0);
    }
    if good.is_empty() && bad.is_empty() {
        println!("no images of macOS guests (sudo oarbank-node macos-guest build <name>)");
    }
    for i in good {
        println!("{}: macOS {}, Xcode {}{}, {:.0} GB, build {}", i.name, i.macos, i.xcode,
                 i.runtimes.iter().map(|r| format!(", {r}")).collect::<String>(), i.bytes as f64 / 1e9, i.build);
    }
    for n in bad {
        println!("{n}: not complete; build it again or remove it");
    }
    Ok(0)
}

// ------------------------------------------------------------------ remove

/// The exclusive lock on an image's facts: Ok(None) when it has none, an error while a guest runs from it.
fn lock(facts: &Path) -> Result<Option<std::fs::File>> {
    let f = match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(facts) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| facts.display().to_string()),
    };
    // for a second: a guest that has just ended may still be letting go
    for _ in 0..20 {
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(Some(f));
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    bail!("a guest runs from it")
}

fn remove(name: &str, images: &Path) -> Result<()> {
    let dir = images.join(name);
    match std::fs::symlink_metadata(&dir) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => bail!("{} is not a directory", dir.display()),
        Err(_) => bail!("there is no image {name}"),
    }
    let _held = lock(&dir.join("image.json")).with_context(|| format!("image {name} is not removed"))?;
    // out of sight in one step, so that nobody finds an image with half its files
    let old = images.join(format!(".old-{name}-{}", std::process::id()));
    std::fs::rename(&dir, &old)?;
    std::fs::remove_dir_all(&old).with_context(|| old.display().to_string())?;
    // what a build replaced while a guest still ran from it
    for e in std::fs::read_dir(images)?.flatten() {
        if e.file_name().to_string_lossy().starts_with(".old-") {
            if let Ok(_held) = lock(&e.path().join("retired.json")) {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn a_mac_that_cannot_have_guests_is_told_why() {
        let mac = |apple_silicon, macos, system_install, root| Mac { apple_silicon, macos, system_install, root }.refusal();
        assert_eq!(mac(true, 27, true, true), None);
        assert!(mac(false, 27, true, true).unwrap().contains("Apple silicon"));
        assert!(mac(true, 26, true, true).unwrap().contains("macOS 27"));
        assert!(mac(true, 28, false, true).unwrap().contains("system install"));
        assert!(mac(true, 28, true, false).unwrap().contains("sudo"));
        assert!(Mac::this().macos >= 11, "this Mac's version is read");
    }

    #[test]
    fn the_build_gets_checked_absolute_arguments() {
        let t = tempfile::tempdir().unwrap();
        let x = std::fs::canonicalize(t.path()).unwrap().join("Xcode 27.app");
        std::fs::create_dir_all(x.join("Contents/Developer/usr/bin")).unwrap();
        std::fs::write(x.join("Contents/Developer/usr/bin/xcodebuild"), b"").unwrap();
        let link = t.path().join("Xcode.app");
        std::os::unix::fs::symlink(&x, &link).unwrap();
        let (x, link) = (x.display().to_string(), link.display().to_string());
        let args = |v: &[&str]| build_args(&s(v), Path::new("/g"), || Ok(PathBuf::from(&x)));
        assert_eq!(args(&["xcode"]).unwrap(), s(&["build", "--name", "xcode", "--guests-dir", "/g", "--xcode", &x]));
        assert_eq!(args(&["a", "--runtime", "ios", "--xcode", &link, "--runtime", "watchos", "--ipsw", &link, "--disk-gb", "90"]).unwrap(),
                   s(&["build", "--name", "a", "--guests-dir", "/g", "--xcode", &x, "--runtime", "ios", "--runtime", "watchos",
                       "--ipsw", &x, "--disk-gb", "90"]));
        for bad in [&[][..], &["--xcode", "/x"], &["Bad"], &["../a"], &["a", "--runtime", "linux"], &["a", "--disk-gb", "5"], &["a", "--xcode"],
                    &["a", "--xcode", "/nonexistent"], &["a", "--xcode", "/usr"], &["a", "--force", "1"],
                    &["a", "--disk-gb", "90", "--disk-gb", "91"], &["a", "--ipsw", "/nonexistent"]] {
            assert!(args(bad).is_err(), "{bad:?}");
        }
        assert_eq!(PathBuf::from("/A/Xcode.app/Contents/Developer").strip_suffix_dirs("Contents/Developer"), Some("/A/Xcode.app".into()));
        assert_eq!(PathBuf::from("/Library/Developer/CommandLineTools").strip_suffix_dirs("Contents/Developer"), None);
    }

    #[test]
    fn images_are_kept_only_where_nobody_else_can_write() {
        let t = tempfile::tempdir().unwrap();
        let me = unsafe { libc::geteuid() };
        let (top, images) = (t.path().join("top"), t.path().join("top/guests"));
        let mode = |p: &Path, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        assert!(images_dir(&images, me).is_err(), "no parent, none is made up");
        std::fs::create_dir(&top).unwrap();
        mode(&top, 0o775);
        assert!(images_dir(&images, me).is_err() && !images.exists(), "a parent its group may write in");
        mode(&top, 0o755);
        images_dir(&images, me).unwrap();
        assert_eq!(std::fs::metadata(&images).unwrap().mode() & 0o7777, 0o755);
        images_dir(&images, me).unwrap();
        mode(&images, 0o757);
        assert!(images_dir(&images, me).is_err(), "open to others");
        mode(&images, 0o755);
        assert!(images_dir(&images, me + 1).is_err(), "another account's");
        std::fs::remove_dir(&images).unwrap();
        std::os::unix::fs::symlink(t.path(), &images).unwrap();
        assert!(images_dir(&images, me).is_err(), "a link");
    }

    fn make(images: &Path, dir: &str, name: &str) -> PathBuf {
        let d = images.join(dir);
        std::fs::create_dir_all(&d).unwrap();
        for f in ["disk.img", "nvram.bin"] {
            std::fs::write(d.join(f), b"x").unwrap();
        }
        std::fs::write(d.join("image.json"), serde_json::json!({"contract": 1, "name": name, "build": "b1", "macos": "27.3.1", "macos_build": "26D1",
            "xcode": "27.2", "runtimes": ["iOS 27.2"], "built_at": 5, "hardwareModel": "AA==", "machineIdentifier": "AA==", "bytes": 7}).to_string()).unwrap();
        d
    }

    #[test]
    fn only_complete_images_are_listed() {
        let t = tempfile::tempdir().unwrap();
        make(t.path(), "xcode", "xcode");
        make(t.path(), ".build-next", "next");
        make(t.path(), "renamed", "other");
        std::fs::remove_file(make(t.path(), "half", "half").join("nvram.bin")).unwrap();
        std::fs::create_dir(t.path().join("empty")).unwrap();
        let (good, bad) = images_in(t.path());
        assert_eq!(good, [Image { name: "xcode".into(), build: "b1".into(), macos: "27.3.1".into(), xcode: "27.2".into(),
                                  runtimes: s(&["iOS 27.2"]), built_at: 5, bytes: 7 }]);
        assert_eq!(bad, s(&["empty", "half", "renamed"]));
        assert_eq!(images_in(&t.path().join("none")), (vec![], vec![]));
    }

    #[test]
    fn an_image_is_removed_whole_and_never_under_a_running_guest() {
        let t = tempfile::tempdir().unwrap();
        let d = make(t.path(), "xcode", "xcode");
        let guest = std::fs::File::open(d.join("image.json")).unwrap();
        assert_eq!(unsafe { libc::flock(guest.as_raw_fd(), libc::LOCK_SH) }, 0);
        assert!(format!("{:#}", remove("xcode", t.path()).unwrap_err()).contains("a guest runs from it"));
        assert!(d.join("disk.img").exists());
        // replaced images go with the next removal, except one still in use
        for (dir, held) in [(".old-a-1", false), (".old-b-2", true)] {
            let o = make(t.path(), dir, "a");
            std::fs::rename(o.join("image.json"), o.join("retired.json")).unwrap();
            if held {
                std::mem::forget(std::fs::File::open(o.join("retired.json")).inspect(|f| {
                    assert_eq!(unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_SH) }, 0);
                }));
            }
        }
        drop(guest);
        remove("xcode", t.path()).unwrap();
        let left: Vec<_> = std::fs::read_dir(t.path()).unwrap().flatten().map(|e| e.file_name().into_string().unwrap()).collect();
        assert_eq!(left, [".old-b-2"]);
        assert!(remove("xcode", t.path()).unwrap_err().to_string().contains("no image"));
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("keep"), b"x").unwrap();
        std::os::unix::fs::symlink(outside.path(), t.path().join("link")).unwrap();
        assert!(remove("link", t.path()).is_err() && outside.path().join("keep").exists());
    }
}
