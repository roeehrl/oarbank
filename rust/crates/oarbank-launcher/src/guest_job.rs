//! An image build as a job of launchd's system domain (docs/design/macos-guests.md, D76; macos_guest.rs). A virtual
//! machine makes an identity key when it starts, which takes a keychain that works; root in a terminal's or ssh's
//! login session has none (`errSecInteractionNotAllowed`), a job of the system domain gets past it. So the
//! administrator's command bootstraps a job for this one build, shows what it prints as it comes, ends it when the
//! person or the terminal goes, answers with its exit status and always boots it out.
//!
//! **The build program has to be the job's own process.** macOS refuses the key with the same error to a child of the
//! job's process, whatever that is (tried on macOS 27.0.1 with this launcher and with /bin/sh; exec'd, both work). So
//! the launcher becomes the program instead of starting it, and nobody is left to wait for it.
//!
//! All of it is in `<images>/.job`, root's alone and gone afterwards: `job.plist` (never in /Library/LaunchDaemons,
//! where a restart would start it again), `log`, `status` (the exit status, which the program writes last, where
//! `STATUS` in its environment says: launchctl's own report of one is "NOT API", launchctl(1)) and `running`, which the
//! job holds locked while it lives, and marks once it does. What launchd starts is this launcher (`macos-guest build-job`), which takes the
//! lock and becomes the program.

use anyhow::{bail, Context, Result};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

pub const LABEL: &str = "dev.codonic.oarbank.agent.guest-build";
/// Where the program writes its exit status (deploy/macos/guest/Main.swift, `leave`).
const STATUS: &str = "OARBANK_BUILD_STATUS";
/// How long the build may take to stop its guest and delete what it made; launchd kills it after that.
const EXIT_S: u64 = 120;
/// How long launchd may take to start the job.
const START: Duration = Duration::from_secs(30);

/// What launchd does for a build; the tests' stand-in runs the job in a thread.
pub trait Launchd {
    fn bootstrap(&self, plist: &Path) -> Result<()>;
    /// Ask for the job's end (SIGTERM, then a kill after its exit time) without waiting for it.
    fn bootout(&self);
    fn loaded(&self) -> bool;
}

pub struct System;

impl System {
    fn launchctl(args: &[&str]) -> Command {
        let mut c = Command::new("/bin/launchctl");
        // a group of its own: a Ctrl-C at the terminal must not end the very command that ends the job
        c.args(args).stdin(Stdio::null()).process_group(0);
        c
    }
}

impl Launchd for System {
    fn bootstrap(&self, plist: &Path) -> Result<()> {
        let mut last = String::new();
        for _ in 0..5 {
            let o = System::launchctl(&["bootstrap", "system", &plist.display().to_string()]).output().context("launchctl")?;
            if o.status.success() {
                return Ok(());
            }
            last = String::from_utf8_lossy(&o.stderr).trim().to_string();
            std::thread::sleep(Duration::from_secs(1));             // an old job still going away (error 5)
        }
        bail!("launchctl bootstrap: {last}")
    }

    fn bootout(&self) {
        if let Ok(mut c) = System::launchctl(&["bootout", &format!("system/{LABEL}")]).stdout(Stdio::null()).stderr(Stdio::null()).spawn() {
            std::thread::spawn(move || c.wait());                    // it waits for the job's end
        }
    }

    fn loaded(&self) -> bool {
        System::launchctl(&["print", &format!("system/{LABEL}")]).output().is_ok_and(|o| o.status.success())
    }
}

fn plist(argv: &[String], log: &Path) -> String {
    let xml = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let args: String = argv.iter().map(|a| format!("        <string>{}</string>\n", xml(a))).collect();
    let log = xml(&log.display().to_string());
    // Interactive: an hour's work a person waits for, not to be throttled as a background job
    format!(r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LABEL}</string>
    <key>ProgramArguments</key>
    <array>
{args}    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>ExitTimeOut</key>
    <integer>{EXIT_S}</integer>
    <key>Umask</key>
    <integer>63</integer>
    <key>StandardOutPath</key>
    <string>{log}</string>
    <key>StandardErrorPath</key>
    <string>{log}</string>
    <key>ProcessType</key>
    <string>Interactive</string>
    <key>AssociatedBundleIdentifiers</key>
    <array>
        <string>dev.codonic.oarbank.node</string>
    </array>
</dict>
</plist>
"#)
}

fn lock_file(path: &Path) -> Result<std::fs::File> {
    std::fs::OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(path)
        .with_context(|| path.display().to_string())
}

/// `path` (made when missing) locked: None when another process holds it.
fn try_lock(path: &Path) -> Result<Option<std::fs::File>> {
    let f = lock_file(path)?;
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(Some(f));
    }
    let e = std::io::Error::last_os_error();
    if e.raw_os_error() == Some(libc::EWOULDBLOCK) { Ok(None) } else { Err(e).with_context(|| path.display().to_string()) }
}

/// `try_lock` for a second: a program that is just being started holds a copy of every descriptor of its parent until
/// it runs, and with it a lock the parent let go of.
fn lock_soon(path: &Path) -> Result<Option<std::fs::File>> {
    for _ in 0..20 {
        if let Some(f) = try_lock(path)? {
            return Ok(Some(f));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    try_lock(path)
}

// ------------------------------------------------------------------ the administrator's side

/// Run `program` (its whole argv) as the job, through `launcher`, and answer its exit status. `ended` says why to stop
/// early: the signal this process got, or SIGHUP once nobody reads its output. `show` gets the output.
pub fn run(images: &Path, launcher: &Path, program: &[String], os: &dyn Launchd, ended: &dyn Fn() -> Option<i32>,
           show: &mut dyn FnMut(&[u8])) -> Result<i32> {
    // held to the end: one build at a time. A crash of this process frees it, and leaves its job behind
    let Some(_turn) = lock_soon(&images.join(".job.lock"))? else { bail!("another image is being built") };
    let dir = images.join(".job");
    let _gone = Cleanup { os, dir: &dir };
    if os.loaded() {
        show(b"ending a build whose command is gone\n");
        end(os);
        if os.loaded() {
            bail!("a build whose command is gone does not end: sudo launchctl bootout system/{LABEL}");
        }
    }
    remove(&dir)?;
    std::fs::DirBuilder::new().mode(0o700).create(&dir).with_context(|| dir.display().to_string())?;
    let log = dir.join("log");
    let mut out = std::fs::OpenOptions::new().create_new(true).read(true).append(true).mode(0o600).open(&log)?;
    let mut argv = vec![launcher.display().to_string(), "macos-guest".into(), "build-job".into(), dir.display().to_string()];
    argv.extend(program.iter().cloned());
    let file = dir.join("job.plist");
    std::fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(&file)?.write_all(plist(&argv, &log).as_bytes())?;
    if let Some(sig) = ended() {
        return Ok(128 + sig);
    }
    os.bootstrap(&file)?;

    let (began, mut alive, mut stopped) = (Instant::now(), false, None);
    let mut buf = vec![0u8; 65536];
    let mut drain = |show: &mut dyn FnMut(&[u8])| {
        while let Ok(n @ 1..) = out.read(&mut buf) {
            show(&buf[..n]);
        }
    };
    loop {
        // in this order nothing is missed: the job's mark, which it makes under its lock; the status; the lock; the
        // output's last part
        alive |= std::fs::metadata(dir.join("running")).is_ok_and(|m| m.len() > 0);
        let over = dir.join("status").exists();
        let free = !over && alive && try_lock(&dir.join("running"))?.is_some();
        drain(show);
        if over {
            let s = std::fs::read_to_string(dir.join("status"))?;
            let code: i32 = s.trim().parse().with_context(|| format!("the build's status {s:?}"))?;
            return Ok(stopped.map_or(code, |sig| 128 + sig));
        }
        if (alive && free && !dir.join("status").exists()) || (!alive && began.elapsed() > START) {
            if let Some(sig) = stopped {
                return Ok(128 + sig);
            }
            bail!("{}", if alive { "the build was killed" } else { "launchd did not start the build" });
        }
        if stopped.is_none() {
            stopped = ended();
            if stopped.is_some() {
                os.bootout();                                        // and on until it has cleaned up
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Boot the job out and wait until it is gone.
fn end(os: &dyn Launchd) {
    let until = Instant::now() + Duration::from_secs(EXIT_S + 15);
    let mut ask = Instant::now();
    while os.loaded() && Instant::now() < until {
        if Instant::now() >= ask {
            os.bootout();
            ask = Instant::now() + Duration::from_secs(20);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn remove(dir: &Path) -> Result<()> {
    match std::fs::remove_dir_all(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e).with_context(|| dir.display().to_string()),
        _ => Ok(()),
    }
}

/// Whatever way `run` ends, the job is out of launchd and its directory gone.
struct Cleanup<'a> {
    os: &'a dyn Launchd,
    dir: &'a Path,
}

impl Drop for Cleanup<'_> {
    fn drop(&mut self) {
        end(self.os);
        let _ = remove(self.dir);
    }
}

// ------------------------------------------------------------------ signals

static SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn note(sig: libc::c_int) {
    SIGNAL.store(sig, Ordering::SeqCst);
}

/// Note SIGINT, SIGTERM and SIGHUP from now on instead of dying of them.
pub fn watch_signals() {
    for s in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        unsafe { libc::signal(s, note as *const () as libc::sighandler_t) };
    }
}

pub fn signalled() -> Option<i32> {
    Some(SIGNAL.load(Ordering::SeqCst)).filter(|s| *s != 0)
}

/// Whether nobody can read `fd` any more: a terminal that hung up, a pipe whose reader ended (ssh without a terminal
/// sends no signal when it is cut).
pub fn hung_up(fd: i32) -> bool {
    // asked for writability: with nothing asked for, macOS reports no hang-up either
    let mut p = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
    unsafe { libc::poll(&mut p, 1, 0) > 0 && p.revents & (libc::POLLHUP | libc::POLLERR) != 0 }
}

// ------------------------------------------------------------------ the job's side

/// `macos-guest build-job <dir> <program> <args>...`, what launchd runs: it becomes the program, which gets a bootout's
/// SIGTERM itself.
pub fn job_main(rest: &[String]) -> Result<i32> {
    let [dir, program @ ..] = rest else { bail!("build-job is launchd's") };
    if program.is_empty() || unsafe { libc::geteuid() } != 0 {
        bail!("build-job is launchd's");
    }
    let (_running, mut c) = job(&PathBuf::from(dir), program)?;
    let e = c.exec();
    eprintln!("{}: {e}", program[0]);
    write_status(&PathBuf::from(dir), 127)?;
    Ok(127)
}

/// The program as the job's process, and the lock it holds until it ends.
fn job(dir: &Path, program: &[String]) -> Result<(std::fs::File, Command)> {
    // waited for: the command's look at this lock holds it for a moment
    let running = lock_file(&dir.join("running"))?;
    if unsafe { libc::flock(running.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error()).context("running");
    }
    (&running).write_all(b"1")?;                                     // it was started, however soon it ends
    let mut c = Command::new(&program[0]);
    c.args(&program[1..]).env(STATUS, dir.join("status")).stdin(Stdio::null());
    let fd = running.as_raw_fd();
    unsafe {
        c.pre_exec(move || if libc::fcntl(fd, libc::F_SETFD, 0) == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) });
    }
    Ok((running, c))
}

fn write_status(dir: &Path, code: i32) -> Result<()> {
    let tmp = dir.join("status.tmp");
    std::fs::write(&tmp, code.to_string())?;
    Ok(std::fs::rename(tmp, dir.join("status"))?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};

    /// launchd with this one job, run in a thread from what the plist says.
    #[derive(Default)]
    struct Fake {
        job: Mutex<Option<std::thread::JoinHandle<()>>>,
        term: Arc<AtomicBool>,
        starts: AtomicI32,
        dead: bool,
    }

    impl Launchd for Fake {
        fn bootstrap(&self, plist: &Path) -> Result<()> {
            assert!(!self.loaded(), "one job of a label");
            self.starts.fetch_add(1, Ordering::SeqCst);
            let o = Command::new("/usr/bin/plutil").args(["-extract", "ProgramArguments", "json", "-o", "-"]).arg(plist).output()?;
            let argv: Vec<String> = serde_json::from_slice(&o.stdout)?;
            assert_eq!(argv[..3], ["/launcher", "macos-guest", "build-job"]);
            self.term.store(false, Ordering::SeqCst);
            let (term, dead) = (self.term.clone(), self.dead);
            *self.job.lock().unwrap() = Some(std::thread::spawn(move || {
                let dir = PathBuf::from(&argv[3]);
                if dead {
                    let mut running = try_lock(&dir.join("running")).unwrap().unwrap();
                    running.write_all(b"1").unwrap();
                    std::thread::sleep(Duration::from_millis(400));
                } else {
                    let log = std::fs::OpenOptions::new().append(true).open(dir.join("log")).unwrap();
                    let (running, mut c) = job(&dir, &argv[4..]).unwrap();
                    let mut child = c.stdout(log.try_clone().unwrap()).stderr(log).spawn().unwrap();
                    drop(running);                                  // the program's alone, as after an exec
                    let mut told = false;
                    while child.try_wait().unwrap().is_none() {
                        if term.load(Ordering::SeqCst) && !told {
                            told = true;
                            unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
                // as launchd does, loaded until it is booted out
                while !term.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }));
            Ok(())
        }
        fn bootout(&self) {
            self.term.store(true, Ordering::SeqCst);
        }
        fn loaded(&self) -> bool {
            self.job.lock().unwrap().as_ref().is_some_and(|j| !j.is_finished())
        }
    }

    /// A program that keeps its side: its exit status, written last.
    fn sh(script: &str) -> Vec<String> {
        let script = format!("trap 'echo $? > \"$OARBANK_BUILD_STATUS.tmp\"; mv \"$OARBANK_BUILD_STATUS.tmp\" \"$OARBANK_BUILD_STATUS\"' EXIT; {script}");
        ["/bin/sh", "-c", &script, "sh", "a & <b>"].map(String::from).to_vec()
    }

    fn go(t: &Path, os: &Fake, script: &str, ended: &dyn Fn(&str) -> Option<i32>) -> (Result<i32>, String) {
        let seen = std::cell::RefCell::new(String::new());
        let r = run(t, Path::new("/launcher"), &sh(script), os, &|| ended(&seen.borrow()),
                    &mut |b| seen.borrow_mut().push_str(&String::from_utf8_lossy(b)));
        assert!(!os.loaded(), "the job is always booted out");
        assert!(!t.join(".job").exists(), "nothing of it stays");
        (r, seen.into_inner())
    }

    #[test]
    fn a_build_runs_as_a_job_with_its_output_and_its_status() {
        let t = tempfile::tempdir().unwrap();
        let os = Fake::default();
        let (r, out) = go(t.path(), &os, "echo \"$1\"; echo err >&2; exit 7", &|_| None);
        assert_eq!((r.unwrap(), out.as_str()), (7, "a & <b>\nerr\n"));
        assert_eq!(go(t.path(), &os, "true", &|_| None).0.unwrap(), 0);
        let killed = go(t.path(), &os, "kill -9 $$", &|_| None).0.unwrap_err().to_string();
        assert!(killed.contains("killed"), "it could not say how it ended: {killed}");
        // the output comes while it runs: this one waits for its reader
        let flag = t.path().join("flag");
        let (r, _) = go(t.path(), &os, &format!("echo first; until [ -e '{}' ]; do sleep 0.05; done", flag.display()), &|seen| {
            if seen.contains("first") {
                std::fs::write(&flag, b"").unwrap();
            }
            None
        });
        assert_eq!(r.unwrap(), 0);
    }

    #[test]
    fn the_program_takes_the_jobs_process_and_its_lock() {
        let t = tempfile::tempdir().unwrap();
        // as launchd starts it, but for the check that it is root: a process that becomes the program
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            let Ok((_running, mut c)) = job(t.path(), &sh("echo $$ > \"$OARBANK_BUILD_STATUS.pid\"; sleep 0.5")) else { unsafe { libc::_exit(99) } };
            c.exec();
            unsafe { libc::_exit(98) };
        }
        let mine = t.path().join("status.pid");
        while std::fs::read_to_string(&mine).map_or(true, |s| s.is_empty()) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(std::fs::read_to_string(&mine).unwrap().trim(), pid.to_string(), "not a child of the job's process");
        assert!(try_lock(&t.path().join("running")).unwrap().is_none(), "held by the program");
        let mut st = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut st, 0) }, pid);
        assert_eq!((st, std::fs::read_to_string(t.path().join("status")).unwrap().trim()), (0, "0"));
        assert!(lock_soon(&t.path().join("running")).unwrap().is_some(), "and gone with it");
    }

    #[test]
    fn an_interrupted_build_cleans_up_before_the_command_returns() {
        let t = tempfile::tempdir().unwrap();
        let made = t.path().join(".build-x");
        let script = format!("mkdir '{0}'; trap \"sleep 0.3; rmdir '{0}'; echo cleaned; exit 143\" TERM; echo up; while :; do sleep 0.05; done", made.display());
        let (r, out) = go(t.path(), &Fake::default(), &script, &|seen| seen.contains("up").then_some(libc::SIGINT));
        assert_eq!(r.unwrap(), 130, "as the shell reports an interrupt");
        assert!(out.contains("cleaned") && !made.exists(), "{out}");
        // before the job exists: none is started
        let os = Fake::default();
        assert_eq!(go(t.path(), &os, "true", &|_| Some(libc::SIGHUP)).0.unwrap(), 129);
        assert_eq!(os.starts.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn one_build_at_a_time_and_a_stale_job_is_ended() {
        let t = tempfile::tempdir().unwrap();
        let turn = try_lock(&t.path().join(".job.lock")).unwrap().unwrap();
        let os = Fake::default();
        let r = run(t.path(), Path::new("/launcher"), &sh("true"), &os, &|| None, &mut |_| ());
        assert!(r.unwrap_err().to_string().contains("being built") && os.starts.load(Ordering::SeqCst) == 0);
        drop(turn);
        // what a killed command leaves: its directory, and its job still running
        std::fs::create_dir(t.path().join(".job")).unwrap();
        std::fs::write(t.path().join(".job/status"), b"0").unwrap();
        let term = os.term.clone();
        *os.job.lock().unwrap() = Some(std::thread::spawn(move || {
            while !term.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
        }));
        let (r, out) = go(t.path(), &os, "exit 3", &|_| None);
        assert_eq!(r.unwrap(), 3, "its own status, not the old one");
        assert!(out.contains("command is gone"));
        // a job killed without a word is an error, not a wait
        let dead = Fake { dead: true, ..Default::default() };
        assert!(go(t.path(), &dead, "true", &|_| None).0.unwrap_err().to_string().contains("killed"));
    }

    #[test]
    fn a_reader_that_ended_is_noticed() {
        // another test's child may hold the other end until it runs
        let soon = |fd| (0..200).any(|_| {
            std::thread::sleep(Duration::from_millis(10));
            hung_up(fd)
        });
        let mut p = [0; 2];
        assert_eq!(unsafe { libc::pipe(p.as_mut_ptr()) }, 0);
        assert!(!hung_up(p[1]));
        unsafe { libc::close(p[0]) };
        assert!(soon(p[1]));
        unsafe { libc::close(p[1]) };
        let (mut m, mut t) = (0, 0);
        assert_eq!(unsafe { libc::openpty(&mut m, &mut t, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) }, 0);
        assert!(!hung_up(t));
        unsafe { libc::close(m) };
        assert!(soon(t), "a terminal");
        unsafe { libc::close(t) };
        let null = std::fs::File::create("/dev/null").unwrap();
        assert!(!hung_up(null.as_raw_fd()), "no reader was there to lose");
    }

    #[test]
    fn the_job_is_a_valid_one_shot() {
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("j.plist");
        std::fs::write(&f, plist(&sh("x < y"), Path::new("/g/.job/log"))).unwrap();
        assert!(Command::new("/usr/bin/plutil").arg("-lint").arg("-s").arg(&f).status().unwrap().success());
        let text = std::fs::read_to_string(&f).unwrap();
        assert!(!text.contains("KeepAlive") && !text.contains("StartInterval") && text.contains("RunAtLoad"));
    }
}
