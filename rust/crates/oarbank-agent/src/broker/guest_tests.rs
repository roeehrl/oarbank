//! `host_session.run` with `guest` through a real broker and a real lease (docs/design/macos-guests.md, "Broker"),
//! against a helper that really starts the commands and a fake guest program: a script that records its command line
//! and environment and does what the command's first word says.
use super::*;
use base64::Engine;
use std::io::{BufRead, Read, Write};
use std::os::unix::process::CommandExt;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

const PROGRAM: &str = r##"#!/bin/sh
me=$(dirname "$0")
printf '%s\n' "$@" > "$me/args"
/usr/bin/env > "$me/environment"
while [ "$1" != "--" ]; do
  case "$1" in --env-file) env=$2; shift;; --out) out=$2; shift;; --out-report) report=$2; shift;; --work) work=$2; shift;; esac
  shift
done
shift
cat "$env" > "$me/env.json"
ls -l "$env" | cut -c1-10 > "$me/env.mode"
[ -e "$report" ] && exit 99
ended() { if [ -n "$2" ]; then echo "$2"; else echo "{\"exit_code\": $1, \"timed_out\": false}"; fi > "$report"; exit "$1"; }
case "$1" in
  echo) cat; echo "warn" >&2; ended 3;;
  unavailable) echo "noise" >&2; echo "oarbank-macos-guest: the guest did not start" >&2; exit 125;;
  own125) echo "oarbank-macos-guest: the guest did not start" >&2; ended 125;;
  die) echo half > "$out/half"; echo "partly"; kill -9 $$;;
  sleep) exec /bin/sleep 30;;
  usage) echo "unknown argument" >&2; exit 2;;
  late) ended 124 '{"timed_out": true, "exit_code": null, "signal": null, "out": [], "out_refused": []}';;
  killed) ended 137 '{"timed_out": false, "exit_code": null, "signal": 9, "out": [], "out_refused": []}';;
  files) mkdir -p "$out/a/b"; echo "$2" > "$out/a/b/with space.txt"; echo top > "$out/top"; ended 0;;
  attack)
    echo ok > "$out/ok"
    ln -s /etc/passwd "$out/link"
    ln -s "$me" "$out/dirlink"
    mkfifo "$out/fifo"
    ln "$me/args" "$out/hard"
    printf x > "$out/$(printf 'new\nline')"
    ended 0 '{"out": ["/etc/passwd", "../../args"], "out_refused": ["/etc/passwd", "../../args"]}';;
  linkedout) rm -rf "$out"; ln -s "$me/secret" "$out"; ended 0;;
  fiforeport) mkfifo "$report"; exit 0;;
esac
"##;

/// The root helper as far as a lease needs it: one connection, commands started for real in groups of their own.
fn helper(dir: &Path) -> PathBuf {
    let sock = dir.join("h.sock");
    let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let limit = dir.join("limit");
    std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let w = Arc::new(std::sync::Mutex::new(s.try_clone().unwrap()));
        let send = move |v: Value| {
            let _ = w.lock().unwrap().write_all(format!("{v}\n").as_bytes());
        };
        for line in std::io::BufReader::new(s).lines() {
            let Ok(line) = line else { break };
            let v: Value = serde_json::from_str(&line).unwrap();
            match v["op"].as_str().unwrap() {
                "acquire" => send(json!({"ok": true, "re": "acquire", "slot": "obhs-ci-1", "uid": 0, "home": "/Users/x"})),
                "run" => {
                    let argv: Vec<&str> = v["argv"].as_array().unwrap().iter().map(|a| a.as_str().unwrap()).collect();
                    let env = v["env"].as_object().unwrap().iter().map(|(k, x)| (k.clone(), x.as_str().unwrap().to_string()));
                    let mut c = std::process::Command::new(argv[0]).args(&argv[1..]).env_clear().envs(env).process_group(0)
                        .current_dir(v["cwd"].as_str().unwrap()).stdin(std::process::Stdio::piped())
                        .stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap();
                    send(json!({"event": "started", "pid": c.id()}));
                    let _ = c.stdin.take().unwrap().write_all(&B64.decode(v["stdin_b64"].as_str().unwrap_or("")).unwrap());
                    // a guest command's time is the program's to keep; the helper's comes later, and here at once after it
                    std::fs::write(&limit, v["timeout_s"].to_string()).unwrap();
                    let late = if argv[0].ends_with("oarbank-macos-guest") { crate::guests::BACKSTOP_S } else { 0.0 };
                    let until = Instant::now() + Duration::from_secs_f64((v["timeout_s"].as_f64().unwrap() - late).max(0.3));
                    let (st, timed_out) = loop {
                        if let Some(st) = c.try_wait().unwrap() {
                            break (st, false);
                        }
                        if Instant::now() > until {
                            unsafe { libc::kill(-(c.id() as i32), libc::SIGKILL) };
                            break (c.wait().unwrap(), true);
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    };
                    let (mut o, mut e) = (vec![], vec![]);
                    c.stdout.take().unwrap().read_to_end(&mut o).unwrap();
                    c.stderr.take().unwrap().read_to_end(&mut e).unwrap();
                    for (fd, b) in [(1, o), (2, e)] {
                        if !b.is_empty() {
                            send(json!({"event": "out", "fd": fd, "b64": B64.encode(b)}));
                        }
                    }
                    use std::os::unix::process::ExitStatusExt;
                    send(json!({"event": "exit", "exit_code": st.code(), "signal": if timed_out { None } else { st.signal() }, "timed_out": timed_out}));
                }
                "release" => break,
                _ => {}
            }
        }
    });
    sock
}

fn write(p: &Path, text: &str, mode: u32) {
    std::fs::write(p, text).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn image(node: &Path, name: &str, build: &str) {
    let d = node.join("guests").join(name);
    std::fs::create_dir_all(&d).unwrap();
    for p in [node.join("guests"), d.clone()] {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    write(&d.join("disk.img"), "disk", 0o644);
    write(&d.join("nvram.bin"), "nvram", 0o644);
    write(&d.join("image.json"), &json!({"contract": 1, "name": name, "build": build, "macos": "27.3.1", "macos_build": "26D1",
        "xcode": "27.2", "runtimes": ["iOS 27.2"], "built_at": 1700000000, "hardwareModel": "x", "machineIdentifier": "y", "bytes": 5}).to_string(), 0o644);
}

struct World {
    t: tempfile::TempDir,
    lease: Arc<crate::hostsession::Lease>,
    open: Arc<AtomicBool>,
    b: Broker,
}

impl World {
    async fn new(network: &str, change: impl FnOnce(&mut GuestGrant, &mut f64, &mut f64)) -> World {
        let t = tempfile::Builder::new().prefix("obg-").tempdir().unwrap();
        let (work, data, node) = (t.path().join("work"), t.path().join("data"), t.path().join("node"));
        for d in [work.join("src/deep"), work.join(".grants"), data.clone(), node.clone()] {
            std::fs::create_dir_all(d).unwrap();
        }
        image(&node, "xcode", "b1");
        image(&node, "plain", "b9");
        write(&node.join("oarbank-macos-guest"), PROGRAM, 0o755);
        let mut guests = GuestGrant { images: vec!["xcode".into(), "plain".into(), "gone".into()], only: false, held: true,
                                      proxy_port: Some(4321), deadline: None, node: crate::guests::Node::at(&node) };
        let (mut cpus, mut mem_gb) = (4.0, 10.0);
        change(&mut guests, &mut cpus, &mut mem_gb);
        let want = crate::hostsession::Want { pool: "ci", module: "ci", attempt: 9, network, proxy_port: Some(4321), work: &work, data: &data };
        let lease = crate::hostsession::Lease::acquire_at(&helper(t.path()), want).await.unwrap();
        let open = Arc::new(AtomicBool::new(true));
        let grant = BrokerGrant { attempt_id: 9, module: "ci".into(), approved_images: vec![], sets: vec![], job_images: vec![],
                                  gpu: false, workdir: work, module_data: data, network_granted: false, open_network: open.clone(), cpus, mem_gb,
                                  host_session: HostSession::Leased { lease: lease.clone(), pool: "ci".into(), network: network.into(),
                                                                      accounts: 1, guests } };
        let b = Broker::start(t.path().join("b.sock"), grant, Arc::new(NoRuntime), Arc::new(Verifier::new(t.path().join("s.json")).unwrap()))
            .await.unwrap();
        World { t, lease, open, b }
    }

    async fn lines(&self, mut req: Value) -> Vec<Value> {
        if req.get("op").is_none() {
            req["op"] = json!("host_session.run");
        }
        let mut c = tokio::net::UnixStream::connect(self.b.endpoint().strip_prefix("unix:").unwrap()).await.unwrap();
        c.write_all(format!("{req}\n").as_bytes()).await.unwrap();
        let mut buf = String::new();
        c.read_to_string(&mut buf).await.unwrap();
        // nothing of a command's own files outlives it
        assert!(!std::fs::read_dir(self.work()).unwrap().flatten().any(|e| e.file_name().to_string_lossy().starts_with(".guest-")));
        buf.lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    }

    async fn ask(&self, req: Value) -> Value {
        self.lines(req).await.pop().unwrap()
    }

    async fn code(&self, req: Value) -> String {
        let v = self.ask(req).await;
        assert!(v["ok"] == false && !v["detail"].as_str().unwrap().is_empty(), "{v}");
        v["error"].as_str().unwrap().to_string()
    }

    fn work(&self) -> PathBuf {
        std::fs::canonicalize(self.t.path().join("work")).unwrap()
    }

    /// The `timeout_s` the helper was last given.
    fn limit(&self) -> f64 {
        std::fs::read_to_string(self.t.path().join("limit")).unwrap().parse().unwrap()
    }

    fn node(&self, name: &str) -> String {
        std::fs::read_to_string(self.t.path().join("node").join(name)).unwrap_or_default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guest_command_runs_through_the_program_and_answers_like_a_host_one() {
    let w = World::new("allowlist", |_, _, _| {}).await;
    let lines = w.lines(json!({"argv": ["echo", "--out", "a b"], "guest": "xcode", "stdin": "fed\n", "stream": true, "cwd": "src/deep",
                               "env": {"TOKEN": "s3cret-value", "HOME": "/x"}})).await;
    assert_eq!(lines[0]["event"], "started");
    assert!(lines.iter().any(|l| l["event"] == "output" && l["stream"] == "stderr" && l["text"] == "warn\n"), "{lines:?}");
    let v = lines.last().unwrap();
    assert_eq!((v["ok"].as_bool(), v["exit_code"].as_i64(), v["timed_out"].as_bool()), (Some(true), Some(3), Some(false)), "{v}");
    assert_eq!((v["stdout_tail"].as_str(), v["stdout_path"].as_str()), (Some("fed\n"), Some("broker/hs-1.stdout")));
    assert_eq!(v["guest"], json!({"image": "xcode", "build": "b1", "macos": "27.3.1", "xcode": "27.2"}));
    assert_eq!((v["out"].clone(), v["out_refused"].clone()), (json!([]), json!([])));
    // the command line: the stage's memory without 2 GB, its cores, the attempt's proxy; the command last, untouched
    let args: Vec<String> = w.node("args").lines().map(str::to_string).collect();
    let after = |f: &str| args.iter().position(|a| a == f).map(|i| args[i + 1].clone());
    assert_eq!(args[0], "exec");
    assert_eq!(after("--image-dir"), Some(w.t.path().join("node/guests/xcode").display().to_string()));
    assert_eq!([after("--memory-gb"), after("--cpus"), after("--network"), after("--proxy-port"), after("--cwd")].map(Option::unwrap),
               ["8", "4", "allowlist", "4321", "src/deep"]);
    assert_eq!(after("--work"), Some(w.work().display().to_string()));
    assert!(["--env-file", "--out", "--out-report"].iter().all(|f| Path::new(&after(f).unwrap()).starts_with(w.work())
                                                                && !after(f).unwrap().contains(".grants")));
    assert_eq!(args[args.iter().position(|a| a == "--").unwrap() + 1..], ["echo", "--out", "a b"]);
    // the environment: in a file for its owner (and the slot's ACL entry) only, never in the program's own
    assert!(!w.node("args").contains("s3cret") && !w.node("environment").contains("s3cret"));
    assert_eq!(serde_json::from_str::<Value>(&w.node("env.json")).unwrap(), json!({"TOKEN": "s3cret-value"}));
    assert_eq!(w.node("env.mode").trim(), "-rw-------");
    // without cwd none is named: the command starts in $OARBANK_SCRATCH
    w.ask(json!({"argv": ["echo"], "guest": "xcode"})).await;
    assert!(!w.node("args").contains("--cwd"));
    // a command on the host still runs beside it, and answers without the guest's fields
    let v = w.ask(json!({"argv": ["/bin/echo", "host"]})).await;
    assert!(v["stdout_tail"] == "host\n" && v.get("guest").is_none() && v.get("out").is_none(), "{v}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_a_guest_may_not_do_is_refused_with_its_code() {
    let w = World::new("none", |_, _, _| {}).await;
    assert_eq!(w.code(json!({"argv": ["echo"], "guest": "other"})).await, "guest_not_granted");
    assert_eq!(w.code(json!({"argv": ["echo"], "guest": "../node"})).await, "guest_not_granted");
    assert_eq!(w.code(json!({"argv": ["echo"], "guest": 7})).await, "bad_request");
    assert_eq!(w.code(json!({"argv": ["echo"], "guest": "gone"})).await, "guest_image_missing");
    assert_eq!(w.code(json!({"argv": ["echo"], "guest": "xcode", "share": ["data:cache"]})).await, "bad_share");
    assert_eq!(w.code(json!({"argv": ["echo"], "guest": "xcode", "share": "data:cache"})).await, "bad_share");
    assert!(!w.t.path().join("data/cache").exists(), "a refused share makes nothing");
    assert_eq!(w.code(json!({"argv": ["echo"], "guest": "xcode", "cwd": "../x"})).await, "bad_cwd");
    assert_eq!(w.code(json!({"argv": ["echo"], "guest": "xcode", "cwd": ".grants"})).await, "bad_cwd");
    assert!(w.node("args").is_empty(), "nothing reached the program");
    let st = w.ask(json!({"op": "status"})).await;
    assert_eq!(st["host_session"]["guest_only"], false);
    assert_eq!(st["host_session"]["guests"].as_array().unwrap().iter().map(|g| g["image"].as_str().unwrap()).collect::<Vec<_>>(), ["xcode", "plain"]);
    // no network but `allowlist` names the proxy
    w.ask(json!({"argv": ["echo"], "guest": "xcode"})).await;
    assert!(w.node("args").contains("--network\nnone\n") && !w.node("args").contains("--proxy-port"));
    // one guest per attempt: another image is refused, never run in the first one's guest
    assert_eq!(w.code(json!({"argv": ["echo"], "guest": "plain"})).await, "guest_unavailable");
    // the guest that runs keeps its image's identity while an administrator rebuilds or removes the image
    std::fs::remove_dir_all(w.t.path().join("node/guests/xcode")).unwrap();
    assert_eq!(w.ask(json!({"argv": ["echo"], "guest": "xcode"})).await["guest"]["build"], "b1");

    let w = World::new("none", |g, _, _| g.held = false).await;
    assert_eq!(w.code(json!({"argv": ["echo"], "guest": "xcode"})).await, "guest_not_granted", "the stage holds no macos_guest");
    assert_eq!(w.ask(json!({"op": "status"})).await["host_session"]["guests"], json!([]));

    // guest_only: a command on the host is refused, one in a guest runs
    let w = World::new("none", |g, _, _| g.only = true).await;
    assert_eq!(w.code(json!({"argv": ["/usr/bin/true"]})).await, "guest_required");
    assert_eq!(w.ask(json!({"argv": ["echo"], "guest": "xcode"})).await["ok"], true);
    assert_eq!(w.ask(json!({"op": "status"})).await["host_session"]["guest_only"], true);

    // too little memory says so; fewer than two cores are two
    let w = World::new("none", |_, _, mem| *mem = 5.5).await;
    let v = w.ask(json!({"argv": ["echo"], "guest": "xcode"})).await;
    assert!(v["error"] == "bad_request" && v["detail"].as_str().unwrap().contains("needs at least 6"), "{v}");
    let w = World::new("none", |_, cpus, mem| (*cpus, *mem) = (1.0, 6.0)).await;
    w.ask(json!({"argv": ["echo"], "guest": "xcode"})).await;
    assert!(w.node("args").contains("--memory-gb\n4\n--cpus\n2\n"));

    let w = World::new("none", |g, _, _| g.node.program = "/nonexistent/program".into()).await;
    assert_eq!(w.code(json!({"argv": ["echo"], "guest": "xcode"})).await, "guest_unavailable");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guest_that_is_gone_is_told_from_a_command_that_exits_125() {
    let w = World::new("none", |_, _, _| {}).await;
    let v = w.ask(json!({"argv": ["unavailable"], "guest": "xcode"})).await;
    assert_eq!(v["error"], "guest_unavailable", "{v}");
    assert!(v["detail"].as_str().unwrap().ends_with("oarbank-macos-guest: the guest did not start"), "{v}");
    // the command itself exits 125 and even prints the program's words: its own result
    let v = w.ask(json!({"argv": ["own125"], "guest": "xcode"})).await;
    assert_eq!((v["ok"].as_bool(), v["exit_code"].as_i64()), (Some(true), Some(125)), "{v}");
    // the program refuses its command line, or gives a status without a report: an internal error, never the command's
    let v = w.ask(json!({"argv": ["usage"], "guest": "xcode"})).await;
    assert!(v["error"] == "guest_unavailable" && v["detail"].as_str().unwrap().starts_with("internal error: "), "{v}");
    assert!(v["detail"].as_str().unwrap().ends_with("exited 2 without running the command: unknown argument"), "{v}");
    // out of time, or ended by a signal in the guest: as on the host, a result without an exit code
    let v = w.ask(json!({"argv": ["late"], "guest": "xcode", "timeout_s": 7.5})).await;
    assert_eq!((v["ok"].as_bool(), v["timed_out"].as_bool(), v["exit_code"].is_null()), (Some(true), Some(true), true), "{v}");
    assert!(w.node("args").contains("--timeout-s\n7.5\n"));
    let v = w.ask(json!({"argv": ["killed"], "guest": "xcode"})).await;
    assert_eq!((v["signal"].as_i64(), v["timed_out"].as_bool(), v["exit_code"].is_null()), (Some(9), Some(false), true), "{v}");
    // the guest dies under the command: nothing half copied is named or kept, its output so far is
    let v = w.ask(json!({"argv": ["die"], "guest": "xcode"})).await;
    assert_eq!(v["error"], "guest_unavailable", "{v}");
    assert!(!w.work().join("guest-out").exists());
    assert_eq!(std::fs::read_to_string(w.work().join("broker/hs-6.stdout")).unwrap(), "partly\n");
    // an attempt never gets a second guest, so another image stays refused once the first one's guest is gone
    assert_eq!(w.code(json!({"argv": ["echo"], "guest": "plain"})).await, "guest_unavailable");
    // a program that hangs past the command's time: the helper's backstop, a result as on the host
    let v = w.ask(json!({"argv": ["sleep"], "guest": "xcode", "timeout_s": 0.3})).await;
    assert_eq!((v["ok"].as_bool(), v["timed_out"].as_bool(), v["exit_code"].is_null()), (Some(true), Some(true), true), "{v}");
    assert_eq!(v["out"], json!([]));
}

/// The helper's own limit for a guest command leaves the program its time, and never lies past the attempt's deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_backstop_ends_with_the_attempt() {
    let w = World::new("none", |_, _, _| {}).await;
    w.ask(json!({"argv": ["echo"], "guest": "xcode", "timeout_s": 60})).await;
    assert_eq!(w.limit(), 60.0 + 240.0 + 10.0 + 1800.0);
    let w = World::new("none", |g, _, _| g.deadline = Some(Instant::now() + Duration::from_secs(500))).await;
    w.ask(json!({"argv": ["echo"], "guest": "xcode", "timeout_s": 60})).await;
    assert!(w.limit() > 400.0 && w.limit() <= 500.0, "{}", w.limit());
    assert!(w.node("args").contains("--timeout-s\n60\n"), "the command's own time is untouched");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_plain_files_reach_guest_out() {
    let w = World::new("none", |_, _, _| {}).await;
    let v = w.ask(json!({"argv": ["files", "one"], "guest": "xcode"})).await;
    assert_eq!(v["out"], json!(["guest-out/a/b/with space.txt", "guest-out/top"]), "{v}");
    let nested = w.work().join("guest-out/a/b/with space.txt");
    assert_eq!(std::fs::read_to_string(&nested).unwrap(), "one\n");
    // a later command's file of the same name replaces it, a link the module put there included (never followed)
    std::fs::remove_file(w.work().join("guest-out/top")).unwrap();
    std::os::unix::fs::symlink(w.t.path().join("node/args"), w.work().join("guest-out/top")).unwrap();
    w.ask(json!({"argv": ["files", "two"], "guest": "xcode"})).await;
    assert_eq!(std::fs::read_to_string(&nested).unwrap(), "two\n");
    assert!(std::fs::symlink_metadata(w.work().join("guest-out/top")).unwrap().is_file());
    assert!(w.node("args").starts_with("exec\n"), "what the link named is untouched");

    // links, a fifo, a second name of another file, an unprintable name; what a report claims is never taken
    let v = w.ask(json!({"argv": ["attack"], "guest": "xcode"})).await;
    assert_eq!(v["out"], json!(["guest-out/ok"]), "{v}");
    let refused: Vec<&str> = v["out_refused"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
    for r in ["/etc/passwd", "../../args", "link", "dirlink", "fifo", "hard", "new?line"] {
        assert!(refused.contains(&r), "{r}: {refused:?}");
    }
    let mut there: Vec<String> = std::fs::read_dir(w.work().join("guest-out")).unwrap().flatten().map(|e| e.file_name().into_string().unwrap()).collect();
    there.sort();
    assert_eq!(there, ["a", "ok", "top"]);

    // the out directory itself swapped for a link, and guest-out or a directory below it: nothing is read or written there
    let secret = w.t.path().join("node/secret");
    std::fs::create_dir(&secret).unwrap();
    std::fs::write(secret.join("key"), b"x").unwrap();
    let v = w.ask(json!({"argv": ["linkedout"], "guest": "xcode"})).await;
    assert_eq!((v["out"].clone(), v["out_refused"].clone()), (json!([]), json!(["."])), "{v}");
    std::fs::remove_dir_all(w.work().join("guest-out/a")).unwrap();
    std::os::unix::fs::symlink(&secret, w.work().join("guest-out/a")).unwrap();
    let v = w.ask(json!({"argv": ["files", "three"], "guest": "xcode"})).await;
    assert_eq!((v["out"].clone(), v["out_refused"].clone()), (json!(["guest-out/top"]), json!(["a/b/with space.txt"])), "{v}");
    std::fs::remove_dir_all(w.work().join("guest-out")).unwrap();
    std::os::unix::fs::symlink(&secret, w.work().join("guest-out")).unwrap();
    let v = w.ask(json!({"argv": ["files", "four"], "guest": "xcode"})).await;
    assert_eq!(v["out"], json!([]), "{v}");
    assert_eq!(std::fs::read_dir(&secret).unwrap().count(), 1, "nothing arrived where the links lead");
    // a fifo where the report goes does not hold the broker: it is no report
    let v = tokio::time::timeout(Duration::from_secs(10), w.ask(json!({"argv": ["fiforeport"], "guest": "xcode"}))).await.unwrap();
    assert_eq!(v["error"], "guest_unavailable", "{v}");
}

/// D70: a guest with open network ends with its session when the owner turns open network off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_guest_ends_when_open_network_is_turned_off() {
    let w = World::new("open", |_, _, _| {}).await;
    let open = w.open.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        open.store(false, Ordering::SeqCst);
    });
    assert_eq!(w.code(json!({"argv": ["sleep"], "guest": "xcode", "timeout_s": 5})).await, "network_disabled");
    assert_eq!(w.lease.stopped().as_deref(), Some("network_disabled"));
    assert_eq!(w.code(json!({"argv": ["echo"], "guest": "xcode"})).await, "network_disabled");
}
