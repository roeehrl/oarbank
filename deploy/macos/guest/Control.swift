// One guest per account: the directory it lives in, the control socket of the process that owns it, and how an `exec`
// finds or starts that process (docs/design/macos-guests.md, D74). Nothing here knows of virtual machines, so the
// tests run it with the agent's own code in place of one.
import Darwin
import Foundation

/// `$HOME/.oarbank-guest`: wiped with the slot's home when the lease ends.
struct GuestHome {
    let dir: String
    var socket: String { dir + "/control.sock" }
    var disk: String { dir + "/disk.img" }              // the launcher's home bound knows this name (host_session/os.rs)
    var nvram: String { dir + "/nvram.bin" }
    var log: String { dir + "/serve.log" }
    /// There once a guest has answered: if none runs then, it ended, with the attempt's scratch directory.
    var started: String { dir + "/started" }

    init(home: String) throws {
        guard home.hasPrefix("/") else { throw WireError("HOME is not set") }
        dir = home + "/.oarbank-guest"
        mkdir(dir, 0o700)
        var st = stat()
        guard lstat(dir, &st) == 0, st.st_mode & S_IFMT == S_IFDIR, st.st_uid == geteuid() else {
            throw WireError("\(dir) is not a directory of this account")
        }
        chmod(dir, 0o700)
    }

    /// An exclusive lock file of this directory, held until the descriptor is closed; nil when it stays taken.
    func lock(_ name: String, wait: TimeInterval) -> Int32? {
        let fd = open(dir + "/" + name, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { return nil }
        let until = Date(timeIntervalSinceNow: wait)
        while flock(fd, LOCK_EX | LOCK_NB) != 0 {
            if Date() > until {
                close(fd)
                return nil
            }
            usleep(20_000)
        }
        return fd
    }

    func lastLog() -> String {
        let text = String(decoding: (try? Data(contentsOf: URL(fileURLWithPath: log))) ?? Data(), as: UTF8.self)
        return text.split(separator: "\n").last.map(String.init) ?? "it left no message"
    }
}

/// Room for whole pieces in a local socket: the system's 8 KB would cut a work directory's gigabytes small.
func roomy(_ fd: Int32) {
    var size: Int32 = 1 << 20
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, 4)
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, 4)
}

private func unixSocket(_ path: String, _ call: (Int32, UnsafePointer<sockaddr>, socklen_t) -> Int32) throws -> Int32? {
    var a = sockaddr_un()
    let bytes = Array(path.utf8)
    guard bytes.count < MemoryLayout.size(ofValue: a.sun_path) else {
        throw WireError("\(path) is too long for a socket")
    }
    a.sun_family = sa_family_t(AF_UNIX)
    withUnsafeMutableBytes(of: &a.sun_path) { $0.copyBytes(from: bytes) }
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
    roomy(fd)
    let r = withUnsafePointer(to: &a) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { call(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
    }
    if r != 0 {
        close(fd)
        return nil
    }
    return fd
}

/// A connection to the guest's agent; `close` is the machine's way to end it.
struct GuestConnection {
    let fd: Int32
    let close: () -> Void
}

/// The process that owns the guest: it answers the control socket from its first moment, so that an `exec` never
/// starts a second one, and holds each connection until the guest runs or could not start.
final class Owner {
    private enum State { case starting, ready(() throws -> GuestConnection), failed(String) }

    private let expects: Attach
    private let socket: String
    private let listener: Int32
    private let held: Int32
    private let state = NSCondition()
    private var now = State.starting

    init(_ home: GuestHome, _ expects: Attach) throws {
        self.expects = expects
        socket = home.socket
        // one that failed is on its way out: wait for it
        guard let l = home.lock("serve.lock", wait: 5) else { throw WireError("another guest runs for this account") }
        held = l
        unlink(home.socket)
        guard let s = try unixSocket(home.socket, bind) else {
            throw WireError("\(home.socket): \(String(cString: strerror(errno)))")
        }
        chmod(home.socket, 0o600)
        listen(s, 32)
        listener = s
    }

    /// Accept connections from now on, in the background.
    func start() {
        Thread.detachNewThread {
            while true {
                let c = accept(self.listener, nil, nil)
                if c < 0 { usleep(10_000); continue }
                _ = fcntl(c, F_SETFD, FD_CLOEXEC)
                roomy(c)
                Thread.detachNewThread {
                    self.handle(c)
                    close(c)
                }
            }
        }
    }

    func ready(_ connect: @escaping () throws -> GuestConnection) { set(.ready(connect)) }

    /// Those who wait are told why. The socket goes at once: a command that comes now starts an owner of its own, which
    /// waits for this one's end.
    func failed(_ why: String) {
        unlink(socket)
        set(.failed(why))
    }

    private func set(_ s: State) {
        state.lock()
        now = s
        state.broadcast()
        state.unlock()
    }

    private func handle(_ fd: Int32) {
        var uid = uid_t.max, gid = gid_t.max
        guard getpeereid(fd, &uid, &gid) == 0, uid == geteuid() else { return }
        let c = Channel(fd)
        guard let f = try? c.receive(), f.kind == .attach, let want = try? JSONDecoder().decode(Attach.self, from: f.data) else { return }
        // one guest for the attempt, as its first command asked for it: another image, network or work directory is a
        // different guest, and a job holds one place for one
        guard want == expects else {
            c.send(.fail, Data("this attempt's guest runs \(expects.image) with network \(expects.network.rawValue); it cannot change".utf8))
            return
        }
        state.lock()
        while case .starting = now { state.wait() }
        let s = now
        state.unlock()
        do {
            guard case .ready(let connect) = s else {
                if case .failed(let why) = s { throw WireError(why) }
                return
            }
            let guest = try connect()
            defer { guest.close() }
            guard c.send(.ok) else { return }
            bridge(fd, guest.fd)
        } catch { c.send(.fail, Data("\(error)".utf8)) }
    }
}

enum Attached {
    /// A connection to the agent in this account's guest, which `spawn` starts (its pid) when none runs.
    static func connect(_ home: GuestHome, _ want: Attach, spawn: () throws -> pid_t) throws -> Int32 {
        let fd = try owner(home, spawn: spawn)
        do { _ = try Channel(fd).ask(.attach, want) } catch {
            close(fd)
            throw error
        }
        return fd
    }

    private static func owner(_ home: GuestHome, spawn: () throws -> pid_t) throws -> Int32 {
        // first commands that come together take turns here, so one starts the guest and the others find it
        guard let turn = home.lock("exec.lock", wait: 60) else {
            throw WireError("another command has been starting the guest for a minute")
        }
        defer { close(turn) }
        if let fd = try unixSocket(home.socket, Darwin.connect) { return fd }
        if access(home.started, F_OK) == 0 {
            throw WireError("the guest ended earlier in this attempt: \(home.lastLog())")
        }
        let pid = try spawn()
        for _ in 0..<1000 {
            if let fd = try unixSocket(home.socket, Darwin.connect) { return fd }
            var st: Int32 = 0
            if waitpid(pid, &st, WNOHANG) == pid { throw WireError("the guest did not start: \(home.lastLog())") }
            usleep(20_000)
        }
        throw WireError("the guest's process does not answer")
    }

    /// Start a program that outlives this one: a session of its own, no descriptor of this one's (the caller waits for
    /// the end of the pipes it gave), its messages in the guest's log.
    static func detach(_ argv: [String], log: String) throws -> pid_t {
        var actions: posix_spawn_file_actions_t?, attr: posix_spawnattr_t?
        posix_spawn_file_actions_init(&actions)
        posix_spawnattr_init(&attr)
        defer { posix_spawn_file_actions_destroy(&actions); posix_spawnattr_destroy(&attr) }
        posix_spawn_file_actions_addchdir_np(&actions, "/")
        posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0)
        posix_spawn_file_actions_addopen(&actions, 1, log, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0o600)
        posix_spawn_file_actions_adddup2(&actions, 1, 2)
        posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_SETSID | POSIX_SPAWN_CLOEXEC_DEFAULT))
        var args: [UnsafeMutablePointer<CChar>?] = argv.map { strdup($0) } + [nil]
        defer { args.forEach { free($0) } }
        var pid: pid_t = 0
        let e = posix_spawn(&pid, argv[0], &actions, &attr, &args, environ)
        guard e == 0 else { throw WireError("\(argv[0]): \(String(cString: strerror(e)))") }
        return pid
    }
}

/// `exec` once it has a connection to the agent: run the command and answer with this program's exit status. Output
/// that this program can no longer hand on ends the command.
func runExec(_ e: ExecOptions, connect: () throws -> Int32) -> Int32 {
    func unavailable(_ why: Any) -> Int32 {
        FileHandle.standardError.write(Data("oarbank-macos-guest: \(why)\n".utf8))
        return 125
    }
    do {
        let env = try e.envFile.map { try Arguments.environment(Data(contentsOf: URL(fileURLWithPath: $0))) } ?? [:]
        let files = try e.out.map { try OutFiles($0) }
        let fd = try connect()
        defer { close(fd) }
        let run = Run(argv: e.argv, env: env, cwd: e.cwd, proxy: e.guest.network == .allowlist, out: files != nil)
        let client = try GuestClient(fd)
        try client.sync(WorkSource(e.guest.work)) { FileHandle.standardError.write(Data("oarbank-macos-guest: \($0)\n".utf8)) }
        let end = try client.run(run, stdin: 0, timeout: e.timeout, files: files) { isError, data in
            guard writeAll(isError ? 2 : 1, data) else { throw WireError("the output's reader is gone") }
        }
        if let report = e.report, let files = files {
            try OutReport(exit_code: end.exit?.code, signal: end.exit?.signal, timed_out: end.timedOut,
                          out: files.written.sorted(), out_refused: files.refused.sorted()).write(to: report)
        }
        if end.timedOut {
            FileHandle.standardError.write(Data("oarbank-macos-guest: the command ran out of time\n".utf8))
            return 124
        }
        return end.exit?.status ?? 125
    } catch { return unavailable(error) }
}
