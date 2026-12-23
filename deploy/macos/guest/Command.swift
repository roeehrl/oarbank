// The guest's side of one connection: greet, prepare, or run one command (docs/design/macos-guests.md, "Broker"). The
// command gets its own process group, separate standard output and error, and an environment that holds the guest's
// session, what the caller passed and nothing of this agent's. The end of the connection, for whatever reason, kills
// it. No virtual machine is needed to run this: the tests do, over a socket pair.
import Darwin
import Foundation

/// Where the guest keeps what a command sees. Short paths without spaces: build tools split others.
struct GuestPaths {
    var root = "/opt/oarbank"
    var work: String { root + "/work" }
    var scratch: String { root + "/scratch" }
    var out: String { root + "/out" }
}

struct Account {
    let name, home, shell: String

    static func current() -> Account {
        guard let p = getpwuid(getuid()) else { return Account(name: "\(getuid())", home: "/", shell: "/bin/sh") }
        return Account(name: String(cString: p.pointee.pw_name), home: String(cString: p.pointee.pw_dir),
                       shell: String(cString: p.pointee.pw_shell))
    }
}

struct CommandServer {
    let paths: GuestPaths
    let copy: WorkCopy
    /// Root's part of `prepare` (Agent.swift runs it through sudo); throws what went wrong.
    var prepare: (Prepare) throws -> Void

    init(paths: GuestPaths = GuestPaths(), prepare: @escaping (Prepare) throws -> Void) {
        (self.paths, self.prepare) = (paths, prepare)
        copy = WorkCopy(paths.work)
    }

    static let defaultPath = "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin"
    static let proxyURL = "http://127.0.0.1:\(Wire.proxyPort)"

    /// Serve one connection to its end (the caller closes it).
    func serve(_ fd: Int32) {
        let c = Channel(fd)
        do {
            guard let first = try c.receive(), first.kind == .hello else { return }
            let hello = try JSONDecoder().decode(Hello.self, from: first.data)
            guard hello.version == Wire.version else {
                c.send(.fail, Data("the image's agent speaks protocol \(Wire.version), this Oarbank \(hello.version)".utf8))
                return
            }
            c.send(.ok)
            guard var f = try c.receive() else { return }
            if f.kind == .sync {
                try copy.receive(c)
                guard let next = try c.receive() else { return }
                f = next
            }
            switch f.kind {
            case .prepare:
                do {
                    try prepare(JSONDecoder().decode(Prepare.self, from: f.data))
                    c.send(.ok)
                } catch { c.send(.fail, Data("\(error)".utf8)) }
            case .run: try run(c, JSONDecoder().decode(Run.self, from: f.data))
            default: return
            }
        } catch { c.send(.fail, Data("\(error)".utf8)) }
    }

    // ---------------------------------------------------------------- the environment

    func environment(_ r: Run, out: String, account: Account = .current(), tmp: String = NSTemporaryDirectory()) -> [String: String] {
        var e = ["PATH": Self.defaultPath, "LANG": "en_US.UTF-8", "SHELL": account.shell]
        e.merge(r.env) { $1 }
        // the guest's own names always win: a caller's HOME or TMPDIR is a path of the host
        e.merge(["HOME": account.home, "USER": account.name, "LOGNAME": account.name, "TMPDIR": tmp,
                 "OARBANK_WORK": paths.work, "OARBANK_SCRATCH": paths.scratch, "OARBANK_OUT": out]) { $1 }
        if r.proxy {
            // tools read one case or the other (curl only the lower-case http_proxy); a proxy the caller names is
            // the host's, on a port that does not exist here
            for k in ["http_proxy", "https_proxy", "all_proxy"] {
                e[k] = Self.proxyURL
                e[k.uppercased()] = Self.proxyURL
            }
            // a test's own server on the loopback is not reached through the proxy
            for k in ["no_proxy", "NO_PROXY"] where e[k] == nil { e[k] = "localhost,127.0.0.1,::1" }
        }
        return e
    }

    /// The program `name` means in `dir` with this PATH, as a shell finds it: nil and 127 (not found) or 126 (not
    /// executable).
    static func find(_ name: String, path: String, dir: String) -> (String?, Int32) {
        func usable(_ p: String) -> Bool? {
            var st = stat()
            guard stat(p, &st) == 0 else { return nil }
            return st.st_mode & S_IFMT == S_IFREG && access(p, X_OK) == 0
        }
        func full(_ p: String) -> String { p.hasPrefix("/") ? p : dir + "/" + p }
        if name.contains("/") {
            guard let ok = usable(full(name)) else { return (nil, 127) }
            return ok ? (full(name), 0) : (nil, 126)
        }
        var code: Int32 = 127
        for d in path.split(separator: ":", omittingEmptySubsequences: false) where !name.isEmpty {
            let p = full((d.isEmpty ? "." : d) + "/" + name)
            guard let ok = usable(p) else { continue }
            if ok { return (p, 0) }
            code = 126
        }
        return (nil, code)
    }

    // ---------------------------------------------------------------- one command

    private func run(_ c: Channel, _ r: Run) throws {
        // empty for each command, whatever an earlier one left behind
        let out = paths.out + "/" + UUID().uuidString
        try FileManager.default.createDirectory(atPath: out, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(atPath: paths.scratch, withIntermediateDirectories: true)
        defer { removeTree(out) }
        guard let status = try execute(c, r, out: out) else { return }
        c.send(.exit, json: status)
        if r.out { sendTree(c, out) }
        c.send(.end)
    }

    /// Run it to its end: nil when the connection ended first (the command is dead then).
    private func execute(_ c: Channel, _ r: Run, out: String) throws -> Exit? {
        func refuse(_ code: Int32, _ why: String) -> Exit {
            c.send(.stderr, Data("oarbank-macos-guest: \(why)\n".utf8))
            return Exit(code: code, signal: nil)
        }
        let env = environment(r, out: out)
        let dir = r.cwd.map { $0 == "." ? paths.work : paths.work + "/" + $0 } ?? paths.scratch
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: dir, isDirectory: &isDir), isDir.boolValue else {
            return refuse(126, "\(r.cwd ?? dir): not a directory the guest sees")
        }
        guard let name = r.argv.first else { return refuse(127, "no command") }
        let (found, code) = Self.find(name, path: env["PATH"] ?? "", dir: dir)
        guard let program = found else {
            return refuse(code, "\(name): \(code == 126 ? "not executable" : "command not found")")
        }

        let child: Child
        do { child = try Child(program, r.argv, env, dir) } catch { return refuse(126, "\(name): \(error)") }
        defer { child.close() }
        var pending = Data(), sent = 0, ended = false
        var buf = [UInt8](repeating: 0, count: Wire.chunk)
        var status: Exit?
        var drainUntil = Date.distantFuture, left = 1 << 20
        while true {
            // the connection first: its end, or a cancel, ends the command
            while let f = try c.buffered() {
                switch f.kind {
                case .stdin:
                    pending.append(f.data)
                    if pending.count > Wire.window + Wire.chunk { child.kill(); throw WireError("more standard input than the window") }
                case .stdinEnd: ended = true
                case .cancel: child.kill()
                default: child.kill(); throw WireError("an unexpected frame (\(f.kind))")
                }
            }
            if child.stdin >= 0 && pending.isEmpty && ended { child.closeStdin() }
            if status == nil, let s = child.reap() {
                status = s
                // what it left behind may hold the pipes open, or go on writing: what is in them is read (a pipe
                // holds far less than `left`), their end is not waited for
                drainUntil = Date(timeIntervalSinceNow: 0.5)
            }
            if let s = status, child.stdout < 0 && child.stderr < 0 || left <= 0 { return s }

            var fds = [pollfd(fd: c.fd, events: Int16(POLLIN), revents: 0),
                       pollfd(fd: child.stdout, events: Int16(POLLIN), revents: 0),
                       pollfd(fd: child.stderr, events: Int16(POLLIN), revents: 0),
                       pollfd(fd: pending.isEmpty ? -1 : child.stdin, events: Int16(POLLOUT), revents: 0)]
            // with both pipes closed only the exit is left to see, which wakes nothing
            let n = poll(&fds, 4, child.stdout < 0 && child.stderr < 0 ? 5 : 50)
            if n == 0, let s = status, Date() > drainUntil { return s }
            guard n > 0 else { continue }
            if fds[0].revents != 0 && !c.fill() {
                child.kill()
                return nil
            }
            for (i, kind) in [(1, FrameKind.stdout), (2, .stderr)] where fds[i].revents != 0 {
                let got = read(fds[i].fd, &buf, buf.count)
                if got > 0 {
                    if status != nil { left -= got }
                    if !c.send(kind, Data(buf[0..<got])) { child.kill(); return nil }
                } else if got == 0 || (errno != EINTR && errno != EAGAIN) { child.closeOutput(i) }
            }
            if fds[3].revents != 0 {
                let wrote = pending.withUnsafeBytes { write(child.stdin, $0.baseAddress!, $0.count) }
                if wrote > 0 {
                    pending = Data(pending.dropFirst(wrote))
                    sent += wrote
                } else if errno != EINTR && errno != EAGAIN {
                    // it reads no more: what still comes is dropped, and the sender is not left waiting
                    child.closeStdin()
                }
            }
            if child.stdin < 0 && !pending.isEmpty {
                sent += pending.count
                pending = Data()
            }
            if sent > 0 {
                c.send(.window, json: sent)
                sent = 0
            }
        }
    }

    // ---------------------------------------------------------------- $OARBANK_OUT

    /// Everything under `top`, parents first, never through a link. What is not a file or a directory is named, so
    /// that the host can say it refused it.
    private func sendTree(_ c: Channel, _ top: String) {
        var stack = [""]
        while let rel = stack.popLast() {
            let names = (try? FileManager.default.contentsOfDirectory(atPath: top + "/" + rel)) ?? []
            for name in names.sorted() {
                let path = rel.isEmpty ? name : rel + "/" + name
                var st = stat()
                guard lstat(top + "/" + path, &st) == 0 else { continue }
                let kind = st.st_mode & S_IFMT
                var entry = Entry(path: path, type: "special", exec: st.st_mode & 0o100 != 0)
                switch kind {
                case S_IFDIR:
                    entry.type = "dir"
                    stack.append(path)
                case S_IFLNK: entry.type = "link"
                case S_IFREG: entry.type = "file"
                default: break
                }
                guard entry.type == "file" else {
                    if !c.send(.entry, json: entry) { return }
                    continue
                }
                let fd = open(top + "/" + path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
                guard fd >= 0 else {
                    entry.type = "unreadable"
                    if !c.send(.entry, json: entry) { return }
                    continue
                }
                defer { close(fd) }
                guard c.send(.entry, json: entry) else { return }
                var buf = [UInt8](repeating: 0, count: Wire.chunk)
                while true {
                    let n = read(fd, &buf, buf.count)
                    if n < 0 && errno == EINTR { continue }
                    if n <= 0 { break }
                    if !c.send(.entryData, Data(buf[0..<n])) { return }
                }
                guard c.send(.entryEnd) else { return }
            }
        }
    }
}

/// A started command and the agent's ends of its pipes.
final class Child {
    let pid: pid_t
    private(set) var stdin: Int32, stdout: Int32, stderr: Int32
    private var reaped = false

    init(_ program: String, _ argv: [String], _ env: [String: String], _ dir: String) throws {
        var pipes = [[Int32]]()
        for _ in 0..<3 {
            var p: [Int32] = [-1, -1]
            guard pipe(&p) == 0 else { throw WireError("pipe: \(String(cString: strerror(errno)))") }
            pipes.append(p)
        }
        var actions: posix_spawn_file_actions_t?, attr: posix_spawnattr_t?
        posix_spawn_file_actions_init(&actions)
        posix_spawnattr_init(&attr)
        defer { posix_spawn_file_actions_destroy(&actions); posix_spawnattr_destroy(&attr) }
        posix_spawn_file_actions_addchdir_np(&actions, dir)
        posix_spawn_file_actions_adddup2(&actions, pipes[0][0], 0)
        posix_spawn_file_actions_adddup2(&actions, pipes[1][1], 1)
        posix_spawn_file_actions_adddup2(&actions, pipes[2][1], 2)
        // a group of its own to signal, no descriptor of the agent's, and the signals as a login shell leaves them
        posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK))
        posix_spawnattr_setpgroup(&attr, 0)
        var all = sigset_t(), none = sigset_t()
        sigfillset(&all)
        sigemptyset(&none)
        posix_spawnattr_setsigdefault(&attr, &all)
        posix_spawnattr_setsigmask(&attr, &none)
        var args: [UnsafeMutablePointer<CChar>?] = argv.map { strdup($0) } + [nil]
        var vars: [UnsafeMutablePointer<CChar>?] = env.map { strdup("\($0.key)=\($0.value)") } + [nil]
        defer { (args + vars).forEach { free($0) } }
        var p: pid_t = 0
        let e = posix_spawn(&p, program, &actions, &attr, &args, &vars)
        Darwin.close(pipes[0][0])
        Darwin.close(pipes[1][1])
        Darwin.close(pipes[2][1])
        guard e == 0 else {
            for fd in [pipes[0][1], pipes[1][0], pipes[2][0]] { Darwin.close(fd) }
            throw WireError(String(cString: strerror(e)))
        }
        pid = p
        (stdin, stdout, stderr) = (pipes[0][1], pipes[1][0], pipes[2][0])
        for fd in [stdin, stdout, stderr] { _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) }
    }

    func closeStdin() {
        if stdin >= 0 { Darwin.close(stdin) }
        stdin = -1
    }

    func closeOutput(_ i: Int) {
        if i == 1 { Darwin.close(stdout); stdout = -1 } else { Darwin.close(stderr); stderr = -1 }
    }

    func reap() -> Exit? {
        var st: Int32 = 0
        guard !reaped, waitpid(pid, &st, WNOHANG) == pid else { return nil }
        reaped = true
        let sig = st & 0x7f
        return sig == 0 ? Exit(code: (st >> 8) & 0xff, signal: nil) : Exit(code: nil, signal: sig)
    }

    /// Kill the command and everything it started: its group, and descendants that left it (a tool's own daemons),
    /// again until none is found, since a process may start another while this looks.
    func kill() {
        for _ in 0..<10 {
            let below = descendants(of: pid)
            if !reaped { Darwin.kill(-pid, SIGKILL) }
            below.forEach { Darwin.kill($0, SIGKILL) }
            if below.isEmpty { return }
            usleep(10_000)
        }
    }

    func close() {
        closeStdin()
        if stdout >= 0 { closeOutput(1) }
        if stderr >= 0 { closeOutput(2) }
        if !reaped { var st: Int32 = 0; waitpid(pid, &st, 0) }
    }
}

/// The live processes below `pid`, by parent.
func descendants(of pid: pid_t) -> [pid_t] {
    var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0], size = 0
    guard sysctl(&mib, 3, nil, &size, nil, 0) == 0 else { return [] }
    size += 64 * MemoryLayout<kinfo_proc>.stride
    var all = [kinfo_proc](repeating: kinfo_proc(), count: size / MemoryLayout<kinfo_proc>.stride)
    guard sysctl(&mib, 3, &all, &size, nil, 0) == 0 else { return [] }
    var children = [pid_t: [pid_t]]()
    for p in all.prefix(size / MemoryLayout<kinfo_proc>.stride) where Int32(p.kp_proc.p_stat) != SZOMB {
        children[p.kp_eproc.e_ppid, default: []].append(p.kp_proc.p_pid)
    }
    var out = [pid_t](), next = [pid]
    while let p = next.popLast() {
        for c in children[p] ?? [] where c != p && c > 1 {
            out.append(c)
            next.append(c)
        }
    }
    return out
}
