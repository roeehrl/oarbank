// The tests of the guest program's logic that needs no virtual machine (scripts/build-macos-guest.sh test). The frames,
// the files, the arguments and the readers are called directly; `exec` runs as it does in a session, a process of its
// own that finds or starts the guest's owner, whose guest here is the agent's own code over a socket pair. This binary
// plays both: `tests exec …` and `tests owner …`.
import Darwin
import Foundation

var failures = 0, checks = 0
func check(_ ok: @autoclosure () throws -> Bool, _ what: String, line: Int = #line) {
    checks += 1
    let good = (try? ok()) ?? false
    if !good {
        failures += 1
        print("FAIL Tests.swift:\(line): \(what)")
    }
}
func throwsError(_ f: () throws -> Void) -> String? {
    do { try f() } catch { return "\(error)" }
    return nil
}

let me = URL(fileURLWithPath: CommandLine.arguments[0]).standardizedFileURL.path
let top = String(cString: realpath(NSTemporaryDirectory(), nil)) + "/g\(getpid())"
func fresh(_ name: String) -> String {
    let d = top + "/" + name
    try! FileManager.default.createDirectory(atPath: d, withIntermediateDirectories: true)
    return d
}
func text(_ path: String) -> String? { (try? Data(contentsOf: URL(fileURLWithPath: path))).map { String(decoding: $0, as: UTF8.self) } }
func put(_ path: String, _ s: String) { FileManager.default.createFile(atPath: path, contents: Data(s.utf8)) }

// ------------------------------------------------------------------ the parts this binary plays

/// The owner of a guest that is the agent's code in this process, below $GUEST_ROOT. $GUEST_FAILS: it does not start;
/// $GUEST_OLD: its image is from before.
func playOwner(_ args: [String]) -> Never {
    let env = ProcessInfo.processInfo.environment, home = try! GuestHome(home: env["HOME"]!)
    let g = try! Arguments.serve(args)
    let owner = try! Owner(home, g.attach)
    owner.start()
    let starts = open(home.dir + "/starts", O_WRONLY | O_CREAT | O_APPEND, 0o600)
    writeAll(starts, Data("x".utf8))
    usleep(300_000)
    if env["GUEST_FAILS"] != nil {
        owner.failed("no guest today")
        usleep(300_000)
        exit(1)
    }
    let server = CommandServer(paths: GuestPaths(root: env["GUEST_ROOT"]!)) { _ in }
    let old = env["GUEST_OLD"] != nil
    put(home.started, "")
    owner.ready {
        var s: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &s) == 0 else { throw WireError("socketpair") }
        for fd in s { _ = fcntl(fd, F_SETFD, FD_CLOEXEC); roomy(fd) }
        let theirs = s[1], ours = s[0]
        Thread.detachNewThread {
            if old {
                // what the agent of protocol 1 says to any other
                let c = Channel(theirs)
                _ = try? c.receive()
                c.send(.fail, Data("the image's agent speaks protocol 1, this Oarbank 2: build the image again".utf8))
            } else {
                server.serve(theirs)
            }
            close(theirs)
        }
        return GuestConnection(fd: ours) { close(ours) }
    }
    dispatchMain()
}

func playExec(_ args: [String]) -> Never {
    do {
        let e = try Arguments.exec(args)
        exit(runExec(e) {
            let home = try GuestHome(home: ProcessInfo.processInfo.environment["HOME"]!)
            return try Attached.connect(home, e.guest.attach) { try Attached.detach([me, "owner"] + e.guest.arguments, log: home.log) }
        })
    } catch {
        FileHandle.standardError.write(Data("\(error)\n".utf8))
        exit(2)
    }
}

/// A session: its home, its work directory and its guest's root.
final class Session {
    let home, work, root: String
    var env: [String: String]
    init(_ name: String) {
        home = fresh(name + "/h")
        work = fresh(name + "/w")
        root = fresh(name + "/r")
        env = ["HOME": home, "GUEST_ROOT": root, "TMPDIR": NSTemporaryDirectory()]
    }

    func start(_ argv: [String], _ options: [String] = [], network: String = "none", stdin: Data = Data()) -> (Process, () -> (Int32, Data, String)) {
        let p = Process(), o = Pipe(), e = Pipe(), i = Pipe()
        p.executableURL = URL(fileURLWithPath: me)
        p.arguments = ["exec", "--image-dir", "/images/x", "--memory-gb", "8", "--cpus", "4", "--network", network, "--work", work]
            + (network == "allowlist" ? ["--proxy-port", "4444"] : []) + options + ["--"] + argv
        p.environment = env
        (p.standardInput, p.standardOutput, p.standardError) = (i, o, e)
        try! p.run()
        Thread.detachNewThread {
            writeAll(i.fileHandleForWriting.fileDescriptor, stdin)
            try? i.fileHandleForWriting.close()
        }
        var err = Data()
        let done = DispatchSemaphore(value: 0)
        Thread.detachNewThread {
            err = e.fileHandleForReading.readDataToEndOfFile()
            done.signal()
        }
        return (p, {
            let out = o.fileHandleForReading.readDataToEndOfFile()
            done.wait()
            p.waitUntilExit()
            return (p.terminationReason == .exit ? p.terminationStatus : -p.terminationStatus, out, String(decoding: err, as: UTF8.self))
        })
    }

    func run(_ argv: [String], _ options: [String] = [], network: String = "none", stdin: Data = Data()) -> (status: Int32, out: Data, err: String) {
        start(argv, options, network: network, stdin: stdin).1()
    }
    func sh(_ s: String, _ options: [String] = [], stdin: Data = Data()) -> (status: Int32, out: String, err: String) {
        let r = run(["sh", "-c", s], options, stdin: stdin)
        return (r.status, String(decoding: r.out, as: UTF8.self), r.err)
    }
    var starts: Int { text(home + "/.oarbank-guest/starts")?.count ?? 0 }

    /// End its owner as the helper does, by a kill.
    func end() {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/pkill")
        p.arguments = ["-9", "-f", "^\(me) owner .*--work \(work)( |$)"]
        try? p.run()
        p.waitUntilExit()
    }
}

func alive(_ marker: String) -> Bool {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/usr/bin/pgrep")
    p.arguments = ["-f", marker]
    p.standardOutput = FileHandle.nullDevice
    try! p.run()
    p.waitUntilExit()
    return p.terminationStatus == 0
}
func gone(_ marker: String, within s: Double = 5) -> Bool {
    let until = Date(timeIntervalSinceNow: s)
    while Date() < until {
        if !alive(marker) { return true }
        usleep(50_000)
    }
    return false
}

// ------------------------------------------------------------------ the tests

func testFrames() {
    var stream = Data(), sent = [(FrameKind, Data)]()
    for (i, n) in [0, 1, 4, 5, 70_000, Wire.maxPayload].enumerated() {
        let d = Data((0..<n).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ i) })
        sent.append((i % 2 == 0 ? .stdout : .stderr, d))
        stream += FrameParser.encode(sent[i].0, d)
    }
    for size in [1000, 65_537, stream.count] {
        var p = FrameParser(), got = [(FrameKind, Data)](), at = 0
        while at < stream.count {
            let piece = stream[at..<min(at + size, stream.count)]
            piece.withUnsafeBytes { p.push($0) }
            while let f = try! p.next() { got.append((f.kind, f.data)) }
            at += size
        }
        check(got.count == sent.count && zip(got, sent).allSatisfy { $0.0 == $1.0 && $0.1 == $1.1 }, "frames in pieces of \(size)")
    }
    var bytewise = FrameParser(), n = 0
    for b in FrameParser.encode(.exit, Data([1, 2, 3])) {
        [b].withUnsafeBytes { bytewise.push($0) }
        if let f = try! bytewise.next() { n += 1; check(f.kind == .exit && f.data == Data([1, 2, 3]), "byte by byte") }
    }
    check(n == 1, "one frame")
    for bad in [[UInt8]([17, 0xff, 0xff, 0xff, 0xff]), [17, 0, 0x10, 0, 1], [200, 0, 0, 0, 0]] {
        var p = FrameParser()
        bad.withUnsafeBytes { p.push($0) }
        check(throwsError { _ = try p.next() } != nil, "refused: \(bad)")
    }
}

func testDeadNetwork() {
    let mac: [UInt8] = [2, 0x6f, 0x62, 0, 0, 1], any = [UInt8](repeating: 0xff, count: 6)
    func arp(_ op: UInt8, _ target: [UInt8]) -> [UInt8] {
        any + mac + [8, 6, 0, 1, 8, 0, 6, 4, 0, op] + mac + [192, 0, 2, 2] + [0, 0, 0, 0, 0, 0] + target
    }
    let r = DeadNetwork.answer(arp(1, [192, 0, 2, 1])[...])!
    check(r.count == 60 && Array(r[0..<6]) == mac && Array(r[6..<12]) == [2, 0, 0, 0, 0, 1], "the reply goes to who asked")
    check(Array(r[12..<22]) == [8, 6, 0, 1, 8, 0, 6, 4, 0, 2] && Array(r[22..<32]) == [2, 0, 0, 0, 0, 1, 192, 0, 2, 1]
        && Array(r[32..<42]) == mac + [192, 0, 2, 2], "an ARP reply for the router")
    check(DeadNetwork.answer(arp(1, [192, 0, 2, 2])[...]) == nil, "its own address: a probe must find it free")
    check(DeadNetwork.answer(arp(1, [8, 8, 8, 8])[...]) == nil, "another address")
    check(DeadNetwork.answer(arp(2, [192, 0, 2, 1])[...]) == nil, "a reply")
    check(DeadNetwork.answer(arp(1, [192, 0, 2, 1])[0..<41]) == nil, "cut short")
    var ip = arp(1, [192, 0, 2, 1])
    ip[13] = 0
    check(DeadNetwork.answer(ip[...]) == nil, "an IP packet")
    check(DeadNetwork.answer(([0] + arp(1, [192, 0, 2, 1]))[1...]) != nil, "a slice that does not start at 0")
    let order = """
        An asterisk (*) denotes that a network service is disabled.
        (1) Thunderbolt Bridge
        (Hardware Port: Thunderbolt Bridge, Device: bridge0)

        (2) Ethernet
        (Hardware Port: Ethernet, Device: en0)

        (3) Ethernet 2 (new)
        (Hardware Port: Ethernet, Device: en1)

        """
    check(networkService(order, present: ["lo0", "bridge0", "en1"]) == "Ethernet 2 (new)", "the service of the device that is there")
    check(networkService(order, present: ["en0", "en1"]) == "Ethernet", "the first")
    check(networkService(order, present: ["lo0"]) == nil, "none")
}

func testArguments() {
    let base = ["--image-dir", "/i", "--memory-gb", "8", "--cpus", "4", "--network", "none", "--work", "/w"]
    let e = try! Arguments.exec(base + ["--cwd", "a/b", "--timeout-s", "1.5", "--env-file", "/e", "--out", "/o", "--out-report", "/r", "--", "echo", "--", "--cwd"])
    check(e.argv == ["echo", "--", "--cwd"] && e.cwd == "a/b" && e.timeout == 1.5 && e.guest.cpus == 4 && e.guest.memoryGB == 8, "exec")
    check(try Arguments.serve(e.guest.arguments) == e.guest, "serve is given what exec was")
    let allow = base.map { $0 == "none" ? "allowlist" : $0 } + ["--proxy-port", "8080"]
    check(try Arguments.serve(Arguments.serve(allow).arguments).proxyPort == 8080, "the proxy's port")
    func bad(_ a: [String], line: Int = #line) { check(throwsError { _ = try Arguments.exec(a) } != nil, "refused: \(a)", line: line) }
    bad(base)
    bad(base + ["--"])
    bad(base + ["--proxy-port", "1", "--", "x"])
    bad(base.map { $0 == "none" ? "allowlist" : $0 } + ["--", "x"])
    bad(base.map { $0 == "none" ? "bridge" : $0 } + ["--", "x"])
    bad(base.map { $0 == "/w" ? "w" : $0 } + ["--", "x"])
    bad(base + ["--work", "/w", "--", "x"])
    bad(base + ["--out", "/o", "--", "x"])
    bad(base + ["--verbose", "1", "--", "x"])
    bad(Array(base.dropFirst(2)) + ["--", "x"])
    for c in ["/etc", "../x", "a/../b", "a//b", ".grants", ".grants/x", ""] { bad(base + ["--cwd", c, "--", "x"]) }
    for t in ["0", "-1", "nan", "x"] { bad(base + ["--timeout-s", t, "--", "x"]) }
    let b = try! Arguments.build(["--name", "xcode", "--guests-dir", "/g", "--xcode", "/X.app", "--runtime", "ios", "--runtime", "watchos", "--runtime", "ios"])
    check(b.platforms == [.ios, .watchos] && b.diskGB == 120 && b.ipsw == nil, "build")
    for n in ["", "Xcode", "1x", "../x", "x\n", ".build", String(repeating: "a", count: 33)] {
        check(throwsError { _ = try Arguments.build(["--name", n, "--guests-dir", "/g", "--xcode", "/x"]) } != nil, "image name \(n)")
    }
    check(throwsError { _ = try Arguments.build(["--name", "x", "--guests-dir", "/g", "--xcode", "/x", "--runtime", "linux"]) } != nil, "runtime")
    check(try Arguments.environment(Data(#"{"A": "b=c", "É": ""}"#.utf8)) == ["A": "b=c", "É": ""], "the environment")
    for j in ["[]", #"{"A": 1}"#, #"{"A=B": "x"}"#, #"{"": "x"}"#, #"{"A": "x\u0000y"}"#] {
        check(throwsError { _ = try Arguments.environment(Data(j.utf8)) } != nil, "environment \(j)")
    }
    let i = ImageFile(name: "xcode", build: "b", macos: "27.3.1", macos_build: "26D1", xcode: "27.2", runtimes: ["iOS 27.2"], built_at: 1,
                      hardwareModel: Data([1, 2]), machineIdentifier: Data([3]), bytes: 5)
    let json = try! JSONEncoder().encode(i)
    check(try ImageFile.read(json) == i, "image.json")
    let keys = Set((try! JSONSerialization.jsonObject(with: json) as! [String: Any]).keys)
    check(keys == ["contract", "name", "build", "macos", "macos_build", "xcode", "runtimes", "built_at", "hardwareModel", "machineIdentifier", "bytes"], "its keys")
    check(throwsError { _ = try ImageFile.read(Data(#"{"contract": 2}"#.utf8)) }?.contains("build it again") == true, "another contract")
}

func testOutFiles() {
    let dir = fresh("out") + "/guest-out", outside = fresh("outside")
    func file(_ o: OutFiles, _ path: String, _ s: String, exec: Bool = false) {
        o.entry(Entry(path: path, type: "file", exec: exec))
        o.data(Data(s.utf8))
        o.end()
    }
    symlink(outside, dir)
    var o = try! OutFiles(dir)
    var st = stat()
    check(lstat(dir, &st) == 0 && st.st_mode & S_IFMT == S_IFDIR, "a link in the place of the directory is replaced")
    file(o, "a.txt", "one")
    file(o, "d/e/run", "#!/bin/sh", exec: true)
    o.entry(Entry(path: "empty", type: "dir", exec: true))
    let bad = ["/etc/x", "../x", "d/../../x", "d//x", "./x", "", "d/.", "x\ny", String(repeating: "a", count: 300), String(repeating: "a/", count: 70) + "a"]
    for p in bad { file(o, p, "bad") }
    o.entry(Entry(path: "link", type: "link", exec: false))
    o.entry(Entry(path: "pipe", type: "special", exec: false))
    file(o, "a.txt", "two")                       // a repeated name
    file(o, "A.TXT", "two")                       // the same file on a volume that ignores case
    file(o, "a.txt/below", "x")                   // a file where a directory would be
    file(o, "d", "x")                             // a directory where a file would be
    check(text(dir + "/a.txt") == "one", "the first of a name stays")
    check(Set(o.written).isSuperset(of: ["a.txt", "d/e/run"]) && Set(o.written).subtracting(["A.TXT"]).count == 2, "written: \(o.written)")
    check(Set(o.refused).isSuperset(of: bad + ["link", "pipe", "a.txt", "a.txt/below", "d"]), "refused: \(o.refused)")
    check(stat(dir + "/d/e/run", &st) == 0 && st.st_mode & 0o777 == 0o755 && stat(dir + "/a.txt", &st) == 0 && st.st_mode & 0o777 == 0o644, "modes")
    check(stat(dir + "/empty", &st) == 0, "an empty directory")
    check(try FileManager.default.contentsOfDirectory(atPath: outside).isEmpty, "nothing outside")

    // the next command: its files replace the last one's, and what another process planted leads nowhere
    symlink(outside, dir + "/planted")
    symlink(outside + "/f", dir + "/g")
    o = try! OutFiles(dir)
    file(o, "a.txt", "three")
    file(o, "planted/x", "x")
    file(o, "g", "x")
    check(text(dir + "/a.txt") == "three" && text(dir + "/planted/x") == "x" && text(dir + "/g") == "x" && o.refused.isEmpty, "replaced: \(o.refused)")
    check(try FileManager.default.contentsOfDirectory(atPath: outside).isEmpty, "nothing through a planted link")

    // bounds, and a file cut short
    o = try! OutFiles(dir, limits: OutLimits(entries: 3, bytes: 10, refusals: 2))
    file(o, "s1", "12345678")
    file(o, "s2", "12345678")
    check(o.full && o.written == ["s1"] && o.refused == ["s2"] && access(dir + "/s2", F_OK) != 0, "the size is bounded")
    for i in 0..<5 { file(o, "n\(i)", "") }
    check(o.refused.count == 2 && o.written == ["s1"], "nothing after a bound, and the list of names is bounded")
    o = try! OutFiles(dir)
    o.entry(Entry(path: "half", type: "file", exec: false))
    o.data(Data("ha".utf8))
    o.abandon()
    check(o.refused == ["half"] && access(dir + "/half", F_OK) != 0, "half a file is not left")
}

func testSetup() {
    let guests = fresh("guests"), missing = guests + "/none"
    check(throwsError { _ = try Setup.buildLock(missing) } == "\(missing)/.lock: No such file or directory", "a folder that is not there is said so")
    let held = try! Setup.buildLock(guests)
    check(throwsError { _ = try Setup.buildLock(guests) } == "another image is being built", "one build at a time")
    close(held)
    check(throwsError { close(try Setup.buildLock(guests)) } == nil, "and the next one after it")
    func u(_ s: String) -> Bool { Setup.appleURL(URL(string: s)!) }
    check(u("https://updates.cdn-apple.com/2026/x.ipsw"), "Apple's address")
    for s in ["http://updates.cdn-apple.com/x", "https://updates.cdn-apple.com.example.com/x", "https://updates.cdn-apple.com:8443/x",
              "https://a@updates.cdn-apple.com/x", "https://example.com/updates.cdn-apple.com", "file:///x"] { check(!u(s), s) }
    let leases = """
        {
        	name=a
        	ip_address=192.168.64.9
        	hw_address=1,2:6f:62:0:0:1
        	lease=0x6b27e413
        }
        {
        	ip_address=192.168.64.10
        	hw_address=1,2:6f:62:0:0:1
        	lease=0x6b27e500
        }
        {
        	ip_address=192.168.64.11
        	hw_address=1,2:6f:62:0:0:2
        	lease=0x6b27e900
        }
        {
        	ip_address=-oProxyCommand=x
        	hw_address=1,2:6f:62:0:0:1
        	lease=0x7b27e900
        }
        """
    check(Setup.leasedAddress(leases, hardware: DeadNetwork.hardware) == "192.168.64.10", "the newest lease")
    check(Setup.leasedAddress(leases, hardware: "02:00:00:00:00:09") == nil, "no lease")
    let runtimes = Data(#"""
        {"runtimes": [
          {"name": "iOS 27.2", "identifier": "r.iOS-27-2", "isAvailable": true, "supportedDeviceTypes": [
            {"name": "iPad", "identifier": "t.iPad", "productFamily": "iPad"}, {"name": "iPad mini", "identifier": "t.mini", "productFamily": "iPad"}, {"name": "iPhone 18", "identifier": "t.iPhone", "productFamily": "iPhone"}]},
          {"name": "iOS 27.2", "identifier": "r.duo", "isAvailable": true, "supportedDeviceTypes": [{"name": "Duo", "identifier": "t.duo", "productFamily": "iPhone"}]},
          {"name": "iOS 26.0", "identifier": "r.old", "isAvailable": false, "supportedDeviceTypes": []},
          {"name": "watchOS 27.2", "identifier": "r.watch", "isAvailable": true, "supportedDeviceTypes": [{"name": "Watch", "identifier": "t.w"}]}]}
        """#.utf8)
    let r = try! Setup.runtimes(runtimes)
    check(r.map(\.identifier) == ["r.iOS-27-2", "r.duo", "r.watch"] && Setup.names(r) == ["iOS 27.2", "watchOS 27.2"], "runtimes, each name once")
    let devices = Data(#"""
        {"devices": {"r.iOS-27-2": [{"name": "Gone", "udid": "X", "deviceTypeIdentifier": "t.iPad", "isAvailable": false},
          {"name": "iPad mini", "udid": "A", "deviceTypeIdentifier": "t.mini", "isAvailable": true},
          {"name": "iPad", "udid": "B", "deviceTypeIdentifier": "t.iPad", "isAvailable": true}], "r.duo": []}}
        """#.utf8)
    let warm = try! r.flatMap { try Setup.warmUps($0, devices: devices) }
    check(warm.map(\.runtimeID) == ["r.iOS-27-2", "r.iOS-27-2", "r.duo", "r.watch"], "one of each family of each runtime: \(warm)")
    check(warm.map(\.name) == ["iPad mini", "iPhone 18", "Duo", "Watch"] && warm.map(\.udid) == ["A", nil, nil, nil], "one Xcode made, where it did")
    check(Setup.warm.contains("trap '/usr/bin/xcrun simctl delete \"$id\"' EXIT"), "one made for it is deleted")

    func ok(_ tool: String, _ args: [String], _ content: String) -> Bool {
        let f = fresh("scripts") + "/f"
        put(f, content)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: tool)
        p.arguments = args + [f]
        p.standardOutput = FileHandle.nullDevice
        try! p.run()
        p.waitUntilExit()
        return p.terminationStatus == 0
    }
    for (name, s) in [("firstLogin", Setup.firstLogin), ("root", Setup.root), ("automation", Setup.automation), ("xcodeCopy", Setup.xcodeCopy),
                      ("xcodeSetup", Setup.xcodeSetup), ("warm", Setup.warm), ("versions", Setup.versions), ("finish", Setup.finish), ("check", Setup.check)] {
        check(ok("/bin/sh", ["-n"], s), "\(name) parses")
    }
    check(ok("/usr/bin/plutil", ["-lint", "-s"], Setup.launchAgent), "the LaunchAgent")
    check(ok("/usr/sbin/visudo", ["-cqf"], Setup.sudoers), "the finished image's sudoers")
    check(!Setup.sudoers.contains("NOPASSWD: ALL") && Setup.sudoers.split(separator: "\n").count == 3, "nothing but prepare")
}

func testEnvironment() {
    let s = CommandServer(paths: GuestPaths(root: "/g")) { _ in }, a = Account(name: "u", home: "/h", shell: "/bin/zsh")
    var r = Run(argv: ["x"], env: ["HOME": "/host", "TMPDIR": "/host/tmp", "A": "1", "HTTPS_PROXY": "http://127.0.0.1:9", "OARBANK_WORK": "/host"],
                cwd: nil, proxy: true, out: false)
    var e = s.environment(r, out: "/g/out/1", account: a, tmp: "/t/")
    check(e["HOME"] == "/h" && e["USER"] == "u" && e["LOGNAME"] == "u" && e["TMPDIR"] == "/t/" && e["A"] == "1", "the guest's own session")
    check(e["OARBANK_WORK"] == "/g/work" && e["OARBANK_SCRATCH"] == "/g/scratch" && e["OARBANK_OUT"] == "/g/out/1", "the three directories")
    for k in ["http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"] { check(e[k] == "http://127.0.0.1:3128", k) }
    check(e["no_proxy"] == e["NO_PROXY"] && e["no_proxy"]!.contains("127.0.0.1"), "the loopback goes round the proxy")
    r.proxy = false
    r.env = ["PATH": "/x"]
    e = s.environment(r, out: "", account: a, tmp: "")
    check(e["http_proxy"] == nil && e["PATH"] == "/x", "no proxy without one; the caller's PATH")
}

/// Both ends of a copy, in this process: what the host said and what each end failed with.
func copy(_ from: String, _ to: WorkCopy, during: (() -> Void)? = nil) -> (said: [String], source: WorkSource?, error: String?) {
    var s: [Int32] = [-1, -1]
    socketpair(AF_UNIX, SOCK_STREAM, 0, &s)
    let done = DispatchSemaphore(value: 0)
    Thread.detachNewThread {
        let c = Channel(s[1])
        do {
            _ = try c.receive()                                  // sync
            try to.receive(c)
        } catch { c.send(.fail, Data("\(error)".utf8)) }
        close(s[1])
        done.signal()
    }
    var said = [String](), source: WorkSource?, error: String?
    during?()
    do {
        source = try WorkSource(from)
        try source!.send(Channel(s[0])) { said.append($0) }
    } catch let e { error = "\(e)" }
    close(s[0])
    done.wait()
    return (said, source, error)
}

func command(_ argv: [String]) -> (status: Int32, out: String) {
    let p = Process(), o = Pipe()
    p.executableURL = URL(fileURLWithPath: argv[0])
    p.arguments = Array(argv.dropFirst())
    (p.standardOutput, p.standardError) = (o, o)
    try! p.run()
    let d = o.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    return (p.terminationStatus, String(decoding: d, as: UTF8.self))
}

func testCopy() {
    let host = fresh("copy/h"), guest = top + "/copy/g", to = WorkCopy(guest)
    var st = stat(), gst = stat()
    func link(_ p: String) -> String? { try? FileManager.default.destinationOfSymbolicLink(atPath: p) }
    for d in ["a/b", "empty", "ro", ".grants", "guest-out", "broker", ".guest-3-ab", "a/broker"] {
        try! FileManager.default.createDirectory(atPath: host + "/" + d, withIntermediateDirectories: true)
        put(host + "/" + d + "/f", d)
    }
    unlink(host + "/empty/f")
    var big = Data(count: 9 << 20)
    big.withUnsafeMutableBytes { arc4random_buf($0.baseAddress!, $0.count) }
    try! big.write(to: URL(fileURLWithPath: host + "/a/big"))
    put(host + "/run", "#!/bin/sh")
    chmod(host + "/run", 0o755)
    put(host + "/none", "")
    put(host + "/Icon\r", "a name with a line's end")
    var t = [timespec(tv_sec: 1_600_000_000, tv_nsec: 123_456_789), timespec(tv_sec: 1_600_000_000, tv_nsec: 123_456_789)]
    utimensat(AT_FDCWD, host + "/run", &t, 0)
    utimensat(AT_FDCWD, host + "/a/b", &t, 0)
    symlink("a/big", host + "/rel")
    symlink("/etc/passwd", host + "/abs")
    symlink("nowhere", host + "/dangling")
    mkfifo(host + "/pipe", 0o644)
    chmod(host + "/ro/f", 0o444)
    chmod(host + "/ro", 0o555)
    put(host + "/secret", "x")
    chmod(host + "/secret", 0)

    var r = copy(host, to)
    check(r.error == nil && r.said == ["not copied to the guest: secret (Permission denied)"], "\(r.said) \(r.error ?? "")")
    let there = Set((try! FileManager.default.subpathsOfDirectory(atPath: guest)))
    check(there == ["a", "a/b", "a/b/f", "a/big", "a/broker", "a/broker/f", "empty", "ro", "ro/f", "run", "none", "Icon\r", "rel", "abs", "dangling"], "what is there: \(there)")
    check((try? Data(contentsOf: URL(fileURLWithPath: guest + "/a/big"))) == big && text(guest + "/a/b/f") == "a/b", "contents")
    check(link(guest + "/rel") == "a/big" && link(guest + "/abs") == "/etc/passwd" && link(guest + "/dangling") == "nowhere", "links as links")
    for p in ["run", "a/b", "ro", "ro/f", "a/big", "none"] {
        lstat(host + "/" + p, &st)
        lstat(guest + "/" + p, &gst)
        check(st.st_mode == gst.st_mode && st.st_mtimespec.tv_sec == gst.st_mtimespec.tv_sec && st.st_mtimespec.tv_nsec == gst.st_mtimespec.tv_nsec, "mode and time of \(p)")
    }

    // nothing changed: nothing is sent
    chmod(host + "/secret", 0o600)
    unlink(host + "/secret")
    r = copy(host, to)
    check(r.error == nil && r.source?.files == 0 && r.said.isEmpty, "nothing twice: \(r.source?.files ?? -1)")

    // what a command did to the copy is undone, however it hid it
    lstat(guest + "/a/b/f", &st)
    put(guest + "/a/b/f", "A/B")                                 // the same size ...
    var back = [st.st_atimespec, st.st_mtimespec]
    utimensat(AT_FDCWD, guest + "/a/b/f", &back, 0)              // ... and time
    unlink(guest + "/run")
    removeTree(guest + "/a/broker")
    symlink("/tmp", guest + "/a/broker")
    unlink(guest + "/rel")
    put(guest + "/rel", "x")
    removeTree(guest + "/empty")
    put(guest + "/empty", "a file")
    put(guest + "/new", "x")
    lchflags(guest + "/new", UInt32(UF_IMMUTABLE))
    mkdir(guest + "/locked", 0o700)
    put(guest + "/locked/x", "x")
    chmod(guest + "/locked", 0)
    // and the host's own changes: deleted, renamed, a file that became a directory, new contents under an old time
    unlink(host + "/abs")
    rename(host + "/a/big", host + "/a/bigger")
    unlink(host + "/none")
    mkdir(host + "/none", 0o755)
    put(host + "/none/x", "x")
    put(host + "/run", "#!/bin/zs")
    utimensat(AT_FDCWD, host + "/run", &t, 0)
    r = copy(host, to)
    check(r.error == nil && r.source?.files == 5, "only what differs: \(r.source?.files ?? -1) \(r.error ?? "")")
    let diff = command(["/usr/bin/diff", "-r", "-x", "pipe", "-x", ".grants", "-x", "guest-out", "-x", ".guest-3-ab", host + "/a", guest + "/a"])
    check(diff.status == 0, "the host's state again: \(diff.out)")
    check(text(guest + "/run") == "#!/bin/zs" && text(guest + "/none/x") == "x" && link(guest + "/rel") == "a/big", "files, directories and links")
    for gone in ["new", "locked", "abs", "a/big"] { check(lstat(guest + "/" + gone, &st) != 0, "\(gone) is gone") }
    check(text("/tmp/f") == nil && lstat(guest + "/a/broker", &st) == 0 && st.st_mode & S_IFMT == S_IFDIR, "a planted link is replaced, not written through")
    r = copy(host, WorkCopy(guest))
    check(r.error == nil && r.source?.files == 7, "an agent that restarted asks for every file: \(r.source?.files ?? -1)")

    // a file that is written all the while
    let stop = DispatchSemaphore(value: 0), stopped = DispatchSemaphore(value: 0)
    r = copy(host, to) {
        Thread.detachNewThread {
            let fd = open(host + "/log", O_WRONLY | O_CREAT | O_TRUNC, 0o644)
            var n = 0
            while stop.wait(timeout: .now()) != .success {
                writeAll(fd, Data(repeating: 97, count: 100_000))
                n += 1
                if n % 7 == 0 { ftruncate(fd, 10) }
            }
            close(fd)
            stopped.signal()
        }
        usleep(50_000)
    }
    stop.signal()
    stopped.wait()
    check(r.error == nil && text(guest + "/a/b/f") == "a/b" && text(guest + "/none/x") == "x", "a changing file harms nothing beside it: \(r.error ?? "")")
    r = copy(host, to)
    check(r.error == nil && FileManager.default.contentsEqual(atPath: host + "/log", andPath: guest + "/log"), "and is right once it rests")

    // the guest refuses what would lead out, from a host that is wrong
    func offer(_ paths: [(String, WorkEntry.Kind)]) -> String? {
        var s: [Int32] = [-1, -1]
        socketpair(AF_UNIX, SOCK_STREAM, 0, &s)
        defer { s.forEach { close($0) } }
        lstat(host, &st)
        let list = paths.map { p -> WorkEntry in
            var e = WorkEntry("x", st)!
            (e.path, e.type, e.target) = (p.0, p.1, p.1 == .link ? "/tmp" : nil)
            return e
        }
        let c = Channel(s[0])
        try! c.must(.list, json: list)
        try! c.must(.listEnd)
        shutdown(s[0], SHUT_WR)
        return throwsError { try WorkCopy(fresh("copy/refuse")).receive(Channel(s[1])) }
    }
    for bad in ["/etc/x", "../x", "a/../../x", "", "a//b", ".", "x\u{0}y"] { check(offer([(bad, .file)])?.contains("outside the work directory") == true, "refused: \(bad)") }
    check(offer([("l", .link), ("l/x", .file)])?.contains("outside") == true, "through a link")
    check(offer([("nowhere/x", .file)])?.contains("outside") == true, "in a directory it did not name")
    chmod(host + "/ro", 0o755)
    chmod(guest + "/ro", 0o755)
}

func testSignature() {
    // an app as Xcode leaves it: a framework with its relative links, a script signed in its attributes, sealed resources
    let host = fresh("signed/h"), app = host + "/T.app/Contents", fw = app + "/Frameworks/F.framework"
    for d in [app + "/MacOS", app + "/Resources/en.lproj", app + "/Helpers", fw + "/Versions/A/Resources"] {
        try! FileManager.default.createDirectory(atPath: d, withIntermediateDirectories: true)
    }
    func info(_ exe: String, _ kind: String) -> String {
        """
        <?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict><key>CFBundleExecutable</key><string>\(exe)</string><key>CFBundleIdentifier</key><string>test.\(exe)</string>
        <key>CFBundlePackageType</key><string>\(kind)</string></dict></plist>
        """
    }
    try! FileManager.default.copyItem(atPath: me, toPath: app + "/MacOS/T")
    try! FileManager.default.copyItem(atPath: me, toPath: fw + "/Versions/A/F")
    put(app + "/Info.plist", info("T", "APPL"))
    put(fw + "/Versions/A/Resources/Info.plist", info("F", "FMWK"))
    put(app + "/Resources/en.lproj/x.strings", "x")
    put(app + "/Helpers/tool", "#!/bin/sh\n")
    chmod(app + "/Helpers/tool", 0o755)
    for (to, at) in [("A", "/Versions/Current"), ("Versions/Current/F", "/F"), ("Versions/Current/Resources", "/Resources")] { symlink(to, fw + at) }
    for p in [app + "/Helpers/tool", fw, host + "/T.app"] {
        let r = command(["/usr/bin/codesign", "--force", "--sign", "-", p])
        check(r.status == 0, "sign: \(r.out)")
    }
    func verify(_ p: String) -> (status: Int32, out: String) { command(["/usr/bin/codesign", "--verify", "--deep", "--strict", p]) }
    check(verify(host + "/T.app").status == 0, "signed: \(verify(host + "/T.app").out)")
    check(listxattr(app + "/Helpers/tool", nil, 0, 0) > 0, "a script's signature is in its attributes")
    let guest = top + "/signed/g", r = copy(host, WorkCopy(guest))
    check(r.error == nil && verify(guest + "/T.app").status == 0, "the copy's signature holds: \(verify(guest + "/T.app").out)")
    put(guest + "/T.app/Contents/Resources/en.lproj/x.strings", "y")
    check(verify(guest + "/T.app").status != 0, "and would not, had it changed")
}

func testExec() {
    let s = Session("exec")
    defer { s.end() }
    // first commands together: one guest
    let first = (0..<6).map { i in s.start(["sh", "-c", "echo \(i)"]) }
    let answers = first.map { $0.1() }
    check(answers.enumerated().allSatisfy { $1.0 == 0 && $1.1 == Data("\($0)\n".utf8) }, "all answered: \(answers.map(\.2))")
    check(s.starts == 1, "one guest was started, not \(s.starts)")

    // any byte, both ways, more than every window and pipe
    var bytes = Data(count: 13 << 20)
    bytes.withUnsafeMutableBytes { arc4random_buf($0.baseAddress!, $0.count) }
    let r = s.run(["cat"], stdin: bytes)
    check(r.status == 0 && r.out == bytes, "13 MB through cat")
    var x = s.sh("echo out; echo err >&2; exit 7")
    check(x.status == 7 && x.out == "out\n" && x.err == "err\n", "output, error and status: \(x)")
    x = s.sh("kill -TERM $$")
    check(x.status == 143, "a signal: \(x)")
    x = s.sh("exit 125")
    check(x.status == 125 && x.err.isEmpty, "its own 125 has no line of ours")
    check(s.run(["no-such-program"]).status == 127 && s.run(["/etc/hosts"]).status == 126, "not found, not executable")
    check(s.run(["wc", "-c"]).out == Data("       0\n".utf8), "an empty input ends")
    check(s.run(["true"], stdin: bytes).status == 0, "an input nobody reads")

    // where it runs
    put(s.work + "/data", "from the host")
    mkdir(s.work + "/sub", 0o755)
    x = s.sh("pwd -P; cat \"$OARBANK_WORK/data\"; echo kept > f")
    check(x.out == "\(s.root)/scratch\nfrom the host", "it starts in the scratch directory: \(x)")
    check(s.sh("cat \"$OARBANK_SCRATCH/f\"").out == "kept\n", "which lasts from command to command")
    check(s.sh("pwd -P", ["--cwd", "sub"]).out == s.root + "/work/sub\n" && s.sh("pwd -P", ["--cwd", "."]).out == s.root + "/work\n", "or in the work directory's copy")
    check(s.sh("true", ["--cwd", "nowhere"]).status == 126, "a directory that is not there")
    x = s.sh("echo mine > \"$OARBANK_WORK/data\" && rm -r \"$OARBANK_WORK/sub\" && echo ok")
    check(x.out == "ok\n" && text(s.work + "/data") == "from the host" && access(s.work + "/sub", F_OK) == 0, "a command writes in its copy only")
    put(s.work + "/later", "built since")
    check(s.sh("cat data later; ls -d sub", ["--cwd", "."]).out == "from the hostbuilt sincesub\n", "the next one finds the host's state")
    put(s.work + "/env.json", #"{"GREETING": "hi there"}"#)
    check(s.sh("echo \"$GREETING\"; echo \"${GUEST_ROOT-none}\"", ["--env-file", s.work + "/env.json"]).out == "hi there\nnone\n", "its environment, nothing of ours")

    // files
    let out = ["--out", s.work + "/guest-out", "--out-report", s.work + "/report.json"]
    x = s.sh("cd \"$OARBANK_OUT\"; mkdir -p r/d; head -c 3000000 /dev/zero > r/d/big; echo x > r/x; chmod +x r/x; ln -s /etc/passwd l; mkfifo p; exit 3", out)
    let report = try! JSONDecoder().decode(OutReport.self, from: Data(text(s.work + "/report.json")!.utf8))
    check(x.status == 3 && report.exit_code == 3 && !report.timed_out && report.out == ["r/d/big", "r/x"] && report.out_refused == ["l", "p"], "the report: \(report)")
    check(text(s.work + "/guest-out/r/d/big")?.utf8.count == 3_000_000 && access(s.work + "/guest-out/r/x", X_OK) == 0, "the files")
    x = s.sh("ls \"$OARBANK_OUT\"", out)
    check(x.out.isEmpty, "each command has an empty one")

    // time
    let t0 = Date()
    x = s.sh("cd \"$OARBANK_OUT\"; echo partial > log; sleep 7711 & (setsid 2>/dev/null; sleep 7712) & sleep 7713", ["--timeout-s", "1"] + out)
    let late = try! JSONDecoder().decode(OutReport.self, from: Data(text(s.work + "/report.json")!.utf8))
    check(x.status == 124 && x.err.contains("ran out of time") && late.timed_out && late.out == ["log"], "out of time: \(x) \(late)")
    check(Date().timeIntervalSince(t0) < 8 && gone("^sleep 771[123]"), "and dead with what it started")

    // a killed exec takes its command along, also while the command reads nothing and the input is full
    for (i, input) in [Data(), bytes].enumerated() {
        let (p, end) = s.start(["sh", "-c", "sleep 772\(i); true"], stdin: input)
        let until = Date(timeIntervalSinceNow: 5)
        while !alive("^sleep 772\(i)") && Date() < until { usleep(50_000) }
        check(alive("^sleep 772\(i)"), "it runs")
        kill(p.processIdentifier, SIGKILL)
        _ = end()
        check(gone("^sleep 772\(i)"), "killed with its exec (\(i))")
    }
    // what a command leaves in the background does not hold it
    let t1 = Date()
    let left = Int32(s.sh("sleep 60 & echo $!").out.trimmingCharacters(in: .newlines)) ?? 0
    check(left > 1 && kill(left, 0) == 0 && Date().timeIntervalSince(t1) < 5, "a background process")
    if left > 1 { kill(left, SIGKILL) }

    // one guest for the attempt
    let other = s.run(["true"], network: "allowlist")
    check(other.status == 125 && other.err.contains("cannot change"), "another network: \(other)")
    check(s.starts == 1, "still the one guest")
    s.end()
    x = s.sh("true")
    check(x.status == 125 && x.err.contains("ended earlier"), "a guest that ended is not replaced behind the job's back: \(x)")
}

func testFailedStart() {
    let s = Session("fails")
    defer { s.end() }
    s.env["GUEST_FAILS"] = "1"
    let both = [s.start(["true"]), s.start(["true"])].map { $0.1() }
    check(both.allSatisfy { $0.0 == 125 && $0.2.contains("no guest today") }, "everyone who waits is told why: \(both)")
    s.env["GUEST_FAILS"] = nil
    check(s.run(["true"]).status == 0, "the next command tries again")
    let old = Session("old")
    defer { old.end() }
    old.env["GUEST_OLD"] = "1"
    let was = old.run(["true"])
    check(was.status == 125 && was.err.contains("rebuild the image") && was.err.contains("protocol 1"), "an image from before: \(was)")
    let peer = Session("ends")
    defer { peer.end() }
    check(peer.run(["true"]).status == 0, "a guest")
    let (_, end) = peer.start(["sh", "-c", "sleep 5"])
    usleep(500_000)
    peer.end()
    let r = end()
    check(r.0 == 125 && r.2.contains("the guest ended"), "a guest that ends under a command: \(r)")
}

@main
enum Tests {
    static func main() {
        signal(SIGPIPE, SIG_IGN)
        let args = Array(CommandLine.arguments.dropFirst())
        if args.first == "owner" { playOwner(Array(args.dropFirst())) }
        if args.first == "exec" { playExec(Array(args.dropFirst())) }
        for (name, t) in [("frames", testFrames), ("dead network", testDeadNetwork), ("arguments", testArguments), ("out files", testOutFiles),
                          ("setup", testSetup), ("work directory", testCopy), ("signatures", testSignature), ("environment", testEnvironment), ("exec", testExec), ("failed starts", testFailedStart)] {
            let before = failures
            t()
            print("\(failures == before ? "ok  " : "FAIL") \(name)")
        }
        removeTree(top)
        print("\(checks) checks, \(failures) failed")
        exit(failures == 0 ? 0 : 1)
    }
}
