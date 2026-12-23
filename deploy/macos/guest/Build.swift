// `build`: make an image from Apple's restore image and this Mac's Xcode, with nobody at a screen (docs/design/macos-guests.md,
// D76). Started as root by `oarbank-node macos-guest build`, which has checked the Mac and the arguments. Everything
// happens in a directory beside the finished images, whose name no image can have; it becomes the image by a rename,
// after a clone of it has started and answered as a job would find it.
import Foundation
import Virtualization

final class Build {
    private let o: BuildOptions
    private let staging: String
    private let began = Date()
    private var machine: Machine?
    private var fetching: Download?
    private let held: Int32

    private init(_ o: BuildOptions) throws {
        self.o = o
        staging = "\(o.guests)/.build-\(o.name)"
        held = open("\(o.guests)/.lock", O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard held >= 0, flock(held, LOCK_EX | LOCK_NB) == 0 else { throw WireError("another image is being built") }
    }

    static func run(_ o: BuildOptions) -> Never {
        // the whole of it takes most of an hour: the Mac stays awake for it
        let awake = ProcessInfo.processInfo.beginActivity(options: [.idleSystemSleepDisabled, .userInitiated],
                                                               reason: "building a macOS guest image")
        do {
            let b = try Build(o)
            let sources = [SIGINT, SIGTERM, SIGHUP].map { s -> DispatchSourceSignal in
                signal(s, SIG_IGN)
                let source = DispatchSource.makeSignalSource(signal: s, queue: .global())
                source.setEventHandler {
                    b.say("stopped; nothing is left behind")
                    b.discard()
                    exit(128 + s)
                }
                source.resume()
                return source
            }
            Thread.detachNewThread {
                do { try b.build() } catch {
                    b.say("failed: \(error)")
                    b.discard()
                    exit(1)
                }
                withExtendedLifetime((sources, awake)) { exit(0) }
            }
            dispatchMain()
        } catch {
            FileHandle.standardError.write(Data("oarbank-macos-guest: \(error)\n".utf8))
            exit(1)
        }
    }

    private func say(_ s: String) {
        let t = Int(Date().timeIntervalSince(began))
        FileHandle.standardError.write(Data(String(format: "[%3d:%02d] %@\n", t / 60, t % 60, s).utf8))
    }

    private func discard() {
        fetching?.cancel()
        machine?.stop()
        removeTree(staging)
    }

    private func build() throws {
        guard #available(macOS 27.0, *) else { throw WireError("building an image needs macOS 27") }
        sweep()
        try needSpace()
        removeTree(staging)
        // root's alone until it is finished
        try FileManager.default.createDirectory(atPath: staging, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        let ipsw = try o.ipsw ?? download()
        let hardware = try install(ipsw)
        if o.ipsw == nil { unlink(ipsw) }
        try firstStart(hardware)
        try copyXcode()
        let runtimes = try simulators()
        let v = try guest(Setup.versions, 120, quiet: true).split(separator: "\n").map(String.init)
        guard v.count == 3 else { throw WireError("the guest does not say its versions: \(v)") }
        say("shutting the guest down")
        // the connection may end with the guest before the command does
        _ = try? guest(Setup.finish, 120, [Setup.sudoers], quiet: true)
        guard machine!.waitForStop(180) else { throw WireError("the guest did not shut down") }
        machine = nil
        try check(hardware, runtimes)
        let bytes = try allocated(hardware.disk) + allocated(hardware.nvram)
        try publish(ImageFile(name: o.name, build: buildID(), macos: v[0], macos_build: v[1], xcode: v[2], runtimes: runtimes,
                              built_at: Int(Date().timeIntervalSince1970), hardwareModel: hardware.hardwareModel,
                              machineIdentifier: hardware.machineIdentifier, bytes: bytes))
    }

    private func buildID() -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(identifier: "UTC")
        f.dateFormat = "yyyyMMddHHmm"
        return f.string(from: Date()) + "-" + String(format: "%04x", UInt16.random(in: 0...UInt16.max))
    }

    private func allocated(_ path: String) throws -> Int64 {
        var st = stat()
        guard lstat(path, &st) == 0 else { throw WireError("\(path): \(String(cString: strerror(errno)))") }
        return Int64(st.st_blocks) * 512
    }

    // ---------------------------------------------------------------- room

    /// Enough for macOS, Xcode and its simulators (the restore image is gone before Xcode comes): running out an hour in
    /// helps nobody.
    private func needSpace() throws {
        let need = UInt64(50 + 20 * o.platforms.count) << 30
        var fs = statfs()
        guard statfs(o.guests, &fs) == 0 else { throw WireError("\(o.guests): \(String(cString: strerror(errno)))") }
        let free = UInt64(fs.f_bavail) * UInt64(fs.f_bsize)
        guard free >= need else { throw WireError("the build needs \(need >> 30) GB free, there are \(free >> 30) GB") }
    }

    /// Replaced images whose last guest has ended by now.
    private func sweep() {
        for n in (try? FileManager.default.contentsOfDirectory(atPath: o.guests)) ?? [] where n.hasPrefix(".old-") {
            retire("\(o.guests)/\(n)")
        }
    }

    /// Delete a replaced image, unless a guest still runs from it: its clone would then count in full against its
    /// session's home, as no image would be left that it is a clone of.
    private func retire(_ dir: String) {
        let fd = open(dir + "/retired.json", O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
        defer { if fd >= 0 { close(fd) } }
        if fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) != 0 {
            say("the replaced image is in use; the next build or remove deletes it")
            return
        }
        removeTree(dir)
    }

    // ---------------------------------------------------------------- macOS

    private func download() throws -> String {
        let done = DispatchSemaphore(value: 0)
        var found: Result<VZMacOSRestoreImage, Error>?
        VZMacOSRestoreImage.fetchLatestSupported { r in
            found = r
            done.signal()
        }
        done.wait()
        guard case .success(let image) = found else {
            throw WireError("Apple names no restore image for this Mac: \(found.map { "\($0)" } ?? "")")
        }
        guard Setup.appleURL(image.url) else {
            throw WireError("the restore image is not at Apple's address: \(image.url)")
        }
        try supported(image)
        say("downloading macOS \(version(image)) from \(image.url.host ?? "")")
        let to = staging + "/restore.ipsw"
        let d = Download(image.url, to: to) { self.say("downloaded \($0)%") }
        fetching = d
        try d.wait()
        fetching = nil
        return to
    }

    private func version(_ i: VZMacOSRestoreImage) -> String {
        let v = i.operatingSystemVersion
        return "\(v.majorVersion).\(v.minorVersion)\(v.patchVersion > 0 ? ".\(v.patchVersion)" : "") (\(i.buildVersion))"
    }

    private func supported(_ i: VZMacOSRestoreImage) throws {
        guard i.operatingSystemVersion.majorVersion >= 27 else {
            throw WireError("macOS \(version(i)) cannot be set up without a person: the guest needs macOS 27")
        }
    }

    private func install(_ ipsw: String) throws -> MachineFiles {
        let loaded = DispatchSemaphore(value: 0)
        var result: Result<VZMacOSRestoreImage, Error>?
        VZMacOSRestoreImage.load(from: URL(fileURLWithPath: ipsw)) { r in
            result = r
            loaded.signal()
        }
        loaded.wait()
        guard case .success(let image) = result else {
            throw WireError("\(ipsw) is not a restore image: \(result.map { "\($0)" } ?? "")")
        }
        try supported(image)
        guard let need = image.mostFeaturefulSupportedConfiguration else {
            throw WireError("this Mac cannot run macOS \(version(image)) in a virtual machine")
        }
        let files = MachineFiles(disk: staging + "/disk.img", nvram: staging + "/nvram.bin", hardwareModel: need.hardwareModel.dataRepresentation,
                                 machineIdentifier: VZMacMachineIdentifier().dataRepresentation)
        let fd = open(files.disk, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
        guard fd >= 0, ftruncate(fd, off_t(o.diskGB) << 30) == 0 else {
            throw WireError("\(files.disk): \(String(cString: strerror(errno)))")
        }
        close(fd)
        _ = try VZMacAuxiliaryStorage(creatingStorageAt: URL(fileURLWithPath: files.nvram), hardwareModel: need.hardwareModel)
        say("installing macOS \(version(image))")
        let m = try start(files, nil)
        let done = DispatchSemaphore(value: 0)
        var failure: Error?
        var installer: VZMacOSInstaller?, progress: NSKeyValueObservation?
        m.queue.async {
            let i = VZMacOSInstaller(virtualMachine: m.vm, restoringFromImageAt: URL(fileURLWithPath: ipsw))
            var last = 0
            progress = i.progress.observe(\.fractionCompleted) { p, _ in
                let tenth = Int(p.fractionCompleted * 10)
                if tenth > last {
                    last = tenth
                    self.say("installed \(tenth * 10)%")
                }
            }
            installer = i
            i.install { r in
                if case .failure(let e) = r { failure = e }
                done.signal()
            }
        }
        done.wait()
        withExtendedLifetime((installer, progress)) {}
        if let e = failure { throw WireError("macOS does not install: \(e.localizedDescription)") }
        m.stop()
        machine = nil
        return files
    }

    /// The build's machine: on the Mac's NAT network, for the first login and what Xcode downloads.
    private func start(_ files: MachineFiles, _ options: VZMacOSVirtualMachineStartOptions?) throws -> Machine {
        let cpus = max(4, ProcessInfo.processInfo.activeProcessorCount / 2)
        let m = try Machine(files, memoryGB: 8, cpus: cpus, network: .nat(VZMACAddress(string: DeadNetwork.hardware)!), work: nil)
        machine = m
        if let o = options { try m.start(o) }
        return m
    }

    // ---------------------------------------------------------------- the first start

    private func firstStart(_ files: MachineFiles) throws {
        // for this start only: it lives in this process and in the environment of the ssh it starts, both root's. In
        // the image it is what macOS keeps for its automatic login, of an account nothing can log in to
        let password = (0..<4).map { _ in String(UInt64.random(in: .min ... .max), radix: 36) }.joined()
        let options = VZMacOSVirtualMachineStartOptions()
        try provision(options, password)
        say("first start")
        let m = try start(files, options)
        let ssh = FirstLogin(password: password)
        guard let ip = ssh.wait(600, alive: { !m.waitForStop(0) }) else {
            throw WireError("the guest's first login never answered")
        }
        try ssh.setUp(ip)
        try m.waitForAgent(300)
        try guest(Setup.automation, 120)
        say("Automation Mode needs no password")
    }

    private func provision(_ options: VZMacOSVirtualMachineStartOptions, _ password: String) throws {
        // the SDK of macOS 27 names these; a build with an older one (scripts/build-macos-guest.sh) runs guests but
        // makes no image
        #if OARBANK_SDK_27
        guard #available(macOS 27.0, *) else { throw WireError("building an image needs macOS 27") }
        let g = VZMacGuestProvisioningOptions()
        g.fullName = "Oarbank"
        g.username = Setup.user
        g.password = password
        g.logsInAutomatically = true
        g.enablesRemoteLogin = true
        try options.setGuestProvisioning(g)
        #else
        throw WireError("this oarbank-macos-guest was built without the macOS 27 SDK and cannot build an image")
        #endif
    }

    /// A shell script in the guest's graphical session: what it printed. Its messages go to the build's as they come.
    @discardableResult
    private func guest(_ script: String, _ limit: TimeInterval, _ args: [String] = [], stdin: Int32? = nil,
                       quiet: Bool = false) throws -> String {
        let c = try machine!.connect()
        defer { c.close() }
        var out = Data(), tail = Data()
        let run = Run(argv: ["/bin/sh", "-c", script, "sh"] + args, env: [:], cwd: nil, work: false, proxy: false, out: false)
        let end = try GuestClient(c.fd).run(run, stdin: stdin, timeout: limit) { isError, d in
            if !isError && out.count < 16 << 20 { out.append(d) }
            tail = (tail + d).suffix(4000)
            if !quiet { FileHandle.standardError.write(d) }
        }
        guard !end.timedOut, end.exit?.status == 0 else {
            let how = end.timedOut ? "ran out of time" : "failed (\(end.exit?.status ?? -1))"
            throw WireError("a step in the guest \(how): \(quiet ? String(decoding: tail, as: UTF8.self) : "see above")")
        }
        return String(decoding: out, as: UTF8.self)
    }

    // ---------------------------------------------------------------- Xcode and its simulators

    /// By a stream of tar: copied through a shared directory, Xcode's links and with them its signature break.
    private func copyXcode() throws {
        let x = URL(fileURLWithPath: o.xcode).resolvingSymlinksInPath()
        say("copying \(x.path)")
        let tar = Process(), pipe = Pipe()
        tar.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
        tar.arguments = ["-C", x.deletingLastPathComponent().path, "-cf", "-", "--", x.lastPathComponent]
        tar.standardInput = FileHandle.nullDevice
        tar.standardOutput = pipe
        try tar.run()
        try? pipe.fileHandleForWriting.close()
        defer { if tar.isRunning { tar.terminate() } }
        try guest(Setup.xcodeCopy, 3600, [x.lastPathComponent], stdin: pipe.fileHandleForReading.fileDescriptor)
        tar.waitUntilExit()
        guard tar.terminationStatus == 0 else { throw WireError("reading \(x.path) failed") }
        say("setting Xcode up")
        try guest(Setup.xcodeSetup, 3600)
    }

    private func simulators() throws -> [String] {
        for p in o.platforms {
            say("downloading the \(p.xcode) simulator")
            try guest("exec /usr/bin/xcodebuild -downloadPlatform \"$1\"", 3 * 3600, [p.xcode], quiet: true)
        }
        guard !o.platforms.isEmpty else { return [] }
        var found = [Setup.Runtime]()
        for _ in 0..<60 {
            found = try Setup.runtimes(Data(guest("exec /usr/bin/xcrun simctl list runtimes -j", 300, quiet: true).utf8))
            if o.platforms.allSatisfy({ p in found.contains { $0.name.hasPrefix(p.xcode) } }) { break }
            sleep(5)
        }
        for p in o.platforms where !found.contains(where: { $0.name.hasPrefix(p.xcode) }) {
            throw WireError("no usable \(p.xcode) simulator after its download")
        }
        for r in found {
            say("starting \(r.deviceName) with \(r.name) once")
            let device = try Setup.device(Data(guest("exec /usr/bin/xcrun simctl list devices -j", 300, quiet: true).utf8), for: r)
            try guest(Setup.warm, 3600, [r.identifier, r.deviceType, r.deviceName, device ?? ""], quiet: true)
        }
        return found.map(\.name)
    }

    // ---------------------------------------------------------------- the end

    /// Start a clone as a job's guest starts, without a network, and look at it from inside.
    private func check(_ files: MachineFiles, _ runtimes: [String]) throws {
        say("checking a clone")
        var clone = files
        clone.disk = staging + "/check.img"
        clone.nvram = staging + "/check.bin"
        for (a, b) in [(files.disk, clone.disk), (files.nvram, clone.nvram)] {
            guard clonefile(a, b, UInt32(CLONE_NOFOLLOW)) == 0 else {
                throw WireError("clone: \(String(cString: strerror(errno)))")
            }
        }
        let m = try Machine(clone, memoryGB: 8, cpus: 4, network: .none, work: nil)
        machine = m
        try m.start()
        try m.waitForAgent(240)
        let c = try m.connect()
        defer { c.close() }
        try GuestClient(c.fd).prepare(Prepare(network: .none, work: false))
        try guest(Setup.check, 120)
        if !runtimes.isEmpty {
            let found = try Setup.runtimes(Data(guest("exec /usr/bin/xcrun simctl list runtimes -j", 300, quiet: true).utf8)).map(\.name)
            guard Set(found) == Set(runtimes) else {
                throw WireError("a clone has the simulators \(found), not \(runtimes)")
            }
        }
        m.stop()
        machine = nil
        unlink(clone.disk)
        unlink(clone.nvram)
    }

    private func publish(_ facts: ImageFile) throws {
        for f in ["disk.img", "nvram.bin"] {
            let path = staging + "/" + f
            let fd = open(path, O_RDONLY | O_CLOEXEC)
            guard fd >= 0, chmod(path, 0o644) == 0, fcntl(fd, F_FULLFSYNC) == 0 else {
                throw WireError("\(path): \(String(cString: strerror(errno)))")
            }
            close(fd)
        }
        let e = JSONEncoder()
        e.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let json = staging + "/image.json"
        try e.encode(facts).write(to: URL(fileURLWithPath: json), options: .atomic)
        chmod(json, 0o644)
        chmod(staging, 0o755)
        let to = "\(o.guests)/\(o.name)"
        if rename(staging, to) != 0 {
            // an image of this name exists: the two change places in one step, and the old one goes once unused
            guard renamex_np(staging, to, UInt32(RENAME_SWAP)) == 0 else {
                throw WireError("\(to): \(String(cString: strerror(errno)))")
            }
            let old = "\(o.guests)/.old-\(o.name)-\(getpid())"
            rename(staging + "/image.json", staging + "/retired.json")
            rename(staging, old)
            retire(old)
        }
        let holds = (["macOS \(facts.macos)", "Xcode \(facts.xcode)"] + facts.runtimes).joined(separator: ", ")
        say("image \(facts.name) \(facts.build): \(holds), \(facts.bytes >> 30) GB")
    }
}

/// A download that follows no redirect away from Apple's address and goes on where it stopped when the network fails.
private final class Download: NSObject, URLSessionDownloadDelegate {
    private let to: String, url: URL, progress: (Int) -> Void
    private let done = DispatchSemaphore(value: 0)
    private var failure: Error?, last = 0, tries = 0
    private var session: URLSession?

    init(_ url: URL, to: String, progress: @escaping (Int) -> Void) {
        (self.url, self.to, self.progress) = (url, to, progress)
    }

    func wait() throws {
        let c = URLSessionConfiguration.ephemeral
        c.waitsForConnectivity = true
        let s = URLSession(configuration: c, delegate: self, delegateQueue: nil)
        session = s
        s.downloadTask(with: url).resume()
        done.wait()
        s.invalidateAndCancel()
        if let e = failure { throw WireError("the download failed: \(e.localizedDescription)") }
    }

    /// Give it up, and with it the system's partial file, which would otherwise stay in root's temporary directory.
    func cancel() {
        tries = .max
        session?.invalidateAndCancel()
        _ = done.wait(timeout: .now() + 5)
    }

    func urlSession(_ s: URLSession, task: URLSessionTask, willPerformHTTPRedirection r: HTTPURLResponse, newRequest q: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(q.url.map(Setup.appleURL) == true ? q : nil)
    }

    func urlSession(_ s: URLSession, downloadTask t: URLSessionDownloadTask, didWriteData _: Int64, totalBytesWritten n: Int64,
                    totalBytesExpectedToWrite all: Int64) {
        guard all > 0, n * 10 / all > last else { return }
        last = Int(n * 10 / all)
        progress(last * 10)
    }

    func urlSession(_ s: URLSession, downloadTask t: URLSessionDownloadTask, didFinishDownloadingTo f: URL) {
        let code = (t.response as? HTTPURLResponse)?.statusCode ?? 0
        guard code == 200 || code == 206 else {
            failure = WireError("the server answered \(code)")
            return
        }
        do { try FileManager.default.moveItem(at: f, to: URL(fileURLWithPath: to)) } catch { failure = error }
    }

    func urlSession(_ s: URLSession, task: URLSessionTask, didCompleteWithError e: Error?) {
        if let e = e as NSError?, tries < 10, let resume = e.userInfo[NSURLSessionDownloadTaskResumeData] as? Data {
            tries += 1
            sleep(5)
            return s.downloadTask(withResumeData: resume).resume()
        }
        failure = failure ?? e
        done.signal()
    }
}

/// The one login over the network a guest ever has: macOS made its account with remote login on, and this puts the
/// agent in. ssh asks this program for the password (SSH_ASKPASS), which finds it in its environment: root's, for the
/// seconds this takes, and in no argument or file.
struct FirstLogin {
    static let variable = "OARBANK_GUEST_ASKPASS"
    let password: String

    /// The guest's address once it lets the user in.
    func wait(_ limit: TimeInterval, alive: () -> Bool) -> String? {
        let until = Date(timeIntervalSinceNow: limit)
        while Date() < until && alive() {
            let leases = (try? String(contentsOfFile: "/var/db/dhcpd_leases", encoding: .utf8)) ?? ""
            if let ip = Setup.leasedAddress(leases, hardware: DeadNetwork.hardware), ssh(ip, "exec /usr/bin/true", nil).status == 0 {
                return ip
            }
            sleep(3)
        }
        return nil
    }

    func setUp(_ ip: String) throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("oarbank-guest-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: tmp) }
        try Data(Setup.root.utf8).write(to: tmp.appendingPathComponent("root.sh"))
        try Data(Setup.launchAgent.utf8).write(to: tmp.appendingPathComponent("agent.plist"))
        // the agent the package put beside this program
        let agent = URL(fileURLWithPath: programPath()).deletingLastPathComponent().appendingPathComponent("oarbank-guest-agent")
        try FileManager.default.copyItem(at: agent, to: tmp.appendingPathComponent("agent"))
        let tar = Process(), pipe = Pipe()
        tar.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
        tar.arguments = ["-C", tmp.path, "-cf", "-", "root.sh", "agent.plist", "agent"]
        tar.standardOutput = pipe
        try tar.run()
        let files = pipe.fileHandleForReading.readDataToEndOfFile()
        tar.waitUntilExit()
        guard tar.terminationStatus == 0 else { throw WireError("cannot pack the guest's agent") }
        let r = ssh(ip, Setup.firstLogin, Data((password + "\n").utf8) + files)
        guard r.status == 0 else { throw WireError("the guest's first set-up failed (\(r.status)): \(r.output)") }
    }

    private func ssh(_ ip: String, _ command: String, _ input: Data?) -> (status: Int32, output: String) {
        let p = Process(), out = Pipe(), inp = Pipe()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/ssh")
        // a machine made minutes ago has no key anyone could know
        p.arguments = ["-F", "/dev/null", "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1", "-o", "StrictHostKeyChecking=no",
                       "-o", "UserKnownHostsFile=/dev/null", "-o", "GlobalKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=5",
                       "-o", "ServerAliveInterval=10", "\(Setup.user)@\(ip)", command]
        p.environment = ["PATH": "/usr/bin:/bin", "HOME": "/var/root", "DISPLAY": "none", "SSH_ASKPASS": programPath(),
                         "SSH_ASKPASS_REQUIRE": "force", Self.variable: password]
        p.standardOutput = out
        p.standardError = out
        p.standardInput = inp
        do { try p.run() } catch { return (127, "\(error.localizedDescription)") }
        let input = input ?? Data()
        Thread.detachNewThread {
            writeAll(inp.fileHandleForWriting.fileDescriptor, input)
            try? inp.fileHandleForWriting.close()
        }
        let text = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return (p.terminationStatus, String(decoding: text.suffix(4000), as: UTF8.self).replacingOccurrences(of: password, with: "…"))
    }
}
