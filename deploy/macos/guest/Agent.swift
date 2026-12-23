// oarbank-guest-agent: the program inside a macOS guest (docs/design/macos-guests.md). A LaunchAgent limited to Aqua
// starts it in the console user's graphical session, the one place where Xcode's test runner finds its services, so
// what it starts runs there too. It answers on the virtio socket only, which nothing but the host can reach. The image
// build installs it; one image keeps the agent it was built with.
//
//   oarbank-guest-agent                               serve (the LaunchAgent)
//   oarbank-guest-agent prepare NETWORK yes|no        root's part, once per guest: mount the work directory (yes) and
//                                                     set the network up. The one thing the user's sudo allows.
import Darwin
import Foundation

func socketAddress(port: UInt32, cid: UInt32) -> [UInt8] {
    // struct sockaddr_vm (sys/vsock.h, which Swift's Darwin module leaves out): length, family, reserved, port, cid
    var a: [UInt8] = [12, UInt8(AF_VSOCK), 0, 0]
    withUnsafeBytes(of: port) { a.append(contentsOf: $0) }
    withUnsafeBytes(of: cid) { a.append(contentsOf: $0) }
    return a
}

func vsock(_ call: (Int32, UnsafePointer<sockaddr>, socklen_t) -> Int32, port: UInt32, cid: UInt32) -> Int32 {
    let fd = socket(AF_VSOCK, SOCK_STREAM, 0)
    guard fd >= 0 else { return -1 }
    let a = socketAddress(port: port, cid: cid)
    let r = a.withUnsafeBytes { call(fd, $0.baseAddress!.assumingMemoryBound(to: sockaddr.self), socklen_t(a.count)) }
    if r != 0 {
        close(fd)
        return -1
    }
    return fd
}

/// The guest's loopback port of the attempt's proxy: each connection goes to the host over the virtio socket. In a
/// guest without a proxy nothing listens on the host's side, and the connection ends.
enum Forwarder {
    private static var started = false
    private static let lock = NSLock()

    static func start() throws {
        lock.lock()
        defer { lock.unlock() }
        if started { return }
        let s = socket(AF_INET, SOCK_STREAM, 0)
        var on: Int32 = 1
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, 4)
        var a = sockaddr_in()
        a.sin_family = sa_family_t(AF_INET)
        a.sin_port = UInt16(Wire.proxyPort).bigEndian
        a.sin_addr.s_addr = inet_addr("127.0.0.1")
        let r = withUnsafePointer(to: &a) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard r == 0, listen(s, 128) == 0 else {
            close(s)
            throw WireError("the proxy's port \(Wire.proxyPort): \(String(cString: strerror(errno)))")
        }
        started = true
        Thread.detachNewThread {
            while true {
                let c = accept(s, nil, nil)
                if c < 0 { usleep(10_000); continue }
                Thread.detachNewThread {
                    let host = vsock(connect, port: Wire.proxyPort, cid: 2)     // VMADDR_CID_HOST
                    if host >= 0 { bridge(c, host) }
                    close(c)
                    if host >= 0 { close(host) }
                }
            }
        }
    }
}

@main
enum Agent {
    static func main() {
        signal(SIGPIPE, SIG_IGN)
        let args = CommandLine.arguments
        if args.count == 4, args[1] == "prepare", let n = Network(rawValue: args[2]), ["yes", "no"].contains(args[3]) {
            do { try Root.prepare(n, work: args[3] == "yes") } catch {
                FileHandle.standardError.write(Data("\(error)\n".utf8))
                exit(1)
            }
            exit(0)
        }
        guard args.count == 1, getuid() != 0 else {
            FileHandle.standardError.write(Data("usage: oarbank-guest-agent (in a macOS guest's graphical session)\n".utf8))
            exit(2)
        }
        let s = vsock(bind, port: Wire.agentPort, cid: UInt32.max)              // VMADDR_CID_ANY
        guard s >= 0, listen(s, 16) == 0 else {
            FileHandle.standardError.write(Data("no virtio socket: \(String(cString: strerror(errno)))\n".utf8))
            exit(1)
        }
        let server = CommandServer { p in
            let r = tool(["/usr/bin/sudo", "-n", CommandLine.arguments[0], "prepare", p.network.rawValue, p.work ? "yes" : "no"])
            guard r.status == 0 else {
                throw WireError("the guest's set-up: \(r.output.trimmingCharacters(in: .whitespacesAndNewlines))")
            }
            if p.network == .allowlist { try Forwarder.start() }
        }
        while true {
            let c = accept(s, nil, nil)
            if c < 0 { usleep(10_000); continue }
            Thread.detachNewThread {
                server.serve(c)
                close(c)
            }
        }
    }
}

/// Run a tool of the system: its status and what it printed, both streams together.
@discardableResult
func tool(_ argv: [String]) -> (status: Int32, output: String) {
    let p = Process(), pipe = Pipe()
    p.executableURL = URL(fileURLWithPath: argv[0])
    p.arguments = Array(argv.dropFirst())
    p.standardOutput = pipe
    p.standardError = pipe
    p.standardInput = FileHandle.nullDevice
    do { try p.run() } catch { return (127, "\(argv[0]): \(error.localizedDescription)") }
    let out = pipe.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    return (p.terminationStatus, String(decoding: out, as: UTF8.self))
}

/// What needs root in the guest. Fixed commands only: the user's sudo may start nothing else.
enum Root {
    static func prepare(_ network: Network, work: Bool) throws {
        guard geteuid() == 0 else { throw WireError("prepare is root's") }
        if work { try mountWork(GuestPaths().work) }
        switch network {
        case .none: break
        case .allowlist: try deadNetwork()
        case .open: try natNetwork()
        }
    }

    static func must(_ argv: [String]) throws {
        let r = tool(argv)
        // networksetup reports most errors on standard output with status 0
        if r.status != 0 || r.output.contains("** Error") || r.output.contains("is not a recognized") {
            throw WireError("\(argv.joined(separator: " ")): \(r.output.trimmingCharacters(in: .whitespacesAndNewlines))")
        }
    }

    /// The work directory at a path of its own: the automatic mount point of macOS has spaces in it.
    static func mountWork(_ dir: String) throws {
        var fs = statfs()
        let mounted = { statfs(dir, &fs) == 0 && withUnsafeBytes(of: fs.f_mntonname) {
            String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }.hasSuffix(dir) }
        if mounted() { return }
        try must(["/sbin/mount_virtiofs", "-r", Wire.workTag, dir])
        guard mounted() else { throw WireError("\(dir) is not mounted") }
    }

    /// The network device that leads nowhere (DeadNetwork.swift): a fixed address and a router that answers its lookup
    /// and nothing more, so that macOS counts itself connected, with the proxy for what follows the system's settings.
    static func deadNetwork() throws {
        let name = try service()
        try must(["/usr/sbin/networksetup", "-setmanual", name, DeadNetwork.guest, "255.255.255.0", DeadNetwork.router])
        try must(["/usr/sbin/networksetup", "-setv6off", name])
        try must(["/usr/sbin/networksetup", "-setdnsservers", name, DeadNetwork.router])
        try must(["/usr/sbin/networksetup", "-setwebproxy", name, "127.0.0.1", "\(Wire.proxyPort)"])
        try must(["/usr/sbin/networksetup", "-setsecurewebproxy", name, "127.0.0.1", "\(Wire.proxyPort)"])
        try must(["/usr/sbin/networksetup", "-setproxybypassdomains", name, "localhost", "127.0.0.1", "*.local"])
        try waitForRoute()
    }

    /// NAT: a new device of this guest's own, which macOS configures by DHCP once it has a service.
    static func natNetwork() throws {
        _ = try service()
        try waitForRoute()
    }

    /// The network service of the guest's one Ethernet device, made when macOS has none for it yet.
    static func service() throws -> String {
        for _ in 0..<20 {
            tool(["/usr/sbin/networksetup", "-detectnewhardware"])
            var devices = Set<String>()
            var list: UnsafeMutablePointer<ifaddrs>?
            if getifaddrs(&list) == 0 {
                var p = list
                while let i = p {
                    devices.insert(String(cString: i.pointee.ifa_name))
                    p = i.pointee.ifa_next
                }
                freeifaddrs(list)
            }
            let order = tool(["/usr/sbin/networksetup", "-listnetworkserviceorder"]).output
            if let s = networkService(order, present: devices) { return s }
            sleep(1)
        }
        throw WireError("macOS made no network service for the guest's device")
    }

    static func waitForRoute() throws {
        for _ in 0..<60 {
            if tool(["/sbin/route", "-n", "get", "default"]).output.contains("interface:") { return }
            usleep(500_000)
        }
        throw WireError("the guest's network has no route")
    }
}
