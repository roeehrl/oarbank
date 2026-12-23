// `serve`: the process that owns an attempt's guest. The first `exec` starts it; nothing ends it but the guest's end
// or the helper, which kills every process of the account when the lease ends (host-sessions.md, D67).
import Foundation
import Virtualization

enum Serve {
    static func log(_ s: String) { FileHandle.standardError.write(Data("\(s)\n".utf8)) }

    static func run(_ g: GuestOptions) -> Never {
        var owner: Owner?
        do {
            let home = try GuestHome(home: ProcessInfo.processInfo.environment["HOME"] ?? "")
            let o = try Owner(home, g.attach)
            owner = o
            o.start()
            let machine = try boot(g, home)
            FileManager.default.createFile(atPath: home.started, contents: nil)
            o.ready { try machine.connect() }
            log("the guest runs")
            withExtendedLifetime(machine) { dispatchMain() }
        } catch {
            log("\(error)")
            // whoever waits is told why, then the next command may try again with a fresh clone
            owner?.failed("\(error)")
            sleep(2)
            if owner != nil, let home = try? GuestHome(home: ProcessInfo.processInfo.environment["HOME"] ?? "") {
                for f in [home.disk, home.nvram] { unlink(f) }
            }
            exit(1)
        }
    }

    /// Virtualization makes the guest's identity a key in the account's keychain, and a pool's account, which never
    /// logged in, has none: the guest then does not start ("Unable to access security information"). So a session
    /// without a login keychain gets one: empty, its random password kept nowhere, unlocked, and gone with the home. One
    /// that the module made is left alone. `security` reads its commands from a pipe, so the password
    /// is in no process's arguments.
    private static func haveLoginKeychain(home: String) throws {
        if try security(["login-keychain"]).status == 0 { return }
        let dir = home + "/Library/Keychains", name = dir + "/login.keychain"      // macOS knows it by this name
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let password = (0 ..< 32).map { _ in String(format: "%02x", UInt8.random(in: 0 ... 255)) }.joined()
        let made = try security(["-i"], """
            create-keychain -p \(password) "\(name)"
            set-keychain-settings "\(name)"
            unlock-keychain -p \(password) "\(name)"

            """)
        guard try security(["login-keychain"]).status == 0 else {
            throw WireError("the session has no login keychain and none can be made: \(made.said.prefix(300))")
        }
    }

    private static func security(_ args: [String], _ commands: String = "") throws -> (status: Int32, said: String) {
        let p = Process(), input = Pipe(), said = Pipe()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/security")
        p.arguments = args
        p.standardInput = input
        p.standardOutput = said
        p.standardError = said
        try p.run()
        input.fileHandleForWriting.write(Data(commands.utf8))
        try? input.fileHandleForWriting.close()
        let out = String(decoding: said.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        p.waitUntilExit()
        return (p.terminationStatus, out)
    }

    private static func boot(_ g: GuestOptions, _ home: GuestHome) throws -> Machine {
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: g.work, isDirectory: &isDir), isDir.boolValue else {
            throw WireError("\(g.work) is not a directory")
        }
        let image = try InstalledImage(g.image)
        let files = try image.clone(disk: home.disk, nvram: home.nvram)
        let device: NetworkDevice
        switch g.network {
        case .none: device = .none
        case .allowlist: device = .dead
        // an address of its own: two open guests share the Mac's NAT network
        case .open: device = .nat(.randomLocallyAdministered())
        }
        try haveLoginKeychain(home: ProcessInfo.processInfo.environment["HOME"] ?? "")
        let m = try Machine(files, memoryGB: g.memoryGB, cpus: g.cpus, network: device, throwaway: true)
        // the connections end with this process, so a running command learns of it at once; the image stays held till then
        m.onStop = { e in
            withExtendedLifetime(image) {
                log(e.map { "the guest failed: \($0.localizedDescription)" } ?? "the guest shut down")
                exit(0)
            }
        }
        try m.start()
        if let p = g.proxyPort { m.serveProxy(p) }
        try m.waitForAgent(240)
        let c = try m.connect()
        defer { c.close() }
        try GuestClient(c.fd).prepare(Prepare(network: g.network))
        return m
    }
}
