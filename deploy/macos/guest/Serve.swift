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
        let m = try Machine(files, memoryGB: g.memoryGB, cpus: g.cpus, network: device, work: g.work)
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
        try GuestClient(c.fd).prepare(Prepare(network: g.network, work: true))
        return m
    }
}
