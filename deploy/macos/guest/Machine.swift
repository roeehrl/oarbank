// The virtual machine itself, on Virtualization.framework (docs/design/macos-guests.md, D74 and D75): a macOS guest from
// an image's files, with a screen nobody sees, a virtio socket, and as network hardware exactly what the mode allows.
import Foundation
import Virtualization

/// The files a guest runs from and what its hardware is.
struct MachineFiles {
    var disk: String
    var nvram: String
    var hardwareModel: Data
    var machineIdentifier: Data
}

enum NetworkDevice {
    case none
    case dead                       // every frame ends in this program
    case nat(VZMACAddress)
}

final class Machine: NSObject, VZVirtualMachineDelegate {
    let vm: VZVirtualMachine
    let queue = DispatchQueue(label: "guest")
    private var keep = [AnyObject]()
    private var proxyListener: ProxyListener?
    private let stopped = DispatchSemaphore(value: 0)
    /// Called once, when the guest shuts itself down (nil) or fails.
    var onStop: ((Error?) -> Void)?

    init(_ files: MachineFiles, memoryGB: Double, cpus: Int, network: NetworkDevice, work: String?) throws {
        guard let model = VZMacHardwareModel(dataRepresentation: files.hardwareModel), model.isSupported,
              let id = VZMacMachineIdentifier(dataRepresentation: files.machineIdentifier) else {
            throw WireError("this Mac cannot run the image's hardware model")
        }
        let c = VZVirtualMachineConfiguration(), p = VZMacPlatformConfiguration()
        p.hardwareModel = model
        p.machineIdentifier = id
        p.auxiliaryStorage = VZMacAuxiliaryStorage(url: URL(fileURLWithPath: files.nvram))
        c.platform = p
        c.bootLoader = VZMacOSBootLoader()
        c.cpuCount = min(max(cpus, VZVirtualMachineConfiguration.minimumAllowedCPUCount), VZVirtualMachineConfiguration.maximumAllowedCPUCount)
        c.memorySize = UInt64(memoryGB * 1024) << 20
        // the clone is thrown away with the attempt: nothing is gained by flushing it to the disk on the guest's word
        c.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: try VZDiskImageStorageDeviceAttachment(
            url: URL(fileURLWithPath: files.disk), readOnly: false, cachingMode: .automatic,
            synchronizationMode: work == nil ? .fsync : .none))]
        let g = VZMacGraphicsDeviceConfiguration()
        g.displays = [VZMacGraphicsDisplayConfiguration(widthInPixels: 1920, heightInPixels: 1200, pixelsPerInch: 80)]
        c.graphicsDevices = [g]
        c.keyboards = [VZMacKeyboardConfiguration()]
        c.pointingDevices = [VZMacTrackpadConfiguration()]
        c.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
        c.socketDevices = [VZVirtioSocketDeviceConfiguration()]
        if let w = work {
            let share = VZVirtioFileSystemDeviceConfiguration(tag: Wire.workTag)
            share.share = VZSingleDirectoryShare(directory: VZSharedDirectory(url: URL(fileURLWithPath: w), readOnly: true))
            c.directorySharingDevices = [share]
        }
        switch network {
        case .none: break
        case .dead:
            let n = VZVirtioNetworkDeviceConfiguration()
            n.attachment = VZFileHandleNetworkDeviceAttachment(fileHandle: try Self.deadEnd())
            n.macAddress = VZMACAddress(string: DeadNetwork.hardware)!
            c.networkDevices = [n]
        case .nat(let mac):
            let n = VZVirtioNetworkDeviceConfiguration()
            n.attachment = VZNATNetworkDeviceAttachment()
            n.macAddress = mac
            c.networkDevices = [n]
        }
        try c.validate()
        vm = VZVirtualMachine(configuration: c, queue: queue)
        super.init()
        queue.sync { vm.delegate = self }
    }

    /// The other end of the guest's network device: read, answered when it asks for the router, and dropped.
    private static func deadEnd() throws -> FileHandle {
        var s: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_DGRAM, 0, &s) == 0 else {
            throw WireError("socketpair: \(String(cString: strerror(errno)))")
        }
        var size: Int32 = 1 << 20
        for fd in s {
            setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, 4)
            setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, 4)
        }
        let ours = s[1]
        Thread.detachNewThread {
            var buf = [UInt8](repeating: 0, count: 65536)
            while true {
                let n = read(ours, &buf, buf.count)
                if n < 0 && errno == EINTR { continue }
                if n <= 0 { return }
                if let r = DeadNetwork.answer(buf[0..<n]) { _ = r.withUnsafeBytes { write(ours, $0.baseAddress!, r.count) } }
            }
        }
        return FileHandle(fileDescriptor: s[0], closeOnDealloc: false)
    }

    func start(_ options: VZMacOSVirtualMachineStartOptions = VZMacOSVirtualMachineStartOptions()) throws {
        let done = DispatchSemaphore(value: 0)
        var failure: Error?
        queue.async {
            self.vm.start(options: options) { e in
                failure = e
                done.signal()
            }
        }
        done.wait()
        guard let e = failure else { return }
        if (e as? VZError)?.code == .virtualMachineLimitExceeded {
            throw WireError("two macOS guests run on this Mac already, which is the most macOS allows")
        }
        throw WireError("the virtual machine does not start: \(e.localizedDescription)")
    }

    /// The attempt's egress proxy for the guest's forwarder (allowlist).
    func serveProxy(_ port: UInt16) {
        let delegate = ProxyListener(port), listener = VZVirtioSocketListener()
        listener.delegate = delegate
        keep += [listener, delegate]
        queue.sync { (vm.socketDevices.first as? VZVirtioSocketDevice)?.setSocketListener(listener, forPort: Wire.proxyPort) }
    }

    /// A connection to the agent in the guest.
    func connect() throws -> GuestConnection {
        let done = DispatchSemaphore(value: 0), lock = NSLock()
        var got: Result<VZVirtioSocketConnection, Error>?, late = false
        queue.async {
            guard let d = self.vm.socketDevices.first as? VZVirtioSocketDevice else {
                done.signal()
                return
            }
            d.connect(toPort: Wire.agentPort) { r in
                lock.lock()
                if late, case .success(let c) = r { c.close() }
                got = r
                lock.unlock()
                done.signal()
            }
        }
        _ = done.wait(timeout: .now() + 10)
        lock.lock()
        defer { lock.unlock() }
        late = true
        switch got {
        case .success(let c): return GuestConnection(fd: c.fileDescriptor) { c.close() }
        case .failure(let e): throw WireError("the guest does not answer: \(e.localizedDescription)")
        case nil: throw WireError("the guest does not answer")
        }
    }

    /// Wait until the agent answers, which it does once the guest's user is logged in.
    func waitForAgent(_ limit: TimeInterval) throws {
        let until = Date(timeIntervalSinceNow: limit)
        while true {
            do {
                let c = try connect()
                defer { c.close() }
                _ = try GuestClient(c.fd)
                return
            } catch {
                // an agent of another protocol will not change its mind
                if "\(error)".contains("build the image again") { throw error }
                if Date() > until { throw WireError("the guest did not answer within \(Int(limit)) s") }
            }
            usleep(500_000)
        }
    }

    /// Stop it without asking the guest.
    func stop() {
        let done = DispatchSemaphore(value: 0)
        queue.async {
            guard self.vm.canStop else {
                done.signal()
                return
            }
            self.vm.stop { _ in done.signal() }
        }
        _ = done.wait(timeout: .now() + 30)
    }

    /// Wait for the guest to shut itself down.
    func waitForStop(_ limit: TimeInterval) -> Bool { stopped.wait(timeout: .now() + limit) == .success }

    func guestDidStop(_ m: VZVirtualMachine) { ended(nil) }
    func virtualMachine(_ m: VZVirtualMachine, didStopWithError e: Error) { ended(e) }

    private func ended(_ e: Error?) {
        stopped.signal()
        onStop?(e)
    }
}

private final class ProxyListener: NSObject, VZVirtioSocketListenerDelegate {
    private let port: UInt16
    init(_ port: UInt16) { self.port = port }

    func listener(_ l: VZVirtioSocketListener, shouldAcceptNewConnection c: VZVirtioSocketConnection,
                  from d: VZVirtioSocketDevice) -> Bool {
        let t = socket(AF_INET, SOCK_STREAM, 0)
        var a = sockaddr_in()
        a.sin_family = sa_family_t(AF_INET)
        a.sin_port = port.bigEndian
        a.sin_addr.s_addr = inet_addr("127.0.0.1")
        let r = withUnsafePointer(to: &a) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(t, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard r == 0 else {
            close(t)
            return false
        }
        Thread.detachNewThread {
            bridge(c.fileDescriptor, t)
            c.close()
            close(t)
        }
        return true
    }
}

/// An installed image, held against removal while a guest runs from it: a shared lock on its image.json, which
/// `macos-guest remove` and a build that replaces the image ask for exclusively.
final class InstalledImage {
    let facts: ImageFile
    private let held: Int32
    private let dir: String

    init(_ dir: String) throws {
        self.dir = dir
        let path = dir + "/image.json"
        let fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
        guard fd >= 0, flock(fd, LOCK_SH | LOCK_NB) == 0 else {
            if fd >= 0 { close(fd) }
            throw WireError(fd < 0 ? "no image at \(dir)" : "the image at \(dir) is being replaced or removed")
        }
        held = fd
        facts = try ImageFile.read(FileHandle(fileDescriptor: fd, closeOnDealloc: false).readDataToEndOfFile())
    }

    deinit { close(held) }

    /// Clone its files: instant and without space of their own, as long as both sit on one APFS volume.
    func clone(disk: String, nvram: String) throws -> MachineFiles {
        for (from, to) in [("disk.img", disk), ("nvram.bin", nvram)] {
            unlink(to)
            guard clonefile(dir + "/" + from, to, UInt32(CLONE_NOFOLLOW | CLONE_NOOWNERCOPY)) == 0 else {
                let e = errno
                throw WireError("cannot clone \(dir)/\(from): \(String(cString: strerror(e)))"
                    + (e == EXDEV || e == ENOTSUP ? " (the image and the account's home must be on one APFS volume)" : ""))
            }
            chmod(to, 0o600)
        }
        // the image was not replaced between its facts and its files
        var a = stat(), b = stat()
        guard fstat(held, &a) == 0, stat(dir + "/image.json", &b) == 0, a.st_ino == b.st_ino else {
            throw WireError("the image was replaced just now: try again")
        }
        return MachineFiles(disk: disk, nvram: nvram, hardwareModel: facts.hardwareModel, machineIdentifier: facts.machineIdentifier)
    }
}
