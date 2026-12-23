// What both programs use besides the frames: bytes both ways between two sockets, the network that leads nowhere, and
// the removal of a directory.
import Darwin
import Foundation

/// Copy both ways until both directions have ended. One direction's end is passed on as an end of writing, so a half
/// closed connection (a client that has sent its request) still gets its answer.
func bridge(_ a: Int32, _ b: Int32) {
    func pump(_ from: Int32, _ to: Int32) {
        var buf = [UInt8](repeating: 0, count: 128 << 10)
        while true {
            let n = read(from, &buf, buf.count)
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { break }
            // the receiver is gone: nothing more is read for it, so the sender learns of it too
            if !writeAll(to, Data(buf[0..<n])) { shutdown(from, SHUT_RD); break }
        }
        shutdown(to, SHUT_WR)
    }
    let done = DispatchSemaphore(value: 0)
    Thread.detachNewThread {
        pump(a, b)
        done.signal()
    }
    pump(b, a)
    done.wait()
}

/// The network of an allowlist guest: a device whose every frame ends in our program, which answers one question, who
/// has the router's address, and nothing else. macOS then has a default route and counts itself connected; without
/// one an app's URLSession reports itself offline and never asks the proxy. The addresses are TEST-NET-1's (RFC 5737).
enum DeadNetwork {
    static let router = "192.0.2.1"
    static let guest = "192.0.2.2"
    /// The device's hardware address. Every image is built with it, so its network service exists already. Two guests
    /// that share it never meet: no frame leaves their programs.
    static let hardware = "02:6f:62:00:00:01"
    private static let routerHardware: [UInt8] = [2, 0, 0, 0, 0, 1]
    private static let routerAddress: [UInt8] = [192, 0, 2, 1]

    /// The answer to a frame: an ARP reply to a well-formed request for the router, nil for all others.
    static func answer(_ f: ArraySlice<UInt8>) -> [UInt8]? {
        let f = Array(f)
        // Ethernet: to, from, type 0x0806; ARP: Ethernet, IPv4, lengths 6 and 4, operation 1 (request)
        guard f.count >= 42, Array(f[12..<22]) == [8, 6, 0, 1, 8, 0, 6, 4, 0, 1], Array(f[38..<42]) == routerAddress,
              Array(f[6..<12]) == Array(f[22..<28]) else { return nil }
        var r = Array(f[6..<12]) + routerHardware + [8, 6, 0, 1, 8, 0, 6, 4, 0, 2]
        r += routerHardware + routerAddress + Array(f[22..<32])
        return r + [UInt8](repeating: 0, count: 60 - r.count)
    }
}

/// The name of the first service in `networksetup -listnetworkserviceorder` whose device is present now:
///
///     (1) Ethernet
///     (Hardware Port: Ethernet, Device: en0)
///
/// Bridges and tunnels (Thunderbolt Bridge, a VPN) are not the guest's device.
func networkService(_ order: String, present: Set<String>) -> String? {
    var name: String?
    for line in order.split(separator: "\n").map(String.init) {
        if line.hasPrefix("(Hardware Port:"), let d = line.range(of: "Device: ") {
            let device = String(line[d.upperBound...].prefix { $0 != ")" })
            if let n = name, device.hasPrefix("en"), present.contains(device) { return n }
            name = nil
        } else if line.hasPrefix("("), let end = line.firstIndex(of: ")") {
            name = String(line[line.index(after: end)...]).trimmingCharacters(in: .whitespaces)
        }
    }
    return nil
}

/// Remove a directory a command may have made hard to remove (directories without write permission, locked files).
func removeTree(_ top: String) {
    if (try? FileManager.default.removeItem(atPath: top)) != nil { return }
    var own = stat()
    if lstat(top, &own) == 0 {
        if own.st_flags != 0 { lchflags(top, 0) }
        if own.st_mode & S_IFMT == S_IFDIR { chmod(top, 0o700) }
    }
    if let walk = FileManager.default.enumerator(atPath: top) {
        while let p = walk.nextObject() as? String {
            var st = stat()
            guard lstat(top + "/" + p, &st) == 0 else { continue }
            if st.st_flags != 0 { lchflags(top + "/" + p, 0) }
            if st.st_mode & S_IFMT == S_IFDIR { chmod(top + "/" + p, 0o700) }
        }
    }
    try? FileManager.default.removeItem(atPath: top)
}
