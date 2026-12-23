// What crosses the virtio socket between oarbank-macos-guest on the host and the agent in its guest, and the control
// socket in front of it (docs/design/macos-guests.md, "The contract"): frames of a kind, a length and a payload, so
// that standard output, standard error, an exit status and files stay apart and any byte passes. Compiled into both
// programs. The host trusts nothing it reads here: a guest runs a module's code.
import Darwin
import Foundation

enum Wire {
    /// The protocol both ends speak. An image keeps the agent it was built with, so a host program that changes the
    /// protocol says "build the image again" instead of misreading an old agent.
    static let version = 2
    static let agentPort: UInt32 = 5000        // the agent listens here, inside the guest
    static let proxyPort: UInt32 = 3128        // the host listens here (allowlist); the guest's loopback port too
    static let maxPayload = 1 << 20
    static let chunk = 256 << 10
    /// How much standard input may be on its way: the agent never stops reading its connection to wait for a command
    /// that does not read, or it would not see the connection end, which is what kills the command.
    static let window = 4 << 20
}

enum FrameKind: UInt8 {
    // host to agent
    case hello = 1, prepare, run, stdin, stdinEnd, cancel
    case sync, list, listEnd, file, fileData, fileEnd, absent, syncEnd
    // agent to host
    case ok = 32, fail, window, stdout, stderr, exit, entry, entryData, entryEnd, end, want
    // exec to serve, over the control socket (answered with ok or fail)
    case attach = 64
}

struct Frame {
    let kind: FrameKind
    let data: Data
}

struct WireError: Error, CustomStringConvertible {
    let description: String
    init(_ d: String) { description = d }
}

/// The other end's own `fail`, as against a connection that did not work.
struct Refusal: Error, CustomStringConvertible { let description: String }

/// Frames out of a stream of bytes that arrives in any pieces.
struct FrameParser {
    private var buffer = [UInt8]()
    private var at = 0

    mutating func push(_ bytes: UnsafeRawBufferPointer) {
        if at > 0 {
            buffer.removeSubrange(0..<at)
            at = 0
        }
        buffer.append(contentsOf: bytes)
    }

    /// The next whole frame, nil when more bytes are needed.
    mutating func next() throws -> Frame? {
        guard buffer.count - at >= 5 else { return nil }
        let n = buffer[(at + 1)..<(at + 5)].reduce(0) { $0 << 8 | Int($1) }
        guard n <= Wire.maxPayload else { throw WireError("a frame of \(n) bytes") }
        guard let kind = FrameKind(rawValue: buffer[at]) else {
            throw WireError("a frame of unknown kind \(buffer[at])")
        }
        guard buffer.count - at >= 5 + n else { return nil }
        let frame = Frame(kind: kind, data: Data(buffer[(at + 5)..<(at + 5 + n)]))
        at += 5 + n
        return frame
    }

    static func encode(_ kind: FrameKind, _ data: Data) -> Data {
        var out = Data(capacity: 5 + data.count)
        out.append(kind.rawValue)
        for shift in stride(from: 24, through: 0, by: -8) { out.append(UInt8(truncatingIfNeeded: data.count >> shift)) }
        out.append(data)
        return out
    }
}

/// Write all of it, whatever the descriptor's mode; false when the other end is gone.
@discardableResult
func writeAll(_ fd: Int32, _ data: Data) -> Bool {
    data.withUnsafeBytes { p in
        var at = 0
        while at < p.count {
            let n = write(fd, p.baseAddress! + at, p.count - at)
            if n > 0 { at += n; continue }
            if n < 0 && errno == EINTR { continue }
            if n < 0 && errno == EAGAIN {
                var w = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                poll(&w, 1, 1000)
                continue
            }
            return false
        }
        return true
    }
}

/// One end of a connection: frames in, one reader; frames out, from any thread.
final class Channel {
    let fd: Int32
    private var parser = FrameParser()
    private var waiting = Data()
    private let lock = NSLock()

    init(_ fd: Int32) { self.fd = fd }

    @discardableResult
    func send(_ kind: FrameKind, _ data: Data = Data()) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return flush() && writeAll(fd, FrameParser.encode(kind, data))
    }

    private func flush() -> Bool {
        if waiting.isEmpty { return true }
        defer { waiting.removeAll(keepingCapacity: true) }
        return writeAll(fd, waiting)
    }

    /// Send as part of a long run of frames: small ones are gathered, so that thousands of small files do not take
    /// three writes each. The frames that end a run (those another side answers to) send what is gathered.
    func must(_ kind: FrameKind, _ data: Data = Data()) throws {
        lock.lock()
        waiting.append(FrameParser.encode(kind, data))
        let gathers = [.list, .file, .fileData, .fileEnd, .absent].contains(kind) && waiting.count < Wire.chunk
        let sent = gathers || flush()
        lock.unlock()
        if !sent { throw failure("the connection ended") }
    }

    func must<T: Encodable>(_ kind: FrameKind, json: T) throws {
        let d = try JSONEncoder().encode(json)
        guard d.count <= Wire.maxPayload else { throw WireError("a message of \(d.count) bytes") }
        try must(kind, d)
    }

    /// Why the other end hung up, if it said so before.
    func failure(_ otherwise: String) -> WireError {
        while let f = try? receive() {
            if f.kind == .fail { return WireError(String(decoding: f.data.prefix(2000), as: UTF8.self)) }
        }
        return WireError(otherwise)
    }

    @discardableResult
    func send<T: Encodable>(_ kind: FrameKind, json: T) -> Bool {
        guard let d = try? JSONEncoder().encode(json), d.count <= Wire.maxPayload else { return false }
        return send(kind, d)
    }

    /// Read once what is there into the parser; false at the end of the stream.
    func fill() -> Bool {
        var buf = [UInt8](repeating: 0, count: Wire.chunk)
        while true {
            let n = read(fd, &buf, buf.count)
            if n > 0 {
                buf.withUnsafeBytes { parser.push(UnsafeRawBufferPointer(rebasing: $0[0..<n])) }
                return true
            }
            if n < 0 && errno == EINTR { continue }
            return false
        }
    }

    func buffered() throws -> Frame? { try parser.next() }

    /// The next frame, waiting for it; nil at the end of the stream.
    func receive() throws -> Frame? {
        while true {
            if let f = try parser.next() { return f }
            if !fill() { return nil }
        }
    }

    /// Ask and wait for ok (its payload) or fail (thrown).
    func ask<T: Encodable>(_ kind: FrameKind, _ request: T) throws -> Data {
        guard send(kind, json: request) else { throw WireError("the connection ended") }
        guard let f = try receive() else { throw WireError("the connection ended") }
        switch f.kind {
        case .ok: return f.data
        case .fail: throw Refusal(description: String(decoding: f.data.prefix(2000), as: UTF8.self))
        default: throw WireError("an unexpected answer (\(f.kind))")
        }
    }

    /// End it both ways: a reader or writer blocked on it returns.
    func hangUp() { shutdown(fd, SHUT_RDWR) }
}

// ------------------------------------------------------------------ the messages (JSON payloads)

struct Hello: Codable { var version: Int }

/// What the guest sets up once, as root, before its first command.
struct Prepare: Codable {
    var network: Network
}

enum Network: String, Codable, CaseIterable { case none, allowlist, open }

/// One command (the kinds that follow: stdin, stdinEnd, cancel). A copy of the work directory may come before it on
/// the same connection (sync).
struct Run: Codable {
    var argv: [String]
    var env: [String: String]
    var cwd: String?                 // a path below the work directory; none: the scratch directory
    var proxy: Bool                  // allowlist: the proxy variables
    var out: Bool                    // send $OARBANK_OUT after the command
}

struct Exit: Codable, Equatable {
    var code: Int32?
    var signal: Int32?
    /// What a shell would report.
    var status: Int32 { code ?? 128 + (signal ?? 0) }
}

/// One entry of $OARBANK_OUT, as the guest names it. `type`: file (entryData and entryEnd follow), dir, or anything
/// else, which the host refuses by name.
struct Entry: Codable {
    var path: String
    var type: String
    var exec: Bool
}

/// From exec to the program that owns the guest: what this exec expects of it.
struct Attach: Codable, Equatable {
    var image: String
    var network: Network
    var proxyPort: UInt16?
    var work: String
}

// ------------------------------------------------------------------ the work directory's copy

/// One entry of the host's work directory. Two that are equal are the same file with the same contents: the change
/// time and the inode are in it, which nothing but a change of the file moves.
struct WorkEntry: Codable, Equatable {
    enum Kind: String, Codable {
        case file, dir, link

        init?(_ mode: mode_t) {
            switch mode & S_IFMT {
            case S_IFREG: self = .file
            case S_IFDIR: self = .dir
            case S_IFLNK: self = .link
            default: return nil                          // sockets, pipes and devices stay where they are
            }
        }
    }

    var path: String
    var type: Kind
    var size: Int64
    var mtime: Int64                 // nanoseconds
    var mode: UInt16                 // permission bits
    var target: String?              // a link's, as it is written
    var inode: UInt64
    var ctime: Int64

    init?(_ path: String, _ st: stat) {
        guard let t = Kind(st.st_mode) else { return nil }
        (self.path, type) = (path, t)
        size = Int64(st.st_size)
        mtime = Int64(st.st_mtimespec.tv_sec) * 1_000_000_000 + Int64(st.st_mtimespec.tv_nsec)
        mode = UInt16(st.st_mode & 0o777)
        inode = UInt64(st.st_ino)
        ctime = Self.changed(st)
    }

    static func changed(_ st: stat) -> Int64 { Int64(st.st_ctimespec.tv_sec) * 1_000_000_000 + Int64(st.st_ctimespec.tv_nsec) }

    static func time(_ ns: Int64) -> timespec {
        let s = ns >= 0 ? ns / 1_000_000_000 : (ns - 999_999_999) / 1_000_000_000
        return timespec(tv_sec: Int(s), tv_nsec: Int(ns - s * 1_000_000_000))
    }
}

/// A file about to be sent, as it is when it is opened.
struct WorkFile: Codable {
    static let signaturePrefix = "com.apple.cs."
    var index: Int
    var entry: WorkEntry
    var signature: [String: Data]?   // extended attributes that are part of a code signature
}

/// How a file's contents ended: whole; to be sent again, since it changed meanwhile; or as good as it gets, since it
/// changed again.
enum FileEnd: String, Codable { case whole, again, changing }
