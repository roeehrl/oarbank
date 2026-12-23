// Files a guest's command left in $OARBANK_OUT, written below one directory of the host (docs/design/macos-guests.md,
// "Failure and abuse"). The guest names them and is not trusted: a name that is absolute, leads out or repeats, a
// link and a special file are refused and named, and their number and size are bounded. Every directory is opened from
// the one above it without following links, so what another process of the account puts there leads nowhere either.
import Darwin
import Foundation

struct OutLimits {
    var entries = 200_000
    var bytes: Int64 = 20 << 30
    /// Names kept in the report's list of refusals: enough to see what is wrong, not enough to fill a disk.
    var refusals = 1000
}

final class OutFiles {
    private let root: Int32
    private let limits: OutLimits
    private(set) var written = [String]()
    private(set) var refused = [String]()
    private var refusedNames = Set<String>()
    /// What this command wrote (device and inode), so that a second entry of the same name is refused also where the
    /// file system takes two spellings for one, while a file an earlier command left is replaced.
    private var mine = Set<String>()
    private var entries = 0
    private var bytes: Int64 = 0
    private var open: (fd: Int32, parent: Int32, name: String, path: String)?
    /// A bound was passed: nothing more is taken.
    private(set) var full = false

    /// `dir` is made when missing; a link in its place is replaced, never followed.
    init(_ dir: String, limits: OutLimits = OutLimits()) throws {
        var st = stat()
        if lstat(dir, &st) == 0 && st.st_mode & S_IFMT != S_IFDIR { unlink(dir) }
        mkdir(dir, 0o755)
        root = Darwin.open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        self.limits = limits
        guard root >= 0 else { throw WireError("\(dir): \(String(cString: strerror(errno)))") }
    }

    deinit {
        abandon()
        close(root)
    }

    /// Whether a path from the guest is a plain relative one.
    static func plain(_ path: String) -> Bool {
        let parts = path.split(separator: "/", omittingEmptySubsequences: false)
        return path.utf8.count <= 1024 && parts.count <= 64 && parts.allSatisfy { p in
            !p.isEmpty && p != "." && p != ".." && p.utf8.count <= 255 && !p.unicodeScalars.contains { $0.value < 32 || $0.value == 127 }
        }
    }

    func refuse(_ path: String) {
        if refused.count < limits.refusals, refusedNames.insert(path).inserted { refused.append(String(path.prefix(1024))) }
    }

    /// The next entry; for a file, its bytes follow (`data`, then `end`).
    func entry(_ e: Entry) {
        abandon()
        entries += 1
        if entries > limits.entries { full = true }
        guard !full, Self.plain(e.path), e.type == "file" || e.type == "dir" else { return refuse(e.path) }
        var parts = e.path.split(separator: "/").map(String.init)
        let name = parts.removeLast()
        guard let parent = directory(e.type == "dir" ? parts + [name] : parts) else { return refuse(e.path) }
        guard e.type == "file" else {
            close(parent)
            return
        }
        for attempt in 0..<2 {
            let fd = openat(parent, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
            if fd >= 0 {
                fchmod(fd, e.exec ? 0o755 : 0o644)
                if let id = identity(fd) { mine.insert(id) }
                open = (fd, parent, name, e.path)
                return
            }
            guard errno == EEXIST, attempt == 0, replaceable(parent, name), unlinkat(parent, name, 0) == 0 else { break }
        }
        close(parent)
        refuse(e.path)
    }

    func data(_ d: Data) {
        guard let o = open else { return }            // a refused file's
        bytes += Int64(d.count)
        if bytes > limits.bytes { full = true }
        if full || !writeAll(o.fd, d) { abandon() }
    }

    func end() {
        guard let o = open else { return }
        open = nil
        close(o.parent)
        if close(o.fd) == 0 { written.append(o.path) } else { refuse(o.path) }
    }

    /// Give up the file being written: half a file is not left behind.
    func abandon() {
        guard let o = open else { return }
        open = nil
        close(o.fd)
        unlinkat(o.parent, o.name, 0)
        close(o.parent)
        refuse(o.path)
    }

    /// The directory below the root, made as needed.
    private func directory(_ parts: [String]) -> Int32? {
        var at = dup(root)
        for p in parts {
            var next: Int32 = -1
            for attempt in 0..<2 {
                if mkdirat(at, p, 0o755) != 0 && errno != EEXIST { break }
                next = openat(at, p, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                // a file or link an earlier command left where this one has a directory
                guard next < 0, attempt == 0, replaceable(at, p), unlinkat(at, p, 0) == 0 else { break }
            }
            close(at)
            if next < 0 { return nil }
            at = next
        }
        return at
    }

    private func replaceable(_ dir: Int32, _ name: String) -> Bool {
        var st = stat()
        return fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) == 0 && st.st_mode & S_IFMT != S_IFDIR
            && !mine.contains("\(st.st_dev)/\(st.st_ino)")
    }

    private func identity(_ fd: Int32) -> String? {
        var st = stat()
        return fstat(fd, &st) == 0 ? "\(st.st_dev)/\(st.st_ino)" : nil
    }
}

/// What `--out-report` holds, JSON: the command's end as the guest reported it (so that its own status 125 or 124 is
/// told from this program's), the files written, relative to `--out`, and the names refused.
struct OutReport: Codable {
    var exit_code: Int32?
    var signal: Int32?
    var timed_out: Bool
    var out: [String]
    var out_refused: [String]

    func write(to path: String) throws {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        try e.encode(self).write(to: URL(fileURLWithPath: path), options: .atomic)
    }
}
