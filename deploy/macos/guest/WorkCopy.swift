// The guest's side of the work directory's copy: what the host lists is compared with what is here, and made so. The
// copy is the guest user's and may be written; the next command finds the host's state again. What tells an untouched
// file is remembered from when it was written: its inode and change time, which a program cannot set back, unlike a
// size and a modification time. An agent that restarted remembers nothing and asks for everything.
import Darwin
import Foundation

/// `stat` the type: beside the function of the same name, only a declaration can tell them apart.
typealias FileStatus = stat

final class WorkCopy {
    private struct Known {
        let host: WorkEntry
        let inode: UInt64
        let changed: Int64
    }

    private let root: String
    private var known = [String: Known]()
    private let lock = NSLock()

    init(_ root: String) { self.root = root }

    /// Whether a listed path stays below the root. The host is trusted; a mistake of its is still not followed.
    static func inside(_ path: String) -> Bool {
        !path.isEmpty && !path.utf8.contains(0) && path.utf8.count < Int(PATH_MAX)
            && path.split(separator: "/", omittingEmptySubsequences: false).allSatisfy { !$0.isEmpty && $0 != "." && $0 != ".." }
    }

    /// Take one copy, from its listing to its end.
    func receive(_ c: Channel) throws {
        lock.lock()
        defer { lock.unlock() }
        let list = try listing(c)
        let wanted = try arrange(list)
        for from in stride(from: 0, to: wanted.count, by: 20_000) {
            try c.must(.want, json: Array(wanted[from..<min(from + 20_000, wanted.count)]))
        }
        try c.must(.end)
        try files(c, list, Set(wanted))
        // last, and from the bottom up: writing in a directory changes its time, and one without write permission
        // could not have been filled
        for e in list.reversed() where e.type == .dir {
            let p = root + "/" + e.path
            times(p, e.mtime)
            chmod(p, mode_t(e.mode))
        }
        try c.must(.ok)
    }

    private func listing(_ c: Channel) throws -> [WorkEntry] {
        var list = [WorkEntry](), dirs = Set<String>()
        while let f = try c.receive() {
            switch f.kind {
            case .list:
                for e in try JSONDecoder().decode([WorkEntry].self, from: f.data) {
                    // a parent that is itself a listed directory, so that no link leads anywhere
                    guard Self.inside(e.path), parent(e.path).map(dirs.contains) ?? true else {
                        throw WireError("a path outside the work directory: \(e.path)")
                    }
                    if e.type == .dir { dirs.insert(e.path) }
                    list.append(e)
                }
            case .listEnd: return list
            default: throw WireError("an unexpected frame (\(f.kind))")
            }
        }
        throw WireError("the connection ended")
    }

    private func parent(_ path: String) -> String? { path.lastIndex(of: "/").map { String(path[..<$0]) } }

    // ---------------------------------------------------------------- before the files

    /// Delete what the host does not have, make its directories and links, and name the files that are missing or
    /// not as they were left.
    private func arrange(_ list: [WorkEntry]) throws -> [Int] {
        var st = stat()
        if lstat(root, &st) != 0 || st.st_mode & S_IFMT != S_IFDIR {
            discard(root)
            guard mkdir(root, 0o755) == 0 else { throw failed(root) }
        }
        chmod(root, 0o755)
        var types = [String: WorkEntry.Kind](minimumCapacity: list.count)
        for e in list { types[e.path] = e.type }
        var here = [String: FileStatus](minimumCapacity: list.count)
        try walk("", types, &here)
        known = known.filter { types[$0.key] == .file }

        var wanted = [Int]()
        for (i, e) in list.enumerated() {
            let p = root + "/" + e.path
            switch e.type {
            case .dir where here[e.path] == nil:
                guard mkdir(p, 0o700) == 0 else { throw failed(p) }
            case .dir: break
            case .link:
                if here[e.path] != nil {
                    if (try? FileManager.default.destinationOfSymbolicLink(atPath: p)) == e.target { continue }
                    discard(p)
                }
                guard symlink(e.target ?? "", p) == 0 else { throw failed(p) }
                times(p, e.mtime)
            case .file:
                if let k = known[e.path], k.host == e, let now = here[e.path], now.st_ino == k.inode, WorkEntry.changed(now) == k.changed { continue }
                wanted.append(i)
            }
        }
        return wanted
    }

    /// What is here now, without what the listing has no entry of the same type for: that is deleted.
    private func walk(_ dir: String, _ types: [String: WorkEntry.Kind], _ here: inout [String: FileStatus]) throws {
        let at = dir.isEmpty ? root : root + "/" + dir
        guard let d = opendir(at) else { throw failed(at) }
        var names = [String]()
        while let e = readdir(d) {
            let n = withUnsafePointer(to: &e.pointee.d_name) { $0.withMemoryRebound(to: CChar.self, capacity: 1) { String(cString: $0) } }
            if n != "." && n != ".." { names.append(n) }
        }
        closedir(d)
        for n in names {
            let path = dir.isEmpty ? n : dir + "/" + n, full = root + "/" + path
            var st = stat()
            guard lstat(full, &st) == 0 else { continue }
            guard let want = types[path], want == WorkEntry.Kind(st.st_mode) else {
                discard(full)
                continue
            }
            here[path] = st
            if want == .dir {
                // one the host keeps without write permission is filled all the same
                if st.st_flags != 0 { lchflags(full, 0) }
                if st.st_mode & 0o700 != 0o700 { chmod(full, 0o700) }
                try walk(path, types, &here)
            }
        }
    }

    // ---------------------------------------------------------------- the files

    private func files(_ c: Channel, _ list: [WorkEntry], _ wanted: Set<Int>) throws {
        func path(_ i: Int) throws -> String {
            guard wanted.contains(i) else { throw WireError("a file nobody asked for") }
            known[list[i].path] = nil
            discard(root + "/" + list[i].path)
            return root + "/" + list[i].path
        }
        while let f = try c.receive() {
            switch f.kind {
            case .syncEnd: return
            case .absent: _ = try path(JSONDecoder().decode(Int.self, from: f.data))
            case .file:
                let head = try JSONDecoder().decode(WorkFile.self, from: f.data)
                try file(c, head, try path(head.index), list[head.index].path)
            default: throw WireError("an unexpected frame (\(f.kind))")
            }
        }
        throw WireError("the connection ended")
    }

    private func file(_ c: Channel, _ head: WorkFile, _ to: String, _ path: String) throws {
        let fd = open(to, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw failed(to) }
        defer { close(fd) }
        while let f = try c.receive() {
            switch f.kind {
            case .fileData: guard writeAll(fd, f.data) else { throw failed(to) }
            case .fileEnd:
                let end = try JSONDecoder().decode(FileEnd.self, from: f.data)
                // another reading follows, as a file of its own
                if end == .again { return }
                for (name, value) in head.signature ?? [:] where name.hasPrefix(WorkFile.signaturePrefix) {
                    guard value.withUnsafeBytes({ fsetxattr(fd, name, $0.baseAddress, $0.count, 0, 0) }) == 0 else { throw failed(to) }
                }
                var t = [timespec(tv_sec: 0, tv_nsec: Int(UTIME_OMIT)), WorkEntry.time(head.entry.mtime)]
                futimens(fd, &t)
                // the user's own to read, whatever let the host's account read it there
                fchmod(fd, mode_t(head.entry.mode) | 0o400)
                var st = stat()
                guard fstat(fd, &st) == 0 else { throw failed(to) }
                if end == .whole { known[path] = Known(host: head.entry, inode: st.st_ino, changed: WorkEntry.changed(st)) }
                return
            default: throw WireError("an unexpected frame (\(f.kind))")
            }
        }
        throw WireError("the connection ended")
    }

    private func times(_ path: String, _ mtime: Int64) {
        var t = [timespec(tv_sec: 0, tv_nsec: Int(UTIME_OMIT)), WorkEntry.time(mtime)]
        utimensat(AT_FDCWD, path, &t, AT_SYMLINK_NOFOLLOW)
    }

    /// Remove whatever is there, also what a command locked.
    private func discard(_ path: String) {
        if unlink(path) == 0 || errno == ENOENT { return }
        removeTree(path)
    }

    private func failed(_ path: String) -> WireError { WireError("\(path): \(String(cString: strerror(errno)))") }
}
