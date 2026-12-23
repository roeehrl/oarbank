// The host's side of the work directory's copy (docs/design/macos-guests.md, D74): before each command, `exec` lists the
// directory, the guest answers what its copy lacks (WorkCopy.swift), and that is sent, read piece by piece. A shared
// folder would be simpler, and does not work: macOS asks a person before a program may read a network volume, which
// a virtiofs mount counts as, and an unattended guest has nobody to ask.
import Darwin
import Foundation

final class WorkSource {
    private let root: String
    private let fd: Int32
    private var paths = [String]()                       // of the listing, by index: what the guest asks by
    private var skipped = [String](), more = 0
    private(set) var files = 0
    private(set) var bytes: Int64 = 0

    init(_ root: String) throws {
        self.root = root
        fd = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard fd >= 0 else { throw WireError("\(root): \(String(cString: strerror(errno)))") }
    }

    deinit { close(fd) }

    /// What the guest never gets, at the top of the work directory: the module's grants, the broker's records, and the
    /// way back of the guest's own files.
    static func withheld(_ name: String) -> Bool {
        [".grants", "guest-out", "broker"].contains(name) || name.hasPrefix(".guest-")
    }

    /// Bring the guest's copy up to date over a greeted connection. `say` gets lines for a person: what could not be
    /// read, and how long it took when that was long.
    func send(_ c: Channel, say: (String) -> Void) throws {
        let began = Date()
        try c.must(.sync)
        try list(c)
        try c.must(.listEnd)
        // the whole answer first: the guest writes nothing more until it has the files, so neither end waits for the
        // other with both directions full
        var wanted = [Int]()
        answer: while true {
            guard let f = try c.receive() else { throw WireError("the guest ended while the work directory was copied") }
            switch f.kind {
            case .want: wanted += try JSONDecoder().decode([Int].self, from: f.data)
            case .end: break answer
            case .fail: throw WireError("the work directory's copy: \(String(decoding: f.data.prefix(2000), as: UTF8.self))")
            default: throw WireError("the guest broke the protocol (\(f.kind))")
            }
        }
        for i in wanted {
            guard paths.indices.contains(i) else { throw WireError("the guest broke the protocol (it wants \(i))") }
            try file(c, i)
        }
        try c.must(.syncEnd)
        guard let done = try c.receive(), done.kind == .ok || done.kind == .fail else {
            throw WireError("the guest ended while the work directory was copied")
        }
        if done.kind == .fail { throw WireError("the work directory's copy: \(String(decoding: done.data.prefix(2000), as: UTF8.self))") }
        for s in skipped { say("not copied to the guest: \(s)") }
        if more > 0 { say("not copied to the guest: \(more) more") }
        let took = Date().timeIntervalSince(began)
        if took > 5 { say(String(format: "copied %d files, %.1f GB, to the guest in %.0f s", files, Double(bytes) / 1e9, took)) }
    }

    private func skip(_ path: String, _ why: String) {
        if skipped.count < 20 { skipped.append("\(path) (\(why))") } else { more += 1 }
    }

    // ---------------------------------------------------------------- the listing

    private func list(_ c: Channel) throws {
        var top: [UnsafeMutablePointer<CChar>?] = [strdup(root), nil]
        defer { free(top[0]) }
        // physical: links are listed, never followed; and nothing mounted below is part of it
        guard let walk = fts_open(&top, FTS_PHYSICAL | FTS_NOCHDIR | FTS_XDEV, nil) else {
            throw WireError("\(root): \(String(cString: strerror(errno)))")
        }
        defer { fts_close(walk) }
        let from = root.utf8.count + (root.hasSuffix("/") ? 0 : 1)
        var batch = [WorkEntry](), size = 0
        func flush() throws {
            if !batch.isEmpty { try c.must(.list, json: batch) }
            batch.removeAll(keepingCapacity: true)
            size = 0
        }
        while true {
            errno = 0
            guard let e = fts_read(walk) else {
                if errno != 0 { throw WireError("\(root): \(String(cString: strerror(errno)))") }
                break
            }
            let info = Int32(e.pointee.fts_info), level = e.pointee.fts_level
            if level == 0 {
                if info == FTS_DNR || info == FTS_ERR || info == FTS_NS { throw WireError("\(root): \(String(cString: strerror(e.pointee.fts_errno)))") }
                continue
            }
            if info == FTS_DP { continue }
            let path = String(cString: e.pointee.fts_path + from)
            if level == 1 && Self.withheld(path) {
                fts_set(walk, e, FTS_SKIP)
                continue
            }
            // gone since its directory was read, or not ours to see
            if info == FTS_DNR || info == FTS_ERR || info == FTS_NS {
                if e.pointee.fts_errno != ENOENT { skip(path, String(cString: strerror(e.pointee.fts_errno))) }
                continue
            }
            guard let st = e.pointee.fts_statp?.pointee, var entry = WorkEntry(path, st) else { continue }
            if entry.type == .link {
                var to = [CChar](repeating: 0, count: Int(PATH_MAX) + 1)
                guard readlink(e.pointee.fts_path, &to, Int(PATH_MAX)) >= 0 else { continue }
                entry.target = String(cString: to)
            }
            paths.append(path)
            batch.append(entry)
            size += path.utf8.count + (entry.target?.utf8.count ?? 0) + 200
            if size > Wire.chunk { try flush() }
        }
        try flush()
    }

    // ---------------------------------------------------------------- one file

    /// The file as it is now. One that changes while it is read is read again, once; the second reading is taken as it
    /// comes, and marked so that the next command gets the file anew.
    private func file(_ c: Channel, _ index: Int) throws {
        let path = paths[index], from = openat(fd, path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        var st = stat()
        guard from >= 0, fstat(from, &st) == 0, st.st_mode & S_IFMT == S_IFREG, var entry = WorkEntry(path, st) else {
            let e = errno
            if from >= 0 { close(from) } else if e != ENOENT { skip(path, String(cString: strerror(e))) }
            // the guest drops the one it may have
            return try c.must(.absent, json: index)
        }
        defer { close(from) }
        for last in [false, true] {
            try c.must(.file, json: WorkFile(index: index, entry: entry, signature: signature(from)))
            var buf = [UInt8](repeating: 0, count: Wire.chunk), left = entry.size, at: off_t = 0
            // no further than its size was: a file that grows for ever is still sent
            while left > 0 {
                let n = pread(from, &buf, Int(min(left, Int64(buf.count))), at)
                if n < 0 && errno == EINTR { continue }
                if n <= 0 { break }
                try c.must(.fileData, Data(buf[0..<n]))
                left -= Int64(n)
                at += off_t(n)
            }
            guard fstat(from, &st) == 0, let now = WorkEntry(path, st) else { throw WireError("\(path): \(String(cString: strerror(errno)))") }
            let same = now == entry && left == 0
            try c.must(.fileEnd, json: same ? FileEnd.whole : last ? .changing : .again)
            bytes += at
            if same || last { break }
            entry = now
        }
        files += 1
    }

    /// The attributes in which codesign keeps the signature of a file that has no room for it (a script in a bundle).
    /// No other goes along: quarantine and the like are the host's business.
    private func signature(_ fd: Int32) -> [String: Data]? {
        let n = flistxattr(fd, nil, 0, 0)
        guard n > 0 else { return nil }
        var names = [CChar](repeating: 0, count: n)
        guard flistxattr(fd, &names, n, 0) == n else { return nil }
        var out = [String: Data]()
        for name in names.split(separator: 0).map({ String(cString: Array($0) + [0]) }) where name.hasPrefix(WorkFile.signaturePrefix) {
            let size = fgetxattr(fd, name, nil, 0, 0, 0)
            guard size >= 0, size <= Wire.maxPayload / 4 else { continue }
            var value = Data(count: size)
            let got = value.withUnsafeMutableBytes { fgetxattr(fd, name, $0.baseAddress, size, 0, 0) }
            if got == size { out[name] = value }
        }
        return out.isEmpty ? nil : out
    }
}
