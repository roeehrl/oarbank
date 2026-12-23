// The command line (docs/design/macos-guests.md, "The contract") and the image directory's image.json.
import Foundation

struct UsageError: Error, CustomStringConvertible {
    let description: String
    init(_ d: String) { description = d }
}

/// What the guest is started with: the same for `exec`, whose first call starts it, and `serve`, which owns it.
struct GuestOptions: Equatable {
    var image = ""
    var memoryGB = 0.0
    var cpus = 0
    var network = Network.none
    var proxyPort: UInt16?
    var work = ""

    var attach: Attach { Attach(image: image, network: network, proxyPort: proxyPort, work: work) }

    /// The arguments of the `serve` an `exec` starts.
    var arguments: [String] {
        ["--image-dir", image, "--memory-gb", "\(memoryGB)", "--cpus", "\(cpus)", "--network", network.rawValue, "--work", work]
            + (proxyPort.map { ["--proxy-port", "\($0)"] } ?? [])
    }
}

struct ExecOptions: Equatable {
    var guest = GuestOptions()
    var cwd: String?
    var timeout: Double?
    var envFile: String?
    var out: String?
    var report: String?
    var argv = [String]()
}

struct BuildOptions: Equatable {
    var name = ""
    var guests = ""                 // the directory of the images
    var xcode = ""
    var platforms = [Platform]()
    var ipsw: String?
    var diskGB = 120
}

/// A simulator platform: the name on the command line, the one xcodebuild downloads, which its runtimes start with.
enum Platform: String, CaseIterable {
    case ios, watchos, tvos, visionos
    var xcode: String { ["ios": "iOS", "watchos": "watchOS", "tvos": "tvOS", "visionos": "visionOS"][rawValue]! }
}

/// `--flag value` pairs up to `--`; each flag at most once, unless it may repeat.
struct Flags {
    private var values = [String: [String]]()
    private(set) var rest = [String]()

    init(_ args: [String], known: Set<String>, repeated: Set<String> = []) throws {
        var i = 0
        while i < args.count {
            let a = args[i]
            if a == "--" {
                rest = Array(args[(i + 1)...])
                return
            }
            guard known.contains(a) else { throw UsageError("unknown argument \(a)") }
            guard i + 1 < args.count else { throw UsageError("\(a) needs a value") }
            guard values[a] == nil || repeated.contains(a) else { throw UsageError("\(a) is given twice") }
            values[a, default: []].append(args[i + 1])
            i += 2
        }
    }

    subscript(_ f: String) -> String? { values[f]?.first }
    func all(_ f: String) -> [String] { values[f] ?? [] }

    func need(_ f: String) throws -> String {
        guard let v = self[f], !v.isEmpty else { throw UsageError("\(f) is required") }
        return v
    }

    func path(_ f: String) throws -> String {
        let v = try need(f)
        guard v.hasPrefix("/") else { throw UsageError("\(f) must be an absolute path") }
        return v
    }

    func optionalPath(_ f: String) throws -> String? { self[f] == nil ? nil : try path(f) }

    func number(_ f: String, _ range: ClosedRange<Double>) throws -> Double {
        guard let n = Double(try need(f)), range.contains(n) else {
            throw UsageError("\(f) must be a number from \(range.lowerBound) to \(range.upperBound)")
        }
        return n
    }
}

enum Arguments {
    static let guestFlags: Set<String> = ["--image-dir", "--memory-gb", "--cpus", "--network", "--proxy-port", "--work"]

    static func guest(_ f: Flags) throws -> GuestOptions {
        var g = GuestOptions()
        g.image = try f.path("--image-dir")
        g.work = try f.path("--work")
        g.memoryGB = try f.number("--memory-gb", 1...1024)
        guard let cpus = Int(try f.need("--cpus")), (1...256).contains(cpus) else {
            throw UsageError("--cpus must be a whole number from 1")
        }
        g.cpus = cpus
        guard let n = Network(rawValue: try f.need("--network")) else {
            throw UsageError("--network is none, allowlist or open")
        }
        g.network = n
        if let p = f["--proxy-port"] {
            guard let port = UInt16(p), port > 0 else { throw UsageError("--proxy-port must be a port") }
            g.proxyPort = port
        }
        guard (n == .allowlist) == (g.proxyPort != nil) else {
            throw UsageError("--proxy-port goes with --network allowlist, and only with it")
        }
        return g
    }

    static func serve(_ args: [String]) throws -> GuestOptions { try guest(Flags(args, known: guestFlags)) }

    static func exec(_ args: [String]) throws -> ExecOptions {
        let f = try Flags(args, known: guestFlags.union(["--cwd", "--timeout-s", "--env-file", "--out", "--out-report"]))
        var e = ExecOptions()
        e.guest = try guest(f)
        if let c = f["--cwd"] {
            // of the work directory, and not the module's grants, which the guest is not to see
            guard c == "." || OutFiles.plain(c), c.split(separator: "/").first != ".grants" else {
                throw UsageError("--cwd must be a plain path below the work directory")
            }
            e.cwd = c
        }
        if f["--timeout-s"] != nil { e.timeout = try f.number("--timeout-s", 0.001...(30 * 86400)) }
        e.envFile = try f.optionalPath("--env-file")
        e.out = try f.optionalPath("--out")
        e.report = try f.optionalPath("--out-report")
        guard (e.out == nil) == (e.report == nil) else { throw UsageError("--out and --out-report go together") }
        e.argv = f.rest
        guard !e.argv.isEmpty else { throw UsageError("no command after --") }
        return e
    }

    static func build(_ args: [String]) throws -> BuildOptions {
        let f = try Flags(args, known: ["--name", "--guests-dir", "--xcode", "--runtime", "--ipsw", "--disk-gb"], repeated: ["--runtime"])
        var b = BuildOptions()
        b.name = try f.need("--name")
        guard ImageFile.validName(b.name) else {
            throw UsageError("\(b.name) is not an image name (^[a-z][a-z0-9-]{0,31}$)")
        }
        b.guests = try f.path("--guests-dir")
        b.xcode = try f.path("--xcode")
        for r in f.all("--runtime") {
            guard let p = Platform(rawValue: r) else {
                throw UsageError("--runtime is one of \(Platform.allCases.map(\.rawValue).joined(separator: ", "))")
            }
            if !b.platforms.contains(p) { b.platforms.append(p) }
        }
        b.ipsw = try f.optionalPath("--ipsw")
        if f["--disk-gb"] != nil { b.diskGB = Int(try f.number("--disk-gb", 60...4096)) }
        return b
    }

    /// `--env-file`: an object of strings.
    static func environment(_ data: Data) throws -> [String: String] {
        guard let env = try? JSONDecoder().decode([String: String].self, from: data) else {
            throw UsageError("--env-file is not a JSON object of strings")
        }
        for (k, v) in env where k.isEmpty || k.contains("=") || k.contains("\0") || v.contains("\0") {
            throw UsageError("--env-file: \(k) cannot be an environment variable")
        }
        return env
    }
}

/// `image.json`. Written last: a directory without it is no image.
struct ImageFile: Codable, Equatable {
    var contract = 1
    var name, build, macos, macos_build, xcode: String
    var runtimes: [String]
    var built_at: Int               // seconds since 1970, as everywhere in Oarbank
    var hardwareModel, machineIdentifier: Data   // base64 in JSON
    var bytes: Int64

    static func validName(_ n: String) -> Bool {
        n.range(of: "^[a-z][a-z0-9-]{0,31}$", options: .regularExpression) == n.startIndex..<n.endIndex && !n.isEmpty
    }

    static func read(_ data: Data) throws -> ImageFile {
        struct Version: Decodable { let contract: Int }
        guard let v = try? JSONDecoder().decode(Version.self, from: data) else {
            throw WireError("image.json is not an image's")
        }
        guard v.contract == 1 else {
            throw WireError("the image is of contract \(v.contract), this Oarbank reads 1: build it again")
        }
        do { return try JSONDecoder().decode(ImageFile.self, from: data) } catch { throw WireError("image.json is damaged") }
    }
}
