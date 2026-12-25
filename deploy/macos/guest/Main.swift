// oarbank-macos-guest: macOS virtual machines for host sessions (docs/design/macos-guests.md, "The contract").
//
//   oarbank-macos-guest exec …     as a session's account: run one command in the account's guest, started when needed
//   oarbank-macos-guest build …    as root, from `oarbank-node macos-guest build`: make an image
//   oarbank-macos-guest serve …    started by exec: owns the guest until the account's processes are killed
//
// Exit status of exec: the command's (128 + n when signal n killed it); 124 when it ran out of time; 125 with a line
// on standard error when the guest is unavailable; 2 for a bad command line.
import Darwin
import Foundation

func programPath() -> String {
    var size: UInt32 = 0
    _NSGetExecutablePath(nil, &size)
    var buf = [CChar](repeating: 0, count: Int(size))
    guard _NSGetExecutablePath(&buf, &size) == 0, let real = realpath(buf, nil) else { return CommandLine.arguments[0] }
    defer { free(real) }
    return String(cString: real)
}

/// The end of a build. Its command is not its parent and cannot see its status (oarbank-launcher's guest_job.rs): it is
/// written, last of all, where the environment says.
func leave(_ code: Int32) -> Never {
    if let path = ProcessInfo.processInfo.environment["OARBANK_BUILD_STATUS"] {
        try? Data(String(code).utf8).write(to: URL(fileURLWithPath: path), options: .atomic)
    }
    exit(code)
}

@main
enum Program {
    static func main() {
        signal(SIGPIPE, SIG_IGN)
        // ssh asks here for the first login's password (Build.swift)
        if let p = ProcessInfo.processInfo.environment[FirstLogin.variable] {
            print(p)
            exit(0)
        }
        let args = Array(CommandLine.arguments.dropFirst())
        do {
            switch args.first {
            case "exec":
                let e = try Arguments.exec(Array(args.dropFirst()))
                try account()
                exit(runExec(e) {
                    guard #available(macOS 27.0, *) else { throw WireError("macOS guests need macOS 27") }
                    let home = try GuestHome(home: ProcessInfo.processInfo.environment["HOME"] ?? "")
                    return try Attached.connect(home, e.guest.attach) {
                        try Attached.detach([programPath(), "serve"] + e.guest.arguments, log: home.log)
                    }
                })
            case "serve":
                let g = try Arguments.serve(Array(args.dropFirst()))
                try account()
                Serve.run(g)
            case "build":
                let b = try Arguments.build(Array(args.dropFirst()))
                guard geteuid() == 0 else {
                    throw UsageError("building an image is root's: sudo oarbank-node macos-guest build")
                }
                Build.run(b)
            default: throw UsageError("usage: oarbank-macos-guest exec | build (docs: sudo oarbank-node macos-guest)")
            }
        } catch {
            FileHandle.standardError.write(Data("oarbank-macos-guest: \(error)\n".utf8))
            leave(2)
        }
    }

    /// A guest belongs to a session's account: as root its virtual machine would outlive every clean-up.
    private static func account() throws {
        if geteuid() == 0 { throw UsageError("refusing to run a guest as root") }
    }
}
