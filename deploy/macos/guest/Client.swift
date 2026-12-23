// The host's side of one command in the guest: standard input under a window, output as it comes, the time limit, the
// files of $OARBANK_OUT. `exec` uses it over the control socket, the image build straight over the virtio socket.
import Darwin
import Foundation

struct Outcome {
    var exit: Exit?                 // nil: it ran out of time and the guest did not say how it ended
    var timedOut = false
}

/// The agent in the image is another protocol's: no waiting changes that.
struct OldImage: Error, CustomStringConvertible {
    let why: String
    var description: String { "rebuild the image (sudo oarbank-node macos-guest build <name>): \(why)" }
}

final class GuestClient {
    private let channel: Channel
    private let lock = NSCondition()
    private var window = Wire.window
    private var over = false        // the command ended, or the connection: no more input
    private var timedOut = false
    /// How long a guest has to answer a cancel, and to send its files.
    var cancelGrace: TimeInterval = 10
    var outGrace: TimeInterval = 1800

    /// `fd` is connected to a guest's agent; the greeting is made here.
    init(_ fd: Int32) throws {
        channel = Channel(fd)
        do { _ = try channel.ask(.hello, Hello(version: Wire.version)) } catch let e as Refusal { throw OldImage(why: e.description) }
    }

    /// Bring the guest's copy of the work directory up to date, before `run` on the same connection.
    func sync(_ work: WorkSource, say: (String) -> Void) throws { try work.send(channel, say: say) }

    func prepare(_ p: Prepare) throws { _ = try channel.ask(.prepare, p) }

    /// Run one command. `stdin` is a descriptor read to its end (nil: an empty input), `output` gets each piece with
    /// whether it is standard error. Throws when the connection ends or the guest breaks the protocol.
    func run(_ r: Run, stdin: Int32?, timeout: TimeInterval?, files: OutFiles? = nil,
             output: (Bool, Data) throws -> Void) throws -> Outcome {
        guard channel.send(.run, json: r) else {
            throw WireError("the command does not fit in a request, or the guest is gone")
        }
        defer {
            lock.lock()
            over = true
            lock.broadcast()
            lock.unlock()
        }
        if let fd = stdin { Thread.detachNewThread { self.feed(fd) } } else { channel.send(.stdinEnd) }
        if let t = timeout {
            after(t) {
                self.lock.lock()
                let late = !self.over
                self.timedOut = self.timedOut || late
                self.lock.unlock()
                guard late else { return }
                // not from this thread: a stalled connection would hold the send, and the deadline must still come
                Thread.detachNewThread { self.channel.send(.cancel) }
                self.after(self.cancelGrace) { if self.lock.withLock({ !self.over }) { self.channel.hangUp() } }
            }
        }
        var exit: Exit?
        var finished = false
        while let f = try channel.receive() {
            switch f.kind {
            case .stdout: try output(false, f.data)
            case .stderr: try output(true, f.data)
            case .window:
                let n = try JSONDecoder().decode(Int.self, from: f.data)
                lock.lock()
                window = min(Wire.window, window + max(0, min(n, Wire.window)))
                lock.broadcast()
                lock.unlock()
            case .exit where exit == nil:
                exit = try JSONDecoder().decode(Exit.self, from: f.data)
                lock.lock()
                over = true
                lock.broadcast()
                lock.unlock()
                after(outGrace) { [weak channel] in channel?.hangUp() }
            case .entry where exit != nil: files?.entry(try JSONDecoder().decode(Entry.self, from: f.data))
            case .entryData where exit != nil: files?.data(f.data)
            case .entryEnd where exit != nil: files?.end()
            case .end where exit != nil: finished = true
            default: throw WireError("the guest broke the protocol (\(f.kind))")
            }
            if finished || files?.full == true { break }
        }
        files?.abandon()
        let late = lock.withLock { timedOut }
        if exit == nil && !late { throw WireError("the guest ended while the command ran") }
        // a result without all its files would pass for a whole one
        if exit != nil && !finished && files?.full != true {
            throw WireError("the guest ended, or took too long, while its files were copied")
        }
        return Outcome(exit: exit, timedOut: late)
    }

    private func after(_ t: TimeInterval, _ f: @escaping () -> Void) {
        DispatchQueue.global().asyncAfter(deadline: .now() + t, execute: f)
    }

    private func feed(_ fd: Int32) {
        var buf = [UInt8](repeating: 0, count: Wire.chunk)
        while true {
            lock.lock()
            while window <= 0 && !over { lock.wait() }
            let room = min(window, buf.count), stop = over
            lock.unlock()
            if stop { return }
            let n = read(fd, &buf, room)
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { break }
            lock.withLock { window -= n }
            if !channel.send(.stdin, Data(buf[0..<n])) { return }
        }
        channel.send(.stdinEnd)
    }
}
