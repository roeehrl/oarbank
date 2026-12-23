// What the image build runs inside the guest, and the small readers of what the system prints (docs/design/macos-guests.md,
// D76). Kept apart from the build so that the tests can parse every script and check every reader without a guest.
import Foundation

enum Setup {
    static let user = "oarbank"
    static let agent = "/usr/local/bin/oarbank-guest-agent"
    static let label = "dev.codonic.oarbank.guest-agent"

    static let launchAgent = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
        <key>Label</key><string>\(label)</string>
        <key>ProgramArguments</key><array><string>\(agent)</string></array>
        <key>RunAtLoad</key><true/>
        <key>KeepAlive</key><true/>
        <key>LimitLoadToSessionType</key><string>Aqua</string>
        <key>ProcessType</key><string>Interactive</string>
        </dict></plist>

        """

    /// The one thing the user may do as root in a finished image: Agent.swift's `prepare`, spelled out.
    static let sudoers = Network.allCases.map { "\(user) ALL=(root) NOPASSWD: \(agent) prepare \($0.rawValue)" }
        .joined(separator: "\n") + "\n"

    /// Over the first login (ssh), as the user: standard input is the password's line, then a tar of `root.sh`, the
    /// agent and its plist. The password reaches sudo through a pipe from the shell itself, never an argument.
    static let firstLogin = """
        set -eu
        IFS= read -r p
        d=$(/usr/bin/mktemp -d)
        /usr/bin/tar -xf - -C "$d"
        printf '%s\\n' "$p" | /usr/bin/sudo -S -p '' /bin/sh "$d/root.sh" "$d"
        /bin/rm -rf "$d"
        """

    /// root.sh. The password is not needed after this: until the image is finished the user's sudo asks for none.
    static let root = """
        set -eu
        id=$(/usr/bin/id -u \(user))
        /usr/bin/install -d -m 755 -o root -g wheel /usr/local/bin /opt/oarbank
        /usr/bin/install -d -m 700 -o \(user) -g staff /opt/oarbank/work /opt/oarbank/scratch /opt/oarbank/out
        /usr/bin/install -m 755 -o root -g wheel "$1/agent" \(agent)
        /usr/bin/install -m 644 -o root -g wheel "$1/agent.plist" /Library/LaunchAgents/\(label).plist
        printf '%s\\n' '\(user) ALL=(root) NOPASSWD: ALL' > /etc/sudoers.d/oarbank
        /bin/chmod 440 /etc/sudoers.d/oarbank
        /usr/sbin/visudo -cq
        # a guest nobody watches neither sleeps, nor locks its screen, nor updates itself
        /usr/bin/pmset -a sleep 0 displaysleep 0 disksleep 0
        /usr/sbin/softwareupdate --schedule off || true
        /usr/bin/sudo -H -u \(user) /usr/bin/defaults -currentHost write com.apple.screensaver idleTime -int 0
        # the graphical session of the first start: the agent starts in it now, and at every later login by itself
        n=0
        until /bin/launchctl print "gui/$id" >/dev/null 2>&1 && /usr/bin/pgrep -qx Dock; do
            n=$((n + 1)); [ $n -lt 180 ] || { echo 'no graphical session' >&2; exit 1; }
            /bin/sleep 1
        done
        # a session that came up after the plist did has started it already, and then refuses it with an I/O error
        /bin/launchctl bootstrap "gui/$id" /Library/LaunchAgents/\(label).plist 2>/dev/null \\
            || /bin/launchctl print "gui/$id/\(label)" >/dev/null
        """

    /// Automation Mode without a password. Only on the guest's first start, right after macOS made its account, does
    /// this ask for none; so it comes before everything else, and what the tool then says decides.
    static let automation = """
        /usr/bin/automationmodetool enable-automationmode-without-authentication </dev/null &
        p=$!; n=0
        while kill -0 $p 2>/dev/null; do
            n=$((n + 1)); [ $n -lt 60 ] || { kill $p; echo 'automationmodetool waits for a person' >&2; exit 1; }
            sleep 1
        done
        """ + "\n" + automationCheck

    static let automationCheck = """
        s=$(/usr/bin/automationmodetool 2>&1); echo "$s"
        case "$s" in *'DOES NOT REQUIRE'*) ;; *) echo 'Automation Mode still asks for a password' >&2; exit 1;; esac
        """

    /// $1: the name of the Xcode the tar on standard input holds.
    static let xcodeCopy = """
        set -eu
        sudo -n /usr/bin/tar -xpf - -C /Applications
        [ "$1" = Xcode.app ] || sudo -n /bin/mv "/Applications/$1" /Applications/Xcode.app
        """

    static let xcodeSetup = """
        set -eu
        /usr/bin/codesign --verify /Applications/Xcode.app
        sudo -n /usr/bin/xcode-select -s /Applications/Xcode.app/Contents/Developer
        sudo -n /usr/bin/xcodebuild -license accept
        sudo -n /usr/bin/xcodebuild -runFirstLaunch
        # a debugger attaches to what the user runs without asking for a password
        sudo -n /usr/sbin/DevToolsSecurity -enable
        sudo -n /usr/sbin/dseditgroup -o edit -a \(user) -t user _developer
        """

    /// $1: a runtime's identifier, $2: a device type for it, $3: that type's name, $4: a device Xcode made already, or
    /// empty for one that is made for this and deleted again. One whole start, which builds what the runtime builds once (minutes) and is why the image is warmed: a
    /// job's test would time out over it.
    static let warm = """
        set -eu
        id=$4
        [ -n "$id" ] || { id=$(/usr/bin/xcrun simctl create "$3" "$2" "$1"); trap '/usr/bin/xcrun simctl delete "$id"' EXIT; }
        /usr/bin/xcrun simctl bootstatus "$id" -b
        /usr/bin/xcrun simctl shutdown "$id"
        """

    static let versions = """
        set -e
        /usr/bin/sw_vers -productVersion
        /usr/bin/sw_vers -buildVersion
        /usr/bin/xcodebuild -version | /usr/bin/sed -n 's/^Xcode //p'
        """

    /// The end of the build: no way in from a network, no root but `prepare`, and off. $1: the finished sudoers lines.
    static let finish = """
        exec sudo -n /bin/sh -c '
        set -e
        /bin/launchctl disable system/com.openssh.sshd
        /bin/launchctl bootout system/com.openssh.sshd 2>/dev/null || true
        /bin/rm -rf /opt/oarbank/scratch/*
        printf "%s" "$1" > /etc/sudoers.d/.oarbank
        /bin/chmod 440 /etc/sudoers.d/.oarbank
        /usr/sbin/visudo -cqf /etc/sudoers.d/.oarbank
        /bin/mv /etc/sudoers.d/.oarbank /etc/sudoers.d/oarbank
        /sbin/shutdown -h now' sh "$1"
        """

    /// In a clone of the finished image, without a network: what a job will rely on, and what it must not find.
    static let check = automationCheck + "\n" + """
        [ "$(/bin/launchctl managername)" = Aqua ] || { echo 'not in the graphical session' >&2; exit 1; }
        if sudo -n /usr/bin/true 2>/dev/null; then echo 'the user still has root' >&2; exit 1; fi
        if /usr/bin/nc -z -G 2 127.0.0.1 22 2>/dev/null; then echo 'remote login still answers' >&2; exit 1; fi
        """

    /// One build at a time in a directory of images: the lock, held until the descriptor is closed.
    static func buildLock(_ guests: String) throws -> Int32 {
        let path = guests + "/.lock"
        let fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw WireError("\(path): \(String(cString: strerror(errno)))") }
        if flock(fd, LOCK_EX | LOCK_NB) == 0 { return fd }
        let e = errno
        close(fd)
        throw WireError(e == EWOULDBLOCK ? "another image is being built" : "\(path): \(String(cString: strerror(e)))")
    }

    // ---------------------------------------------------------------- readers

    /// Where a restore image may come from: Apple's own host over https, whatever the framework or a redirect says.
    static func appleURL(_ u: URL) -> Bool {
        u.scheme == "https" && u.host == "updates.cdn-apple.com" && u.port == nil && u.user == nil && u.password == nil
    }

    /// The newest address macOS leased to a hardware address (/var/db/dhcpd_leases, which writes `2:6f:0:…` for
    /// `02:6f:00:…`).
    static func leasedAddress(_ leases: String, hardware: String) -> String? {
        func plain(_ mac: Substring) -> [Int?] { mac.split(separator: ":").map { Int($0, radix: 16) } }
        let want = plain(hardware[...])
        var best: (until: Int, ip: String)?
        for block in leases.components(separatedBy: "{").dropFirst() {
            var v = [String: String]()
            for line in block.split(separator: "\n") {
                let kv = line.trimmingCharacters(in: .whitespaces).split(separator: "=", maxSplits: 1).map(String.init)
                if kv.count == 2 { v[kv[0]] = kv[1] }
            }
            guard let hw = v["hw_address"], let comma = hw.firstIndex(of: ","), plain(hw[hw.index(after: comma)...]) == want,
                  let ip = v["ip_address"], ip.split(separator: ".").compactMap({ UInt8($0) }).count == 4 else { continue }
            let until = v["lease"].flatMap { Int($0.replacingOccurrences(of: "0x", with: ""), radix: 16) } ?? 0
            if until >= best?.until ?? -1 { best = (until, ip) }
        }
        return best?.ip
    }

    struct Runtime: Equatable {
        struct Kind: Equatable { let family, name, identifier: String }
        let identifier, name: String
        let kinds: [Kind]
    }

    /// The usable simulator runtimes of `simctl list runtimes -j`.
    static func runtimes(_ json: Data) throws -> [Runtime] {
        struct Kind: Decodable { let name, identifier: String; let productFamily: String? }
        struct Item: Decodable { let name, identifier: String; let isAvailable: Bool; let supportedDeviceTypes: [Kind] }
        struct List: Decodable { let runtimes: [Item] }
        return try JSONDecoder().decode(List.self, from: json).runtimes.filter(\.isAvailable).map { r in
            Runtime(identifier: r.identifier, name: r.name,
                    kinds: r.supportedDeviceTypes.map { Runtime.Kind(family: $0.productFamily ?? "", name: $0.name, identifier: $0.identifier) })
        }
    }

    /// Their names, each once: one version may come as several runtimes, for different devices.
    static func names(_ runtimes: [Runtime]) -> [String] {
        runtimes.reduce(into: []) { if !$0.contains($1.name) { $0.append($1.name) } }
    }

    struct WarmUp: Equatable { let runtimeID, runtime, type, name: String; let udid: String? }

    /// One device to start of each product family a runtime has (an iPhone and an iPad for iOS): the first of the
    /// family's that Xcode made (`simctl list devices -j`), whose own first start is then over too, else one of its
    /// first type.
    static func warmUps(_ r: Runtime, devices json: Data) throws -> [WarmUp] {
        struct Item: Decodable { let name, udid: String; let deviceTypeIdentifier: String?; let isAvailable: Bool? }
        struct List: Decodable { let devices: [String: [Item]] }
        let made = try JSONDecoder().decode(List.self, from: json).devices[r.identifier]?.filter { $0.isAvailable != false } ?? []
        var families = [String]()
        for k in r.kinds where !families.contains(k.family) { families.append(k.family) }
        return families.map { family in
            let kinds = r.kinds.filter { $0.family == family }
            for d in made {
                if let k = kinds.first(where: { $0.identifier == d.deviceTypeIdentifier }) {
                    return WarmUp(runtimeID: r.identifier, runtime: r.name, type: k.identifier, name: d.name, udid: d.udid)
                }
            }
            return WarmUp(runtimeID: r.identifier, runtime: r.name, type: kinds[0].identifier, name: kinds[0].name, udid: nil)
        }
    }
}
