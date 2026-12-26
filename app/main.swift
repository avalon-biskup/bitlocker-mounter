import SwiftUI
import AppKit
import DiskArbitration
import CoreServices
import IOKit
import IOKit.pwr_mgt
import UserNotifications
import UniformTypeIdentifiers

// MARK: - Model

struct Drive: Identifiable, Equatable {
    let id: String            // "disk6s1" or image path
    let device: String        // "/dev/disk6s1" or image path
    let name: String
    let detail: String
    let isImage: Bool
    var key = ""              // survives unplugging; names the drive's saved password
    var link: Link? = nil
    var unlocked: Unlocked?
    struct Unlocked: Equatable { var volume: String; var path: String; var readOnly: Bool; var dir: String; var pid: pid_t }
}

/// How a drive is connected: which port of the Mac, through a hub or not, and how fast.
struct Link: Equatable {
    let bus: String, speed: String, port: String, slow: Bool
    var dock: String? = nil // maker and name of the Thunderbolt dock a USB drive is plugged into
    var text: String { bus + (speed.isEmpty ? "" : " (\(speed))") + (port.isEmpty ? "" : ", \(port)") }

    static func of(disk: String) -> Link? {
        let media = IOServiceGetMatchingService(kIOMainPortDefault, IOBSDNameMatching(kIOMainPortDefault, 0, disk))
        guard media != 0 else { return nil }
        func prop(_ e: io_registry_entry_t, _ k: String) -> Any? { IORegistryEntryCreateCFProperty(e, k as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() }
        func number(_ v: Any?) -> Int? {
            if let d = v as? Data, !d.isEmpty { return d.prefix(4).enumerated().reduce(0) { $0 | Int($1.element) << (8 * $1.offset) } }
            return (v as? NSNumber)?.intValue
        }
        var speed: Int?, hubs = 0, port: Int?, pci = false, dock: (maker: String, name: String)?, e = media
        while true { // from the disk up towards the Mac
            var name = [CChar](repeating: 0, count: 128); IOObjectGetClass(e, &name); let cls = String(cString: name)
            if cls == "IOUSBHostDevice" {
                if speed == nil { speed = number(prop(e, "UsbLinkSpeed")) }
                else if number(prop(e, "USBPortType")) != 2 { hubs += 1 } // 2: built into the Mac, like the hub behind a Mac mini's front ports
            }
            if cls == "IOPCIDevice" {
                pci = true
                // A Thunderbolt dock has its own USB controller, reached over PCI. macOS notes there which Thunderbolt device it is in.
                if dock == nil, speed != nil, let id = (prop(e, "Thunderbolt Entry ID") as? NSNumber)?.uint64Value { dock = thunderboltDevice(id) }
            }
            if port == nil, let n = number(prop(e, "PortNumber")) ?? number(prop(e, "port-number")), n > 0 { port = n }
            var up: io_registry_entry_t = 0
            let r = IORegistryEntryGetParentEntry(e, kIOServicePlane, &up); IOObjectRelease(e)
            if r != KERN_SUCCESS { break }
            e = up
        }
        var buf = [CChar](repeating: 0, count: 64), len = buf.count; sysctlbyname("hw.model", &buf, &len, nil, 0)
        let mini = ["Mac16,10", "Mac16,11"].contains(String(cString: buf))
        var place = port.map { mini ? ($0 >= 5 ? L("front port") : L("rear port \($0)")) : L("port \($0)") } ?? ""
        if let dock {
            let via = dock.name.localizedCaseInsensitiveContains("thunderbolt") ? dock.name : dock.name + " (Thunderbolt)"
            place += (place.isEmpty ? "" : " ") + L("via \(via)")
        } else if hubs > 0 { place += (place.isEmpty ? "" : " ") + L("via a hub") }
        if let v = speed {
            let t = v >= 1_000_000_000 ? "\(v / 1_000_000_000) Gb/s" : "\(v / 1_000_000) Mb/s"
            return Link(bus: v < 480_000_000 ? "USB 1" : v < 5_000_000_000 ? "USB 2" : v < 40_000_000_000 ? "USB 3" : "USB4", speed: t, port: place, slow: v < 5_000_000_000,
                        dock: dock.map { ($0.maker + " " + $0.name).trimmingCharacters(in: .whitespaces) })
        }
        return pci ? Link(bus: port == nil ? "PCIe" : "Thunderbolt", speed: "", port: place, slow: false) : nil
    }
}

/// The Thunderbolt device (not the Mac itself) an entry in the I/O registry belongs to.
private func thunderboltDevice(_ id: UInt64) -> (maker: String, name: String)? {
    var e = IOServiceGetMatchingService(kIOMainPortDefault, IORegistryEntryIDMatching(id))
    while e != 0 {
        func prop(_ k: String) -> Any? { IORegistryEntryCreateCFProperty(e, k as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() }
        if let depth = prop("Depth") as? Int, let name = prop("Device Model Name") as? String {
            defer { IOObjectRelease(e) }
            return depth > 0 ? (prop("Device Vendor Name") as? String ?? "", name) : nil
        }
        var up: io_registry_entry_t = 0
        let r = IORegistryEntryGetParentEntry(e, kIOServicePlane, &up); IOObjectRelease(e)
        e = r == KERN_SUCCESS ? up : 0
    }
    return nil
}

struct Failure: Error { let message: String; var code: Int32 = 1 }

@discardableResult
func run(_ exe: String, _ args: [String], stdin: String? = nil) -> (code: Int32, out: Data, err: String) {
    let p = Process(), o = Pipe(), e = Pipe()
    p.executableURL = URL(fileURLWithPath: exe); p.arguments = args
    p.standardOutput = o; p.standardError = e
    let i = Pipe(); p.standardInput = i
    do { try p.run() } catch { return (-1, Data(), error.localizedDescription) }
    let err = drain(e)
    _ = fcntl(i.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1)
    if let stdin { try? i.fileHandleForWriting.write(contentsOf: Data(stdin.utf8)) }
    try? i.fileHandleForWriting.close()
    let out = o.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    return (p.terminationStatus, out, err())
}

/// Reads a pipe on another thread, so a full stderr can never block a process we are waiting for.
func drain(_ pipe: Pipe) -> () -> String {
    let g = DispatchGroup(), box = Box(); g.enter()
    DispatchQueue.global(qos: .utility).async { box.data = pipe.fileHandleForReading.readDataToEndOfFile(); g.leave() }
    return { g.wait(); return String(decoding: box.data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines) }
}
final class Box: @unchecked Sendable { var data = Data() }

/// Like run(), but reports each line of output as it arrives.
func runLive(_ exe: String, _ args: [String], stdin: String? = nil, talk: Talk? = nil, line: @escaping @Sendable (String) -> Void) -> (code: Int32, err: String) {
    let p = Process(), o = Pipe(), e = Pipe(), i = Pipe()
    p.executableURL = URL(fileURLWithPath: exe); p.arguments = args
    p.standardOutput = o; p.standardError = e; p.standardInput = i
    do { try p.run() } catch { return (-1, error.localizedDescription) }
    let err = drain(e)
    _ = fcntl(i.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1) // it may exit before reading an answer
    if let stdin { try? i.fileHandleForWriting.write(contentsOf: Data(stdin.utf8)) }
    if let talk { talk.open(i.fileHandleForWriting) } else { try? i.fileHandleForWriting.close() }
    defer { talk?.close() }
    var buf = Data()
    while case let d = o.fileHandleForReading.availableData, !d.isEmpty {
        buf.append(d)
        while let nl = buf.firstIndex(of: 10) { line(String(decoding: buf[buf.startIndex..<nl], as: UTF8.self)); buf.removeSubrange(buf.startIndex...nl) }
    }
    p.waitUntilExit()
    return (p.terminationStatus, err())
}

func plist(_ args: [String]) -> [String: Any] {
    let d = run("/usr/sbin/diskutil", args).out
    return (try? PropertyListSerialization.propertyList(from: d, format: nil)) as? [String: Any] ?? [:]
}

/// BSD device -> (mount point, read-only), from the kernel's mount table.
func mountTable() -> [String: (path: String, ro: Bool, type: String)] {
    var buf: UnsafeMutablePointer<statfs>?
    let n = getmntinfo(&buf, MNT_NOWAIT)
    var r: [String: (String, Bool, String)] = [:]
    for i in 0..<Int(max(n, 0)) {
        guard var s = buf?[i] else { continue }
        let from = withUnsafePointer(to: &s.f_mntfromname) { $0.withMemoryRebound(to: CChar.self, capacity: Int(MAXPATHLEN)) { String(cString: $0) } }
        let on = withUnsafePointer(to: &s.f_mntonname) { $0.withMemoryRebound(to: CChar.self, capacity: Int(MAXPATHLEN)) { String(cString: $0) } }
        let type = withUnsafePointer(to: &s.f_fstypename) { $0.withMemoryRebound(to: CChar.self, capacity: Int(MFSTYPENAMELEN)) { String(cString: $0) } }
        r[from] = (on, s.f_flags & UInt32(MNT_RDONLY) != 0, type)
    }
    return r
}

enum Backend {
    static let ctl = Bundle.main.resourceURL!.appendingPathComponent("blctl").path

    static let base: String = {
        var b = [CChar](repeating: 0, count: 1024)
        confstr(_CS_DARWIN_USER_CACHE_DIR, &b, b.count)
        return String(cString: b) + "bitlocker-mounter"
    }()

    static func pairs(_ t: String, _ sep: Character) -> [String: String] {
        var kv: [String: String] = [:]
        for l in t.split(whereSeparator: { $0 == sep || $0 == "\n" }) { let p = l.split(separator: "=", maxSplits: 1); if p.count == 2 { kv[String(p[0])] = String(p[1]) } }
        return kv
    }

    struct State { let dev, img, dir: String; let pid: pid_t }
    static let bootTime: Date = {
        var tv = timeval(), n = MemoryLayout<timeval>.size
        sysctlbyname("kern.boottime", &tv, &n, nil, 0); return Date(timeIntervalSince1970: TimeInterval(tv.tv_sec))
    }()
    static func states() -> [State] {
        ((try? FileManager.default.contentsOfDirectory(atPath: base)) ?? []).compactMap { d -> State? in
            let f = "\(base)/\(d)/state"
            // written before this Mac last started: the session ended with the restart, so the record means nothing
            if let m = (try? FileManager.default.attributesOfItem(atPath: f))?[.modificationDate] as? Date, m < bootTime {
                if d.hasPrefix("disk") || d.hasPrefix("img-") { try? FileManager.default.removeItem(atPath: "\(base)/\(d)") }
                return nil
            }
            guard let t = try? String(contentsOfFile: f, encoding: .utf8) else { return nil }
            let kv = pairs(t, "\n")
            guard let dev = kv["dev"], let img = kv["img"], let pid = pid_t(kv["pid"] ?? "") else { return nil }
            var name = [CChar](repeating: 0, count: 256) // after a crash or restart the number may belong to something else
            guard proc_name(pid, &name, 256) > 0, String(cString: name) == "blserve" else { return nil }
            return State(dev: dev, img: img, dir: "\(base)/\(d)", pid: pid)
        }
    }

    /// Live numbers published by blserve.
    struct Stats { var rd = 0.0, wr = 0.0; var dirty = false, flushing = false; var rerr = 0, werr = 0, serr = 0 }
    static func stats(_ dir: String) -> Stats? {
        guard let t = try? String(contentsOfFile: dir + "/stats", encoding: .utf8) else { return nil }
        let k = pairs(t, " "); func n(_ s: String) -> Double { Double(k[s] ?? "") ?? 0 }
        return Stats(rd: n("rd"), wr: n("wr"), dirty: n("dirty") > 0, flushing: n("flushing") > 0, rerr: Int(n("rerr")), werr: Int(n("werr")), serr: Int(n("serr")))
    }

    /// How past ejects ended: written by blctl, also when the drive was ejected in Finder or just pulled out.
    static func results() -> [(file: String, dev: String, name: String, result: String)] {
        ((try? FileManager.default.contentsOfDirectory(atPath: base)) ?? []).filter { $0.hasPrefix("result-") && !$0.hasSuffix(".tmp") }.compactMap {
            guard let t = try? String(contentsOfFile: "\(base)/\($0)", encoding: .utf8) else { return nil }
            let k = pairs(t, "\n"); return ("\(base)/\($0)", k["dev"] ?? "", k["name"] ?? "", k["result"] ?? "")
        }
    }

    /// Identifies a drive's BitLocker header, so we know whether it has been backed up.
    static func headerID(_ dir: String) -> String? {
        guard let f = FileHandle(forReadingAtPath: dir + "/header"), let d = try? f.read(upToCount: 36), d.count == 36 else { return nil }
        return d[20..<36].map { String(format: "%02x", $0) }.joined()
    }

    /// Saves everything macOS and the drive are still holding in memory.
    static func saveNow(path: String, pid: pid_t) { sync_volume_np(path, SYNC_VOLUME_FULLSYNC | SYNC_VOLUME_WAIT); kill(pid, SIGUSR2) }

    static func scan(images: [String]) -> [Drive] {
        let st = states(), mt = mountTable()
        func unlocked(_ dev: String) -> Drive.Unlocked? {
            guard let s = st.first(where: { $0.dev == dev }), let m = mt["/dev/" + s.img] else { return nil }
            return .init(volume: (m.path as NSString).lastPathComponent, path: m.path, readOnly: m.ro, dir: s.dir, pid: s.pid)
        }
        var out: [Drive] = []
        let da = DASessionCreate(nil)
        var names: [String: String] = [:], links: [String: Link?] = [:]
        func mediaName(_ whole: String) -> String {
            if let n = names[whole] { return n }
            var n = ""
            if let da, let disk = DADiskCreateFromBSDName(nil, da, whole), let d = DADiskCopyDescription(disk) as? [String: Any] {
                // the model is what diskutil calls the media name ("M3 Portable", not "Seagate M3 Portable Media")
                n = ((d[kDADiskDescriptionDeviceModelKey as String] ?? d[kDADiskDescriptionMediaNameKey as String]) as? String ?? "").trimmingCharacters(in: .whitespaces)
            }
            names[whole] = n; return n
        }
        let kinds: Set<String> = ["Microsoft Basic Data", "Windows_NTFS", "Windows_FAT_32", "Windows_FAT_16", "DOS_FAT_32", "", "None"]
        // "testVirtualDisks" is a hidden preference for testing with attached images instead of real drives
        for disk in plist(["list", "-plist"] + (UserDefaults.standard.bool(forKey: "testVirtualDisks") ? [] : ["physical"]))["AllDisksAndPartitions"] as? [[String: Any]] ?? [] {
            guard let whole = disk["DeviceIdentifier"] as? String else { continue }
            let parts = disk["Partitions"] as? [[String: Any]] ?? []
            let candidates = parts.isEmpty ? [disk] : parts
            for p in candidates {
                guard let id = p["DeviceIdentifier"] as? String, kinds.contains(p["Content"] as? String ?? "") else { continue }
                // Mounted by macOS, so not locked, except BitLocker To Go on a FAT drive: there only its small "discovery" volume is.
                var toGo = false
                if let m = mt["/dev/" + id] { toGo = m.type == "msdos" && access(m.path + "/BitLockerToGo.exe", F_OK) == 0; if !toGo { continue } }
                let media = mediaName(whole)
                if links[whole] == nil { links[whole] = .some(Link.of(disk: whole)) }
                let size = ByteCountFormatter.string(fromByteCount: (p["Size"] as? NSNumber)?.int64Value ?? 0, countStyle: .file)
                out.append(Drive(id: id, device: "/dev/" + id, name: media.isEmpty ? id : media, detail: "\(size) · \(id)" + (toGo ? " · BitLocker To Go" : ""), isImage: false, key: Saved.key(bsd: id), link: links[whole] ?? nil, unlocked: unlocked("/dev/" + id)))
            }
        }
        // An open image stays listed after it is renamed or moved, so it can still be ejected.
        for path in images where FileManager.default.fileExists(atPath: path) || st.contains(where: { $0.dev == path }) {
            let size = (try? FileManager.default.attributesOfItem(atPath: path)[.size] as? Int64)
            out.append(Drive(id: path, device: path, name: (path as NSString).lastPathComponent,
                             detail: size.map { ByteCountFormatter.string(fromByteCount: $0, countStyle: .file) + " · " + L("Disk image") } ?? L("Disk image, moved or renamed since it was opened"), isImage: true, key: "img:" + path, unlocked: unlocked(path)))
        }
        return out
    }

    /// Runs as the user. The secret goes over stdin, never through a command line, the environment or a file.
    static func unlock(_ d: Drive, secret: String, kind: KeyKind, write: Bool, talk: Talk, ask: @escaping @Sendable () -> Void, step: @escaping @Sendable (String) -> Void) throws {
        let r = runLive(ctl, ["mount", d.device, write ? "rw" : "ro", kind.rawValue], stdin: kind == .clear ? nil : secret + "\n", talk: talk) {
            if $0.hasPrefix("STEP ") { step(String($0.dropFirst(5))) } else if talk.heard($0) { ask() }
        }
        Protector.remember(d.key, talk.found)
        if r.code == 10 { throw CancellationError() }
        if r.code != 0 { throw Failure(message: fromHelper(r.err), code: r.code) }
    }

    static func eject(_ d: Drive, keepConnected: Bool, step: @escaping @Sendable (String) -> Void) throws {
        guard states().contains(where: { $0.dev == d.device }) else { return }
        let r = runLive(ctl, [keepConnected ? "lock" : "unmount", d.device]) { if $0.hasPrefix("STEP ") { step(String($0.dropFirst(5))) } }
        if r.code == 0 || r.code == 21 { return } // 21: reported through results()
        if r.code == 20 {
            var m = L("A file on this drive is still open. Close it, then eject again. Don't unplug the drive yet.")
            if let g = r.err.range(of: #"dissented by PID \d+ \(([^)]*)\)"#, options: .regularExpression) {
                let app = String((r.err[g].split(separator: "(").last ?? "").dropLast())
                if !app.isEmpty && app != "kernel" { m = L("“\((app as NSString).lastPathComponent)” is still using this drive. Quit it, or wait for it to finish, then eject again. Don't unplug the drive yet.") }
            }
            throw Failure(message: m)
        }
        throw Failure(message: fromHelper(r.err))
    }
}

// MARK: - Saving, sleep and keep-awake

/// Pushes finished files to the drive soon after they change, instead of macOS's usual 30 seconds or so.
final class AutoSaver {
    private var stream: FSEventStreamRef?
    private let path: String, pid: pid_t
    private let q = DispatchQueue(label: "autosave", qos: .utility)
    init(path: String, pid: pid_t) {
        self.path = path; self.pid = pid
        var c = FSEventStreamContext(version: 0, info: Unmanaged.passUnretained(self).toOpaque(), retain: nil, release: nil, copyDescription: nil)
        stream = FSEventStreamCreate(nil, { _, info, _, _, _, _ in
            let me = Unmanaged<AutoSaver>.fromOpaque(info!).takeUnretainedValue()
            sync_volume_np(me.path, SYNC_VOLUME_WAIT)
        }, &c, [path] as CFArray, FSEventStreamEventId(kFSEventStreamEventIdSinceNow), 2, 0)
        if let stream { FSEventStreamSetDispatchQueue(stream, q); FSEventStreamStart(stream) }
    }
    deinit { if let s = stream { FSEventStreamStop(s); FSEventStreamInvalidate(s); q.sync {}; FSEventStreamRelease(s) } }
}

final class Power {
    static let shared = Power()
    private var port: io_connect_t = 0, notifier: io_object_t = 0, np: IONotificationPortRef?
    private var assertion: IOPMAssertionID = 0

    func start() {
        port = IORegisterForSystemPower(nil, &np, { _, _, type, arg in
            let id = Int(bitPattern: arg)
            switch type {
            case 0xe0000270: IOAllowPowerChange(Power.shared.port, id)      // may the Mac sleep?
            case 0xe0000280:                                                 // it is about to
                Task { @MainActor in
                    await Model.shared.prepareForSleep()
                    IOAllowPowerChange(Power.shared.port, id)
                }
            default: break
            }
        }, &notifier)
        if let np { CFRunLoopAddSource(CFRunLoopGetMain(), IONotificationPortGetRunLoopSource(np).takeUnretainedValue(), .commonModes) }
        DistributedNotificationCenter.default().addObserver(forName: .init("com.apple.screenIsLocked"), object: nil, queue: .main) { _ in
            Task { @MainActor in if UserDefaults.standard.bool(forKey: "lockOnScreenLock") { await Model.shared.lockAll(sleep: false) } }
        }
    }
    func keepAwake(_ on: Bool) {
        if on, assertion == 0 { IOPMAssertionCreateWithName(kIOPMAssertPreventUserIdleSystemSleep as CFString, IOPMAssertionLevel(kIOPMAssertionLevelOn), "Copying to or from a BitLocker drive" as CFString, &assertion) }
        if !on, assertion != 0 { IOPMAssertionRelease(assertion); assertion = 0 }
    }
}

// MARK: - App state

struct Job: Equatable { var kind: Kind; var step: String; var asking = false; let since = Date(); var base = 0.0; enum Kind { case unlock, eject, lock } }

struct Live: Equatable {
    var rd = 0.0, wr = 0.0, readRate = 0.0, writeRate = 0.0
    var dirty = false, flushing = false
    var readErrors = 0, writeErrors = 0
    var total: Int64 = 0, free: Int64 = 0
    var active: Bool { readRate > 200_000 || writeRate > 200_000 }
}

struct Note: Identifiable, Equatable {
    enum Kind { case good, info, warn, bad }
    let id = UUID(); let kind: Kind; let text: String; let date = Date()
    var about: String? = nil   // the volume it concerns
    var reopen: String? = nil  // id of a drive to offer unlocking again
}

func bytes(_ n: Double) -> String { ByteCountFormatter.string(fromByteCount: Int64(n), countStyle: .file) }

@MainActor final class Model: ObservableObject {
    static let shared = Model()
    @Published var drives: [Drive] = []
    @Published var jobs: [String: Job] = [:]
    @Published var live: [String: Live] = [:]
    @Published var notes: [Note] = []
    @Published var log: [Note] = []
    @Published var awake = false
    @Published var error: String?
    @Published var scanned = false
    @Published var scanning = false
    @Published var backedUp = Set(UserDefaults.standard.stringArray(forKey: "headersBackedUp") ?? []) { didSet { UserDefaults.standard.set(Array(backedUp), forKey: "headersBackedUp") } }
    @AppStorage("images") private var imagesRaw = ""
    private var session: DASession?
    private var again = false
    private var savers: [String: AutoSaver] = [:]
    @Published var saved: [String: Saved.Prefs] = Saved.all()
    private var autoSeen = Set<String>()   // drives already considered for automatic unlocking since they appeared
    private var lastActive = Date.distantPast
    private var pulled: [String: (name: String, date: Date)] = [:]  // drives disconnected without ejecting, by key
    private var busy: [String: Date] = [:]                          // when each unlocked drive was last used
    var samples: [String: [Sample]] = [:]                           // the last five minutes of speeds, by device
    let history = History.shared
    let copier = Copier.shared

    var images: [String] {
        get { imagesRaw.split(separator: "\n").map(String.init) }
        set { imagesRaw = newValue.joined(separator: "\n") }
    }

    func start() {
        guard session == nil, let s = DASessionCreate(nil) else { return }
        session = s
        let cb: DADiskAppearedCallback = { _, _ in Task { @MainActor in Model.shared.refresh() } }
        DARegisterDiskAppearedCallback(s, nil, cb, nil)
        DARegisterDiskDisappearedCallback(s, nil, cb, nil)
        DARegisterDiskDescriptionChangedCallback(s, nil, kDADiskDescriptionWatchVolumePath.takeUnretainedValue(), { _, _, _ in Task { @MainActor in Model.shared.refresh() } }, nil)
        DASessionSetDispatchQueue(s, .main)
        Power.shared.start()
        refresh()
        Task {
            while true {
                await poll()
                try? await Task.sleep(for: .milliseconds(drives.contains { $0.unlocked != nil } || !jobs.isEmpty ? 500 : 1500))
            }
        }
    }

    /// For Shortcuts, which may start the app without showing its window: waits for the first look at the drives.
    func ready() async { start(); for _ in 0..<100 where !scanned { try? await Task.sleep(for: .milliseconds(100)) } }

    // MARK: saved passwords

    func autoUnlock(_ d: Drive, _ p: Saved.Prefs) async {
        record(.info, L("“\(p.name.isEmpty ? d.name : p.name)” was connected. Unlocking it with its saved key."))
        await unlockSaved(d, p, auto: true)
    }
    func unlockSaved(_ d: Drive, _ p: Saved.Prefs, auto: Bool = false) async {
        let name = p.name.isEmpty ? d.name : p.name, key = d.key
        guard let s = await Task.detached(operation: { Saved.secret(key) }).value else {
            tell(.warn, L("The saved key for “\(name)” couldn't be read from the keychain. Unlock it by hand to save it again."), about: name); return
        }
        do { try await unlock(d, secret: s, kind: p.how, write: p.write, automatic: auto) }
        catch is CancellationError { if auto { tell(.info, L("Unlocking “\(name)” was cancelled. Unlock it when you're ready.")) } }
        catch let f as Failure where f.code == 2 { tell(.bad, L("The saved key no longer unlocks “\(name)”. Unlock it by hand to save the new one."), about: name) }
        catch { tell(.bad, L("Couldn't unlock “\(name)”: \((error as? Failure)?.message ?? error.localizedDescription)"), about: name) }
    }
    func remember(_ d: Drive, secret: String, kind: KeyKind, write: Bool, auto: Bool) async {
        let name = drives.first { $0.id == d.id }?.unlocked?.volume ?? d.name, key = d.key
        let p = Saved.Prefs(recovery: kind == .recovery, write: write, auto: auto, name: name, kind: kind)
        let value = kind == .clear ? "-" : secret
        if let err = await Task.detached(operation: { Saved.save(key, secret: value, prefs: p) }).value { tell(.warn, L("The key for “\(name)” wasn't saved: \(err)"), about: name); return }
        saved = Saved.all()
        record(.good, auto ? L("The key for “\(name)” is saved in the keychain, and it will unlock automatically when connected.") : L("The key for “\(name)” is saved in the keychain."))
    }
    func forget(_ key: String) {
        let name = saved[key]?.name ?? L("The drive")
        Saved.forget(key); saved = Saved.all(); record(.info, L("The saved key for “\(name)” was removed from the keychain."))
    }
    func setAuto(_ key: String, _ on: Bool) {
        guard var p = saved[key] else { return }
        p.auto = on; Saved.setPrefs(key, p); saved = Saved.all()
    }

    func refresh() {
        if scanning { again = true; return }
        scanning = true; let imgs = images
        Task {
            let d = await Task.detached { Backend.scan(images: imgs) }.value
            apply(d)
            try? await Task.sleep(for: .milliseconds(400))
            scanning = false
            if again { again = false; refresh() }
        }
    }

    private func apply(_ d: [Drive]) {
        for x in d where !x.isImage && scanned && !drives.contains(where: { $0.id == x.id }) { record(.info, L("“\(x.name)” was connected.")) }
        if d != drives { drives = d }
        scanned = true
        // Automatic unlocking: once per appearance, so a drive locked by hand stays locked until it is plugged in again.
        autoSeen.formIntersection(d.map(\.id))
        for x in d where !autoSeen.contains(x.id) {
            autoSeen.insert(x.id)
            if x.unlocked == nil, jobs[x.id] == nil {
                let lost = x.key.isEmpty ? nil : pulled.removeValue(forKey: x.key)
                if let p = saved[x.key], p.auto { Task { await autoUnlock(x, p) } }
                else if let lost, lost.date.timeIntervalSinceNow > -3600 { tell(.warn, L("“\(lost.name)” is connected again. Unlock it to check your recent files."), about: lost.name, reopen: x.id) }
            }
        }
        let open = Dictionary(uniqueKeysWithValues: d.compactMap { x in x.unlocked.map { (x.id, $0) } })
        for x in d { if let u = x.unlocked { history.opened(x, u) } }
        for id in savers.keys where open[id] == nil { savers[id] = nil }
        for (id, u) in open where savers[id] == nil && !u.readOnly && jobs[id]?.kind != .eject && jobs[id]?.kind != .lock { savers[id] = AutoSaver(path: u.path, pid: u.pid) }
    }

    // MARK: live numbers, twice a second

    private var lastPoll = Date()
    private func poll() async {
        let now = Date(), dt = max(now.timeIntervalSince(lastPoll), 0.1); lastPoll = now
        let paths = Dictionary(uniqueKeysWithValues: drives.compactMap { x in x.unlocked.map { (x.device, $0.path) } })
        let (st, res) = await Task.detached { () -> ([(dev: String, stats: Backend.Stats, total: Int64?, free: Int64?)], [(file: String, dev: String, name: String, result: String)]) in
            (Backend.states().compactMap { s in
                guard let n = Backend.stats(s.dir) else { return nil }
                var f = statfs(); let ok = paths[s.dev].map { statfs($0, &f) == 0 } == true
                let b = Int64(f.f_bsize)
                return (s.dev, n, ok ? Int64(f.f_blocks) * b : nil, ok ? Int64(f.f_bavail) * b : nil)
            }, Backend.results())
        }.value

        var next: [String: Live] = [:]
        for s in st {
            let old = live[s.dev]; var l = old ?? Live(rd: s.stats.rd, wr: s.stats.wr)
            func smooth(_ prev: Double, _ new: Double, _ was: Double) -> Double { let r = max(0, new - was) / dt, v = prev * 0.5 + r * 0.5; return v < 1000 ? 0 : v }
            l.readRate = smooth(l.readRate, s.stats.rd, l.rd); l.writeRate = smooth(l.writeRate, s.stats.wr, l.wr)
            l.rd = s.stats.rd; l.wr = s.stats.wr; l.dirty = s.stats.dirty; l.flushing = s.stats.flushing
            l.readErrors = s.stats.rerr; l.writeErrors = s.stats.werr + s.stats.serr
            if let t = s.total { l.total = t }; if let f = s.free { l.free = f }
            let name = drives.first { $0.device == s.dev }?.unlocked?.volume ?? L("The drive")
            if old == nil || abs(s.stats.rd - (old?.rd ?? 0)) + abs(s.stats.wr - (old?.wr ?? 0)) > 65536 { busy[s.dev] = now }
            samples[s.dev, default: []].append(Sample(date: now, read: l.readRate, write: l.writeRate))
            if let n = samples[s.dev]?.count, n > 660 { samples[s.dev]?.removeFirst(60) }
            history.update(s.dev, l)
            if l.writeErrors > 0 && (old?.writeErrors ?? 0) == 0 { tell(.bad, L("“\(name)” could not save some data. Stop copying, keep the original files, and check the drive in Windows."), about: name) }
            if l.readErrors > 0 && (old?.readErrors ?? 0) == 0 { tell(.bad, L("“\(name)” could not read some data. The drive may be failing, so back it up."), about: name) }
            next[s.dev] = l
        }
        if next != live { live = next }

        for r in res {
            // jobs are keyed by drive id ("disk6s1"), results by device ("/dev/disk6s1"): an eject in progress reads its own result
            let id = drives.first { $0.device == r.dev }?.id ?? r.dev
            if let k = jobs[id]?.kind, k == .eject || k == .lock { continue }
            // give a blctl that may be waiting for this file time to read it
            if let m = (try? FileManager.default.attributesOfItem(atPath: r.file))?[.modificationDate] as? Date, now.timeIntervalSince(m) < 1.5 { continue }
            try? FileManager.default.removeItem(atPath: r.file)
            let v = r.name.isEmpty ? nil : r.name, n = v.map { "“\($0)”" } ?? L("The drive")
            let key = history.closed(r.dev, result: r.result)
            samples[r.dev] = nil; busy[r.dev] = nil
            switch r.result {
            case "safe": tell(.good, L("\(n) is ejected. Everything is saved and you can unplug it."), about: v)
            case "locked": tell(.good, r.dev.hasPrefix("/dev/") ? L("\(n) is locked. Everything is saved, so you can also unplug it.") : L("\(n) is locked. Everything is saved."), about: v)
            case "unplugged":
                if let key, !key.isEmpty { pulled[key] = (r.name.isEmpty ? L("The drive") : r.name, now) }
                tell(.bad, L("\(n) was disconnected without ejecting. The last changes may be lost. Check your recent files, and run an error check on it in Windows."), about: v)
            case "crashed": tell(.bad, L("\(n) was closed because of an internal error. The last changes may be lost. Unplug it, plug it back in, and check your recent files."), about: v)
            default: tell(.bad, L("\(n) was ejected, but some changes could not be saved. Check your recent files before deleting any originals."), about: v)
            }
            refresh()
        }

        if live.values.contains(where: \.active) || copier.running { lastActive = now }
        let a = now.timeIntervalSince(lastActive) < 15
        if a != awake { awake = a; Power.shared.keepAwake(a) }

        // Lock drives nobody has used for a while
        let idle = Double(UserDefaults.standard.integer(forKey: "idleLock")) * 60
        if idle > 0 {
            for d in drives where d.unlocked != nil && jobs[d.id] == nil && !copier.uses(d.unlocked!.path) && Health.running[d.device] == nil {
                guard let last = busy[d.device], now.timeIntervalSince(last) > idle else { continue }
                busy[d.device] = now // if a file is still open, try again after the same time
                let name = d.unlocked!.volume, minutes = Int(idle / 60)
                Task { if await eject(d, keepConnected: true, quiet: true) { record(.info, L("“\(name)” was locked after \(minutes) minutes without use.")) } }
            }
        }
    }

    // MARK: messages

    func record(_ k: Note.Kind, _ t: String) { log.insert(Note(kind: k, text: t), at: 0); if log.count > 300 { log.removeLast() } }
    func tell(_ k: Note.Kind, _ t: String, about: String? = nil, reopen: String? = nil) {
        record(k, t)
        let n = Note(kind: k, text: t, about: about, reopen: reopen)
        if k != .info, let about { notes.removeAll { $0.kind == .good && $0.about == about } } // no stale "all saved" next to a newer problem
        notes.removeAll { $0.text == t }; notes.insert(n, at: 0)
        if notes.count > 4 { notes.removeLast() }
        if k == .good { Task { try? await Task.sleep(for: .seconds(60)); notes.removeAll { $0.id == n.id } } }
        guard !NSApp.isActive else { return }
        let c = UNMutableNotificationContent(); c.title = k == .bad ? L("Drive problem") : "BitLocker Mounter"; c.body = t
        if k == .bad { c.sound = .default }
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: UUID().uuidString, content: c, trigger: nil))
    }

    // MARK: actions

    func unlock(_ d: Drive, secret: String, kind: KeyKind, write: Bool, automatic: Bool = false) async throws {
        guard jobs[d.id] == nil else { throw Failure(message: L("This drive is already being opened.")) }
        jobs[d.id] = Job(kind: .unlock, step: "auth"); notes.removeAll { $0.about == d.name || $0.reopen == d.id }
        let t = Date(), talk = Talk(automatic: automatic); talks[d.id] = talk
        defer { jobs[d.id] = nil; talks[d.id] = nil; refresh() }
        do {
            try await Task.detached {
                try Backend.unlock(d, secret: secret, kind: kind, write: write, talk: talk, ask: { Task { @MainActor in Model.shared.jobs[d.id]?.asking = true } }) { s in Task { @MainActor in Model.shared.jobs[d.id]?.step = s } }
            }.value
        } catch let e as Failure { record(.bad, L("Couldn't unlock “\(d.name)”: \(e.message)")); throw e }
        let imgs = images
        apply(await Task.detached { Backend.scan(images: imgs) }.value)
        if let u = drives.first(where: { $0.id == d.id })?.unlocked {
            let secs = Int(Date().timeIntervalSince(t).rounded())
            record(.good, u.readOnly ? L("“\(u.volume)” was unlocked for reading in \(secs) s.") : L("“\(u.volume)” was unlocked for reading and writing in \(secs) s."))
            NSWorkspace.shared.open(URL(fileURLWithPath: u.path))
            if talk.unclean {
                tell(.warn, u.readOnly ? L("“\(u.volume)” wasn't closed properly last time, so it is open for reading only. Run an error check on it in Windows. To write to it before that, lock it and unlock it again.")
                                       : L("“\(u.volume)” wasn't closed properly last time. Check your recent files, and run an error check on it in Windows when you can."), about: u.volume)
            } else if write && u.readOnly { tell(.warn, L("“\(u.volume)” is open, but only for reading. Either Windows wasn't fully shut down, or this Mac has no NTFS driver that can write."), about: u.volume) }
            _ = try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound])
        }
    }
    private var talks: [String: Talk] = [:]
    func answer(_ id: String, write: Bool) {
        jobs[id]?.asking = false; let t = talks[id]
        Task.detached { t?.answer(write: write) }
    }

    @discardableResult func eject(_ d: Drive, keepConnected: Bool = false, quiet: Bool = false) async -> Bool {
        guard jobs[d.id] == nil else { return false }
        if let u = d.unlocked, copier.uses(u.path) { if !quiet { error = L("“\(u.volume)” is being used by Copy & Verify. Stop the copy first. It can be resumed later.") }; return false }
        await Health.stop(d.device)
        savers[d.id] = nil
        jobs[d.id] = Job(kind: keepConnected ? .lock : .eject, step: "save", base: live[d.device]?.wr ?? 0)
        defer { jobs[d.id] = nil; refresh() }
        do {
            try await Task.detached { try Backend.eject(d, keepConnected: keepConnected) { s in Task { @MainActor in Model.shared.jobs[d.id]?.step = s } } }.value
            return true
        } catch {
            let m = (error as? Failure)?.message ?? error.localizedDescription
            if !quiet { record(.warn, m); self.error = m }; return false
        }
    }

    func lockAll(sleep: Bool) async {
        for d in drives { if let u = d.unlocked { record(.info, sleep ? L("Locking “\(u.volume)” because the Mac is going to sleep.") : L("Locking “\(u.volume)” because the screen was locked.")); await eject(d, keepConnected: true) } }
    }
    @discardableResult func ejectAll() async -> Bool {
        var ok = true
        for d in drives where d.unlocked != nil { ok = await eject(d) && ok }
        return ok
    }

    func saveNow(_ d: Drive) {
        guard let u = d.unlocked else { return }
        Task { await Task.detached { Backend.saveNow(path: u.path, pid: u.pid) }.value; record(.info, L("Saved everything on “\(u.volume)”.")) }
    }

    /// macOS allows about 30 seconds here.
    func prepareForSleep() async {
        let open = drives.filter { $0.unlocked != nil }
        if open.isEmpty { return }
        let lock = UserDefaults.standard.bool(forKey: "lockOnSleep")
        let work = Task { @MainActor in
            for d in open {
                let u = d.unlocked!
                if !u.readOnly {
                    await Task.detached {
                        Backend.saveNow(path: u.path, pid: u.pid); try? await Task.sleep(for: .milliseconds(300))
                        for _ in 0..<80 { guard let s = Backend.stats(u.dir), s.dirty || s.flushing else { break }; try? await Task.sleep(for: .milliseconds(200)) }
                    }.value
                }
            }
            if lock { await lockAll(sleep: true) } else { record(.info, L("Saved everything before the Mac went to sleep.")) }
        }
        await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
            var done = false
            func finish() { if !done { done = true; c.resume() } }
            Task { @MainActor in await work.value; finish() }
            Task { @MainActor in try? await Task.sleep(for: .seconds(24)); finish() }
        }
    }

    private var headerIDs: [String: String] = [:] // session folder -> header id; read once, not on every redraw
    private func headerID(_ d: Drive) -> String? {
        guard let u = d.unlocked else { return nil }
        let k = u.dir + "#\(u.pid)"
        if let h = headerIDs[k] { return h }
        let h = Backend.headerID(u.dir); if let h { headerIDs[k] = h }; return h
    }
    func needsBackup(_ d: Drive) -> Bool { headerID(d).map { !backedUp.contains($0) } ?? false }
    func dismissBackup(_ d: Drive) { if let h = headerID(d) { backedUp.insert(h) } }
    func backUpHeader(_ d: Drive) {
        guard let u = d.unlocked, let h = Backend.headerID(u.dir), let data = try? Data(contentsOf: URL(fileURLWithPath: u.dir + "/header")) else { error = L("This drive's unlock header could not be read."); return }
        let p = NSSavePanel(); p.nameFieldStringValue = L("\(u.volume) BitLocker header") + ".blheader"
        p.message = L("Keep this somewhere other than the drive itself. It doesn't contain your password, but keep it private.")
        p.directoryURL = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
        guard p.runModal() == .OK, let url = p.url else { return }
        if url.path.hasPrefix(u.path + "/") { error = L("Save the backup on your Mac instead. On the drive itself it couldn't help if the drive stops unlocking."); return }
        do { try data.write(to: url, options: .atomic); backedUp.insert(h); tell(.good, L("The unlock header of “\(u.volume)” is backed up.")) }
        catch { self.error = error.localizedDescription }
    }

    func addImage() {
        let p = NSOpenPanel(); p.message = L("Choose a raw image of a BitLocker volume")
        if p.runModal() == .OK, let u = p.url { if !images.contains(u.path) { images.append(u.path) }; refresh() }
    }
    func removeImage(_ d: Drive) { images.removeAll { $0 == d.device }; refresh() }
}

// MARK: - Views

struct UnlockProgress: View {
    let step: String, since: Date, kind: KeyKind, image: Bool
    var steps: [(id: String, title: String, hint: String)] { [
        ("auth", image ? L("Open the disk image") : L("Get permission to open the drive"), image ? "" : L("If macOS asks, enter your Mac's password, not the drive's.")),
        ("header", L("Read the drive's BitLocker header"), L("A sleeping drive may take a few seconds to spin up.")),
        ("key", kind == .recovery ? L("Check the recovery key") : kind == .password ? L("Check the password") : L("Check the key"), kind == .password || kind == .recovery ? L("This is slow on purpose: it protects the drive from guessing.") : ""),
        ("connect", L("Connect the unlocked drive"), ""),
        ("files", L("Open its files"), L("Large drives take longer."))] }
    var body: some View {
        let now = steps.firstIndex { $0.id == step } ?? 0
        VStack(alignment: .leading, spacing: 10) {
            ProgressView(value: Double(now), total: Double(steps.count)).animation(.default, value: now)
            ForEach(Array(steps.enumerated()), id: \.offset) { i, s in
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Group {
                        if i < now { Image(systemName: "checkmark.circle.fill").foregroundStyle(.green) }
                        else if i == now { ProgressView().controlSize(.mini) }
                        else { Image(systemName: "circle").foregroundStyle(.tertiary) }
                    }.frame(width: 16)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(s.title).foregroundStyle(i > now ? .secondary : .primary)
                        if i == now && !s.hint.isEmpty { Text(s.hint).font(.caption).foregroundStyle(.secondary) }
                    }
                }
            }
            TimelineView(.periodic(from: since, by: 1)) { t in Text("\(max(0, Int(t.date.timeIntervalSince(since)))) seconds").font(.caption).monospacedDigit().foregroundStyle(.secondary) }
        }.padding(.vertical, 4)
    }
}

struct Row: View {
    let drive: Drive
    @EnvironmentObject var model: Model
    @Binding var sheet: Drive?
    @Environment(\.openWindow) private var openWindow
    var body: some View {
        let job = model.jobs[drive.id], l = model.live[drive.device]
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 14) {
                Image(systemName: drive.unlocked == nil ? "lock.fill" : "lock.open.fill").font(.title2).frame(width: 30)
                    .foregroundStyle(drive.unlocked == nil ? Color.red : .green)
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(drive.unlocked?.volume ?? drive.name).font(.headline)
                        if let p = model.saved[drive.key] {
                            Image(systemName: p.auto ? "key.fill" : "key").font(.caption).foregroundStyle(.secondary)
                                .help(p.auto ? "Its key is saved in the keychain. Unlocks automatically when connected." : "Its key is saved in the keychain.")
                                .accessibilityLabel(p.auto ? "Unlocks automatically" : "Key saved")
                        }
                    }
                    let detail = Text(drive.detail + " · " + (drive.unlocked.map { $0.readOnly ? L("Read only") : L("Read and write") } ?? L("Locked"))).font(.callout).foregroundStyle(.secondary)
                    if let k = drive.link {
                        ViewThatFits(in: .horizontal) {
                            HStack(spacing: 4) { detail; Text("·").font(.callout).foregroundStyle(.secondary); LinkLabel(link: k) }.fixedSize()
                            VStack(alignment: .leading, spacing: 2) { detail.fixedSize(horizontal: false, vertical: true); LinkLabel(link: k) }
                        }
                    } else { detail }
                }
                Spacer()
                if job == nil {
                    if let u = drive.unlocked {
                        Button("Show in Finder") { NSWorkspace.shared.open(URL(fileURLWithPath: u.path)) }
                        Button("Eject") { Task { await model.eject(drive) } }.help("Save everything, lock the drive and disconnect it")
                        Menu {
                            Button("Drive Info…") { openWindow(id: "info", value: drive.id) }
                            Button("Speed & Health…") { openWindow(id: "health", value: drive.id) }
                            Button("Copy & Verify…") { model.copier.suggest(destination: u); openWindow(id: "copy") }
                            SavedMenu(drive: drive, canUnlock: false)
                            Divider()
                            Button("Lock Without Ejecting") { Task { await model.eject(drive, keepConnected: true) } }
                            if !u.readOnly { Button("Save Everything Now") { model.saveNow(drive) } }
                            Divider()
                            Button("Back Up Unlock Header…") { model.backUpHeader(drive) }
                        } label: { Image(systemName: "ellipsis.circle") }.menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize().accessibilityLabel("More actions")
                    } else {
                        Button("Unlock…") { sheet = drive }
                        Menu { Button("Drive Info…") { openWindow(id: "info", value: drive.id) }; Button("Speed & Health…") { openWindow(id: "health", value: drive.id) }; SavedMenu(drive: drive, canUnlock: true) } label: { Image(systemName: "ellipsis.circle") }.menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize().accessibilityLabel("More actions")
                    }
                }
            }
            VStack(alignment: .leading, spacing: 8) {
                if let job, job.asking, sheet == nil { UncleanQuestion(id: drive.id) }
                else if let job { JobView(job: job, live: l) }
                else if drive.unlocked != nil, let l {
                    HStack {
                        StatusLine(live: l, readOnly: drive.unlocked!.readOnly)
                        Spacer()
                        if l.active, let s = model.samples[drive.device], s.count > 4 { Sparkline(samples: s.suffix(120)).frame(width: 120, height: 22) }
                    }
                    if l.total > 0 {
                        ProgressView(value: Double(l.total - l.free), total: Double(l.total)).tint(Double(l.free) < Double(l.total) * 0.05 ? .orange : .accentColor)
                        Text("\(bytes(Double(l.free))) free of \(bytes(Double(l.total)))").font(.caption).foregroundStyle(.secondary)
                    }
                    if model.needsBackup(drive) {
                        HStack {
                            Image(systemName: "lifepreserver").foregroundStyle(.secondary)
                            Text("Back up this drive's unlock header, in case it ever gets damaged.").font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                            Spacer()
                            Button("Back Up…") { model.backUpHeader(drive) }.controlSize(.small)
                            Button("Not Now") { model.dismissBackup(drive) }.controlSize(.small).buttonStyle(.borderless)
                        }
                    }
                }
            }.padding(.leading, 44)
        }
        .padding(.vertical, 8)
        .dropDestination(for: URL.self) { urls, _ in // drop files on an unlocked drive to copy them there, verified
            guard let u = drive.unlocked, !u.readOnly, urls.allSatisfy(\.isFileURL), !model.copier.running else { return false }
            model.copier.suggest(destination: u, sources: urls); openWindow(id: "copy"); return true
        }
        .contextMenu {
            Button("Drive Info…") { openWindow(id: "info", value: drive.id) }
            if drive.isImage && drive.unlocked == nil { Button("Remove from List") { model.removeImage(drive) } } }
    }
}

struct SavedMenu: View {
    let drive: Drive, canUnlock: Bool
    @EnvironmentObject var model: Model
    var body: some View {
        if let p = model.saved[drive.key] {
            Divider()
            if canUnlock { Button("Unlock with Saved Key") { Task { await model.unlockSaved(drive, p) } } }
            Toggle("Unlock Automatically When Connected", isOn: Binding(get: { p.auto }, set: { model.setAuto(drive.key, $0) }))
            Button("Forget Saved Key") { model.forget(drive.key) }
        }
    }
}

struct LinkLabel: View {
    let link: Link
    var body: some View {
        HStack(spacing: 4) {
            if link.slow { Image(systemName: "exclamationmark.circle.fill").foregroundStyle(.red).accessibilityLabel("Slow connection") }
            Text(link.text).foregroundStyle(link.slow ? Color.red : .green).lineLimit(2).fixedSize(horizontal: false, vertical: true)
        }
        .font(.callout)
        .help(link.slow ? "This drive is connected at \(link.bus) speed, which limits it to about 35 MB/s. Eject it, push the cable in firmly, or try another cable or port." : "How this drive is connected")
    }
}

struct JobView: View {
    let job: Job, live: Live?
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            ProgressView().progressViewStyle(.linear)
            TimelineView(.periodic(from: job.since, by: 1)) { t in
                let saved = max(0, (live?.wr ?? job.base) - job.base)
                HStack {
                    Text(title)
                    if job.kind != .unlock && saved > 1000 { Text("\(bytes(saved)) written").foregroundStyle(.secondary) }
                    Spacer()
                    Text("\(max(0, Int(t.date.timeIntervalSince(job.since)))) s").monospacedDigit().foregroundStyle(.secondary)
                }.font(.callout)
            }
            if job.kind != .unlock { Label("Don't unplug the drive yet", systemImage: "exclamationmark.triangle.fill").font(.callout).foregroundStyle(.orange) }
        }
    }
    var title: String {
        switch (job.kind, job.step) {
        case (.unlock, _): L("Unlocking…")
        case (_, "save"): L("Saving your changes…")
        case (.eject, _): L("Locking and disconnecting the drive…")
        default: L("Locking the drive…")
        }
    }
}

func activity(_ l: Live) -> (text: String, icon: String, color: Color) {
    if l.writeErrors > 0 { return (L("Some data could not be saved"), "exclamationmark.triangle.fill", .red) }
    if l.readErrors > 0 { return (L("Some data could not be read"), "exclamationmark.triangle.fill", .red) }
    let w = l.writeRate > 50_000, r = l.readRate > 50_000
    if w && r { return (L("Writing \(bytes(l.writeRate))/s · Reading \(bytes(l.readRate))/s"), "arrow.up.arrow.down.circle.fill", .orange) }
    if w { return (L("Writing \(bytes(l.writeRate))/s"), "arrow.down.circle.fill", .orange) }
    if r { return (L("Reading \(bytes(l.readRate))/s"), "arrow.up.circle.fill", .blue) }
    if l.dirty || l.flushing { return (L("Saving to the drive…"), "arrow.down.circle.fill", .orange) }
    return (L("Idle"), "circle.fill", .green)
}

struct StatusLine: View {
    let live: Live, readOnly: Bool
    var body: some View {
        let a = activity(live)
        HStack(spacing: 6) {
            Image(systemName: a.icon).foregroundStyle(a.color).font(.callout)
            Text(a.text).monospacedDigit()
            if a.icon == "circle.fill" { Text("Eject before unplugging").foregroundStyle(.secondary) }
        }.font(.callout)
    }
}

struct NoteView: View {
    let note: Note
    var style: (String, Color) {
        switch note.kind { case .good: ("checkmark.circle.fill", .green); case .info: ("info.circle.fill", .blue); case .warn: ("exclamationmark.triangle.fill", .orange); case .bad: ("xmark.octagon.fill", .red) }
    }
    var body: some View { Label { Text(note.text).fixedSize(horizontal: false, vertical: true) } icon: { Image(systemName: style.0).foregroundStyle(style.1) } }
}

struct ContentView: View {
    @EnvironmentObject var model: Model
    @State private var sheet: Drive?
    @Environment(\.openWindow) private var openWindow
    var body: some View {
        VStack(spacing: 0) {
            ForEach(model.notes) { n in
                HStack(alignment: .firstTextBaseline) {
                    NoteView(note: n); Spacer()
                    if let id = n.reopen, let d = model.drives.first(where: { $0.id == id }), d.unlocked == nil, model.jobs[id] == nil {
                        Button("Unlock…") { model.notes.removeAll { $0.id == n.id }; if let p = model.saved[d.key] { Task { await model.unlockSaved(d, p) } } else { sheet = d } }.controlSize(.small)
                    }
                    Button { model.notes.removeAll { $0.id == n.id } } label: { Image(systemName: "xmark") }.buttonStyle(.borderless).accessibilityLabel("Dismiss")
                }
                .padding(10).background(NoteView(note: n).style.1.opacity(0.12))
                Divider()
            }
            if model.drives.isEmpty {
                ContentUnavailableView { Label(model.scanned ? "No locked drives found" : "Looking for drives…", systemImage: "externaldrive.badge.questionmark") }
                    description: { Text(model.scanned ? "Plug in a BitLocker drive and it will appear here. If macOS says the disk isn't readable, choose Ignore, not Initialize." : "") }
            } else { List(model.drives) { Row(drive: $0, sheet: $sheet) }.listStyle(.inset) }
            Divider()
            HStack(spacing: 8) {
                if model.scanning { ProgressView().controlSize(.mini); Text("Looking for drives…") }
                else if model.awake { Image(systemName: "cup.and.saucer.fill"); Text("Keeping your Mac awake while files are moving") }
                else { Text(summary) }
                Spacer()
            }.font(.caption).foregroundStyle(.secondary).padding(.horizontal, 12).frame(height: 26)
        }
        .frame(minWidth: 580, minHeight: 470) // room for the unlock sheet
        .toolbar {
            Button { openWindow(id: "copy") } label: { Label("Copy & Verify", systemImage: "checkmark.shield") }.help("Copy files, then read them back from the drive to prove they are identical")
            Button { openWindow(id: "log") } label: { Label("Activity", systemImage: "list.bullet.rectangle") }.help("See what the app has done")
            Button { model.addImage() } label: { Label("Open Image", systemImage: "doc.badge.plus") }.help("Open a raw image of a BitLocker volume")
            Button { model.refresh() } label: { Label("Refresh", systemImage: "arrow.clockwise") }.help("Look for drives again")
        }
        .sheet(item: $sheet) { UnlockSheet(drive: $0) }
        .alert("BitLocker Mounter", isPresented: Binding(get: { model.error != nil }, set: { if !$0 { model.error = nil } })) { Button("OK") {} } message: { Text(model.error ?? "") }
        .onAppear { model.start() }
    }
    var summary: String {
        let n = model.drives.filter { $0.unlocked != nil }.count
        return n == 0 ? L("No drives unlocked") : n == 1 ? L("1 drive unlocked") : L("\(n) drives unlocked")
    }
}

struct LogView: View {
    @EnvironmentObject var model: Model
    var body: some View {
        Group {
            if model.log.isEmpty { ContentUnavailableView("Nothing yet", systemImage: "list.bullet.rectangle", description: Text("Unlocking, ejecting and any problems will be listed here.")) }
            else { List(model.log) { n in HStack(alignment: .firstTextBaseline) { NoteView(note: n).textSelection(.enabled); Spacer(); Text(n.date, style: .time).foregroundStyle(.secondary).monospacedDigit() } } }
        }.frame(minWidth: 460, minHeight: 240)
    }
}

struct SettingsView: View {
    @ObservedObject private var model = Model.shared
    @AppStorage("lockOnSleep") private var sleep = false
    @AppStorage("lockOnScreenLock") private var screen = false
    @AppStorage("menuBar") private var menuBar = true
    @AppStorage("idleLock") private var idle = 0
    var body: some View {
        Form {
            Section {
                Toggle("Lock drives when the Mac sleeps", isOn: $sleep)
                Toggle("Lock drives when the screen locks", isOn: $screen)
                Picker("Lock drives when not used for", selection: $idle) {
                    Text("Never").tag(0); Text("15 minutes").tag(15); Text("30 minutes").tag(30); Text("1 hour").tag(60); Text("4 hours").tag(240)
                }
            } footer: { Text("A drive with a file still open stays unlocked. Everything is saved before sleep either way.").foregroundStyle(.secondary) }
            Section {
                if model.saved.isEmpty { Text("None. Turn on “Remember in Keychain” when you unlock a drive.").foregroundStyle(.secondary) }
                ForEach(model.saved.sorted(by: { $0.value.name < $1.value.name }), id: \.key) { k, p in
                    HStack {
                        Image(systemName: k.hasPrefix("img:") ? "doc" : "externaldrive").foregroundStyle(.secondary)
                        VStack(alignment: .leading) {
                            Text(p.name)
                            Text([p.how == .password ? L("Password") : p.how == .recovery ? L("Recovery key") : p.how == .keyfile ? L("Key file") : L("No key"), p.write ? L("Read and write") : L("Read only")].joined(separator: " · ")).font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Toggle("Automatic", isOn: Binding(get: { p.auto }, set: { model.setAuto(k, $0) })).toggleStyle(.checkbox).help("Unlock automatically when connected")
                        Button("Forget") { model.forget(k) }
                    }
                }
            } header: { Text("Saved keys") } footer: { Text("Keys are kept in your login keychain. For a real drive, macOS still asks for your administrator password each time it is opened.").foregroundStyle(.secondary) }
            Section { Toggle("Show in the menu bar", isOn: $menuBar) }
        }.formStyle(.grouped).frame(width: 440).fixedSize(horizontal: false, vertical: true)
    }
}

struct MenuView: View {
    @EnvironmentObject var model: Model
    @Environment(\.openWindow) private var openWindow
    var body: some View {
        let open = model.drives.filter { $0.unlocked != nil }
        if open.isEmpty { Text("No drives unlocked") }
        ForEach(open) { d in
            Section(d.unlocked!.volume + (model.live[d.device].map { " — " + activity($0).text } ?? "")) {
                Button("Show in Finder") { NSWorkspace.shared.open(URL(fileURLWithPath: d.unlocked!.path)) }
                Button("Eject") { Task { await model.eject(d) } }.disabled(model.jobs[d.id] != nil)
            }
        }
        if !open.isEmpty { Divider(); Button("Eject All") { Task { await model.ejectAll() } } }
        Divider()
        Button("Copy & Verify…") { openWindow(id: "copy"); NSApp.activate() }
        Button("Open BitLocker Mounter") { openWindow(id: "main"); NSApp.activate() }
        SettingsLink { Text("Settings…") }
        Button("Quit") { NSApp.terminate(nil) }
    }
}

final class Delegate: NSObject, NSApplicationDelegate {
    func applicationShouldTerminateAfterLastWindowClosed(_ s: NSApplication) -> Bool { false }
    func applicationShouldHandleReopen(_ s: NSApplication, hasVisibleWindows v: Bool) -> Bool { true }
    // Quitting, logging out or shutting down ejects unlocked drives first, so nothing is left unwritten.
    func applicationShouldTerminate(_ s: NSApplication) -> NSApplication.TerminateReply {
        let open = Model.shared.drives.filter { $0.unlocked != nil }
        let copier = Copier.shared
        if open.isEmpty && !copier.running { return .terminateNow }
        Task { @MainActor in
            await copier.stop() // it can be resumed
            var ok = true
            for d in open { ok = await Model.shared.eject(d) && ok }
            s.reply(toApplicationShouldTerminate: ok)
        }
        return .terminateLater
    }
}

@main struct BitLockerMounter: App {
    @NSApplicationDelegateAdaptor(Delegate.self) var delegate
    @ObservedObject private var model = Model.shared
    @AppStorage("menuBar") private var menuBar = true
    var body: some Scene {
        Window("BitLocker Mounter", id: "main") { ContentView().environmentObject(model) }
            .defaultSize(width: 660, height: 420)
            .commands {
                CommandGroup(replacing: .newItem) { Button("Open Image…") { Model.shared.addImage() }.keyboardShortcut("o") ; Button("Refresh") { Model.shared.refresh() }.keyboardShortcut("r") }
                CommandMenu("Drive") {
                    DriveMenus(drives: model.drives)
                    Divider()
                    Button("Eject All") { Task { await model.ejectAll() } }.keyboardShortcut("e", modifiers: [.command, .shift]).disabled(!model.drives.contains { $0.unlocked != nil })
                }
            }
        WindowGroup("Drive Info", id: "info", for: String.self) { $id in DriveInfoWindow(id: id ?? "").environmentObject(model) }
            .defaultSize(width: 640, height: 720).restorationBehavior(.disabled)
        WindowGroup("Speed & Health", id: "health", for: String.self) { $id in HealthWindow(id: id ?? "").environmentObject(model) }
            .defaultSize(width: 640, height: 680).restorationBehavior(.disabled)
        Window("Copy & Verify", id: "copy") { CopyView().environmentObject(model) }.defaultSize(width: 620, height: 560).defaultLaunchBehavior(.suppressed).restorationBehavior(.disabled)
        Window("Activity", id: "log") { LogView().environmentObject(model) }.defaultSize(width: 560, height: 360).defaultLaunchBehavior(.suppressed).restorationBehavior(.disabled)
        Settings { SettingsView() }
        MenuBarExtra(isInserted: $menuBar) { MenuView().environmentObject(model) } label: {
            Image(systemName: model.live.values.contains { $0.active } || model.jobs.values.contains { $0.kind != .unlock } ? "arrow.up.arrow.down.circle" : model.drives.contains { $0.unlocked != nil } ? "lock.open.fill" : "lock.fill")
        }
    }
}
