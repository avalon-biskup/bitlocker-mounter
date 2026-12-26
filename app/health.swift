import SwiftUI
import AppKit
import Charts

// MARK: - History, kept on this Mac only

struct Sample: Identifiable { let id = UUID(); let date: Date; let read: Double, write: Double }

struct Session: Codable, Identifiable, Equatable {
    var id = UUID(); let key: String, name: String, start: Date
    var dev: String? = nil
    var end: Date?, result = "", link = "", readOnly = false
    var rd = 0.0, wr = 0.0, topRead = 0.0, topWrite = 0.0, errors = 0
}
struct SpeedTest: Codable, Identifiable, Equatable {
    var id = UUID(); let key: String, date: Date, link: String
    var zones: [Double]      // bytes per second at the start, middle and end of the drive
    var write: Double?
    var read: Double { zones.reduce(0, +) / Double(max(zones.count, 1)) }
}
struct SurfaceScan: Codable, Equatable {
    struct Area: Codable, Equatable, Identifiable { let offset: UInt64, length: UInt64; var id: UInt64 { offset } }
    let key: String; var date: Date, position: UInt64, size: UInt64
    var bad: [Area] = [], slow: [Area] = []
    var finished: Bool { position >= size }
}

@MainActor final class History: ObservableObject {
    static let shared = History()
    struct Store: Codable { var sessions: [Session] = [], tests: [SpeedTest] = [], scans: [String: SurfaceScan] = [:] }
    @Published private(set) var store = Store()
    private var open: [String: UUID] = [:]   // device -> session
    private var saved = Date.distantPast
    nonisolated static let folder: URL = {
        let u = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("BitLocker Mounter", isDirectory: true)
        try? FileManager.default.createDirectory(at: u, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]); return u
    }()
    private let file = History.folder.appendingPathComponent("history.json")

    init() { if let d = try? Data(contentsOf: file), let s = try? JSONDecoder().decode(Store.self, from: d) { store = s } }
    private func save() { saved = Date(); if let d = try? JSONEncoder().encode(store) { try? d.write(to: file, options: .atomic) } }

    /// A drive was seen unlocked. Continues its session if the app was only restarted.
    func opened(_ d: Drive, _ u: Drive.Unlocked) {
        guard open[d.device] == nil else { return }
        let start = (try? FileManager.default.attributesOfItem(atPath: u.dir + "/state"))?[.modificationDate] as? Date ?? Date()
        if let s = store.sessions.last(where: { $0.end == nil && $0.key == d.key && abs($0.start.timeIntervalSince(start)) < 2 }) { open[d.device] = s.id; return }
        var s = Session(key: d.key, name: u.volume, start: start); s.dev = d.device; s.link = d.link?.text ?? ""; s.readOnly = u.readOnly
        store.sessions.append(s); open[d.device] = s.id
        if store.sessions.count > 500 { store.sessions.removeFirst(store.sessions.count - 500) }
        save()
    }
    func update(_ dev: String, _ l: Live) {
        guard let id = open[dev], let i = store.sessions.lastIndex(where: { $0.id == id }) else { return }
        var s = store.sessions[i]
        s.rd = l.rd; s.wr = l.wr; s.topRead = max(s.topRead, l.readRate); s.topWrite = max(s.topWrite, l.writeRate); s.errors = l.readErrors + l.writeErrors
        if s != store.sessions[i] { store.sessions[i] = s; if saved.timeIntervalSinceNow < -60 { save() } }
    }
    /// Returns the drive's key.
    @discardableResult func closed(_ dev: String, result: String) -> String? {
        // it may have ended while the app wasn't running
        guard let id = open.removeValue(forKey: dev) ?? store.sessions.last(where: { $0.dev == dev && $0.end == nil })?.id, let i = store.sessions.lastIndex(where: { $0.id == id }) else { return nil }
        store.sessions[i].end = Date(); store.sessions[i].result = result; save(); return store.sessions[i].key
    }
    func add(_ t: SpeedTest) { store.tests.append(t); if store.tests.count > 500 { store.tests.removeFirst() }; save() }
    func set(_ s: SurfaceScan) { store.scans[s.key] = s; save() }
    func clear(_ key: String) { let live = Set(open.values); store.sessions.removeAll { $0.key == key && !live.contains($0.id) }; store.tests.removeAll { $0.key == key }; store.scans[key] = nil; save() }

    /// The usual reading speed of this drive over the same kind of connection, from earlier tests.
    func usual(_ t: SpeedTest) -> Double? {
        let v = store.tests.filter { $0.key == t.key && $0.link == t.link && $0.date < t.date }.suffix(10).map(\.read).sorted()
        return v.count >= 2 ? v[v.count / 2] : nil
    }
}

// MARK: - Speed test and surface scan, on the decrypted disk of an unlocked drive

final class Flag: @unchecked Sendable { private let m = NSLock(); private var v = false; var on: Bool { get { m.lock(); defer { m.unlock() }; return v } set { m.lock(); v = newValue; m.unlock() } } }

@MainActor enum Health {
    enum Kind { case speed, scan }
    static var running: [String: (kind: Kind, stop: Flag, done: Task<Void, Never>)] = [:]
    static func stop(_ dev: String) async { if let r = running[dev] { r.stop.on = true; await r.done.value } }

    nonisolated static func rawDisk(_ u: Drive.Unlocked) -> String? { Backend.states().first { $0.dir == u.dir }.map { "/dev/r" + $0.img } }
    nonisolated static func diskSize(_ fd: Int32) -> UInt64 {
        var bs: UInt32 = 0, n: UInt64 = 0
        guard ioctl(fd, 0x4004_6418, &bs) == 0, ioctl(fd, 0x4008_6419, &n) == 0 else { return 0 } // DKIOCGETBLOCKSIZE, DKIOCGETBLOCKCOUNT
        return UInt64(bs) * n
    }

    /// Reads up to 5 s (or 1 GB) at the start, middle and end of the drive; then writes a temporary file if allowed.
    nonisolated static func speed(_ u: Drive.Unlocked, stop: Flag, progress: @escaping @Sendable (Double) -> Void) -> (zones: [Double], write: Double?, error: String?) {
        guard let dev = rawDisk(u), case let fd = open(dev, O_RDONLY), fd >= 0 else { return ([], nil, L("The drive could not be opened for the test.")) }
        defer { close(fd) }
        let size = diskSize(fd), chunk = 4 << 20, limit = min(UInt64(1) << 30, size / 4 & ~UInt64(chunk - 1))
        guard limit >= UInt64(chunk) else { return ([], nil, L("This drive is too small to test.")) }
        let buf = UnsafeMutableRawPointer.allocate(byteCount: chunk, alignment: 16384); defer { buf.deallocate() }
        kill(u.pid, SIGWINCH); usleep(200_000) // forget what is in memory, so this measures the drive
        var zones: [Double] = []
        for z in 0..<3 {
            let base = z == 0 ? 0 : z == 1 ? size / 2 & ~UInt64(chunk - 1) : (size - limit) & ~UInt64(chunk - 1)
            // the first read wakes the drive and moves its head; it isn't counted
            guard pread(fd, buf, chunk, off_t(base)) == chunk else { return (zones, nil, L("The drive could not be read.")) }
            var n: UInt64 = UInt64(chunk); let t = DispatchTime.now().uptimeNanoseconds
            while n < limit, Double(DispatchTime.now().uptimeNanoseconds - t) < 5e9 {
                if stop.on { return ([], nil, nil) }
                guard pread(fd, buf, chunk, off_t(base + n)) == chunk else { return (zones, nil, L("The drive could not be read.")) }
                n += UInt64(chunk); progress((Double(z) + min(1, max(Double(n) / Double(limit), Double(DispatchTime.now().uptimeNanoseconds - t) / 5e9))) / (u.readOnly ? 3 : 4))
            }
            let took = Double(DispatchTime.now().uptimeNanoseconds - t) / 1e9
            zones.append(took > 0 ? Double(n - UInt64(chunk)) / took : 0)
        }
        guard !u.readOnly else { return (zones, nil, nil) }
        // Writing
        let path = u.path + "/.BitLocker Mounter speed test.tmp"
        var s = statfs(); guard statfs(u.path, &s) == 0, UInt64(s.f_bavail) * UInt64(s.f_bsize) > 3 << 30 || UInt64(s.f_bavail) * UInt64(s.f_bsize) > limit * 2 else { return (zones, nil, L("There isn't enough free space to test writing.")) }
        unlink(path)
        let w = open(path, O_WRONLY | O_CREAT | O_EXCL, 0o600); guard w >= 0 else { return (zones, nil, L("Writing could not be tested.")) }
        defer { close(w); unlink(path) }
        _ = fcntl(w, F_NOCACHE, 1); arc4random_buf(buf, chunk)
        var n: UInt64 = 0; let t = DispatchTime.now().uptimeNanoseconds
        while n < limit, Double(DispatchTime.now().uptimeNanoseconds - t) < 6e9 {
            if stop.on { return ([], nil, nil) }
            guard Darwin.write(w, buf, chunk) == chunk else { return (zones, nil, L("Writing could not be tested.")) }
            n += UInt64(chunk); progress(0.75 + min(0.24, 0.24 * Double(DispatchTime.now().uptimeNanoseconds - t) / 6e9))
        }
        guard fcntl(w, F_FULLFSYNC) == 0 || fsync(w) == 0 else { return (zones, nil, L("Writing could not be tested.")) }
        return (zones, Double(n) / (Double(DispatchTime.now().uptimeNanoseconds - t) / 1e9), nil)
    }

    /// Reads everything once. Where a read fails it narrows the area down to blocks of 256 KB. Never writes.
    nonisolated static func scan(_ u: Drive.Unlocked, from saved: SurfaceScan, stop: Flag, report: @escaping @Sendable (SurfaceScan, Double) -> Void) -> SurfaceScan {
        var s = saved
        guard let dev = rawDisk(u), case let fd = open(dev, O_RDONLY), fd >= 0 else { return s }
        defer { close(fd) }
        let chunk = 4 << 20, buf = UnsafeMutableRawPointer.allocate(byteCount: chunk, alignment: 16384); defer { buf.deallocate() }
        func mark(_ list: inout [SurfaceScan.Area], _ o: UInt64, _ n: UInt64) {
            if let l = list.last, l.offset + l.length == o { list[list.count - 1] = .init(offset: l.offset, length: l.length + n) } else if list.count < 5000 { list.append(.init(offset: o, length: n)) }
        }
        var told = DispatchTime.now().uptimeNanoseconds, toldAt = s.position
        while s.position < s.size, !stop.on {
            let n = Int(min(UInt64(chunk), s.size - s.position)), t = DispatchTime.now().uptimeNanoseconds
            let got = pread(fd, buf, n, off_t(s.position)), took = Double(DispatchTime.now().uptimeNanoseconds - t) / 1e9
            if got != n {
                if access(dev, F_OK) != 0 || Backend.stats(u.dir) == nil { break } // unplugged: these aren't bad blocks
                var o = 0
                while o < n, !stop.on { // macOS reads this volume in blocks of 256 KB, so smaller reads would only wear a failing drive out
                    let m = min(256 << 10, n - o)
                    if pread(fd, buf, m, off_t(s.position) + off_t(o)) != m { mark(&s.bad, s.position + UInt64(o), UInt64(m)) }
                    o += m
                }
                if stop.on || access(dev, F_OK) != 0 || Backend.stats(u.dir) == nil { break }
            } else if took > 3 { mark(&s.slow, s.position, UInt64(n)) } // the drive had to try again and again
            s.position += UInt64(n); s.date = Date()
            let now = DispatchTime.now().uptimeNanoseconds
            if now - told > 500_000_000 { report(s, Double(s.position - toldAt) / (Double(now - told) / 1e9)); told = now; toldAt = s.position }
        }
        return s
    }
}

// MARK: - Views

struct Sparkline: View {
    let samples: ArraySlice<Sample>
    var body: some View {
        Chart(samples) { s in LineMark(x: .value("t", s.date), y: .value("v", s.read + s.write)).interpolationMethod(.monotone) }
            .chartXAxis(.hidden).chartYAxis(.hidden).foregroundStyle(.secondary).accessibilityHidden(true)
    }
}

/// Which drive Info, Speed & Health is about. Follows the drive as it is unlocked and locked.
struct HealthWindow: View {
    let id: String
    @EnvironmentObject var model: Model
    var body: some View {
        if let d = model.drives.first(where: { $0.id == id }) { HealthView(drive: d).id(d.id + (d.unlocked == nil ? "-locked" : "-open")) }
        else { ContentUnavailableView("Drive Not Connected", systemImage: "externaldrive.badge.xmark", description: Text("Plug it in again to see its details.")).frame(minWidth: 400, minHeight: 300) }
    }
}

struct HealthView: View {
    let drive: Drive
    @EnvironmentObject var model: Model
    @ObservedObject private var history = History.shared
    @State private var testing: Double?
    @State private var problem: String?
    @State private var scan: SurfaceScan?
    @State private var scanRate = 0.0
    @State private var scanning = false
    @State private var confirmClear = false

    var key: String { drive.key.isEmpty ? drive.id : drive.key }
    var tests: [SpeedTest] { history.store.tests.filter { $0.key == key } }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                HStack(spacing: 12) {
                    Image(systemName: "gauge.with.dots.needle.67percent").font(.largeTitle).foregroundStyle(.secondary)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(drive.unlocked?.volume ?? drive.name).font(.title2.bold())
                        Text(drive.detail).foregroundStyle(.secondary)
                    }
                }
                if drive.unlocked == nil { Label("Unlock the drive to test it.", systemImage: "lock.fill").foregroundStyle(.secondary) }
                else { graph }
                speed
                surface
                sessions
            }.padding(20).frame(maxWidth: .infinity, alignment: .leading)
        }
        .frame(minWidth: 520, minHeight: 420)
        .navigationTitle("Speed & Health: \(drive.unlocked?.volume ?? drive.name)")
        .onAppear { scan = history.store.scans[key]; let r = Health.running[drive.device]?.kind; scanning = r == .scan; if r == .speed { testing = 0 } }
        .onReceive(history.$store) { if !scanning { scan = $0.scans[key] } }
    }

    func card<V: View>(_ title: LocalizedStringKey, @ViewBuilder _ v: () -> V) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title).font(.headline)
            VStack(alignment: .leading, spacing: 10) { v() }
                .padding(12).frame(maxWidth: .infinity, alignment: .leading).background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 8))
        }
    }

    var graph: some View {
        card("Live Speed") {
            let s = model.samples[drive.device] ?? []
            let r = L("Reading"), w = L("Writing")
            Chart {
                ForEach(s) { x in LineMark(x: .value("Time", x.date), y: .value("MB/s", x.read / 1e6), series: .value("Kind", r)).foregroundStyle(by: .value("Kind", r)) }
                ForEach(s) { x in LineMark(x: .value("Time", x.date), y: .value("MB/s", x.write / 1e6), series: .value("Kind", w)).foregroundStyle(by: .value("Kind", w)) }
            }
            .chartForegroundStyleScale([r: Color.blue, w: Color.orange])
            .chartXScale(domain: Date().addingTimeInterval(-300)...Date()).chartYAxisLabel("MB/s").frame(height: 140)
            .accessibilityLabel("Speed over the last five minutes")
        }
    }

    var speed: some View {
        card("Speed Test") {
            if let t = tests.last {
                Text(t.date, format: .dateTime.day().month().year().hour().minute()).font(.caption).foregroundStyle(.secondary)
                Grid(alignment: .leading, horizontalSpacing: 20, verticalSpacing: 4) {
                    ForEach(Array(zip([L("Reading, start of the drive"), L("Reading, middle"), L("Reading, end")], t.zones)), id: \.0) { n, v in GridRow { Text(n).foregroundStyle(.secondary); Text("\(bytes(v))/s").monospacedDigit() } }
                    if let w = t.write { GridRow { Text("Writing").foregroundStyle(.secondary); Text("\(bytes(w))/s").monospacedDigit() } }
                }
                if let u = history.usual(t) {
                    if t.read < u * 0.7 { Label("Slower than usual: this drive normally reads at about \(bytes(u))/s. Check the cable and port, and whether something else is using the drive.", systemImage: "tortoise.fill").foregroundStyle(.orange).font(.callout).fixedSize(horizontal: false, vertical: true) }
                    else { Label("Normal for this drive (about \(bytes(u))/s).", systemImage: "checkmark.circle.fill").foregroundStyle(.green).font(.callout) }
                } else { Text("Run it a few times to learn what is normal for this drive.").font(.caption).foregroundStyle(.secondary) }
                if tests.count > 1 {
                    Chart(tests.suffix(30)) { t in
                        LineMark(x: .value("Date", t.date), y: .value("MB/s", t.read / 1e6)); PointMark(x: .value("Date", t.date), y: .value("MB/s", t.read / 1e6))
                    }.chartYScale(domain: .automatic(includesZero: true)).chartYAxisLabel("MB/s").frame(height: 90).accessibilityLabel("Reading speed in earlier tests")
                }
            }
            if let problem { Text(problem).font(.callout).foregroundStyle(.orange) }
            if let testing {
                HStack { ProgressView(value: testing); Button("Stop") { Health.running[drive.device]?.stop.on = true } }
            } else if let u = drive.unlocked {
                HStack {
                    Button("Test Speed") { test(u) }.disabled(scanning || Health.running[drive.device] != nil)
                    Text(u.readOnly ? "Reads for about 15 seconds." : "Takes about 20 seconds. It writes a temporary file and removes it.").font(.caption).foregroundStyle(.secondary)
                }
            }
        }
    }

    var surface: some View {
        card("Surface Scan") {
            Text("Reads the whole drive once to find areas it can no longer read. It never writes.").font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if let s = scan {
                ProgressView(value: Double(min(s.position, s.size)), total: Double(max(s.size, 1)))
                HStack {
                    Text("\(bytes(Double(s.position))) of \(bytes(Double(s.size)))").monospacedDigit()
                    if scanning, scanRate > 0 { Text("· \(bytes(scanRate))/s · \(remaining(Double(s.size - s.position) / scanRate))").monospacedDigit() }
                    else if s.finished { Text("· finished \(s.date.formatted(date: .abbreviated, time: .shortened))") }
                }.font(.caption).foregroundStyle(.secondary)
                if s.bad.isEmpty { if s.position > 0 { Label(s.finished ? "Everything could be read." : "No unreadable areas so far.", systemImage: "checkmark.circle.fill").foregroundStyle(.green).font(.callout) } }
                else {
                    Label("\(s.bad.count) unreadable areas, at most \(bytes(Double(s.bad.reduce(0) { $0 + $1.length }))) in total. Back up this drive now, then run “chkdsk /r” in Windows.", systemImage: "xmark.octagon.fill").foregroundStyle(.red).font(.callout).fixedSize(horizontal: false, vertical: true)
                    Text(s.bad.prefix(8).map { L("at \(bytes(Double($0.offset)))") }.joined(separator: ", ") + (s.bad.count > 8 ? "…" : "")).font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                }
                if !s.slow.isEmpty { Label("\(s.slow.count) areas were very slow to read. That can be an early sign of wear.", systemImage: "tortoise.fill").foregroundStyle(.orange).font(.callout).fixedSize(horizontal: false, vertical: true) }
            }
            if scanning { Button("Pause") { Health.running[drive.device]?.stop.on = true } }
            else if let u = drive.unlocked {
                HStack {
                    if let s = scan, !s.finished, s.position > 0 { Button("Continue") { startScan(u, s) }; Button("Start Over") { startScan(u, nil) } }
                    else { Button(scan == nil ? "Start Scan" : "Scan Again") { startScan(u, nil) } }
                    Text("Large drives take many hours. You can pause and continue later.").font(.caption).foregroundStyle(.secondary)
                }.disabled(testing != nil || Health.running[drive.device] != nil)
            }
        }
    }

    var sessions: some View {
        card("Past Sessions") {
            let all = history.store.sessions.filter { $0.key == key }.reversed().prefix(20)
            if all.isEmpty { Text("Nothing yet").foregroundStyle(.secondary) }
            ForEach(Array(all)) { s in
                HStack(alignment: .firstTextBaseline) {
                    Image(systemName: icon(s).0).foregroundStyle(icon(s).1)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(s.start, format: .dateTime.day().month().year().hour().minute()) + Text(verbatim: " · ") + Text(outcome(s))
                        Text(L("Read \(bytes(s.rd)), up to \(bytes(s.topRead))/s · Wrote \(bytes(s.wr)), up to \(bytes(s.topWrite))/s") + (s.link.isEmpty ? "" : " · " + s.link)).font(.caption).foregroundStyle(.secondary)
                        if s.errors > 0 { Text("\(s.errors) errors").font(.caption).foregroundStyle(.red) }
                    }
                }
            }
            if !all.isEmpty || !tests.isEmpty {
                Button("Clear History…") { confirmClear = true }.controlSize(.small).disabled(scanning || testing != nil)
                    .confirmationDialog("Clear the history of this drive?", isPresented: $confirmClear) { Button("Clear", role: .destructive) { history.clear(key) } } message: { Text("Its past sessions, speed tests and scan result are removed from this Mac. Nothing on the drive changes.") }
            }
        }
    }

    func icon(_ s: Session) -> (String, Color) {
        s.end == nil ? ("circle.fill", .green) : s.result == "safe" || s.result == "locked" ? ("checkmark.circle.fill", .green) : ("exclamationmark.triangle.fill", .orange)
    }
    func outcome(_ s: Session) -> String {
        guard let e = s.end else { return drive.unlocked != nil && s.id == history.store.sessions.last { $0.key == key }?.id ? L("Now") : L("End not recorded") }
        let t = Duration.seconds(e.timeIntervalSince(s.start)).formatted(.units(allowed: [.days, .hours, .minutes, .seconds], width: .abbreviated, maximumUnitCount: 2))
        switch s.result { case "safe": return L("\(t), ejected"); case "locked": return L("\(t), locked"); case "unplugged": return L("\(t), unplugged without ejecting"); case "crashed": return L("\(t), closed by an internal error"); default: return L("\(t), some changes not saved") }
    }

    func test(_ u: Drive.Unlocked) {
        testing = 0; problem = nil; let stop = Flag(), k = key, link = drive.link?.text ?? "", dev = drive.device
        let task = Task {
            let r = await Task.detached(priority: .userInitiated) { Health.speed(u, stop: stop) { p in Task { @MainActor in if testing != nil { testing = p } } } }.value
            if r.zones.count == 3 { history.add(SpeedTest(key: k, date: Date(), link: link, zones: r.zones, write: r.write)) }
            problem = r.error; testing = nil; Health.running[dev] = nil
        }
        Health.running[dev] = (.speed, stop, task)
    }
    func startScan(_ u: Drive.Unlocked, _ from: SurfaceScan?) {
        let stop = Flag(), k = key, dev = drive.device; scanning = true; scanRate = 0; problem = nil
        let task = Task {
            var s = from ?? SurfaceScan(key: k, date: Date(), position: 0, size: 0)
            if from == nil { s.size = await Task.detached { () -> UInt64 in guard let p = Health.rawDisk(u), case let f = open(p, O_RDONLY), f >= 0 else { return 0 }; defer { close(f) }; return Health.diskSize(f) }.value }
            if s.size > 0 {
                let start = s
                let end = await Task.detached(priority: .utility) { Health.scan(u, from: start, stop: stop) { x, rate in Task { @MainActor in if scanning { scan = x; scanRate = rate } } } }.value
                history.set(end); scan = end
                if end.finished { end.bad.isEmpty ? model.tell(.good, L("“\(u.volume)” was scanned: everything could be read."), about: u.volume) : model.tell(.bad, L("“\(u.volume)” has \(end.bad.count) areas that can't be read. Back it up now."), about: u.volume) }
            }
            scanning = false; Health.running[dev] = nil
        }
        Health.running[dev] = (.scan, stop, task)
    }
}

func remaining(_ s: Double) -> String {
    guard s.isFinite, s >= 0 else { return "" }
    return L("\(Duration.seconds(s).formatted(.units(allowed: [.days, .hours, .minutes, .seconds], width: .abbreviated, maximumUnitCount: 2))) left")
}

/// The Drive menu: one submenu per window that is about a drive.
struct DriveMenus: View {
    let drives: [Drive]
    @Environment(\.openWindow) private var openWindow
    var body: some View {
        menu("Drive Info", "info"); menu("Speed & Health", "health")
        Button("Copy & Verify…") { openWindow(id: "copy") }.keyboardShortcut("k", modifiers: [.command, .shift])
    }
    func menu(_ title: LocalizedStringKey, _ window: String) -> some View {
        Menu(title) {
            ForEach(drives) { d in Button((d.unlocked?.volume ?? d.name) + " (" + (d.isImage ? L("Disk image") : d.id) + ")") { openWindow(id: window, value: d.id) } }
        }.disabled(drives.isEmpty)
    }
}
