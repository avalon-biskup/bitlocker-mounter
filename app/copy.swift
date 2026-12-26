// BitLocker Mounter. Copyright (C) 2026 avalon-biskup
// SPDX-License-Identifier: GPL-2.0-or-later
import SwiftUI
import AppKit
import CryptoKit

// MARK: - Copy & Verify
//
// 1. Copy: each file is written under a temporary name and only gets its real name once it is complete. Nothing that
//    is already there is replaced unless the user chose that.
// 2. Verify: macOS and the helper are told to forget what they hold in memory, then every copy is read back from the
//    drive and its SHA-256 is compared with what was read from the original.
// A journal remembers what is done, so a stopped or interrupted copy continues where it was.

struct CopyResult {
    var copied = 0, already = 0, verified = 0, bytes: UInt64 = 0, verifiedBytes: UInt64 = 0
    var failures: [(path: String, why: String)] = [], warnings: [String] = []
    var stopped = false, lost = false
    var hashes: [(String, String)] = []
    var copySeconds = 0.0, verifySeconds = 0.0
    var good: Bool { failures.isEmpty && !stopped && !lost }
}

final class CopyEngine: @unchecked Sendable {
    enum Phase: Int { case listing, copying, saving, verifying }
    struct Progress { var phase = Phase.listing, done: UInt64 = 0, total: UInt64 = 0, file = "", files = 0, allFiles = 0 }
    struct Entry: Codable { let r: String, d: String, s: UInt64, m: Double, h: String; var v: Bool; var own = true } // own: made by us, not a file that was already there
    private struct Item { let src: String, rel: String, kind: mode_t, size: UInt64, mtime: Double }
    private struct Stop: Error {}
    private struct Lost: Error {}
    private struct Failed: Error { let why: String }

    let sources: [URL], dest: String, replace: Bool, stop = Flag()
    private let report: @Sendable (Progress) -> Void
    private var p = Progress(), told: UInt64 = 0
    private var result = CopyResult()
    private var journal: [String: Entry] = [:], log: FileHandle?
    private let logURL: URL
    private var fsid = fsid_t()
    private let session: Backend.State?

    init(sources: [URL], dest: URL, replace: Bool, report: @escaping @Sendable (Progress) -> Void) {
        self.sources = sources; self.dest = dest.path; self.replace = replace; self.report = report
        let id = SHA256.hash(data: Data((sources.map(\.path).sorted() + ["→", dest.path]).joined(separator: "\n").utf8)).prefix(12).map { String(format: "%02x", $0) }.joined()
        let dir = History.folder.appendingPathComponent("copies", isDirectory: true); try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        logURL = dir.appendingPathComponent(id + ".jsonl")
        var s = statfs(); var found: Backend.State?
        if statfs(dest.path, &s) == 0 { fsid = s.f_fsid; let from = CopyEngine.text(&s.f_mntfromname); found = Backend.states().first { "/dev/" + $0.img == from } }
        session = found
    }
    static func text<T>(_ t: inout T) -> String { withUnsafeBytes(of: &t) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) } }
    static func canResume(_ sources: [URL], _ dest: URL) -> Bool { FileManager.default.fileExists(atPath: CopyEngine(sources: sources, dest: dest, replace: false) { _ in }.logURL.path) }

    private func tell(force: Bool = false) { let n = DispatchTime.now().uptimeNanoseconds; if force || n - told > 200_000_000 { told = n; report(p) } }
    private func fail(_ path: String, _ why: String) { result.failures.append((path, why)) }
    /// Stops if asked to, or if the destination is no longer the volume we started on.
    private func check() throws {
        if stop.on { throw Stop() }
        var s = statfs(); guard statfs(dest, &s) == 0, s.f_fsid.val.0 == fsid.val.0, s.f_fsid.val.1 == fsid.val.1 else { throw Lost() }
        // The volume can stay in place for a while after its helper or the drive itself is gone
        if let x = session, kill(x.pid, 0) != 0 || access(x.dev.hasPrefix("/") ? x.dev : "/dev/" + x.dev, F_OK) != 0 { throw Lost() }
    }
    private func write(_ e: Entry) { journal[e.r] = e; if var d = try? JSONEncoder().encode(e) { d.append(10); try? log?.write(contentsOf: d) } }

    func run() -> CopyResult {
        do { try work() } catch is Stop { result.stopped = true } catch is Lost { result.lost = true } catch { fail(dest, (error as? Failed)?.why ?? error.localizedDescription) }
        try? log?.close()
        if result.good { try? FileManager.default.removeItem(at: logURL) } // finished: nothing to resume
        return result
    }

    private func work() throws {
        try check()
        if let t = try? String(contentsOf: logURL, encoding: .utf8) { for l in t.split(separator: "\n") { if let e = try? JSONDecoder().decode(Entry.self, from: Data(l.utf8)) { journal[e.r] = e } } }
        let resuming = FileManager.default.fileExists(atPath: logURL.path)
        if !resuming { FileManager.default.createFile(atPath: logURL.path, contents: nil, attributes: [.posixPermissions: 0o600]) }
        log = try? FileHandle(forWritingTo: logURL); _ = try? log?.seekToEnd()
        tell(force: true)

        var items: [Item] = [], fs = statfs(); statfs(dest, &fs)
        let type = CopyEngine.text(&fs.f_fstypename), fat = type == "msdos", windows = fat || type == "exfat" || type.contains("ntfs") || type.contains("NTFS")
        if fs.f_flags & UInt32(MNT_RDONLY) != 0 { throw Failed(why: L("This drive is open for reading only.")) }
        for s in sources { try list(s, into: &items) }
        if resuming { for i in items where i.kind == S_IFREG && journal[i.rel] == nil { unlink(partial(i.rel)) } } // left by an interrupted run
        // Checks that would otherwise only show up hours later
        var names = 0
        let need = items.reduce(UInt64(0)) { a, i in i.kind != S_IFREG || journal[i.rel].map { $0.s == i.size && $0.m == i.mtime } == true || Self.size(dest + "/" + i.rel) == i.size ? a : a + i.size }
        if need > UInt64(fs.f_bavail) * UInt64(fs.f_bsize) { throw Failed(why: L("There isn't enough free space: \(bytes(Double(need))) needed, \(bytes(Double(fs.f_bavail) * Double(fs.f_bsize))) free.")) }
        for i in items where windows {
            let n = (i.rel as NSString).lastPathComponent
            if n.contains(where: { "\\:*?\"<>|".contains($0) }) || n.hasSuffix(" ") || n.hasSuffix(".") { names += 1 }
        }
        if names > 0 { result.warnings.append(L("\(names) names contain characters Windows doesn't allow, so Windows may not be able to open those files.")) }

        // Copy
        let files = items.filter { $0.kind == S_IFREG }
        p.phase = .copying; p.total = files.reduce(0) { $0 + $1.size }; p.allFiles = files.count; tell(force: true)
        var t = Date(), pending: [Entry] = []
        for i in items {
            try check(); p.file = i.rel; tell()
            do {
                switch i.kind {
                case S_IFDIR: try folder(dest + "/" + i.rel)
                case S_IFLNK: try link(i)
                default:
                    if fat, i.size >= 4 << 30 { throw Failed(why: L("FAT drives can't hold files of 4 GB or more.")) }
                    let before = p.done; defer { p.done = before + i.size; p.files += 1 }
                    if let e = journal[i.rel], e.s == i.size, e.m == i.mtime, untouched(e) { // done in an earlier run
                        result.already += 1; if e.v { result.verified += 1; result.verifiedBytes += e.s; result.hashes.append((e.h, e.d)) } else { pending.append(e) }
                    } else { pending.append(try file(i)) }
                }
            } catch let e as Failed { fail(i.rel, e.why); try check() }
        }
        for i in items.reversed() where i.kind == S_IFDIR { Self.stamp(i.src, dest + "/" + i.rel) } // folders last: filling them changed their dates
        result.copySeconds = Date().timeIntervalSince(t); t = Date()

        // Verify; a copy that doesn't match is made again once
        for round in 0..<2 where !pending.isEmpty {
            p.phase = .saving; tell(force: true)
            sync_volume_np(dest, SYNC_VOLUME_FULLSYNC | SYNC_VOLUME_WAIT)
            if let session { kill(session.pid, SIGUSR2); usleep(500_000); kill(session.pid, SIGWINCH); usleep(200_000) }
            p.phase = .verifying; p.done = 0; p.files = 0; p.allFiles = pending.count; p.total = pending.reduce(0) { $0 + $1.s }; tell(force: true)
            let drive = session.flatMap { Backend.stats($0.dir)?.rd }; var again: [Entry] = [], read: UInt64 = 0
            for var e in pending {
                try check(); p.file = e.d; let before = p.done; defer { p.done = before + e.s; p.files += 1; tell() }
                do {
                    guard try hash(dest + "/" + e.d) == e.h else { throw Failed(why: L("The copy on the drive is different from the original.")) }
                    e.v = true; write(e); result.verified += 1; result.verifiedBytes += e.s; read += e.s; result.hashes.append((e.h, e.d))
                } catch let f as Failed {
                    try check()
                    // Only ever remove a copy we made ourselves and nobody has changed since
                    let ours = e.own && untouched(e); journal[e.r] = nil
                    guard ours, round == 0, let i = files.first(where: { $0.rel == e.r }) else {
                        if ours, unlink(dest + "/" + e.d) == 0 { fail(e.d, f.why + " " + L("The bad copy was removed.")) } else { fail(e.d, f.why) }
                        continue
                    }
                    result.warnings.append(L("\(e.d) didn't match the first time and was copied again."))
                    do { unlink(dest + "/" + e.d); again.append(try file(i, recopy: true)) } catch let f as Failed { fail(e.d, f.why) }
                }
            }
            // Proof that the drive itself was read, not a copy in memory
            if let drive, read > 32 << 20 { usleep(400_000); if let now = session.flatMap({ Backend.stats($0.dir)?.rd }), now - drive < Double(read) * 0.9 { result.warnings.append(L("Part of the verification may have been read from memory instead of the drive.")) } }
            pending = again
        }
        result.verifySeconds = Date().timeIntervalSince(t)
    }

    // MARK: Listing

    private static let junk: Set<String> = [".DS_Store", ".fseventsd", ".Spotlight-V100", ".Trashes", ".TemporaryItems", ".DocumentRevisions-V100", "System Volume Information", "$RECYCLE.BIN"]
    private static func size(_ path: String) -> UInt64? { var s = stat(); return lstat(path, &s) == 0 && s.st_mode & S_IFMT == S_IFREG ? UInt64(s.st_size) : nil }
    /// Whether the copy still has the size and date we gave it (FAT keeps dates to 2 seconds, and not before 1980).
    private func untouched(_ e: Entry) -> Bool {
        var s = stat(); guard lstat(dest + "/" + e.d, &s) == 0, s.st_mode & S_IFMT == S_IFREG, UInt64(s.st_size) == e.s else { return false }
        return abs(Double(s.st_mtimespec.tv_sec) - e.m) <= 2.5
    }
    private func list(_ url: URL, into out: inout [Item]) throws {
        let root = url.path, name = url.lastPathComponent, real = url.resolvingSymlinksInPath().path, target = URL(fileURLWithPath: dest).resolvingSymlinksInPath().path
        if target == real || target.hasPrefix(real == "/" ? "/" : real + "/") { throw Failed(why: L("“\(name)” can't be copied into itself.")) }
        if out.contains(where: { $0.rel == name }) { throw Failed(why: L("Two of the items are called “\(name)”. Copy them separately.")) }
        func add(_ path: String, _ rel: String) throws {
            if stop.on { throw Stop() }
            var s = stat(); guard lstat(path, &s) == 0 else { fail(rel, String(cString: strerror(errno))); return }
            let k = s.st_mode & S_IFMT; guard k == S_IFREG || k == S_IFDIR || k == S_IFLNK else { return } // sockets and the like
            out.append(Item(src: path, rel: rel, kind: k, size: k == S_IFREG ? UInt64(s.st_size) : 0, mtime: Double(s.st_mtimespec.tv_sec) + Double(s.st_mtimespec.tv_nsec) / 1e9))
            if k == S_IFREG { p.allFiles += 1; p.total += UInt64(s.st_size); tell() }
            guard k == S_IFDIR else { return }
            do { for n in try FileManager.default.contentsOfDirectory(atPath: path).sorted() where !Self.junk.contains(n) { try add(path + "/" + n, rel + "/" + n) } }
            catch is Stop { throw Stop() } catch { fail(rel, error.localizedDescription) }
        }
        try add(root, name)
    }

    // MARK: Writing

    private func folder(_ path: String) throws {
        if mkdir(path, 0o755) == 0 { return }
        let e = errno; var s = stat()
        if e == EEXIST, stat(path, &s) == 0, s.st_mode & S_IFMT == S_IFDIR { return }
        throw Failed(why: e == EEXIST ? L("A file with the same name is in the way.") : String(cString: strerror(e)))
    }
    private func link(_ i: Item) throws {
        guard let to = try? FileManager.default.destinationOfSymbolicLink(atPath: i.src) else { throw Failed(why: L("The link could not be read.")) }
        let d = dest + "/" + i.rel
        if (try? FileManager.default.destinationOfSymbolicLink(atPath: d)) == to { return }
        guard symlink(to, d) == 0 else { throw Failed(why: errno == EEXIST ? L("A file with the same name is in the way.") : L("This drive can't store links.")) }
    }
    /// Dates (and what else the drive can keep), best effort: the contents are what is verified.
    private static func stamp(_ from: String, _ to: String) {
        guard let a = try? FileManager.default.attributesOfItem(atPath: from) else { return }
        try? FileManager.default.setAttributes([.modificationDate: a[.modificationDate], .creationDate: a[.creationDate]].compactMapValues { $0 }, ofItemAtPath: to)
    }
    /// A free name next to an existing file: "photo 2.jpg", "photo 3.jpg"…
    private func free(_ rel: String) -> String {
        let n = rel as NSString, ext = n.pathExtension, base = n.deletingPathExtension; var k = 2, s = stat()
        while true { let r = "\(base) \(k)" + (ext.isEmpty ? "" : "." + ext); if lstat(dest + "/" + r, &s) != 0 { return r }; k += 1 }
    }

    /// The temporary name of a file, in the folder it belongs to.
    private func partial(_ rel: String) -> String {
        ((dest + "/" + rel) as NSString).deletingLastPathComponent + "/.blm-" + SHA256.hash(data: Data(rel.utf8)).prefix(5).map { String(format: "%02x", $0) }.joined() + ".partial"
    }
    private func file(_ i: Item, recopy: Bool = false) throws -> Entry {
        var rel = i.rel, s = stat()
        if lstat(dest + "/" + rel, &s) == 0 {
            guard s.st_mode & S_IFMT == S_IFREG else { throw Failed(why: L("Something else with the same name is in the way.")) }
            if UInt64(s.st_size) == i.size { // maybe the same file already
                let a = try hash(i.src), b = try? hash(dest + "/" + rel)
                if a == b { result.already += 1; let e = Entry(r: i.rel, d: rel, s: i.size, m: i.mtime, h: a, v: false, own: false); write(e); return e }
            }
            if !replace { rel = free(rel); result.warnings.append(L("A different “\(i.rel)” was already there. The copy is called “\((rel as NSString).lastPathComponent)”.")) }
        }
        let final = dest + "/" + rel, tmp = partial(i.rel)
        unlink(tmp)
        var done = false; defer { if !done { unlink(tmp) } }
        let h = try stream(i, to: tmp)
        // Extended attributes (tags, Finder info); FAT would scatter them in extra "._" files
        if Self.keepsAttributes(dest) { _ = copyfile(i.src, tmp, nil, copyfile_flags_t(COPYFILE_XATTR | COPYFILE_NOFOLLOW)) }
        Self.stamp(i.src, tmp)
        // Never over a file that appeared meanwhile: macOS checks that itself in one step, or we do where the file system can't
        if replace { guard rename(tmp, final) == 0 else { throw Failed(why: String(cString: strerror(errno))) } }
        else if renamex_np(tmp, final, UInt32(RENAME_EXCL)) != 0 {
            let e = errno
            if e == EEXIST || lstat(final, &s) == 0 { throw Failed(why: L("A file with the same name appeared during the copy.")) }
            guard e == ENOTSUP || e == EINVAL, rename(tmp, final) == 0 else { throw Failed(why: String(cString: strerror(e))) }
        }
        done = true; if !recopy { result.copied += 1; result.bytes += i.size }
        let e = Entry(r: i.rel, d: rel, s: i.size, m: i.mtime, h: h, v: false); write(e); return e
    }
    private static func keepsAttributes(_ path: String) -> Bool { var f = statfs(); guard statfs(path, &f) == 0 else { return false }; let t = text(&f.f_fstypename); return t != "msdos" && t != "exfat" }

    /// Copies with reading and writing running side by side, and returns the SHA-256 of what was read.
    private func stream(_ i: Item, to tmp: String) throws -> String {
        let r = open(i.src, O_RDONLY | O_NOFOLLOW); guard r >= 0 else { throw Failed(why: String(cString: strerror(errno))) }; defer { close(r) }
        let w = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o644); guard w >= 0 else { throw Failed(why: String(cString: strerror(errno))) }
        var closed = false; defer { if !closed { close(w) } }
        let chunk = i.size > 8 << 20 ? 4 << 20 : max(65536, Int((i.size + 65535) & ~65535))
        if i.size > 8 << 20 { _ = fcntl(r, F_NOCACHE, 1); _ = fcntl(w, F_NOCACHE, 1) } // big files would push everything else out of memory
        let slots = i.size > 8 << 20 ? 4 : 1
        let bufs = (0..<slots).map { _ in UnsafeMutableRawPointer.allocate(byteCount: chunk, alignment: 16384) }; defer { bufs.forEach { $0.deallocate() } }
        final class Shared: @unchecked Sendable { var n = [Int](); var err: Int32 = 0; let quit = Flag() }
        let sh = Shared(); sh.n = Array(repeating: 0, count: slots)
        let empty = DispatchSemaphore(value: 0), full = DispatchSemaphore(value: 0), finished = DispatchSemaphore(value: 0)
        for _ in 0..<slots { empty.signal() }
        Thread.detachNewThread {
            var k = 0
            while true {
                empty.wait(); if sh.quit.on { break }
                var n = Darwin.read(r, bufs[k], chunk); while n < 0 && errno == EINTR { n = Darwin.read(r, bufs[k], chunk) }
                if n < 0 { sh.err = errno }
                sh.n[k] = n; full.signal(); if n <= 0 { break }
                k = (k + 1) % slots
            }
            finished.signal()
        }
        defer { sh.quit.on = true; empty.signal(); finished.wait() } // the buffers must outlive the reader
        var sum = SHA256(), k = 0, total: UInt64 = 0; let start = p.done
        while true {
            full.wait(); let n = sh.n[k]
            if n < 0 { throw Failed(why: L("The original could not be read: \(String(cString: strerror(sh.err)))")) }
            if n == 0 { break }
            sum.update(bufferPointer: UnsafeRawBufferPointer(start: bufs[k], count: n))
            var o = 0
            while o < n { let x = Darwin.write(w, bufs[k] + o, n - o); if x < 0 { if errno == EINTR { continue }; let e = errno; try check(); throw Failed(why: String(cString: strerror(e))) }; o += x }
            total += UInt64(n); p.done = start + total; tell(); if stop.on { throw Stop() }
            empty.signal(); k = (k + 1) % slots
        }
        var s = stat(); fstat(r, &s)
        guard total == i.size, UInt64(s.st_size) == i.size, abs(Double(s.st_mtimespec.tv_sec) + Double(s.st_mtimespec.tv_nsec) / 1e9 - i.mtime) < 1e-6 else { throw Failed(why: L("The original changed while it was being copied.")) }
        closed = true; guard close(w) == 0 else { throw Failed(why: String(cString: strerror(errno))) }
        p.done = start
        return sum.finalize().map { String(format: "%02x", $0) }.joined()
    }

    /// Reads a file from the disk, not from memory, and returns its SHA-256.
    private func hash(_ path: String) throws -> String {
        let f = open(path, O_RDONLY | O_NOFOLLOW); guard f >= 0 else { throw Failed(why: String(cString: strerror(errno))) }; defer { close(f) }
        _ = fcntl(f, F_NOCACHE, 1); var s = stat(); fstat(f, &s)
        if s.st_size > 0, let m = mmap(nil, Int(s.st_size), PROT_READ, MAP_SHARED, f, 0), m != MAP_FAILED { msync(m, Int(s.st_size), MS_INVALIDATE); munmap(m, Int(s.st_size)) }
        let chunk = 4 << 20, buf = UnsafeMutableRawPointer.allocate(byteCount: chunk, alignment: 16384); defer { buf.deallocate() }
        var sum = SHA256(); let start = p.done
        while true {
            let n = Darwin.read(f, buf, chunk); if n < 0 { if errno == EINTR { continue }; throw Failed(why: L("It could not be read back: \(String(cString: strerror(errno)))")) }
            if n == 0 { break }
            sum.update(bufferPointer: UnsafeRawBufferPointer(start: buf, count: n))
            if p.phase == .verifying { p.done += UInt64(n); tell() }
            if stop.on { throw Stop() }
        }
        if p.phase == .verifying { p.done = start }
        return sum.finalize().map { String(format: "%02x", $0) }.joined()
    }
}

@MainActor final class Copier: ObservableObject {
    static let shared = Copier()
    @Published var sources: [URL] = [] { didSet { look() } }
    @Published var destination: URL? { didSet { look() } }
    @Published var replace = false
    @Published private(set) var progress: CopyEngine.Progress?
    @Published private(set) var rate = 0.0
    @Published private(set) var result: CopyResult?
    @Published private(set) var reportURL: URL?
    @Published private(set) var resumable = false
    private var engine: CopyEngine?, task: Task<Void, Never>?
    private var last: (Date, UInt64, CopyEngine.Phase)?
    var running: Bool { task != nil }

    private func look() { resumable = !sources.isEmpty && destination.map { CopyEngine.canResume(sources, $0) } == true }
    func suggest(destination u: Drive.Unlocked, sources s: [URL] = []) {
        guard !running else { return }
        result = nil; if !s.isEmpty { sources = s }
        if !u.readOnly, destination?.path.hasPrefix(u.path) != true { destination = URL(fileURLWithPath: u.path, isDirectory: true) }
    }
    func uses(_ volume: String) -> Bool { running && ((destination.map { [$0] } ?? []) + sources).contains { $0.path == volume || $0.path.hasPrefix(volume + "/") } }

    func start() {
        guard !running, let destination, !sources.isEmpty else { return }
        result = nil; reportURL = nil; rate = 0; last = nil; progress = .init()
        let e = CopyEngine(sources: sources, dest: destination, replace: replace) { p in Task { @MainActor in Copier.shared.got(p) } }
        engine = e; let from = sources, began = Date()
        task = Task {
            let r = await Task.detached(priority: .userInitiated) { e.run() }.value
            reportURL = Copier.save(r, from: from, to: destination, began: began)
            task = nil; engine = nil; progress = nil; result = r; look()
            let v = destination.lastPathComponent
            if r.good { Model.shared.tell(.good, L("\(r.verified) files copied to “\(v)” and verified.")) }
            else if r.lost { Model.shared.tell(.bad, L("The copy to “\(v)” stopped because the drive was disconnected. Connect it again and continue in Copy & Verify.")) }
            else if !r.stopped { Model.shared.tell(.bad, L("The copy to “\(v)” finished with \(r.failures.count) problems. See Copy & Verify.")) }
        }
    }
    func wait() async { await task?.value }
    func stop() async { engine?.stop.on = true; await task?.value }
    private func got(_ p: CopyEngine.Progress) {
        guard running else { return }
        let n = Date()
        if let l = last, l.2 == p.phase { let dt = n.timeIntervalSince(l.0); if dt > 0.9 { let v = Double(p.done) - Double(l.1); rate = rate == 0 ? max(0, v / dt) : rate * 0.7 + max(0, v / dt) * 0.3; last = (n, p.done, p.phase) } }
        else { last = (n, p.done, p.phase); rate = 0 }
        progress = p
    }

    /// A report with the checksum of every file, in the format "shasum -c" understands.
    private static func save(_ r: CopyResult, from: [URL], to: URL, began: Date) -> URL? {
        func d(_ x: Date) -> String { x.formatted(date: .long, time: .standard) }
        var t = "# " + L("Copy & Verify report") + "\n# " + L("From: \(from.map(\.path).joined(separator: ", "))") + "\n# " + L("To: \(to.path)") + "\n# " + L("Started \(d(began)), ended \(d(Date()))") + "\n"
        t += "# " + L("Copied \(r.copied) files (\(bytes(Double(r.bytes)))), already there \(r.already), verified \(r.verified)") + "\n"
        t += "# " + (r.good ? L("Result: every file was read back from the drive and is identical to the original.") : r.stopped ? L("Result: stopped before the end.") : r.lost ? L("Result: the drive was disconnected.") : L("Result: \(r.failures.count) problems.")) + "\n"
        for f in r.failures { t += "# " + L("PROBLEM") + ": \(f.path): \(f.why)\n" }
        for w in r.warnings { t += "# " + L("NOTE") + ": \(w)\n" }
        t += "#\n# cd \"\(to.path)\" && shasum -a 256 -c \"<…>\"\n"
        for (h, p) in r.hashes { t += "\(h)  \(p)\n" }
        let dir = History.folder.appendingPathComponent("reports", isDirectory: true); try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let f = DateFormatter(); f.locale = Locale(identifier: "en_US_POSIX"); f.dateFormat = "yyyy-MM-dd HH.mm.ss"
        let u = dir.appendingPathComponent("Copy \(f.string(from: began)).txt")
        return (try? t.write(to: u, atomically: true, encoding: .utf8)) == nil ? nil : u
    }
}

struct CopyView: View {
    @ObservedObject private var c = Copier.shared
    @EnvironmentObject var model: Model
    @State private var over = false
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            VStack(alignment: .leading, spacing: 6) {
                HStack { Text("Files and folders to copy").font(.headline); Spacer(); Button("Add…") { add() }.disabled(c.running); if !c.sources.isEmpty { Button("Remove All") { c.sources = [] }.disabled(c.running) } }
                Group {
                    if c.sources.isEmpty { Text("Drop files or folders here").foregroundStyle(.secondary).frame(maxWidth: .infinity, maxHeight: .infinity) }
                    else {
                        List(c.sources, id: \.self) { u in
                            HStack { Image(nsImage: NSWorkspace.shared.icon(forFile: u.path)).resizable().frame(width: 18, height: 18); Text(u.lastPathComponent); Text(u.deletingLastPathComponent().path).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle); Spacer()
                                Button { c.sources.removeAll { $0 == u } } label: { Image(systemName: "xmark.circle.fill") }.buttonStyle(.borderless).disabled(c.running).accessibilityLabel("Remove") }
                        }.listStyle(.plain)
                    }
                }
                .frame(minHeight: 110, maxHeight: .infinity).background(.quaternary.opacity(over ? 0.8 : 0.3), in: RoundedRectangle(cornerRadius: 8))
                .dropDestination(for: URL.self) { urls, _ in guard !c.running else { return false }; insert(urls); return true } isTargeted: { over = $0 }
            }
            HStack {
                Text("Copy to").font(.headline)
                if let d = c.destination { Image(nsImage: NSWorkspace.shared.icon(forFile: d.path)).resizable().frame(width: 18, height: 18); Text(d.path).lineLimit(1).truncationMode(.middle) } else { Text("Not chosen").foregroundStyle(.secondary) }
                Spacer(); Button("Choose…") { choose() }.disabled(c.running)
            }
            HStack {
                Text("If a different file with the same name is already there").fixedSize(horizontal: false, vertical: true)
                Picker("If a different file with the same name is already there", selection: $c.replace) { Text("Keep both").tag(false); Text("Replace it").tag(true) }.labelsHidden().fixedSize().disabled(c.running)
            }
            Divider()
            if let p = c.progress { ProgressSection(p: p, rate: c.rate) } else if let r = c.result { ResultSection(r: r) }
            else { Text("Every file is read back from the drive afterwards and compared with the original. Identical files that are already there are not copied again.").font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
            HStack {
                if let u = c.reportURL { Button("Show Report") { NSWorkspace.shared.open(u) } }
                Spacer()
                if c.running { Button("Stop") { Task { await c.stop() } } }
                else { Button(c.resumable ? "Continue Copy" : "Copy and Verify") { c.start() }.keyboardShortcut(.defaultAction).disabled(c.sources.isEmpty || c.destination == nil) }
            }
        }
        .padding(20).frame(minWidth: 520, minHeight: 440)
        .onAppear {
            // Start with the drive that is open, and drop one that is gone
            if !c.running, let d = c.destination, !FileManager.default.fileExists(atPath: d.path), !c.resumable { c.destination = nil }
            if c.destination == nil, let u = model.drives.compactMap(\.unlocked).first(where: { !$0.readOnly }) { c.suggest(destination: u) }
        }
    }
    func insert(_ urls: [URL]) { for u in urls where u.isFileURL && !c.sources.contains(u.standardizedFileURL) { c.sources.append(u.standardizedFileURL) } }
    func add() { let p = NSOpenPanel(); p.canChooseDirectories = true; p.allowsMultipleSelection = true; p.prompt = L("Add"); ask(p) { insert(p.urls) } }
    func choose() {
        let p = NSOpenPanel(); p.canChooseDirectories = true; p.canChooseFiles = false; p.canCreateDirectories = true; p.prompt = L("Choose")
        p.directoryURL = c.destination ?? model.drives.compactMap(\.unlocked).first { !$0.readOnly }.map { URL(fileURLWithPath: $0.path) }
        ask(p) { c.destination = p.url }
    }
    /// Not modal: the rest of the app keeps running meanwhile.
    func ask(_ p: NSOpenPanel, _ then: @escaping () -> Void) {
        guard !c.running else { return }
        let done: (NSApplication.ModalResponse) -> Void = { if $0 == .OK, !c.running { then() } }
        if let w = NSApp.keyWindow, w.attachedSheet == nil { p.beginSheetModal(for: w, completionHandler: done) } else { p.begin(completionHandler: done) }
    }

    struct ProgressSection: View {
        let p: CopyEngine.Progress, rate: Double
        var title: LocalizedStringKey { switch p.phase { case .listing: "Looking at the files…"; case .copying: "Copying (step 1 of 2)"; case .saving: "Saving everything to the drive…"; case .verifying: "Verifying (step 2 of 2)" } }
        var body: some View {
            VStack(alignment: .leading, spacing: 6) {
                HStack { Text(title).font(.headline); Spacer(); if rate > 0, p.total > p.done { Text("\(bytes(rate))/s · \(remaining(Double(p.total - p.done) / rate))").monospacedDigit().foregroundStyle(.secondary) } }
                if p.phase == .copying || p.phase == .verifying { ProgressView(value: Double(min(p.done, p.total)), total: Double(max(p.total, 1))) } else { ProgressView().progressViewStyle(.linear) }
                HStack { Text(p.file).lineLimit(1).truncationMode(.middle); Spacer(); Text("\(p.files) of \(p.allFiles) files · \(bytes(Double(p.done))) of \(bytes(Double(p.total)))").monospacedDigit() }.font(.caption).foregroundStyle(.secondary)
            }
        }
    }
    struct ResultSection: View {
        let r: CopyResult
        var body: some View {
            VStack(alignment: .leading, spacing: 6) {
                if r.good { Label("\(r.verified) files (\(bytes(Double(r.verifiedBytes)))) were read back from the drive and are identical to the originals.", systemImage: "checkmark.shield.fill").foregroundStyle(.green) }
                else if r.lost { Label("The drive was disconnected. Connect it again, unlock it and continue: what is already copied is not copied again.", systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red) }
                else if r.stopped { Label("Stopped. You can continue later: what is already copied is not copied again.", systemImage: "pause.circle.fill").foregroundStyle(.orange) }
                else { Label("\(r.failures.count) problems. Keep the originals.", systemImage: "xmark.octagon.fill").foregroundStyle(.red) }
                if r.already > 0 { Text("\(r.already) files were already there.").font(.callout).foregroundStyle(.secondary) }
                if !r.failures.isEmpty || !r.warnings.isEmpty {
                    ScrollView { VStack(alignment: .leading, spacing: 3) {
                        ForEach(Array(r.failures.prefix(100).enumerated()), id: \.offset) { Text("\($0.element.path): \($0.element.why)").foregroundStyle(.red) }
                        ForEach(Array(r.warnings.prefix(100).enumerated()), id: \.offset) { Text($0.element).foregroundStyle(.secondary) }
                    }.font(.caption).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading) }.frame(maxHeight: 90)
                }
            }.fixedSize(horizontal: false, vertical: true)
        }
    }
}
