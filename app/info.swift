// BitLocker Mounter. Copyright (C) 2026 avalon-biskup
// SPDX-License-Identifier: GPL-2.0-or-later
import SwiftUI
import AppKit
import IOKit

// MARK: - Drive Info: everything we can learn about a drive, without its password where possible

struct InfoRow: Identifiable {
    let id = UUID(), key: String, value: String, tone: Color?
    init(key: String.LocalizationValue, value: String, tone: Color? = nil) { self.key = L(key); self.value = value; self.tone = tone }
    /// Texts kept from an earlier reading: in the language the app had then, or in English
    init(saved k: String, value: String, tone: Color? = nil) { key = fromHelper(k); self.value = fromHelper(value); self.tone = tone }
}
struct InfoSection: Identifiable {
    let id = UUID(), title: String; var rows: [InfoRow]; var note: String?
    init(title: String.LocalizationValue, rows: [InfoRow], note: String? = nil) { self.title = L(title); self.rows = rows; self.note = note }
}

enum DriveInfo {
    // MARK: Small readers
    static func le(_ b: [UInt8], _ o: Int, _ n: Int) -> UInt64 {
        guard o >= 0, o + n <= b.count else { return 0 }
        var v: UInt64 = 0; for i in (0..<n).reversed() { v = v << 8 | UInt64(b[o + i]) }; return v
    }
    static func guid(_ b: [UInt8], _ o: Int) -> String {
        guard o + 16 <= b.count else { return "" }
        let h = { (r: Range<Int>) in r.map { String(format: "%02X", b[o + $0]) }.joined() }
        return String(format: "%08X-%04X-%04X-", le(b, o, 4), le(b, o + 4, 2), le(b, o + 6, 2)) + h(8..<10) + "-" + h(10..<16)
    }
    static func filetime(_ v: UInt64) -> Date? {
        guard v > 116_444_736_000_000_000, v < 200_000_000_000_000_000 else { return nil } // 1970 … ~2235
        return Date(timeIntervalSince1970: Double(v) / 1e7 - 11_644_473_600)
    }
    static func date(_ d: Date?) -> String { d.map { $0.formatted(date: .long, time: .standard) } ?? L("Unknown") }
    static func size(_ n: UInt64) -> String { L("\(ByteCountFormatter.string(fromByteCount: Int64(clamping: n), countStyle: .file)) (\(n.formatted()) bytes)") }
    static func hex(_ v: Int, _ w: Int = 4) -> String { String(format: "0x%0\(w)X", v) }
    static func utf16(_ b: [UInt8]) -> String {
        var u: [UInt16] = []; var i = 0
        while i + 1 < b.count { let c = UInt16(b[i]) | UInt16(b[i + 1]) << 8; if c == 0 { break }; u.append(c); i += 2 }
        return String(decoding: u, as: UTF16.self)
    }

    /// Reads bytes from a raw device in whole 4 KB blocks (raw devices refuse anything else).
    static func readRaw(_ dev: String, _ off: UInt64, _ n: Int) -> [UInt8]? {
        guard off < 1 << 60 else { return nil } // positions come from the drive, which may be damaged
        let fd = open(dev, O_RDONLY); guard fd >= 0 else { return nil }; defer { close(fd) }
        let s = off & ~4095, l = Int((off - s + UInt64(n) + 4095) & ~4095)
        var b = [UInt8](repeating: 0, count: l)
        let got = b.withUnsafeMutableBytes { pread(fd, $0.baseAddress, l, off_t(s)) }
        let a = Int(off - s); guard got >= a + n else { return nil }
        return Array(b[a..<a + n])
    }

    // MARK: IOKit
    struct Node { let cls: String; let name: String; let p: [String: Any] }
    /// The storage object of a BSD disk and every object above it, up to the Mac's controller.
    static func chain(_ bsd: String) -> [Node] {
        var e = IOServiceGetMatchingService(kIOMainPortDefault, IOBSDNameMatching(kIOMainPortDefault, 0, bsd)), out: [Node] = []
        while e != 0 {
            var c = [CChar](repeating: 0, count: 128); IOObjectGetClass(e, &c)
            var n = [CChar](repeating: 0, count: 128); IORegistryEntryGetName(e, &n)
            var props: Unmanaged<CFMutableDictionary>?
            let p = IORegistryEntryCreateCFProperties(e, &props, kCFAllocatorDefault, 0) == KERN_SUCCESS ? (props?.takeRetainedValue() as? [String: Any] ?? [:]) : [:]
            out.append(Node(cls: String(cString: c), name: String(cString: n), p: p))
            var up: io_registry_entry_t = 0
            let r = IORegistryEntryGetParentEntry(e, kIOServicePlane, &up); IOObjectRelease(e)
            e = r == KERN_SUCCESS ? up : 0
            if out.count > 40 { if e != 0 { IOObjectRelease(e) }; break }
        }
        return out
    }
    static func str(_ v: Any?) -> String? {
        if let s = v as? String { let t = s.trimmingCharacters(in: .whitespacesAndNewlines); return t.isEmpty ? nil : t }
        if let n = v as? NSNumber { return n.stringValue }
        return nil
    }
    static func int(_ v: Any?) -> Int? {
        if let d = v as? Data, !d.isEmpty { return d.prefix(4).enumerated().reduce(0) { $0 | Int($1.element) << (8 * $1.offset) } }
        return (v as? NSNumber)?.intValue
    }

    // MARK: BitLocker header
    static let algorithms: [Int: (String, String?)] = [
        0x8000: (L("AES-CBC 128-bit with Elephant diffuser"), L("Windows Vista and 7")),
        0x8001: (L("AES-CBC 256-bit with Elephant diffuser"), L("Windows Vista and 7")),
        0x8002: (L("AES-CBC 128-bit"), L("Windows 8 or later, “compatible mode”")),
        0x8003: (L("AES-CBC 256-bit"), L("Windows 8 or later, “compatible mode”")),
        0x8004: (L("XTS-AES 128-bit"), L("Windows 10 (1511) or later")),
        0x8005: (L("XTS-AES 256-bit"), L("Windows 10 (1511) or later")),
    ]
    static let protections: [Int: String] = [
        0x0000: L("Clear key: protection is suspended"), 0x0100: "TPM", 0x0200: L("Startup key (USB key file)"),
        0x0500: L("TPM and PIN"), 0x0800: L("Recovery key (48 digits)"), 0x2000: L("Password"),
    ]
    static let states: [Int: (String, Color?)] = [
        1: (L("Decrypted"), .orange), 2: (L("Encrypting or decrypting"), .orange), 3: (L("Encrypt-on-write active"), nil),
        4: (L("Fully encrypted"), .green), 5: (L("Encryption paused"), .orange),
    ]

    /// Parses a header copy ("BLHDRv1" format, made by blserve). It contains no usable key.
    static func bitlocker(_ blob: Data) -> [InfoRow]? {
        let b = [UInt8](blob)
        guard b.count > 68, b.starts(with: Array("BLHDRv1\n".utf8)) else { return nil }
        var recs: [(off: UInt64, data: [UInt8])] = [], pos = 36
        for _ in 0..<le(b, 8, 4) {
            guard pos + 12 <= b.count else { break }
            let off = le(b, pos, 8), len = Int(le(b, pos + 8, 4)); guard pos + 12 + len <= b.count else { break }
            recs.append((off, Array(b[pos + 12..<pos + 12 + len]))); pos += 12 + len
        }
        guard let info = recs.first(where: { $0.off != 0 && $0.data.starts(with: Array("-FVE-FS-".utf8)) }) else { return nil }
        let m = info.data
        let boot: [UInt8] = recs.first(where: { $0.off == 0 })?.data ?? []
        var r: [InfoRow] = []
        let ver = Int(le(m, 0x0A, 2)), alg = Int(le(m, 0x40 + 0x24, 2))
        let a = algorithms[alg]
        r.append(.init(key: "Encryption", value: a?.0 ?? L("Unknown (\(hex(alg)))"), tone: alg == 0x8000 || alg == 0x8002 ? nil : .green))
        if let w = a?.1 ?? nil { r.append(.init(key: "Typical of", value: w)) }
        let st = Int(le(m, 0x0C, 2)), nx = Int(le(m, 0x0E, 2))
        r.append(.init(key: "State", value: (states[st]?.0 ?? L("Unknown (\(String(st)))")) + (nx != st ? L(", next: \(states[nx]?.0 ?? String(nx))") : ""), tone: states[st]?.1 ?? nil))
        r.append(.init(key: "BitLocker version", value: ver == 1 ? "1 (Windows Vista)" : ver == 2 ? L("2 (Windows 7 or later)") : "\(ver)"))
        if boot.count > 11 {
            let oem = String(decoding: boot[3..<11], as: UTF8.self)
            r.append(.init(key: "Volume type", value: oem == "MSWIN4.1" ? L("BitLocker To Go, readable by old Windows (FAT “discovery” volume)") : L("BitLocker (signature “\(oem)”)")))
        }
        if let t = filetime(le(m, 0x40 + 0x28, 8)) { r.append(.init(key: "Encrypted on", value: date(t))) }
        r.append(.init(key: "BitLocker volume ID", value: guid(m, 0x40 + 0x10)))
        r.append(.init(key: "Encrypted size", value: size(le(m, 0x10, 8))))
        // Datums: the description and the key protectors
        let total = Int(le(m, 0x40, 4)); var p = 0x40 + Int(le(m, 0x48, 4)); let end = min(m.count, 0x40 + total)
        var protectors: [InfoRow] = [], other = 0
        while p + 8 <= end {
            let sz = Int(le(m, p, 2)), entry = Int(le(m, p + 2, 2)), type = Int(le(m, p + 4, 2))
            guard sz >= 8, p + sz <= end else { break }
            if type == 2, entry == 7 { r.append(.init(key: "Description", value: utf16(Array(m[p + 8..<p + sz])))) }
            else if type == 8, sz >= 36 {
                let prot = Int(le(m, p + 34, 2)), id = guid(m, p + 8)
                var v = protections[prot] ?? L("Unknown protector (\(hex(prot)))")
                if let t = filetime(le(m, p + 24, 8)) { v = L("\(v), added \(date(t))") }
                protectors.append(.init(key: "Unlocks with", value: v, tone: prot == 0 ? .red : nil))
                protectors.append(.init(key: prot == 0x0800 ? "Recovery key ID" : "Protector ID", value: id))
            } else { other += 1 }
            p += sz
        }
        r += protectors
        if protectors.contains(where: { $0.tone == .red }) { r.append(.init(key: "Warning", value: L("Anyone can unlock this drive without a password until protection is resumed in Windows."), tone: .red)) }
        r.append(.init(key: "Metadata copies at (bytes)", value: (0..<3).map { "\(le(m, 0x20 + 8 * $0, 8).formatted())" }.joined(separator: ", ")))
        let bk = le(m, 0x38, 8); if bk > 0 { r.append(.init(key: "Original boot sector moved to (byte)", value: bk.formatted())) }
        r.append(.init(key: "Metadata size", value: L("\(total.formatted()) bytes, \(other) other entries, nonce counter \(String(le(m, 0x40 + 0x20, 4)))")))
        return r
    }

    /// The ways a drive can be unlocked, from a header copy.
    static func protectors(_ blob: Data) -> [Protector] {
        let b = [UInt8](blob); guard b.count > 68, b.starts(with: Array("BLHDRv1\n".utf8)) else { return [] }
        var pos = 36, out: [Protector] = []
        for _ in 0..<le(b, 8, 4) {
            guard pos + 12 <= b.count else { break }
            let off = le(b, pos, 8), len = Int(le(b, pos + 8, 4)), s = pos + 12; guard s + len <= b.count else { break }; pos = s + len
            guard off != 0, len > 0x70, b[s..<s + 8].elementsEqual("-FVE-FS-".utf8) else { continue }
            var p = s + 0x40 + Int(le(b, s + 0x48, 4)); let end = min(s + len, s + 0x40 + Int(le(b, s + 0x40, 4)))
            while p + 8 <= end { let n = Int(le(b, p, 2)); guard n >= 8, p + n <= end else { break }; if le(b, p + 4, 2) == 8, n >= 36 { out.append(.init(type: Int(le(b, p + 34, 2)), id: guid(b, p + 8))) }; p += n }
            break
        }
        return out
    }

    // MARK: NTFS, read from the unlocked (decrypted) volume
    static func ntfs(_ dev: String, mountedRW: Bool) -> [InfoRow] {
        guard let bs = readRaw(dev, 0, 512), String(decoding: bs[3..<11], as: UTF8.self) == "NTFS    " else { return [] }
        let bps = Int(le(bs, 0x0B, 2)), spcRaw = Int(bs[0x0D]), spc = spcRaw > 0x80 ? (spcRaw >= 244 ? 1 << (256 - spcRaw) : 0) : spcRaw, cluster = bps * spc
        let cpr = Int(Int8(bitPattern: bs[0x40])), rec = cpr > 0 ? cpr * cluster : 1 << -cpr
        let serial = le(bs, 0x48, 8)
        var r: [InfoRow] = [
            .init(key: "Volume serial number", value: String(format: "%04X-%04X (full: %016llX)", (serial >> 16) & 0xFFFF, serial & 0xFFFF, serial)),
            .init(key: "Cluster size", value: L("\(cluster.formatted()) bytes (sectors of \(String(bps)))")),
            .init(key: "MFT record size", value: L("\(rec.formatted()) bytes")),
            .init(key: "MFT starts at cluster", value: L("\(le(bs, 0x30, 8).formatted()), mirror at \(le(bs, 0x38, 8).formatted())")),
        ]
        // $Volume is MFT record 3: when the volume was formatted, its name, NTFS version and "dirty" flag
        guard cluster > 0, rec >= 1024, rec <= 4096, le(bs, 0x30, 8) < (1 << 60) / UInt64(cluster), var f = readRaw(dev, le(bs, 0x30, 8) * UInt64(cluster) + 3 * UInt64(rec), rec),
              f.starts(with: Array("FILE".utf8)) else { return r }
        let usa = Int(le(f, 4, 2)), cnt = Int(le(f, 6, 2))
        let st = cnt > 1 ? rec / (cnt - 1) : 0 // 512 bytes, also on drives with 4 KB sectors
        for i in 1..<max(cnt, 1) where usa + 2 * i + 1 < f.count && i * st - 1 < f.count && st >= 2 { f[i * st - 2] = f[usa + 2 * i]; f[i * st - 1] = f[usa + 2 * i + 1] }
        var a = Int(le(f, 0x14, 2))
        while a + 24 <= f.count {
            let type = le(f, a, 4), len = Int(le(f, a + 4, 4)); if type == 0xFFFF_FFFF || len < 24 || a + len > f.count { break }
            let co = a + Int(le(f, a + 0x14, 2)), cl = Int(le(f, a + 0x10, 4))
            if f[a + 8] == 0, co + cl <= f.count {
                if type == 0x10, cl >= 32 {
                    r.insert(.init(key: "Formatted on", value: date(filetime(le(f, co, 8)))), at: 0)
                } else if type == 0x70, cl >= 12 {
                    let flags = Int(le(f, co + 10, 2))
                    r.append(.init(key: "NTFS version", value: "\(f[co + 8]).\(f[co + 9])" + (f[co + 8] == 3 && f[co + 9] == 1 ? " " + L("(Windows XP or later)") : "")))
                    let dirty = flags & 1 != 0
                    r.append(.init(key: "Volume flags", value: dirty ? (mountedRW ? L("In use (normal while open for writing, cleared on eject)") : L("Dirty: check it in Windows with chkdsk")) : flags == 0 ? L("Clean") : L("Clean") + " (\(hex(flags)))",
                                   tone: dirty ? (mountedRW ? nil : .orange) : .green))
                }
            }
            a += len
        }
        return r
    }

    // MARK: Gathering
    static let partTypes = ["EBD0A0A2-B9E5-4433-87C0-68B6B72699C7": "Microsoft Basic Data", "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC": "Windows Recovery",
                            "E3C9E316-0B5C-4DB8-817D-F92DF00215AE": "Microsoft Reserved", "7C3457EF-0000-11AA-AA11-00306543ECAC": "Apple APFS", "C12A7328-F81F-11D2-BA4B-00A0C93EC93B": "EFI System",
                            "0x07": "NTFS / exFAT / BitLocker (MBR type 0x07)", "0x0C": "FAT32 (MBR)"]

    /// Key under which the BitLocker summary of a locked drive is remembered (never the header itself).
    static func cacheKey(_ d: Drive) -> String {
        if !d.key.isEmpty { return d.key }
        if d.isImage { return "img:" + d.device }
        return "part:" + (chain(d.id).first.flatMap { str($0.p["UUID"]) } ?? d.id)
    }

    static func gather(_ d: Drive, header: Data?, cached: [[String]]?) -> [InfoSection] {
        var out: [InfoSection] = []
        let fm = FileManager.default

        // Encryption
        var bl: InfoSection
        if let header, let rows = bitlocker(header) { bl = .init(title: "BitLocker", rows: rows) }
        else if let cached { bl = .init(title: "BitLocker", rows: cached.map { InfoRow(saved: $0[0], value: $0[1], tone: $0.count > 2 ? [ "red": .red, "green": .green, "orange": .orange ][$0[2]] : nil) },
                                        note: (UserDefaults.standard.object(forKey: "info." + cacheKey(d) + ".date") as? Date).map { L("Read from the drive on \(date($0)).") } ?? L("Read from the drive earlier.")) }
        else { bl = .init(title: "BitLocker", rows: [], note: d.isImage ? L("Encryption details are in the drive's header. Reading it changes nothing on the drive.") : L("Encryption details are in the drive's header. Reading it changes nothing on the drive, but macOS will ask for an administrator password.")) }
        out.append(bl)

        // Unlocked volume
        if let u = d.unlocked {
            var s = statfs(); let ok = statfs(u.path, &s) == 0
            let from = ok ? withUnsafePointer(to: &s.f_mntfromname) { $0.withMemoryRebound(to: CChar.self, capacity: Int(MAXPATHLEN)) { String(cString: $0) } } : ""
            let fsn = ok ? withUnsafePointer(to: &s.f_fstypename) { $0.withMemoryRebound(to: CChar.self, capacity: Int(MFSTYPENAMELEN)) { String(cString: $0) } } : ""
            let v = from.isEmpty ? [:] : plist(["info", "-plist", from])
            var rows: [InfoRow] = [
                .init(key: "Name", value: u.volume),
                .init(key: "File system", value: (str(v["FilesystemUserVisibleName"]) ?? fsn) + (fsn.hasPrefix("ufsd") ? " (Paragon NTFS for Mac)" : "")),
                .init(key: "Mounted at", value: u.path),
                .init(key: "Access", value: u.readOnly ? L("Read only") : L("Read and write")),
            ]
            if ok {
                let bsz = UInt64(s.f_bsize)
                rows.append(.init(key: "Capacity", value: size(UInt64(s.f_blocks) * bsz)))
                rows.append(.init(key: "Free", value: size(UInt64(s.f_bavail) * bsz)))
                if s.f_files > 0 { rows.append(.init(key: "Files and folders", value: (UInt64(s.f_files) - UInt64(s.f_ffree)).formatted())) }
            }
            if let id = str(v["VolumeUUID"]) { rows.append(.init(key: "Volume UUID (macOS)", value: id)) }
            rows += ntfs(from.replacingOccurrences(of: "/dev/disk", with: "/dev/rdisk"), mountedRW: !u.readOnly)
            if fsn.hasPrefix("ufsd"), let i = NSDictionary(contentsOfFile: "/Library/Extensions/ufsd_NTFS.kext/Contents/Info.plist") {
                rows.append(.init(key: "Paragon driver", value: str(i["CFBundleShortVersionString"]) ?? str(i["CFBundleVersion"]) ?? "Unknown"))
            }
            out.append(.init(title: "Volume", rows: rows))

            // This session
            let st = Backend.pairs((try? String(contentsOfFile: u.dir + "/state", encoding: .utf8)) ?? "", "\n")
            let stats = Backend.pairs((try? String(contentsOfFile: u.dir + "/stats", encoding: .utf8)) ?? "", " ")
            var ses: [InfoRow] = []
            if let c = (try? fm.attributesOfItem(atPath: u.dir + "/state"))?[.creationDate] as? Date { ses.append(.init(key: "Unlocked", value: date(c))) }
            ses.append(.init(key: "Opened as", value: (st["mode"] == "rw" ? L("Read and write") : L("Read only")) + ", " + L("decrypted disk \(st["img"].map { "/dev/" + $0 } ?? "?")")))
            ses.append(.init(key: "Helper process", value: L("PID \(String(u.pid)), sandboxed, not root")))
            if let rd = UInt64(stats["rd"] ?? ""), let wr = UInt64(stats["wr"] ?? "") { ses.append(.init(key: "Read / written", value: L("\(bytes(Double(rd))) / \(bytes(Double(wr))) since unlock"))) }
            let errs = ["rerr", "werr", "serr"].map { Int(stats[$0] ?? "0") ?? 0 }
            ses.append(.init(key: "Errors", value: errs == [0, 0, 0] ? L("None") : L("Read \(errs[0]), write \(errs[1]), save \(errs[2])"), tone: errs == [0, 0, 0] ? .green : .red))
            if let sv = Double(stats["saved"] ?? ""), sv > 0 { ses.append(.init(key: "Last saved to the drive", value: date(Date(timeIntervalSince1970: sv)))) }
            if stats["dirty"] == "1" { ses.append(.init(key: "Waiting to be saved", value: L("Yes, within a few seconds"), tone: .orange)) }
            out.append(.init(title: "This Session", rows: ses))
        }

        if d.isImage {
            let a = (try? fm.attributesOfItem(atPath: d.device)) ?? [:]
            var rows = [InfoRow(key: "File", value: d.device)]
            if let n = a[.size] as? UInt64 { rows.append(.init(key: "Size", value: size(n))) }
            if let c = a[.creationDate] as? Date { rows.append(.init(key: "Created", value: date(c))) }
            if let m = a[.modificationDate] as? Date { rows.append(.init(key: "Modified", value: date(m))) }
            out.append(.init(title: "Disk Image", rows: rows))
            return out
        }

        // Partition and disk
        let nodes = chain(d.id)
        let part = nodes.first, whole = nodes.first { $0.cls.hasSuffix("Media") && ($0.p["Whole"] as? Bool) == true }
        let pi = plist(["info", "-plist", d.id])
        var pr: [InfoRow] = []
        if let s = nodes.first(where: { $0.cls.contains("PartitionScheme") }) {
            let scheme = s.cls.contains("GUID") ? "GUID (GPT)" : s.cls.contains("FDisk") ? "Master Boot Record (MBR)" : s.cls
            pr.append(.init(key: "Partition scheme", value: scheme + (str(s.p["UUID"]).map { ", " + L("disk ID \($0)") } ?? "")))
        }
        if let n = int(part?.p["Partition ID"]) { pr.append(.init(key: "Partition number", value: "\(n)")) }
        let content = str(part?.p["Content"]) ?? ""
        pr.append(.init(key: "Partition type", value: partTypes[content.uppercased()] ?? partTypes[content] ?? (content.isEmpty ? L("Unknown") : content)))
        if let u = str(part?.p["UUID"]) { pr.append(.init(key: "Partition ID", value: u)) }
        if let base = (part?.p["Base"] as? NSNumber)?.uint64Value { pr.append(.init(key: "Starts at", value: L("\(base.formatted()) bytes (sector \((base / 512).formatted()))"))) }
        if let sz = (part?.p["Size"] as? NSNumber)?.uint64Value { pr.append(.init(key: "Partition size", value: size(sz))) }
        if let ws = (whole?.p["Size"] as? NSNumber)?.uint64Value { pr.append(.init(key: "Whole disk", value: size(ws) + (whole.flatMap { str($0.p["BSD Name"]) }.map { " · " + $0 } ?? ""))) }
        if let bs = int(pi["DeviceBlockSize"]) { pr.append(.init(key: "Block size", value: L("\(String(bs)) bytes"))) }
        out.append(.init(title: "Partition", rows: pr))

        // The drive itself
        var hw: [InfoRow] = []
        let chars = nodes.compactMap { $0.p["Device Characteristics"] as? [String: Any] }.first ?? [:]
        let scsi = nodes.first { $0.p["Vendor Identification"] != nil }
        let vendor = str(chars["Vendor Name"]) ?? str(scsi?.p["Vendor Identification"]), product = str(chars["Product Name"]) ?? str(scsi?.p["Product Identification"])
        if vendor != nil || product != nil { hw.append(.init(key: "Model", value: [vendor, product].compactMap { $0 }.joined(separator: " "))) }
        if let s = str(chars["Serial Number"]) { hw.append(.init(key: "Serial number", value: s)) }
        if let f = str(chars["Product Revision Level"]) ?? str(scsi?.p["Product Revision Level"]) { hw.append(.init(key: "Firmware", value: f)) }
        if let m = str(chars["Medium Type"]) { hw.append(.init(key: "Medium", value: m)) }
        else if let ss = pi["SolidState"] as? Bool { hw.append(.init(key: "Medium", value: ss ? L("Solid state") : L("Rotational (hard disk)"))) }
        let smart = str(pi["SMARTStatus"]) ?? "Unknown"
        hw.append(.init(key: "Health (SMART)", value: smart == "Not Supported" ? L("Not available over this connection") : smart == "Verified" ? L("Verified") : smart == "Failing" ? L("Failing") : L("Unknown"), tone: smart == "Verified" ? .green : smart == "Failing" ? .red : nil))
        if let wc = nodes.first(where: { $0.p["WriteCacheState"] != nil })?.p["WriteCacheState"] as? Bool { hw.append(.init(key: "Drive write cache", value: wc ? L("On") : L("Off"))) }
        if let mx = int(nodes.first { $0.p["IOMaximumByteCountRead"] != nil }?.p["IOMaximumByteCountRead"]) { hw.append(.init(key: "Largest transfer", value: "\(mx / 1024) KB")) }
        if let st = nodes.first(where: { $0.cls == "IOBlockStorageDriver" })?.p["Statistics"] as? [String: Any] {
            let rb = (st["Bytes (Read)"] as? NSNumber)?.uint64Value ?? 0, wb = (st["Bytes (Write)"] as? NSNumber)?.uint64Value ?? 0
            let re = int(st["Errors (Read)"]) ?? 0, we = int(st["Errors (Write)"]) ?? 0
            hw.append(.init(key: "Read / written", value: L("\(bytes(Double(rb))) / \(bytes(Double(wb))) since plugged in")))
            hw.append(.init(key: "Drive errors", value: re + we == 0 ? L("None since plugged in") : L("Read \(re), write \(we) since plugged in"), tone: re + we == 0 ? .green : .red))
        }
        out.append(.init(title: "Drive", rows: hw))

        // Connection
        var cn: [InfoRow] = []
        let usb = nodes.first { $0.cls == "IOUSBHostDevice" }
        let link = Link.of(disk: (whole.flatMap { str($0.p["BSD Name"]) }) ?? d.id)
        if let k = link {
            cn.append(.init(key: "Connected by", value: k.text, tone: k.slow ? .red : .green))
            if k.slow { cn.append(.init(key: "Advice", value: L("Connected at \(k.bus) speed, about 35 MB/s at most. Eject it, then reconnect it firmly or try another cable or port."), tone: .red)) }
        }
        if let u = usb {
            if let v = int(u.p["bcdUSB"]) { cn.append(.init(key: "USB version of device", value: String(format: "%x.%x", v >> 8, (v >> 4) & 0xF) + ((v & 0xF) != 0 ? String(format: "%x", v & 0xF) : ""))) }
            let vn = str(u.p["USB Vendor Name"]) ?? str(u.p["kUSBVendorString"]), pn = str(u.p["USB Product Name"]) ?? u.name
            cn.append(.init(key: "USB device", value: [vn, pn].compactMap { $0 }.joined(separator: " ")
                            + String(format: " (vendor %04X, product %04X)", int(u.p["idVendor"]) ?? 0, int(u.p["idProduct"]) ?? 0)))
            if let s = str(u.p["USB Serial Number"]) ?? str(u.p["kUSBSerialNumberString"]) { cn.append(.init(key: "USB serial number", value: s)) }
            if let f = int(u.p["bcdDevice"]) { cn.append(.init(key: "Adapter firmware", value: String(format: "%x.%02x", f >> 8, f & 0xFF))) }
            let proto = nodes.compactMap { int($0.p["bInterfaceProtocol"]) }.first
            if let proto { cn.append(.init(key: "Protocol", value: proto == 98 ? L("UAS (USB Attached SCSI, faster)") : proto == 80 ? L("Bulk-Only (BOT, older and slower)") : "\(proto)", tone: proto == 80 ? .orange : nil)) }
            let hubs = nodes.drop { $0.cls != "IOUSBHostDevice" }.dropFirst().filter { $0.cls == "IOUSBHostDevice" }
            let through = hubs.map { $0.name + (int($0.p["USBPortType"]) == 2 ? " " + L("(built into the Mac)") : "") } + [link?.dock].compactMap { $0 }
            if !through.isEmpty { cn.append(.init(key: "Through (drive → Mac)", value: through.joined(separator: " → "))) }
            if let l = int(u.p["locationID"]) { cn.append(.init(key: "USB location ID", value: String(format: "0x%08X", l))) }
        } else if let nv = nodes.first(where: { $0.cls.contains("NVMe") }) {
            cn.append(.init(key: "Interface", value: "NVMe" + (str(nv.p["NVMe Revision Supported"]).map { " " + $0 } ?? "")))
        }
        if let loc = nodes.compactMap({ str($0.p["Physical Interconnect Location"]) }).first { cn.append(.init(key: "Location", value: loc == "External" ? L("External") : loc == "Internal" ? L("Internal") : loc)) }
        out.append(.init(title: "Connection", rows: cn))
        return out
    }

    static func text(_ name: String, _ s: [InfoSection]) -> String {
        var t = "\(name)\n" + L("Drive report, \(Date().formatted(date: .long, time: .standard))") + "\n"
        for sec in s where !sec.rows.isEmpty {
            t += "\n\(sec.title.uppercased())\n"
            for r in sec.rows { t += "  \(r.key): \(r.value)\n" }
        }
        return t
    }
}

/// Finds the drive by id, so the window follows it as it is unlocked and locked.
struct DriveInfoWindow: View {
    let id: String
    @EnvironmentObject var model: Model
    var body: some View {
        if let d = model.drives.first(where: { $0.id == id }) { DriveInfoView(drive: d).id(d.id + (d.unlocked == nil ? "-locked" : "-open")) }
        else { ContentUnavailableView("Drive Not Connected", systemImage: "externaldrive.badge.xmark", description: Text("Plug it in again to see its details.")).frame(minWidth: 400, minHeight: 300) }
    }
}

struct DriveInfoView: View {
    let drive: Drive
    @EnvironmentObject var model: Model
    @Environment(\.dismissWindow) private var dismissWindow
    @State private var sections: [InfoSection] = []
    @State private var loading = true
    @State private var reading = false
    @State private var readError: String?

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                Image(systemName: drive.isImage ? "doc.fill" : "externaldrive.fill").font(.largeTitle).foregroundStyle(.secondary)
                VStack(alignment: .leading, spacing: 2) {
                    Text(drive.unlocked?.volume ?? drive.name).font(.title2.bold())
                    Text(drive.detail + " · " + (drive.unlocked == nil ? L("Locked") : L("Unlocked"))).foregroundStyle(.secondary)
                }
                Spacer()
            }.padding(20)
            Divider()
            ScrollView {
                if loading { ProgressView("Gathering details…").padding(40) }
                VStack(alignment: .leading, spacing: 18) {
                    ForEach(sections) { sec in
                        VStack(alignment: .leading, spacing: 8) {
                            Text(sec.title).font(.headline)
                            VStack(alignment: .leading, spacing: 6) {
                                ForEach(sec.rows) { r in
                                    HStack(alignment: .firstTextBaseline, spacing: 12) {
                                        Text(r.key).foregroundStyle(.secondary).frame(width: 170, alignment: .leading)
                                        Text(r.value).foregroundStyle(r.tone ?? .primary).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading).fixedSize(horizontal: false, vertical: true)
                                    }
                                }
                                if let n = sec.note { Text(n).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
                                if sec.title == "BitLocker", drive.unlocked == nil {
                                    HStack {
                                        Button(reading ? "Reading…" : sec.rows.isEmpty ? "Read Encryption Details…" : "Read Again…") { readHeader() }.disabled(reading)
                                        if let readError { Text(readError).font(.callout).foregroundStyle(.red) }
                                    }
                                }
                            }
                            .padding(12).frame(maxWidth: .infinity, alignment: .leading)
                            .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 8))
                        }
                    }
                }.padding(20)
            }
            Divider()
            HStack {
                Button("Copy All") { NSPasteboard.general.clearContents(); NSPasteboard.general.setString(DriveInfo.text(drive.unlocked?.volume ?? drive.name, sections), forType: .string) }
                Button("Save Report…") { save() }
                Spacer()
                Button("Refresh") { load() }
                Button("Done") { dismissWindow() }.keyboardShortcut(.defaultAction)
            }.padding(14).disabled(loading)
        }
        .frame(minWidth: 560, idealWidth: 640, minHeight: 400, idealHeight: 720)
        .navigationTitle("Drive Info: \(drive.unlocked?.volume ?? drive.name)")
        .task { load() }
    }

    private func load() {
        loading = true
        let d = drive
        Task.detached {
            let key = DriveInfo.cacheKey(d)
            let header = d.unlocked.flatMap { try? Data(contentsOf: URL(fileURLWithPath: $0.dir + "/header")) }
            let cached = UserDefaults.standard.array(forKey: "info." + key) as? [[String]]
            let s = DriveInfo.gather(d, header: header, cached: header == nil ? cached : nil)
            if let header { Protector.remember(d.key, DriveInfo.protectors(header)) }
            if header != nil, let bl = s.first(where: { $0.title == "BitLocker" }), !bl.rows.isEmpty { remember(key, bl.rows) }
            await MainActor.run { sections = s; loading = false }
        }
    }

    /// Keeps only the summary (no header, no keys), so a locked drive can still show it.
    nonisolated private func remember(_ key: String, _ rows: [InfoRow]) {
        UserDefaults.standard.set(rows.map { r -> [String] in
            let t = r.tone == .red ? "red" : r.tone == .green ? "green" : r.tone == .orange ? "orange" : ""
            return t.isEmpty ? [r.key, r.value] : [r.key, r.value, t]
        }, forKey: "info." + key)
        UserDefaults.standard.set(Date(), forKey: "info." + key + ".date")
    }

    private func readHeader() {
        reading = true; readError = nil
        let d = drive
        Task.detached {
            let r = run(Backend.ctl, ["read-header", d.device])
            let rows = r.code == 0 ? DriveInfo.bitlocker(r.out) : nil
            if let rows { remember(DriveInfo.cacheKey(d), rows); Protector.remember(d.key, DriveInfo.protectors(r.out)) }
            let err: String? = rows != nil ? nil : r.code == 10 ? L("Cancelled.") : r.err.isEmpty ? L("The header could not be read.") : fromHelper(r.err)
            await MainActor.run { reading = false; readError = err; if err == nil { load() } }
        }
    }

    private func save() {
        let p = NSSavePanel(); p.nameFieldStringValue = L("\(drive.unlocked?.volume ?? drive.name) drive report") + ".txt"; p.allowedContentTypes = [.plainText]
        guard p.runModal() == .OK, let url = p.url else { return }
        do { try DriveInfo.text(drive.unlocked?.volume ?? drive.name, sections).write(to: url, atomically: true, encoding: .utf8) }
        catch { model.error = error.localizedDescription }
    }
}
