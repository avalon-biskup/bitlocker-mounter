// BitLocker Mounter. Copyright (C) 2026 avalon-biskup
// SPDX-License-Identifier: GPL-2.0-or-later
import SwiftUI
import AppKit
import PDFKit

/// Text in the user's language. Every literal passed here is collected for translation by ./build.sh.
func L(_ s: String.LocalizationValue) -> String { String(localized: s) }
/// Messages from blctl arrive in English; known ones are translated here.
func fromHelper(_ s: String) -> String {
    let whole = Bundle.main.localizedString(forKey: s, value: nil, table: nil); if whole != s { return whole }
    guard let r = s.range(of: ": ") else { return s }
    let head = String(s[..<r.lowerBound]); return Bundle.main.localizedString(forKey: head, value: nil, table: nil) + s[r.lowerBound...]
}

// MARK: - Ways to unlock a drive

enum KeyKind: String, Codable, CaseIterable { case password, recovery, keyfile, clear }

/// One way BitLocker can unlock a drive, from its header. Holds no key.
struct Protector: Codable, Equatable {
    let type: Int, id: String
    static func known(_ key: String) -> [Protector]? {
        UserDefaults.standard.data(forKey: "prot." + key).flatMap { try? JSONDecoder().decode([Protector].self, from: $0) }
    }
    static func remember(_ key: String, _ p: [Protector]) {
        guard !key.isEmpty, !p.isEmpty, known(key) != p, let d = try? JSONEncoder().encode(p) else { return }
        UserDefaults.standard.set(d, forKey: "prot." + key)
    }
}

/// The conversation with a running blctl: what it said, and answers to its question.
final class Talk: @unchecked Sendable {
    private let m = NSLock(); private var pipe: FileHandle?; private var protectors: [Protector] = [], state: String?
    let automatic: Bool // nobody is there to ask: choose the safe answer
    init(automatic: Bool) { self.automatic = automatic }
    func open(_ h: FileHandle) { m.lock(); pipe = h; m.unlock() }
    func close() { m.lock(); try? pipe?.close(); pipe = nil; m.unlock() }
    func answer(write: Bool) { m.lock(); try? pipe?.write(contentsOf: Data((write ? "rw\n" : "ro\n").utf8)); m.unlock() }
    /// Returns true if a person has to answer.
    func heard(_ line: String) -> Bool {
        let w = line.split(separator: " ").map(String.init)
        if w.count == 3, w[0] == "PROTECTOR", let t = Int(w[1], radix: 16) { m.lock(); protectors.append(.init(type: t, id: w[2])); m.unlock() }
        guard w.count == 2, w[0] == "UNCLEAN" else { return false }
        m.lock(); state = w[1]; m.unlock()
        if w[1] == "rw", automatic { answer(write: false) }
        return w[1] == "rw" && !automatic
    }
    var found: [Protector] { m.lock(); defer { m.unlock() }; return protectors }
    var unclean: Bool { m.lock(); defer { m.unlock() }; return state != nil }
}

/// Recovery keys: 8 groups of 6 digits, each a multiple of 11, which catches nearly every typing mistake.
enum RecoveryKey {
    static func find(in text: String) -> String? {
        text.range(of: #"(?<!\d)\d{6}(?:\s*-\s*\d{6}){7}(?!\d)"#, options: .regularExpression).map { text[$0].filter { $0.isNumber || $0 == "-" } }
    }
    static func id(in text: String) -> String? { text.firstMatch(of: #/[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}/#).map { String($0.0).uppercased() } }
    /// The first complete group (1…8) that cannot be right.
    static func wrongGroup(_ digits: String) -> Int? {
        let d = Array(digits)
        for g in 0..<min(8, d.count / 6) { if let n = Int(String(d[g * 6..<g * 6 + 6])), n % 11 != 0 || n >= 720_896 { return g + 1 } }
        return nil
    }
    /// Reads the file Windows saves ("BitLocker Recovery Key ….txt", UTF-16) or a printed PDF.
    static func read(_ url: URL) -> (key: String, id: String?)? {
        var text: String?
        if url.pathExtension.lowercased() == "pdf" { text = PDFDocument(url: url)?.string }
        else if let n = try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize, n < 1_000_000, let d = try? Data(contentsOf: url) {
            let b = [UInt8](d.prefix(2))
            text = b == [0xFF, 0xFE] || b == [0xFE, 0xFF] ? String(data: d, encoding: .utf16) : String(data: d, encoding: .utf8) ?? String(data: d, encoding: .utf16LittleEndian) ?? String(data: d, encoding: .windowsCP1252)
        }
        guard let text, let k = find(in: text) else { return nil }
        return (k, id(in: text))
    }
}

struct UnlockSheet: View {
    let drive: Drive
    @EnvironmentObject var model: Model
    @Environment(\.dismiss) var dismiss
    @State private var kind = KeyKind.password
    @State private var secret = ""
    @State private var fileName: String?
    @State private var reveal = false
    @State private var working = false
    @State private var message: String?
    @State private var hint: String?
    @AppStorage("allowWriting") private var write = false
    @State private var remember = false
    @State private var autoOn = true
    @State private var protectors: [Protector]?
    @State private var readingIDs = false
    @FocusState private var focus: Bool

    /// False in languages whose words are too long for four tabs: they get a menu.
    private var tabsFit: Bool {
        let words = [L("Password"), L("Recovery key"), L("Key file"), L("No key")]
        return words.reduce(0) { $0 + ($1 as NSString).size(withAttributes: [.font: NSFont.systemFont(ofSize: NSFont.systemFontSize)]).width + 26 } <= 460
    }
    private var kinds: some View {
        Picker("Unlock with", selection: $kind) {
            Text("Password").tag(KeyKind.password); Text("Recovery key").tag(KeyKind.recovery)
            Text("Key file").tag(KeyKind.keyfile); Text("No key").tag(KeyKind.clear)
        }
    }

    var digits: String { secret.filter(\.isNumber) }
    var formatted: String {
        stride(from: 0, to: digits.count, by: 6).map { i in
            let a = digits.index(digits.startIndex, offsetBy: i)
            return String(digits[a..<(digits.index(a, offsetBy: 6, limitedBy: digits.endIndex) ?? digits.endIndex)])
        }.joined(separator: "-")
    }
    var valid: Bool {
        switch kind { case .recovery: digits.count == 48 && RecoveryKey.wrongGroup(digits) == nil; case .clear: true; default: !secret.isEmpty }
    }
    var recoveryIDs: [String] { (protectors ?? []).filter { $0.type == 0x0800 }.map(\.id) }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 12) {
                Image(systemName: "lock.fill").font(.title).foregroundStyle(.tint)
                VStack(alignment: .leading) {
                    Text("Unlock “\(drive.name)”").font(.headline)
                    Text(drive.detail).font(.callout).foregroundStyle(.secondary)
                }
            }
            if working {
                if model.jobs[drive.id]?.asking == true { UncleanQuestion(id: drive.id) }
                else { UnlockProgress(step: model.jobs[drive.id]?.step ?? "auth", since: model.jobs[drive.id]?.since ?? Date(), kind: kind, image: drive.isImage) }
            } else {
                if let p = model.saved[drive.key] {
                    HStack {
                        Image(systemName: "key.fill").foregroundStyle(.secondary)
                        Text("This drive's key is saved in your keychain.").font(.callout)
                        Spacer()
                        Button("Use It") { useSaved(p) }
                    }
                    Divider()
                }
                Group { if tabsFit { kinds.pickerStyle(.segmented) } else { kinds.pickerStyle(.menu).fixedSize() } }
                .labelsHidden()
                .onChange(of: kind) { secret = ""; fileName = nil; message = nil; hint = nil; focus = true }
                entry
                Toggle(isOn: $write) {
                    Text("Allow writing")
                    Text(NTFSDriver.name == nil ? "No NTFS driver was found, so an NTFS drive will still open read-only." : "Back up anything irreplaceable first.").font(.caption).foregroundStyle(.secondary)
                }
                Toggle(isOn: $remember) {
                    Text("Remember in Keychain")
                    Text(drive.isImage ? "Kept in your login keychain." : "Kept in your login keychain. macOS still asks for your administrator password each time the drive is opened.").font(.caption).foregroundStyle(.secondary)
                }
                if remember { Toggle("Unlock automatically when connected", isOn: $autoOn).padding(.leading, 20) }
                if let message { Label(message, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red).font(.callout).fixedSize(horizontal: false, vertical: true) }
            }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Unlock", action: go).keyboardShortcut(.defaultAction).disabled(!valid)
            }.disabled(working)
        }
        .textFieldStyle(.roundedBorder).padding(20).frame(width: 500)
        .interactiveDismissDisabled(working)
        .onAppear {
            focus = true; protectors = Protector.known(drive.key)
            if let p = model.saved[drive.key] { remember = true; autoOn = p.auto; kind = p.how }
            else if protectors?.contains(where: { $0.type == 0 }) == true { kind = .clear }
        }
    }

    @ViewBuilder var entry: some View {
        switch kind {
        case .password:
            HStack {
                Group { if reveal { TextField("BitLocker password", text: $secret) } else { SecureField("BitLocker password", text: $secret) } }
                    .focused($focus).onSubmit(go)
                Button { reveal.toggle(); DispatchQueue.main.async { focus = true } } label: { Image(systemName: reveal ? "eye.slash" : "eye") }
                    .buttonStyle(.borderless).accessibilityLabel(reveal ? "Hide password" : "Show password")
            }
        case .recovery:
            VStack(alignment: .leading, spacing: 6) {
                TextField("48-digit recovery key", text: $secret, axis: .vertical).font(.body.monospaced()).lineLimit(2...3).focused($focus).onSubmit(go)
                    .onChange(of: secret) {
                        if let k = RecoveryKey.find(in: secret), k != secret { secret = k; return } // pasted with text around it
                        let f = formatted; if secret != f && !secret.hasSuffix("-") { secret = f }
                    }
                HStack {
                    if let g = RecoveryKey.wrongGroup(digits) { Text("Group \(g) has a typing mistake.").foregroundStyle(.red) }
                    else { Text("\(digits.count) of 48 digits").foregroundStyle(digits.count > 48 ? .red : .secondary) }
                    Spacer()
                    Button("Read from File…") { pickRecoveryFile() }.controlSize(.small)
                }.font(.caption)
                if let hint { Text(hint).font(.caption).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true) }
                if !recoveryIDs.isEmpty {
                    ForEach(recoveryIDs, id: \.self) { Text("Key ID: \($0)").font(.caption.monospaced()).textSelection(.enabled) }
                    Text("Look for this ID next to your keys at [account.microsoft.com/devices/recoverykey](https://account.microsoft.com/devices/recoverykey).").font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                } else if protectors != nil { Text("This drive has no recovery key.").font(.caption).foregroundStyle(.orange) }
                else {
                    HStack {
                        Text("Several keys? The drive's key ID tells you which one.").font(.caption).foregroundStyle(.secondary)
                        Button(readingIDs ? "Reading…" : "Show Key ID…") { readIDs() }.controlSize(.small).disabled(readingIDs)
                    }
                }
            }
        case .keyfile:
            HStack {
                Image(systemName: "doc.badge.gearshape").foregroundStyle(.secondary)
                Text(fileName ?? L("The .BEK file Windows saved on a USB stick (it is hidden there).")).font(.callout).foregroundStyle(fileName == nil ? .secondary : .primary)
                Spacer()
                Button("Choose…") { pickKeyFile() }
            }
        case .clear:
            Text("Works only if BitLocker protection is suspended in Windows. Such a drive can be opened by anyone, so resume protection when you can.").font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }

    func pickRecoveryFile() {
        let p = NSOpenPanel(); p.message = L("Choose the recovery key file saved by Windows (.txt or .pdf)"); p.allowedContentTypes = [.plainText, .pdf]
        guard p.runModal() == .OK, let u = p.url else { return }
        guard let r = RecoveryKey.read(u) else { hint = L("No recovery key was found in that file."); return }
        secret = r.key; hint = nil
        if let id = r.id, !recoveryIDs.isEmpty, !recoveryIDs.contains(id) { hint = L("That key is for another drive: its ID is \(id).") }
    }
    func pickKeyFile() {
        let p = NSOpenPanel(); p.message = L("Choose the startup key file (.BEK)"); p.showsHiddenFiles = true
        guard p.runModal() == .OK, let u = p.url else { return }
        guard let n = try? u.resourceValues(forKeys: [.fileSizeKey]).fileSize, (64...4096).contains(n), let d = try? Data(contentsOf: u) else { message = L("That isn't a BitLocker startup key file (.BEK)."); return }
        secret = d.map { String(format: "%02x", $0) }.joined(); fileName = u.lastPathComponent; message = nil
    }
    func readIDs() {
        readingIDs = true; let d = drive
        Task {
            let r = await Task.detached { run(Backend.ctl, ["read-header", d.device]) }.value
            if r.code == 0 { let p = DriveInfo.protectors(r.out); Protector.remember(d.key, p); protectors = p }
            else if r.code != 10 { hint = fromHelper(r.err) }
            readingIDs = false
        }
    }

    func go() {
        guard valid, !working else { return }
        working = true; message = nil
        let s = kind == .recovery ? formatted : secret
        Task {
            do {
                try await model.unlock(drive, secret: s, kind: kind, write: write)
                if remember { await model.remember(drive, secret: s, kind: kind, write: write, auto: autoOn) }
                else if model.saved[drive.key] != nil { model.forget(drive.key) }
                dismiss()
            }
            catch is CancellationError { }
            catch {
                message = (error as? Failure)?.message ?? error.localizedDescription
                protectors = Protector.known(drive.key) ?? protectors
                if kind != .clear, protectors?.contains(where: { $0.type == 0 }) == true { message! += " " + L("Its protection is suspended, so “No key” will open it.") }
            }
            working = false; focus = true
        }
    }

    func useSaved(_ p: Saved.Prefs) {
        working = true; message = nil; kind = p.how
        Task {
            await model.unlockSaved(drive, p)
            working = false
            if model.drives.first(where: { $0.id == drive.id })?.unlocked != nil { dismiss() }
            else { message = L("That didn't unlock the drive. Enter its key below."); focus = true }
        }
    }
}

/// Shown while an unlock waits: the volume was unplugged or switched off last time without being closed.
struct UncleanQuestion: View {
    let id: String
    @EnvironmentObject var model: Model
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label("This drive wasn't closed properly last time", systemImage: "exclamationmark.triangle.fill").font(.headline).foregroundStyle(.orange)
            Text("Writing to it now could make any damage worse. The safest way is to open it read-only, copy what you need, and run an error check in Windows. If you write anyway, macOS repairs what it can first.")
                .font(.callout).fixedSize(horizontal: false, vertical: true)
            HStack {
                Spacer()
                Button("Write Anyway") { model.answer(id, write: true) }
                Button("Open Read-Only") { model.answer(id, write: false) }.buttonStyle(.borderedProminent)
            }
        }
    }
}
