// BitLocker Mounter. Copyright (C) 2026 avalon-biskup
// SPDX-License-Identifier: GPL-2.0-or-later
import AppIntents
import Foundation

// MARK: - Shortcuts: unlock (with the key saved in the keychain), copy and verify, eject

struct DriveEntity: AppEntity {
    static let typeDisplayRepresentation: TypeDisplayRepresentation = "BitLocker Drive"
    static let defaultQuery = DriveQuery()
    let id: String // the drive's lasting key, so a shortcut still finds it after it was unplugged
    let name: String
    var displayRepresentation: DisplayRepresentation { .init(title: "\(name)") }
}
struct DriveQuery: EntityQuery {
    @MainActor private func all() -> [DriveEntity] {
        let m = Model.shared
        var r = m.drives.filter { !$0.key.isEmpty }.map { DriveEntity(id: $0.key, name: $0.unlocked?.volume ?? m.saved[$0.key]?.name ?? $0.name) }
        for (k, p) in m.saved where !r.contains(where: { $0.id == k }) { r.append(.init(id: k, name: p.name)) } // not connected now
        return r
    }
    @MainActor func entities(for ids: [String]) async throws -> [DriveEntity] { await Model.shared.ready(); return all().filter { ids.contains($0.id) } }
    @MainActor func suggestedEntities() async throws -> [DriveEntity] { await Model.shared.ready(); return all() }
}
struct IntentProblem: Error, CustomLocalizedStringResourceConvertible {
    let text: String
    var localizedStringResource: LocalizedStringResource { "\(text)" }
}
@MainActor private func connected(_ e: DriveEntity) async throws -> Drive {
    await Model.shared.ready()
    guard let d = Model.shared.drives.first(where: { $0.key == e.id }) else { throw IntentProblem(text: L("“\(e.name)” isn't connected.")) }
    return d
}

struct UnlockDriveIntent: AppIntent {
    static let title: LocalizedStringResource = "Unlock Drive"
    static let description = IntentDescription("Unlocks a BitLocker drive with the key saved in your keychain. For a real drive, macOS asks for an administrator password.")
    @Parameter(title: "Drive") var drive: DriveEntity
    static var parameterSummary: some ParameterSummary { Summary("Unlock \(\.$drive)") }
    @MainActor func perform() async throws -> some IntentResult & ReturnsValue<IntentFile?> {
        let d = try await connected(drive), m = Model.shared
        if d.unlocked == nil {
            guard let p = m.saved[d.key] else { throw IntentProblem(text: L("No key is saved for “\(drive.name)”. Unlock it once in BitLocker Mounter with “Remember in Keychain”.")) }
            await m.unlockSaved(d, p, auto: true)
        }
        guard let u = m.drives.first(where: { $0.key == drive.id })?.unlocked else { throw IntentProblem(text: L("“\(drive.name)” could not be unlocked.")) }
        return .result(value: IntentFile(fileURL: URL(fileURLWithPath: u.path, isDirectory: true)))
    }
}
struct EjectDriveIntent: AppIntent {
    static let title: LocalizedStringResource = "Eject Drive"
    static let description = IntentDescription("Saves everything, locks the drive and disconnects it, or only locks it.")
    @Parameter(title: "Drive") var drive: DriveEntity
    @Parameter(title: "Keep connected", default: false) var keep: Bool
    static var parameterSummary: some ParameterSummary { Summary("Eject \(\.$drive)") { \.$keep } }
    @MainActor func perform() async throws -> some IntentResult {
        let d = try await connected(drive), m = Model.shared
        guard d.unlocked != nil else { return .result() }
        guard await m.eject(d, keepConnected: keep) else { let e = m.error; m.error = nil; throw IntentProblem(text: e ?? L("“\(drive.name)” could not be ejected.")) }
        return .result()
    }
}
struct EjectAllIntent: AppIntent {
    static let title: LocalizedStringResource = "Eject All Drives"
    static let description = IntentDescription("Saves, locks and disconnects every unlocked BitLocker drive.")
    @MainActor func perform() async throws -> some IntentResult {
        await Model.shared.ready()
        guard await Model.shared.ejectAll() else { let e = Model.shared.error; Model.shared.error = nil; throw IntentProblem(text: e ?? L("Not every drive could be ejected.")) }
        return .result()
    }
}
struct CopyVerifyIntent: AppIntent {
    static let title: LocalizedStringResource = "Copy and Verify"
    static let description = IntentDescription("Copies files or folders, reads them back from the drive and compares them with the originals. Fails if anything differs. Different files that are already there are kept.")
    @Parameter(title: "Files") var files: [IntentFile]
    @Parameter(title: "Destination folder", supportedContentTypes: [.folder]) var folder: IntentFile
    static var parameterSummary: some ParameterSummary { Summary("Copy \(\.$files) to \(\.$folder) and verify") }
    @MainActor func perform() async throws -> some IntentResult & ReturnsValue<String> {
        let c = Copier.shared, from = files.compactMap(\.fileURL)
        guard !c.running else { throw IntentProblem(text: L("Another copy is still running.")) }
        guard let to = folder.fileURL, from.count == files.count, !from.isEmpty else { throw IntentProblem(text: L("Copy & Verify needs files and a folder on a disk.")) }
        c.sources = from.map(\.standardizedFileURL); c.destination = to; c.replace = false; c.start(); await c.wait()
        guard let r = c.result, r.good else { throw IntentProblem(text: c.result?.failures.first.map { "\($0.path): \($0.why)" } ?? L("The copy did not finish.")) }
        return .result(value: L("\(r.verified) files copied to “\(to.lastPathComponent)” and verified."))
    }
}
struct MounterShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: EjectAllIntent(), phrases: ["Eject all drives with \(.applicationName)"], shortTitle: "Eject All Drives", systemImageName: "eject.fill")
    }
}
