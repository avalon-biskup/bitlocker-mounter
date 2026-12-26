// BitLocker Mounter. Copyright (C) 2026 avalon-biskup
// SPDX-License-Identifier: GPL-2.0-or-later
import SwiftUI

// MARK: - Shown the first time the app is opened, and from the Help menu

/// macOS itself only reads NTFS. Drivers that also write install a file system bundle here.
enum NTFSDriver {
    static var name: String? {
        let found = ((try? FileManager.default.contentsOfDirectory(atPath: "/Library/Filesystems")) ?? []).filter { $0.hasSuffix(".fs") && $0.localizedCaseInsensitiveContains("ntfs") }.sorted()
        guard let f = found.first else { return nil }
        return f.hasPrefix("ufsd") ? "Paragon NTFS" : f.localizedCaseInsensitiveContains("tuxera") ? "Tuxera NTFS" : (f as NSString).deletingPathExtension
    }
}

struct WelcomeView: View {
    var driver = NTFSDriver.name
    @Environment(\.dismiss) private var dismiss
    var body: some View {
        VStack(spacing: 26) {
            VStack(spacing: 12) {
                Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 84, height: 84).accessibilityHidden(true)
                Text("Welcome to BitLocker Mounter").font(.title.weight(.semibold)).multilineTextAlignment(.center)
            }
            VStack(alignment: .leading, spacing: 20) {
                row("lock.open", "Open BitLocker drives on your Mac") { Text("Unlock a drive with its password, recovery key or key file, then use it in Finder.") }
                row("pencil.slash", "NTFS is read-only without a driver") {
                    Text("Most BitLocker drives use NTFS. macOS can read it, but not write to it. To add or change files, install an NTFS driver, such as Paragon NTFS or Tuxera NTFS. exFAT and FAT drives can be written without one.")
                    Label {
                        if let driver { Text("\(driver) is installed on this Mac, so you can write to NTFS drives too.") } else { Text("No NTFS driver was found on this Mac.") }
                    } icon: { Image(systemName: driver == nil ? "info.circle.fill" : "checkmark.circle.fill").foregroundStyle(driver == nil ? .orange : .green) }
                        .foregroundStyle(.primary).padding(.top, 4)
                }
                row("eject", "Eject before unplugging") { Text("Your changes are saved and the drive is locked again first.") }
            }
            Button { dismiss() } label: { Text("Continue").frame(minWidth: 140) }.buttonStyle(.borderedProminent).controlSize(.large).keyboardShortcut(.defaultAction)
        }.padding(32).frame(width: 500).fixedSize(horizontal: false, vertical: true)
    }
    private func row<V: View>(_ icon: String, _ title: LocalizedStringKey, @ViewBuilder _ text: () -> V) -> some View {
        HStack(alignment: .top, spacing: 16) {
            Image(systemName: icon).font(.title2).foregroundStyle(.tint).frame(width: 30).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) { Text(title).font(.headline); text().font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
        }
    }
}

struct WelcomeButton: View {
    @Environment(\.openWindow) private var openWindow
    var body: some View { Button("Welcome to BitLocker Mounter") { openWindow(id: "main"); Model.shared.welcome = true } }
}
