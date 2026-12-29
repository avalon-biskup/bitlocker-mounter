// BitLocker Mounter. Copyright (C) 2026 avalon-biskup
// SPDX-License-Identifier: GPL-2.0-or-later
import SwiftUI

// MARK: - Main window, laid out like Disk Utility: drives in the sidebar, the chosen one with its capacity and details beside it

struct ContentView: View {
    @EnvironmentObject var model: Model
    @State private var sheet: Drive?
    var body: some View {
        HomeView(sheet: $sheet)
            .sheet(item: $sheet) { UnlockSheet(drive: $0) }
            .alert("BitLocker Mounter", isPresented: Binding(get: { model.error != nil }, set: { if !$0 { model.error = nil } })) { Button("OK") {} } message: { Text(model.error ?? "") }
            .onAppear { model.start(); if !UserDefaults.standard.bool(forKey: "welcomed") { model.welcome = true } }
    }
}

struct HomeView: View {
    @EnvironmentObject var model: Model
    @Environment(\.openWindow) private var openWindow
    @Binding var sheet: Drive?
    @State private var chosen: String?
    private var drive: Drive? { model.drives.first { $0.id == chosen } ?? model.drives.first }
    var body: some View {
        NavigationSplitView {
            Sidebar(chosen: Binding(get: { drive?.id }, set: { if let id = $0 { chosen = id } })).navigationSplitViewColumnWidth(min: 200, ideal: 230, max: 320)
        } detail: {
            Group {
                if let d = drive { Detail(drive: d, sheet: $sheet) { chosen = $0 }.id(d.id) }
                else { NoDrives().overlay(alignment: .top) { Notes(sheet: $sheet) { chosen = $0 }.padding(20) } }
            }
            .navigationTitle(drive.map { $0.unlocked?.volume ?? $0.name } ?? "BitLocker Mounter")
            .toolbar { toolbar }
        }
        .frame(minWidth: 760, minHeight: 460)
        .sheet(isPresented: $model.welcome, onDismiss: { UserDefaults.standard.set(true, forKey: "welcomed") }) { WelcomeView() }
    }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItemGroup {
            Button { if let d = drive { openWindow(id: "info", value: d.id) } } label: { Label("Drive Info", systemImage: "info.circle") }.help("Drive Info").disabled(drive == nil)
            Button { if let d = drive { openWindow(id: "health", value: d.id) } } label: { Label("Speed & Health", systemImage: "gauge.with.dots.needle.67percent") }.help("Speed & Health").disabled(drive == nil)
            Button { if let u = drive?.unlocked, !u.readOnly { model.copier.suggest(destination: u) }; openWindow(id: "copy") } label: { Label("Copy & Verify", systemImage: "checkmark.shield") }.help("Copy files, then read them back from the drive to prove they are identical")
            Button { openWindow(id: "log") } label: { Label("Activity", systemImage: "list.bullet.rectangle") }.help("See what the app has done")
        }
    }
}

struct Sidebar: View {
    @EnvironmentObject var model: Model
    @Environment(\.openWindow) private var openWindow
    @Binding var chosen: String?
    var body: some View {
        List(selection: $chosen) {
            Section("Drives") {
                ForEach(model.drives) { d in
                    DriveItem(drive: d).tag(d.id)
                        .contextMenu {
                            Button("Drive Info…") { openWindow(id: "info", value: d.id) }
                            if d.isImage && d.unlocked == nil { Button("Remove from List") { model.removeImage(d) } }
                        }
                }
            }
        }
        .listStyle(.sidebar)
        .safeAreaInset(edge: .bottom, spacing: 0) {
            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    if model.scanning { ProgressView().controlSize(.mini); Text("Looking for drives…") }
                    else if model.awake { Image(systemName: "cup.and.saucer.fill"); Text("Keeping your Mac awake while files are moving") }
                    else { Text(summary) }
                }.font(.caption).foregroundStyle(.secondary).lineLimit(3).fixedSize(horizontal: false, vertical: true) // the limit matters: the split view also measures this at almost no width, and a tall column of text would push the whole window's content out of view
                HStack(spacing: 14) {
                    Button { model.addImage() } label: { Image(systemName: "plus") }.help("Open a raw image of a BitLocker volume").accessibilityLabel("Open Image")
                    Button { model.refresh() } label: { Image(systemName: "arrow.clockwise") }.help("Look for drives again").accessibilityLabel("Refresh").disabled(model.scanning)
                }.buttonStyle(.borderless)
            }.padding(.horizontal, 16).padding(.vertical, 12).frame(maxWidth: .infinity, alignment: .leading)
        }
    }
    private var summary: String {
        let n = model.drives.filter { $0.unlocked != nil }.count
        return n == 0 ? L("No drives unlocked") : n == 1 ? L("1 drive unlocked") : L("\(n) drives unlocked")
    }
}

/// The system's own picture of an external drive, or of a disk image.
struct DriveIcon: View {
    let drive: Drive?, size: CGFloat
    private static let external = NSImage(contentsOfFile: "/System/Library/Extensions/IOStorageFamily.kext/Contents/Resources/External.icns") ?? NSImage(systemSymbolName: "externaldrive", accessibilityDescription: nil)!
    private static let image = NSWorkspace.shared.icon(for: .diskImage)
    var body: some View { Image(nsImage: drive?.isImage == true ? Self.image : Self.external).resizable().scaledToFit().frame(width: size, height: size).accessibilityHidden(true) }
}

struct DriveItem: View {
    let drive: Drive
    @EnvironmentObject var model: Model
    var body: some View {
        let open = drive.unlocked != nil
        HStack(spacing: 7) {
            DriveIcon(drive: drive, size: 20)
            Text(drive.unlocked?.volume ?? drive.name).lineLimit(1).truncationMode(.middle)
            Spacer(minLength: 4)
            if let p = model.saved[drive.key] {
                Image(systemName: p.auto ? "key.fill" : "key").font(.caption).foregroundStyle(.secondary)
                    .help(p.auto ? "Its key is saved in the keychain. Unlocks automatically when connected." : "Its key is saved in the keychain.")
                    .accessibilityLabel(p.auto ? "Unlocks automatically" : "Key saved")
            }
            if model.jobs[drive.id] != nil { ProgressView().controlSize(.mini) }
            else { Image(systemName: open ? "lock.open.fill" : "lock.fill").font(.caption).foregroundStyle(open ? .green : .red).accessibilityLabel(open ? "Unlocked" : "Locked") }
        }
    }
}

struct Detail: View {
    let drive: Drive
    @EnvironmentObject var model: Model
    @Environment(\.openWindow) private var openWindow
    @Binding var sheet: Drive?
    let choose: (String) -> Void
    @State private var over = false
    private var job: Job? { model.jobs[drive.id] }
    private var live: Live? { drive.unlocked == nil ? nil : model.live[drive.device] }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                if !model.notes.isEmpty { Notes(sheet: $sheet, choose: choose) } // in the scrolling part: long texts must not raise the window's minimum height
                header
                if let job, job.asking, sheet == nil { GroupBox { UncleanQuestion(id: drive.id).padding(10) } }
                else if let job { JobView(job: job, live: live) }
                CapacityBar(live: live)
                table
                if model.needsBackup(drive) { backup }
            }.padding(24).frame(maxWidth: 820).frame(maxWidth: .infinity)
        }
        .scrollBounceBehavior(.basedOnSize)
        .overlay { if over { RoundedRectangle(cornerRadius: 10).strokeBorder(Color.accentColor, lineWidth: 3).padding(6) } }
        .dropDestination(for: URL.self) { urls, _ in // drop files on an unlocked drive to copy them there, verified
            guard let u = drive.unlocked, !u.readOnly, urls.allSatisfy(\.isFileURL), !model.copier.running else { return false }
            model.copier.suggest(destination: u, sources: urls); openWindow(id: "copy"); return true
        } isTargeted: { over = $0 && drive.unlocked?.readOnly == false }
    }

    private var header: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 16) { title.fixedSize(); Spacer(minLength: 12); buttons.fixedSize() }
            VStack(alignment: .leading, spacing: 14) { title; buttons } // long names or words
        }
    }
    private var title: some View {
        HStack(spacing: 16) {
            DriveIcon(drive: drive, size: 72)
            VStack(alignment: .leading, spacing: 3) {
                Text(drive.unlocked?.volume ?? drive.name).font(.title.weight(.semibold)).lineLimit(1).truncationMode(.middle)
                HStack(spacing: 5) {
                    Image(systemName: drive.unlocked == nil ? "lock.fill" : "lock.open.fill").foregroundStyle(drive.unlocked == nil ? .red : .green).accessibilityHidden(true)
                    Text(drive.detail + " · " + (drive.unlocked == nil ? L("Locked") : L("Unlocked"))).foregroundStyle(.secondary)
                }
                if let k = drive.link { LinkLabel(link: k) }
            }
        }
    }
    private var buttons: some View {
        HStack(spacing: 8) {
            Group {
                if let u = drive.unlocked {
                    Button("Eject") { Task { await model.eject(drive) } }.help("Save everything, lock the drive and disconnect it")
                    Button("Show in Finder") { NSWorkspace.shared.open(URL(fileURLWithPath: u.path)) }.buttonStyle(.borderedProminent)
                } else if let p = model.saved[drive.key] {
                    Button("Unlock") { Task { await model.unlockSaved(drive, p) } }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction).help("Unlock with Saved Key")
                } else {
                    Button("Unlock…") { sheet = drive }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
                }
            }.controlSize(.large).disabled(job != nil)
            Menu {
                Button("Drive Info…") { openWindow(id: "info", value: drive.id) }
                Button("Speed & Health…") { openWindow(id: "health", value: drive.id) }
                if let u = drive.unlocked {
                    Button("Copy & Verify…") { model.copier.suggest(destination: u); openWindow(id: "copy") }
                    if job == nil {
                        Divider()
                        Button("Lock Without Ejecting") { Task { await model.eject(drive, keepConnected: true) } }
                        if !u.readOnly { Button("Save Everything Now") { model.saveNow(drive) } }
                        Divider()
                        Button("Back Up Unlock Header…") { model.backUpHeader(drive) }
                    }
                } else if job == nil {
                    if model.saved[drive.key] != nil { Divider(); Button("Unlock…") { sheet = drive } }
                    if drive.isImage { Button("Remove from List") { model.removeImage(drive) } }
                }
                SavedMenu(drive: drive, canUnlock: false)
            } label: { Image(systemName: "ellipsis.circle").font(.title3) }.menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize().accessibilityLabel("More actions")
        }
    }

    private var table: some View {
        let l = live, u = drive.unlocked
        func rate(_ v: Double?) -> String { v.map { $0 < 1000 ? "–" : L("\(bytes($0))/s") } ?? "–" }
        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top, spacing: 28) {
                VStack(spacing: 0) {
                    line("Capacity", l.flatMap { $0.total > 0 ? bytes(Double($0.total)) : nil } ?? (drive.isImage ? "–" : drive.detail.components(separatedBy: " · ").first ?? "–"))
                    line("Access", u.map { $0.readOnly ? L("Read only") : L("Read and write") } ?? L("Locked"))
                    line("Mounted at", u?.path ?? "–", last: true)
                }
                VStack(spacing: 0) {
                    line("Reading", rate(l?.readRate)); line("Writing", rate(l?.writeRate))
                    line("Location", drive.device, last: true)
                }
            }
            if let l, let u, job == nil, l.readErrors + l.writeErrors > 0 || max(l.readRate, l.writeRate) <= 50_000 { StatusLine(live: l, readOnly: u.readOnly).padding(.top, 4) }
        }
    }
    private func line(_ name: LocalizedStringKey, _ value: String, last: Bool = false) -> some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) { Text(name).foregroundStyle(.secondary).lineLimit(1).fixedSize(); Spacer(minLength: 0); Text(value).monospacedDigit().lineLimit(1).truncationMode(.middle).textSelection(.enabled).help(value) }.padding(.vertical, 7)
            if !last { Divider() }
        }.accessibilityElement(children: .combine)
    }

    private var backup: some View {
        GroupBox {
            HStack {
                Image(systemName: "lifepreserver").foregroundStyle(.secondary)
                Text("Back up this drive's unlock header, in case it ever gets damaged.").fixedSize(horizontal: false, vertical: true)
                Spacer()
                Button("Not Now") { model.dismissBackup(drive) }.buttonStyle(.borderless); Button("Back Up…") { model.backUpHeader(drive) }
            }.font(.callout).padding(6)
        }
    }
}

/// How full the drive is, with what the colors mean underneath.
struct CapacityBar: View {
    let live: Live?
    var body: some View {
        let l = live.flatMap { $0.total > 0 ? $0 : nil }, used = l.map { Double($0.total - $0.free) / Double($0.total) } ?? 0
        let color: Color = l.map { Double($0.free) < Double($0.total) * 0.05 } ?? false ? .orange : .accentColor
        VStack(alignment: .leading, spacing: 10) {
            GeometryReader { g in
                ZStack(alignment: .leading) {
                    Rectangle().fill(.quaternary)
                    if l != nil { Rectangle().fill(color.gradient).frame(width: max(3, g.size.width * used)) }
                }
            }.frame(height: 26).clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous)).overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).strokeBorder(.separator))
            if let l {
                HStack(alignment: .top, spacing: 28) { part(AnyShapeStyle(color), "Used", Double(l.total - l.free)); part(AnyShapeStyle(.quaternary), "Free", Double(l.free)) }
            }
        }.accessibilityElement(children: .combine)
    }
    private func part(_ s: AnyShapeStyle, _ name: LocalizedStringKey, _ n: Double) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 7) {
            RoundedRectangle(cornerRadius: 3).fill(s).overlay(RoundedRectangle(cornerRadius: 3).strokeBorder(.separator)).frame(width: 11, height: 11)
            VStack(alignment: .leading, spacing: 1) { Text(name); Text(bytes(n)).monospacedDigit().foregroundStyle(.secondary) }
        }.font(.callout)
    }
}

struct NoDrives: View {
    @EnvironmentObject var model: Model
    var body: some View {
        if model.scanned {
            ContentUnavailableView {
                Label { Text("No locked drives found") } icon: { DriveIcon(drive: nil, size: 80) }
            } description: { Text("Plug in a BitLocker drive and it will appear here. If macOS says the disk isn't readable, choose Ignore, not Initialize.") }
            actions: { Button("Look for drives again") { model.refresh() }; Button("Open Image…") { model.addImage() }.buttonStyle(.link) }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            VStack(spacing: 12) { ProgressView(); Text("Looking for drives…").foregroundStyle(.secondary) }.frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }
}

/// Messages that stay until they are dismissed.
struct Notes: View {
    @EnvironmentObject var model: Model
    @Binding var sheet: Drive?
    let choose: (String) -> Void
    var body: some View {
        VStack(spacing: 8) { ForEach(model.notes) { n in
            HStack(alignment: .firstTextBaseline) {
                NoteView(note: n); Spacer()
                if let id = n.reopen, let d = model.drives.first(where: { $0.id == id }), d.unlocked == nil, model.jobs[id] == nil {
                    Button("Unlock…") { model.notes.removeAll { $0.id == n.id }; choose(id); if let p = model.saved[d.key] { Task { await model.unlockSaved(d, p) } } else { sheet = d } }.controlSize(.small)
                }
                Button { model.notes.removeAll { $0.id == n.id } } label: { Image(systemName: "xmark") }.buttonStyle(.borderless).accessibilityLabel("Dismiss")
            }
            .padding(.horizontal, 12).padding(.vertical, 9).background(NoteView(note: n).style.1.opacity(0.12), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        } }
    }
}
