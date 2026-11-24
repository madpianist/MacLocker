// MacLocker - menu bar panel.
// SPDX-License-Identifier: GPL-2.0-or-later

import SwiftUI

struct MenuBarContent: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text("BitLocker Drives")
                .font(.headline)
                .padding(.horizontal, 14)
                .padding(.top, 12)
                .padding(.bottom, 6)

            if !MacFUSE.isSupportedVersionInstalled {
                MenuMessage(text: "macFUSE is needed", action: "Set Up…") { show() }
            } else if model.helperStatus == .needsApproval {
                MenuMessage(text: "Allow MacLocker in Login Items", action: "Open…") {
                    HelperClient.shared.openSystemSettings()
                }
            } else if model.helperStatus != .ready {
                MenuMessage(text: "The helper needs your OK", action: "Allow…") { model.registerHelper() }
            } else if !model.blockedByPrivacy.isEmpty && model.volumes.isEmpty {
                MenuMessage(text: "Needs Full Disk Access", action: "Open…") { model.openFullDiskAccessSettings() }
            } else if model.volumes.isEmpty {
                MenuMessage(text: model.scanning ? "Looking for drives…" : "Connect a BitLocker drive to open it.")
            } else {
                ForEach(model.volumes) { volume in
                    MenuVolumeRow(volume: volume) { show(volume) }
                }
            }

            Divider().padding(.vertical, 6)

            MenuButton(title: "Open MacLocker…") { show() }
            MenuButton(title: "Settings…") {
                NSApp.activate()
                NSApp.sendAction(Selector(("showSettingsWindow:")), to: nil, from: nil)
            }
            MenuButton(title: "Quit MacLocker") { NSApp.terminate(nil) }
                .help("Open drives stay available after MacLocker quits.")
                .padding(.bottom, 6)
        }
        .frame(width: 300)
    }

    private func show(_ volume: Volume? = nil) {
        if let volume { model.selection = volume.id }
        WindowPolicy.windowDidShow()
        openWindow(id: "main")
        WindowPolicy.bringMainWindowForward()
    }
}

private struct MenuVolumeRow: View {
    @Environment(AppModel.self) private var model
    let volume: Volume
    let open: () -> Void

    var body: some View {
        HStack(spacing: 10) {
            DriveIcon(volume: volume, size: 24)
            VStack(alignment: .leading, spacing: 1) {
                Text(volume.title).lineLimit(1)
                Text(volume.statusLine).font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer(minLength: 8)
            switch volume.phase {
            case .locked:
                Button("Unlock") {
                    if volume.hasSavedCredential, let saved = CredentialStore.load(for: volume.disk.rememberKey) {
                        model.unlock(volume, credential: saved, remember: false)
                    } else if !volume.needsCredential {
                        model.unlock(volume, credential: nil, remember: false)
                    } else {
                        open()
                    }
                }
            case .working:
                ProgressView().controlSize(.small)
            case .mounted:
                Button {
                    model.openInFinder(volume)
                } label: {
                    Image(systemName: "folder")
                }
                .help("Show in Finder")
                Button {
                    model.eject(volume, ejectDrive: volume.disk.isEjectable)
                } label: {
                    Image(systemName: "eject.fill")
                }
                .help(volume.disk.isEjectable ? "Eject" : "Lock")
            }
        }
        .buttonStyle(.borderless)
        .padding(.horizontal, 14)
        .padding(.vertical, 5)
        .contentShape(Rectangle())
        .onTapGesture(count: 2, perform: open)
    }
}

private struct MenuMessage: View {
    let text: String
    var action: String? = nil
    var perform: () -> Void = {}

    var body: some View {
        HStack {
            Text(text).font(.callout).foregroundStyle(.secondary)
            Spacer()
            if let action { Button(action, action: perform) }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 6)
    }
}

private struct MenuButton: View {
    let title: String
    let action: () -> Void
    @State private var hovering = false

    var body: some View {
        Button(action: action) {
            Text(title)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(hovering ? Color.accentColor.opacity(0.85) : .clear,
                            in: RoundedRectangle(cornerRadius: 5))
                .foregroundStyle(hovering ? Color.white : Color.primary)
        }
        .buttonStyle(.plain)
        .padding(.horizontal, 6)
        .onHover { hovering = $0 }
    }
}
