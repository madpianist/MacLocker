// MacLocker - main window.
// SPDX-License-Identifier: GPL-2.0-or-later

import SwiftUI

struct MainWindow: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        NavigationSplitView {
            List(selection: $model.selection) {
                Section("BitLocker Drives") {
                    ForEach(model.volumes) { volume in
                        VolumeRow(volume: volume)
                            .tag(volume.id)
                    }
                }
            }
            .overlay {
                if model.volumes.isEmpty {
                    Text(model.scanning ? "Looking for drives…" : "No BitLocker drives")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            }
            .safeAreaInset(edge: .bottom) {
                if !model.blockedByPrivacy.isEmpty {
                    PrivacyNotice().padding(10)
                }
            }
            .navigationSplitViewColumnWidth(min: 200, ideal: 230)
        } detail: {
            if !model.isReady {
                SetupView()
            } else if let volume = model.volumes.first(where: { $0.id == model.selection }) {
                VolumeDetail(volume: volume)
                    .id(volume.id)
            } else {
                EmptyStateView()
            }
        }
        .onAppear { model.refreshEnvironment() }
    }
}

struct VolumeRow: View {
    let volume: Volume

    var body: some View {
        HStack(spacing: 10) {
            DriveIcon(volume: volume, size: 28)
            VStack(alignment: .leading, spacing: 2) {
                Text(volume.title)
                    .lineLimit(1)
                Text(volume.statusLine)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
        }
        .padding(.vertical, 3)
    }
}

struct DriveIcon: View {
    let volume: Volume
    let size: CGFloat

    var body: some View {
        Image(systemName: volume.disk.isInternal ? "internaldrive.fill" : "externaldrive.fill")
            .font(.system(size: size * 0.78))
            .foregroundStyle(.secondary)
            .frame(width: size, height: size)
            .overlay(alignment: .bottomTrailing) {
                Image(systemName: volume.mount == nil ? "lock.fill" : "lock.open.fill")
                    .font(.system(size: size * 0.38, weight: .semibold))
                    .foregroundStyle(.white)
                    .padding(size * 0.08)
                    .background(Circle().fill(volume.accent))
                    .offset(x: size * 0.12, y: size * 0.08)
            }
    }
}

extension Volume {
    var accent: Color {
        guard let mount else { return .secondary }
        return mount.readWrite ? .green : .blue
    }

    var statusLine: String {
        switch phase {
        case .locked:
            return "Locked · \(ByteCountFormatter.string(fromByteCount: disk.size, countStyle: .file))"
        case .working(let what):
            return what
        case .mounted(let m):
            return m.readWrite ? "Open · Read & write" : "Open · Read only"
        }
    }
}

/// macOS blocks raw access to external disks until MacLocker has Full Disk Access.
struct PrivacyNotice: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Label("Full Disk Access needed", systemImage: "hand.raised.fill")
                .font(.callout.weight(.semibold))
            Text("macOS won’t let MacLocker read \(model.blockedByPrivacy.count == 1 ? "a connected drive" : "\(model.blockedByPrivacy.count) connected drives"). Turn on MacLocker in Full Disk Access.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Button("Open Privacy Settings") { model.openFullDiskAccessSettings() }
                .controlSize(.small)
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
    }
}

struct EmptyStateView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        ContentUnavailableView {
            Label("Connect a BitLocker drive", systemImage: "externaldrive.badge.plus")
        } description: {
            Text("Drives encrypted with Windows BitLocker appear here when you plug them in.")
        } actions: {
            if model.scanning { ProgressView().controlSize(.small) }
        }
    }
}
