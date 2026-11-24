// MacLocker - one drive: unlock form or mounted details.
// SPDX-License-Identifier: GPL-2.0-or-later

import SwiftUI

struct VolumeDetail: View {
    @Environment(AppModel.self) private var model
    let volume: Volume

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                header
                if let error = volume.error {
                    Banner(text: error, style: .error)
                }
                if let notice = volume.notice {
                    Banner(text: notice, style: .ok)
                }
                switch volume.phase {
                case .locked:
                    UnlockForm(volume: volume)
                case .working(let what):
                    HStack(spacing: 10) {
                        ProgressView().controlSize(.small)
                        Text(what).foregroundStyle(.secondary)
                    }
                    .padding(.top, 4)
                case .mounted(let mount):
                    MountedView(volume: volume, mount: mount)
                }
            }
            .padding(24)
            .frame(maxWidth: 560, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .navigationTitle(volume.title)
    }

    private var subtitle: String {
        var parts: [String] = []
        if volume.title != volume.disk.displayName { parts.append(volume.disk.displayName) }
        parts.append(ByteCountFormatter.string(fromByteCount: volume.disk.size, countStyle: .file))
        parts.append("BitLocker \(volume.info.encryption)")
        return parts.joined(separator: " · ")
    }

    private var header: some View {
        HStack(alignment: .center, spacing: 14) {
            DriveIcon(volume: volume, size: 48)
            VStack(alignment: .leading, spacing: 3) {
                Text(volume.title)
                    .font(.title2.weight(.semibold))
                Text(subtitle)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }
        }
    }
}

// MARK: - Unlock

struct UnlockForm: View {
    @Environment(AppModel.self) private var model
    let volume: Volume

    @State private var kind: Credential.Kind = .password
    @State private var secret = ""
    @State private var remember = false
    @FocusState private var focused: Bool

    private var canSubmit: Bool {
        switch kind {
        case .password: !secret.isEmpty
        case .recovery: Credential.isCompleteRecoveryKey(secret)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if !volume.needsCredential {
                Text("BitLocker is suspended on this drive, so it opens without a password.")
                    .foregroundStyle(.secondary)
                Button("Open Drive") { model.unlock(volume, credential: nil, remember: false) }
                    .keyboardShortcut(.defaultAction)
            } else {
                if volume.info.protectors.password && volume.info.protectors.recoveryPassword {
                    Picker("Unlock with", selection: $kind) {
                        ForEach(Credential.Kind.allCases) { Text($0.label).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .fixedSize()
                    .onChange(of: kind) { secret = "" }
                }

                Group {
                    switch kind {
                    case .password:
                        SecureField("Password", text: $secret)
                    case .recovery:
                        TextField("000000-000000-000000-000000-000000-000000-000000-000000", text: $secret)
                            .font(.body.monospacedDigit())
                            .onChange(of: secret) { _, new in
                                let formatted = Credential.formatRecoveryKey(new)
                                if formatted != new { secret = formatted }
                            }
                    }
                }
                .textFieldStyle(.roundedBorder)
                .frame(maxWidth: kind == .recovery ? 460 : 320)
                .focused($focused)
                .onSubmit(submit)

                if kind == .recovery {
                    Text("The 48-digit key Windows showed when BitLocker was turned on. Your Microsoft account may have a copy at aka.ms/myrecoverykey.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Toggle("Remember in my Keychain", isOn: $remember)

                HStack {
                    Button("Unlock", action: submit)
                        .keyboardShortcut(.defaultAction)
                        .disabled(!canSubmit)
                    if volume.hasSavedCredential {
                        Button("Use Saved Key") {
                            if let saved = CredentialStore.load(for: volume.disk.rememberKey) {
                                model.unlock(volume, credential: saved, remember: false)
                            }
                        }
                    }
                }
            }

            Text("Drives always open read-only first. MacLocker turns on writing only after checking that Windows closed the drive cleanly.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .padding(.top, 6)
        }
        .onAppear {
            if !volume.info.protectors.password && volume.info.protectors.recoveryPassword {
                kind = .recovery
            }
            focused = true
        }
    }

    private func submit() {
        guard canSubmit else { return }
        let credential = Credential(kind: kind, secret: secret)
        secret = ""
        model.unlock(volume, credential: credential, remember: remember)
    }
}

// MARK: - Mounted

struct MountedView: View {
    @Environment(AppModel.self) private var model
    let volume: Volume
    let mount: MountState
    @State private var confirmForce = false
    @State private var showSpeedTest = false
    @State private var confirmRepair = false

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 8) {
                GridRow {
                    Text("Location").foregroundStyle(.secondary)
                    Text(mount.mountpoint).textSelection(.enabled)
                }
                GridRow {
                    Text("Access").foregroundStyle(.secondary)
                    Text(mount.readWrite ? "Read & write" : "Read only")
                }
                if let space = SpaceInfo(path: mount.mountpoint) {
                    GridRow {
                        Text("Space").foregroundStyle(.secondary)
                        Text("\(ByteCountFormatter.string(fromByteCount: space.free, countStyle: .file)) free of \(ByteCountFormatter.string(fromByteCount: space.total, countStyle: .file))")
                    }
                }
                if let fileSystem = mount.fileSystem {
                    GridRow {
                        Text("File system").foregroundStyle(.secondary)
                        Text(fileSystem.displayName)
                    }
                }
            }

            safety

            HStack {
                Button("Show in Finder") { model.openInFinder(volume) }
                Button("Speed Test…") { showSpeedTest = true }
                if mount.readWrite {
                    Button("Make Read Only") { model.setWritable(volume, false) }
                } else if mount.fileSystem?.writable == true {
                    Button("Allow Writing") { model.setWritable(volume, true) }
                        .help("Remount with read/write access. Safe: Windows closed this drive cleanly.")
                }
                Spacer()
                Button(volume.disk.isEjectable ? "Eject" : "Lock") {
                    model.eject(volume, ejectDrive: volume.disk.isEjectable)
                }
                .keyboardShortcut("e", modifiers: .command)
            }

            if volume.error?.contains("still open") == true {
                Button("Force Eject", role: .destructive) { confirmForce = true }
                    .confirmationDialog("Force eject “\(volume.title)”?", isPresented: $confirmForce) {
                        Button("Force Eject", role: .destructive) {
                            model.eject(volume, ejectDrive: volume.disk.isEjectable, force: true)
                        }
                    } message: {
                        Text("Apps with files open on this drive may lose unsaved changes. Everything already saved is kept.")
                    }
            }
        }
    }

    @ViewBuilder private var safety: some View {
        EmptyView()
            .sheet(isPresented: $showSpeedTest) {
                SpeedTestSheet(title: volume.title, mountpoint: mount.mountpoint, writable: mount.readWrite)
            }
        if mount.readWrite {
            Banner(text: "Windows closed this drive cleanly, so writing is safe. Eject it here or in Finder before unplugging.", style: .ok)
        } else if let blocker = mount.fileSystem?.writeBlocker {
            Banner(text: Messages.writeBlocker(blocker, type: mount.fileSystem?.type ?? "ntfs"), style: .warning)
            if model.canRepair(volume) {
                Button("Repair Drive…") { confirmRepair = true }
                    .confirmationDialog("Repair “\(volume.title)”?", isPresented: $confirmRepair) {
                        Button("Repair") { model.repair(volume) }
                    } message: {
                        Text("macOS’s disk checker will fix the drive’s file system and mark it clean. Do this if the drive was unplugged without ejecting. If it may still be in use by a hibernated or Fast Startup Windows PC, repair it from Windows instead.")
                    }
            }
        } else if mount.fileSystem == nil {
            Banner(text: "Opened by an earlier session of MacLocker.", style: .info)
        } else {
            Banner(text: "Read only for now. Every safety check passed, so you can allow writing.", style: .info)
        }
    }
}

// MARK: - Banner

struct Banner: View {
    enum Style { case ok, info, warning, error }
    let text: String
    let style: Style

    private var icon: String {
        switch style {
        case .ok: "checkmark.shield.fill"
        case .info: "info.circle.fill"
        case .warning: "exclamationmark.shield.fill"
        case .error: "exclamationmark.triangle.fill"
        }
    }

    private var tint: Color {
        switch style {
        case .ok: .green
        case .info: .blue
        case .warning: .orange
        case .error: .red
        }
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: icon).foregroundStyle(tint)
            Text(text)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
            Spacer(minLength: 0)
        }
        .padding(12)
        .background(tint.opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
    }
}

/// Live free/total space of a mounted volume.
struct SpaceInfo {
    let free: Int64
    let total: Int64

    init?(path: String) {
        var fs = statfs()
        guard statfs(path, &fs) == 0, fs.f_blocks > 0 else { return nil }
        free = Int64(fs.f_bavail) * Int64(fs.f_bsize)
        total = Int64(fs.f_blocks) * Int64(fs.f_bsize)
    }
}

extension FileSystemState {
    var displayName: String {
        switch type {
        case "ntfs": "NTFS \(majorVersion).\(minorVersion)"
        case "exfat": "exFAT"
        case "fat32": "FAT32"
        case "fat16": "FAT16"
        default: type
        }
    }
}

// MARK: - Speed test

struct SpeedTestSheet: View {
    let title: String
    let mountpoint: String
    let writable: Bool
    @Environment(\.dismiss) private var dismiss

    @State private var running = false
    @State private var progress = 0.0
    @State private var stage = ""
    @State private var result: SpeedTestResult?
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Speed Test").font(.title3.weight(.semibold))
            Text(writable
                 ? "Writes and reads back a 512 MB test file on “\(title)”, then deletes it. The cache is bypassed, so this measures the drive and decryption."
                 : "“\(title)” is read-only, so this reads up to 512 MB of existing files. Nothing is written.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            if running {
                ProgressView(value: progress) { Text(stage).font(.callout) }
            } else if let result {
                Grid(alignment: .leading, horizontalSpacing: 24, verticalSpacing: 8) {
                    if let w = result.writeMBps {
                        GridRow {
                            Text("Write").foregroundStyle(.secondary)
                            Text(Self.format(w)).font(.title2.monospacedDigit().weight(.semibold))
                        }
                    }
                    if let r = result.readMBps {
                        GridRow {
                            Text("Read").foregroundStyle(.secondary)
                            Text(Self.format(r)).font(.title2.monospacedDigit().weight(.semibold))
                        }
                    }
                }
                Text("Measured over \(ByteCountFormatter.string(fromByteCount: result.bytesTested, countStyle: .file)) of \(result.readSource).")
                    .font(.caption).foregroundStyle(.secondary)
            } else if let error {
                Banner(text: error, style: .error)
            }

            HStack {
                Spacer()
                Button(running ? "Running…" : "Close") { dismiss() }
                    .disabled(running)
                Button(result == nil ? "Start" : "Run Again", action: start)
                    .keyboardShortcut(.defaultAction)
                    .disabled(running)
            }
        }
        .padding(22)
        .frame(width: 420)
    }

    static func format(_ mbps: Double) -> String {
        mbps >= 100 ? "\(Int(mbps.rounded())) MB/s" : String(format: "%.1f MB/s", mbps)
    }

    private func start() {
        running = true
        error = nil
        result = nil
        progress = 0
        Task {
            do {
                result = try await SpeedTest.run(mountpoint: mountpoint, write: writable) { value, label in
                    Task { @MainActor in
                        progress = value
                        stage = label
                    }
                }
            } catch {
                self.error = error.localizedDescription
            }
            running = false
        }
    }
}
