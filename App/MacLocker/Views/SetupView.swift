// MacLocker - first-run setup and settings.
// SPDX-License-Identifier: GPL-2.0-or-later

import SwiftUI

struct SetupView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        VStack(alignment: .leading, spacing: 22) {
            VStack(alignment: .leading, spacing: 6) {
                Text("Set up MacLocker")
                    .font(.title2.weight(.semibold))
                Text("Two one-time steps let MacLocker open BitLocker drives.")
                    .foregroundStyle(.secondary)
            }

            SetupStep(
                number: 1,
                title: "Install macFUSE",
                detail: "macFUSE shows unlocked drives in Finder. It runs without a kernel extension on macOS 27; after installing, turn it on in System Settings > General > Login Items & Extensions > File System Extensions.",
                done: MacFUSE.isSupportedVersionInstalled,
                doneText: model.macFUSEVersion.map { "macFUSE \($0) installed" } ?? "Installed"
            ) {
                Button("Download macFUSE") { NSWorkspace.shared.open(MacFUSE.downloadURL) }
            }

            SetupStep(
                number: 2,
                title: "Allow the MacLocker helper",
                detail: "A small helper opens the drive's raw device for MacLocker, which needs administrator rights. It never sees your password or your files.",
                done: model.helperStatus == .ready,
                doneText: "Helper allowed"
            ) {
                switch model.helperStatus {
                case .needsApproval:
                    Button("Open Login Items Settings") { HelperClient.shared.openSystemSettings() }
                case .failed(let message):
                    VStack(alignment: .leading) {
                        Button("Try Again") { model.registerHelper() }
                        Text(message).font(.caption).foregroundStyle(.red)
                    }
                default:
                    Button("Allow Helper") { model.registerHelper() }
                }
            }

            Button("Check Again") { model.refreshEnvironment() }
                .padding(.top, 4)
        }
        .padding(28)
        .frame(maxWidth: 560, maxHeight: .infinity, alignment: .topLeading)
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

private struct SetupStep<Actions: View>: View {
    let number: Int
    let title: String
    let detail: String
    let done: Bool
    let doneText: String
    @ViewBuilder let actions: () -> Actions

    var body: some View {
        HStack(alignment: .top, spacing: 14) {
            ZStack {
                Circle().fill(done ? Color.green : Color.accentColor)
                if done {
                    Image(systemName: "checkmark").font(.system(size: 12, weight: .bold))
                } else {
                    Text("\(number)").font(.system(size: 13, weight: .semibold))
                }
            }
            .foregroundStyle(.white)
            .frame(width: 24, height: 24)

            VStack(alignment: .leading, spacing: 6) {
                Text(title).font(.headline)
                Text(detail)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if done {
                    Label(doneText, systemImage: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                        .font(.callout)
                } else {
                    actions()
                }
            }
        }
    }
}

struct SettingsView: View {
    @AppStorage(Preferences.autoUnlockKey) private var autoUnlock = true
    @AppStorage(Preferences.autoWritableKey) private var autoWritable = false

    var body: some View {
        Form {
            Toggle("Unlock drives automatically with a key saved in my Keychain", isOn: $autoUnlock)
            Toggle("Allow writing as soon as a drive passes the safety checks", isOn: $autoWritable)
            Text("Drives always open read-only first. Writing is never allowed while Windows is hibernated, used Fast Startup, or marked the drive as needing a check.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .formStyle(.grouped)
        .frame(width: 460)
        .fixedSize(horizontal: false, vertical: true)
    }
}
