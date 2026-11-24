// SPDX-License-Identifier: GPL-2.0-or-later
// Renders the main views with sample data to build/snapshots/*.png for review.

import AppKit
import SwiftUI
import Testing
@testable import MacLocker

@MainActor
struct SnapshotTests {
    static let outputDir: URL = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("build/snapshots")

    static func sampleVolume(_ phase: Volume.Phase) -> Volume {
        let disk = DiskInfo(bsdName: "disk4s2", wholeDiskBSDName: "disk4", mediaName: "Samsung T7",
                            deviceModel: "Samsung PSSD T7", size: 1_000_204_886_016, isInternal: false,
                            isEjectable: true, mediaUUID: UUID().uuidString, contentType: "Microsoft Basic Data")
        let info = BitLockerInfo(version: 2, encryption: "XTS-AES-128", state: "encrypted", stateSafe: true,
                                 volumeSize: 1_000_000_000_000, sectorSize: 512,
                                 protectors: .init(password: true, recoveryPassword: true, startupKey: false,
                                                   tpm: false, clearKey: false))
        let v = Volume(disk: disk, info: info)
        v.phase = phase
        return v
    }

    static func fileSystem(blocker: String?) -> FileSystemState {
        FileSystemState(type: "ntfs", label: "Work Files", majorVersion: 3, minorVersion: 1, totalBytes: 1_000_000_000_000,
                  freeBytes: 412_000_000_000, dirty: blocker == "dirty", hibernated: blocker == "hibernated",
                  windowsCached: blocker == "fast_startup", journalUnclean: false, checkFailed: false,
                  writable: blocker == nil, writeBlocker: blocker)
    }

    func render<V: View>(_ view: V, name: String, size: CGSize, dark: Bool = false) throws {
        try FileManager.default.createDirectory(at: Self.outputDir, withIntermediateDirectories: true)
        let host = NSHostingView(rootView: view
            .environment(AppModel.shared)
            .frame(width: size.width, height: size.height)
            .background(Color(nsColor: .windowBackgroundColor)))
        host.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        host.frame = CGRect(origin: .zero, size: size)
        let window = NSWindow(contentRect: host.frame, styleMask: [.borderless], backing: .buffered, defer: false)
        window.appearance = host.appearance
        window.contentView = host
        host.layoutSubtreeIfNeeded()
        RunLoop.main.run(until: Date().addingTimeInterval(0.3))
        let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds)!
        host.cacheDisplay(in: host.bounds, to: rep)
        let png = rep.representation(using: .png, properties: [:])!
        try png.write(to: Self.outputDir.appendingPathComponent("\(name).png"))
    }

    @Test func renderViews() throws {
        let size = CGSize(width: 560, height: 520)
        try render(VolumeDetail(volume: Self.sampleVolume(.locked)), name: "detail-locked", size: size)
        try render(VolumeDetail(volume: Self.sampleVolume(.locked)), name: "detail-locked-dark", size: size, dark: true)
        try render(VolumeDetail(volume: Self.sampleVolume(.working("Unlocking…"))), name: "detail-working", size: size)
        try render(VolumeDetail(volume: Self.sampleVolume(.mounted(MountState(
            mountpoint: "/Volumes/Work Files", readWrite: false, fileSystem: Self.fileSystem(blocker: nil), enginePID: 1)))),
                   name: "detail-mounted-ro", size: size)
        try render(VolumeDetail(volume: Self.sampleVolume(.mounted(MountState(
            mountpoint: "/Volumes/Work Files", readWrite: true, fileSystem: Self.fileSystem(blocker: nil), enginePID: 1)))),
                   name: "detail-mounted-rw", size: size, dark: true)
        try render(VolumeDetail(volume: Self.sampleVolume(.mounted(MountState(
            mountpoint: "/Volumes/Work Files", readWrite: false, fileSystem: Self.fileSystem(blocker: "fast_startup"), enginePID: 1)))),
                   name: "detail-mounted-blocked", size: size)
        let dirtyExfat = FileSystemState(type: "exfat", label: "Backup", majorVersion: 0, minorVersion: 0,
                                         totalBytes: 8_000_000_000_000, freeBytes: 0, dirty: true,
                                         hibernated: false, windowsCached: false, journalUnclean: false,
                                         checkFailed: false, writable: false, writeBlocker: "dirty")
        try render(VolumeDetail(volume: Self.sampleVolume(.mounted(MountState(
            mountpoint: "/Volumes/Backup", readWrite: false, fileSystem: dirtyExfat, enginePID: 1,
            image: ImageAttachment(fuseMountpoint: "/tmp/x", device: "disk9"))))),
                   name: "detail-exfat-dirty", size: size)
        try render(SpeedTestSheet(title: "Backup", mountpoint: "/tmp", writable: true), name: "speedtest", size: CGSize(width: 420, height: 220))
        try render(SetupView(), name: "setup", size: size)
        try render(SettingsView(), name: "settings", size: CGSize(width: 460, height: 200))
        try render(MenuBarContent(), name: "menubar", size: CGSize(width: 300, height: 220))
    }
}
