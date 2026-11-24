// MacLocker - attaches decrypted exFAT/FAT volumes so macOS mounts them natively.
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation

/// An exFAT/FAT volume is served by the engine as a file on a hidden macFUSE
/// mount; hdiutil attaches that file and macOS's own driver mounts it.
nonisolated struct ImageAttachment: Equatable, Sendable {
    /// Hidden macFUSE mount holding volume.img.
    let fuseMountpoint: String
    /// Whole-disk BSD name of the attached image, e.g. "disk19".
    let device: String
}

nonisolated enum DiskImage {
    struct Attached: Sendable {
        let device: String
        let mountPoint: String?
    }

    struct Failure: LocalizedError {
        let message: String
        let busy: Bool
        var errorDescription: String? { message }
    }

    /// Where the engine's hidden mounts live: inside the user's own Library,
    /// so no administrator rights are needed.
    static func fuseMountpoint(for bsdName: String) throws -> String {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("MacLocker/Mounts", isDirectory: true)
        let dir = base.appendingPathComponent(bsdName, isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.path
    }

    static func attach(imagePath: String, readOnly: Bool, mount: Bool = true) async throws -> Attached {
        var args = ["attach", "-plist", "-imagekey", "diskimage-class=CRawDiskImage"]
        if readOnly { args.append("-readonly") }
        if !mount { args.append("-nomount") }
        args.append(imagePath)
        let (status, out, err) = try await run(args)
        guard status == 0,
              let plist = try? PropertyListSerialization.propertyList(from: out, format: nil) as? [String: Any],
              let entities = plist["system-entities"] as? [[String: Any]] else {
            throw Failure(message: "macOS could not attach the decrypted volume: \(err.trimmingCharacters(in: .whitespacesAndNewlines))", busy: false)
        }
        let devices = entities.compactMap { $0["dev-entry"] as? String }
        let whole = devices.map { $0.replacingOccurrences(of: "/dev/", with: "") }
            .min { $0.count < $1.count } ?? ""
        let mountPoint = entities.compactMap { $0["mount-point"] as? String }.first
        return Attached(device: whole, mountPoint: mountPoint)
    }

    static func detach(device: String, force: Bool) async throws {
        var args = ["detach", device]
        if force { args.append("-force") }
        let (status, _, err) = try await run(args)
        if status != 0 {
            let text = err.trimmingCharacters(in: .whitespacesAndNewlines)
            // Already gone is fine.
            if text.contains("No such file") || text.contains("not found") { return }
            throw Failure(message: text, busy: text.localizedCaseInsensitiveContains("busy"))
        }
    }

    /// The attached image backed by `imagePath`, if any (for adopting
    /// volumes mounted by an earlier run of the app).
    static func attached(imagePath: String) async -> Attached? {
        guard let (status, out, _) = try? await run(["info", "-plist"]), status == 0,
              let plist = try? PropertyListSerialization.propertyList(from: out, format: nil) as? [String: Any],
              let images = plist["images"] as? [[String: Any]] else { return nil }
        for image in images where (image["image-path"] as? String) == imagePath {
            let entities = image["system-entities"] as? [[String: Any]] ?? []
            let devices = entities.compactMap { $0["dev-entry"] as? String }
                .map { $0.replacingOccurrences(of: "/dev/", with: "") }
            guard let whole = devices.min(by: { $0.count < $1.count }) else { continue }
            return Attached(device: whole, mountPoint: entities.compactMap { $0["mount-point"] as? String }.first)
        }
        return nil
    }

    /// Checks and repairs the file system on an attached, unmounted image
    /// with macOS's own checker. Returns the checker's exit status and output.
    static func repair(device: String, type: String) async throws -> (Int32, String) {
        let tool = type == "exfat" ? "/sbin/fsck_exfat" : "/sbin/fsck_msdos"
        let (status, out, err) = try await run(["-y", "/dev/r\(device)"], tool: tool)
        return (status, String(decoding: out, as: UTF8.self) + err)
    }

    private static func run(_ args: [String], tool: String = "/usr/bin/hdiutil") async throws -> (Int32, Data, String) {
        try await Task.detached {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: tool)
            p.arguments = args
            let out = Pipe(), err = Pipe()
            p.standardOutput = out
            p.standardError = err
            try p.run()
            // Drain stderr concurrently so neither pipe can fill up and stall hdiutil.
            let errData = Task.detached { err.fileHandleForReading.readDataToEndOfFile() }
            let o = out.fileHandleForReading.readDataToEndOfFile()
            let e = String(decoding: await errData.value, as: UTF8.self)
            p.waitUntilExit()
            return (p.terminationStatus, o, e)
        }.value
    }
}
