// MacLocker - XPC contract between the app and its privileged helper.
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation

/// The helper runs as root and does only what needs root:
/// opening a BitLocker partition's raw device, and creating or removing the
/// mount point folder under /Volumes. Everything else, including decryption,
/// runs as the user in the `maclocker-fs` process.
@objc nonisolated public protocol MacLockerHelperProtocol {
    /// Returns the helper's version, so the app can re-register a stale one.
    func version(reply: @escaping @Sendable (String) -> Void)

    /// Opens /dev/rdisk<N>s<M> for `bsdName` if it holds a BitLocker volume
    /// and macOS has not mounted it. Writable opens take an exclusive lock.
    func openDevice(bsdName: String, writable: Bool,
                    reply: @escaping @Sendable (FileHandle?, String?) -> Void)

    /// Creates an empty folder under /Volumes owned by the calling user and
    /// returns its path. `name` is sanitized and de-duplicated.
    func prepareMountPoint(name: String, reply: @escaping @Sendable (String?, String?) -> Void)

    /// Removes a folder made by `prepareMountPoint` once it is unmounted and empty.
    func removeMountPoint(path: String, reply: @escaping @Sendable (String?) -> Void)
}

nonisolated public enum HelperConstants {
    /// Bump when the protocol or helper behavior changes.
    public static let version = "2"

    /// openDevice's error when macOS privacy protection blocks the disk:
    /// MacLocker needs Full Disk Access.
    public static let fullDiskAccessError = "full_disk_access"

    /// Mach service name, as seen from the app (read from its Info.plist).
    public static var machServiceName: String {
        Bundle.main.object(forInfoDictionaryKey: "MLHelperBundleIdentifier") as? String
            ?? "com.maclocker.helper"
    }

    /// Mach service name, as seen from the helper: its own bundle identifier.
    public static var helperMachServiceName: String {
        Bundle.main.bundleIdentifier ?? "com.maclocker.helper"
    }
}
