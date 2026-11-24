// MacLocker - detects macFUSE, which serves mounted volumes to Finder.
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation

nonisolated enum MacFUSE {
    static let downloadURL = URL(string: "https://macfuse.github.io")!
    private static let bundlePath = "/Library/Filesystems/macfuse.fs"
    private static let libraryPath = "/usr/local/lib/libfuse.2.dylib"

    /// Installed version, or nil when macFUSE is missing.
    static var installedVersion: String? {
        guard FileManager.default.fileExists(atPath: libraryPath),
              let bundle = Bundle(path: bundlePath) else { return nil }
        return bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "unknown"
    }

    /// macFUSE 5 is the first release with the kernel-extension-free FSKit backend.
    static var isSupportedVersionInstalled: Bool {
        guard let version = installedVersion,
              let major = Int(version.split(separator: ".").first ?? "") else { return false }
        return major >= 5
    }
}
