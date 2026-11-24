// MacLocker - safe folder names for mount points under /Volumes.
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation

nonisolated public enum MountPointName {
    public static let fallback = "BitLocker"

    /// Turns a volume label into a single, safe path component.
    public static func sanitize(_ name: String) -> String {
        var cleaned = String(name.unicodeScalars.map { scalar -> Character in
            if scalar == "/" || scalar == ":" || CharacterSet.controlCharacters.contains(scalar) {
                return "-"
            }
            return Character(scalar)
        })
        cleaned = cleaned.trimmingCharacters(in: .whitespacesAndNewlines)
        while cleaned.hasPrefix(".") { cleaned.removeFirst() }
        if cleaned.utf8.count > 64 {
            var trimmed = ""
            for ch in cleaned {
                if (trimmed + String(ch)).utf8.count > 64 { break }
                trimmed.append(ch)
            }
            cleaned = trimmed.trimmingCharacters(in: .whitespaces)
        }
        return cleaned.isEmpty ? fallback : cleaned
    }
}
