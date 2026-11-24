// MacLocker - recognizing a BitLocker volume from its first sector.
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation

nonisolated public enum BitLockerSignature {
    /// "-FVE-FS-" at offset 3: BitLocker on Windows Vista and later.
    static let fveSignature = Array("-FVE-FS-".utf8)

    /// BitLocker information-offset GUID, stored in the boot sector of
    /// BitLocker To Go volumes (FAT/exFAT) and Windows 7+ volumes.
    public static let informationGUID: [UInt8] = [
        0x3b, 0xd6, 0x67, 0x49, 0x29, 0x2e, 0xd8, 0x4a,
        0x83, 0x99, 0xf6, 0xa3, 0x39, 0xe3, 0xd0, 0x01,
    ]

    /// True if `sector` (the first 512 bytes of a volume) belongs to BitLocker.
    public static func matches(_ sector: [UInt8]) -> Bool {
        guard sector.count >= 512 else { return false }
        if Array(sector[3..<11]) == fveSignature { return true }
        for offset in [0xa0, 0x1a8] where Array(sector[offset..<offset + 16]) == informationGUID {
            return true
        }
        return false
    }
}
