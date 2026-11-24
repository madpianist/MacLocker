// MacLocker - user-facing wording for engine errors and safety states.
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation

enum Messages {
    static func describe(_ error: Error) -> String {
        if let e = error as? EngineError {
            switch e.id {
            case "wrong_credential":
                return "That password or recovery key didn’t unlock the drive. Check it and try again."
            case "credential_required":
                return "This drive needs its password or recovery key."
            case "bad_recovery_format":
                return "A recovery key has 48 digits, in eight groups of six."
            case "bitlocker_in_transition":
                return "Windows is still encrypting or decrypting this drive. Let it finish in Windows, then try again."
            case "not_bitlocker":
                return "This partition’s BitLocker information is damaged or not recognized."
            case "unsupported":
                return "This BitLocker version or encryption method isn’t supported yet."
            case "not_ntfs", "not_fat":
                switch e.message {
                case "refs":
                    return "The drive unlocked, but it uses ReFS, which macOS cannot read."
                case "empty":
                    return "The drive unlocked, but it contains no file system."
                default:
                    return "The drive unlocked, but MacLocker doesn’t recognize its file system (\(e.message))."
                }
            case "ntfs_unreadable":
                return e.message
            case "unsafe_to_write":
                return writeBlocker(e.message)
            case "macfuse_missing":
                return "macFUSE is not installed. Install it to open BitLocker volumes."
            case "fuse_failed":
                return "macFUSE could not mount the volume. Make sure macFUSE is turned on in System Settings > General > Login Items & Extensions > File System Extensions."
            default:
                return e.message
            }
        }
        return error.localizedDescription
    }

    /// Why the volume stays read-only, and what to do about it in Windows.
    static func writeBlocker(_ id: String, type: String = "ntfs") -> String {
        if type != "ntfs" && (id == "dirty" || id == "unclean_journal") {
            return "This drive wasn’t closed cleanly, usually because it was unplugged without ejecting, so it stays read-only. You can repair it here, or with “chkdsk /f” in Windows."
        }
        switch id {
        case "hibernated":
            return "Windows is hibernated with this drive open. Start Windows and shut it down fully (hold Shift while you click Shut Down) before writing from your Mac."
        case "fast_startup":
            return "Windows Fast Startup left this drive in use, or it was unplugged without being ejected. In Windows, hold Shift while you click Shut Down, or turn Fast Startup off with “powercfg /h off”."
        case "dirty":
            return "Windows marked this drive as needing a check. Connect it to Windows and run “chkdsk /f” on it."
        case "unclean_journal":
            return "The drive has unfinished changes in its NTFS journal. Connect it to Windows so it can finish them, or run “chkdsk /f”."
        case "check_failed":
            return "MacLocker couldn’t confirm the drive was closed cleanly, so it stays read-only to protect your data."
        case "old_fileSystem_version":
            return "This drive uses an NTFS version too old to write to safely."
        default:
            return "MacLocker couldn’t confirm it is safe to write to this drive, so it stays read-only."
        }
    }

    static func shortWriteBlocker(_ id: String) -> String {
        switch id {
        case "hibernated": "Windows is hibernated"
        case "fast_startup": "Windows Fast Startup"
        case "dirty": "Needs chkdsk in Windows"
        case "unclean_journal": "Unfinished NTFS changes"
        default: "Not verified safe"
        }
    }
}

enum Preferences {
    static let autoUnlockKey = "autoUnlock"
    static let autoWritableKey = "autoWritable"

    /// Unlock drives automatically with a credential saved in the Keychain.
    static var autoUnlock: Bool {
        UserDefaults.standard.object(forKey: autoUnlockKey) as? Bool ?? true
    }

    /// Switch to read/write right after mounting when every safety check passes.
    static var autoWritable: Bool {
        UserDefaults.standard.object(forKey: autoWritableKey) as? Bool ?? false
    }
}
