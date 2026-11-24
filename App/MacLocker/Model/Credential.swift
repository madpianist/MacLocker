// MacLocker - BitLocker credentials and their optional Keychain storage.
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation
import Security

/// A password or recovery key, held only as long as a volume is open.
nonisolated struct Credential: Sendable, Equatable {
    enum Kind: String, Sendable, CaseIterable, Identifiable {
        case password
        case recovery
        var id: String { rawValue }
        var label: String {
            switch self {
            case .password: "Password"
            case .recovery: "Recovery key"
            }
        }
    }

    let kind: Kind
    let secret: String

    /// "<kind>\n<secret>\n", the format maclocker-fs reads on stdin.
    func enginePayload() -> Data {
        Data("\(kind.rawValue)\n\(secret)\n".utf8)
    }

    /// Formats typed digits as BitLocker shows recovery keys:
    /// eight groups of six digits separated by dashes.
    static func formatRecoveryKey(_ input: String) -> String {
        let digits = input.filter(\.isASCII).filter(\.isNumber).prefix(48)
        var out = ""
        for (i, d) in digits.enumerated() {
            if i > 0 && i % 6 == 0 { out.append("-") }
            out.append(d)
        }
        return out
    }

    static func isCompleteRecoveryKey(_ input: String) -> Bool {
        input.filter(\.isNumber).count == 48
    }
}

/// Stores credentials in the login Keychain, never on disk in the clear.
nonisolated enum CredentialStore {
    private static let service = "MacLocker BitLocker credential"

    static func load(for key: String) -> Credential? {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: key,
            kSecReturnData: true,
            kSecMatchLimit: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data,
              let text = String(data: data, encoding: .utf8),
              let nl = text.firstIndex(of: "\n"),
              let kind = Credential.Kind(rawValue: String(text[..<nl])) else {
            return nil
        }
        return Credential(kind: kind, secret: String(text[text.index(after: nl)...]))
    }

    @discardableResult
    static func save(_ credential: Credential, for key: String, label: String) -> Bool {
        delete(for: key)
        let data = Data("\(credential.kind.rawValue)\n\(credential.secret)".utf8)
        let attrs: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: key,
            kSecAttrLabel: "MacLocker: \(label)",
            kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData: data,
        ]
        return SecItemAdd(attrs as CFDictionary, nil) == errSecSuccess
    }

    static func delete(for key: String) {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: key,
        ]
        SecItemDelete(query as CFDictionary)
    }

    static func has(for key: String) -> Bool {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: key,
            kSecMatchLimit: kSecMatchLimitOne,
        ]
        return SecItemCopyMatching(query as CFDictionary, nil) == errSecSuccess
    }
}
