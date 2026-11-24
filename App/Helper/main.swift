// MacLocker privileged helper (launchd daemon, runs as root).
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation
import os

let log = Logger(subsystem: "com.maclocker.helper", category: "helper")

final class ListenerDelegate: NSObject, NSXPCListenerDelegate {
    private let requirement = ClientRequirement.make()

    func listener(_ listener: NSXPCListener,
                  shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        // Only the MacLocker app, signed by the same team as this helper, may connect.
        connection.setCodeSigningRequirement(requirement)
        connection.exportedInterface = NSXPCInterface(with: MacLockerHelperProtocol.self)
        connection.exportedObject = HelperService(clientUID: connection.effectiveUserIdentifier)
        IdleExit.shared.connectionOpened()
        connection.invalidationHandler = { IdleExit.shared.connectionClosed() }
        connection.resume()
        return true
    }
}

/// launchd starts the helper on demand. Exiting when idle means a newer
/// helper inside an updated app takes over on the next request, without
/// asking the user to approve it again.
final class IdleExit: @unchecked Sendable {
    static let shared = IdleExit()
    private let queue = DispatchQueue(label: "com.maclocker.helper.idle")
    private var open = 0
    private var generation = 0

    func connectionOpened() {
        queue.async { self.open += 1; self.generation += 1 }
    }

    func connectionClosed() {
        queue.async {
            self.open -= 1
            guard self.open == 0 else { return }
            self.generation += 1
            let mine = self.generation
            self.queue.asyncAfter(deadline: .now() + 30) {
                if self.open == 0 && self.generation == mine {
                    log.info("Idle; exiting until the next request")
                    exit(0)
                }
            }
        }
    }
}

enum ClientRequirement {
    /// The app's identifier, and the helper's own team when it has one.
    static func make() -> String {
        let appID = "com.maclocker.MacLocker"
        if let team = ownTeamIdentifier() {
            return "identifier \"\(appID)\" and anchor apple generic and certificate leaf[subject.OU] = \"\(team)\""
        }
        // Ad-hoc development build: no team to pin. Identifier only.
        log.warning("Helper is ad-hoc signed; accepting any client with identifier \(appID, privacy: .public)")
        return "identifier \"\(appID)\""
    }

    static func ownTeamIdentifier() -> String? {
        var code: SecCode?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code else { return nil }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else { return nil }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let dict = info as? [String: Any] else { return nil }
        return dict[kSecCodeInfoTeamIdentifier as String] as? String
    }
}

let delegate = ListenerDelegate()
let listener = NSXPCListener(machServiceName: HelperConstants.helperMachServiceName)
listener.delegate = delegate
listener.resume()
log.info("MacLocker helper \(HelperConstants.version, privacy: .public) started")
RunLoop.main.run()
