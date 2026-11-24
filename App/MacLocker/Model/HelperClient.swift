// MacLocker - talks to the privileged helper and keeps it registered.
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation
import ServiceManagement
import os

nonisolated private let log = Logger(subsystem: "com.maclocker.MacLocker", category: "helper")

nonisolated enum HelperStatus: Equatable {
    case ready
    case needsApproval     // registered, waiting in System Settings > Login Items
    case notRegistered
    case failed(String)
}

nonisolated struct HelperError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

nonisolated final class HelperClient: @unchecked Sendable {
    static let shared = HelperClient()

    private var service: SMAppService {
        SMAppService.daemon(plistName: "\(HelperConstants.machServiceName).plist")
    }

    var status: HelperStatus {
        switch service.status {
        case .enabled: .ready
        case .requiresApproval: .needsApproval
        case .notRegistered, .notFound: .notRegistered
        @unknown default: .notRegistered
        }
    }

    /// Registers the launchd daemon. macOS then asks the user to allow it
    /// in System Settings > General > Login Items & Extensions.
    func register() -> HelperStatus {
        do {
            try service.register()
        } catch {
            let ns = error as NSError
            // Already registered but awaiting approval is reported as an error.
            if ns.code == kSMErrorLaunchDeniedByUser || service.status == .requiresApproval {
                return .needsApproval
            }
            log.error("Helper registration failed: \(error.localizedDescription, privacy: .public)")
            return .failed(error.localizedDescription)
        }
        return status
    }

    func openSystemSettings() {
        SMAppService.openSystemSettingsLoginItems()
    }

    /// Re-registers when the installed helper is older than this app's.
    func refreshIfOutdated() async {
        guard status == .ready else { return }
        let version = try? await call { proxy, done in
            proxy.version { done(.success($0)) }
        }
        if version != HelperConstants.version {
            // The running helper exits when idle; launchd then starts the
            // copy inside this app on the next request. No re-approval needed.
            log.notice("Helper version \(version ?? "none", privacy: .public) is running; this app ships \(HelperConstants.version, privacy: .public)")
        }
    }

    // MARK: Calls

    func openDevice(bsdName: String, writable: Bool) async throws -> FileHandle {
        try await call { proxy, done in
            proxy.openDevice(bsdName: bsdName, writable: writable) { handle, error in
                // The descriptor inside an XPC reply belongs to the message and
                // is closed with it; keep our own duplicate.
                if let handle {
                    let fd = fcntl(handle.fileDescriptor, F_DUPFD_CLOEXEC, 0)
                    if fd >= 0 {
                        done(.success(FileHandle(fileDescriptor: fd, closeOnDealloc: true)))
                    } else {
                        done(.failure(HelperError(message: "Could not keep the device open (\(String(cString: strerror(errno))))).")))
                    }
                }
                else { done(.failure(HelperError(message: error ?? "Could not open \(bsdName)."))) }
            }
        }
    }

    func prepareMountPoint(name: String) async throws -> String {
        try await call { proxy, done in
            proxy.prepareMountPoint(name: name) { path, error in
                if let path { done(.success(path)) }
                else { done(.failure(HelperError(message: error ?? "Could not create a mount point."))) }
            }
        }
    }

    func removeMountPoint(path: String) async {
        _ = try? await call { proxy, done in
            proxy.removeMountPoint(path: path) { error in
                if let error { log.notice("removeMountPoint: \(error, privacy: .public)") }
                done(.success(()))
            }
        }
    }

    private func call<T: Sendable>(
        _ body: @escaping @Sendable (MacLockerHelperProtocol, @escaping @Sendable (Result<T, Error>) -> Void) -> Void
    ) async throws -> T {
        let connection = NSXPCConnection(machServiceName: HelperConstants.machServiceName,
                                         options: .privileged)
        connection.remoteObjectInterface = NSXPCInterface(with: MacLockerHelperProtocol.self)
        connection.resume()
        defer { connection.invalidate() }

        return try await withCheckedThrowingContinuation { cont in
            let once = OSAllocatedUnfairLock(initialState: false)
            let finish: @Sendable (Result<T, Error>) -> Void = { result in
                let first = once.withLock { done -> Bool in
                    if done { return false }
                    done = true
                    return true
                }
                if first { cont.resume(with: result) }
            }
            let proxy = connection.remoteObjectProxyWithErrorHandler { error in
                finish(.failure(HelperError(message: "The MacLocker helper is not available (\(error.localizedDescription)).")))
            } as! MacLockerHelperProtocol
            body(proxy, finish)
        }
    }
}
