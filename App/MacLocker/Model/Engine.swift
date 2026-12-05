// MacLocker - runs the maclocker-fs engine and decodes its events.
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation
import os

nonisolated private let log = Logger(subsystem: "com.maclocker.MacLocker", category: "engine")

// MARK: - Events (see Engine/src/main.c for the producer)

nonisolated struct BitLockerInfo: Decodable, Equatable, Sendable {
    struct Protectors: Decodable, Equatable, Sendable {
        let password: Bool
        let recoveryPassword: Bool
        let startupKey: Bool
        let tpm: Bool
        let clearKey: Bool
    }
    let version: Int
    let encryption: String
    let state: String
    let stateSafe: Bool
    let volumeSize: UInt64
    let sectorSize: Int
    let protectors: Protectors
}

nonisolated struct FileSystemState: Decodable, Equatable, Sendable {
    /// "ntfs", "exfat", "fat32", "fat16" or "fat12"
    let type: String
    let label: String
    let majorVersion: Int
    let minorVersion: Int
    let totalBytes: UInt64
    let freeBytes: UInt64
    let dirty: Bool
    let hibernated: Bool
    let windowsCached: Bool
    let journalUnclean: Bool
    let checkFailed: Bool
    let writable: Bool
    let writeBlocker: String?
}

nonisolated struct EngineEvent: Decodable, Sendable {
    let event: String
    let error: String?
    let message: String?
    let mountpoint: String?
    /// exFAT/FAT: the decrypted volume as a file, for hdiutil to attach.
    let image: String?
    let mode: String?
    let pid: Int32?
    let fileSystem: FileSystemState?
    let bitlocker: BitLockerInfo?
    let clean: Bool?
    let bytesRead: UInt64?
    let bytesWritten: UInt64?

    static let decoder: JSONDecoder = {
        let d = JSONDecoder()
        d.keyDecodingStrategy = .convertFromSnakeCase
        return d
    }()
}

/// An error reported by the engine, with its stable id (Engine/include/maclocker.h).
nonisolated struct EngineError: Error, LocalizedError, Equatable, Sendable {
    let id: String
    let message: String
    var fileSystem: FileSystemState? = nil

    var errorDescription: String? { message }
}

// MARK: - Process

/// One maclocker-fs process. The BitLocker device's descriptor is passed as
/// fd 3 and the credential through stdin, so neither appears in `ps`.
nonisolated final class EngineProcess: @unchecked Sendable {
    let pid: pid_t
    let events: AsyncStream<EngineEvent>
    private let exitStatus: Task<Int32, Never>
    private let stderrTail = OSAllocatedUnfairLock(initialState: [String]())

    static var executableURL: URL {
        Bundle.main.url(forAuxiliaryExecutable: "maclocker-fs")
            ?? URL(fileURLWithPath: "/usr/local/bin/maclocker-fs")
    }

    init(arguments: [String], deviceFD: Int32?, credential: Credential?) throws {
        var stdinPipe: [Int32] = [-1, -1]
        var stdoutPipe: [Int32] = [-1, -1]
        var stderrPipe: [Int32] = [-1, -1]
        guard pipe(&stdinPipe) == 0, pipe(&stdoutPipe) == 0, pipe(&stderrPipe) == 0 else {
            throw EngineError(id: "internal", message: "Could not create pipes.")
        }

        var actions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&actions)
        defer { posix_spawn_file_actions_destroy(&actions) }
        posix_spawn_file_actions_adddup2(&actions, stdinPipe[0], 0)
        posix_spawn_file_actions_adddup2(&actions, stdoutPipe[1], 1)
        posix_spawn_file_actions_adddup2(&actions, stderrPipe[1], 2)
        if let deviceFD {
            posix_spawn_file_actions_adddup2(&actions, deviceFD, 3)
        }

        var attr: posix_spawnattr_t?
        posix_spawnattr_init(&attr)
        defer { posix_spawnattr_destroy(&attr) }
        // Only the descriptors set up above are inherited; and the engine
        // gets its own process group so it outlives the app if the app quits.
        posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETPGROUP))
        posix_spawnattr_setpgroup(&attr, 0)

        let path = Self.executableURL.path
        let argv: [UnsafeMutablePointer<CChar>?] = ([path] + arguments).map { strdup($0) } + [nil]
        defer { argv.forEach { free($0) } }

        var child: pid_t = 0
        let rc = posix_spawn(&child, path, &actions, &attr, argv, environ)
        close(stdinPipe[0]); close(stdoutPipe[1]); close(stderrPipe[1])
        guard rc == 0 else {
            close(stdinPipe[1]); close(stdoutPipe[0]); close(stderrPipe[0])
            throw EngineError(id: "internal", message: "Could not start the MacLocker engine (\(String(cString: strerror(rc)))).")
        }
        pid = child
        let childPID = child

        // Credential, then EOF.
        var payload = credential?.enginePayload() ?? Data("none\n\n".utf8)
        payload.withUnsafeBytes { buf in
            var off = 0
            while off < buf.count {
                let n = write(stdinPipe[1], buf.baseAddress! + off, buf.count - off)
                if n <= 0 { break }
                off += n
            }
        }
        payload.resetBytes(in: 0..<payload.count)
        close(stdinPipe[1])

        let (stream, continuation) = AsyncStream<EngineEvent>.makeStream()
        events = stream
        let outFD = stdoutPipe[0], errFD = stderrPipe[0]
        let tail = stderrTail

        Thread.detachNewThread {
            Self.readLines(fd: outFD) { line in
                if let ev = try? EngineEvent.decoder.decode(EngineEvent.self, from: Data(line.utf8)) {
                    continuation.yield(ev)
                } else {
                    log.error("Unparsable engine output: \(line, privacy: .public)")
                }
            }
            continuation.finish()
        }
        Thread.detachNewThread {
            Self.readLines(fd: errFD) { line in
                log.notice("engine[\(childPID)]: \(line, privacy: .public)")
                tail.withLock { lines in
                    lines.append(line)
                    if lines.count > 20 { lines.removeFirst(lines.count - 20) }
                }
            }
        }
        exitStatus = Task.detached {
            var status: Int32 = 0
            while waitpid(childPID, &status, 0) < 0 && errno == EINTR {}
            let exited = (status & 0x7f) == 0
            return exited ? (status >> 8) & 0xff : 128 + (status & 0x7f)
        }
    }

    var diagnostics: String {
        stderrTail.withLock { $0.joined(separator: "\n") }
    }

    func waitForExit() async -> Int32 {
        await exitStatus.value
    }

    func terminate() {
        kill(pid, SIGTERM)
    }

    private static func readLines(fd: Int32, _ handle: (String) -> Void) {
        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = read(fd, &chunk, chunk.count)
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { break }
            buffer.append(contentsOf: chunk[0..<n])
            while let nl = buffer.firstIndex(of: 0x0a) {
                let line = String(decoding: buffer[buffer.startIndex..<nl], as: UTF8.self)
                buffer.removeSubrange(buffer.startIndex...nl)
                if !line.isEmpty { handle(line) }
            }
        }
        if !buffer.isEmpty { handle(String(decoding: buffer, as: UTF8.self)) }
        close(fd)
    }
}

// MARK: - Commands

enum Engine {
    /// Reads BitLocker metadata (no credential needed).
    static func info(deviceFD: Int32) async throws -> BitLockerInfo {
        let p = try EngineProcess(arguments: ["info", "/dev/fd/3"], deviceFD: deviceFD, credential: nil)
        var result: Result<BitLockerInfo, EngineError>?
        for await ev in p.events {
            if let info = ev.bitlocker { result = .success(info) }
            else if let id = ev.error { result = .failure(EngineError(id: id, message: ev.message ?? id)) }
        }
        _ = await p.waitForExit()
        switch result {
        case .success(let info): return info
        case .failure(let e): throw e
        case nil: throw EngineError(id: "internal", message: p.diagnostics.isEmpty ? "The engine stopped unexpectedly." : p.diagnostics)
        }
    }

    /// Unlocks read-only and runs the NTFS safety checks.
    static func check(deviceFD: Int32, credential: Credential?) async throws -> FileSystemState {
        let p = try EngineProcess(arguments: ["check", "/dev/fd/3"], deviceFD: deviceFD, credential: credential)
        var result: Result<FileSystemState, EngineError>?
        for await ev in p.events {
            if let st = ev.fileSystem, ev.error == nil { result = .success(st) }
            else if let id = ev.error { result = .failure(EngineError(id: id, message: ev.message ?? id)) }
        }
        _ = await p.waitForExit()
        switch result {
        case .success(let st): return st
        case .failure(let e): throw e
        case nil: throw EngineError(id: "internal", message: p.diagnostics.isEmpty ? "The engine stopped unexpectedly." : p.diagnostics)
        }
    }

    /// Starts a mount. Returns once the volume is mounted (or failed), with
    /// the process left running to serve the file system. Later events
    /// ("unmounted") are logged by the engine; callers watch the process exit.
    static func mount(deviceFD: Int32, deviceName: String, mountpoint: String,
                      volumeName: String, readWrite: Bool, image: Bool, repair: Bool = false,
                      credential: Credential?) async throws -> (EngineProcess, EngineEvent) {
        var args = [image ? "mount-image" : "mount", "--device-name", deviceName, "--volname", volumeName]
        if repair { args.append("--repair") } else if readWrite { args.append("--rw") }
        args += ["/dev/fd/3", mountpoint]
        let p = try EngineProcess(arguments: args, deviceFD: deviceFD, credential: credential)
        var it = p.events.makeAsyncIterator()
        while let ev = await it.next() {
            switch ev.event {
            case "mounted":
                return (p, ev)
            case "mount_failed", "error":
                _ = await p.waitForExit()
                throw EngineError(id: ev.error ?? "mount_failed", message: ev.message ?? "Mounting failed.", fileSystem: ev.fileSystem)
            default:
                continue
            }
        }
        let status = await p.waitForExit()
        throw EngineError(id: "engine_crashed",
                          message: "The engine stopped before mounting (status \(status)). \(p.diagnostics)")
    }
}
