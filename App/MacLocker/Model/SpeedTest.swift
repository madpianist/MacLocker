// MacLocker - a simple sequential read/write speed test on a mounted volume.
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation

nonisolated struct SpeedTestResult: Equatable, Sendable {
    var writeMBps: Double?
    var readMBps: Double?
    var bytesTested: Int64
    /// What the read figure measured: a test file, or existing files on a read-only volume.
    var readSource: String
}

nonisolated enum SpeedTestError: LocalizedError {
    case notEnoughSpace
    case nothingToRead
    case io(String)

    var errorDescription: String? {
        switch self {
        case .notEnoughSpace: "There isn’t enough free space on the drive for a write test."
        case .nothingToRead: "There are no large enough files on the drive to measure read speed."
        case .io(let message): message
        }
    }
}

/// Sequential throughput with the cache bypassed (F_NOCACHE), so the
/// figures reflect the drive and decryption, not memory. Writes are timed
/// up to and including F_FULLFSYNC, so data is really on the drive.
nonisolated enum SpeedTest {
    static let chunk = 8 << 20                 // 8 MiB per I/O
    static let defaultSize: Int64 = 512 << 20  // 512 MiB

    static func run(mountpoint: String, write: Bool,
                    progress: @escaping @Sendable (Double, String) -> Void) async throws -> SpeedTestResult {
        try await Task.detached(priority: .userInitiated) {
            if write {
                return try writeThenRead(mountpoint: mountpoint, progress: progress)
            }
            return try readExisting(mountpoint: mountpoint, progress: progress)
        }.value
    }

    private static func alignedBuffer() -> UnsafeMutableRawPointer {
        var p: UnsafeMutableRawPointer?
        posix_memalign(&p, 4096, chunk)
        arc4random_buf(p!, chunk)   // incompressible
        return p!
    }

    private static func writeThenRead(mountpoint: String,
                                      progress: @Sendable (Double, String) -> Void) throws -> SpeedTestResult {
        var fs = statfs()
        guard statfs(mountpoint, &fs) == 0 else { throw SpeedTestError.io("Cannot read the drive’s free space.") }
        let freeBytes = Int64(fs.f_bavail) * Int64(fs.f_bsize)
        var size = min(defaultSize, freeBytes / 4)
        size -= size % Int64(chunk)
        guard size >= Int64(chunk) * 4 else { throw SpeedTestError.notEnoughSpace }

        let path = (mountpoint as NSString).appendingPathComponent(".maclocker-speedtest-\(UUID().uuidString)")
        let buffer = alignedBuffer()
        defer { free(buffer); unlink(path) }

        // Write
        let wfd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0o600)
        guard wfd >= 0 else { throw SpeedTestError.io("Could not create a test file: \(String(cString: strerror(errno))).") }
        _ = fcntl(wfd, F_NOCACHE, 1)
        var written: Int64 = 0
        let wStart = DispatchTime.now()
        while written < size {
            let n = Darwin.write(wfd, buffer, chunk)
            guard n == chunk else {
                let msg = String(cString: strerror(errno))
                close(wfd)
                throw SpeedTestError.io("Writing failed: \(msg).")
            }
            written += Int64(n)
            progress(Double(written) / Double(size) * 0.5, "Writing…")
        }
        if fcntl(wfd, F_FULLFSYNC) != 0 { fsync(wfd) }
        let wSeconds = seconds(since: wStart)
        close(wfd)

        // Read it back
        let rfd = open(path, O_RDONLY)
        guard rfd >= 0 else { throw SpeedTestError.io("Could not reopen the test file.") }
        _ = fcntl(rfd, F_NOCACHE, 1)
        var read: Int64 = 0
        let rStart = DispatchTime.now()
        while read < size {
            let n = Darwin.read(rfd, buffer, chunk)
            if n <= 0 { break }
            read += Int64(n)
            progress(0.5 + Double(read) / Double(size) * 0.5, "Reading…")
        }
        let rSeconds = seconds(since: rStart)
        close(rfd)

        return SpeedTestResult(writeMBps: mbps(written, wSeconds), readMBps: mbps(read, rSeconds),
                               bytesTested: size, readSource: "test file")
    }

    /// Read-only volumes: read the largest existing files instead.
    private static func readExisting(mountpoint: String,
                                     progress: @Sendable (Double, String) -> Void) throws -> SpeedTestResult {
        progress(0, "Finding files to read…")
        var files: [(String, Int64)] = []
        let keys: [URLResourceKey] = [.isRegularFileKey, .fileSizeKey]
        if let walker = FileManager.default.enumerator(at: URL(fileURLWithPath: mountpoint),
                                                       includingPropertiesForKeys: keys,
                                                       options: [.skipsHiddenFiles, .skipsPackageDescendants]) {
            var seen = 0
            for case let url as URL in walker {
                seen += 1
                if seen > 20_000 { break }   // enough to find large files quickly
                guard let v = try? url.resourceValues(forKeys: Set(keys)), v.isRegularFile == true,
                      let size = v.fileSize, size >= chunk else { continue }
                files.append((url.path, Int64(size)))
            }
        }
        files.sort { $0.1 > $1.1 }
        guard !files.isEmpty else { throw SpeedTestError.nothingToRead }

        let buffer = alignedBuffer()
        defer { free(buffer) }
        let target = defaultSize
        var read: Int64 = 0
        let start = DispatchTime.now()
        for (path, _) in files where read < target {
            let fd = open(path, O_RDONLY)
            guard fd >= 0 else { continue }
            _ = fcntl(fd, F_NOCACHE, 1)
            while read < target {
                let n = Darwin.read(fd, buffer, chunk)
                if n <= 0 { break }
                read += Int64(n)
                progress(Double(read) / Double(target), "Reading…")
            }
            close(fd)
        }
        guard read >= Int64(chunk) else { throw SpeedTestError.nothingToRead }
        return SpeedTestResult(writeMBps: nil, readMBps: mbps(read, seconds(since: start)),
                               bytesTested: read, readSource: "existing files")
    }

    private static func seconds(since start: DispatchTime) -> Double {
        Double(DispatchTime.now().uptimeNanoseconds - start.uptimeNanoseconds) / 1e9
    }

    private static func mbps(_ bytes: Int64, _ seconds: Double) -> Double {
        seconds > 0 ? Double(bytes) / 1_000_000 / seconds : 0
    }
}
