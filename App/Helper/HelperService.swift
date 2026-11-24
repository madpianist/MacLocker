// MacLocker privileged helper: the operations that need root.
// SPDX-License-Identifier: GPL-2.0-or-later

import DiskArbitration
import Foundation

final class HelperService: NSObject, MacLockerHelperProtocol, @unchecked Sendable {
    private let clientUID: uid_t

    init(clientUID: uid_t) {
        self.clientUID = clientUID
    }

    func version(reply: @escaping @Sendable (String) -> Void) {
        reply(HelperConstants.version)
    }

    // MARK: - Devices

    func openDevice(bsdName: String, writable: Bool,
                    reply: @escaping @Sendable (FileHandle?, String?) -> Void) {
        guard bsdName.wholeMatch(of: /disk[0-9]+(s[0-9]+)?/) != nil else {
            return reply(nil, "Invalid device name.")
        }
        if let mountPath = Self.mountedPath(bsdName: bsdName) {
            return reply(nil, "macOS has \(bsdName) mounted at \(mountPath); it is not a locked BitLocker volume.")
        }

        // The block device, not /dev/rdisk: dislocker reads metadata at
        // offsets and sizes that are not sector-aligned, which raw devices reject.
        let path = "/dev/\(bsdName)"
        var flags = writable ? O_RDWR : O_RDONLY
        flags |= O_CLOEXEC
        var fd = open(path, flags | (writable ? (O_EXLOCK | O_NONBLOCK) : 0))
        if fd < 0 && writable && (errno == EOPNOTSUPP || errno == ENOTSUP) {
            fd = open(path, flags)
        }
        guard fd >= 0 else {
            let err = errno
            if err == EWOULDBLOCK || err == EBUSY {
                return reply(nil, "Another program is using \(bsdName).")
            }
            if err == EPERM {
                // macOS privacy protection for external disks.
                return reply(nil, HelperConstants.fullDiskAccessError)
            }
            return reply(nil, "Could not open \(bsdName): \(String(cString: strerror(err))).")
        }
        if writable {
            // The lock was only needed to fail fast; the engine does blocking I/O.
            _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK)
        }

        // Only ever hand out BitLocker volumes, never an arbitrary disk.
        var sector = [UInt8](repeating: 0, count: 4096)
        let n = sector.withUnsafeMutableBytes { pread(fd, $0.baseAddress, 4096, 0) }
        guard n >= 512, BitLockerSignature.matches(Array(sector[0..<512])) else {
            close(fd)
            return reply(nil, "\(bsdName) is not a BitLocker volume.")
        }
        reply(FileHandle(fileDescriptor: fd, closeOnDealloc: true), nil)
    }

    private static func mountedPath(bsdName: String) -> String? {
        guard let session = DASessionCreate(kCFAllocatorDefault),
              let disk = DADiskCreateFromBSDName(kCFAllocatorDefault, session, bsdName),
              let desc = DADiskCopyDescription(disk) as? [CFString: Any],
              let url = desc[kDADiskDescriptionVolumePathKey] as? URL else {
            return nil
        }
        return url.path
    }

    // MARK: - Mount points

    func prepareMountPoint(name: String, reply: @escaping @Sendable (String?, String?) -> Void) {
        let base = MountPointName.sanitize(name)
        guard let pw = getpwuid(clientUID) else {
            return reply(nil, "Unknown user.")
        }
        let gid = pw.pointee.pw_gid
        for index in 1...99 {
            let candidate = index == 1 ? base : "\(base) \(index)"
            let path = "/Volumes/\(candidate)"
            if mkdir(path, 0o755) == 0 {
                guard chown(path, clientUID, gid) == 0 else {
                    let err = String(cString: strerror(errno))
                    rmdir(path)
                    return reply(nil, "Could not prepare \(path): \(err).")
                }
                return reply(path, nil)
            }
            if errno != EEXIST {
                return reply(nil, "Could not create \(path): \(String(cString: strerror(errno))).")
            }
        }
        reply(nil, "Too many volumes named \(base).")
    }

    func removeMountPoint(path: String, reply: @escaping @Sendable (String?) -> Void) {
        let url = URL(fileURLWithPath: path).standardizedFileURL
        guard url.deletingLastPathComponent().path == "/Volumes", !url.lastPathComponent.isEmpty else {
            return reply("Refusing to remove \(path).")
        }
        var st = stat()
        guard lstat(url.path, &st) == 0 else { return reply(nil) }   // already gone
        guard (st.st_mode & S_IFMT) == S_IFDIR, st.st_uid == clientUID else {
            return reply("Refusing to remove \(path).")
        }
        var fs = statfs()
        if statfs(url.path, &fs) == 0 {
            let mountedOn = withUnsafeBytes(of: &fs.f_mntonname) { String(cString: $0.bindMemory(to: CChar.self).baseAddress!) }
            if mountedOn == url.path {
                return reply("\(path) is still mounted.")
            }
        }
        if rmdir(url.path) != 0 {
            return reply("Could not remove \(path): \(String(cString: strerror(errno))).")
        }
        reply(nil)
    }
}
