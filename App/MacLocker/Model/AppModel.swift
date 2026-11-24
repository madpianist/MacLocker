// MacLocker - app state: BitLocker volumes and what is mounted.
// SPDX-License-Identifier: GPL-2.0-or-later

import AppKit
import Foundation
import Observation
import os

private let log = Logger(subsystem: "com.maclocker.MacLocker", category: "model")

/// A mounted BitLocker volume.
struct MountState: Equatable {
    var mountpoint: String
    var readWrite: Bool
    var ntfs: NTFSState?
    /// nil when the volume was mounted by an earlier run of the app.
    var enginePID: pid_t?
}

@Observable
final class Volume: Identifiable {
    enum Phase: Equatable {
        case locked
        case working(String)
        case mounted(MountState)
    }

    var id: String { disk.bsdName }
    var disk: DiskInfo
    var info: BitLockerInfo
    var phase: Phase = .locked
    var error: String?
    var hasSavedCredential: Bool

    /// Kept in memory while mounted, so read/write can be switched without
    /// asking again. Wiped when the volume is ejected.
    fileprivate var credential: Credential?
    fileprivate var engine: EngineProcess?

    init(disk: DiskInfo, info: BitLockerInfo) {
        self.disk = disk
        self.info = info
        self.hasSavedCredential = CredentialStore.has(for: disk.rememberKey)
    }

    var mount: MountState? {
        if case .mounted(let m) = phase { return m }
        return nil
    }

    var isBusy: Bool {
        if case .working = phase { return true }
        return false
    }

    var title: String {
        if let label = mount?.ntfs?.label, !label.isEmpty { return label }
        return disk.displayName
    }

    var needsCredential: Bool { !info.protectors.clearKey }
}

@MainActor
@Observable
final class AppModel {
    static let shared = AppModel()

    private(set) var volumes: [Volume] = []
    var selection: Volume.ID?
    private(set) var helperStatus: HelperStatus = HelperClient.shared.status
    private(set) var macFUSEVersion: String? = MacFUSE.installedVersion
    private(set) var scanning = false
    /// Partitions macOS would not let the helper read (Full Disk Access is off).
    private(set) var blockedByPrivacy: Set<String> = []

    /// Partitions we looked at and found not to be BitLocker (or unreadable).
    private var rejected: Set<String> = []
    private var pendingDisks: [String: DiskInfo] = [:]
    private var retryLater: [String: DiskInfo] = [:]
    private var watcher: DiskWatcher?
    private let ejectGuard = EjectGuard()
    private var mountPoll: Timer?

    var isReady: Bool { helperStatus == .ready && MacFUSE.isSupportedVersionInstalled }

    var mountedCount: Int { volumes.filter { $0.mount != nil }.count }

    // MARK: Lifecycle

    func start() {
        guard watcher == nil else { return }
        let watcher = DiskWatcher { disks in
            Task { @MainActor in AppModel.shared.disksChanged(disks) }
        }
        self.watcher = watcher
        watcher.start()

        NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.willSleepNotification, object: nil, queue: .main
        ) { _ in
            Task { @MainActor in AppModel.shared.flushWritableVolumes() }
        }
        mountPoll = Timer.scheduledTimer(withTimeInterval: 3, repeats: true) { _ in
            Task { @MainActor in AppModel.shared.pollMounts() }
        }
        Task { await HelperClient.shared.refreshIfOutdated() }
    }

    func refreshEnvironment() {
        helperStatus = HelperClient.shared.status
        log.notice("Environment: helper \(String(describing: self.helperStatus), privacy: .public), macFUSE \(self.macFUSEVersion ?? "missing", privacy: .public)")
        macFUSEVersion = MacFUSE.installedVersion
        if helperStatus == .ready {
            rejected.removeAll()
            probePending()
        }
    }

    func registerHelper() {
        helperStatus = HelperClient.shared.register()
        if helperStatus == .needsApproval {
            HelperClient.shared.openSystemSettings()
        }
        refreshEnvironment()
    }

    // MARK: Disks

    private func disksChanged(_ disks: [DiskInfo]) {
        log.notice("Candidate partitions: \(disks.map(\.bsdName).joined(separator: ", "), privacy: .public); helper \(String(describing: self.helperStatus), privacy: .public)")
        let present = Set(disks.map(\.bsdName))
        for volume in volumes where !present.contains(volume.id) {
            volumeDisappeared(volume)
        }
        volumes.removeAll { !present.contains($0.id) }
        rejected.formIntersection(present)
        blockedByPrivacy.formIntersection(present)

        pendingDisks = [:]
        for disk in disks {
            if let volume = volumes.first(where: { $0.id == disk.bsdName }) {
                volume.disk = disk
            } else if !rejected.contains(disk.bsdName) {
                pendingDisks[disk.bsdName] = disk
            }
        }
        probePending()
    }

    private func probePending() {
        guard helperStatus == .ready, !pendingDisks.isEmpty else { return }
        let disks = Array(pendingDisks.values)
        pendingDisks.removeAll()
        scanning = true
        Task {
            for disk in disks {
                await probe(disk)
            }
            scanning = false
        }
    }

    private func probe(_ disk: DiskInfo) async {
        do {
            let handle = try await HelperClient.shared.openDevice(bsdName: disk.bsdName, writable: false)
            let info = try await Engine.info(deviceFD: handle.fileDescriptor)
            try? handle.close()
            guard !volumes.contains(where: { $0.id == disk.bsdName }) else { return }
            let volume = Volume(disk: disk, info: info)
            volumes.append(volume)
            volumes.sort { $0.id.localizedStandardCompare($1.id) == .orderedAscending }
            if selection == nil { selection = volume.id }
            adoptExistingMount(volume)
            if volume.mount == nil {
                autoUnlockIfPossible(volume)
            }
        } catch let error as HelperError where error.message == HelperConstants.fullDiskAccessError
                    || error.message.hasSuffix("Operation not permitted.") {
            blockedByPrivacy.insert(disk.bsdName)
            retryLater[disk.bsdName] = disk
            log.notice("\(disk.bsdName, privacy: .public) needs Full Disk Access")
        } catch {
            rejected.insert(disk.bsdName)
            log.notice("\(disk.bsdName, privacy: .public) is not an accessible BitLocker volume: \(error.localizedDescription, privacy: .public)")
        }
    }

    private func probeAgain(_ disk: DiskInfo) async -> Bool {
        await probe(disk)
        return retryLater[disk.bsdName] == nil
    }

    func openFullDiskAccessSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles") {
            NSWorkspace.shared.open(url)
        }
    }

    private func autoUnlockIfPossible(_ volume: Volume) {
        guard Preferences.autoUnlock else { return }
        if let saved = CredentialStore.load(for: volume.disk.rememberKey) {
            unlock(volume, credential: saved, remember: false)
        } else if !volume.needsCredential {
            unlock(volume, credential: nil, remember: false)
        }
    }

    private func volumeDisappeared(_ volume: Volume) {
        if let mount = volume.mount {
            // The drive went away while mounted: the engine will exit on its own.
            log.error("\(volume.id, privacy: .public) disappeared while mounted at \(mount.mountpoint, privacy: .public)")
            ejectGuard.releaseDisk(volume.disk.wholeDiskBSDName)
            Task { await HelperClient.shared.removeMountPoint(path: mount.mountpoint) }
        }
        volume.credential = nil
    }

    // MARK: Unlock and mount

    func unlock(_ volume: Volume, credential: Credential?, remember: Bool) {
        guard !volume.isBusy, volume.mount == nil else { return }
        volume.error = nil
        volume.phase = .working("Unlocking…")
        Task {
            do {
                let check = try await HelperClient.shared.openDevice(bsdName: volume.id, writable: false)
                let ntfs = try await Engine.check(deviceFD: check.fileDescriptor, credential: credential)
                try? check.close()
                if remember, let credential {
                    volume.hasSavedCredential = CredentialStore.save(credential, for: volume.disk.rememberKey,
                                                                     label: ntfs.label.isEmpty ? volume.disk.displayName : ntfs.label)
                }
                volume.credential = credential
                let wantWrite = Preferences.autoWritable && ntfs.writable
                try await mount(volume, readWrite: wantWrite, label: ntfs.label)
            } catch {
                volume.phase = .locked
                volume.credential = nil
                volume.error = Messages.describe(error)
            }
        }
    }

    private func mount(_ volume: Volume, readWrite: Bool, label: String) async throws {
        volume.phase = .working(readWrite ? "Mounting with read/write access…" : "Mounting read-only…")
        let device = try await HelperClient.shared.openDevice(bsdName: volume.id, writable: readWrite)
        defer { try? device.close() }
        let name = MountPointName.sanitize(label.isEmpty ? volume.disk.displayName : label)
        let mountpoint = try await HelperClient.shared.prepareMountPoint(name: name)

        let started: (EngineProcess, EngineEvent)
        do {
            started = try await Engine.mount(deviceFD: device.fileDescriptor,
                                             deviceName: "/dev/r\(volume.id)",
                                             mountpoint: mountpoint,
                                             volumeName: name,
                                             readWrite: readWrite,
                                             credential: volume.credential)
        } catch {
            await HelperClient.shared.removeMountPoint(path: mountpoint)
            throw error
        }
        let (process, event) = started
        volume.engine = process
        ejectGuard.guardDisk(volume.disk.wholeDiskBSDName)
        volume.phase = .mounted(MountState(mountpoint: event.mountpoint ?? mountpoint,
                                           readWrite: event.mode == "rw",
                                           ntfs: event.ntfs,
                                           enginePID: process.pid))
        log.info("Mounted \(volume.id, privacy: .public) at \(mountpoint, privacy: .public) (\(event.mode ?? "?", privacy: .public))")
        watchEngine(volume, process: process, mountpoint: mountpoint)
    }

    private func watchEngine(_ volume: Volume, process: EngineProcess, mountpoint: String) {
        Task {
            let status = await process.waitForExit()
            // Only react if this engine is still the volume's current one
            // (switching read/write replaces it).
            guard volume.engine === process else { return }
            volume.engine = nil
            ejectGuard.releaseDisk(volume.disk.wholeDiskBSDName)
            await HelperClient.shared.removeMountPoint(path: mountpoint)
            if case .mounted = volume.phase {
                volume.phase = .locked
                volume.credential = nil
                if status != 0 {
                    volume.error = "The volume closed unexpectedly (engine status \(status)). \(process.diagnostics)"
                }
            }
        }
    }

    // MARK: Read/write switching

    func setWritable(_ volume: Volume, _ writable: Bool) {
        guard let mount = volume.mount, mount.readWrite != writable else { return }
        if writable, let blocker = mount.ntfs?.writeBlocker {
            volume.error = Messages.writeBlocker(blocker)
            return
        }
        guard volume.credential != nil || !volume.needsCredential else {
            volume.error = "Lock and unlock the volume again to change its access."
            return
        }
        let label = mount.ntfs?.label ?? ""
        volume.error = nil
        Task {
            do {
                try await unmount(volume, mount: mount)
                try await self.mount(volume, readWrite: writable, label: label)
            } catch {
                volume.error = Messages.describe(error)
                // Fall back to a read-only mount so the data stays reachable.
                if writable, volume.mount == nil {
                    try? await self.mount(volume, readWrite: false, label: label)
                }
                if volume.mount == nil { volume.phase = .locked }
            }
        }
    }

    // MARK: Eject

    func eject(_ volume: Volume, ejectDrive: Bool, force: Bool = false) {
        guard let mount = volume.mount else {
            if ejectDrive { ejectWholeDisk(volume) }
            return
        }
        volume.error = nil
        Task {
            do {
                try await unmount(volume, mount: mount, force: force)
                volume.phase = .locked
                volume.credential = nil
                if ejectDrive { ejectWholeDisk(volume) }
            } catch let error as UnmountError where error.busy {
                volume.phase = .mounted(mount)
                volume.error = "Some files on “\(volume.title)” are still open. Close them and try again, or force the eject."
            } catch {
                volume.phase = .mounted(mount)
                volume.error = Messages.describe(error)
            }
        }
    }

    private func ejectWholeDisk(_ volume: Volume) {
        guard volume.disk.isEjectable || !volume.disk.isInternal else { return }
        let whole = volume.disk.wholeDiskBSDName
        Task {
            if let problem = await ejectGuard.eject(wholeBSDName: whole) {
                volume.error = "The volume is closed, but macOS could not eject the drive: \(problem)"
            }
        }
    }

    struct UnmountError: LocalizedError {
        let busy: Bool
        let message: String
        var errorDescription: String? { message }
    }

    /// Unmounts and waits until the engine has flushed and exited.
    private func unmount(_ volume: Volume, mount: MountState, force: Bool = false) async throws {
        volume.phase = .working("Writing changes and closing…")
        let process = volume.engine
        volume.engine = nil   // the watcher must not treat this as unexpected

        if Darwin.unmount(mount.mountpoint, force ? MNT_FORCE : 0) != 0 {
            let err = errno
            if err == EBUSY {
                volume.engine = process
                throw UnmountError(busy: true, message: "busy")
            }
            if err != EINVAL && err != ENOENT {   // EINVAL: no longer mounted
                volume.engine = process
                throw UnmountError(busy: false, message: "Could not unmount: \(String(cString: strerror(err))).")
            }
        }

        if let process {
            let finished = await withTaskGroup(of: Bool.self) { group in
                group.addTask { _ = await process.waitForExit(); return true }
                group.addTask { try? await Task.sleep(for: .seconds(60)); return false }
                let first = await group.next() ?? false
                group.cancelAll()
                return first
            }
            if !finished {
                log.error("Engine \(process.pid) did not exit after unmount; terminating")
                process.terminate()
            }
        } else if let pid = mount.enginePID {
            // Mounted by an earlier run: wait for that engine to exit.
            for _ in 0..<600 where kill(pid, 0) == 0 {
                try? await Task.sleep(for: .milliseconds(100))
            }
        }
        ejectGuard.releaseDisk(volume.disk.wholeDiskBSDName)
        await HelperClient.shared.removeMountPoint(path: mount.mountpoint)
    }

    // MARK: Mount table

    /// Picks up a volume that an earlier run of the app mounted (the engine
    /// keeps serving it if the app quits).
    private func adoptExistingMount(_ volume: Volume) {
        guard let entry = MountTable.entry(forBSDName: volume.id) else { return }
        ejectGuard.guardDisk(volume.disk.wholeDiskBSDName)
        volume.phase = .mounted(MountState(mountpoint: entry.mountpoint,
                                           readWrite: !entry.readOnly,
                                           ntfs: nil,
                                           enginePID: entry.pid))
    }

    private func pollMounts() {
        for volume in volumes {
            guard let mount = volume.mount, volume.engine == nil else { continue }
            if !MountTable.isMounted(mount.mountpoint) {
                ejectGuard.releaseDisk(volume.disk.wholeDiskBSDName)
                Task { await HelperClient.shared.removeMountPoint(path: mount.mountpoint) }
                volume.phase = .locked
            }
        }
        if helperStatus != HelperClient.shared.status || macFUSEVersion != MacFUSE.installedVersion {
            refreshEnvironment()
        }
        // Full Disk Access takes effect without a restart: keep retrying.
        if !retryLater.isEmpty && helperStatus == .ready && !scanning {
            let disks = retryLater
            retryLater.removeAll()
            Task {
                for disk in disks.values {
                    if await probeAgain(disk) { blockedByPrivacy.remove(disk.bsdName) }
                }
            }
        }
    }

    /// Before sleep, push everything written so far to the drive itself.
    private func flushWritableVolumes() {
        for volume in volumes {
            guard let mount = volume.mount, mount.readWrite else { continue }
            let fd = open(mount.mountpoint, O_RDONLY)
            if fd >= 0 {
                if fcntl(fd, F_FULLFSYNC) != 0 { fsync(fd) }
                close(fd)
            }
        }
    }

    func forgetSavedCredential(_ volume: Volume) {
        CredentialStore.delete(for: volume.disk.rememberKey)
        volume.hasSavedCredential = false
    }

    func openInFinder(_ volume: Volume) {
        guard let mount = volume.mount else { return }
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: mount.mountpoint)])
    }
}

// MARK: - Mount table

/// Finds volumes served by a running maclocker-fs. FSKit mounts report
/// "macfuse://<uuid>" as their source, so the engine's own arguments
/// (--device-name and the mount point) identify which drive it serves.
enum MountTable {
    struct Entry {
        let pid: pid_t
        let mountpoint: String
        let readOnly: Bool
    }

    static func entry(forBSDName bsdName: String) -> Entry? {
        for pid in enginePIDs() {
            let args = processArguments(pid)
            guard args.count >= 3, args[1] == "mount",
                  let i = args.firstIndex(of: "--device-name"), i + 1 < args.count,
                  args[i + 1] == "/dev/r\(bsdName)",
                  let mountpoint = args.last,
                  let fs = mountedFileSystem(at: mountpoint) else { continue }
            return Entry(pid: pid, mountpoint: mountpoint,
                         readOnly: (fs.f_flags & UInt32(MNT_RDONLY)) != 0)
        }
        return nil
    }

    static func isMounted(_ mountpoint: String) -> Bool {
        mountedFileSystem(at: mountpoint) != nil
    }

    private static func mountedFileSystem(at path: String) -> statfs? {
        var fs = statfs()
        guard let real = realpath(path, nil) else { return nil }
        defer { free(real) }
        guard statfs(real, &fs) == 0 else { return nil }
        let on = withUnsafeBytes(of: &fs.f_mntonname) { cString($0) }
        let type = withUnsafeBytes(of: &fs.f_fstypename) { cString($0) }
        return on == String(cString: real) && type.contains("fuse") ? fs : nil
    }

    private static func cString(_ raw: UnsafeRawBufferPointer) -> String {
        String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
    }

    private static func enginePIDs() -> [pid_t] {
        let count = proc_listallpids(nil, 0)
        guard count > 0 else { return [] }
        var pids = [pid_t](repeating: 0, count: Int(count) * 2)
        let n = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.size))
        return pids.prefix(Int(max(n, 0))).filter { pid in
            guard pid > 0 else { return false }
            var path = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
            guard proc_pidpath(pid, &path, UInt32(path.count)) > 0 else { return false }
            return String(decoding: path.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
                .hasSuffix("/maclocker-fs")
        }
    }

    private static func processArguments(_ pid: pid_t) -> [String] {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > 0 else { return [] }
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 3, &buffer, &size, nil, 0) == 0, size > 4 else { return [] }
        let argc = buffer.withUnsafeBytes { $0.load(as: Int32.self) }
        let parts = buffer[4..<size].split(separator: 0, omittingEmptySubsequences: true)
        // parts[0] is the executable path, then argv.
        return parts.dropFirst().prefix(Int(argc)).map { String(decoding: $0, as: UTF8.self) }
    }
}
