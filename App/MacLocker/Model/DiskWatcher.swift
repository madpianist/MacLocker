// MacLocker - watches attached disks through DiskArbitration.
// SPDX-License-Identifier: GPL-2.0-or-later

import DiskArbitration
import Foundation

/// A partition (or partitionless disk) that could hold a BitLocker volume.
nonisolated struct DiskInfo: Identifiable, Equatable, Sendable {
    var id: String { bsdName }
    let bsdName: String
    let wholeDiskBSDName: String
    let mediaName: String
    let deviceModel: String
    let size: Int64
    let isInternal: Bool
    let isEjectable: Bool
    let mediaUUID: String?
    let contentType: String

    /// Stable key for remembering a credential: the partition's UUID when it
    /// has one, else the device model plus size.
    var rememberKey: String {
        mediaUUID ?? "\(deviceModel)-\(size)"
    }

    var displayName: String {
        let model = deviceModel.trimmingCharacters(in: .whitespaces)
        if !model.isEmpty { return model }
        let media = mediaName.trimmingCharacters(in: .whitespaces)
        return media.isEmpty ? bsdName : media
    }
}

/// Reports partitions that macOS left unmounted and whose type could be
/// BitLocker. The app then asks the helper whether each one really is.
nonisolated final class DiskWatcher: @unchecked Sendable {
    private let session: DASession
    private let queue = DispatchQueue(label: "com.maclocker.diskwatcher")
    private var disks: [String: DiskInfo] = [:]
    private let onChange: @Sendable ([DiskInfo]) -> Void

    /// Partition types BitLocker volumes use. BitLocker To Go on a stick
    /// with no partition table shows up as a whole disk with empty content.
    private static let candidateContent: Set<String> = [
        "Microsoft Basic Data", "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7",
        "Windows_NTFS", "DOS_FAT_32", "DOS_FAT_16", "Windows_FAT_32", "Windows_FAT_16",
        "",
    ]

    init(onChange: @escaping @Sendable ([DiskInfo]) -> Void) {
        self.session = DASessionCreate(kCFAllocatorDefault)!
        self.onChange = onChange
    }

    func start() {
        DASessionSetDispatchQueue(session, queue)
        let context = Unmanaged.passUnretained(self).toOpaque()
        DARegisterDiskAppearedCallback(session, nil, { disk, context in
            Unmanaged<DiskWatcher>.fromOpaque(context!).takeUnretainedValue().update(disk)
        }, context)
        DARegisterDiskDescriptionChangedCallback(session, nil, nil, { disk, _, context in
            Unmanaged<DiskWatcher>.fromOpaque(context!).takeUnretainedValue().update(disk)
        }, context)
        DARegisterDiskDisappearedCallback(session, nil, { disk, context in
            Unmanaged<DiskWatcher>.fromOpaque(context!).takeUnretainedValue().remove(disk)
        }, context)
    }

    private func update(_ disk: DADisk) {
        guard let bsd = DADiskGetBSDName(disk).map({ String(cString: $0) }) else { return }
        guard let desc = DADiskCopyDescription(disk) as? [CFString: Any] else { return }

        let mounted = desc[kDADiskDescriptionVolumePathKey] != nil
        let content = desc[kDADiskDescriptionMediaContentKey] as? String ?? ""
        let isWhole = desc[kDADiskDescriptionMediaWholeKey] as? Bool ?? false
        let isLeaf = desc[kDADiskDescriptionMediaLeafKey] as? Bool ?? true
        let isNetwork = desc[kDADiskDescriptionVolumeNetworkKey] as? Bool ?? false
        let protocolName = desc[kDADiskDescriptionDeviceProtocolKey] as? String ?? ""

        // Skip what is mounted (so not locked BitLocker), synthesized APFS
        // containers, partition-table wholes, and anything that is not a leaf.
        let candidate = !mounted && !isNetwork && isLeaf
            && Self.candidateContent.contains(content)
            && !(isWhole && !content.isEmpty)
            && protocolName != "Virtual Interface"

        var whole = bsd
        if let wholeDisk = DADiskCopyWholeDisk(disk), let name = DADiskGetBSDName(wholeDisk) {
            whole = String(cString: name)
        }

        let info = DiskInfo(
            bsdName: bsd,
            wholeDiskBSDName: whole,
            mediaName: desc[kDADiskDescriptionMediaNameKey] as? String ?? "",
            deviceModel: desc[kDADiskDescriptionDeviceModelKey] as? String ?? "",
            size: (desc[kDADiskDescriptionMediaSizeKey] as? NSNumber)?.int64Value ?? 0,
            isInternal: desc[kDADiskDescriptionDeviceInternalKey] as? Bool ?? false,
            isEjectable: desc[kDADiskDescriptionMediaEjectableKey] as? Bool
                ?? desc[kDADiskDescriptionMediaRemovableKey] as? Bool ?? false,
            mediaUUID: (desc[kDADiskDescriptionMediaUUIDKey] as! CFUUID?).map {
                CFUUIDCreateString(kCFAllocatorDefault, $0) as String
            },
            contentType: content
        )

        let old = disks[bsd]
        if candidate { disks[bsd] = info } else { disks[bsd] = nil }
        if old != disks[bsd] { publish() }
    }

    private func remove(_ disk: DADisk) {
        guard let bsd = DADiskGetBSDName(disk).map({ String(cString: $0) }) else { return }
        if disks.removeValue(forKey: bsd) != nil { publish() }
    }

    private func publish() {
        onChange(disks.values.sorted { $0.bsdName.localizedStandardCompare($1.bsdName) == .orderedAscending })
    }
}

/// Keeps other programs (Disk Utility, Finder) from ejecting a disk while a
/// BitLocker volume on it is mounted, so ejecting goes through MacLocker.
nonisolated final class EjectGuard: @unchecked Sendable {
    private let session: DASession
    private let queue = DispatchQueue(label: "com.maclocker.ejectguard")
    private let lock = NSLock()
    private var guarded: Set<String> = []   // whole-disk BSD names

    init() {
        session = DASessionCreate(kCFAllocatorDefault)!
        DASessionSetDispatchQueue(session, queue)
        let context = Unmanaged.passUnretained(self).toOpaque()
        DARegisterDiskEjectApprovalCallback(session, nil, { disk, context in
            let me = Unmanaged<EjectGuard>.fromOpaque(context!).takeUnretainedValue()
            guard let name = DADiskGetBSDName(disk).map({ String(cString: $0) }),
                  me.isGuarded(name) else { return nil }
            let message = "A BitLocker volume on this drive is open in MacLocker. Eject it from MacLocker so its data is written safely."
            return Unmanaged.passRetained(DADissenterCreate(kCFAllocatorDefault,
                DAReturn(kDAReturnExclusiveAccess), message as CFString))
        }, context)
    }

    private func isGuarded(_ name: String) -> Bool {
        lock.withLock { guarded.contains(name) }
    }

    func guardDisk(_ wholeBSDName: String) {
        lock.withLock { _ = guarded.insert(wholeBSDName) }
    }

    func releaseDisk(_ wholeBSDName: String) {
        lock.withLock { _ = guarded.remove(wholeBSDName) }
    }

    /// Ejects the whole disk once nothing of ours is mounted on it.
    func eject(wholeBSDName: String) async -> String? {
        releaseDisk(wholeBSDName)
        return await withCheckedContinuation { cont in
            guard let disk = DADiskCreateFromBSDName(kCFAllocatorDefault, session, wholeBSDName) else {
                return cont.resume(returning: "The drive is no longer attached.")
            }
            final class Box { let c: CheckedContinuation<String?, Never>; init(_ c: CheckedContinuation<String?, Never>) { self.c = c } }
            let box = Unmanaged.passRetained(Box(cont)).toOpaque()
            DADiskEject(disk, DADiskEjectOptions(kDADiskEjectOptionDefault), { _, dissenter, ctx in
                let box = Unmanaged<Box>.fromOpaque(ctx!).takeRetainedValue()
                if let dissenter, let status = DADissenterGetStatusString(dissenter) {
                    box.c.resume(returning: status as String)
                } else if dissenter != nil {
                    box.c.resume(returning: "macOS could not eject the drive.")
                } else {
                    box.c.resume(returning: nil)
                }
            }, box)
        }
    }
}
