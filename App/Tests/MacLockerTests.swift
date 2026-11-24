// SPDX-License-Identifier: GPL-2.0-or-later
import Foundation
import Testing
@testable import MacLocker

struct CredentialTests {
    @Test func formatsRecoveryKeyInGroupsOfSix() {
        let digits = String(repeating: "123456", count: 8)
        #expect(Credential.formatRecoveryKey(digits) == Array(repeating: "123456", count: 8).joined(separator: "-"))
        #expect(Credential.formatRecoveryKey("12 34-56a7") == "123456-7")
        #expect(Credential.formatRecoveryKey(digits + "999").filter(\.isNumber).count == 48)
    }

    @Test func recoveryKeyCompleteness() {
        #expect(Credential.isCompleteRecoveryKey(String(repeating: "1", count: 48)))
        #expect(!Credential.isCompleteRecoveryKey(String(repeating: "1", count: 47)))
    }

    @Test func enginePayloadFormat() {
        let payload = Credential(kind: .recovery, secret: "111111").enginePayload()
        #expect(String(decoding: payload, as: UTF8.self) == "recovery\n111111\n")
    }
}

struct MountPointNameTests {
    @Test func sanitizes() {
        #expect(MountPointName.sanitize("My Drive") == "My Drive")
        #expect(MountPointName.sanitize("a/b:c") == "a-b-c")
        #expect(MountPointName.sanitize("../etc") == "-etc")
        #expect(MountPointName.sanitize("  ") == "BitLocker")
        #expect(MountPointName.sanitize(".hidden") == "hidden")
        #expect(MountPointName.sanitize(String(repeating: "é", count: 60)).utf8.count <= 64)
    }
}

struct BitLockerSignatureTests {
    @Test func recognizesFVESignature() {
        var sector = [UInt8](repeating: 0, count: 512)
        sector.replaceSubrange(3..<11, with: Array("-FVE-FS-".utf8))
        #expect(BitLockerSignature.matches(sector))
    }

    @Test func recognizesToGoGUID() {
        var sector = [UInt8](repeating: 0, count: 512)
        sector.replaceSubrange(3..<11, with: Array("MSWIN4.1".utf8))
        sector.replaceSubrange(0x1a8..<0x1b8, with: BitLockerSignature.informationGUID)
        #expect(BitLockerSignature.matches(sector))
    }

    @Test func rejectsPlainNTFS() {
        var sector = [UInt8](repeating: 0, count: 512)
        sector.replaceSubrange(3..<11, with: Array("NTFS    ".utf8))
        #expect(!BitLockerSignature.matches(sector))
        #expect(!BitLockerSignature.matches([]))
    }
}

struct EngineEventTests {
    @Test func decodesMountedEvent() throws {
        let json = #"{"event":"mounted","mountpoint":"/Volumes/X","mode":"ro","pid":42,"file_system":{"type":"ntfs","label":"X","major_version":3,"minor_version":1,"total_bytes":10,"free_bytes":5,"dirty":false,"hibernated":true,"windows_cached":false,"journal_unclean":false,"check_failed":false,"writable":false,"write_blocker":"hibernated"}}"#
        let ev = try EngineEvent.decoder.decode(EngineEvent.self, from: Data(json.utf8))
        #expect(ev.event == "mounted")
        #expect(ev.fileSystem?.hibernated == true)
        #expect(ev.fileSystem?.writeBlocker == "hibernated")
        #expect(ev.pid == 42)
    }

    @Test func decodesInfoEvent() throws {
        let json = #"{"event":"info","bitlocker":{"version":2,"encryption":"XTS-AES-128","state":"encrypted","state_safe":true,"volume_size":67108864,"sector_size":512,"protectors":{"password":true,"recovery_password":true,"startup_key":false,"tpm":false,"clear_key":false}}}"#
        let ev = try EngineEvent.decoder.decode(EngineEvent.self, from: Data(json.utf8))
        #expect(ev.bitlocker?.protectors.recoveryPassword == true)
        #expect(ev.bitlocker?.encryption == "XTS-AES-128")
    }
}

struct SpeedTestTests {
    @Test func writeThenReadOnAScratchFolder() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("speedtest-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let r = try await SpeedTest.run(mountpoint: dir.path, write: true) { _, _ in }
        #expect((r.writeMBps ?? 0) > 0)
        #expect((r.readMBps ?? 0) > 0)
        let leftovers = try FileManager.default.contentsOfDirectory(atPath: dir.path)
        #expect(leftovers.isEmpty, "test file must be deleted")
    }

    @Test func readOnlyNeedsExistingFiles() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("speedtest-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        await #expect(throws: SpeedTestError.self) {
            _ = try await SpeedTest.run(mountpoint: dir.path, write: false) { _, _ in }
        }
        try Data(count: 20 << 20).write(to: dir.appendingPathComponent("big.bin"))
        let r = try await SpeedTest.run(mountpoint: dir.path, write: false) { _, _ in }
        #expect(r.writeMBps == nil)
        #expect(r.bytesTested == 20 << 20)
    }
}
