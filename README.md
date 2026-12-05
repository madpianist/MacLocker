# MacLocker

[![CI](https://github.com/madpianist/MacLocker/actions/workflows/ci.yml/badge.svg)](https://github.com/madpianist/MacLocker/actions/workflows/ci.yml)

MacLocker opens Windows BitLocker drives on a Mac, with read/write access, from a menu bar icon and a small app window.
It is free and open source software, licensed under the GPL (version 2 or later).

- Unlock with the drive's password or its 48-digit recovery key, optionally saved in your Keychain.
- NTFS, exFAT and FAT drives are supported.
- Drives always open read-only first.
- Writing is allowed only after MacLocker confirms that Windows closed the drive cleanly (see [Safety](#safety)).
- Ejecting from MacLocker or Finder writes everything to the drive before it is released.

## Requirements

- macOS 27 or later, on Apple silicon or Intel.
- [macFUSE](https://macfuse.github.io) 5.5 or later.
  MacLocker uses macFUSE's FSKit backend, so no kernel extension and no Recovery-mode security change are needed.

### Installing macFUSE

1. Download the latest release from [macfuse.github.io](https://macfuse.github.io) (or run `brew install --cask macfuse`) and run the installer.
2. Open System Settings, go to General, then Login Items & Extensions, then File System Extensions, and turn on macFUSE.
3. Start MacLocker.
   Its setup screen checks macFUSE and walks you through the two one-time approvals MacLocker needs: its helper (in Login Items) and Full Disk Access.

## Safety

BitLocker drives usually hold data that matters, so MacLocker is deliberately conservative.

- **Read-only first.**
  Every drive mounts read-only.
  You can switch to read/write only when every safety check passes.
- **Hibernated Windows and Fast Startup.**
  When Windows hibernates, or shuts down with Fast Startup (the default on Windows 10 and 11), it keeps the drive's file system open and expects to find it unchanged when it resumes.
  Writing to such a drive from another computer can corrupt it.
  MacLocker detects this and keeps the drive read-only.
  To fix it, start Windows and shut it down fully: hold Shift while you click Shut Down, or turn Fast Startup off with `powercfg /h off`.
- **Dirty volumes.**
  A drive that was unplugged without ejecting, or that Windows marked as needing a check, stays read-only.
  For NTFS, MacLocker also refuses to write while the NTFS journal holds unfinished changes.
  Run `chkdsk /f` on the drive in Windows to fix it.
  For exFAT and FAT drives, MacLocker can also run macOS's own file system checker from the app.
- **Encryption in progress.**
  Volumes that Windows is still encrypting or decrypting are refused until Windows finishes.
- **Ejecting.**
  Always eject from MacLocker or Finder before unplugging.
  MacLocker flushes the file system and the drive's cache before releasing it, and keeps Disk Utility from ejecting the drive out from under an open volume.

Back up anything important before writing to a drive with any third-party file system software, including this one.

## How it works

```
 MacLocker.app (SwiftUI, runs as you)
   │  DiskArbitration: finds BitLocker partitions, guards eject
   │  XPC ───────────► MacLockerHelper (launchd daemon, root)
   │                     opens /dev/diskNsM only if it holds a BitLocker volume,
   │                     creates/removes the mount point folder in /Volumes
   │  device fd + credential (stdin)
   ▼
 maclocker-fs (one process per mounted volume, runs as you)
   libdislocker ── BitLocker sector decryption/encryption (CommonCrypto AES)
   libntfs-3g   ── NTFS
   macFUSE (FSKit backend) ── serves the volume to Finder
```

For NTFS, decryption and the file system run in one process, so there is a single user-space hop between Finder and the disk, and the unmount order is fixed: NTFS closes and marks the volume clean, then the device is flushed with `F_FULLFSYNC`, then the descriptor is released.

For exFAT and FAT, `maclocker-fs` serves the decrypted volume as a single image file on a hidden macFUSE mount, and macOS's own exFAT or FAT driver mounts that image.

The engine keeps serving a volume if the app quits, and the app reconnects to it when it starts again.

The helper is deliberately tiny: it never sees credentials or file data, and it refuses any device whose first sector is not BitLocker.

## Building

You need Xcode 27, CMake and [XcodeGen](https://github.com/yonaskolb/XcodeGen):

```bash
brew install cmake xcodegen
```

```bash
make app
```

The app is built into `build/xcode/Build/Products/Release/MacLocker.app`.
Building does not need macFUSE installed: `scripts/fetch-macfuse-sdk.sh` extracts its headers and library from the official release.

The privileged helper only registers when the app is signed with a real Apple identity.
Copy `App/Config/Signing.xcconfig.example` to `App/Config/Signing.xcconfig` and set your team.
Without it the app is ad-hoc signed, which is enough for working on the UI and the engine.

## Tests

```bash
make test
```

- `Engine/tests/run-engine-tests.sh` builds BitLocker test images (AES-CBC with diffuser, and XTS-AES-128) from a public test image, holding NTFS, exFAT, FAT32, FAT16 and FAT12 file systems.
  For each file system it checks detection and the write-safety checks (clean, dirty, and for NTFS hibernated), read/write round trips through macFUSE and remounting, and that a volume refused for writing is left byte-for-byte unchanged.
  It also checks unlocking, wrong-credential handling, Unicode names and extended attributes.
  Mount tests run only when the macFUSE file system extension is turned on, so CI covers everything else.
- dislocker's crypto test vectors and the IEEE 1619 XTS vectors run against the CommonCrypto backend.
- `App/Tests` covers credential formatting, BitLocker detection, mount point naming and engine event decoding, and renders the main views to `build/snapshots/` for review.

## Layout

| Path | What |
| --- | --- |
| `App/` | SwiftUI app, privileged helper, XcodeGen project |
| `Engine/` | `maclocker-fs`: the C engine, CommonCrypto backend, ntfs-3g config, tests |
| `Vendor/` | dislocker and ntfs-3g sources, and the patches applied to them (see `Vendor/README.md`) |
| `scripts/` | engine build, macFUSE SDK fetch, icon generation |

## Limitations

- TPM-only protectors cannot be used away from the original PC.
  Use the recovery key instead.
- ReFS volumes unlock, but macOS cannot read ReFS.
- Release builds are not yet signed and notarized, so for now you build MacLocker yourself.

## License

MacLocker is licensed under the GNU General Public License, version 2 or (at your option) any later version.
See [LICENSE](LICENSE).

It includes dislocker and ntfs-3g, both licensed under GPL-2.0-or-later, and uses macFUSE, which you install separately and which has its own license.
See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for details.

MacLocker is not affiliated with or endorsed by Microsoft or Apple.
BitLocker and Windows are trademarks of Microsoft Corporation.

## Disclaimer

MacLocker is provided "as is", without warranty of any kind.
It reads and writes encrypted file systems directly, and a bug, a power loss or an unplugged cable during a write can damage data.
Keep backups of anything you cannot afford to lose.
See sections 11 and 12 of the [LICENSE](LICENSE) for the full terms.
