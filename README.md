# MacLocker

MacLocker opens Windows BitLocker drives on macOS, with read/write access, from a menu bar icon and a small app window.
It is free and open source (GPL-2.0-or-later).

- Unlock with the drive's password or 48-digit recovery key, optionally saved in your Keychain.
- Drives always open read-only first.
- Writing is allowed only after MacLocker confirms Windows closed the drive cleanly: not hibernated, no Fast Startup, no NTFS dirty flag and no unfinished journal.
- Ejecting from MacLocker (or Finder) flushes everything to the drive before it is released, and Disk Utility cannot eject the drive out from under an open volume.

Requirements: macOS 27 or later and [macFUSE](https://macfuse.github.io) 5.5 or later with its file system extension turned on.
No kernel extension and no Recovery-mode security change are needed.

## How it works

```
 MacLocker.app (SwiftUI, runs as you)
   │  DiskArbitration: finds unmounted partitions, guards eject
   │  XPC ───────────► MacLockerHelper (launchd daemon, root)
   │                     opens /dev/diskNsM only if it holds a BitLocker volume,
   │                     creates/removes the mount point folder in /Volumes
   │  device fd + credential (stdin)
   ▼
 maclocker-fs (one process per mounted volume, runs as you)
   libntfs-3g  ── NTFS
   libdislocker ── BitLocker sector decryption/encryption (CommonCrypto AES)
   macFUSE (FSKit backend) ── serves the volume to Finder
```

Decryption and NTFS run in one process, so there is a single user-space hop between Finder and the disk, and the unmount order is fixed: NTFS closes and marks the volume clean, then the device is flushed with `F_FULLFSYNC`, then the descriptor is released.
The engine keeps serving a volume if the app quits.

The helper is deliberately tiny: it never sees credentials or file data, and it refuses any device whose first sector is not BitLocker.

## Building

Needs Xcode 27, CMake and [XcodeGen](https://github.com/yonaskolb/XcodeGen) (`brew install cmake xcodegen`).

```bash
make app
```

The privileged helper must be signed with a real Apple identity.
Copy `App/Config/Signing.xcconfig.example` to `App/Config/Signing.xcconfig` and set your team.
Without it the app builds ad-hoc signed, which is fine for working on the UI and the engine.

## Tests

```bash
make test
```

- `Engine/tests/run-engine-tests.sh` builds BitLocker test images (AES-CBC with diffuser, and XTS-AES-128) holding a fresh NTFS volume, then checks unlocking, wrong-credential handling, the write-safety checks, read-only and read/write mounts through macFUSE, Unicode names, extended attributes, and that a refused volume is left byte-for-byte unchanged.
  Mount tests run when the macFUSE extension is enabled.
- dislocker's crypto test vectors and IEEE 1619 XTS vectors run against the CommonCrypto backend.
- `App/Tests` covers credential formatting, BitLocker detection, mount point naming and engine event decoding, and renders the main views to `build/snapshots/` for review.

## Layout

| Path | What |
| --- | --- |
| `App/` | SwiftUI app, privileged helper, XcodeGen project |
| `Engine/` | `maclocker-fs`: the C engine, CommonCrypto backend, ntfs-3g config, tests |
| `Vendor/` | dislocker and ntfs-3g sources (see `Vendor/README.md`) |
| `scripts/` | engine build, macFUSE SDK fetch, icon generation |

## Limitations

- NTFS only for now. BitLocker To Go drives formatted exFAT or FAT unlock, but are not mounted yet.
- TPM-only protectors cannot be used off the original PC; use the recovery key.
- Volumes Windows is still encrypting or decrypting are refused until Windows finishes.

## License

GPL-2.0-or-later. dislocker is GPL-2.0-or-later, ntfs-3g is GPL-2.0-or-later (libntfs-3g LGPL-2.0-or-later).
macFUSE is installed separately and is under its own license.
