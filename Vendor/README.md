# Vendored sources

These directories are copies of upstream projects.
MacLocker's own code lives in `Engine/`, and the vendored trees are compiled as-is by `Engine/CMakeLists.txt` (no autotools needed).

Local changes to the vendored code are kept to a minimum and each one is recorded as a patch in `patches/`, ready to send upstream:

| Patch | Why |
| --- | --- |
| `dislocker-0001-metadata-no-use-after-free-on-crc-failure.patch` | When none of the three BitLocker metadata copies passes its CRC check, `get_metadata_lazy_checked()` freed the buffer but still reported success, so later code read freed memory. It now fails cleanly. |
| `dislocker-0002-macos-device-io.patch` | macOS disk devices only accept whole-block reads, so `dis_read()` now aligns reads on them (as it already did on FreeBSD, but with the device's real block size). `dis_open("/dev/fd/N")` duplicates descriptor N, because on macOS reopening `/dev/fd/N` re-checks the device's permissions and fails for a device opened by MacLocker's privileged helper. |

| Directory | Upstream | Revision | License |
| --- | --- | --- | --- |
| `dislocker/` | https://github.com/Aorimn/dislocker | v0.7.4 (21ef6e5) | GPL-2.0-or-later |
| `ntfs-3g/` | https://github.com/tuxera/ntfs-3g | 2026.9.28 (7f0f841f) | GPL-2.0-or-later (its unused fuse-lite: LGPL-2.0) |

To refresh one, replace the directory with a clean checkout of the new revision (without its `.git` folder), re-apply any patch upstream has not merged (`git apply -p1 --directory=Vendor/<name> patches/<file>`), update the tables, and run `make test`.
