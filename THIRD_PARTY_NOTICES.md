# Third-party notices

MacLocker is licensed under GPL-2.0-or-later (see [LICENSE](LICENSE)).
This file lists the third-party software it includes or uses, and where each license text can be found.
Built copies of MacLocker carry the same license texts in `MacLocker.app/Contents/Resources/Licenses/`.

## Included in MacLocker

These are compiled into the `maclocker-fs` engine from the copies in `Vendor/`.

### dislocker

- Source: https://github.com/Aorimn/dislocker (v0.7.4, revision 21ef6e5), in `Vendor/dislocker/`.
- Copyright (C) 2012-2013 Romain Coltel and Hervé Schauer Consultants, and dislocker contributors.
- License: GNU General Public License, version 2 or later.
  Full text: [Vendor/dislocker/LICENSE.txt](Vendor/dislocker/LICENSE.txt).
- MacLocker applies two small patches, recorded in `Vendor/patches/` and described in [Vendor/README.md](Vendor/README.md).
  dislocker's crypto is provided by MacLocker's own CommonCrypto backend (`Engine/crypto/ssl_bindings.h`) instead of mbedTLS or OpenSSL.

### ntfs-3g

- Source: https://github.com/tuxera/ntfs-3g (2026.9.28, revision 7f0f841f), in `Vendor/ntfs-3g/`.
- Copyright (C) Anton Altaparmakov, Szabolcs Szakacsits, Jean-Pierre André, Yura Pakhuchiy, Erik Larsson, Richard Russon and the other authors listed in [Vendor/ntfs-3g/AUTHORS](Vendor/ntfs-3g/AUTHORS) and [Vendor/ntfs-3g/CREDITS](Vendor/ntfs-3g/CREDITS).
- License: GNU General Public License, version 2 or later, for libntfs-3g and the ntfs-3g driver that MacLocker uses.
  Full text: [Vendor/ntfs-3g/COPYING](Vendor/ntfs-3g/COPYING).
- ntfs-3g's bundled fuse-lite library is under the GNU Library General Public License, version 2 ([Vendor/ntfs-3g/COPYING.LIB](Vendor/ntfs-3g/COPYING.LIB)).
  It is kept in the vendored tree as upstream ships it, but MacLocker does not compile it; macFUSE's libfuse is used instead.
- `mkntfs` from ntfs-3g's ntfsprogs is built only as a test tool and is not part of the app.

## Used, but not included

### macFUSE

- https://macfuse.github.io
- macFUSE is not bundled with MacLocker.
  Users install it themselves, and `maclocker-fs` loads its `libfuse.2.dylib` at run time.
- macFUSE is copyright (c) 2011-2026 Benjamin Fleischer and is distributed under its own license, a BSD-style license with an additional condition that restricts bundling it with commercial software.
  MacLocker is free software and does not bundle or automatically install macFUSE.
- The FUSE user-space library inside macFUSE (libfuse, https://github.com/libfuse/libfuse) is licensed under the GNU Lesser General Public License, version 2.1.
- The full macFUSE license is installed with macFUSE at `/Library/Filesystems/macfuse.fs/Contents/Resources/License.rtf`.
- To build without macFUSE installed, `scripts/fetch-macfuse-sdk.sh` downloads the official macFUSE release and extracts its headers and library into `build/` for compiling and linking only.

### Apple system frameworks

MacLocker uses frameworks that ship with macOS, including SwiftUI, Foundation, DiskArbitration, ServiceManagement, Security and CommonCrypto.
These are system libraries in the sense of the GPL and are not distributed with MacLocker.

### Test data

`Engine/tests/run-engine-tests.sh` downloads `bdetogo.raw`, a public BitLocker To Go test image from the [dfvfs](https://github.com/log2timeline/dfvfs) project (Apache License 2.0), into `build/fixtures/` at test time.
It is not included in this repository or in the app.
