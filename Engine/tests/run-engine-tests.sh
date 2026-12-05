#!/bin/bash
# End-to-end engine tests on NTFS-inside-BitLocker images.
#
# Fixtures are built from dfvfs's public BitLocker To Go test image
# (password "bde-TEST"): its FAT contents are replaced by a fresh NTFS file
# system written through dislocker, then variants are made dirty or
# hibernated. Mount tests run when macFUSE's file system extension is on.
#
# Usage: Engine/tests/run-engine-tests.sh   (after building build/engine)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="$ROOT/build/engine"
FIX="$ROOT/build/fixtures"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/maclocker-tests.XXXXXX")"
PASSWORD="bde-TEST"
BASE_URL="https://raw.githubusercontent.com/log2timeline/dfvfs/main/test_data/bdetogo.raw"
BASE_SHA256="ed7982a1f9263e4e54889fea1fa74112d12fea0a0aa7cd8f84fc6f03198ae71b"

failures=0
pass() { printf '  \033[32mPASS\033[0m %s\n' "$1"; }
fail() { printf '  \033[31mFAIL\033[0m %s\n' "$1"; failures=$((failures + 1)); }
cred() { printf 'password\n%s\n' "$PASSWORD"; }

cleanup() {
  for mp in "$WORK"/mnt*; do
    [[ -d "$mp" ]] && umount "$mp" 2>/dev/null || true
  done
  rm -rf "$WORK"
}
trap cleanup EXIT

# json_get FILE EXPR  -> prints a value from the last JSON line of FILE
json_get() {
  python3 -I -c 'import json,sys
line=[l for l in open(sys.argv[1]) if l.strip()][-1]
v=json.loads(line)
for k in sys.argv[2].split("."):
    v=v.get(k) if isinstance(v,dict) else None
print("null" if v is None else (str(v).lower() if isinstance(v,bool) else v))' "$1" "$2"
}

expect() {  # expect NAME ACTUAL EXPECTED
  if [[ "$2" == "$3" ]]; then pass "$1"; else fail "$1 (got '$2', want '$3')"; fi
}

# ------------------------------------------------------------------ fixtures
echo "Preparing fixtures"
mkdir -p "$FIX"
if [[ ! -f "$FIX/bdetogo.raw" ]] || [[ "$(shasum -a 256 "$FIX/bdetogo.raw" | cut -d' ' -f1)" != "$BASE_SHA256" ]]; then
  curl -fsSL -o "$FIX/bdetogo.raw" "$BASE_URL"
  [[ "$(shasum -a 256 "$FIX/bdetogo.raw" | cut -d' ' -f1)" == "$BASE_SHA256" ]] || { echo "checksum mismatch"; exit 1; }
fi

# The dfvfs image's metadata checksums do not match its contents (it was
# edited after Windows wrote it), so dislocker rightly refuses it. Restore
# valid CRC32s in a copy; everything else is untouched.
python3 -I - "$FIX/bdetogo.raw" "$WORK/base.raw" "$WORK/base-xts.raw" <<'EOF'
import struct, sys, zlib
data = bytearray(open(sys.argv[1], "rb").read())
def fix_crcs():
    for off in (0x2100000, 0x2B55800, 0x35AB000):
        size = struct.unpack_from("<H", data, off + 8)[0] << 4
        struct.pack_into("<I", data, off + size + 4, zlib.crc32(bytes(data[off:off + size])))
fix_crcs()
open(sys.argv[2], "wb").write(data)
# XTS-AES-128 variant (Windows 10 and later default): same keys, dataset
# cipher switched from AES-CBC-128 + diffuser (0x8000) to XTS-AES-128 (0x8004).
for off in (0x2100000, 0x2B55800, 0x35AB000):
    struct.pack_into("<H", data, off + 0x40 + 0x24, 0x8004)
fix_crcs()
open(sys.argv[3], "wb").write(data)
EOF

mkfile -n 32m "$WORK/plain.ntfs"
"$BIN/mkntfs" -F -f -q -L WINDATA -s 512 -c 4096 "$WORK/plain.ntfs" >/dev/null 2>&1
cp "$WORK/plain.ntfs" "$WORK/plain-dirty.ntfs"
cp "$WORK/plain.ntfs" "$WORK/plain-hiber.ntfs"
"$BIN/ml-imagetool" set-dirty "$WORK/plain-dirty.ntfs"
"$BIN/ml-imagetool" add-hiberfile "$WORK/plain-hiber.ntfs"
for v in clean dirty hiber; do
  src="$WORK/plain.ntfs"; [[ $v != clean ]] && src="$WORK/plain-$v.ntfs"
  cp "$WORK/base.raw" "$WORK/$v.raw"
  cred | "$BIN/ml-imagetool" encrypt-into "$WORK/$v.raw" "$src"
done
# exFAT (BitLocker To Go on most USB drives) and FAT32/16/12, each clean and,
# except FAT12 (which has no such flag), marked dirty the way Windows and
# macOS do while a volume is mounted.
make_fat() {  # make_fat NAME SIZE NEWFS-COMMAND...
  local name="$1" size="$2"; shift 2
  mkfile -n "$size" "$WORK/plain.$name"
  local dev
  dev="$(hdiutil attach -imagekey diskimage-class=CRawDiskImage -nomount "$WORK/plain.$name" 2>/dev/null | awk 'NR==1{print $1}')"
  "$@" "$dev" >/dev/null 2>&1
  hdiutil detach "$dev" >/dev/null 2>&1
}
make_fat exfat 32m newfs_exfat -v EXDRIVE
make_fat fat32 33m newfs_msdos -F 32 -c 1 -v FATDRIVE
make_fat fat16 32m newfs_msdos -F 16 -v FATDRIVE
make_fat fat12 4m newfs_msdos -F 12 -v FATDRIVE
for v in exfat fat32 fat16; do
  cp "$WORK/plain.$v" "$WORK/plain-dirty.$v"
done
python3 -I - "$WORK" <<'PY'
import struct, sys
work = sys.argv[1]
def patch(name, fn):
    with open(f"{work}/plain-dirty.{name}", "r+b") as f:
        bs = bytearray(f.read(512)); fn(f, bs)
def exfat(f, bs):   # VolumeFlags bit 1: VolumeDirty
    f.seek(106); f.write(struct.pack("<H", struct.unpack_from("<H", bs, 106)[0] | 0x2))
def fat(bits, size, fmt):
    def fn(f, bs):  # FAT[1] clean-shutdown bit cleared = dirty
        off = struct.unpack_from("<H", bs, 0x0e)[0] * struct.unpack_from("<H", bs, 0x0b)[0] + size
        f.seek(off); v = struct.unpack(fmt, f.read(size))[0]
        f.seek(off); f.write(struct.pack(fmt, v & ~bits))
    return fn
patch("exfat", exfat)
patch("fat32", fat(0x08000000, 4, "<I"))
patch("fat16", fat(0x8000, 2, "<H"))
PY
for v in exfat fat32 fat16 fat12; do
  cp "$WORK/base-xts.raw" "$WORK/$v.raw"
  cred | "$BIN/ml-imagetool" encrypt-into "$WORK/$v.raw" "$WORK/plain.$v"
  [[ -f "$WORK/plain-dirty.$v" ]] || continue
  cp "$WORK/base-xts.raw" "$WORK/$v-dirty.raw"
  cred | "$BIN/ml-imagetool" encrypt-into "$WORK/$v-dirty.raw" "$WORK/plain-dirty.$v"
done
cp "$WORK/base-xts.raw" "$WORK/xts.raw"
cred | "$BIN/ml-imagetool" encrypt-into "$WORK/xts.raw" "$WORK/plain.ntfs"

# --------------------------------------------------------------------- info
echo "info"
"$BIN/maclocker-fs" info "$WORK/clean.raw" > "$WORK/out" 2>/dev/null || true
expect "reads BitLocker metadata without a key" "$(json_get "$WORK/out" bitlocker.state)" "encrypted"
expect "lists the password protector" "$(json_get "$WORK/out" bitlocker.protectors.password)" "true"
"$BIN/maclocker-fs" info "$FIX/bdetogo.raw" > "$WORK/out" 2>/dev/null || true
expect "refuses metadata whose checksums all fail" "$(json_get "$WORK/out" error)" "not_bitlocker"
head -c 1048576 /dev/zero > "$WORK/zero.img"
"$BIN/maclocker-fs" info "$WORK/zero.img" > "$WORK/out" 2>/dev/null || true
expect "rejects a non-BitLocker image" "$(json_get "$WORK/out" error)" "not_bitlocker"

# -------------------------------------------------------------------- check
echo "check"
cred | "$BIN/maclocker-fs" check "$WORK/clean.raw" > "$WORK/out" 2>/dev/null || true
expect "unlocks with the password" "$(json_get "$WORK/out" file_system.label)" "WINDATA"
expect "clean volume is writable" "$(json_get "$WORK/out" file_system.writable)" "true"
printf 'password\nwrong\n' | "$BIN/maclocker-fs" check "$WORK/clean.raw" > "$WORK/out" 2>/dev/null || true
expect "wrong password is reported" "$(json_get "$WORK/out" error)" "wrong_credential"
printf 'recovery\n123\n' | "$BIN/maclocker-fs" check "$WORK/clean.raw" > "$WORK/out" 2>/dev/null || true
expect "malformed recovery key is reported" "$(json_get "$WORK/out" error)" "bad_recovery_format"
printf 'none\n\n' | "$BIN/maclocker-fs" check "$WORK/clean.raw" > "$WORK/out" 2>/dev/null || true
expect "missing credential is reported" "$(json_get "$WORK/out" error)" "credential_required"
cred | "$BIN/maclocker-fs" check "$WORK/xts.raw" > "$WORK/out" 2>/dev/null || true
expect "XTS-AES-128 volume unlocks" "$(json_get "$WORK/out" file_system.label)" "WINDATA"
for v in exfat fat32 fat16 fat12; do
  cred | "$BIN/maclocker-fs" check "$WORK/$v.raw" > "$WORK/out" 2>/dev/null || true
  expect "detects $v" "$(json_get "$WORK/out" file_system.type)" "$v"
  expect "clean $v is writable" "$(json_get "$WORK/out" file_system.writable)" "true"
  [[ -f "$WORK/$v-dirty.raw" ]] || continue
  cred | "$BIN/maclocker-fs" check "$WORK/$v-dirty.raw" > "$WORK/out" 2>/dev/null || true
  expect "dirty $v blocks writing" "$(json_get "$WORK/out" file_system.write_blocker)" "dirty"
done
cred | "$BIN/maclocker-fs" check "$WORK/dirty.raw" > "$WORK/out" 2>/dev/null || true
expect "dirty volume blocks writing" "$(json_get "$WORK/out" file_system.write_blocker)" "dirty"
cred | "$BIN/maclocker-fs" check "$WORK/hiber.raw" > "$WORK/out" 2>/dev/null || true
expect "hibernated volume blocks writing" "$(json_get "$WORK/out" file_system.write_blocker)" "hibernated"

# -------------------------------------------------------------------- mount
if ! pluginkit -m -p com.apple.fskit.fsmodule 2>/dev/null | grep -q io.macfuse; then
  echo "mount: skipped (macFUSE file system extension not enabled)"
else
  echo "mount"
  mount_bg() {  # mount_bg IMAGE MOUNTPOINT LOG [--rw]
    mkdir -p "$2"
    (cred | "$BIN/maclocker-fs" mount ${4:-} --volname WINDATA "$1" "$2" > "$3" 2>"$3.err" &)
    for _ in $(seq 1 100); do grep -q '"event"' "$3" 2>/dev/null && return; sleep 0.2; done
  }
  wait_unmounted() {  # wait_unmounted LOG
    for _ in $(seq 1 100); do grep -q '"unmounted"' "$1" && return; sleep 0.2; done
  }

  mount_bg "$WORK/clean.raw" "$WORK/mnt" "$WORK/m1"
  expect "read-only mount succeeds" "$(json_get "$WORK/m1" mode)" "ro"
  if touch "$WORK/mnt/x" 2>/dev/null; then fail "read-only mount refuses writes"; else pass "read-only mount refuses writes"; fi
  umount "$WORK/mnt"; wait_unmounted "$WORK/m1"
  expect "read-only unmount is clean" "$(json_get "$WORK/m1" clean)" "true"

  head -c 3000000 /dev/urandom > "$WORK/payload"
  mount_bg "$WORK/clean.raw" "$WORK/mnt" "$WORK/m2" --rw
  expect "read/write mount succeeds" "$(json_get "$WORK/m2" mode)" "rw"
  cp "$WORK/payload" "$WORK/mnt/payload.bin" && pass "copy with cp (metadata + xattrs)" || fail "copy with cp (metadata + xattrs)"
  mkdir "$WORK/mnt/Café" && printf 'Grüße\n' > "$WORK/mnt/Café/note.txt" && pass "Unicode names" || fail "Unicode names"
  xattr -w com.maclocker.test yes "$WORK/mnt/payload.bin" && pass "extended attributes" || fail "extended attributes"
  umount "$WORK/mnt"; wait_unmounted "$WORK/m2"
  expect "read/write unmount is clean" "$(json_get "$WORK/m2" clean)" "true"

  mount_bg "$WORK/clean.raw" "$WORK/mnt" "$WORK/m3"
  cmp -s "$WORK/payload" "$WORK/mnt/payload.bin" && pass "data survives remount" || fail "data survives remount"
  expect "Unicode file readable after remount" "$(cat "$WORK/mnt/Café/note.txt" 2>/dev/null)" "Grüße"
  expect "xattr survives remount" "$(xattr -p com.maclocker.test "$WORK/mnt/payload.bin" 2>/dev/null)" "yes"
  expect "still writable after a clean unmount" "$(json_get "$WORK/m3" file_system.writable)" "true"
  umount "$WORK/mnt"; wait_unmounted "$WORK/m3"

  mount_bg "$WORK/xts.raw" "$WORK/mnt" "$WORK/m4" --rw
  cp "$WORK/payload" "$WORK/mnt/payload.bin" 2>/dev/null || true
  umount "$WORK/mnt"; wait_unmounted "$WORK/m4"
  mount_bg "$WORK/xts.raw" "$WORK/mnt" "$WORK/m5"
  cmp -s "$WORK/payload" "$WORK/mnt/payload.bin" && pass "XTS-AES-128 read/write round trip" || fail "XTS-AES-128 read/write round trip"
  umount "$WORK/mnt"; wait_unmounted "$WORK/m5"

  # exFAT and FAT: served as an image, mounted by macOS's own driver
  mount_image() {  # mount_image IMAGE LOG [--rw]
    mkdir -p "$WORK/imgmnt"
    (cred | "$BIN/maclocker-fs" mount-image ${3:-} "$1" "$WORK/imgmnt" > "$2" 2>"$2.err" &)
    for _ in $(seq 1 100); do grep -q '"event"' "$2" 2>/dev/null && return; sleep 0.2; done
  }
  attach_image() {  # attach_image [-readonly]: sets edev and emnt
    local plist
    plist="$(hdiutil attach -plist -nobrowse "$@" -imagekey diskimage-class=CRawDiskImage "$WORK/imgmnt/volume.img" 2>/dev/null)"
    edev="$(echo "$plist" | grep -A1 dev-entry | grep -o '/dev/disk[0-9]*' | head -1)"
    emnt="$(echo "$plist" | grep -A1 mount-point | grep -o '<string>.*</string>' | sed 's/<[^>]*>//g' | head -1)"
  }
  for v in exfat fat32 fat16 fat12; do
    mount_image "$WORK/$v.raw" "$WORK/i-$v-1" --rw
    expect "$v image served read/write" "$(json_get "$WORK/i-$v-1" mode)" "rw"
    attach_image
    if [[ -n "$emnt" ]] && cp "$WORK/payload" "$emnt/payload.bin"; then
      pass "macOS $v driver writes through MacLocker"
    else
      fail "macOS $v driver writes through MacLocker"
    fi
    hdiutil detach "$edev" >/dev/null 2>&1
    umount "$WORK/imgmnt"; wait_unmounted "$WORK/i-$v-1"
    mount_image "$WORK/$v.raw" "$WORK/i-$v-2"
    attach_image -readonly
    cmp -s "$WORK/payload" "$emnt/payload.bin" && pass "$v data survives remount" || fail "$v data survives remount"
    hdiutil detach "$edev" >/dev/null 2>&1
    umount "$WORK/imgmnt"; wait_unmounted "$WORK/i-$v-2"
    [[ -f "$WORK/$v-dirty.raw" ]] || continue
    before="$(shasum -a 256 "$WORK/$v-dirty.raw" | cut -d' ' -f1)"
    cred | "$BIN/maclocker-fs" mount-image --rw "$WORK/$v-dirty.raw" "$WORK/imgmnt" > "$WORK/i-$v-3" 2>/dev/null || true
    expect "dirty $v refuses --rw" "$(json_get "$WORK/i-$v-3" error)" "unsafe_to_write"
    expect "dirty $v left unchanged" "$(shasum -a 256 "$WORK/$v-dirty.raw" | cut -d' ' -f1)" "$before"
  done

  for v in dirty hiber; do
    mkdir -p "$WORK/mnt-$v"
    before="$(shasum -a 256 "$WORK/$v.raw" | cut -d' ' -f1)"
    cred | "$BIN/maclocker-fs" mount --rw "$WORK/$v.raw" "$WORK/mnt-$v" > "$WORK/m-$v" 2>/dev/null || true
    expect "$v volume refuses --rw" "$(json_get "$WORK/m-$v" error)" "unsafe_to_write"
    expect "$v volume left byte-for-byte unchanged" "$(shasum -a 256 "$WORK/$v.raw" | cut -d' ' -f1)" "$before"
  done
fi

echo
if (( failures )); then echo "$failures test(s) failed"; exit 1; fi
echo "All engine tests passed"
