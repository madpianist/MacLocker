# MacLocker engine: one process that decrypts BitLocker (libdislocker) and
# serves NTFS (libntfs-3g) to macOS through macFUSE.
#
# Vendored sources are compiled straight from Vendor/ without modification.

cmake_minimum_required(VERSION 3.24)
project(maclocker_engine C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_OSX_DEPLOYMENT_TARGET "27.0" CACHE STRING "")
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

get_filename_component(REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/.." ABSOLUTE)
set(DISLOCKER_DIR "${REPO_ROOT}/Vendor/dislocker")
set(NTFS3G_DIR "${REPO_ROOT}/Vendor/ntfs-3g")

# macFUSE SDK: headers + libfuse.2.dylib. Defaults to an installed macFUSE;
# scripts/fetch-macfuse-sdk.sh extracts one without installing it.
set(MACFUSE_SDK "/usr/local" CACHE PATH "Prefix holding include/fuse and lib/libfuse.2.dylib")
if(NOT EXISTS "${MACFUSE_SDK}/include/fuse/fuse.h")
  message(FATAL_ERROR "macFUSE headers not found under ${MACFUSE_SDK}. Install macFUSE or run scripts/fetch-macfuse-sdk.sh")
endif()

set(HARDEN_FLAGS -fstack-protector-strong -D_FORTIFY_SOURCE=2)

# ---------------------------------------------------------------- dislocker
set(DISLOCKER_SOURCES
  dislocker.c common.c config.c
  xstd/xstdio.c xstd/xstdlib.c
  metadata/datums.c metadata/metadata.c metadata/vmk.c
  metadata/fvek.c metadata/extended_info.c
  metadata/guid.c metadata/print_metadata.c
  accesses/stretch_key.c accesses/accesses.c
  accesses/rp/recovery_password.c
  accesses/user_pass/user_pass.c accesses/bek/bekfile.c
  encryption/encommon.c encryption/decrypt.c encryption/encrypt.c
  encryption/diffuser.c encryption/crc32.c encryption/aes-xts.c
  ntfs/clock.c ntfs/encoding.c
  inouts/inouts.c inouts/prepare.c inouts/sectors.c)
list(TRANSFORM DISLOCKER_SOURCES PREPEND "${DISLOCKER_DIR}/src/")

add_library(dislocker STATIC ${DISLOCKER_SOURCES})
target_include_directories(dislocker
  PUBLIC "${DISLOCKER_DIR}/include" "${CMAKE_CURRENT_SOURCE_DIR}/crypto")
target_compile_definitions(dislocker PRIVATE
  PROGNAME="dislocker" AUTHOR="Romain Coltel" VERSION="0.7.4")
target_compile_definitions(dislocker PUBLIC
  __OS="Darwin" __DARWIN _FILE_OFFSET_BITS=64
  $<$<STREQUAL:${CMAKE_SYSTEM_PROCESSOR},arm64>:__ARCH="arm64">
  $<$<NOT:$<STREQUAL:${CMAKE_SYSTEM_PROCESSOR},arm64>>:__ARCH="x86_64" __ARCH_X86_64>)
target_compile_options(dislocker PRIVATE ${HARDEN_FLAGS} -w)
target_link_libraries(dislocker PUBLIC iconv pthread)

# ---------------------------------------------------------------- libntfs-3g
set(NTFS3G_LIB_SOURCES
  acls.c attrib.c attrlist.c bitmap.c bootsect.c cache.c collate.c compat.c
  compress.c debug.c device.c dir.c ea.c efs.c index.c inode.c ioctl.c
  lcnalloc.c logfile.c logging.c mft.c misc.c mst.c object_id.c realpath.c
  reparse.c runlist.c security.c unistr.c volume.c xattrs.c)
list(TRANSFORM NTFS3G_LIB_SOURCES PREPEND "${NTFS3G_DIR}/libntfs-3g/")

add_library(ntfs3g STATIC ${NTFS3G_LIB_SOURCES})
target_include_directories(ntfs3g PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/config/ntfs-3g"
  "${NTFS3G_DIR}/include/ntfs-3g")
target_compile_definitions(ntfs3g PUBLIC HAVE_CONFIG_H)
target_compile_options(ntfs3g PRIVATE ${HARDEN_FLAGS} -w)
target_link_libraries(ntfs3g PUBLIC "-framework CoreFoundation")

# ---------------------------------------------------------------- libfuse (macFUSE)
# Weak-linked, so `info` and `check` work (and the app can explain what is
# missing) even before macFUSE is installed. `mount` checks at runtime.
add_library(macfuse INTERFACE)
target_include_directories(macfuse INTERFACE "${MACFUSE_SDK}/include/fuse")
target_compile_definitions(macfuse INTERFACE FUSE_USE_VERSION=26 _FILE_OFFSET_BITS=64)
target_link_options(macfuse INTERFACE "LINKER:-weak_library,${MACFUSE_SDK}/lib/libfuse.2.dylib")

# ---------------------------------------------------------------- ntfs-3g FUSE frontend
# ntfs-3g.c is compiled unmodified. Three symbols are renamed for this one
# translation unit so MacLocker can wrap them:
#   main        -> ntfs3g_main         (called from engine/main.c)
#   ntfs_mount  -> maclocker_ntfs_mount (mounts our BitLocker device instead of a path)
#   fuse_loop   -> maclocker_fuse_loop  (reports "mounted" before serving requests)
add_library(ntfs3g_frontend STATIC
  "${NTFS3G_DIR}/src/ntfs-3g.c"
  "${NTFS3G_DIR}/src/ntfs-3g_common.c")
target_link_libraries(ntfs3g_frontend PUBLIC ntfs3g macfuse)
target_compile_options(ntfs3g_frontend PRIVATE ${HARDEN_FLAGS} -w)
set_source_files_properties("${NTFS3G_DIR}/src/ntfs-3g.c" PROPERTIES
  COMPILE_DEFINITIONS "main=ntfs3g_main;ntfs_mount=maclocker_ntfs_mount;fuse_loop=maclocker_fuse_loop")

# ---------------------------------------------------------------- maclocker-fs
add_executable(maclocker-fs
  src/main.c
  src/secret.c
  src/unlock.c
  src/bitlocker_device.c
  src/probe.c
  src/mount.c
  src/fuse_serve.c
  src/image.c
  src/fat.c
  src/json.c)
target_include_directories(maclocker-fs PRIVATE include)
target_link_libraries(maclocker-fs PRIVATE dislocker ntfs3g_frontend ntfs3g macfuse)
target_compile_options(maclocker-fs PRIVATE ${HARDEN_FLAGS} -Wall -Wextra -Werror
  -Wno-unused-parameter)
target_compile_definitions(maclocker-fs PRIVATE MACLOCKER_VERSION="${MACLOCKER_VERSION}")

# ---------------------------------------------------------------- tests
enable_testing()

# Upstream dislocker crypto test vectors, run against the CommonCrypto backend.
add_executable(crypto_tests "${DISLOCKER_DIR}/test/test-crypto.c")
target_link_libraries(crypto_tests PRIVATE dislocker)
target_compile_options(crypto_tests PRIVATE -w)
add_test(NAME crypto_tests COMMAND crypto_tests)

add_executable(xts_tests tests/xts_tests.c)
target_link_libraries(xts_tests PRIVATE dislocker)
add_test(NAME xts_tests COMMAND xts_tests)

# ---------------------------------------------------------------- test tools
# Never shipped. mkntfs and ml-imagetool build NTFS-inside-BitLocker fixtures
# (tests/make-fixtures.sh); they need ntfs-3g's default path-based device I/O,
# which the shipping engine compiles out.
add_library(ntfs3g_unixio STATIC ${NTFS3G_LIB_SOURCES} "${NTFS3G_DIR}/libntfs-3g/unix_io.c")
target_include_directories(ntfs3g_unixio PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/config/ntfs-3g"
  "${NTFS3G_DIR}/include/ntfs-3g")
target_compile_definitions(ntfs3g_unixio PUBLIC HAVE_CONFIG_H MACLOCKER_TEST_TOOLS)
target_compile_options(ntfs3g_unixio PRIVATE -w)
target_link_libraries(ntfs3g_unixio PUBLIC "-framework CoreFoundation")

set(NTFSPROGS_DIR "${NTFS3G_DIR}/ntfsprogs")
add_executable(mkntfs
  "${NTFSPROGS_DIR}/mkntfs.c" "${NTFSPROGS_DIR}/attrdef.c" "${NTFSPROGS_DIR}/boot.c"
  "${NTFSPROGS_DIR}/sd.c" "${NTFSPROGS_DIR}/utils.c")
target_link_libraries(mkntfs PRIVATE ntfs3g_unixio)
target_compile_options(mkntfs PRIVATE -w)

add_executable(ml-imagetool tests/imagetool.c src/secret.c src/unlock.c)
target_include_directories(ml-imagetool PRIVATE include)
target_link_libraries(ml-imagetool PRIVATE dislocker ntfs3g_unixio)
