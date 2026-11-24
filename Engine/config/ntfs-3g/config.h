/*
 * Hand-maintained replacement for the autotools-generated config.h of
 * ntfs-3g, for macOS 27+ on arm64 and x86_64 with macFUSE (external FUSE).
 *
 * Keep this in sync with Vendor/ntfs-3g/configure.ac when refreshing the
 * vendored copy. Only features that are safe for MacLocker are enabled.
 */
#ifndef MACLOCKER_NTFS3G_CONFIG_H
#define MACLOCKER_NTFS3G_CONFIG_H

#define PACKAGE "ntfs-3g"
#define PACKAGE_NAME "ntfs-3g"
#define PACKAGE_VERSION "2026.9.28"
#define VERSION "2026.9.28"
#define LIBNTFS_3G_VERSION "89"

/* Headers present on macOS */
#define HAVE_CTYPE_H 1
#define HAVE_ERRNO_H 1
#define HAVE_FCNTL_H 1
#define HAVE_GETOPT_H 1
#define HAVE_INTTYPES_H 1
#define HAVE_LIBGEN_H 1
#define HAVE_LIMITS_H 1
#define HAVE_LOCALE_H 1
#define HAVE_MACHINE_ENDIAN_H 1
#define HAVE_REGEX_H 1
#define HAVE_STDARG_H 1
#define HAVE_STDDEF_H 1
#define HAVE_STDINT_H 1
#define HAVE_STDIO_H 1
#define HAVE_STDLIB_H 1
#define HAVE_STRINGS_H 1
#define HAVE_STRING_H 1
#define HAVE_SYSLOG_H 1
#define HAVE_SYS_DISK_H 1
#define HAVE_SYS_IOCTL_H 1
#define HAVE_SYS_MOUNT_H 1
#define HAVE_SYS_PARAM_H 1
#define HAVE_SYS_STATVFS_H 1
#define HAVE_SYS_STAT_H 1
#define HAVE_SYS_TYPES_H 1
#define HAVE_SYS_XATTR_H 1
#define HAVE_TIME_H 1
#define HAVE_UNISTD_H 1
#define HAVE_UTIME_H 1
#define HAVE_WCHAR_H 1
#define HAVE_DLFCN_H 1
#define STDC_HEADERS 1

/* Functions present on macOS */
#define HAVE_ATEXIT 1
#define HAVE_BASENAME 1
#define HAVE_CLOCK_GETTIME 1
#define HAVE_DAEMON 1
#define HAVE_DUP2 1
#define HAVE_FFS 1
#define HAVE_FORK 1
#define HAVE_GETOPT_LONG 1
#define HAVE_GETTIMEOFDAY 1
#define HAVE_MBSINIT 1
#define HAVE_MEMCPY 1
#define HAVE_MEMMOVE 1
#define HAVE_MEMSET 1
#define HAVE_RANDOM 1
#define HAVE_REALPATH 1
#define HAVE_REGCOMP 1
#define HAVE_SETLOCALE 1
#define HAVE_SETXATTR 1
#define HAVE_SNPRINTF 1
#define HAVE_STRCASECMP 1
#define HAVE_STRCHR 1
#define HAVE_STRDUP 1
#define HAVE_STRERROR 1
#define HAVE_STRNLEN 1
#define HAVE_STRSEP 1
#define HAVE_STRTOL 1
#define HAVE_STRTOUL 1
#define HAVE_SYSCONF 1
#define HAVE_UTIME 1
#define HAVE_UTIMENSAT 1
#define HAVE_OPTRESET 1
#define HAVE_STRUCT_STAT_ST_ATIMESPEC 1
#define HAVE_STRUCT_STAT_ST_BLOCKS 1
#define HAVE_STRUCT_STAT_ST_RDEV 1

/* Apple targets are little endian */
#define WORDS_LITTLEENDIAN 1

#define _FILE_OFFSET_BITS 64

/*
 * Normalize file names between macOS (NFD) and Windows (NFC), so names
 * typed in Finder match names created by Windows. Needs CoreFoundation.
 */
#define ENABLE_NFCONV 1

/*
 * MacLocker supplies its own BitLocker-backed device, so the default
 * unix_io device (which opens arbitrary paths) is compiled out. This
 * guarantees ntfs-3g can never touch the raw, encrypted disk directly.
 */
#ifndef MACLOCKER_TEST_TOOLS
#define NO_NTFS_DEVICE_DEFAULT_IO_OPS 1
#endif

/* Never touch /etc/mtab (does not exist on macOS) */
#define IGNORE_MTAB 1

/* Extended attribute mappings, as in the default ntfs-3g build */
#define XATTR_MAPPINGS 1

/* Reparse plugins are loaded from disk with dlopen; not needed here */
#define DISABLE_PLUGINS 1

#endif /* MACLOCKER_NTFS3G_CONFIG_H */
