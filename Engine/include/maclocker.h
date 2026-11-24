/*
 * MacLocker engine internals.
 *
 * Copyright (C) 2026 MacLocker contributors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef MACLOCKER_H
#define MACLOCKER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "dislocker/dislocker.h"

#ifndef MACLOCKER_VERSION
#define MACLOCKER_VERSION "dev"
#endif

/* ------------------------------------------------------------------ errors */

/*
 * Errors carry a stable machine-readable id (shown to the app) and a human
 * message. Ids are part of the app <-> engine contract; see
 * App/Shared/EngineProtocol.swift.
 */
typedef struct ml_error {
	const char *id;
	char message[512];
} ml_error;

void ml_error_set(ml_error *err, const char *id, const char *fmt, ...)
	__attribute__((format(printf, 3, 4)));

/* ----------------------------------------------------------------- secrets */

typedef enum ml_cred_kind {
	ML_CRED_NONE = 0,      /* only works for suspended BitLocker (clear key) */
	ML_CRED_PASSWORD,      /* user password */
	ML_CRED_RECOVERY,      /* 48-digit recovery password */
	ML_CRED_BEK_FILE,      /* path to a .BEK startup key file */
} ml_cred_kind;

typedef struct ml_secret {
	ml_cred_kind kind;
	char *value;    /* NUL-terminated, mlock()ed, wiped by ml_secret_wipe */
	size_t cap;
} ml_secret;

/*
 * Reads a credential from fd (normally stdin, a pipe from the app):
 *     "<kind>\n<value>\n"   kind is none | password | recovery | bek
 * Secrets never travel on the command line, where `ps` could see them.
 */
int ml_secret_read(int fd, ml_secret *out, ml_error *err);
void ml_secret_wipe(ml_secret *s);
void ml_wipe(void *p, size_t n);

/* ------------------------------------------------------------------ unlock */

typedef struct ml_bitlocker_info {
	bool is_bitlocker;
	int version;                 /* 1 = Vista, 2 = Windows 7 and later */
	const char *encryption;      /* "AES-XTS-128", "AES-CBC-256 + Elephant", ... */
	const char *state;           /* "encrypted", "decrypted", "encrypting", ... */
	bool state_safe;             /* false while encrypting/decrypting */
	uint64_t volume_size;        /* bytes of the decrypted volume */
	uint16_t sector_size;
	bool has_password;
	bool has_recovery_password;
	bool has_startup_key;
	bool has_tpm;
	bool has_clear_key;          /* BitLocker suspended: no credential needed */
} ml_bitlocker_info;

/* Reads BitLocker metadata without any credential. */
int ml_bitlocker_inspect(const char *volume_path, ml_bitlocker_info *info, ml_error *err);

/*
 * Derives the volume key and returns a ready dislocker context, or NULL.
 * The credential is wiped from dislocker's copy before returning.
 */
dis_context_t ml_unlock(const char *volume_path, const ml_secret *secret,
                        bool read_only, ml_error *err);

/* Wipes the VMK/FVEK and closes the volume. Safe to call with NULL. */
void ml_lock(dis_context_t ctx);

/* --------------------------------------------------------- ntfs-3g device */

struct ntfs_device;

/* An ntfs-3g device whose sectors are decrypted/encrypted by dislocker. */
struct ntfs_device *ml_bitlocker_device_new(dis_context_t ctx, const char *name);

/* Totals for the status line; updated by the device ops. */
typedef struct ml_io_stats {
	uint64_t bytes_read;
	uint64_t bytes_written;
	uint64_t syncs;
} ml_io_stats;
extern ml_io_stats ml_stats;

/* ------------------------------------------------------------ NTFS safety */

typedef struct ml_ntfs_state {
	const char *type;            /* "ntfs", "exfat", "fat32", "fat16" */
	char label[256];             /* UTF-8 */
	int major_ver, minor_ver;
	uint64_t total_bytes;
	uint64_t free_bytes;
	bool dirty;                  /* $Volume dirty flag: Windows wants chkdsk */
	bool hibernated;             /* hiberfil.sys holds a hibernation image */
	bool windows_cached;         /* $LogFile 2.0 restart page: Fast Startup or unplugged */
	bool journal_unclean;        /* $LogFile has unreplayed transactions */
	bool check_failed;           /* a check itself could not run */
} ml_ntfs_state;

struct _ntfs_volume;
void ml_ntfs_inspect(struct _ntfs_volume *vol, ml_ntfs_state *st);

/* Returns NULL when writing is safe, else a stable reason id. */
const char *ml_ntfs_write_blocker(const ml_ntfs_state *st);

/* Names the file system in a decrypted volume: ntfs, exfat, fat32, fat16, refs, empty, unknown. */
const char *ml_detect_filesystem(dis_context_t dis);

/* exFAT/FAT state (dirty flags) for the safety checks. */
int ml_fat_inspect(dis_context_t dis, const char *type, ml_ntfs_state *st);

/* ------------------------------------------------------------------- FUSE */

struct fuse;
typedef struct ml_fuse_watch {
	struct fuse *fuse;
	const char *mountpoint;
	void (*on_ready)(void *arg);    /* called once the mount is visible */
	void *arg;
	volatile bool ready;
	volatile bool timed_out;
} ml_fuse_watch;

bool ml_mount_visible(const char *mountpoint);
/* fuse_loop() plus a watcher that calls on_ready when the mount appears. */
int ml_fuse_loop_watched(ml_fuse_watch *w);

/* --------------------------------------------------------------- commands */

typedef struct ml_mount_options {
	const char *volume_path;     /* what dislocker opens, e.g. /dev/fd/3 */
	const char *device_name;     /* shown as the file system source, e.g. /dev/rdisk4s2 */
	const char *mountpoint;
	const char *volume_name;     /* Finder name; defaults to the NTFS label */
	bool read_write;
	bool repair;                 /* mount-image only: writable even if dirty, for fsck */
	bool debug;
	int status_fd;               /* JSON-lines events go here (stdout) */
} ml_mount_options;

int ml_cmd_info(const char *volume_path, int out_fd);
int ml_cmd_check(const char *volume_path, const ml_secret *secret, int out_fd);
int ml_cmd_mount(const ml_mount_options *opts, ml_secret *secret);
/* exFAT/FAT: serves the decrypted volume as <mountpoint>/volume.img for macOS's own driver. */
int ml_cmd_mount_image(const ml_mount_options *opts, ml_secret *secret);

/* ------------------------------------------------------------------- JSON */

typedef struct ml_json {
	FILE *f;
	int depth;
	bool need_comma[16];
} ml_json;

void ml_json_begin(ml_json *j, FILE *f);
void ml_json_end(ml_json *j);                 /* closes the top object, adds newline, flushes */
void ml_json_obj_begin(ml_json *j, const char *key);
void ml_json_obj_end(ml_json *j);
void ml_json_str(ml_json *j, const char *key, const char *value);
void ml_json_bool(ml_json *j, const char *key, bool value);
void ml_json_u64(ml_json *j, const char *key, uint64_t value);
void ml_json_int(ml_json *j, const char *key, long long value);

void ml_json_error(FILE *f, const char *event, const ml_error *err);

/* Writes a "filesystem" object describing st (type, label, safety flags). */
void ml_emit_state(ml_json *j, const ml_ntfs_state *st);

#endif /* MACLOCKER_H */
