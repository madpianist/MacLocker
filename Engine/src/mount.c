/*
 * The info, check and mount commands.
 *
 * Mounting reuses ntfs-3g's own FUSE driver (Vendor/ntfs-3g/src/ntfs-3g.c,
 * compiled unmodified). Three of its symbols are renamed at compile time,
 * see Engine/CMakeLists.txt, so this file can:
 *   - hand ntfs-3g a BitLocker-backed device instead of a path, and enforce
 *     the write-safety checks before anything is written (maclocker_ntfs_mount)
 *   - tell the app the volume is ready, with its safety state (maclocker_fuse_loop)
 *
 * Copyright (C) 2026 MacLocker contributors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <sys/mount.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "config.h"
#include "types.h"
#include "device.h"
#include "logging.h"
#include "volume.h"

#include <fuse.h>

#include "maclocker.h"

int ntfs3g_main(int argc, char *argv[]);
ntfs_volume *maclocker_ntfs_mount(const char *name, ntfs_mount_flags flags);
int maclocker_fuse_loop(struct fuse *f);

/* ntfs-3g's return codes (ntfs-3g_common.h / volume.h) */
#define NTFS_VOLUME_OK 0

static struct {
	dis_context_t dis;
	const ml_mount_options *opts;
	FILE *status;
	ml_ntfs_state state;
	bool have_state;
	const char *blocker;        /* why read/write was refused */
	volatile bool mounted;
	volatile bool mount_timeout;
} g;

void ml_emit_state(ml_json *j, const ml_ntfs_state *st)
{
	const char *blocker = ml_ntfs_write_blocker(st);
	ml_json_obj_begin(j, "file_system");
	ml_json_str(j, "type", st->type ? st->type : "ntfs");
	ml_json_str(j, "label", st->label);
	ml_json_int(j, "major_version", st->major_ver);
	ml_json_int(j, "minor_version", st->minor_ver);
	ml_json_u64(j, "total_bytes", st->total_bytes);
	ml_json_u64(j, "free_bytes", st->free_bytes);
	ml_json_bool(j, "dirty", st->dirty);
	ml_json_bool(j, "hibernated", st->hibernated);
	ml_json_bool(j, "windows_cached", st->windows_cached);
	ml_json_bool(j, "journal_unclean", st->journal_unclean);
	ml_json_bool(j, "check_failed", st->check_failed);
	ml_json_bool(j, "writable", blocker == NULL);
	ml_json_str(j, "write_blocker", blocker);
	ml_json_obj_end(j);
}

static void emit_bitlocker(ml_json *j, const ml_bitlocker_info *bi)
{
	ml_json_obj_begin(j, "bitlocker");
	ml_json_int(j, "version", bi->version);
	ml_json_str(j, "encryption", bi->encryption);
	ml_json_str(j, "state", bi->state);
	ml_json_bool(j, "state_safe", bi->state_safe);
	ml_json_u64(j, "volume_size", bi->volume_size);
	ml_json_int(j, "sector_size", bi->sector_size);
	ml_json_obj_begin(j, "protectors");
	ml_json_bool(j, "password", bi->has_password);
	ml_json_bool(j, "recovery_password", bi->has_recovery_password);
	ml_json_bool(j, "startup_key", bi->has_startup_key);
	ml_json_bool(j, "tpm", bi->has_tpm);
	ml_json_bool(j, "clear_key", bi->has_clear_key);
	ml_json_obj_end(j);
	ml_json_obj_end(j);
}

/* ------------------------------------------------------------------ info */

int ml_cmd_info(const char *volume_path, int out_fd)
{
	FILE *out = fdopen(dup(out_fd), "w");
	ml_bitlocker_info bi;
	ml_error err = {0};
	ml_json j;

	if (ml_bitlocker_inspect(volume_path, &bi, &err)) {
		ml_json_error(out, "info", &err);
		fclose(out);
		return 2;
	}
	ml_json_begin(&j, out);
	ml_json_str(&j, "event", "info");
	emit_bitlocker(&j, &bi);
	ml_json_end(&j);
	fclose(out);
	return 0;
}

/* ----------------------------------------------------------------- check */

/* Names the file system in the decrypted volume's boot sector. */
const char *ml_detect_filesystem(dis_context_t dis)
{
	uint8_t bs[512];
	if (dislock(dis, bs, 0, sizeof(bs)) != (int)sizeof(bs))
		return "unreadable";
	if (!memcmp(bs + 3, "NTFS    ", 8))
		return "ntfs";
	if (!memcmp(bs + 3, "EXFAT   ", 8))
		return "exfat";
	if (!memcmp(bs + 0x52, "FAT32   ", 8))
		return "fat32";
	if (!memcmp(bs + 0x36, "FAT16   ", 8))
		return "fat16";
	if (!memcmp(bs + 0x36, "FAT12   ", 8))
		return "fat12";
	if (!memcmp(bs + 3, "ReFS", 4))
		return "refs";
	for (size_t i = 0; i < sizeof(bs); i++)
		if (bs[i])
			return "unknown";
	return "empty";
}

static ntfs_volume *mount_readonly(dis_context_t dis, const char *name, ml_error *err)
{
	struct ntfs_device *dev = ml_bitlocker_device_new(dis, name);
	ntfs_volume *vol;
	if (!dev) {
		ml_error_set(err, "internal", "Out of memory");
		return NULL;
	}
	vol = ntfs_device_mount(dev, NTFS_MNT_RDONLY);
	if (!vol) {
		int e = errno;
		const char *fs = ml_detect_filesystem(dis);
		ntfs_device_free(dev);
		if (!strcmp(fs, "ntfs"))
			ml_error_set(err, "ntfs_unreadable",
			             "The drive unlocked, but its NTFS file system could not be read (%s).", strerror(e));
		else
			ml_error_set(err, "not_ntfs", "%s", fs);
	}
	return vol;
}

int ml_cmd_check(const char *volume_path, const ml_secret *secret, int out_fd)
{
	FILE *out = fdopen(dup(out_fd), "w");
	ml_error err = {0};
	ml_ntfs_state st;
	ml_json j;
	int rc = 2;

	dis_context_t dis = ml_unlock(volume_path, secret, true, &err);
	if (!dis) {
		ml_json_error(out, "check", &err);
		goto out;
	}
	const char *type = ml_detect_filesystem(dis);
	if (!strcmp(type, "exfat") || !strcmp(type, "fat32") || !strcmp(type, "fat16") ||
	    !strcmp(type, "fat12")) {
		ml_fat_inspect(dis, type, &st);
	} else {
		ntfs_volume *vol = mount_readonly(dis, volume_path, &err);
		if (!vol) {
			ml_json_error(out, "check", &err);
			ml_lock(dis);
			goto out;
		}
		ml_ntfs_inspect(vol, &st);
		ntfs_umount(vol, FALSE);
	}
	ml_lock(dis);

	ml_json_begin(&j, out);
	ml_json_str(&j, "event", "check");
	ml_emit_state(&j, &st);
	ml_json_end(&j);
	rc = 0;
out:
	fclose(out);
	return rc;
}

/* ----------------------------------------------------------------- mount */

/*
 * Called by ntfs-3g's ntfs_open() in place of ntfs_mount(name, flags).
 */
ntfs_volume *maclocker_ntfs_mount(const char *name, ntfs_mount_flags flags)
{
	ml_error err = {0};
	ntfs_volume *vol;

	/*
	 * Always look at the volume read-only first. A read/write mount may
	 * write (journal reset, $TXF_DATA fix-up), so the decision has to be
	 * made before ntfs-3g opens it for writing.
	 */
	vol = mount_readonly(g.dis, name, &err);
	if (!vol) {
		errno = EINVAL;
		return NULL;
	}
	ml_ntfs_inspect(vol, &g.state);
	g.have_state = true;

	if (!g.opts->read_write)
		return vol;

	g.blocker = ml_ntfs_write_blocker(&g.state);
	ntfs_umount(vol, FALSE);
	if (g.blocker) {
		errno = EPERM;
		return NULL;
	}

	/*
	 * Strict read/write: never reset the journal, never fall back to
	 * read-only behind the app's back, never ignore hiberfil.sys.
	 */
	flags &= ~(NTFS_MNT_RECOVER | NTFS_MNT_MAY_RDONLY |
	           NTFS_MNT_IGNORE_HIBERFILE | NTFS_MNT_RDONLY);

	struct ntfs_device *dev = ml_bitlocker_device_new(g.dis, name);
	if (!dev) {
		errno = ENOMEM;
		return NULL;
	}
	vol = ntfs_device_mount(dev, flags);
	if (!vol) {
		int e = errno;
		ntfs_device_free(dev);
		errno = e;
		g.blocker = "rw_mount_failed";
		return NULL;
	}
	if (NVolReadOnly(vol)) {
		/* Should be impossible without MAY_RDONLY; refuse rather than guess. */
		ntfs_umount(vol, FALSE);
		g.blocker = "rw_mount_failed";
		errno = EROFS;
		return NULL;
	}
	return vol;
}

static void report_mounted(void *arg)
{
	ml_json j;
	g.mounted = true;
	ml_json_begin(&j, g.status);
	ml_json_str(&j, "event", "mounted");
	ml_json_str(&j, "mountpoint", g.opts->mountpoint);
	ml_json_str(&j, "mode", g.opts->read_write ? "rw" : "ro");
	ml_json_int(&j, "pid", getpid());
	if (g.have_state)
		ml_emit_state(&j, &g.state);
	ml_json_end(&j);
}

static ml_fuse_watch g_watch;

/*
 * Called by ntfs-3g's main() in place of fuse_loop(), once the FUSE mount
 * has been requested. Serves requests until unmounted, then returns.
 */
int maclocker_fuse_loop(struct fuse *f)
{
	g_watch = (ml_fuse_watch){ .fuse = f, .mountpoint = g.opts->mountpoint, .on_ready = report_mounted };
	int rc = ml_fuse_loop_watched(&g_watch);
	g.mount_timeout = g_watch.timed_out;
	return rc;
}

/* Escapes ',' and '\' for a FUSE -o value. */
static void append_opt(char *buf, size_t cap, const char *name, const char *value)
{
	size_t n = strlen(buf);
	if (n && n < cap - 1)
		buf[n++] = ',';
	for (const char *p = name; *p && n < cap - 1; p++)
		buf[n++] = *p;
	if (value) {
		if (n < cap - 1)
			buf[n++] = '=';
		for (const char *p = value; *p && n < cap - 2; p++) {
			if (*p == ',' || *p == '\\')
				buf[n++] = '\\';
			buf[n++] = *p;
		}
	}
	buf[n] = '\0';
}

int ml_cmd_mount(const ml_mount_options *opts, ml_secret *secret)
{
	ml_error err = {0};
	char options[2048] = "";
	char num[32];
	int rc;

	g.opts = opts;
	g.status = fdopen(dup(opts->status_fd), "w");
	if (!g.status)
		return 2;

	/* libfuse is weak-linked: NULL when macFUSE is not installed. */
	if (&fuse_version == NULL) {
		ml_wipe(secret->value, secret->cap);
		ml_error_set(&err, "macfuse_missing", "macFUSE is not installed.");
		ml_json_error(g.status, "mount_failed", &err);
		fclose(g.status);
		return 2;
	}

	g.dis = ml_unlock(opts->volume_path, secret, !opts->read_write, &err);
	/* The volume key is derived; the credential is no longer needed. */
	ml_secret_wipe(secret);
	if (!g.dis) {
		ml_json_error(g.status, "mount_failed", &err);
		return 2;
	}

	append_opt(options, sizeof(options), opts->read_write ? "rw" : "ro", NULL);
	append_opt(options, sizeof(options), "no_detach", NULL);   /* the app supervises us */
	append_opt(options, sizeof(options), "norecover", NULL);   /* never reset a dirty journal */
	append_opt(options, sizeof(options), "no_def_opts", NULL); /* no allow_other */
	/* chmod/chown succeed silently: NTFS has no POSIX owners (no_def_opts turns this off) */
	append_opt(options, sizeof(options), "silent", NULL);
	/* Extended attributes as NTFS named streams, so Finder metadata (tags,
	 * FinderInfo, resource forks) is kept and copies do not fail. */
	append_opt(options, sizeof(options), "user_xattr", NULL);
	append_opt(options, sizeof(options), "nfconv", NULL);      /* NFD <-> NFC file names */
	snprintf(num, sizeof(num), "%u", getuid());
	append_opt(options, sizeof(options), "uid", num);
	snprintf(num, sizeof(num), "%u", getgid());
	append_opt(options, sizeof(options), "gid", num);
	append_opt(options, sizeof(options), "dmask", "022");     /* folders 755 */
	append_opt(options, sizeof(options), "fmask", "133");     /* files 644 */
	/* macFUSE options, passed through by ntfs-3g */
	const char *backend = getenv("MACLOCKER_FUSE_BACKEND");
	append_opt(options, sizeof(options), "backend", backend && *backend ? backend : "fskit");
	append_opt(options, sizeof(options), "noappledouble", NULL);
	if (opts->volume_name && *opts->volume_name)
		append_opt(options, sizeof(options), "volname", opts->volume_name);
	if (opts->debug)
		append_opt(options, sizeof(options), "debug", NULL);

	char *argv[] = {
		"maclocker-fs",
		(char *)opts->device_name,
		(char *)opts->mountpoint,
		"-o", options,
		NULL,
	};

	rc = ntfs3g_main(5, argv);

	if (!g.mounted) {
		if (g.blocker && strcmp(g.blocker, "rw_mount_failed") != 0)
			ml_error_set(&err, "unsafe_to_write", "%s", g.blocker);
		else if (g.blocker)
			ml_error_set(&err, "rw_mount_failed",
			             "ntfs-3g could not open the volume for writing (code %d).", rc);
		else if (g.mount_timeout)
			ml_error_set(&err, "fuse_timeout",
			             "macFUSE did not finish mounting. Is the macFUSE file system extension turned on in System Settings?");
		else if (!g.have_state)
			ml_error_set(&err, "not_ntfs",
			             "The drive unlocked, but it does not contain a readable NTFS file system.");
		else
			ml_error_set(&err, "fuse_failed",
			             "macFUSE could not mount the volume (ntfs-3g code %d). Is macFUSE installed and allowed?", rc);
		{
			ml_json j;
			ml_json_begin(&j, g.status);
			ml_json_str(&j, "event", "mount_failed");
			ml_json_str(&j, "error", err.id);
			ml_json_str(&j, "message", err.message);
			if (g.have_state)
				ml_emit_state(&j, &g.state);
			ml_json_end(&j);
		}
	}

	/* ntfs-3g has already closed (and synced) the NTFS volume. */
	ml_lock(g.dis);
	g.dis = NULL;

	if (g.mounted) {
		ml_json j;
		ml_json_begin(&j, g.status);
		ml_json_str(&j, "event", "unmounted");
		ml_json_bool(&j, "clean", rc == NTFS_VOLUME_OK);
		ml_json_u64(&j, "bytes_read", ml_stats.bytes_read);
		ml_json_u64(&j, "bytes_written", ml_stats.bytes_written);
		ml_json_end(&j);
	}
	fclose(g.status);
	return g.mounted ? (rc == NTFS_VOLUME_OK ? 0 : 1) : 2;
}
