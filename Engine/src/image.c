/*
 * exFAT and FAT BitLocker volumes.
 *
 * macOS already has good exFAT and FAT drivers, so instead of embedding
 * another one, the decrypted volume is served as a single file,
 * <mountpoint>/volume.img, on a hidden macFUSE mount. The app attaches that
 * file with hdiutil and macOS mounts the file system inside it natively.
 *
 * The safety rules match NTFS: read-only unless asked for read/write, and
 * read/write is refused while the volume's dirty flag is set.
 *
 * Copyright (C) 2026 MacLocker contributors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <fuse.h>

#include "dislocker/config.h"
#include "dislocker/inouts/inouts.h"

#include "maclocker.h"

#define IMAGE_NAME "volume.img"
#define IMAGE_PATH "/" IMAGE_NAME
#define IO_CHUNK (8u << 20)

static struct {
	dis_context_t dis;
	const ml_mount_options *opts;
	FILE *status;
	uint64_t size;
	bool writable;
	ml_ntfs_state state;
	volatile bool mounted;
} im;

static int im_getattr(const char *path, struct stat *st)
{
	memset(st, 0, sizeof(*st));
	st->st_uid = getuid();
	st->st_gid = getgid();
	if (!strcmp(path, "/")) {
		st->st_mode = S_IFDIR | 0500;
		st->st_nlink = 2;
		return 0;
	}
	if (!strcmp(path, IMAGE_PATH)) {
		st->st_mode = S_IFREG | (im.writable ? 0600 : 0400);
		st->st_nlink = 1;
		st->st_size = (off_t)im.size;
		st->st_blksize = 4096;
		st->st_blocks = (blkcnt_t)(im.size / 512);
		return 0;
	}
	return -ENOENT;
}

static int im_readdir(const char *path, void *buf, fuse_fill_dir_t fill,
                      off_t off, struct fuse_file_info *fi)
{
	if (strcmp(path, "/"))
		return -ENOENT;
	fill(buf, ".", NULL, 0);
	fill(buf, "..", NULL, 0);
	fill(buf, IMAGE_NAME, NULL, 0);
	return 0;
}

static int im_open(const char *path, struct fuse_file_info *fi)
{
	if (strcmp(path, IMAGE_PATH))
		return -ENOENT;
	if ((fi->flags & O_ACCMODE) != O_RDONLY && !im.writable)
		return -EROFS;
	/* The kernel's page cache would hide writes from a second opener; and
	 * diskimages-helper does its own caching. */
	fi->direct_io = 1;
	return 0;
}

static int im_read(const char *path, char *buf, size_t size, off_t off,
                   struct fuse_file_info *fi)
{
	size_t done = 0;
	if (off < 0)
		return -EINVAL;
	if ((uint64_t)off >= im.size)
		return 0;
	if ((uint64_t)off + size > im.size)
		size = (size_t)(im.size - (uint64_t)off);
	while (done < size) {
		size_t n = size - done > IO_CHUNK ? IO_CHUNK : size - done;
		int r = dislock(im.dis, (uint8_t *)buf + done, off + (off_t)done, n);
		if (r < 0)
			return done ? (int)done : r;
		if (r == 0)
			break;
		done += (size_t)r;
	}
	ml_stats.bytes_read += done;
	return (int)done;
}

static int im_write(const char *path, const char *buf, size_t size, off_t off,
                    struct fuse_file_info *fi)
{
	size_t done = 0;
	if (!im.writable)
		return -EROFS;
	if (off < 0 || (uint64_t)off + size > im.size)
		return -ENOSPC;
	while (done < size) {
		size_t n = size - done > IO_CHUNK ? IO_CHUNK : size - done;
		int r = enlock(im.dis, (uint8_t *)buf + done, off + (off_t)done, n);
		if (r < 0)
			return done ? (int)done : r;
		if (r == 0)
			break;
		done += (size_t)r;
	}
	ml_stats.bytes_written += done;
	return (int)done;
}

static int full_sync(void)
{
	int fd = get_fvevol_fd(im.dis);
	ml_stats.syncs++;
	if (fcntl(fd, F_FULLFSYNC) == 0 || fsync(fd) == 0)
		return 0;
	return -errno;
}

static int im_fsync(const char *path, int datasync, struct fuse_file_info *fi)
{
	return im.writable ? full_sync() : 0;
}

static int im_release(const char *path, struct fuse_file_info *fi)
{
	if (im.writable && (fi->flags & O_ACCMODE) != O_RDONLY)
		full_sync();
	return 0;
}

static struct fuse_operations im_ops = {
	.getattr = im_getattr,
	.readdir = im_readdir,
	.open    = im_open,
	.read    = im_read,
	.write   = im_write,
	.fsync   = im_fsync,
	.release = im_release,
};

static void report_mounted(void *arg)
{
	char image[PATH_MAX];
	ml_json j;
	im.mounted = true;
	snprintf(image, sizeof(image), "%s/%s", im.opts->mountpoint, IMAGE_NAME);
	ml_json_begin(&j, im.status);
	ml_json_str(&j, "event", "mounted");
	ml_json_str(&j, "mountpoint", im.opts->mountpoint);
	ml_json_str(&j, "image", image);
	ml_json_str(&j, "mode", im.opts->repair ? "repair" : im.writable ? "rw" : "ro");
	ml_json_int(&j, "pid", getpid());
	ml_emit_state(&j, &im.state);
	ml_json_end(&j);
}

static void fail(const char *id, const char *fmt, const char *arg)
{
	ml_error err = {0};
	ml_error_set(&err, id, fmt, arg);
	ml_json j;
	ml_json_begin(&j, im.status);
	ml_json_str(&j, "event", "mount_failed");
	ml_json_str(&j, "error", err.id);
	ml_json_str(&j, "message", err.message);
	if (im.state.type)
		ml_emit_state(&j, &im.state);
	ml_json_end(&j);
}

int ml_cmd_mount_image(const ml_mount_options *opts, ml_secret *secret)
{
	ml_error err = {0};
	char options[1024];
	int rc = 2;

	im.opts = opts;
	im.status = fdopen(dup(opts->status_fd), "w");
	if (!im.status)
		return 2;

	if (&fuse_version == NULL) {
		ml_secret_wipe(secret);
		fail("macfuse_missing", "%s", "macFUSE is not installed.");
		goto out;
	}

	im.dis = ml_unlock(opts->volume_path, secret, !opts->read_write, &err);
	ml_secret_wipe(secret);
	if (!im.dis) {
		ml_json_error(im.status, "mount_failed", &err);
		goto out;
	}
	im.size = dis_inouts_volume_size(im.dis);

	const char *type = ml_detect_filesystem(im.dis);
	if (strcmp(type, "exfat") && strcmp(type, "fat32") && strcmp(type, "fat16") &&
	    strcmp(type, "fat12")) {
		fail("not_fat", "%s", type);
		goto out_lock;
	}
	ml_fat_inspect(im.dis, type, &im.state);

	if (opts->read_write) {
		const char *blocker = ml_ntfs_write_blocker(&im.state);
		/* --repair: writable so macOS's fsck can fix exactly this state. The
		 * app attaches the image without mounting it and runs fsck only. */
		if (blocker && !(opts->repair && (!strcmp(blocker, "dirty") || !strcmp(blocker, "unclean_journal")))) {
			fail("unsafe_to_write", "%s", blocker);
			goto out_lock;
		}
		if (dis_is_read_only(im.dis)) {
			fail("rw_mount_failed", "%s", "The drive could only be opened read-only.");
			goto out_lock;
		}
		im.writable = true;
	}

	snprintf(options, sizeof(options),
	         "%s,backend=%s,nobrowse,noappledouble,noapplexattr,local,"
	         "fsname=maclocker,volname=MacLocker image,daemon_timeout=600",
	         im.writable ? "rw" : "ro",
	         getenv("MACLOCKER_FUSE_BACKEND") ? getenv("MACLOCKER_FUSE_BACKEND") : "fskit");
	if (opts->debug)
		strlcat(options, ",debug", sizeof(options));

	struct fuse_args args = FUSE_ARGS_INIT(0, NULL);
	fuse_opt_add_arg(&args, "maclocker-fs");
	fuse_opt_add_arg(&args, "-o");
	fuse_opt_add_arg(&args, options);

	struct fuse_chan *ch = fuse_mount(opts->mountpoint, &args);
	if (!ch) {
		fuse_opt_free_args(&args);
		fail("fuse_failed", "%s", "macFUSE could not mount the volume.");
		goto out_lock;
	}
	struct fuse *f = fuse_new(ch, &args, &im_ops, sizeof(im_ops), NULL);
	fuse_opt_free_args(&args);
	if (!f) {
		fuse_unmount(opts->mountpoint, ch);
		fail("fuse_failed", "%s", "macFUSE could not mount the volume.");
		goto out_lock;
	}
	fuse_set_signal_handlers(fuse_get_session(f));

	ml_fuse_watch watch = { .fuse = f, .mountpoint = opts->mountpoint, .on_ready = report_mounted };
	ml_fuse_loop_watched(&watch);

	fuse_remove_signal_handlers(fuse_get_session(f));
	fuse_unmount(opts->mountpoint, ch);
	fuse_destroy(f);

	if (im.writable)
		full_sync();

	if (!im.mounted) {
		fail(watch.timed_out ? "fuse_timeout" : "fuse_failed", "%s",
		     "macFUSE did not finish mounting. Is the macFUSE file system extension turned on in System Settings?");
	} else {
		ml_json j;
		ml_json_begin(&j, im.status);
		ml_json_str(&j, "event", "unmounted");
		ml_json_bool(&j, "clean", true);
		ml_json_u64(&j, "bytes_read", ml_stats.bytes_read);
		ml_json_u64(&j, "bytes_written", ml_stats.bytes_written);
		ml_json_end(&j);
		rc = 0;
	}

out_lock:
	ml_lock(im.dis);
	im.dis = NULL;
out:
	fclose(im.status);
	return rc;
}
