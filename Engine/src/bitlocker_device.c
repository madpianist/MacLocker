/*
 * An ntfs-3g block device backed by libdislocker.
 *
 * ntfs-3g reads and writes the plain NTFS volume through these callbacks;
 * each request is decrypted (dislock) or encrypted (enlock) in this same
 * process, so there is exactly one user-space hop between Finder and the
 * raw disk and the unmount order is fixed: NTFS flushes, then we sync.
 *
 * Copyright (C) 2026 MacLocker contributors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/disk.h>
#include <sys/stat.h>
#include <unistd.h>

#include "config.h"
#include "types.h"
#include "device.h"
#include "logging.h"

#include "dislocker/config.h"
#include "dislocker/inouts/inouts.h"

#include "maclocker.h"

/* Larger requests are split; dislocker allocates a bounce buffer per call. */
#define ML_IO_CHUNK (8u << 20)

ml_io_stats ml_stats;

typedef struct bl_dev {
	dis_context_t ctx;
	s64 pos;
	uint64_t size;
	uint16_t sector_size;
} bl_dev;

#define BL(dev) ((bl_dev *)(dev)->d_private)

static int bl_open(struct ntfs_device *dev, int flags)
{
	if (NDevOpen(dev)) {
		errno = EBUSY;
		return -1;
	}
	if ((flags & O_ACCMODE) != O_RDONLY && dis_is_read_only(BL(dev)->ctx)) {
		errno = EROFS;
		return -1;
	}
	if ((flags & O_ACCMODE) == O_RDONLY)
		NDevSetReadOnly(dev);
	BL(dev)->pos = 0;
	NDevSetOpen(dev);
	return 0;
}

static int full_sync(int fd)
{
	/* F_FULLFSYNC asks the drive itself to flush its cache. */
	if (fcntl(fd, F_FULLFSYNC) == 0)
		return 0;
	return fsync(fd);
}

static int bl_sync(struct ntfs_device *dev)
{
	if (!NDevReadOnly(dev)) {
		int fd = get_fvevol_fd(BL(dev)->ctx);
		if (full_sync(fd)) {
			ntfs_log_perror("Failed to sync the BitLocker volume");
			return -1;
		}
		ml_stats.syncs++;
		NDevClearDirty(dev);
	}
	return 0;
}

static int bl_close(struct ntfs_device *dev)
{
	if (!NDevOpen(dev)) {
		errno = EBADF;
		return -1;
	}
	if (NDevDirty(dev) && bl_sync(dev))
		return -1;
	NDevClearOpen(dev);
	return 0;
}

static s64 bl_seek(struct ntfs_device *dev, s64 offset, int whence)
{
	bl_dev *b = BL(dev);
	s64 base;
	switch (whence) {
	case SEEK_SET: base = 0; break;
	case SEEK_CUR: base = b->pos; break;
	case SEEK_END: base = (s64)b->size; break;
	default: errno = EINVAL; return -1;
	}
	if (base + offset < 0) {
		errno = EINVAL;
		return -1;
	}
	b->pos = base + offset;
	return b->pos;
}

static s64 bl_pread(struct ntfs_device *dev, void *buf, s64 count, s64 offset)
{
	bl_dev *b = BL(dev);
	s64 done = 0;

	if (offset < 0 || count < 0) {
		errno = EINVAL;
		return -1;
	}
	if ((uint64_t)offset >= b->size)
		return 0;
	if ((uint64_t)(offset + count) > b->size)
		count = (s64)b->size - offset;

	while (done < count) {
		size_t chunk = (size_t)(count - done) > ML_IO_CHUNK ? ML_IO_CHUNK : (size_t)(count - done);
		int r = dislock(b->ctx, (uint8_t *)buf + done, (off_t)(offset + done), chunk);
		if (r < 0) {
			errno = -r;
			return done ? done : -1;
		}
		if (r == 0)
			break;
		done += r;
	}
	ml_stats.bytes_read += (uint64_t)done;
	return done;
}

static s64 bl_pwrite(struct ntfs_device *dev, const void *buf, s64 count, s64 offset)
{
	bl_dev *b = BL(dev);
	s64 done = 0;

	if (NDevReadOnly(dev)) {
		errno = EROFS;
		return -1;
	}
	if (offset < 0 || count < 0) {
		errno = EINVAL;
		return -1;
	}
	if ((uint64_t)(offset + count) > b->size) {
		errno = ENOSPC;
		return -1;
	}

	NDevSetDirty(dev);
	while (done < count) {
		size_t chunk = (size_t)(count - done) > ML_IO_CHUNK ? ML_IO_CHUNK : (size_t)(count - done);
		int r = enlock(b->ctx, (uint8_t *)buf + done, (off_t)(offset + done), chunk);
		if (r < 0) {
			errno = -r;
			return done ? done : -1;
		}
		if (r == 0)
			break;
		done += r;
	}
	ml_stats.bytes_written += (uint64_t)done;
	return done;
}

static s64 bl_read(struct ntfs_device *dev, void *buf, s64 count)
{
	s64 r = bl_pread(dev, buf, count, BL(dev)->pos);
	if (r > 0)
		BL(dev)->pos += r;
	return r;
}

static s64 bl_write(struct ntfs_device *dev, const void *buf, s64 count)
{
	s64 r = bl_pwrite(dev, buf, count, BL(dev)->pos);
	if (r > 0)
		BL(dev)->pos += r;
	return r;
}

static int bl_stat(struct ntfs_device *dev, struct stat *st)
{
	memset(st, 0, sizeof(*st));
	st->st_mode = S_IFREG | (NDevReadOnly(dev) ? 0400 : 0600);
	st->st_size = (off_t)BL(dev)->size;
	st->st_blksize = BL(dev)->sector_size;
	return 0;
}

static int bl_ioctl(struct ntfs_device *dev, unsigned long request, void *argp)
{
	bl_dev *b = BL(dev);
	switch (request) {
	case DKIOCGETBLOCKSIZE:
		*(uint32_t *)argp = b->sector_size;
		return 0;
	case DKIOCGETBLOCKCOUNT:
		*(uint64_t *)argp = b->size / b->sector_size;
		return 0;
	default:
		errno = ENOTTY;
		return -1;
	}
}

static struct ntfs_device_operations bl_ops = {
	.open   = bl_open,
	.close  = bl_close,
	.seek   = bl_seek,
	.read   = bl_read,
	.write  = bl_write,
	.pread  = bl_pread,
	.pwrite = bl_pwrite,
	.sync   = bl_sync,
	.stat   = bl_stat,
	.ioctl  = bl_ioctl,
};

struct ntfs_device *ml_bitlocker_device_new(dis_context_t ctx, const char *name)
{
	bl_dev *b = calloc(1, sizeof(*b));
	struct ntfs_device *dev;

	if (!b)
		return NULL;
	b->ctx = ctx;
	b->size = dis_inouts_volume_size(ctx);
	b->sector_size = dis_inouts_sector_size(ctx);
	if (b->sector_size == 0)
		b->sector_size = 512;

	dev = ntfs_device_alloc(name, 0, &bl_ops, b);
	if (!dev)
		free(b);
	return dev;
}
