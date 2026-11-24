/*
 * NTFS write-safety checks.
 *
 * Writing to an NTFS volume that Windows still considers open (hibernation,
 * Fast Startup, a crash or an unplug mid-write) is the main way people lose
 * data with third-party NTFS drivers. These checks decide whether MacLocker
 * may offer read/write; ntfs-3g on its own ignores the dirty flag and, by
 * default, silently resets an unclean journal.
 *
 * Copyright (C) 2026 MacLocker contributors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "config.h"
#include "types.h"
#include "attrib.h"
#include "inode.h"
#include "layout.h"
#include "logfile.h"
#include "volume.h"

#include "maclocker.h"

/* Same test as ntfs-3g's (static) ntfs_volume_check_logfile(). */
static void check_logfile(ntfs_volume *vol, ml_ntfs_state *st)
{
	RESTART_PAGE_HEADER *rp = NULL;
	ntfs_inode *ni = ntfs_inode_open(vol, FILE_LogFile);
	ntfs_attr *na;

	if (!ni) {
		st->check_failed = true;
		return;
	}
	na = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
	if (!na) {
		st->check_failed = true;
		ntfs_inode_close(ni);
		return;
	}
	if (!ntfs_check_logfile(na, &rp) || !ntfs_is_logfile_clean(na, rp))
		st->journal_unclean = true;
	/*
	 * A version 2.0 restart page means Windows kept metadata cached for a
	 * fast restart (Fast Startup or hibernation), or the drive was cut off
	 * abruptly. Either way the on-disk state is not final.
	 */
	if (rp && rp->major_ver == const_cpu_to_le16(2)
	       && rp->minor_ver == const_cpu_to_le16(0))
		st->windows_cached = true;
	free(rp);
	ntfs_attr_close(na);
	ntfs_inode_close(ni);
}

void ml_ntfs_inspect(struct _ntfs_volume *vol, ml_ntfs_state *st)
{
	memset(st, 0, sizeof(*st));
	st->type = "ntfs";
	if (vol->vol_name)
		strlcpy(st->label, vol->vol_name, sizeof(st->label));
	st->major_ver = vol->major_ver;
	st->minor_ver = vol->minor_ver;
	st->total_bytes = (uint64_t)vol->nr_clusters * vol->cluster_size;
	if (ntfs_volume_get_free_space(vol) == 0 && vol->free_clusters >= 0)
		st->free_bytes = (uint64_t)vol->free_clusters * vol->cluster_size;

	st->dirty = (vol->flags & VOLUME_IS_DIRTY) != 0;

	errno = 0;
	if (ntfs_volume_check_hiberfile(vol, 0) < 0) {
		if (errno == EPERM)
			st->hibernated = true;
		else
			st->check_failed = true;
	}

	check_logfile(vol, st);
}

const char *ml_ntfs_write_blocker(const ml_ntfs_state *st)
{
	/* Most specific first: each id maps to its own advice in the app. */
	if (st->hibernated)
		return "hibernated";
	if (st->windows_cached)
		return "fast_startup";
	if (st->dirty)
		return "dirty";
	if (st->journal_unclean)
		return "unclean_journal";
	if (st->check_failed)
		return "check_failed";
	if (st->type && !strcmp(st->type, "ntfs") && st->major_ver < 3)
		return "old_ntfs_version";
	return NULL;
}
