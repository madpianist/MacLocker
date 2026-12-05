/*
 * Safety checks for exFAT and FAT BitLocker To Go volumes. These are served
 * to macOS's own exFAT/FAT drivers (see image.c); MacLocker only decides
 * whether they may be attached with write access.
 *
 * Copyright (C) 2026 MacLocker contributors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <string.h>

#include "maclocker.h"

static uint16_t le16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint32_t le32(const uint8_t *p) { return (uint32_t)le16(p) | (uint32_t)le16(p + 2) << 16; }
static uint64_t le64(const uint8_t *p) { return (uint64_t)le32(p) | (uint64_t)le32(p + 4) << 32; }

static void copy_label(char *dst, size_t cap, const uint8_t *src, size_t n)
{
	size_t len = n < cap - 1 ? n : cap - 1;
	memcpy(dst, src, len);
	dst[len] = '\0';
	while (len && (dst[len - 1] == ' ' || dst[len - 1] == '\0'))
		dst[--len] = '\0';
	if (!strcmp(dst, "NO NAME"))
		dst[0] = '\0';
}

int ml_fat_inspect(dis_context_t dis, const char *type, ml_ntfs_state *st)
{
	uint8_t bs[512], fat[512];

	memset(st, 0, sizeof(*st));
	st->type = type;
	if (dislock(dis, bs, 0, sizeof(bs)) != (int)sizeof(bs)) {
		st->check_failed = true;
		return -1;
	}

	if (!strcmp(type, "exfat")) {
		uint32_t bps = 1u << bs[108];
		st->total_bytes = le64(bs + 72) * bps;
		/* VolumeFlags bit 1: VolumeDirty, set while a system has it mounted */
		st->dirty = (le16(bs + 106) & 0x0002) != 0;
		/* bit 2: MediaFailure */
		if (le16(bs + 106) & 0x0004)
			st->check_failed = true;
		return 0;
	}

	uint16_t bps = le16(bs + 0x0b);
	uint16_t reserved = le16(bs + 0x0e);
	if (bps < 512 || (bps & (bps - 1))) {
		st->check_failed = true;
		return -1;
	}
	uint32_t sectors = le16(bs + 0x13) ? le16(bs + 0x13) : le32(bs + 0x20);
	st->total_bytes = (uint64_t)sectors * bps;

	if (dislock(dis, fat, (off_t)reserved * bps, sizeof(fat)) != (int)sizeof(fat)) {
		st->check_failed = true;
		return -1;
	}
	if (!strcmp(type, "fat32")) {
		copy_label(st->label, sizeof(st->label), bs + 0x47, 11);
		uint32_t fat1 = le32(fat + 4);
		st->dirty = (fat1 & 0x08000000) == 0;          /* clean shutdown bit */
		st->journal_unclean = (fat1 & 0x04000000) == 0; /* hard error bit */
	} else if (!strcmp(type, "fat16")) {
		copy_label(st->label, sizeof(st->label), bs + 0x2b, 11);
		uint16_t fat1 = le16(fat + 2);
		st->dirty = (fat1 & 0x8000) == 0;
		st->journal_unclean = (fat1 & 0x4000) == 0;
	} else {
		/* FAT12 has no clean-shutdown or hard-error bits to check. */
		copy_label(st->label, sizeof(st->label), bs + 0x2b, 11);
	}
	return 0;
}
