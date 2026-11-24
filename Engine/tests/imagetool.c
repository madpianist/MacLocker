/*
 * ml-imagetool: builds test fixtures. Not shipped.
 *
 *   ml-imagetool encrypt-into <bitlocker-image> <plain-image>   credential on stdin
 *   ml-imagetool decrypt-to   <bitlocker-image> <plain-image>   credential on stdin
 *   ml-imagetool set-dirty    <plain-ntfs-image>
 *   ml-imagetool add-hiberfile <plain-ntfs-image>
 *
 * Copyright (C) 2026 MacLocker contributors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "config.h"
#include "types.h"
#include "attrib.h"
#include "dir.h"
#include "inode.h"
#include "layout.h"
#include "unistr.h"
#include "volume.h"

#include "dislocker/inouts/inouts.h"

#include "maclocker.h"

#define CHUNK (1u << 20)

static int with_bitlocker(const char *bl_path, const char *plain_path, int encrypt)
{
	ml_secret secret;
	ml_error err = {0};
	uint8_t *buf = malloc(CHUNK);
	int fd, rc = 1;

	if (ml_secret_read(STDIN_FILENO, &secret, &err)) {
		fprintf(stderr, "%s\n", err.message);
		return 1;
	}
	dis_context_t dis = ml_unlock(bl_path, &secret, !encrypt, &err);
	ml_secret_wipe(&secret);
	if (!dis) {
		fprintf(stderr, "unlock: %s: %s\n", err.id, err.message);
		return 1;
	}
	uint64_t size = dis_inouts_volume_size(dis);

	fd = encrypt ? open(plain_path, O_RDONLY) : open(plain_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		perror(plain_path);
		goto out;
	}
	if (encrypt) {
		off_t plain_size = lseek(fd, 0, SEEK_END);
		if ((uint64_t)plain_size > size) {
			fprintf(stderr, "plain image (%lld) larger than BitLocker volume (%llu)\n",
			        (long long)plain_size, (unsigned long long)size);
			goto out;
		}
		size = (uint64_t)plain_size;
	}
	for (uint64_t off = 0; off < size; off += CHUNK) {
		size_t n = size - off < CHUNK ? (size_t)(size - off) : CHUNK;
		int r;
		if (encrypt) {
			if (pread(fd, buf, n, (off_t)off) != (ssize_t)n) { perror("pread"); goto out; }
			r = enlock(dis, buf, (off_t)off, n);
		} else {
			r = dislock(dis, buf, (off_t)off, n);
			if (r > 0 && pwrite(fd, buf, (size_t)r, (off_t)off) != r) { perror("pwrite"); goto out; }
		}
		if (r != (int)n) {
			fprintf(stderr, "%s failed at %llu: %d\n", encrypt ? "enlock" : "dislock",
			        (unsigned long long)off, r);
			goto out;
		}
	}
	if (encrypt)
		fsync(get_fvevol_fd(dis));
	rc = 0;
out:
	if (fd >= 0)
		close(fd);
	free(buf);
	ml_lock(dis);
	return rc;
}

static int set_dirty(const char *path)
{
	ntfs_volume *vol = ntfs_mount(path, 0);
	if (!vol) { perror("ntfs_mount"); return 1; }
	int r = ntfs_volume_write_flags(vol, vol->flags | VOLUME_IS_DIRTY);
	ntfs_umount(vol, FALSE);
	return r ? 1 : 0;
}

static int add_hiberfile(const char *path)
{
	ntfschar *uname = NULL;
	int ulen = ntfs_mbstoucs("hiberfil.sys", &uname);
	char header[4096] = "hibr";
	int rc = 1;

	ntfs_volume *vol = ntfs_mount(path, 0);
	if (!vol) { perror("ntfs_mount"); return 1; }
	ntfs_inode *root = ntfs_inode_open(vol, FILE_root);
	ntfs_inode *ni = root ? ntfs_create(root, const_cpu_to_le32(0), uname, ulen, S_IFREG) : NULL;
	if (!ni) { perror("ntfs_create"); goto out; }
	ntfs_attr *na = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
	if (na && ntfs_attr_pwrite(na, 0, sizeof(header), header) == sizeof(header))
		rc = 0;
	if (na) ntfs_attr_close(na);
	ntfs_inode_close(ni);
out:
	if (root) ntfs_inode_close(root);
	ntfs_umount(vol, FALSE);
	free(uname);
	return rc;
}

int main(int argc, char **argv)
{
	if (argc == 4 && !strcmp(argv[1], "encrypt-into"))
		return with_bitlocker(argv[2], argv[3], 1);
	if (argc == 4 && !strcmp(argv[1], "decrypt-to"))
		return with_bitlocker(argv[2], argv[3], 0);
	if (argc == 3 && !strcmp(argv[1], "set-dirty"))
		return set_dirty(argv[2]);
	if (argc == 3 && !strcmp(argv[1], "add-hiberfile"))
		return add_hiberfile(argv[2]);
	fprintf(stderr, "usage: ml-imagetool encrypt-into|decrypt-to <bitlocker> <plain>\n"
	                "       ml-imagetool set-dirty|add-hiberfile <plain-ntfs>\n");
	return 64;
}
