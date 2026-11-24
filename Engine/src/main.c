/*
 * maclocker-fs: BitLocker + NTFS in one user-space process.
 *
 *   maclocker-fs info  <volume>
 *   maclocker-fs check <volume>                      credential on stdin
 *   maclocker-fs mount [options] <volume> <mountpoint>   credential on stdin
 *   maclocker-fs mount-image [--rw|--repair] <volume> <mountpoint>  exFAT/FAT: serves
 *       <mountpoint>/volume.img for macOS's own driver; credential on stdin
 *       --rw                 read/write (only if every safety check passes)
 *       --volname <name>     name shown in Finder
 *       --device-name <dev>  source shown by mount(8), e.g. /dev/rdisk4s2
 *       --debug              FUSE debug output on stderr
 *
 * <volume> is a path dislocker can open: a raw device, /dev/fd/N for a
 * descriptor inherited from the app (opened by the privileged helper), or
 * an image file. Events are written to stdout as JSON lines; diagnostics go
 * to stderr. Credentials are read from stdin as "<kind>\n<value>\n" where
 * kind is none, password, recovery or bek.
 *
 * Copyright (C) 2026 MacLocker contributors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "config.h"
#include "types.h"
#include "logging.h"

#include "maclocker.h"

static int usage(void)
{
	fprintf(stderr,
	        "usage: maclocker-fs info <volume>\n"
	        "       maclocker-fs check <volume>              (credential on stdin)\n"
	        "       maclocker-fs mount [--rw] [--volname NAME] [--device-name DEV] [--debug]\n"
	        "                          <volume> <mountpoint>  (credential on stdin)\n"
	        "       maclocker-fs mount-image [--rw] <volume> <mountpoint>  (exFAT/FAT)\n"
	        "       maclocker-fs version\n");
	return 64;
}

static int read_secret(ml_secret *s)
{
	ml_error err = {0};
	if (ml_secret_read(STDIN_FILENO, s, &err)) {
		ml_json_error(stdout, "error", &err);
		return -1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	ml_secret secret = {0};
	int rc;

	/* The app may go away; a broken status pipe must not kill a mounted volume. */
	signal(SIGPIPE, SIG_IGN);
	setvbuf(stdout, NULL, _IOLBF, 0);

	if (argc < 2)
		return usage();

	/* libntfs-3g diagnostics go to stderr, which the app logs. */
	ntfs_log_set_handler(ntfs_log_handler_stderr);
	ntfs_log_set_levels(NTFS_LOG_LEVEL_ERROR | NTFS_LOG_LEVEL_PERROR | NTFS_LOG_LEVEL_CRITICAL | NTFS_LOG_LEVEL_WARNING);

	if (!strcmp(argv[1], "version")) {
		printf("{\"event\":\"version\",\"version\":\"%s\"}\n", MACLOCKER_VERSION);
		return 0;
	}

	if (!strcmp(argv[1], "info")) {
		if (argc != 3)
			return usage();
		return ml_cmd_info(argv[2], STDOUT_FILENO);
	}

	if (!strcmp(argv[1], "check")) {
		if (argc != 3)
			return usage();
		if (read_secret(&secret))
			return 2;
		rc = ml_cmd_check(argv[2], &secret, STDOUT_FILENO);
		ml_secret_wipe(&secret);
		return rc;
	}

	if (!strcmp(argv[1], "mount") || !strcmp(argv[1], "mount-image")) {
		bool image = !strcmp(argv[1], "mount-image");
		ml_mount_options o = { .status_fd = STDOUT_FILENO };
		int i = 2;
		for (; i < argc && argv[i][0] == '-'; i++) {
			if (!strcmp(argv[i], "--rw"))
				o.read_write = true;
			else if (!strcmp(argv[i], "--repair") && image)
				o.read_write = o.repair = true;
			else if (!strcmp(argv[i], "--debug"))
				o.debug = true;
			else if (!strcmp(argv[i], "--volname") && i + 1 < argc)
				o.volume_name = argv[++i];
			else if (!strcmp(argv[i], "--device-name") && i + 1 < argc)
				o.device_name = argv[++i];
			else
				return usage();
		}
		if (argc - i != 2)
			return usage();
		o.volume_path = argv[i];
		o.mountpoint = argv[i + 1];
		if (!o.device_name)
			o.device_name = o.volume_path;

		if (read_secret(&secret))
			return 2;
		rc = image ? ml_cmd_mount_image(&o, &secret) : ml_cmd_mount(&o, &secret);
		ml_secret_wipe(&secret);
		return rc;
	}

	return usage();
}
