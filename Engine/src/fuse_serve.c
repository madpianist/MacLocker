/*
 * Serving a FUSE file system and knowing when macOS has really mounted it.
 *
 * macFUSE finishes mounting only after this process answers the kernel's
 * INIT request, i.e. after fuse_loop() has started. So readiness is
 * detected by a watcher thread that polls the mount table, and the mount is
 * abandoned if it never shows up (for example when the macFUSE file system
 * extension is turned off).
 *
 * Copyright (C) 2026 MacLocker contributors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <unistd.h>

#include <fuse.h>

#include "maclocker.h"

bool ml_mount_visible(const char *mountpoint)
{
	char real[PATH_MAX];
	struct statfs fs;
	if (!realpath(mountpoint, real) || statfs(real, &fs) != 0)
		return false;
	return strcmp(fs.f_mntonname, real) == 0 && strstr(fs.f_fstypename, "fuse") != NULL;
}

static void *watcher(void *arg)
{
	ml_fuse_watch *w = arg;
	for (int i = 0; i < 300; i++) {   /* up to 30 s */
		if (ml_mount_visible(w->mountpoint)) {
			w->ready = true;
			if (w->on_ready)
				w->on_ready(w->arg);
			return NULL;
		}
		usleep(100 * 1000);
	}
	w->timed_out = true;
	fprintf(stderr, "The mount did not appear within 30 seconds; giving up.\n");
	fuse_exit(w->fuse);
	/* Wake fuse_loop() if it is blocked waiting for a request. */
	kill(getpid(), SIGTERM);
	return NULL;
}

int ml_fuse_loop_watched(ml_fuse_watch *w)
{
	pthread_t t;
	if (pthread_create(&t, NULL, watcher, w) == 0)
		pthread_detach(t);
	return fuse_loop(w->fuse);
}
