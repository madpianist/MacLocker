/*
 * Credential intake. The app writes the credential to our stdin; we keep it
 * in locked memory and wipe it as soon as the volume key has been derived.
 *
 * Copyright (C) 2026 MacLocker contributors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "maclocker.h"

#define ML_SECRET_MAX 4096

void ml_error_set(ml_error *err, const char *id, const char *fmt, ...)
{
	va_list ap;
	if (!err)
		return;
	err->id = id;
	va_start(ap, fmt);
	vsnprintf(err->message, sizeof(err->message), fmt, ap);
	va_end(ap);
}

void ml_wipe(void *p, size_t n)
{
	if (p && n)
		memset_s(p, n, 0, n);
}

void ml_secret_wipe(ml_secret *s)
{
	if (!s)
		return;
	if (s->value) {
		ml_wipe(s->value, s->cap);
		munlock(s->value, s->cap);
		free(s->value);
	}
	memset(s, 0, sizeof(*s));
}

int ml_secret_read(int fd, ml_secret *out, ml_error *err)
{
	char *buf = calloc(1, ML_SECRET_MAX);
	size_t len = 0;
	int ret = -1;

	memset(out, 0, sizeof(*out));
	if (!buf) {
		ml_error_set(err, "internal", "Out of memory");
		return -1;
	}
	mlock(buf, ML_SECRET_MAX);

	/* Read until EOF: the app closes its end after writing. */
	while (len < ML_SECRET_MAX - 1) {
		ssize_t n = read(fd, buf + len, ML_SECRET_MAX - 1 - len);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			break;
		len += (size_t)n;
	}
	buf[len] = '\0';

	char *nl = strchr(buf, '\n');
	char *value = nl ? nl + 1 : buf + len;
	if (nl)
		*nl = '\0';
	/* Strip one trailing newline from the value; the value may contain spaces. */
	size_t vlen = strlen(value);
	if (vlen && value[vlen - 1] == '\n')
		value[--vlen] = '\0';
	if (vlen && value[vlen - 1] == '\r')
		value[--vlen] = '\0';

	if (!strcmp(buf, "none") || !strcmp(buf, ""))
		out->kind = ML_CRED_NONE;
	else if (!strcmp(buf, "password"))
		out->kind = ML_CRED_PASSWORD;
	else if (!strcmp(buf, "recovery"))
		out->kind = ML_CRED_RECOVERY;
	else if (!strcmp(buf, "bek"))
		out->kind = ML_CRED_BEK_FILE;
	else {
		ml_error_set(err, "bad_request", "Unknown credential kind");
		goto out;
	}
	if (out->kind != ML_CRED_NONE && vlen == 0) {
		ml_error_set(err, "bad_request", "Empty credential");
		goto out;
	}

	/* Move the value to the start of the locked buffer. */
	memmove(buf, value, vlen + 1);
	ml_wipe(buf + vlen + 1, ML_SECRET_MAX - vlen - 1);
	out->value = buf;
	out->cap = ML_SECRET_MAX;
	buf = NULL;
	ret = 0;
out:
	if (buf) {
		ml_wipe(buf, ML_SECRET_MAX);
		munlock(buf, ML_SECRET_MAX);
		free(buf);
	}
	return ret;
}
