/*
 * Minimal JSON-lines writer for engine -> app events.
 *
 * Copyright (C) 2026 MacLocker contributors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <inttypes.h>
#include <string.h>

#include "maclocker.h"

static void comma(ml_json *j)
{
	if (j->need_comma[j->depth])
		fputc(',', j->f);
	j->need_comma[j->depth] = true;
}

static void put_string(FILE *f, const char *s)
{
	fputc('"', f);
	for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; p++) {
		switch (*p) {
		case '"':  fputs("\\\"", f); break;
		case '\\': fputs("\\\\", f); break;
		case '\n': fputs("\\n", f); break;
		case '\r': fputs("\\r", f); break;
		case '\t': fputs("\\t", f); break;
		default:
			if (*p < 0x20)
				fprintf(f, "\\u%04x", *p);
			else
				fputc(*p, f);
		}
	}
	fputc('"', f);
}

static void key(ml_json *j, const char *k)
{
	comma(j);
	if (k) {
		put_string(j->f, k);
		fputc(':', j->f);
	}
}

void ml_json_begin(ml_json *j, FILE *f)
{
	memset(j, 0, sizeof(*j));
	j->f = f;
	fputc('{', f);
}

void ml_json_end(ml_json *j)
{
	fputs("}\n", j->f);
	fflush(j->f);
}

void ml_json_obj_begin(ml_json *j, const char *k)
{
	key(j, k);
	fputc('{', j->f);
	if (j->depth < 15)
		j->depth++;
	j->need_comma[j->depth] = false;
}

void ml_json_obj_end(ml_json *j)
{
	fputc('}', j->f);
	if (j->depth > 0)
		j->depth--;
}

void ml_json_str(ml_json *j, const char *k, const char *v)
{
	key(j, k);
	if (v)
		put_string(j->f, v);
	else
		fputs("null", j->f);
}

void ml_json_bool(ml_json *j, const char *k, bool v)
{
	key(j, k);
	fputs(v ? "true" : "false", j->f);
}

void ml_json_u64(ml_json *j, const char *k, uint64_t v)
{
	key(j, k);
	fprintf(j->f, "%" PRIu64, v);
}

void ml_json_int(ml_json *j, const char *k, long long v)
{
	key(j, k);
	fprintf(j->f, "%lld", v);
}

void ml_json_error(FILE *f, const char *event, const ml_error *err)
{
	ml_json j;
	ml_json_begin(&j, f);
	ml_json_str(&j, "event", event);
	ml_json_str(&j, "error", err->id ? err->id : "internal");
	ml_json_str(&j, "message", err->message);
	ml_json_end(&j);
}
