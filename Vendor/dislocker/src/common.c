/* -*- coding: utf-8 -*- */
/* -*- mode: c -*- */
/*
 * Dislocker -- enables to read/write on BitLocker encrypted partitions under
 * Linux
 * Copyright (C) 2012-2013  Romain Coltel, Hervé Schauer Consultants
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2
 * of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301,
 * USA.
 */

#include <unistd.h>

#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#if defined(__DARWIN)
#include <sys/disk.h>
#endif
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include "dislocker/return_values.h"
#include "dislocker/common.h"

/**
 * Here are wrappers for low-level and common used functions
 * These check the return value and print debug info if needed
 */


/**
 * open syscall wrapper
 *
 * @param file The file (with its path) to open
 * @param flags The mode(s) along the opening (read/write/...)
 * @return The file descriptor returned by the actual open
 */
#define DIS_XOPEN_ARBITRARY_VALUE 42
#define DIS_XOPEN_FAIL_STR "Failed to open file"
#define DIS_XOPEN_FAIL_LEN sizeof(DIS_XOPEN_FAIL_STR)
int dis_open(const char* file, int flags)
{
	int fd = -1;

	dis_printf(L_DEBUG, "Trying to open '%s'...\n", file);

	/*
	 * "/dev/fd/N": use the already-open descriptor N. On macOS, opening
	 * /dev/fd/N re-checks permissions on the underlying device instead of
	 * duplicating the descriptor, which fails for a device handed over by
	 * a privileged process. Requests for more access than N has fail with
	 * EACCES, so callers can fall back to read-only as with open().
	 */
	if(strncmp(file, "/dev/fd/", 8) == 0)
	{
		char* end = NULL;
		long n = strtol(file + 8, &end, 10);
		int have = -1;
		if(end && *end == '\0' && n >= 0 && n <= INT_MAX)
			have = fcntl((int) n, F_GETFL);
		if(have >= 0)
		{
			int want = flags & O_ACCMODE;
			if(want != O_RDONLY && (have & O_ACCMODE) == O_RDONLY)
			{
				errno = EACCES;
				fd = -1;
			}
			else
				fd = fcntl((int) n, F_DUPFD_CLOEXEC, 0);
			if(fd < 0)
				dis_errno = errno;
			return fd;
		}
	}

	if((fd = open(file, flags)) < 0)
	{
		char err_string[DIS_XOPEN_FAIL_LEN + DIS_XOPEN_ARBITRARY_VALUE + 4] = {0,};
		char file_truncated[DIS_XOPEN_ARBITRARY_VALUE] = {0,};

		dis_errno = errno;

		snprintf(file_truncated, DIS_XOPEN_ARBITRARY_VALUE, "%s", file);

		if(DIS_XOPEN_ARBITRARY_VALUE < strlen(file))
		{
			file_truncated[DIS_XOPEN_ARBITRARY_VALUE-4] = '.';
			file_truncated[DIS_XOPEN_ARBITRARY_VALUE-3] = '.';
			file_truncated[DIS_XOPEN_ARBITRARY_VALUE-2] = '.';
		}

		snprintf(
			err_string,
			DIS_XOPEN_FAIL_LEN + DIS_XOPEN_ARBITRARY_VALUE + 4,
			DIS_XOPEN_FAIL_STR " '%s'",
			file_truncated
		);

		dis_printf(L_ERROR, "%s: %s\n", err_string, strerror(dis_errno));
		return -1;
	}

	dis_printf(L_DEBUG, "Opened (fd #%d).\n", fd);

	return fd;
}


/**
 * close syscall wrapper
 *
 * @param fd The result of an dis_open call
 * @return The result of the close call
 */
#define DIS_XCLOSE_FAIL_STR "Failed to close previously opened stream"
#define DIS_XCLOSE_FAIL_LEN sizeof(DIS_XCLOSE_FAIL_STR)
int dis_close(int fd)
{
	int res = -1;

	dis_printf(L_DEBUG, "Trying to close fd #%d...\n", fd);

	if((res = close(fd)) < 0)
	{
		dis_errno = errno;
		dis_printf(L_ERROR, DIS_XCLOSE_FAIL_STR " #%d: %s\n", fd, strerror(errno));
	}

	return res;
}


/**
 * read syscall wrapper
 *
 * @param fd The file to read from
 * @param buf The buffer where to put read data
 * @param count The number of bytes to read
 * @return The number of bytes read
 */
#define DIS_XREAD_FAIL_STR "Failed to read in"
#define DIS_XREAD_FAIL_LEN sizeof(DIS_XREAD_FAIL_STR)
ssize_t dis_read(int fd, void* buf, size_t count)
{
	ssize_t res = -1;

	dis_printf(L_DEBUG, "Reading %# " F_SIZE_T " bytes from #%d into %p\n", count, fd, buf);

#if defined(__FREEBSD) || defined(__DARWIN)
	/*
	 * FreeBSD's devices, and macOS disk devices, are to be accessed one
	 * block at a time: reads must start and end on a block boundary.
	 * So we count the number of blocks the requested read is on, read them
	 * all and copy to the user only the requested data. Regular files
	 * (disk images) are read directly.
	 */
	uint32_t sector_size = 512;
	struct stat st;
	int aligned_io = 0;
	if(fstat(fd, &st) == 0 && (S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode)))
	{
		aligned_io = 1;
#if defined(__DARWIN)
		uint32_t block_size = 0;
		if(ioctl(fd, DKIOCGETBLOCKSIZE, &block_size) == 0 && block_size >= 512)
			sector_size = block_size;
#endif
	}
	off_t offset = 0;
	off_t new_offset = -1;
	size_t old_count = count;
	void* old_buf = buf;

	if(aligned_io)
	{
		offset = lseek(fd, 0, SEEK_CUR);
		new_offset = (offset / sector_size) * sector_size;
		off_t end_offset = offset + (off_t)count;
		off_t new_end = ((end_offset + sector_size - 1) / sector_size) * sector_size;
		count = (size_t)(new_end - new_offset);

		if(lseek(fd, new_offset, SEEK_SET) != new_offset)
		{
			dis_printf(
				L_ERROR,
				"Cannot lseek(2) to boundary %#" F_OFF_T "\n",
				new_offset
			);
			errno = EIO;
			return -1;
		}

		buf = dis_malloc(count * sizeof(char));
		if(buf == NULL)
		{
			dis_printf(
				L_ERROR,
				"Cannot malloc %" F_SIZE_T " bytes\n",
				count * sizeof(char)
			);
			errno = EIO;
			return -1;
		}
	}
#endif

	if((res = read(fd, buf, count)) < 0)
	{
		dis_errno = errno;
		dis_printf(L_ERROR, DIS_XREAD_FAIL_STR " #%d: %s\n", fd, strerror(errno));
	}

#if defined(__FREEBSD) || defined(__DARWIN)
	if(aligned_io)
	{
		ssize_t got = res;
		/* What is remaining is just to copy actual data */
		if(got >= (offset - new_offset) + (off_t)old_count)
			memcpy(old_buf, (char*) buf + (offset - new_offset), old_count);
		dis_free(buf);

		if(lseek(fd, offset + (off_t)old_count, SEEK_SET) == -1)
		{
			dis_printf(
				L_ERROR,
				"Cannot lseek(2) for restore to %#" F_OFF_T "\n",
				offset + (off_t)old_count
			);
			errno = EIO;
			return -1;
		}

		/* Fake the return value */
		if(got < 0)
			res = got;
		else if(got >= (offset - new_offset) + (off_t)old_count)
			res = (ssize_t) old_count;
		else
			res = got > (offset - new_offset) ? got - (offset - new_offset) : 0;
	}
#endif

	return res;
}


/**
 * write syscall wrapper
 *
 * @param fd The file to write to
 * @param buf The buffer where to put data
 * @param count The number of bytes to write
 * @return The number of bytes written
 */
#define DIS_XWRITE_FAIL_STR "Failed to write in"
#define DIS_XWRITE_FAIL_LEN sizeof(DIS_XWRITE_FAIL_STR)
ssize_t dis_write(int fd, void* buf, size_t count)
{
	ssize_t res = -1;

	dis_printf(L_DEBUG, "Writing %#" F_SIZE_T " bytes to #%d from %p\n", count, fd, buf);

	if((res = write(fd, buf, count)) < 0)
	{
		dis_errno = errno;
		dis_printf(L_ERROR, DIS_XWRITE_FAIL_STR " #%d: %s\n", fd, strerror(errno));
	}

	return res;
}


/**
 * lseek syscall wrapper
 *
 * @param fd Move cursor of this file descriptor
 * @param offset To this offset
 * @param whence  According to this whence
 * @return The result of the lseek call
 */
#define DIS_XSEEK_FAIL_STR "Failed to seek in"
#define DIS_XSEEK_FAIL_LEN sizeof(DIS_XSEEK_FAIL_STR)
off_t dis_lseek(int fd, off_t offset, int whence)
{
	off_t res = -1;

	dis_printf(L_DEBUG, "Positioning #%d at offset %lld from %d\n", fd, offset, whence);

	if((res = lseek(fd, offset, whence)) < 0)
	{
		dis_errno = errno;
		dis_printf(L_ERROR, DIS_XSEEK_FAIL_STR " #%d: %s\n", fd, strerror(errno));
	}

	return res;
}


/**
 * Print data in hexa
 *
 * @param data Data to print
 * @param data_len Length of the data to print
 */
void hexdump(DIS_LOGS level, uint8_t* data, size_t data_len)
{
	size_t i, j, max = 0;
	size_t offset = 16;

	for(i = 0; i < data_len; i += offset)
	{
		char s[512] = {0,};

		snprintf(s, 12, "0x%.8zx ", i);
		max = (i+offset > data_len ? data_len : i + offset);

		for(j = i; j < max; j++)
			snprintf(&s[11 + 3*(j-i)], 4, "%.2x%s", data[j], (j-i == offset/2-1 && j+1 != max) ? "-" : " ");

		dis_printf(level, "%s\n", s);
	}
}


/**
 * Apply a bitwise-xor on two buffers
 *
 * @param buf1 The first buffer to xor
 * @param buf2 The second buffer to xor
 * @param size The size of the two buffers
 * @param output The resulted xored output (the result is put into buf1 if no output buffer is given)
 */
void xor_buffer(unsigned char* buf1, const unsigned char* buf2, unsigned char* output, size_t size)
{
	size_t loop;
	unsigned char* tmp = NULL;

	if(output)
		tmp = output;
	else
		tmp = buf1;

	for(loop = 0; loop < size; ++loop, ++buf1, ++buf2, ++tmp)
		*tmp = *buf1 ^ *buf2;
}


/**
 * Clean memory before freeing
 *
 * @param ptr A pointer to the memory region
 * @param size The size of the region
 */
void memclean(void* ptr, size_t size)
{
	memset(ptr, 0, size);
	dis_free(ptr);
}

#ifdef _HAVE_RUBY

VALUE rb_hexdump(uint8_t* data, size_t data_len)
{
	VALUE rb_str = rb_str_new("", 0);
	size_t i, j, max = 0;
	size_t offset = 16;

	for(i = 0; i < data_len; i += offset)
	{
		char s[512] = {0,};

		snprintf(s, 12, "0x%.8zx ", i);
		max = (i+offset > data_len ? data_len : i + offset);

		for(j = i; j < max; j++)
			snprintf(&s[11 + 3*(j-i)], 4, "%.2x%s", data[j], (j-i == offset/2-1 && j+1 != max) ? "-" : " ");

		rb_str_catf(rb_str, "%s\n", s);
	}

	return rb_str;
}

#endif /* _HAVE_RUBY */


/**
 * Counts the numbers of bytes that represent a string in a UTF-16 null-terminated string
 *
 * @param data A pointer to the string
 * @return The number of bytes in the string
 */
size_t strlen_utf16(char *data, size_t max_length)
{
	size_t i = 0;
	/* There should be at least 2 bytes (one character) */
	if (!data || max_length < 2)
		return 0;

	while (i < (max_length - 1))
	{
		/* Taking 2 bytes at a time (one character)
		 * If both values in current (even) index i and next (odd) index i are 0
		 * then it is the end of the string
		 */
		if (data[i] == 0 && data[i+1] == 0) break;
		i+=2;
	}
	return i;
}
