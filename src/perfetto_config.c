// SPDX-License-Identifier: MulanPSL-2.0

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "perfetto_config.h"

#define MAX_CUSTOM_CONFIG_BYTES (4U * 1024U * 1024U)

enum scan_state {
	SCAN_NORMAL,
	SCAN_STRING,
	SCAN_LINE_COMMENT,
	SCAN_BLOCK_COMMENT,
};

static int write_all(int fd, const void *data, size_t size)
{
	const unsigned char *cursor = data;

	while (size) {
		ssize_t written = write(fd, cursor, size);

		if (written > 0) {
			cursor += written;
			size -= written;
			continue;
		}
		if (written < 0 && errno == EINTR)
			continue;
		return errno ? -errno : -EIO;
	}
	return 0;
}

static int read_config(const char *path, char **text, size_t *size)
{
	struct stat status;
	char *buffer;
	size_t offset = 0;
	int fd, err = 0;

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	if (fstat(fd, &status)) {
		err = -errno;
		goto out;
	}
	if (!S_ISREG(status.st_mode)) {
		err = -EINVAL;
		goto out;
	}
	if (status.st_size <= 0) {
		err = -ENODATA;
		goto out;
	}
	if ((uint64_t)status.st_size > MAX_CUSTOM_CONFIG_BYTES) {
		err = -EFBIG;
		goto out;
	}
	buffer = malloc((size_t)status.st_size + 1);
	if (!buffer) {
		err = -ENOMEM;
		goto out;
	}
	while (offset < (size_t)status.st_size) {
		ssize_t count = read(fd, buffer + offset,
				     (size_t)status.st_size - offset);

		if (count > 0) {
			offset += count;
			continue;
		}
		if (count < 0 && errno == EINTR)
			continue;
		err = count < 0 ? -errno : -EIO;
		free(buffer);
		goto out;
	}
	buffer[offset] = '\0';
	*text = buffer;
	*size = offset;
out:
	close(fd);
	return err;
}

static bool identifier_start(char character)
{
	return isalpha((unsigned char)character) || character == '_';
}

static bool identifier_character(char character)
{
	return isalnum((unsigned char)character) || character == '_';
}

static size_t duration_field_end(const char *text, size_t size, size_t start)
{
	size_t cursor = start + strlen("duration_ms");
	bool has_digit = false;

	while (cursor < size && isspace((unsigned char)text[cursor]))
		cursor++;
	if (cursor >= size || text[cursor] != ':')
		return 0;
	cursor++;
	while (cursor < size && isspace((unsigned char)text[cursor]))
		cursor++;
	if (cursor < size && (text[cursor] == '+' || text[cursor] == '-'))
		cursor++;
	if (cursor + 1 < size && text[cursor] == '0' &&
	    (text[cursor + 1] == 'x' || text[cursor + 1] == 'X')) {
		cursor += 2;
		while (cursor < size && isxdigit((unsigned char)text[cursor])) {
			has_digit = true;
			cursor++;
		}
	} else {
		while (cursor < size && isdigit((unsigned char)text[cursor])) {
			has_digit = true;
			cursor++;
		}
	}
	if (!has_digit || (cursor < size && identifier_character(text[cursor])))
		return 0;
	while (cursor < size &&
	       (text[cursor] == ' ' || text[cursor] == '\t' ||
		text[cursor] == '\r'))
		cursor++;
	if (cursor < size && (text[cursor] == ';' || text[cursor] == ','))
		cursor++;
	while (cursor < size &&
	       (text[cursor] == ' ' || text[cursor] == '\t' ||
		text[cursor] == '\r'))
		cursor++;
	return cursor;
}

static bool field_is(const char *name, size_t length, const char *expected)
{
	return length == strlen(expected) && !memcmp(name, expected, length);
}

static int write_custom_fields(int fd, const char *text, size_t size,
			       bool *add_write, bool *add_period, bool *add_flush)
{
	enum scan_state state = SCAN_NORMAL;
	char quote = '\0';
	size_t cursor = 0, index = 0;
	unsigned int depth = 0;
	unsigned int ftrace_depth = 0, sys_stats_depth = 0;
	bool escaped = false, read_write_value = false;
	bool sources = false, has_freq = false, has_poll = false;
	size_t string_start = 0;
	int err;

	while (index < size) {
		char character = text[index];

		if (state == SCAN_STRING) {
			if (escaped)
				escaped = false;
			else if (character == '\\')
				escaped = true;
			else if (character == quote) {
				if (ftrace_depth &&
				    (field_is(text + string_start, index - string_start, "power/cpu_frequency") ||
				     field_is(text + string_start, index - string_start, "cpu_frequency")))
					has_freq = true;
				state = SCAN_NORMAL;
			}
			index++;
			continue;
		}
		if (state == SCAN_LINE_COMMENT) {
			if (character == '\n')
				state = SCAN_NORMAL;
			index++;
			continue;
		}
		if (state == SCAN_BLOCK_COMMENT) {
			if (character == '*' && index + 1 < size &&
			    text[index + 1] == '/') {
				state = SCAN_NORMAL;
				index += 2;
			} else {
				index++;
			}
			continue;
		}

		if (character == '"' || character == '\'') {
			state = SCAN_STRING;
			quote = character;
			string_start = index + 1;
			index++;
			continue;
		}
		if (character == '#') {
			state = SCAN_LINE_COMMENT;
			index++;
			continue;
		}
		if (character == '/' && index + 1 < size) {
			if (text[index + 1] == '/') {
				state = SCAN_LINE_COMMENT;
				index += 2;
				continue;
			}
			if (text[index + 1] == '*') {
				state = SCAN_BLOCK_COMMENT;
				index += 2;
				continue;
			}
		}
		/* Comments and whitespace may separate the field from its value. */
		if (read_write_value && character != ':' && !isspace((unsigned char)character)) {
			if (character == 'f' || character == 'F' || character == '0')
				*add_period = *add_flush = false;
			read_write_value = false;
		}
		if (character == '{' || character == '<' || character == '[') {
			depth++;
			index++;
			continue;
		}
		if (character == '}' || character == '>' || character == ']') {
			/* Extend existing sources in place, including angle-bracket
			 * textproto. Keep a caller's explicit polling interval. */
			const char *extra = NULL;

			if (depth && depth == ftrace_depth) {
				if (!has_freq)
					extra = "\nftrace_events: \"power/cpu_frequency\"\n";
				has_freq = true;
				ftrace_depth = 0;
			} else if (depth && depth == sys_stats_depth) {
				if (!has_poll)
					extra = "\ncpufreq_period_ms: 500\n";
				has_poll = true;
				sys_stats_depth = 0;
			}
			if (extra) {
				err = write_all(fd, text + cursor, index - cursor);
				if (!err)
					err = write_all(fd, extra, strlen(extra));
				if (err)
					return err;
				cursor = index;
			}
			if (depth)
				depth--;
			index++;
			continue;
		}
		if (identifier_start(character)) {
			size_t identifier_end = index + 1;
			size_t field_end, length;

			while (identifier_end < size &&
			       identifier_character(text[identifier_end]))
				identifier_end++;
			length = identifier_end - index;
			if (depth) {
				if (field_is(text + index, length, "ftrace_config"))
					ftrace_depth = depth + 1;
				else if (field_is(text + index, length, "sys_stats_config"))
					sys_stats_depth = depth + 1;
				else if (sys_stats_depth && field_is(text + index, length, "cpufreq_period_ms"))
					has_poll = true;
				index = identifier_end;
				continue;
			}
			if (field_is(text + index, length, "data_sources"))
				sources = true;
			if (field_is(text + index, length, "write_into_file")) {
				*add_write = false;
				read_write_value = true;
			} else if (field_is(text + index, length, "output_path")) {
				*add_write = *add_period = *add_flush = false;
			} else if (field_is(text + index, length, "file_write_period_ms")) {
				*add_period = false;
			} else if (field_is(text + index, length, "write_flush_mode") ||
				   field_is(text + index, length, "flush_period_ms") ||
				   field_is(text + index, length, "no_flush_before_write_into_file")) {
				*add_flush = false;
			}
			if (field_is(text + index, length, "duration_ms") &&
			    (field_end = duration_field_end(text, size, index))) {
				err = write_all(fd, text + cursor, index - cursor);
				if (err)
					return err;
				cursor = field_end;
				index = field_end;
				continue;
			}
			index = identifier_end;
			continue;
		}
		index++;
	}
	err = write_all(fd, text + cursor, size - cursor);
	if (!err && sources && !has_poll) {
		/* Custom configs may only have buffer 0. */
		static const char poll[] = "\ndata_sources { config { name: \"linux.sys_stats\" "
			"sys_stats_config { cpufreq_period_ms: 500 } } }\n";

		err = write_all(fd, poll, sizeof(poll) - 1);
	}
	return err;
}

int perfetto_config_write_custom(int output_fd, const char *input_path,
				 uint32_t duration_s, bool ring_buffer, bool flush_on_write)
{
	/* Custom traces can have much smaller central buffers than our presets. */
	static const char write_period[] = "file_write_period_ms: 250\n";
	static const char flush[] = "write_flush_mode: WRITE_FLUSH_ENABLED\n";
	char duration_line[64];
	char *text = NULL;
	bool add_write = true, add_period = true;
	size_t size = 0;
	int length, err;

	if (output_fd < 0 || !input_path || !duration_s)
		return -EINVAL;
	err = read_config(input_path, &text, &size);
	if (err)
		return err;
	if (!text || !size) {
		free(text);
		return -ENODATA;
	}
	err = write_custom_fields(output_fd, text, size, &add_write, &add_period, &flush_on_write);
	if (err)
		goto out;
	if (text[size - 1] != '\n') {
		err = write_all(output_fd, "\n", 1);
		if (err)
			goto out;
	}
	/* Preserve explicit user file settings, including a deliberate opt-out. */
	if (add_write)
		err = write_all(output_fd, PERFETTO_WRITE_INTO_FILE, strlen(PERFETTO_WRITE_INTO_FILE));
	if (!err && add_period)
		err = write_all(output_fd, write_period, sizeof(write_period) - 1);
	if (!err && flush_on_write)
		err = write_all(output_fd, flush, sizeof(flush) - 1);
	if (err || ring_buffer)
		goto out;
	length = snprintf(duration_line, sizeof(duration_line),
			  "duration_ms: %llu\n",
			  ((unsigned long long)duration_s + 1) * 1000);
	if (length < 0 || length >= (int)sizeof(duration_line)) {
		err = -EOVERFLOW;
		goto out;
	}
	err = write_all(output_fd, duration_line, (size_t)length);
out:
	free(text);
	return err;
}
