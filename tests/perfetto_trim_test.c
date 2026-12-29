// SPDX-License-Identifier: MulanPSL-2.0

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "perfetto_trim.h"

static int write_all(int fd, const unsigned char *data, size_t size)
{
	while (size) {
		ssize_t count = write(fd, data, size);

		if (count <= 0)
			return -1;
		data += count;
		size -= count;
	}
	return 0;
}

static int run_trim_test(void)
{
	static const unsigned char input[] = {
		0x0a, 0x02, 0x32, 0x00,
		0x0a, 0x02, 0x40, 0x64,
		0x0a, 0x03, 0x40, 0xc8, 0x01,
		0x0a, 0x0d, 0x0a, 0x0b, 0x08, 0x00,
		0x12, 0x02, 0x08, 0x64,
		0x12, 0x03, 0x08, 0xc8, 0x01,
	};
	static const unsigned char expected[] = {
		0x0a, 0x02, 0x32, 0x00,
		0x0a, 0x03, 0x40, 0xc8, 0x01,
		0x0a, 0x09, 0x0a, 0x07, 0x08, 0x00,
		0x12, 0x03, 0x08, 0xc8, 0x01,
	};
	unsigned char actual[sizeof(input)] = {};
	char path[] = "/tmp/anettrace-perfetto-trim.XXXXXX";
	ssize_t size;
	int fd = mkstemp(path);
	int result = 1;

	if (fd < 0 || write_all(fd, input, sizeof(input)) || close(fd))
		goto cleanup;
	fd = -1;
	if (perfetto_trim_file(path, 150, 150))
		goto cleanup;
	fd = open(path, O_RDONLY);
	if (fd < 0)
		goto cleanup;
	size = read(fd, actual, sizeof(actual));
	if (size == (ssize_t)sizeof(expected) &&
	    !memcmp(actual, expected, sizeof(expected)))
		result = 0;

cleanup:
	if (fd >= 0)
		close(fd);
	unlink(path);
	return result;
}

static int run_compact_sched_rejection_test(void)
{
	static const unsigned char input[] = {
		0x0a, 0x04, 0x0a, 0x02, 0x22, 0x00,
	};
	unsigned char actual[sizeof(input)] = {};
	char path[] = "/tmp/anettrace-perfetto-compact.XXXXXX";
	ssize_t size;
	int fd = mkstemp(path);
	int result = 1;

	if (fd < 0 || write_all(fd, input, sizeof(input)) || close(fd))
		goto cleanup;
	fd = -1;
	if (perfetto_trim_file(path, 150, 150) != -ENOTSUP)
		goto cleanup;
	fd = open(path, O_RDONLY);
	if (fd < 0)
		goto cleanup;
	size = read(fd, actual, sizeof(actual));
	if (size == (ssize_t)sizeof(input) &&
	    !memcmp(actual, input, sizeof(input)))
		result = 0;

cleanup:
	if (fd >= 0)
		close(fd);
	unlink(path);
	return result;
}

static int run_sequence_clock_default_test(void)
{
	static const unsigned char input[] = {
		0x0a, 0x08, 0x50, 0x07, 0xda, 0x03, 0x03, 0xd0, 0x03, 0x03,
		0x0a, 0x04, 0x50, 0x07, 0x40, 0x64,
		0x0a, 0x05, 0x50, 0x07, 0x40, 0xc8, 0x01,
	};
	static const unsigned char expected[] = {
		0x0a, 0x08, 0x50, 0x07, 0xda, 0x03, 0x03, 0xd0, 0x03, 0x03,
		0x0a, 0x05, 0x50, 0x07, 0x40, 0xc8, 0x01,
	};
	unsigned char actual[sizeof(input)] = {};
	char path[] = "/tmp/anettrace-perfetto-default.XXXXXX";
	ssize_t size;
	int fd = mkstemp(path);
	int result = 1;

	if (fd < 0 || write_all(fd, input, sizeof(input)) || close(fd))
		goto cleanup;
	fd = -1;
	if (perfetto_trim_file(path, 50, 150))
		goto cleanup;
	fd = open(path, O_RDONLY);
	if (fd < 0)
		goto cleanup;
	size = read(fd, actual, sizeof(actual));
	if (size == (ssize_t)sizeof(expected) &&
	    !memcmp(actual, expected, sizeof(expected)))
		result = 0;

cleanup:
	if (fd >= 0)
		close(fd);
	unlink(path);
	return result;
}

static int run_window_test(void)
{
	static const unsigned char header[] = {0x0a, 0x02, 0x32, 0};
	static const unsigned char initial_tree[] = {0x0a, 4, 0x40, 2, 0x12, 0};
	static const unsigned char early_update[] = {0x0a, 4, 0x40, 3, 0x12, 0};
	static const unsigned char tree_update[] = {0x0a, 4, 0x40, 7, 0x12, 0};
	static const unsigned char expected[] = {
		0x0a, 0x02, 0x32, 0,
		0x0a, 4, 0x40, 2, 0x12, 0, /* initial tree survives rotation */
		0x0a, 4, 0x40, 3, 0x12, 0, /* process created in an expired segment */
		0x0a, 4, 0x40, 7, 0x12, 0, /* metadata preceding the cutoff */
		0x0a, 0x02, 0x40, 9,
		0x0a, 0x02, 0x40, 10, 0x0a, 0x02, 0x40, 11,
		0x0a, 0x02, 0x40, 12,
	};
	unsigned char actual[sizeof(expected) + 1];
	struct perfetto_window window = {};
	char path[] = "/tmp/anettrace-perfetto-window.XXXXXX";
	int fd = mkstemp(path);
	unsigned int i, j;
	int result = 1;

	if (fd < 0 || perfetto_window_open(&window, path, 3))
		goto cleanup;
	if (perfetto_window_feed(&window, fd, 1, header, sizeof(header)))
		goto cleanup;
	for (i = 1; i <= 12; i++) {
		unsigned char packet[] = {0x0a, 0x02, 0x40, i};

		if (i == 2 && perfetto_window_feed(&window, fd, i, initial_tree, sizeof(initial_tree)))
			goto cleanup;
		if (i == 3 && perfetto_window_feed(&window, fd, i, early_update, sizeof(early_update)))
			goto cleanup;
		if (i == 7 && perfetto_window_feed(&window, fd, i, tree_update, sizeof(tree_update)))
			goto cleanup;
		for (j = 0; j < sizeof(packet); j++)
			if (perfetto_window_feed(&window, fd, i, packet + j, 1))
				goto cleanup;
	}
	if (perfetto_window_save(&window, fd, 9, 9) ||
	    lseek(fd, 0, SEEK_SET) < 0 ||
	    read(fd, actual, sizeof(actual)) != (ssize_t)sizeof(expected) ||
	    memcmp(actual, expected, sizeof(expected)))
		goto cleanup;
	if (perfetto_window_feed(&window, fd, 12, "\x0a\x80", 2) ||
	    perfetto_window_save(&window, fd, 9, 9) != -EBADMSG)
		goto cleanup;
	result = 0;
cleanup:
	perfetto_window_close(&window);
	if (fd >= 0) {
		close(fd);
		unlink(path);
	}
	return result;
}

static int run_copy_test(void)
{
	/* A late frame can have an earlier timestamp than an already read
	 * batch. Only the read notifications should move, byte for byte. */
	static const unsigned char input[] = {
		0x0a, 5, 0x50, 1, 0xd0, 2, 1, /* first packet of legacy producer */
		0x0a, 5, 0xd0, 2, 1, 0x50, 2, /* different sequence */
		0x0a, 0x05, 0xaa, 0x04, 2, 0x18, 1, /* all_data_sources_flushed */
		0x0a, 0x07, 0x40, 9, 0xaa, 0x04, 2, 0x20, 1,
		0x0a, 0x02, 0x40, 8,
		0x0a, 0x07, 0x40, 10, 0xaa, 0x04, 2, 0x20, 1,
		0x0a, 0x02, 0x40, 7,
	};
	static const unsigned char expected[] = {
		0x0a, 5, 0x50, 1, 0xd0, 2, 1,
		0x0a, 5, 0xd0, 2, 1, 0x50, 2,
		0x0a, 0x05, 0xaa, 0x04, 2, 0x18, 1,
		0x0a, 0x02, 0x40, 8,
		0x0a, 0x02, 0x40, 7,
		0x0a, 0x07, 0x40, 9, 0xaa, 0x04, 2, 0x20, 1,
		0x0a, 0x07, 0x40, 10, 0xaa, 0x04, 2, 0x20, 1,
	};
	static const unsigned char failed_flush[] = {
		0x0a, 5, 0x9a, 0x02, 2, 0x78, 2,
	};
	unsigned char actual[sizeof(expected) + 1];
	FILE *src = tmpfile(), *dst = tmpfile();
	int result = 1;

	if (!src || !dst)
		goto cleanup;
	if (write_all(fileno(src), input, sizeof(input)) ||
	    lseek(fileno(src), 0, SEEK_SET) < 0 ||
	    perfetto_copy_checked(fileno(src), fileno(dst), NULL) ||
	    lseek(fileno(dst), 0, SEEK_SET) < 0 ||
	    read(fileno(dst), actual, sizeof(actual)) != (ssize_t)sizeof(expected) ||
	    memcmp(actual, expected, sizeof(expected)))
		goto cleanup;
	if (write_all(fileno(src), failed_flush, sizeof(failed_flush)) ||
	    lseek(fileno(src), sizeof(input), SEEK_SET) < 0 ||
	    perfetto_copy_checked(fileno(src), fileno(dst), NULL) != -ENOBUFS)
		goto cleanup;
	result = 0;
cleanup:
	if (src)
		fclose(src);
	if (dst)
		fclose(dst);
	return result;
}

int main(int argc, char **argv)
{
	if (argc == 3) {
		uint64_t cutoff = strtoull(argv[2], NULL, 10);
		int err = perfetto_trim_file(argv[1], cutoff, cutoff);

		if (err)
			fprintf(stderr, "trim failed: %s (%d)\n", strerror(-err), err);
		return err ? 1 : 0;
	}
	if (run_trim_test()) {
		fprintf(stderr, "Perfetto time-window trim test failed\n");
		return 1;
	}
	if (run_copy_test()) {
		fprintf(stderr, "Perfetto checked stream copy test failed\n");
		return 1;
	}
	if (run_window_test()) {
		fprintf(stderr, "streamed Perfetto window test failed\n");
		return 1;
	}
	if (run_compact_sched_rejection_test()) {
		fprintf(stderr, "compact sched rejection test failed\n");
		return 1;
	}
	if (run_sequence_clock_default_test()) {
		fprintf(stderr, "sequence clock default test failed\n");
		return 1;
	}
	return 0;
}
