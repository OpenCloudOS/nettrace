// SPDX-License-Identifier: MulanPSL-2.0

#ifndef _H_PERFETTO_TRIM
#define _H_PERFETTO_TRIM

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

/* Rotate only between complete packets. The previous segment is reusable
 * once the current one spans a full retention window. */
struct perfetto_window {
	FILE *previous, *current;
	uint64_t start_ns, span_ns;
	struct byte_buffer *pending;
};

int capture_tempfile(const char *path, FILE **file);
int perfetto_window_open(struct perfetto_window *window, const char *path,
			 uint64_t span_ns);
int perfetto_window_write(struct perfetto_window *window, uint64_t now_ns,
			  const void *data, size_t size);
int perfetto_window_feed(struct perfetto_window *window, int header_fd, uint64_t now_ns,
			 const void *data, size_t size);
int perfetto_window_save(struct perfetto_window *window, int output_fd,
			 uint64_t boottime_cutoff_ns, uint64_t monotonic_cutoff_ns);
void perfetto_window_close(struct perfetto_window *window);

/* Descriptors remain owned by the caller. Output is written at its current offset. */
int perfetto_copy_checked(int input_fd, int output_fd, bool *setup_errors);

int perfetto_trim_stream(int input_fd, int output_fd,
			uint64_t boottime_cutoff_ns, uint64_t monotonic_cutoff_ns);

int perfetto_trim_file(const char *path, uint64_t boottime_cutoff_ns,
		       uint64_t monotonic_cutoff_ns);

#endif
