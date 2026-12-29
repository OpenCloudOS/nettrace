// SPDX-License-Identifier: MulanPSL-2.0

#ifndef _H_PERFETTO_CONFIG
#define _H_PERFETTO_CONFIG

#include <stdbool.h>
#include <stdint.h>

#define PERFETTO_WRITE_INTO_FILE "write_into_file: true\n"
#define PERFETTO_FILE_STREAMING PERFETTO_WRITE_INTO_FILE "file_write_period_ms: 1000\n"

int perfetto_config_write_custom(int output_fd, const char *input_path,
				 uint32_t duration_s, bool ring_buffer, bool flush_on_write);

#endif
