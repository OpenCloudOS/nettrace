// SPDX-License-Identifier: MulanPSL-2.0

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "perfetto_trim.h"

#define PERFETTO_CLOCK_BOOTTIME 6
#define PERFETTO_CLOCK_MONOTONIC 3

struct byte_buffer {
	unsigned char *data;
	size_t size;
	size_t capacity;
};

struct ftrace_cpu {
	struct ftrace_cpu *next;
	uint64_t sequence, cpu, overrun, commit_overrun, dropped;
};

struct packet_sequence {
	struct packet_sequence *next;
	uint64_t id;
};

struct copy_state {
	struct byte_buffer deferred_reads;
	struct ftrace_cpu *baselines;
	struct packet_sequence *sequences;
	bool setup_errors;
};

struct wire_field {
	const unsigned char *start;
	const unsigned char *payload;
	const unsigned char *end;
	uint64_t key;
	uint64_t value;
	size_t payload_size;
	unsigned int number;
	unsigned int wire;
};

struct clock_default {
	struct clock_default *next;
	uint64_t sequence_id;
	uint64_t clock_id;
};

struct trim_state {
	struct clock_default *clock_defaults;
};

static int decode_varint(const unsigned char *cursor,
			 const unsigned char *end, uint64_t *value,
			 const unsigned char **next)
{
	uint64_t result = 0;
	unsigned int shift;

	for (shift = 0; shift < 64 && cursor < end; shift += 7) {
		unsigned char byte = *cursor++;

		if (shift == 63 && byte > 1)
			return -EBADMSG;
		result |= (uint64_t)(byte & 0x7f) << shift;
		if (!(byte & 0x80)) {
			*value = result;
			*next = cursor;
			return 0;
		}
	}
	return -EBADMSG;
}

static int next_field(const unsigned char **cursor,
		      const unsigned char *end, struct wire_field *field)
{
	const unsigned char *position = *cursor;
	uint64_t length;
	int err;

	memset(field, 0, sizeof(*field));
	field->start = position;
	err = decode_varint(position, end, &field->key, &position);
	if (err || !field->key)
		return -EBADMSG;
	field->number = field->key >> 3;
	field->wire = field->key & 7;
	switch (field->wire) {
	case 0:
		err = decode_varint(position, end, &field->value, &position);
		if (err)
			return err;
		break;
	case 1:
		if ((size_t)(end - position) < 8)
			return -EBADMSG;
		position += 8;
		break;
	case 2:
		err = decode_varint(position, end, &length, &position);
		if (err || length > (uint64_t)(end - position))
			return -EBADMSG;
		field->payload = position;
		field->payload_size = (size_t)length;
		position += field->payload_size;
		break;
	case 5:
		if ((size_t)(end - position) < 4)
			return -EBADMSG;
		position += 4;
		break;
	default:
		return -EPROTOTYPE;
	}
	field->end = position;
	*cursor = position;
	return 0;
}

static int buffer_reserve(struct byte_buffer *buffer, size_t extra)
{
	size_t capacity;
	void *data;

	if (extra <= buffer->capacity - buffer->size)
		return 0;
	capacity = buffer->capacity ? buffer->capacity : 4096;
	while (capacity - buffer->size < extra) {
		if (capacity > SIZE_MAX / 2)
			return -EOVERFLOW;
		capacity *= 2;
	}
	data = realloc(buffer->data, capacity);
	if (!data)
		return -ENOMEM;
	buffer->data = data;
	buffer->capacity = capacity;
	return 0;
}

static int buffer_append(struct byte_buffer *buffer, const void *data,
			 size_t size)
{
	int err;

	if (!size)
		return 0;
	err = buffer_reserve(buffer, size);
	if (err)
		return err;
	memcpy(buffer->data + buffer->size, data, size);
	buffer->size += size;
	return 0;
}

static int buffer_varint(struct byte_buffer *buffer, uint64_t value)
{
	unsigned char encoded[10];
	size_t count = 0;

	do {
		encoded[count] = value & 0x7f;
		value >>= 7;
		if (value)
			encoded[count] |= 0x80;
		count++;
	} while (value);
	return buffer_append(buffer, encoded, count);
}

static int buffer_field(struct byte_buffer *buffer,
			const struct wire_field *field)
{
	return buffer_append(buffer, field->start,
			     (size_t)(field->end - field->start));
}

static int message_varint(const struct wire_field *message,
			  unsigned int number, uint64_t *value,
			  bool *present)
{
	const unsigned char *cursor = message->payload;
	const unsigned char *end = cursor + message->payload_size;

	*present = false;
	while (cursor < end) {
		struct wire_field field;
		int err = next_field(&cursor, end, &field);

		if (err)
			return err;
		if (field.number == number && field.wire == 0) {
			*value = field.value;
			*present = true;
		}
	}
	return 0;
}

static bool clock_default_get(const struct trim_state *state,
			      uint64_t sequence_id, uint64_t *clock_id)
{
	const struct clock_default *entry;

	for (entry = state->clock_defaults; entry; entry = entry->next) {
		if (entry->sequence_id != sequence_id)
			continue;
		*clock_id = entry->clock_id;
		return true;
	}
	return false;
}

static int clock_default_set(struct trim_state *state, uint64_t sequence_id,
			     uint64_t clock_id)
{
	struct clock_default *entry;

	for (entry = state->clock_defaults; entry; entry = entry->next) {
		if (entry->sequence_id == sequence_id) {
			entry->clock_id = clock_id;
			return 0;
		}
	}
	entry = malloc(sizeof(*entry));
	if (!entry)
		return -ENOMEM;
	entry->sequence_id = sequence_id;
	entry->clock_id = clock_id;
	entry->next = state->clock_defaults;
	state->clock_defaults = entry;
	return 0;
}

static void trim_state_free(struct trim_state *state)
{
	struct clock_default *entry = state->clock_defaults;

	while (entry) {
		struct clock_default *next = entry->next;

		free(entry);
		entry = next;
	}
}

static int event_timestamp(const struct wire_field *event,
			   uint64_t *timestamp, bool *present)
{
	const unsigned char *cursor = event->payload;
	const unsigned char *end = cursor + event->payload_size;

	*present = false;
	while (cursor < end) {
		struct wire_field field;
		int err = next_field(&cursor, end, &field);

		if (err)
			return err;
		if (field.number == 1 && field.wire == 0) {
			*timestamp = field.value;
			*present = true;
		}
	}
	return 0;
}

static int trim_ftrace_bundle(const struct wire_field *bundle,
			      uint64_t cutoff_ns,
			      struct byte_buffer *trimmed)
{
	const unsigned char *cursor = bundle->payload;
	const unsigned char *end = cursor + bundle->payload_size;

	while (cursor < end) {
		struct wire_field field;
		uint64_t timestamp = 0;
		bool present;
		int err = next_field(&cursor, end, &field);

		if (err)
			return err;
		if (field.number == 4)
			return -ENOTSUP;
		if (field.number != 2 || field.wire != 2) {
			err = buffer_field(trimmed, &field);
			if (err)
				return err;
			continue;
		}
		err = event_timestamp(&field, &timestamp, &present);
		if (err)
			return err;
		if (!present || timestamp >= cutoff_ns) {
			err = buffer_field(trimmed, &field);
			if (err)
				return err;
		}
	}
	return 0;
}

static int packet_metadata(const unsigned char *packet, size_t size,
			   uint64_t *timestamp, uint64_t *clock_id,
			   uint64_t *sequence_id,
			   uint64_t *default_clock_id,
			   bool *has_timestamp, bool *keep_packet,
			   bool *has_sequence, bool *has_default_clock)
{
	const unsigned char *cursor = packet;
	const unsigned char *end = packet + size;

	*timestamp = 0;
	*clock_id = 0;
	*has_timestamp = false;
	*keep_packet = false;
	*has_sequence = false;
	*has_default_clock = false;
	while (cursor < end) {
		struct wire_field field;
		int err = next_field(&cursor, end, &field);

		if (err)
			return err;
		if (field.number == 8 && field.wire == 0) {
			*timestamp = field.value;
			*has_timestamp = true;
		} else if (field.number == 58 && field.wire == 0) {
			*clock_id = field.value;
		} else if (field.number == 10 && field.wire == 0) {
			*sequence_id = field.value;
			*has_sequence = true;
		} else if ((field.number == 1 || field.number == 2) && field.wire == 2) {
			/* Ftrace is trimmed per event. ProcessTree updates preceding
			 * the cutoff can still describe threads active in the window. */
			*keep_packet = true;
		} else if (field.number == 59 && field.wire == 2) {
			err = message_varint(&field, 58, default_clock_id,
					     has_default_clock);
			if (err)
				return err;
		} else if (field.number == 50 || field.number == 133) {
			return -EPROTONOSUPPORT;
		}
	}
	return 0;
}

static int trim_packet(const unsigned char *packet, size_t size,
		       uint64_t boottime_cutoff_ns,
		       uint64_t monotonic_cutoff_ns,
		       struct trim_state *state,
		       struct byte_buffer *trimmed,
		       bool *keep)
{
	const unsigned char *cursor = packet;
	const unsigned char *end = packet + size;
	uint64_t timestamp, clock_id, sequence_id = 0, default_clock_id = 0;
	bool has_timestamp, keep_packet, has_sequence, has_default_clock;
	int err;

	*keep = false;
	err = packet_metadata(packet, size, &timestamp, &clock_id,
			      &sequence_id, &default_clock_id,
			      &has_timestamp, &keep_packet,
			      &has_sequence, &has_default_clock);
	if (err)
		return err;
	if (has_sequence && has_default_clock) {
		err = clock_default_set(state, sequence_id, default_clock_id);
		if (err)
			return err;
	}
	if (!clock_id && has_sequence)
		clock_default_get(state, sequence_id, &clock_id);
	if (!keep_packet && has_timestamp) {
		if ((!clock_id || clock_id == PERFETTO_CLOCK_BOOTTIME) &&
		    timestamp < boottime_cutoff_ns)
			return 0;
		if (clock_id == PERFETTO_CLOCK_MONOTONIC &&
		    timestamp < monotonic_cutoff_ns)
			return 0;
	}
	while (cursor < end) {
		struct wire_field field;

		err = next_field(&cursor, end, &field);
		if (err)
			return err;
		if (field.number == 1 && field.wire == 2) {
			struct byte_buffer bundle = {};

			err = trim_ftrace_bundle(&field, boottime_cutoff_ns,
						  &bundle);
			if (!err)
				err = buffer_varint(trimmed, field.key);
			if (!err)
				err = buffer_varint(trimmed, bundle.size);
			if (!err)
				err = buffer_append(trimmed, bundle.data,
						    bundle.size);
			free(bundle.data);
		} else {
			err = buffer_field(trimmed, &field);
		}
		if (err)
			return err;
	}
	*keep = true;
	return 0;
}

static int read_exact(int fd, void *data, size_t size)
{
	unsigned char *cursor = data;

	while (size) {
		ssize_t count = read(fd, cursor, size);

		if (count > 0) {
			cursor += count;
			size -= count;
			continue;
		}
		if (!count)
			return -EBADMSG;
		if (errno != EINTR)
			return -errno;
	}
	return 0;
}

static int read_varint_fd(int fd, uint64_t *value, bool *eof)
{
	uint64_t result = 0;
	unsigned int shift;

	*eof = false;
	for (shift = 0; shift < 64; shift += 7) {
		unsigned char byte;
		ssize_t count;

		do {
			count = read(fd, &byte, 1);
		} while (count < 0 && errno == EINTR);
		if (!count) {
			if (!shift) {
				*eof = true;
				return 0;
			}
			return -EBADMSG;
		}
		if (count < 0)
			return -errno;
		if (shift == 63 && byte > 1)
			return -EBADMSG;
		result |= (uint64_t)(byte & 0x7f) << shift;
		if (!(byte & 0x80)) {
			*value = result;
			return 0;
		}
	}
	return -EBADMSG;
}

static int write_exact(int fd, const void *data, size_t size)
{
	const unsigned char *cursor = data;

	while (size) {
		ssize_t count = write(fd, cursor, size);

		if (count > 0) {
			cursor += count;
			size -= count;
			continue;
		}
		if (count < 0 && errno == EINTR)
			continue;
		return errno ? -errno : -EIO;
	}
	return 0;
}

static int write_varint_fd(int fd, uint64_t value)
{
	unsigned char encoded[10];
	size_t count = 0;

	do {
		encoded[count] = value & 0x7f;
		value >>= 7;
		if (value)
			encoded[count] |= 0x80;
		count++;
	} while (value);
	return write_exact(fd, encoded, count);
}

static int trim_stream_packets(int input_fd, int output_fd,
			       uint64_t boottime_cutoff_ns,
			       uint64_t monotonic_cutoff_ns,
			       struct trim_state *state)
{
	for (;;) {
		struct byte_buffer trimmed = {};
		unsigned char *packet = NULL;
		uint64_t key, size;
		bool eof, keep;
		int err = read_varint_fd(input_fd, &key, &eof);

		if (err || eof)
			return err;
		if (key != ((uint64_t)1 << 3 | 2))
			return -EBADMSG;
		err = read_varint_fd(input_fd, &size, &eof);
		if (err || eof || size > SIZE_MAX)
			return err ? err : -EOVERFLOW;
		packet = malloc(size ? (size_t)size : 1);
		if (!packet)
			return -ENOMEM;
		err = read_exact(input_fd, packet, (size_t)size);
		if (!err)
			err = trim_packet(packet, (size_t)size,
					  boottime_cutoff_ns,
					  monotonic_cutoff_ns,
					  state,
					  &trimmed, &keep);
		free(packet);
		if (!err && keep)
			err = write_varint_fd(output_fd, key);
		if (!err && keep)
			err = write_varint_fd(output_fd, trimmed.size);
		if (!err && keep)
			err = write_exact(output_fd, trimmed.data, trimmed.size);
		free(trimmed.data);
		if (err)
			return err;
	}
}

void perfetto_window_close(struct perfetto_window *window)
{
	if (window->previous)
		fclose(window->previous);
	if (window->current)
		fclose(window->current);
	if (window->pending) {
		free(window->pending->data);
		free(window->pending);
	}
	memset(window, 0, sizeof(*window));
}

/* Android has no general-purpose /tmp. Use the output filesystem and unlink
 * immediately so cancellation or a process crash cannot leave stale segments. */
int capture_tempfile(const char *path, FILE **file)
{
	char name[PATH_MAX];
	int fd, err;

	if (snprintf(name, sizeof(name), "%s.XXXXXX", path) >= (int)sizeof(name))
		return -ENAMETOOLONG;
	fd = mkstemp(name);
	if (fd < 0)
		return -errno;
	if (unlink(name) || fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 ||
	    !(*file = fdopen(fd, "w+b"))) {
		err = -errno;
		close(fd);
		return err;
	}
	return 0;
}

int perfetto_window_open(struct perfetto_window *window, const char *path,
			 uint64_t span_ns)
{
	int err;

	memset(window, 0, sizeof(*window));
	window->span_ns = span_ns;
	err = capture_tempfile(path, &window->current);
	if (!err)
		err = capture_tempfile(path, &window->previous);
	if (err)
		perfetto_window_close(window);
	return err;
}

int perfetto_window_write(struct perfetto_window *window, uint64_t now_ns,
			  const void *data, size_t size)
{
	if (!window->start_ns)
		window->start_ns = now_ns;
	if (now_ns > window->start_ns && now_ns - window->start_ns >= window->span_ns) {
		FILE *next = window->previous;

		if (fflush(window->current) || fseeko(next, 0, SEEK_SET) ||
		    ftruncate(fileno(next), 0))
			return -errno;
		window->previous = window->current;
		window->current = next;
		window->start_ns = now_ns;
	}
	if (fwrite(data, 1, size, window->current) != size)
		return errno ? -errno : -EIO;
	return 0;
}

/* Use session-local TraceStats.BufferStats, not the service-wide discard
 * counters, which also include earlier, unrelated traces. */
static int check_trace_stats(const struct wire_field *stats)
{
	const unsigned char *cursor = stats->payload;

	while (cursor < stats->end) {
		struct wire_field buffer;
		const unsigned char *p;
		int err = next_field(&cursor, stats->end, &buffer);

		if (err)
			return err;
		if (buffer.wire == 0 &&
		    ((buffer.number == 14 && buffer.value) ||      /* flushes_failed */
		     (buffer.number == 15 && buffer.value == 2))) /* final_flush_outcome */
			return -ENOBUFS;
		if (buffer.number != 1 || buffer.wire != 2)
			continue;
		p = buffer.payload;
		while (p < buffer.end) {
			struct wire_field field;

			err = next_field(&p, buffer.end, &field);
			if (err)
				return err;
			if (field.wire != 0 || !field.value)
				continue;
			switch (field.number) {
			case 3:  /* chunks_overwritten */
			case 6:  /* patches_failed */
			case 9:  /* abi_violations */
			case 13: /* bytes_overwritten */
			case 18: /* chunks_discarded */
			case 19: /* trace_writer_packet_loss */
				return -ENOBUFS;
			}
		}
	}
	return 0;
}

/* Compare the same producer and CPU. Kernel counters may already be nonzero
 * at START_OF_TRACE, and a lost page may have no subsequent event bundle. */
static int check_cpu_stats(struct copy_state *state, const struct wire_field *stats,
			   uint64_t sequence, uint64_t phase)
{
	struct ftrace_cpu current = { .sequence = sequence }, *baseline;
	const unsigned char *cursor = stats->payload;

	while (cursor < stats->end) {
		struct wire_field field;
		int err = next_field(&cursor, stats->end, &field);

		if (err)
			return err;
		if (field.wire != 0)
			continue;
		switch (field.number) {
		case 1: current.cpu = field.value; break;
		case 3: current.overrun = field.value; break;
		case 4: current.commit_overrun = field.value; break;
		case 8: current.dropped = field.value; break;
		}
	}
	for (baseline = state->baselines; baseline; baseline = baseline->next)
		if (baseline->sequence == sequence && baseline->cpu == current.cpu)
			break;
	if (phase == 1) {
		if (!baseline) {
			baseline = malloc(sizeof(*baseline));
			if (!baseline)
				return -ENOMEM;
			baseline->next = state->baselines;
			state->baselines = baseline;
		}
		current.next = baseline->next;
		*baseline = current;
	} else if (phase == 2 && baseline &&
		   (current.overrun > baseline->overrun ||
		    current.commit_overrun > baseline->commit_overrun ||
		    current.dropped > baseline->dropped)) {
		return -ENOBUFS;
	}
	return 0;
}

static int check_ftrace(struct copy_state *state, const struct wire_field *message,
			uint64_t sequence)
{
	const unsigned char *cursor = message->payload;
	uint64_t phase = 0;
	bool present;
	int err;

	if (message->number == 34) {
		err = message_varint(message, 1, &phase, &present);
		if (err)
			return err;
	}
	while (cursor < message->end) {
		struct wire_field field;

		err = next_field(&cursor, message->end, &field);
		if (err)
			return err;
		if (message->number == 1) { /* FtraceEventBundle */
			if ((field.number == 3 && field.value) || /* lost_events */
			    field.number == 8) /* error */
				return -ENOBUFS;
			continue;
		}
		/* FtraceStats */
		if (field.number == 9) /* ftrace_parse_errors */
			return -ENOBUFS;
		if (field.wire != 2)
			continue;
		if (field.number == 2) {
			err = check_cpu_stats(state, &field, sequence, phase);
			if (err)
				return err;
		} else if ((field.number == 5 || field.number == 6 ||
			    field.number == 7 || field.number == 13) && field.payload_size) {
			static const char sched_switch[] = "sched/sched_switch";

			if ((field.number == 6 || field.number == 7) &&
			    field.payload_size == sizeof(sched_switch) - 1 &&
			    !memcmp(field.payload, sched_switch, sizeof(sched_switch) - 1))
				return -ENODATA;
			/* Atrace or optional ftrace features unavailable on this ROM. */
			state->setup_errors = true;
		}
	}
	return 0;
}

/* A sparse writer may lose a chunk after the last TraceStats snapshot.
 * Perfetto also marks the first packet of each sequence as dropped, even
 * on older producers that do not emit first_packet_on_sequence. */
static int check_sequence(struct copy_state *state, uint64_t id, bool dropped)
{
	struct packet_sequence *seq;

	for (seq = state->sequences; seq; seq = seq->next)
		if (seq->id == id)
			return dropped ? -ENOBUFS : 0;
	seq = malloc(sizeof(*seq));
	if (!seq)
		return -ENOMEM;
	seq->id = id;
	seq->next = state->sequences;
	state->sequences = seq;
	return 0;
}

static int check_packet(struct copy_state *state, const unsigned char *cursor,
			const unsigned char *end, bool *read_completed)
{
	struct wire_field ftrace_stats = {};
	uint64_t sequence = 0, machine = 0, dropped = 0;
	bool first = false;

	while (cursor < end) {
		struct wire_field field;
		int err = next_field(&cursor, end, &field);

		if (err)
			return err;
		if (field.wire == 0) {
			switch (field.number) {
			case 10: sequence = field.value; break;
			case 42: dropped = field.value; break;
			case 87: first = field.value; break;
			case 98: machine = field.value; break;
			}
		}
		if (field.wire != 2)
			continue;
		if (field.number == 35) { /* TracePacket.trace_stats */
			err = check_trace_stats(&field);
		} else if (field.number == 69) { /* TracingServiceEvent */
			uint64_t value = 0;
			bool present;

			err = message_varint(&field, 4, &value, &present);
			if (!err && present && value)
				*read_completed = true;
		} else if (field.number == 1)
			err = check_ftrace(state, &field, 0);
		else if (field.number == 34)
			ftrace_stats = field;
		if (err)
			return err;
	}
	/* The id can follow both the loss flag and the FtraceStats payload. */
	if (dropped > 1 || (dropped && !sequence))
		return -ENOBUFS;
	if (sequence) {
		int err;

		sequence |= machine << 32;
		err = check_sequence(state, sequence, dropped && !first);
		if (err)
			return err;
	}
	return ftrace_stats.payload ? check_ftrace(state, &ftrace_stats, sequence) : 0;
}

/* Both a live pipe and a saved system trace may split a packet across reads.
 * Keep the original bytes and buffer at most one incomplete packet. */
static int consume_packets(struct byte_buffer *buffer, struct perfetto_window *window,
			   int output_fd, uint64_t now_ns, const void *data, size_t size,
			   struct copy_state *copy)
{
	const unsigned char *cursor, *end, *start;
	int err;

	err = buffer_append(buffer, data, size);
	if (err)
		return err;
	start = cursor = buffer->data;
	end = cursor + buffer->size;
	while (cursor < end) {
		const unsigned char *payload;
		uint64_t length;
		size_t packet_size;
		bool header = false;

		if (*cursor != 0x0a) /* Trace.packet */
			return -EBADMSG;
		err = decode_varint(cursor + 1, end, &length, &payload);
		if (err) {
			if (end - cursor > 10)
				return err;
			break;
		}
		if (length > (uint64_t)(end - payload))
			break;
		packet_size = (size_t)(payload - cursor) + length;
		if (!window) {
			bool read_completed = false;

			err = check_packet(copy, payload, payload + length, &read_completed);
			if (err)
				return err;
			/* The default importer retires old timestamps on these
			 * notifications. Late FrameTimeline events can still refer
			 * to them. Preserve every notification after the data. */
			if (read_completed) {
				err = write_exact(output_fd, start, cursor - start);
				if (!err)
					err = buffer_append(&copy->deferred_reads, cursor, packet_size);
				if (err)
					return err;
				start = cursor + packet_size;
			}
			cursor += packet_size;
			continue;
		}
		/* A process can start after the initial scan and remain active for
		 * many rotations. Its only ProcessTree update must outlive the
		 * event segment it arrived in. Stream these packets to the header. */
		{
			const unsigned char *p = payload;
			const unsigned char *limit = payload + length;

			while (p < limit) {
				struct wire_field field;

				err = next_field(&p, limit, &field);
				if (err)
					return err;
				if (field.number == 2 && field.wire == 2) {
					header = true;
					break;
				}
				if (!window->start_ns &&
				    (field.number == 6 || field.number == 33 ||
				     field.number == 36 || field.number == 45 ||
				     field.number == 89 || field.number == 124)) {
					/* Clock, config, sync marker, system info, UUID, provenance. */
					header = true;
					break;
				}
			}
		}
		if (header)
			err = write_exact(output_fd, cursor, packet_size);
		else
			err = perfetto_window_write(window, now_ns, cursor, packet_size);
		if (err)
			return err;
		cursor += packet_size;
	}
	if (!window) {
		err = write_exact(output_fd, start, cursor - start);
		if (err)
			return err;
	}
	buffer->size = (size_t)(end - cursor);
	if (buffer->size)
		memmove(buffer->data, cursor, buffer->size);
	return 0;
}

int perfetto_window_feed(struct perfetto_window *window, int header_fd, uint64_t now_ns,
			 const void *data, size_t size)
{
	if (!window->pending) {
		window->pending = calloc(1, sizeof(*window->pending));
		if (!window->pending)
			return -ENOMEM;
	}
	return consume_packets(window->pending, window, header_fd, now_ns, data, size, NULL);
}

int perfetto_copy_checked(int input_fd, int output_fd, bool *setup_errors)
{
	struct byte_buffer pending = {};
	struct copy_state copy = {};
	unsigned char block[64 * 1024];
	int err = 0;

	while (!err) {
		ssize_t bytes = read(input_fd, block, sizeof(block));

		if (bytes < 0 && errno == EINTR)
			continue;
		if (bytes <= 0) {
			err = bytes < 0 ? -errno : (pending.size ? -EBADMSG : 0);
			break;
		}
		err = consume_packets(&pending, NULL, output_fd, 0, block,
				      (size_t)bytes, &copy);
	}
	if (!err)
		err = write_exact(output_fd, copy.deferred_reads.data, copy.deferred_reads.size);
	if (setup_errors)
		*setup_errors = copy.setup_errors;
	while (copy.sequences) {
		struct packet_sequence *seq = copy.sequences;

		copy.sequences = seq->next;
		free(seq);
	}
	while (copy.baselines) {
		struct ftrace_cpu *cpu = copy.baselines;

		copy.baselines = cpu->next;
		free(cpu);
	}
	free(copy.deferred_reads.data);
	free(pending.data);
	return err;
}

int perfetto_window_save(struct perfetto_window *window, int output_fd,
			 uint64_t boottime_cutoff_ns, uint64_t monotonic_cutoff_ns)
{
	struct trim_state state = {};
	FILE *parts[] = { window->previous, window->current };
	int err = 0;
	unsigned int i;

	for (i = 0; i < 2 && !err; i++) {
		if (fflush(parts[i]) || fseeko(parts[i], 0, SEEK_SET))
			err = -errno;
		else
			err = trim_stream_packets(fileno(parts[i]), output_fd,
						  boottime_cutoff_ns,
						  monotonic_cutoff_ns, &state);
	}
	trim_state_free(&state);
	if (!err && window->pending && window->pending->size)
		err = -EBADMSG;
	return err;
}

int perfetto_trim_stream(int input_fd, int output_fd,
			uint64_t boottime_cutoff_ns,
			uint64_t monotonic_cutoff_ns)
{
	struct trim_state state = {};
	int err = trim_stream_packets(input_fd, output_fd,
				      boottime_cutoff_ns,
				      monotonic_cutoff_ns, &state);

	trim_state_free(&state);
	return err;
}

int perfetto_trim_file(const char *path, uint64_t boottime_cutoff_ns,
		       uint64_t monotonic_cutoff_ns)
{
	char temporary[PATH_MAX];
	int input_fd = -1, output_fd = -1, err, length;

	if (!path)
		return -EINVAL;
	length = snprintf(temporary, sizeof(temporary), "%s.trim.tmp", path);
	if (length < 0)
		return -EIO;
	if (length >= (int)sizeof(temporary))
		return -ENAMETOOLONG;
	input_fd = open(path, O_RDONLY | O_CLOEXEC);
	if (input_fd < 0)
		return -errno;
	output_fd = open(temporary,
			 O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	if (output_fd < 0) {
		err = -errno;
		goto out;
	}
	err = perfetto_trim_stream(input_fd, output_fd, boottime_cutoff_ns,
				   monotonic_cutoff_ns);
	if (!err && fsync(output_fd))
		err = -errno;
	if (close(output_fd) && !err)
		err = -errno;
	output_fd = -1;
	if (!err && rename(temporary, path))
		err = -errno;

out:
	if (input_fd >= 0)
		close(input_fd);
	if (output_fd >= 0)
		close(output_fd);
	if (err)
		unlink(temporary);
	return err;
}
