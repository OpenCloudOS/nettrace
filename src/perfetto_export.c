// SPDX-License-Identifier: MulanPSL-2.0

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>
#include <unistd.h>

#include "trace.h"
#include "analysis.h"
#include "dropreason.h"
#include "perfetto_export.h"
#include "perfetto_order.h"
#include "perfetto_trim.h"
#include "tcpdump.h"
#include "rx_context.h"

#ifndef CLOCK_BOOTTIME
#define CLOCK_BOOTTIME 7
#endif

#define PERFETTO_SCHEMA "anettrace.perfetto.v1"
#define CLOCK_SNAPSHOT_INTERVAL_NS (5ULL * 1000 * 1000 * 1000)
#define CPU_FREQ_INTERVAL_NS 500000000ULL
#define UDP_FLOW_IDLE_NS (30ULL * 1000 * 1000 * 1000)
#define NATIVE_PACKET_SEQUENCE_ID 0xa11e7001U
#define NATIVE_RING_MAX_BYTES (64ULL * 1024 * 1024)
#define NATIVE_OVERVIEW_WINDOW_NS 1000000000ULL
#define NATIVE_OVERVIEW_MAX_EVENTS 4096
#define NATIVE_OVERVIEW_MAX_BYTES (8ULL * 1024 * 1024)
#define NATIVE_OVERVIEW_PACKET_SLOTS 8192

static FILE *export_file;
static FILE *native_file;
/* A NULL setvbuf buffer lets libc choose a smaller allocation on some targets. */
static char native_file_buffer[256 * 1024];
static pthread_mutex_t export_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t rx_context_lock = PTHREAD_MUTEX_INITIALIZER;
static struct rx_context rx_context;
/* Owned by the exporter worker (or the synchronous JSONL poller). Close
 * runs after the worker has joined and flushes the remaining samples. */
static struct perfetto_order sample_order;
static void perfetto_export_ordered(const void *data, int cpu, u32 size);
static void perfetto_export_event_now(const void *data, int cpu, u32 size);
static u64 export_salt;
static u64 exported_events;
static u64 lost_events;
static u64 queue_lost_events;
static u64 capture_end_ns;
static u64 last_clock_snapshot_ns;
static u64 last_cpu_freq_ns;
static long cpu_freq_count;
static bool cpu_freq_warned;
static bool native_sequence_started;
static bool native_failed;

enum native_track_kind {
	NATIVE_TRACK_PROCESS,
	NATIVE_TRACK_THREAD,
	NATIVE_TRACK_SOCKET,
	NATIVE_TRACK_SOCKET_PACKETS,
	NATIVE_TRACK_FLOW,
	NATIVE_TRACK_CONNECT,
	NATIVE_TRACK_SYSCALL,
	NATIVE_TRACK_GLOBAL,
};

struct native_track {
	u64 uuid;
	u64 object;
	enum native_track_kind kind;
	bool active;
	bool state_active;
	int state;
};

struct pending_io {
	u16 func;
	u32 tid;
	u32 tgid;
	u32 uid;
	u64 start_ts;
	u64 socket_id;
	u64 flow_id;
	u64 native_track_uuid;
	u64 syscall_start_ts;
	u64 io_id;
	bool flow_ambiguous;
	char stage[32];
	u32 owner_tid;
	u32 owner_tgid;
	u32 owner_uid;
	int cpu;
	char task[16];
	u8 protocol;
	bool tx;
	bool visible;
	bool active;
};

struct flow_state {
	u64 id;
	u64 tuple_id;
	u64 end_ts;
	u32 netns;
	u64 first_ts;
	u64 last_ts;
	u64 tx_bytes;
	u64 rx_bytes;
	u64 tx_packets;
	u64 rx_packets;
	u64 socket_id;
	u64 linked_socket_id;
	u64 native_track_uuid;
	u32 owner_tid;
	u32 owner_tgid;
	u32 owner_uid;
	u32 display_index;
	u16 local_port;
	u16 remote_port;
	u8 protocol;
	char local_addr[INET6_ADDRSTRLEN];
	char remote_addr[INET6_ADDRSTRLEN];
	char task[16];
	bool active;
	bool closed;
	bool owner_valid;
	bool socket_ambiguous;
};

struct proto_buffer {
	unsigned char *data;
	size_t size;
	size_t capacity;
	bool failed;
};

struct native_packet {
	struct native_packet *next;
	u64 timestamp_ns;
	size_t size;
	unsigned char data[];
};

struct native_packet_queue {
	struct native_packet *head;
	struct native_packet *tail;
	size_t bytes;
	struct perfetto_window spill;
};

/* Delay only packet events, in arrival order, to learn RX ownership from
 * later stack stages. Both time and memory are bounded; pressure flushes
 * originals even when a socket overview cannot yet be produced. */
struct native_packet_overview {
	struct native_packet_overview *next;
	struct proto_buffer event;
	size_t annotation_offset, annotation_size;
	u64 timestamp_ns, packet_id, flow_id, socket_id, source_track_uuid;
	u32 source_tid, source_tgid, owner_tgid;
	u8 direction;
	u16 local_port;
	char local_addr[INET6_ADDRSTRLEN];
	char name[128];
};

struct native_packet_owner {
	u64 packet_id, socket_id, timestamp_ns;
	u32 owner_tgid;
	u8 direction;
	bool ambiguous, collided;
};

static struct native_packet_overview *native_overview_head, *native_overview_tail;
static size_t native_overview_count, native_overview_bytes;
static struct native_packet_owner native_packet_owners[NATIVE_OVERVIEW_PACKET_SLOTS];
static u64 native_overview_latest_ns, native_navigation_serial;
static u64 native_overview_emitted, native_overview_unresolved;
static u64 native_overview_ambiguous, native_overview_capacity_flushes;

static struct native_track *native_tracks;
static size_t native_track_count;
static size_t native_track_capacity;
static struct pending_io *pending_ios;
static size_t pending_io_count;
static size_t pending_io_capacity;
/* Bounded per-thread syscall pairing. END records are self-contained so an
 * entry lost in the perf buffer does not discard an otherwise complete call.
 */
static struct {
	network_syscall_event_t event;
	u64 flow_id;
	u64 completed_ts;
	bool active;
} pending_syscalls[4096];
static size_t pending_syscall_count;
static struct flow_state *flows;
static size_t flow_count;
static size_t flow_capacity;
static u64 flow_serial;
static bool flow_lookup_ambiguous;
static u32 tcp_flow_count;
static u32 udp_flow_count;
static u32 dns_flow_count;
static struct native_packet_queue native_persistent_packets;
static struct native_packet_queue native_ring_packets;
/* Descriptors and clock snapshots stay in the prefix. Timestamped TrackEvent
 * packets are bounded by both the requested window and a byte guardrail.
 */
static u64 native_ring_window_ns;
static u64 native_ring_latest_ns;
static bool native_ring_capacity_truncated;

static u64 hash_bytes(u64 hash, const void *data, size_t size);

static const char *direction_name(u8 direction)
{
	switch (direction) {
	case PACKET_DIRECTION_TX:
		return "tx";
	case PACKET_DIRECTION_RX:
		return "rx";
	default:
		return "unknown";
	}
}

static void proto_free(struct proto_buffer *buffer)
{
	free(buffer->data);
	memset(buffer, 0, sizeof(*buffer));
}

static bool proto_reserve(struct proto_buffer *buffer, size_t extra)
{
	size_t capacity;
	void *data;

	if (buffer->failed)
		return false;
	if (extra <= buffer->capacity - buffer->size)
		return true;
	capacity = buffer->capacity ? buffer->capacity : 256;
	while (capacity - buffer->size < extra) {
		if (capacity > SIZE_MAX / 2) {
			buffer->failed = true;
			return false;
		}
		capacity *= 2;
	}
	data = realloc(buffer->data, capacity);
	if (!data) {
		buffer->failed = true;
		return false;
	}
	buffer->data = data;
	buffer->capacity = capacity;
	return true;
}

static void proto_bytes(struct proto_buffer *buffer, const void *data,
			size_t size)
{
	if (!proto_reserve(buffer, size))
		return;
	memcpy(buffer->data + buffer->size, data, size);
	buffer->size += size;
}

static void proto_varint(struct proto_buffer *buffer, u64 value)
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
	proto_bytes(buffer, encoded, count);
}

static void proto_tag(struct proto_buffer *buffer, u32 field, u8 wire)
{
	proto_varint(buffer, ((u64)field << 3) | wire);
}

static void proto_uint(struct proto_buffer *buffer, u32 field, u64 value)
{
	proto_tag(buffer, field, 0);
	proto_varint(buffer, value);
}

static void proto_fixed64(struct proto_buffer *buffer, u32 field, u64 value)
{
	unsigned char encoded[8];
	int i;

	proto_tag(buffer, field, 1);
	for (i = 0; i < 8; i++)
		encoded[i] = value >> (i * 8);
	proto_bytes(buffer, encoded, sizeof(encoded));
}

static void proto_string(struct proto_buffer *buffer, u32 field,
			 const char *value)
{
	size_t size = value ? strlen(value) : 0;

	proto_tag(buffer, field, 2);
	proto_varint(buffer, size);
	proto_bytes(buffer, value, size);
}

static void proto_message(struct proto_buffer *buffer, u32 field,
			  const struct proto_buffer *message)
{
	if (message->failed) {
		buffer->failed = true;
		return;
	}
	proto_tag(buffer, field, 2);
	proto_varint(buffer, message->size);
	proto_bytes(buffer, message->data, message->size);
}

static void native_packet_queue_free(struct native_packet_queue *queue)
{
	struct native_packet *packet = queue->head;

	while (packet) {
		struct native_packet *next = packet->next;

		free(packet);
		packet = next;
	}
	perfetto_window_close(&queue->spill);
	memset(queue, 0, sizeof(*queue));
}

static bool native_packet_queue_append(struct native_packet_queue *queue,
				       const struct proto_buffer *trace,
				       u64 timestamp_ns)
{
	struct native_packet *packet;

	if (trace->size > SIZE_MAX - sizeof(*packet))
		return false;
	packet = malloc(sizeof(*packet) + trace->size);
	if (!packet)
		return false;
	if (trace->size > SIZE_MAX - queue->bytes) {
		free(packet);
		return false;
	}
	packet->next = NULL;
	packet->timestamp_ns = timestamp_ns;
	packet->size = trace->size;
	memcpy(packet->data, trace->data, trace->size);
	if (queue->tail)
		queue->tail->next = packet;
	else
		queue->head = packet;
	queue->tail = packet;
	queue->bytes += packet->size;
	return true;
}

static bool native_packet_queue_write(struct native_packet_queue *queue)
{
	const struct native_packet *packet;

	if (queue->spill.start_ns) {
		u64 cutoff = native_ring_latest_ns > native_ring_window_ns ?
			     native_ring_latest_ns - native_ring_window_ns : 0;

		if (fflush(native_file) ||
		    perfetto_window_save(&queue->spill, fileno(native_file), 0, cutoff) ||
		    fseeko(native_file, 0, SEEK_END))
			return false;
	}
	for (packet = queue->head; packet; packet = packet->next)
		if (fwrite(packet->data, 1, packet->size, native_file) !=
		    packet->size)
			return false;
	return true;
}

static void native_ring_evict(void)
{
	u64 cutoff = native_ring_latest_ns > native_ring_window_ns ?
		native_ring_latest_ns - native_ring_window_ns : 0;

	while (native_ring_packets.head &&
	       (native_ring_packets.head->timestamp_ns < cutoff ||
		native_ring_packets.bytes > NATIVE_RING_MAX_BYTES)) {
		struct native_packet *packet = native_ring_packets.head;

		/* Evict expired packets, but spill in-window packets in arrival
		 * order rather than shortening the requested window at 64 MiB. */
		if (packet->timestamp_ns >= cutoff &&
		    perfetto_window_write(&native_ring_packets.spill,
					  native_ring_latest_ns,
					  packet->data, packet->size)) {
			native_ring_capacity_truncated = true;
			native_failed = true;
		}
		native_ring_packets.head = packet->next;
		if (!native_ring_packets.head)
			native_ring_packets.tail = NULL;
		native_ring_packets.bytes -= packet->size;
		free(packet);
	}
}

static void native_ring_prune_all(void)
{
	struct native_packet *packet = native_ring_packets.head;
	struct native_packet *previous = NULL;
	u64 cutoff = native_ring_latest_ns > native_ring_window_ns ?
		native_ring_latest_ns - native_ring_window_ns : 0;

	while (packet) {
		struct native_packet *next = packet->next;

		if (packet->timestamp_ns < cutoff) {
			if (previous)
				previous->next = next;
			else
				native_ring_packets.head = next;
			native_ring_packets.bytes -= packet->size;
			free(packet);
		} else {
			previous = packet;
		}
		packet = next;
	}
	native_ring_packets.tail = previous;
}

static void native_write_packet_at(struct proto_buffer *packet,
				   u64 timestamp_ns)
{
	struct proto_buffer trace = {};
	struct native_packet_queue *queue;

	if (!native_file || native_failed)
		return;
	proto_message(&trace, 1, packet); /* Trace.packet */
	if (trace.failed) {
		native_failed = true;
		goto out;
	}
	if (!native_ring_window_ns) {
		if (fwrite(trace.data, 1, trace.size, native_file) != trace.size)
			native_failed = true;
		goto out;
	}
	if (timestamp_ns && native_ring_latest_ns > native_ring_window_ns &&
	    timestamp_ns < native_ring_latest_ns - native_ring_window_ns)
		goto out;
	queue = timestamp_ns ? &native_ring_packets :
		&native_persistent_packets;
	if (!native_packet_queue_append(queue, &trace, timestamp_ns)) {
		native_failed = true;
		goto out;
	}
	if (timestamp_ns) {
		if (timestamp_ns > native_ring_latest_ns)
			native_ring_latest_ns = timestamp_ns;
		native_ring_evict();
	}
out:
	proto_free(&trace);
}

static void native_write_packet(struct proto_buffer *packet)
{
	native_write_packet_at(packet, 0);
}

static void native_emit_interned_data(void);

static void native_sequence_packet(struct proto_buffer *packet)
{
	proto_uint(packet, 10, NATIVE_PACKET_SEQUENCE_ID);
	if (!native_sequence_started) {
		proto_uint(packet, 13, 1); /* SEQ_INCREMENTAL_STATE_CLEARED */
		native_sequence_started = true;
	} else {
		proto_uint(packet, 13, 2); /* SEQ_NEEDS_INCREMENTAL_STATE */
	}
}

static const char *const native_interned_categories[] = {
	"anettrace.packet",
	"anettrace.packet.drop",
	"anettrace.syscall",
	"anettrace.socket",
	"anettrace.socket.state",
	"anettrace.flow",
	"anettrace.rx.handoff",
	"anettrace.tx.write",
	"anettrace.rx.read",
	"anettrace.io.link",
	"anettrace.socket.packet",
	"anettrace.connect",
	"anettrace.metadata",
};

static const char *const native_interned_annotations[] = {
	"pkt", "flow", "sock", "call", "dir", "dev", "src", "dst",
	"len", "copy", "ip_id", "seq", "ack", "flags", "dns_id", "icmp",
	"drop_reason", "drop_location_id", "fd", "bytes", "error", "req",
	"dur_us", "incomplete", "start_clipped", "result", "stage",
	"skb_id", "flow_id", "io_id", "cpu", "uid", "owner_tid",
	"owner_tgid", "owner_uid", "netns", "mark", "state", "wqlen",
	"rqlen", "packets_out", "retrans_out", "snd_una", "qdisc_qlen",
	"netdev_queue_state", "qdisc_flags", "qdisc_last_update_jiffies",
	"wakeup_status", "waking_ts_ns", "wakeup_ts_ns", "run_start_ts_ns",
	"waking_cpu", "run_cpu", "waking_context", "waker_tid", "waker_tgid",
	"waker_task", "source_tid", "source_tgid", "source_ts_ns",
	"source_track_uuid", "navigation_id", "reset_reason", "first_rtt_us",
	"last_rtt_us", "proto_l4", "count", "event_count", "exported_events",
	"lost_events", "probe", "status", "reason", "coverage",
	"packet_id", "socket_id", "call_id", "flow_tag",
};

static u64 native_category_iid(const char *category)
{
	size_t i;

	if (!category)
		return 0;
	for (i = 0; i < ARRAY_SIZE(native_interned_categories); i++)
		if (!strcmp(native_interned_categories[i], category))
			return i + 1;
	return 0;
}

static u64 native_annotation_iid(const char *name)
{
	size_t i;

	if (!name)
		return 0;
	for (i = 0; i < ARRAY_SIZE(native_interned_annotations); i++)
		if (!strcmp(native_interned_annotations[i], name))
			return i + 1;
	return 0;
}

static void native_emit_interned_data(void)
{
	struct proto_buffer packet = {}, interned = {}, entry = {};
	size_t i;

	if (!native_file)
		return;
	native_sequence_packet(&packet);
	for (i = 0; i < ARRAY_SIZE(native_interned_categories); i++) {
		proto_uint(&entry, 1, i + 1);
		proto_string(&entry, 2, native_interned_categories[i]);
		proto_message(&interned, 1, &entry); /* event_categories */
		proto_free(&entry);
	}
	for (i = 0; i < ARRAY_SIZE(native_interned_annotations); i++) {
		proto_uint(&entry, 1, i + 1);
		proto_string(&entry, 2, native_interned_annotations[i]);
		proto_message(&interned, 3, &entry); /* debug_annotation_names */
		proto_free(&entry);
	}
	proto_message(&packet, 12, &interned); /* TracePacket.interned_data */
	native_write_packet(&packet);
	proto_free(&interned);
	proto_free(&packet);
}

static u64 native_uuid(const char *kind, u64 first, u64 second)
{
	u64 hash = 1469598103934665603ULL ^ export_salt;

	hash = hash_bytes(hash, kind, strlen(kind));
	hash = hash_bytes(hash, &first, sizeof(first));
	hash = hash_bytes(hash, &second, sizeof(second));
	return hash ?: 1;
}

static struct native_track *native_find_track(u64 uuid)
{
	size_t i;

	for (i = 0; i < native_track_count; i++)
		if (native_tracks[i].uuid == uuid)
			return &native_tracks[i];
	return NULL;
}

static struct native_track *native_add_track(u64 uuid, u64 object,
					      enum native_track_kind kind)
{
	struct native_track *tracks;
	size_t capacity;

	if (native_track_count == native_track_capacity) {
		capacity = native_track_capacity ? native_track_capacity * 2 : 64;
		tracks = realloc(native_tracks, capacity * sizeof(*tracks));
		if (!tracks) {
			native_failed = true;
			return NULL;
		}
		native_tracks = tracks;
		native_track_capacity = capacity;
	}
	native_tracks[native_track_count] = (struct native_track) {
		.uuid = uuid,
		.object = object,
		.kind = kind,
	};
	return &native_tracks[native_track_count++];
}

static void native_descriptor(u64 uuid, const char *name, u64 parent_uuid,
			      enum native_track_kind kind, u32 tgid, u32 tid)
{
	struct proto_buffer packet = {}, descriptor = {}, owner = {};

	native_sequence_packet(&packet);
	proto_uint(&descriptor, 1, uuid);
	proto_string(&descriptor, 2, name);
	if (parent_uuid)
		proto_uint(&descriptor, 5, parent_uuid);
	if (kind == NATIVE_TRACK_PROCESS) {
		proto_uint(&owner, 1, tgid);
		proto_string(&owner, 6, name);
		proto_message(&descriptor, 3, &owner);
	} else if (kind == NATIVE_TRACK_THREAD) {
		proto_uint(&owner, 1, tgid);
		proto_uint(&owner, 2, tid);
		proto_string(&owner, 5, name);
		proto_message(&descriptor, 4, &owner);
	}
	proto_message(&packet, 60, &descriptor);
	native_write_packet(&packet);
	proto_free(&owner);
	proto_free(&descriptor);
	proto_free(&packet);
}

static struct native_track *native_process_track(u32 tgid, const char *task)
{
	u64 uuid = native_uuid("process", tgid, 0);
	struct native_track *track = native_find_track(uuid);
	char fallback[32];

	if (track)
		return track;
	if (!task || !task[0]) {
		snprintf(fallback, sizeof(fallback), "pid %u", tgid);
		task = fallback;
	}
	track = native_add_track(uuid, tgid, NATIVE_TRACK_PROCESS);
	if (track)
		native_descriptor(uuid, task, 0, NATIVE_TRACK_PROCESS, tgid, 0);
	return track;
}

static struct native_track *native_thread_track(u32 tgid, u32 tid,
					  const char *task)
{
	u64 uuid = native_uuid("thread", tgid, tid);
	struct native_track *track = native_find_track(uuid);
	struct native_track *process;
	u64 parent_uuid;
	char fallback[32];

	if (track)
		return track;
	process = native_process_track(tgid, task);
	if (!process)
		return NULL;
	parent_uuid = process->uuid;
	if (!task || !task[0]) {
		snprintf(fallback, sizeof(fallback), "tid %u", tid);
		task = fallback;
	}
	track = native_add_track(uuid, ((u64)tgid << 32) | tid,
				 NATIVE_TRACK_THREAD);
	if (track)
		native_descriptor(uuid, task, parent_uuid, NATIVE_TRACK_THREAD,
				  tgid, tid);
	return track;
}

static struct native_track *native_thread_net_track(u32 tgid, u32 tid,
						    const char *task)
{
	u64 uuid = native_uuid("net-thread", tgid, tid);
	struct native_track *track = native_find_track(uuid);
	struct native_track *thread;
	u64 parent_uuid;
	char name[32];

	if (track)
		return track;
	thread = native_thread_track(tgid, tid, task);
	if (!thread)
		return NULL;
	parent_uuid = thread->uuid;
	if (task && task[0])
		snprintf(name, sizeof(name), "%s-network", task);
	else
		snprintf(name, sizeof(name), "tid %u-network", tid);
	track = native_add_track(uuid, ((u64)tgid << 32) | tid,
				 NATIVE_TRACK_SYSCALL);
	if (track)
		native_descriptor(uuid, name, parent_uuid,
				  NATIVE_TRACK_SYSCALL, tgid, tid);
	return track;
}

static struct native_track *native_socket_track(u64 socket_id, u32 tgid,
					  const char *task)
{
	u64 uuid = native_uuid("socket", socket_id, 0);
	struct native_track *track = native_find_track(uuid);
	struct native_track *process;
	u64 parent_uuid = 0;
	char name[32];

	if (track)
		return track;
	/* Socket ownership must not come from a packet's softirq context. */
	if (tgid) {
		process = native_process_track(tgid, task);
		if (!process)
			return NULL;
		parent_uuid = process->uuid;
	}
	snprintf(name, sizeof(name), "socket %08llx", socket_id & 0xffffffffULL);
	track = native_add_track(uuid, socket_id, NATIVE_TRACK_SOCKET);
	if (track) {
		native_descriptor(uuid, name, parent_uuid, NATIVE_TRACK_SOCKET,
				  tgid, 0);
	}
	return track;
}

static struct native_track *native_connect_track(u64 attempt_id, u32 tgid,
					   u32 tid, const char *task)
{
	u64 uuid = native_uuid("connect", attempt_id, 0);
	struct native_track *track = native_find_track(uuid);
	struct native_track *thread;
	u64 parent_uuid;
	char name[32];

	if (track)
		return track;
	thread = native_thread_track(tgid, tid, task);
	if (!thread)
		return NULL;
	parent_uuid = thread->uuid;
	snprintf(name, sizeof(name), "connect %08llx",
		 attempt_id & 0xffffffffULL);
	track = native_add_track(uuid, attempt_id, NATIVE_TRACK_CONNECT);
	if (track)
		native_descriptor(uuid, name, parent_uuid, NATIVE_TRACK_CONNECT,
				  tgid, tid);
	return track;
}

static struct native_track *native_global_track(void)
{
	u64 uuid = native_uuid("global", 0, 0);
	struct native_track *track = native_find_track(uuid);

	if (track)
		return track;
	track = native_add_track(uuid, 0, NATIVE_TRACK_GLOBAL);
	if (track)
		native_descriptor(uuid, "Anettrace metadata", 0,
				  NATIVE_TRACK_GLOBAL, 0, 0);
	return track;
}

static u64 timespec_to_ns(const struct timespec *ts)
{
	return (u64)ts->tv_sec * 1000000000ULL + ts->tv_nsec;
}

static u64 hash_bytes(u64 hash, const void *data, size_t size)
{
	const unsigned char *bytes = data;
	size_t i;

	for (i = 0; i < size; i++) {
		hash ^= bytes[i];
		hash *= 1099511628211ULL;
	}
	return hash;
}

static u64 object_id(const char *kind, u64 key)
{
	u64 hash = 1469598103934665603ULL ^ export_salt;

	hash = hash_bytes(hash, kind, strlen(kind));
	return hash_bytes(hash, &key, sizeof(key));
}

static u64 socket_instance_id(u64 key, u32 generation)
{
	u64 hash = 1469598103934665603ULL ^ export_salt;

	hash = hash_bytes(hash, "socket", strlen("socket"));
	hash = hash_bytes(hash, &key, sizeof(key));
	return hash_bytes(hash, &generation, sizeof(generation));
}

static u64 detail_socket_instance_id(const detail_event_t *detail)
{
	const event_t *event = (const void *)detail;
	u64 key = detail->owner_socket_key ?: event->key;
	u32 generation = detail->owner_socket_key ?
		detail->owner_socket_generation : event->key_generation;

	return socket_instance_id(key, generation);
}

#ifndef NT_DISABLE_IPV6
static bool ipv6_is_v4_mapped(const u8 address[16])
{
	static const u8 prefix[12] = {
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff,
	};

	return !memcmp(address, prefix, sizeof(prefix));
}
#endif

static u64 packet_flow_hash(const packet_t *pkt, bool reverse)
{
	u64 hash = 1469598103934665603ULL ^ export_salt;
	u16 proto_l3 = pkt->proto_l3;
	const void *source;
	const void *dest;
	size_t address_size;

	if (pkt->proto_l3 == ETH_P_IPV6) {
#ifndef NT_DISABLE_IPV6
		source = pkt->l3.ipv6.saddr;
		dest = pkt->l3.ipv6.daddr;
		address_size = sizeof(pkt->l3.ipv6.saddr);
		if (ipv6_is_v4_mapped(source) && ipv6_is_v4_mapped(dest)) {
			proto_l3 = ETH_P_IP;
			source = (const u8 *)source + 12;
			dest = (const u8 *)dest + 12;
			address_size = sizeof(pkt->l3.ipv4.saddr);
		}
#else
		return hash;
#endif
	} else {
		source = &pkt->l3.ipv4.saddr;
		dest = &pkt->l3.ipv4.daddr;
		address_size = sizeof(pkt->l3.ipv4.saddr);
	}

	hash = hash_bytes(hash, &proto_l3, sizeof(proto_l3));
	hash = hash_bytes(hash, &pkt->proto_l4, sizeof(pkt->proto_l4));
	hash = hash_bytes(hash, reverse ? dest : source, address_size);
	hash = hash_bytes(hash, reverse ? source : dest, address_size);
	hash = hash_bytes(hash, reverse ? &pkt->l4.min.dport :
				  &pkt->l4.min.sport,
			  sizeof(pkt->l4.min.sport));
	hash = hash_bytes(hash, reverse ? &pkt->l4.min.sport :
				  &pkt->l4.min.dport,
			  sizeof(pkt->l4.min.dport));
	return hash;
}

static u64 packet_flow_id(const packet_t *pkt)
{
	u64 forward = packet_flow_hash(pkt, false);
	u64 reverse = packet_flow_hash(pkt, true);

	return forward < reverse ? forward : reverse;
}

/* Packet identity is an observed skb allocation, never a tuple/header hash.
 * A clone/segment is a distinct instance; no fabricated wire-level equality. */
static u64 packet_id(const packet_t *pkt, u64 key, u32 generation)
{
	u64 hash = object_id("packet", key);

	if (!generation)
		return hash_bytes(hash, &pkt->ts, sizeof(pkt->ts));
	return hash_bytes(hash, &generation, sizeof(generation));
}

static u64 socket_flow_id(const sock_t *sock)
{
	packet_t pkt = {};

	pkt.proto_l3 = sock->proto_l3;
	pkt.proto_l4 = sock->proto_l4;
	memcpy(&pkt.l3, &sock->l3, sizeof(sock->l3));
	pkt.l4.min = sock->l4.min;
	return packet_flow_id(&pkt);
}

static void json_escape(const char *source, char *dest, size_t size)
{
	size_t in = 0, out = 0;

	if (!size)
		return;
	while (source && source[in] && out + 1 < size) {
		unsigned char ch = source[in++];

		if ((ch == '"' || ch == '\\') && out + 2 < size) {
			dest[out++] = '\\';
			dest[out++] = ch;
		} else if (ch >= 0x20) {
			dest[out++] = ch;
		}
	}
	dest[out] = '\0';
}

static void packet_addresses(const packet_t *pkt, char *source,
			     size_t source_size, char *dest, size_t dest_size)
{
	source[0] = '\0';
	dest[0] = '\0';
	if (pkt->proto_l3 == ETH_P_IP) {
		inet_ntop(AF_INET, &pkt->l3.ipv4.saddr, source, source_size);
		inet_ntop(AF_INET, &pkt->l3.ipv4.daddr, dest, dest_size);
	} else if (pkt->proto_l3 == ETH_P_IPV6) {
#ifndef NT_DISABLE_IPV6
		if (ipv6_is_v4_mapped(pkt->l3.ipv6.saddr))
			inet_ntop(AF_INET, pkt->l3.ipv6.saddr + 12, source,
				  source_size);
		else
			inet_ntop(AF_INET6, pkt->l3.ipv6.saddr, source,
				  source_size);
		if (ipv6_is_v4_mapped(pkt->l3.ipv6.daddr))
			inet_ntop(AF_INET, pkt->l3.ipv6.daddr + 12, dest, dest_size);
		else
			inet_ntop(AF_INET6, pkt->l3.ipv6.daddr, dest, dest_size);
#endif
	}
}

static void socket_addresses(const sock_t *sock, char *source,
			     size_t source_size, char *dest, size_t dest_size)
{
	packet_t pkt = {};

	pkt.proto_l3 = sock->proto_l3;
	memcpy(&pkt.l3, &sock->l3, sizeof(sock->l3));
	packet_addresses(&pkt, source, source_size, dest, dest_size);
}

static const char *tcp_state_name(int state)
{
	static const char *names[] = {
		[0] = "UNKNOWN",
		[TCP_ESTABLISHED] = "ESTABLISHED",
		[TCP_SYN_SENT] = "SYN_SENT",
		[TCP_SYN_RECV] = "SYN_RECV",
		[TCP_FIN_WAIT1] = "FIN_WAIT1",
		[TCP_FIN_WAIT2] = "FIN_WAIT2",
		[TCP_TIME_WAIT] = "TIME_WAIT",
		[TCP_CLOSE] = "CLOSE",
		[TCP_CLOSE_WAIT] = "CLOSE_WAIT",
		[TCP_LAST_ACK] = "LAST_ACK",
		[TCP_LISTEN] = "LISTEN",
		[TCP_CLOSING] = "CLOSING",
	};

	if (state < 0 || state >= (int)ARRAY_SIZE(names) || !names[state])
		return "UNKNOWN";
	return names[state];
}

static void format_tcp_flags(u8 flags, char *out, size_t size)
{
	size_t pos = 0;

	if (!size)
		return;
	if (flags & TCP_FLAGS_SYN && pos + 1 < size)
		out[pos++] = 'S';
	if (flags & TCP_FLAGS_FIN && pos + 1 < size)
		out[pos++] = 'F';
	if (flags & TCP_FLAGS_RST && pos + 1 < size)
		out[pos++] = 'R';
	if (flags & TCP_FLAGS_PSH && pos + 1 < size)
		out[pos++] = 'P';
	if (flags & TCP_FLAGS_ACK && pos + 1 < size)
		out[pos++] = 'A';
	if (!pos && pos + 1 < size)
		out[pos++] = '.';
	out[pos] = '\0';
}

static void format_endpoint(const char *addr, u16 port, char *out, size_t size)
{
	if (!addr || !addr[0]) {
		out[0] = '\0';
		return;
	}
	if (!port) {
		snprintf(out, size, "%s", addr);
	} else if (strchr(addr, ':')) {
		snprintf(out, size, "[%s]:%u", addr, (unsigned int)port);
	} else {
		snprintf(out, size, "%s:%u", addr, (unsigned int)port);
	}
}

static void format_errno_short(u64 err, char *out, size_t size)
{
	const char *name = NULL;

	switch (err) {
	case EAGAIN: name = "EAGAIN"; break;
	case EINPROGRESS: name = "EINPROGRESS"; break;
	case EINTR: name = "EINTR"; break;
	case ECONNREFUSED: name = "ECONNREFUSED"; break;
	case ECONNRESET: name = "ECONNRESET"; break;
	case ETIMEDOUT: name = "ETIMEDOUT"; break;
	case EPIPE: name = "EPIPE"; break;
	case ENETUNREACH: name = "ENETUNREACH"; break;
	case EHOSTUNREACH: name = "EHOSTUNREACH"; break;
	case ENOTCONN: name = "ENOTCONN"; break;
	case ECONNABORTED: name = "ECONNABORTED"; break;
	case EMSGSIZE: name = "EMSGSIZE"; break;
	default: break;
	}
	if (name)
		snprintf(out, size, "%s", name);
	else
		snprintf(out, size, "-%llu", (unsigned long long)err);
}

static void format_drop_reason(u32 reason, char *out, size_t size)
{
	const char *raw = get_drop_reason((int)reason);

	if (raw && raw[0]) {
		const char *prefix = "SKB_DROP_REASON_";
		size_t plen = strlen(prefix);

		if (!strncmp(raw, prefix, plen))
			raw += plen;
		snprintf(out, size, "%s", raw);
	} else {
		snprintf(out, size, "reason=%u", reason);
	}
}

static void native_event_start(struct proto_buffer *event, u32 type, u64 uuid,
			       const char *name, const char *category)
{
	u64 cat_iid;

	proto_uint(event, 9, type);
	proto_uint(event, 11, uuid);
	if (name && name[0])
		proto_string(event, 23, name);
	if (category && category[0]) {
		cat_iid = native_category_iid(category);
		if (cat_iid)
			proto_uint(event, 3, cat_iid); /* category_iids */
		else
			proto_string(event, 22, category);
	}
}

static void native_event_flow(struct proto_buffer *event, u64 flow_id,
			      bool terminating)
{
	if (!flow_id || trace_ctx.args.trace_tags)
		return;
	proto_fixed64(event, terminating ? 48 : 47, flow_id);
}

static void native_event_correlation(struct proto_buffer *event,
				     u64 correlation_id)
{
	if (correlation_id)
		proto_uint(event, 52, correlation_id);
}

/* Strings are searchable in Perfetto without duplicate debug fields. */
static void native_annotation_string(struct proto_buffer *event,
				     const char *name, const char *value)
{
	const char *text = value ?: "";
	u64 name_iid = native_annotation_iid(name);
	size_t value_size = strlen(text);
	size_t size = 2 + value_size; /* tag(6,2) + len varint + bytes */

	for (size_t n = value_size; n >= 128; n >>= 7)
		size++;
	if (name_iid) {
		size += 2; /* tag(1,0) + iid varint */
		for (u64 n = name_iid; n >= 128; n >>= 7)
			size++;
		proto_tag(event, 4, 2);
		proto_varint(event, size);
		proto_uint(event, 1, name_iid); /* DebugAnnotation.name_iid */
		proto_string(event, 6, text);
	} else {
		size_t name_size = strlen(name);
		size += 2 + name_size;
		for (size_t n = name_size; n >= 128; n >>= 7)
			size++;
		proto_tag(event, 4, 2);
		proto_varint(event, size);
		proto_string(event, 10, name);
		proto_string(event, 6, text);
	}
}

static void native_annotation_uint(struct proto_buffer *event,
				   const char *name, u64 value)
{
	char text[32];
	char *end = text + sizeof(text) - 1;
	*end = '\0';
	do {
		*--end = '0' + value % 10;
		value /= 10;
	} while (value);
	native_annotation_string(event, name, end);
}

static void native_annotation_int(struct proto_buffer *event,
				  const char *name, s64 value)
{
	char text[32];
	char *end = text + sizeof(text) - 1;
	/* Unsigned subtraction also handles INT64_MIN without signed overflow. */
	u64 magnitude = value < 0 ? 0ULL - (u64)value : (u64)value;
	*end = '\0';
	do {
		*--end = '0' + magnitude % 10;
		magnitude /= 10;
	} while (magnitude);
	if (value < 0)
		*--end = '-';
	native_annotation_string(event, name, end);
}

static void native_annotation_bool(struct proto_buffer *event,
				   const char *name, bool value)
{
	native_annotation_string(event, name, value ? "true" : "false");
}

static void native_annotation_id(struct proto_buffer *event, const char *name,
				 u64 value)
{
	char id[24];
	static const char hex[] = "0123456789abcdef";
	for (int i = 15; i >= 0; i--) {
		id[i] = hex[value & 15];
		value >>= 4;
	}
	id[16] = '\0';
	native_annotation_string(event, name, id);
}

static void native_event_write(u64 timestamp_ns, struct proto_buffer *event)
{
	struct proto_buffer packet = {};

	native_sequence_packet(&packet);
	proto_uint(&packet, 8, timestamp_ns);
	proto_uint(&packet, 58, 3); /* BUILTIN_CLOCK_MONOTONIC */
	proto_message(&packet, 11, event);
	native_write_packet_at(&packet, timestamp_ns);
	proto_free(&packet);
}

static void native_slice(u64 timestamp_ns, u64 uuid, u32 type,
			 const char *name, const char *category, u64 flow_id,
			 bool terminating)
{
	struct proto_buffer event = {};

	if (trace_ctx.args.trace_tags && !strcmp(category, "anettrace.socket"))
		return;
	native_event_start(&event, type, uuid, name, category);
	native_event_flow(&event, flow_id, terminating);
	if (!strcmp(category, "anettrace.socket"))
		native_annotation_id(&event, "socket_id", flow_id);
	native_event_write(timestamp_ns, &event);
	proto_free(&event);
}

static bool trace_is_rx_read(const trace_t *trace)
{
	return trace && (!strcmp(trace->name, "tcp_recvmsg") ||
			 !strcmp(trace->name, "udp_recvmsg") ||
			 !strcmp(trace->name, "udpv6_recvmsg"));
}

static bool trace_is_tx_write(const trace_t *trace)
{
	return trace && (!strcmp(trace->name, "tcp_sendmsg") ||
			 !strcmp(trace->name, "udp_sendmsg") ||
			 !strcmp(trace->name, "udpv6_sendmsg"));
}

static bool trace_is_io(const trace_t *trace)
{
	return trace_is_rx_read(trace) || trace_is_tx_write(trace);
}

static struct flow_state *flow_find(u64 id)
{
	size_t i;

	for (i = 0; i < flow_count; i++)
		if (flows[i].active && flows[i].id == id)
			return &flows[i];
	return NULL;
}

static struct flow_state *flow_find_any(u64 id)
{
	size_t i;

	for (i = 0; i < flow_count; i++)
		if (flows[i].id == id)
			return &flows[i];
	return NULL;
}

/* Only a unique socket association is usable without a datagram endpoint. */
static struct flow_state *flow_find_by_socket(u64 socket_id, u8 protocol)
{
	struct flow_state *found = NULL;
	size_t i;

	if (!socket_id)
		return NULL;
	for (i = 0; i < flow_count; i++) {
		if (!flows[i].active || flows[i].socket_id != socket_id ||
		    (protocol && flows[i].protocol != protocol))
			continue;
		if (found)
			return NULL;
		found = &flows[i];
	}
	return found;
}

static struct flow_state *flow_add(u64 id)
{
	struct flow_state *flow;
	size_t capacity;

	if (flow_count == flow_capacity) {
		capacity = flow_capacity ? flow_capacity * 2 : 32;
		flow = realloc(flows, capacity * sizeof(*flows));
		if (!flow)
			return NULL;
		flows = flow;
		flow_capacity = capacity;
	}
	flow = &flows[flow_count++];
	memset(flow, 0, sizeof(*flow));
	flow->id = id;
	flow->active = true;
	return flow;
}

static struct flow_state *flow_lookup(u64 tuple_id, u64 socket_id,
				      u32 netns, u64 ts)
{
	struct flow_state *candidate = NULL, *exact = NULL;
	size_t i, candidates = 0, exacts = 0;

	flow_lookup_ambiguous = false;
	for (i = 0; i < flow_count; i++) {
		struct flow_state *flow = &flows[i];
		if (flow->tuple_id != tuple_id || flow->netns != netns ||
		    ts < flow->first_ts || (!flow->active && ts > (flow->end_ts ?: flow->last_ts)))
			continue;
		if (socket_id && flow->socket_id == socket_id) {
			exact = flow;
			exacts++;
			continue;
		}
		if (socket_id && flow->socket_id)
			continue;
		candidate = flow;
		candidates++;
	}
	if (exacts == 1)
		return exact;
	flow_lookup_ambiguous = exacts > 1 || candidates > 1;
	return flow_lookup_ambiguous ? NULL : candidate;
}

static struct flow_state *flow_create(u64 tuple_id, u64 socket_id,
				      u32 netns, u64 ts)
{
	u64 serial = ++flow_serial;
	u64 id = hash_bytes(tuple_id, &socket_id, sizeof(socket_id));
	struct flow_state *flow;

	id = hash_bytes(id, &netns, sizeof(netns));
	id = hash_bytes(id, &serial, sizeof(serial));
	flow = flow_add(id);
	if (flow) {
		flow->tuple_id = tuple_id;
		flow->socket_id = socket_id;
		flow->netns = netns;
		flow->first_ts = flow->last_ts = ts;
	}
	return flow;
}

static bool flow_packet_supported(const packet_t *pkt, const trace_t *trace)
{
	if (pkt->proto_l4 != IPPROTO_TCP && pkt->proto_l4 != IPPROTO_UDP)
		return false;
	/* These entry probes observe submission before transport/IP headers
	 * are constructed. Their skb/call identity is useful, their tuple is not.
	 * In particular udp_send_skb can expose an all-zero UDP header. */
	if (trace && (!strcmp(trace->name, "tcp_skb_entail") ||
		      !strcmp(trace->name, "skb_entail") ||
		      !strcmp(trace->name, "udp_send_skb") ||
		      !strcmp(trace->name, "udp_v6_send_skb")))
		return false;
	return pkt->l4.min.sport || pkt->l4.min.dport;
}

static bool socket_trace_terminal(const trace_t *trace)
{
	/* tcp_close is an application close request; FIN/ACK processing still
	 * belongs to the same socket instance until the transport destroys it. */
	return !strcmp(trace->name, "tcp_v4_destroy_sock") ||
	       !strcmp(trace->name, "udp_destroy_sock") ||
	       !strcmp(trace->name, "udpv6_destroy_sock");
}

static bool packet_trace_terminal(const trace_t *trace)
{
	return trace && (TRACE_HAS_ANALYZER(trace, drop) ||
			 TRACE_HAS_ANALYZER(trace, free) || (trace->status & TRACE_CFREE));
}

static struct flow_state *flow_find_destroyed(u64 tuple_id, u64 socket_id,
					     u32 netns, u64 ts)
{
	struct flow_state *found = NULL;

	if (!socket_id)
		return NULL;
	for (size_t i = 0; i < flow_count; i++) {
		struct flow_state *flow = &flows[i];
		if (flow->active || !flow->closed || flow->socket_id != socket_id ||
		    flow->tuple_id != tuple_id || flow->netns != netns ||
		    ts < flow->first_ts || ts < flow->end_ts)
			continue;
		if (found)
			return NULL;
		found = flow;
	}
	return found;
}


static u64 detail_flow_id(const detail_event_t *detail, bool socket)
{
	const event_t *event = (const void *)detail;

	trace_t *trace = get_trace(event->func);
	if (!socket && !flow_packet_supported(&event->pkt, trace))
		return 0;
	u64 socket_id = socket ? detail_socket_instance_id(detail) :
		(detail->owner_socket_key ?
		 socket_instance_id(detail->owner_socket_key,
				    detail->owner_socket_generation) : 0);
	struct flow_state *flow = flow_lookup(socket ? socket_flow_id(&event->ske) :
		packet_flow_id(&event->pkt), socket_id, detail->netns, event->pkt.ts);
	if (!socket && !flow && !flow_lookup_ambiguous && packet_trace_terminal(trace))
		flow = flow_find_destroyed(packet_flow_id(&event->pkt), socket_id,
					   detail->netns, event->pkt.ts);
	/* Destruction can clear sk_num before the probe. The socket instance
	 * still identifies its lifecycle; multiple UDP peers remain ambiguous. */
	if (socket && !flow && !flow_lookup_ambiguous && trace && socket_trace_terminal(trace))
		flow = flow_find_by_socket(socket_id, event->ske.proto_l4);

	return flow ? flow->id : 0;
}

static bool packet_is_icmp(const packet_t *pkt)
{
	return pkt->proto_l4 == IPPROTO_ICMP || pkt->proto_l4 == IPPROTO_ICMPV6;
}

static bool packet_is_icmp_echo(const packet_t *pkt)
{
	/* Only Echo Request/Reply headers define an identifier and sequence. */
	return (pkt->proto_l4 == IPPROTO_ICMP &&
		(pkt->l4.icmp.type == 8 || pkt->l4.icmp.type == 0)) ||
	       (pkt->proto_l4 == IPPROTO_ICMPV6 &&
		(pkt->l4.icmp.type == 128 || pkt->l4.icmp.type == 129));
}

static const char *flow_label_prefix(u8 protocol, u16 local_port,
				     u16 remote_port)
{
	if (protocol == IPPROTO_TCP)
		return "tcp";
	if (protocol == IPPROTO_UDP &&
	    (local_port == 53 || remote_port == 53))
		return "dns";
	if (protocol == IPPROTO_UDP)
		return "udp";
	return "flow";
}

static void flow_assign_display_index(struct flow_state *flow)
{
	if (flow->display_index)
		return;
	if (flow->protocol == IPPROTO_TCP)
		flow->display_index = ++tcp_flow_count;
	else if (flow->local_port == 53 || flow->remote_port == 53)
		flow->display_index = ++dns_flow_count;
	else
		flow->display_index = ++udp_flow_count;
}

static void format_flow_label(const struct flow_state *flow, char *label,
			      size_t size)
{
	const char *prefix = flow_label_prefix(flow->protocol, flow->local_port,
					       flow->remote_port);

	snprintf(label, size, "%s-%u", prefix, flow->display_index);
}

static void format_packet_flow_label(u64 flow_id, const packet_t *pkt,
				     char *label, size_t size)
{
	struct flow_state *flow = flow_find_any(flow_id);

	if (packet_is_icmp(pkt)) {
		snprintf(label, size, "%s",
			 pkt->proto_l4 == IPPROTO_ICMP ? "icmp" : "icmpv6");
		return;
	}
	if (flow) {
		format_flow_label(flow, label, size);
		return;
	}
	snprintf(label, size, "%s-0",
		 flow_label_prefix(pkt->proto_l4, ntohs(pkt->l4.min.sport),
				   ntohs(pkt->l4.min.dport)));
}

static void format_known_flow_label(u64 flow_id, char *label, size_t size)
{
	struct flow_state *flow = flow_find_any(flow_id);

	label[0] = '\0';
	if (flow)
		format_flow_label(flow, label, size);
}

static void packet_submission_ids(const detail_event_t *detail, u64 *io_id,
				  u64 *call_id, u64 *socket_id)
{
	*io_id = 0;
	*call_id = 0;
	*socket_id = detail->owner_socket_key ?
		socket_instance_id(detail->owner_socket_key,
				   detail->owner_socket_generation) : 0;
	if (detail->io_multiple)
		return;
	if (detail->io_start_ts && detail->io_role) {
		*io_id = native_uuid("io-call", ((u64)detail->io_tgid << 32) |
				    detail->io_tid, detail->io_start_ts);
		if (detail->syscall_start_ts)
			*call_id = native_uuid("syscall-call", ((u64)detail->io_tgid << 32) |
					      detail->io_tid, detail->syscall_start_ts);
	}
}

static const char *flow_protocol_name(const struct flow_state *flow)
{
	if (flow->protocol == IPPROTO_UDP &&
	    (flow->local_port == 53 || flow->remote_port == 53))
		return "udp-dns";
	return flow->protocol == IPPROTO_UDP ? "udp" : "tcp";
}

static struct native_track *native_flow_track(struct flow_state *flow)
{
	struct native_track *track, *parent;
	char tag[16], name[160];
	u64 uuid, parent_uuid;

	uuid = native_uuid("flow", flow->id, 0);
	track = native_find_track(uuid);
	if (track)
		return track;
	parent = flow->socket_id ?
		 native_socket_track(flow->socket_id,
				     flow->owner_valid ? flow->owner_tgid : 0,
				     flow->owner_valid ? flow->task : NULL) :
		 native_process_track(flow->owner_tgid, flow->task);
	if (!parent)
		return NULL;
	parent_uuid = parent->uuid;
	format_flow_label(flow, tag, sizeof(tag));
	snprintf(name, sizeof(name), "%s %s %s:%u -> %s:%u", tag,
		 flow_protocol_name(flow), flow->local_addr, flow->local_port,
		 flow->remote_addr, flow->remote_port);
	track = native_add_track(uuid, flow->id, NATIVE_TRACK_FLOW);
	if (track)
		native_descriptor(uuid, name, parent_uuid, NATIVE_TRACK_FLOW,
				  flow->owner_tgid, 0);
	return track;
}

static void flow_link_socket(struct flow_state *flow, u64 timestamp_ns)
{
	char tag[16], task[64];

	if (!flow->socket_id || flow->linked_socket_id == flow->socket_id)
		return;
	flow->linked_socket_id = flow->socket_id;
	format_flow_label(flow, tag, sizeof(tag));
	json_escape(flow->task, task, sizeof(task));
	if (export_file)
		fprintf(export_file,
			"{\"schema\":\"%s\",\"type\":\"socket_flow_link\","
			"\"ts_ns\":%llu,\"socket_id\":\"%016llx\","
			"\"flow_id\":\"%016llx\",\"flow_tag\":\"%s\","
			"\"owner_tid\":%u,\"owner_tgid\":%u,\"owner_uid\":%u,"
			"\"task\":\"%s\",\"evidence\":\"socket_instance\"}\n",
			PERFETTO_SCHEMA, timestamp_ns, flow->socket_id, flow->id, tag,
			flow->owner_tid, flow->owner_tgid, flow->owner_uid, task);
}

static void flow_emit_start(struct flow_state *flow)
{
	struct native_track *track;
	struct proto_buffer event = {};
	char tag[16], task[64], src[96], dst[96];

	format_flow_label(flow, tag, sizeof(tag));
	json_escape(flow->task, task, sizeof(task));
	flow_link_socket(flow, flow->first_ts);
	if (export_file)
		fprintf(export_file,
			"{\"schema\":\"%s\",\"type\":\"flow_start\","
			"\"ts_ns\":%llu,\"flow_id\":\"%016llx\","
			"\"flow_tag\":\"%s\",\"protocol\":\"%s\","
			"\"socket_id\":\"%016llx\",\"owner_tid\":%u,"
			"\"owner_tgid\":%u,\"owner_uid\":%u,\"task\":\"%s\","
			"\"local_addr\":\"%s\",\"local_port\":%u,"
			"\"remote_addr\":\"%s\",\"remote_port\":%u,"
			"\"netns\":%u,\"tuple_id\":\"%016llx\",\"start_reason\":\"first_observed\"}\n",
			PERFETTO_SCHEMA, flow->first_ts, flow->id, tag,
			flow_protocol_name(flow), flow->socket_id, flow->owner_tid,
			flow->owner_tgid, flow->owner_uid, task, flow->local_addr,
			flow->local_port, flow->remote_addr, flow->remote_port,
			flow->netns, flow->tuple_id);
	/* Only emit separate per-flow tracks in Detailed mode. In L1/L2, TCP
	 * socket tracks carry state duration slices directly. */
	if (!native_file || !trace_ctx.args.trace_detail)
		return;
	track = native_flow_track(flow);
	if (!track)
		return;
	flow->native_track_uuid = track->uuid;
	format_endpoint(flow->local_addr, flow->local_port, src, sizeof(src));
	format_endpoint(flow->remote_addr, flow->remote_port, dst, sizeof(dst));
	native_event_start(&event, 1, track->uuid, tag, "anettrace.flow");
	native_event_flow(&event, flow->id, false);
	native_event_correlation(&event, flow->id);
	native_annotation_string(&event, "flow", tag);
	native_annotation_id(&event, "flow_id", flow->id);
	if (flow->socket_id)
		native_annotation_id(&event, "sock", flow->socket_id);
	native_annotation_string(&event, "src", src);
	native_annotation_string(&event, "dst", dst);
	native_annotation_uint(&event, "owner_uid", flow->owner_uid);
	native_event_write(flow->first_ts, &event);
	proto_free(&event);
}

static void flow_finish(struct flow_state *flow, u64 end_ts,
			const char *reason, bool incomplete)
{
	struct proto_buffer event = {};
	u64 duration;
	char tag[16], task[64];

	if (!flow || !flow->active)
		return;
	if (end_ts < flow->last_ts)
		end_ts = flow->last_ts;
	if (end_ts < flow->first_ts)
		end_ts = flow->first_ts;
	duration = end_ts - flow->first_ts;
	format_flow_label(flow, tag, sizeof(tag));
	json_escape(flow->task, task, sizeof(task));
	if (export_file)
		fprintf(export_file,
			"{\"schema\":\"%s\",\"type\":\"flow_end\","
			"\"ts_ns\":%llu,\"first_ts_ns\":%llu,"
			"\"last_ts_ns\":%llu,\"duration_ns\":%llu,"
			"\"flow_id\":\"%016llx\",\"flow_tag\":\"%s\","
			"\"protocol\":\"%s\",\"socket_id\":\"%016llx\","
			"\"byte_scope\":\"application_payload\","
			"\"tx_bytes\":%llu,\"rx_bytes\":%llu,"
			"\"tx_packets\":%llu,\"rx_packets\":%llu,"
			"\"owner_tid\":%u,\"owner_tgid\":%u,"
			"\"owner_uid\":%u,\"task\":\"%s\","
			"\"local_addr\":\"%s\",\"local_port\":%u,"
			"\"remote_addr\":\"%s\",\"remote_port\":%u,"
			"\"end_reason\":\"%s\",\"incomplete\":%s}\n",
			PERFETTO_SCHEMA, end_ts, flow->first_ts, flow->last_ts,
			duration, flow->id, tag, flow_protocol_name(flow),
			flow->socket_id, flow->tx_bytes, flow->rx_bytes,
			flow->tx_packets, flow->rx_packets, flow->owner_tid,
			flow->owner_tgid, flow->owner_uid, task, flow->local_addr,
			flow->local_port, flow->remote_addr, flow->remote_port,
			reason, incomplete ? "true" : "false");
	if (native_file && flow->native_track_uuid && trace_ctx.args.trace_detail) {
		native_event_start(&event, 2, flow->native_track_uuid, NULL,
				   "anettrace.flow");
		native_event_flow(&event, flow->id, true);
		native_annotation_uint(&event, "dur_us", duration / 1000);
		if (flow->tx_bytes)
			native_annotation_uint(&event, "tx_bytes", flow->tx_bytes);
		if (flow->rx_bytes)
			native_annotation_uint(&event, "rx_bytes", flow->rx_bytes);
		if (flow->tx_packets)
			native_annotation_uint(&event, "tx_packets", flow->tx_packets);
		if (flow->rx_packets)
			native_annotation_uint(&event, "rx_packets", flow->rx_packets);
		if (reason && reason[0])
			native_annotation_string(&event, "end_reason", reason);
		if (incomplete)
			native_annotation_bool(&event, "incomplete", true);
		native_event_write(end_ts, &event);
		proto_free(&event);
	}
	flow->end_ts = end_ts;
	flow->active = false;
	flow->closed = !incomplete && !strcmp(reason, "socket_destroy");
}

static void flow_set_owner(struct flow_state *flow,
			   const detail_event_t *detail, const event_t *event,
			   u64 socket_id)
{
	if (socket_id) {
		if (flow->socket_id && flow->socket_id != socket_id)
			flow->socket_ambiguous = true;
		flow->socket_id = socket_id;
	}
	if (detail->owner_valid) {
		if (!flow->owner_valid || flow->owner_tgid != detail->owner_tgid)
			flow->task[0] = '\0';
		flow->owner_valid = true;
		flow->owner_tid = detail->owner_tid;
		flow->owner_tgid = detail->owner_tgid;
		flow->owner_uid = detail->owner_uid;
	} else if (!flow->owner_tgid) {
		flow->owner_tid = event->tid;
		flow->owner_tgid = event->tgid;
		flow->owner_uid = event->uid;
	}
	if (!flow->task[0] &&
	    (!flow->owner_tgid || flow->owner_tgid == event->tgid))
		strncpy(flow->task, detail->task, sizeof(flow->task) - 1);
}

static bool flow_socket_supported(const sock_t *sock)
{
	if (sock->proto_l3 != ETH_P_IP && sock->proto_l3 != ETH_P_IPV6)
		return false;
	if (!sock->l4.min.sport || !sock->l4.min.dport)
		return false;
	if (sock->proto_l4 == IPPROTO_TCP)
		return true;
	return sock->proto_l4 == IPPROTO_UDP;
}

static struct flow_state *flow_from_socket(const detail_event_t *detail,
					   u64 timestamp_ns)
{
	const event_t *event = (const void *)detail;
	u64 socket_id = detail_socket_instance_id(detail);
	struct flow_state *flow;
	u64 id;

	if (!flow_socket_supported(&event->ske))
		return NULL;
	id = socket_flow_id(&event->ske);
	flow = flow_lookup(id, socket_id, detail->netns, timestamp_ns);
	if (!flow && flow_lookup_ambiguous)
		return NULL;
	if (!flow) {
		flow = flow_create(id, socket_id, detail->netns, timestamp_ns);
		if (!flow)
			return NULL;
		flow->first_ts = timestamp_ns;
		flow->last_ts = timestamp_ns;
		flow->protocol = event->ske.proto_l4;
		socket_addresses(&event->ske, flow->local_addr,
				 sizeof(flow->local_addr), flow->remote_addr,
				 sizeof(flow->remote_addr));
		flow->local_port = ntohs(event->ske.l4.min.sport);
		flow->remote_port = ntohs(event->ske.l4.min.dport);
		flow_assign_display_index(flow);
		flow_set_owner(flow, detail, event, socket_id);
		flow_emit_start(flow);
	} else {
		if (timestamp_ns > flow->last_ts)
			flow->last_ts = timestamp_ns;
		flow_set_owner(flow, detail, event, socket_id);
		flow_link_socket(flow, timestamp_ns);
	}
	return flow;
}

static bool flow_packet_anchor(const trace_t *trace, u8 protocol, u8 direction)
{
	if (protocol != IPPROTO_TCP && protocol != IPPROTO_UDP)
		return false;
	if (direction == PACKET_DIRECTION_TX) {
		if (trace_ctx.args.connect_diagnostics && protocol == IPPROTO_TCP)
			return !strcmp(trace->name, "__tcp_transmit_skb");
		if (trace_ctx.args.trace_detail && protocol == IPPROTO_TCP)
			return !strcmp(trace->name, "__tcp_transmit_skb");
		return !strcmp(trace->name, "dev_hard_start_xmit") ||
		       !strcmp(trace->name, "ip_output") ||
		       !strcmp(trace->name, "ip6_output");
	}
	if (direction == PACKET_DIRECTION_RX) {
		if (protocol == IPPROTO_TCP)
			return !strcmp(trace->name, "tcp_v4_rcv") ||
			       !strcmp(trace->name, "tcp_v6_rcv");
		return !strcmp(trace->name, "udp_rcv") ||
		       !strcmp(trace->name, "udpv6_rcv");
	}
	return false;
}

static struct flow_state *flow_from_packet(const detail_event_t *detail,
					   trace_t *trace)
{
	const event_t *event = (const void *)detail;
	const packet_t *pkt = &event->pkt;
	u64 socket_id = detail->owner_socket_key ?
		socket_instance_id(detail->owner_socket_key,
				   detail->owner_socket_generation) : 0;
	struct flow_state *flow;
	char source[INET6_ADDRSTRLEN], dest[INET6_ADDRSTRLEN];
	u64 id;

	if (!flow_packet_supported(pkt, trace))
		return NULL;
	id = packet_flow_id(pkt);
	flow = flow_lookup(id, socket_id, detail->netns, pkt->ts);
	if (!flow && flow_lookup_ambiguous)
		return NULL;
	/* Cleanup may run just after socket destruction. It can refer back to
	 * one exact destroyed instance, but cannot create/reopen a connection. */
	if (packet_trace_terminal(trace))
		return flow ?: flow_find_destroyed(id, socket_id, detail->netns, pkt->ts);
	if (!flow) {
		flow = flow_create(id, socket_id, detail->netns, pkt->ts);
		if (!flow)
			return NULL;
		flow->first_ts = pkt->ts;
		flow->last_ts = pkt->ts;
		flow->protocol = pkt->proto_l4;
		packet_addresses(pkt, source, sizeof(source), dest, sizeof(dest));
		if (detail->direction == PACKET_DIRECTION_RX) {
			strncpy(flow->local_addr, dest,
				sizeof(flow->local_addr) - 1);
			strncpy(flow->remote_addr, source,
				sizeof(flow->remote_addr) - 1);
			flow->local_port = ntohs(pkt->l4.min.dport);
			flow->remote_port = ntohs(pkt->l4.min.sport);
		} else {
			strncpy(flow->local_addr, source,
				sizeof(flow->local_addr) - 1);
			strncpy(flow->remote_addr, dest,
				sizeof(flow->remote_addr) - 1);
			flow->local_port = ntohs(pkt->l4.min.sport);
			flow->remote_port = ntohs(pkt->l4.min.dport);
		}
		flow_assign_display_index(flow);
		flow_set_owner(flow, detail, event, socket_id);
		flow_emit_start(flow);
	} else {
		if (pkt->ts > flow->last_ts)
			flow->last_ts = pkt->ts;
		flow_set_owner(flow, detail, event, socket_id);
		flow_link_socket(flow, pkt->ts);
	}
	if (flow_packet_anchor(trace, pkt->proto_l4, detail->direction)) {
		if (detail->direction == PACKET_DIRECTION_TX)
			flow->tx_packets++;
		else if (detail->direction == PACKET_DIRECTION_RX)
			flow->rx_packets++;
	}
	return flow;
}

static struct pending_io *pending_io_find(u16 func, u32 tid)
{
	size_t i;

	for (i = 0; i < pending_io_count; i++)
		if (pending_ios[i].active && pending_ios[i].func == func &&
		    pending_ios[i].tid == tid)
			return &pending_ios[i];
	return NULL;
}

static struct pending_io *pending_io_find_logical(u32 tid, u64 socket_id,
						   bool tx)
{
	size_t i;

	for (i = 0; i < pending_io_count; i++)
		if (pending_ios[i].active && pending_ios[i].tid == tid &&
		    pending_ios[i].socket_id == socket_id &&
		    pending_ios[i].tx == tx)
			return &pending_ios[i];
	return NULL;
}

static struct pending_io *pending_io_add(u16 func, u32 tid)
{
	struct pending_io *pending;
	size_t capacity;

	pending = pending_io_find(func, tid);
	if (pending)
		return pending;
	for (size_t i = 0; i < pending_io_count; i++) {
		if (pending_ios[i].active)
			continue;
		pending = &pending_ios[i];
		memset(pending, 0, sizeof(*pending));
		pending->func = func;
		pending->tid = tid;
		pending->active = true;
		return pending;
	}
	if (pending_io_count == pending_io_capacity) {
		capacity = pending_io_capacity ? pending_io_capacity * 2 : 32;
		pending = realloc(pending_ios, capacity * sizeof(*pending_ios));
		if (!pending)
			return NULL;
		pending_ios = pending;
		pending_io_capacity = capacity;
	}
	pending = &pending_ios[pending_io_count++];
	memset(pending, 0, sizeof(*pending));
	pending->func = func;
	pending->tid = tid;
	pending->active = true;
	return pending;
}

static void pending_io_emit_start(struct pending_io *pending, trace_t *trace,
				  struct flow_state *flow)
{
	if (!pending || pending->visible)
		return;
	struct proto_buffer event = {};
	const char *type = pending->tx ? "tx_write_start" : "rx_read_start";
	const char *category = pending->tx ?
			       "anettrace.tx.write" : "anettrace.rx.read";
	const char *stage = trace_event_name(trace, NULL);
	char task[64], tag[16], name[96];
	u64 call_id = pending->syscall_start_ts ?
		native_uuid("syscall-call", ((u64)pending->tgid << 32) | pending->tid,
			    pending->syscall_start_ts) : 0;

	if (flow)
		pending->flow_id = flow->id;
	format_known_flow_label(pending->flow_id, tag, sizeof(tag));
	const char *protocol = flow ? flow_protocol_name(flow) :
		(pending->protocol == IPPROTO_TCP ? "tcp" : "udp");
	if (flow && !strcmp(protocol, "udp-dns"))
		stage = pending->tx ? "DNS write" : "DNS read";
	snprintf(pending->stage, sizeof(pending->stage), "%s", stage);
	stage = pending->stage;
	json_escape(pending->task, task, sizeof(task));
	if (export_file)
		fprintf(export_file,
			"{\"schema\":\"%s\",\"type\":\"%s\","
			"\"ts_ns\":%llu,\"stage\":\"%s\","
			"\"socket_id\":\"%016llx\",\"flow_id\":\"%016llx\",\"flow_tag\":\"%s\","
			"\"protocol\":\"%s\",\"cpu\":%d,\"tid\":%u,"
			"\"tgid\":%u,\"uid\":%u,\"task\":\"%s\","
			"\"owner_tid\":%u,\"owner_tgid\":%u,"
			"\"owner_uid\":%u,\"io_id\":\"%016llx\",\"call_id\":\"%016llx\"}\n",
			PERFETTO_SCHEMA, type, pending->start_ts, stage,
			pending->socket_id, pending->flow_id, tag, protocol,
			pending->cpu, pending->tid, pending->tgid, pending->uid,
			task, pending->owner_tid, pending->owner_tgid,
			pending->owner_uid, pending->io_id, call_id);
	if (native_file && pending->native_track_uuid && trace_ctx.args.trace_detail) {
		snprintf(name, sizeof(name), "%s%s%s", tag, tag[0] ? " · " : "", stage);
		native_event_start(&event, 1, pending->native_track_uuid, name,
				   category);
		native_event_flow(&event, pending->io_id, false);
		native_event_flow(&event, call_id, false);
		native_annotation_id(&event, "io_id", pending->io_id);
		if (call_id)
			native_annotation_id(&event, "call", call_id);
		if (pending->socket_id)
			native_annotation_id(&event, "sock", pending->socket_id);
		if (tag[0])
			native_annotation_string(&event, "flow", tag);
		native_event_write(pending->start_ts, &event);
		proto_free(&event);
	}
	pending->visible = true;
}

static void pending_io_finish(struct pending_io *pending, u64 timestamp_ns,
			      s64 result, bool incomplete)
{
	struct flow_state *flow = NULL;
	struct proto_buffer event = {};
	trace_t *trace;
	const char *stage;
	u64 bytes = result > 0 ? (u64)result : 0;
	u64 error = result < 0 ? (u64)-result : 0;
	const char *type, *category;
	u8 protocol;
	u64 call_id;
	char tag[16], name[96];

	if (!pending || !pending->active)
		return;
	trace = get_trace(pending->func);
	stage = pending->stage[0] ? pending->stage : trace_event_name(trace, NULL);
	protocol = trace && !strncmp(trace->name, "tcp_", 4) ?
		   IPPROTO_TCP : IPPROTO_UDP;
	if (pending->flow_id)
		flow = flow_find(pending->flow_id);
	if (!flow && !pending->flow_ambiguous && protocol == IPPROTO_TCP)
		flow = flow_find_by_socket(pending->socket_id, protocol);
	if (flow) {
		/* Reuse this call's established I/O association, not the last flow
		 * seen on a socket shared by several threads.
		 */
		for (size_t i = 0; i < pending_syscall_count; i++) {
			network_syscall_event_t *call = &pending_syscalls[i].event;
			if (pending_syscalls[i].active && call->tid == pending->tid &&
			    call->tgid == pending->tgid &&
			    call->start_ts <= pending->start_ts)
				pending_syscalls[i].flow_id =
					(call->kind == NETWORK_SYS_SENDMMSG ||
					 call->kind == NETWORK_SYS_RECVMMSG) ? 0 : flow->id;
		}
		pending->flow_id = flow->id;
		pending_io_emit_start(pending, trace, flow);
		if (timestamp_ns > flow->last_ts)
			flow->last_ts = timestamp_ns;
		if (bytes) {
			if (pending->tx)
				flow->tx_bytes += bytes;
			else
				flow->rx_bytes += bytes;
		}
	}
	if (!pending->visible)
		pending_io_emit_start(pending, trace, flow);
	type = pending->tx ? "tx_write_end" : "rx_read_end";
	category = pending->tx ? "anettrace.tx.write" : "anettrace.rx.read";
	call_id = pending->syscall_start_ts ?
		native_uuid("syscall-call", ((u64)pending->tgid << 32) | pending->tid,
			    pending->syscall_start_ts) : 0;
	format_known_flow_label(pending->flow_id, tag, sizeof(tag));
	if (export_file)
		fprintf(export_file,
			"{\"schema\":\"%s\",\"type\":\"%s\","
			"\"ts_ns\":%llu,\"stage\":\"%s\",\"tid\":%u,"
			"\"socket_id\":\"%016llx\",\"flow_id\":\"%016llx\",\"flow_tag\":\"%s\","
			"\"result\":%lld,\"bytes\":%llu,\"error\":%llu,"
			"\"incomplete\":%s,\"io_id\":\"%016llx\",\"call_id\":\"%016llx\",\"association\":\"%s\"}\n",
			PERFETTO_SCHEMA, type, timestamp_ns, stage,
			pending->tid,
			pending->socket_id, pending->flow_id, tag, result, bytes, error,
			incomplete ? "true" : "false", pending->io_id, call_id,
			pending->flow_ambiguous ? "multiple_flows" :
			(pending->flow_id ? "associated" : "unassociated"));
	if (native_file && pending->native_track_uuid && trace_ctx.args.trace_detail) {
		native_event_start(&event, 2, pending->native_track_uuid, NULL,
				   category);
		if (!incomplete) {
			if (bytes)
				native_annotation_uint(&event, "bytes", bytes);
			if (error) {
				char errbuf[24];
				format_errno_short(error, errbuf, sizeof(errbuf));
				native_annotation_string(&event, "error", errbuf);
			}
		} else {
			native_annotation_bool(&event, "incomplete", true);
		}
		native_event_write(timestamp_ns, &event);
		proto_free(&event);
	}
	/* The BEGIN may predate discovery of a UDP peer. Keep JSONL io_complete
	 * for offline tools; native Perfetto avoids duplicate glue instants. */
	const char *association = pending->flow_ambiguous ? "multiple_flows" :
		(pending->flow_id ? "associated" : "unassociated");
	if (export_file)
		fprintf(export_file,
			"{\"schema\":\"%s\",\"type\":\"io_complete\",\"ts_ns\":%llu,"
			"\"io_id\":\"%016llx\",\"call_id\":\"%016llx\","
			"\"socket_id\":\"%016llx\",\"flow_id\":\"%016llx\",\"flow_tag\":\"%s\","
			"\"tid\":%u,\"tgid\":%u,\"direction\":\"%s\",\"result\":%lld,"
			"\"bytes\":%llu,\"error\":%llu,\"incomplete\":%s,\"association\":\"%s\"}\n",
			PERFETTO_SCHEMA, timestamp_ns, pending->io_id, call_id,
			pending->socket_id, pending->flow_id, tag, pending->tid, pending->tgid,
			pending->tx ? "tx" : "rx", result, bytes, error,
			incomplete ? "true" : "false", association);
	(void)name;
	pending->active = false;
}

static void pending_io_start(const detail_event_t *detail, trace_t *trace,
			     int cpu)
{
	const event_t *event = (const void *)detail;
	struct native_track *thread;
	struct pending_io *pending;
	struct flow_state *flow;
	u64 socket_id = detail_socket_instance_id(detail);
	bool tx = trace_is_tx_write(trace);

	for (size_t i = 0; i < pending_syscall_count; i++) {
		network_syscall_event_t *call = &pending_syscalls[i].event;
		if (!pending_syscalls[i].active || call->tid != event->tid ||
		    call->tgid != event->tgid || call->start_ts > event->ske.ts)
			continue;
		/* Retain the binding even if capture ends while recv is blocked. */
		call->socket_key = detail->owner_socket_key ?
			detail->owner_socket_key : event->key;
		call->socket_generation = detail->owner_socket_key ?
			detail->owner_socket_generation : event->key_generation;
	}

	pending = pending_io_find(event->func, event->tid);
	if (pending && detail->io_start_ts &&
	    pending->start_ts == detail->io_start_ts)
		return;
	if (pending)
		pending_io_finish(pending, event->ske.ts, 0, true);
	pending = pending_io_find_logical(event->tid, socket_id, tx);
	if (pending)
		return;
	pending = pending_io_add(event->func, event->tid);
	if (!pending)
		return;
	pending->start_ts = detail->io_start_ts ? detail->io_start_ts : event->ske.ts;
	pending->syscall_start_ts = detail->syscall_start_ts;
	pending->io_id = native_uuid("io-call", ((u64)event->tgid << 32) | event->tid,
				     pending->start_ts);
	pending->socket_id = socket_id;
	pending->tx = tx;
	pending->protocol = event->ske.proto_l4;
	pending->tgid = event->tgid;
	pending->uid = event->uid;
	pending->cpu = cpu;
	pending->owner_tid = detail->owner_tid;
	pending->owner_tgid = detail->owner_tgid;
	pending->owner_uid = detail->owner_uid;
	strncpy(pending->task, detail->task, sizeof(pending->task) - 1);
	thread = native_thread_net_track(event->tgid, event->tid, detail->task);
	if (thread)
		pending->native_track_uuid = thread->uuid;
	/* An unconnected UDP socket has no peer at sendmsg entry. Wait for the
	 * DNS packet event so alternating destinations are charged correctly.
	 */
	if (event->ske.proto_l4 == IPPROTO_UDP)
		flow = NULL;
	else
		flow = flow_from_socket(detail, event->ske.ts);
	pending_io_emit_start(pending, trace, flow);
}

static void export_packet_io_link(const detail_event_t *detail, struct flow_state *flow)
{
	const event_t *event = (const void *)detail;
	u64 io_id, call_id = 0, pkt_id, socket_id;
	struct pending_io *pending;
	struct proto_buffer link = {};
	struct native_track *thread;
	char tag[16], name[128];
	const char *copy_label = trace_ctx.args.trace_tags ?
		"packet copy attempt" : "packet copy to application";
	const char *identity = event->key_generation ? "skb_instance" : "untracked_event";
	const char *evidence = detail->io_role == 1 ? "submission_context" :
		(detail->io_role == 2 ? "copy_attempt" : "receive_release");

	if (!detail->io_start_ts || !detail->io_role || detail->io_role == 4 ||
	    detail->io_multiple)
		return;
	io_id = native_uuid("io-call", ((u64)detail->io_tgid << 32) | detail->io_tid,
			    detail->io_start_ts);
	if (detail->syscall_start_ts)
		call_id = native_uuid("syscall-call", ((u64)detail->io_tgid << 32) |
				      detail->io_tid, detail->syscall_start_ts);
	pkt_id = packet_id(&event->pkt, event->key, event->key_generation);
	socket_id = detail->owner_socket_key ?
		socket_instance_id(detail->owner_socket_key, detail->owner_socket_generation) :
		(flow ? flow->socket_id : 0);
	format_known_flow_label(flow ? flow->id : 0, tag, sizeof(tag));

	for (size_t i = 0; i < pending_syscall_count; i++) {
		network_syscall_event_t *call = &pending_syscalls[i].event;
		if (!pending_syscalls[i].active || !flow || !detail->syscall_start_ts)
			continue;
		if (call->tid == detail->io_tid && call->tgid == detail->io_tgid &&
		    call->start_ts == detail->syscall_start_ts) {
			if (call->kind != NETWORK_SYS_SENDMMSG &&
			    call->kind != NETWORK_SYS_RECVMMSG)
				pending_syscalls[i].flow_id = flow->id;
		}
	}
	for (size_t i = 0; i < pending_io_count; i++) {
		pending = &pending_ios[i];
		if (!pending->active || pending->io_id != io_id || !flow)
			continue;
		if (pending->flow_id && pending->flow_id != flow->id)
			pending->flow_ambiguous = true;
		if (!pending->flow_ambiguous)
			pending->flow_id = flow->id;
		else
			pending->flow_id = 0;
	}
	if (export_file)
		fprintf(export_file,
			"{\"schema\":\"%s\",\"type\":\"packet_io_link\","
			"\"ts_ns\":%llu,\"io_id\":\"%016llx\",\"call_id\":\"%016llx\","
			"\"packet_id\":\"%016llx\",\"packet_identity\":\"%s\","
			"\"proto_l4\":%u,\"flow_id\":\"%016llx\","
			"\"socket_id\":\"%016llx\",\"flow_tag\":\"%s\","
			"\"tid\":%u,\"tgid\":%u,\"direction\":\"%s\","
			"\"offset\":%u,\"copy_bytes\":%u,\"evidence\":\"%s\"}\n",
			PERFETTO_SCHEMA, event->pkt.ts, io_id, call_id, pkt_id,
			identity, event->pkt.proto_l4, flow ? flow->id : 0, socket_id, tag,
			detail->io_tid, detail->io_tgid,
			detail->io_role == 1 ? "tx" : "rx", detail->io_offset, detail->io_bytes,
			evidence);
	/* Native Perfetto embeds call_id directly on packet / APP-RX events to
	 * avoid stacking redundant glue triangles on the thread track. */
	(void)link;
	(void)thread;
	(void)name;
	(void)copy_label;
}

static void native_close_socket_state(struct native_track *track, u64 timestamp_ns)
{
	struct proto_buffer state = {};

	if (!track || !track->state_active)
		return;
	native_event_start(&state, 2, track->uuid, NULL, "anettrace.socket.state");
	native_event_write(timestamp_ns, &state);
	proto_free(&state);
	track->state_active = false;
	track->state = 0;
}

static void native_close_socket(struct native_track *track, u64 timestamp_ns)
{
	if (!track)
		return;
	native_close_socket_state(track, timestamp_ns);
	if (!track->active)
		return;
	native_slice(timestamp_ns, track->uuid, 2, NULL, "anettrace.socket",
		     track->object, true);
	track->active = false;
}

static void native_export_socket_create(const detail_event_t *detail,
					 u64 start_ts, int cpu)
{
	const event_t *event = (const void *)detail;
	u64 socket_id = socket_instance_id(event->key, event->key_generation);
	u64 thread_uuid;
	struct native_track *thread;
	struct proto_buffer allocation = {};

	if (trace_ctx.args.trace_tags)
		return;
	thread = native_thread_net_track(event->tgid, event->tid, detail->task);
	if (!thread)
		return;
	thread_uuid = thread->uuid;
	native_event_start(&allocation, 1, thread_uuid, "sock alloc",
			   "anettrace.socket");
	native_annotation_id(&allocation, "sock", socket_id);
	if (trace_ctx.args.trace_detail) {
		native_annotation_uint(&allocation, "cpu", cpu);
		native_annotation_uint(&allocation, "uid", event->uid);
	}
	native_event_write(start_ts, &allocation);
	proto_free(&allocation);
	native_event_start(&allocation, 2, thread_uuid, NULL, "anettrace.socket");
	native_event_write(event->ske.ts, &allocation);
	proto_free(&allocation);
}

/* These fields are populated for every successfully parsed socket. TCP
 * counters share a union with UDP ports and must only be read for TCP.
 * Optional timer/congestion fields need explicit validity before exporting. */
static void native_socket_snapshot(struct proto_buffer *event, const sock_t *sk)
{
	native_annotation_uint(event, "proto_l4", sk->proto_l4);
	native_annotation_uint(event, "state", sk->state);
	native_annotation_uint(event, "wqlen", sk->wqlen);
	native_annotation_uint(event, "rqlen", sk->rqlen);
	if (sk->proto_l4 == IPPROTO_TCP) {
		native_annotation_string(event, "state_name", tcp_state_name(sk->state));
		native_annotation_uint(event, "packets_out", sk->l4.tcp.packets_out);
		native_annotation_uint(event, "retrans_out", sk->l4.tcp.retrans_out);
		native_annotation_uint(event, "snd_una", sk->l4.tcp.snd_una);
	}
}

static void export_socket_snapshot(const sock_t *sk)
{
	fprintf(export_file, ",\"state\":%u,\"wqlen\":%u,\"rqlen\":%u",
		sk->state, sk->wqlen, sk->rqlen);
	if (sk->proto_l4 == IPPROTO_TCP)
		fprintf(export_file,
			",\"state_name\":\"%s\",\"packets_out\":%u,"
			"\"retrans_out\":%u,\"snd_una\":%u",
			tcp_state_name(sk->state), sk->l4.tcp.packets_out,
			sk->l4.tcp.retrans_out, sk->l4.tcp.snd_una);
}

static void native_export_socket_state(const detail_event_t *detail,
					int oldstate, int newstate, int cpu)
{
	const event_t *event = (const void *)detail;
	u64 flow_id = detail_flow_id(detail, true);
	char tag[16];
	u64 socket_id = socket_instance_id(event->key, event->key_generation);
	struct native_track *socket;
	struct proto_buffer state = {};
	char source[INET6_ADDRSTRLEN], dest[INET6_ADDRSTRLEN];
	char src[96], dst[96], name[128];
	bool terminal = newstate == TCP_CLOSE;

	(void)oldstate;
	if (trace_ctx.args.trace_tags)
		return;
	socket = native_socket_track(socket_id,
		detail->owner_valid ? detail->owner_tgid : 0,
		detail->owner_valid && detail->owner_tgid == event->tgid ? detail->task : NULL);
	if (!socket)
		return;
	/* Close previous TCP state bar before opening the new state bar so the
	 * socket track renders continuous labeled duration slices instead of
	 * isolated unlabeled triangles. */
	native_close_socket_state(socket, event->ske.ts);
	if (terminal) {
		native_close_socket(socket, event->ske.ts);
		return;
	}
	socket_addresses(&event->ske, source, sizeof(source), dest, sizeof(dest));
	format_endpoint(source, ntohs(event->ske.l4.min.sport), src, sizeof(src));
	format_endpoint(dest, ntohs(event->ske.l4.min.dport), dst, sizeof(dst));
	format_known_flow_label(flow_id, tag, sizeof(tag));
	if (tag[0] && dst[0])
		snprintf(name, sizeof(name), "%s · %s · %s",
			 tcp_state_name(newstate), tag, dst);
	else if (tag[0])
		snprintf(name, sizeof(name), "%s · %s",
			 tcp_state_name(newstate), tag);
	else if (dst[0])
		snprintf(name, sizeof(name), "%s · %s",
			 tcp_state_name(newstate), dst);
	else
		snprintf(name, sizeof(name), "%s", tcp_state_name(newstate));
	native_event_start(&state, 1, socket->uuid, name,
			   "anettrace.socket.state");
	native_annotation_id(&state, "sock", socket_id);
	if (tag[0])
		native_annotation_string(&state, "flow", tag);
	if (src[0])
		native_annotation_string(&state, "src", src);
	if (dst[0])
		native_annotation_string(&state, "dst", dst);
	if (trace_ctx.args.trace_detail) {
		native_annotation_uint(&state, "cpu", cpu);
		native_annotation_uint(&state, "uid", event->uid);
		native_socket_snapshot(&state, &event->ske);
	}
	native_event_write(event->ske.ts, &state);
	proto_free(&state);
	socket->state_active = true;
	socket->state = newstate;
}


static void native_export_socket_event(const detail_event_t *detail,
					trace_t *trace, int cpu, u32 size)
{
	const event_t *event = (const void *)detail;
	u64 flow_id = detail_flow_id(detail, true);
	char tag[16];
	u64 socket_id = socket_instance_id(event->key, event->key_generation);
	u64 thread_uuid;
	struct native_track *thread, *socket;
	struct proto_buffer track_event = {};
	char source[INET6_ADDRSTRLEN], dest[INET6_ADDRSTRLEN];
	char src[96], dst[96], name[96];
	const char *stage = trace_event_name(trace, event);
	bool terminal = socket_trace_terminal(trace);

	if (trace_ctx.args.trace_tags)
		return;
	socket = native_find_track(native_uuid("socket", socket_id, 0));
	if (terminal) {
		native_close_socket(socket, event->ske.ts);
		if (!trace_ctx.args.trace_detail)
			return;
	}
	thread = native_thread_net_track(event->tgid, event->tid, detail->task);
	if (!thread)
		return;
	thread_uuid = thread->uuid;
	socket_addresses(&event->ske, source, sizeof(source), dest, sizeof(dest));
	format_endpoint(source, ntohs(event->ske.l4.min.sport), src, sizeof(src));
	format_endpoint(dest, ntohs(event->ske.l4.min.dport), dst, sizeof(dst));
	format_known_flow_label(flow_id, tag, sizeof(tag));
	if (!trace_ctx.args.trace_detail) {
		const char *label = stage;
		if (!strcmp(trace->name, "tcp_close"))
			label = "CLOSE";
		else if (!strcmp(trace->name, "tcp_retransmit_skb"))
			label = "RETRANS";
		else if (!strcmp(trace->name, "tcp_v4_send_reset") ||
			 !strcmp(trace->name, "tcp_v6_send_reset") ||
			 !strcmp(trace->name, "tcp_send_active_reset"))
			label = "RST";
		if (tag[0])
			snprintf(name, sizeof(name), "%s %s", label, tag);
		else
			snprintf(name, sizeof(name), "%s", label);
	} else {
		snprintf(name, sizeof(name), "%s%s%s", tag, tag[0] ? " · " : "", stage);
	}
	native_event_start(&track_event, 3, thread_uuid, name,
			   "anettrace.socket");
	native_annotation_id(&track_event, "sock", socket_id);
	if (tag[0])
		native_annotation_string(&track_event, "flow", tag);
	if (src[0])
		native_annotation_string(&track_event, "src", src);
	if (dst[0])
		native_annotation_string(&track_event, "dst", dst);
	if (trace_ctx.args.trace_detail) {
		native_annotation_uint(&track_event, "cpu", cpu);
		native_annotation_uint(&track_event, "uid", event->uid);
		native_socket_snapshot(&track_event, &event->ske);
	}
	if ((!strcmp(trace->name, "tcp_v4_send_reset") ||
	     !strcmp(trace->name, "tcp_v6_send_reset") ||
	     !strcmp(trace->name, "tcp_send_active_reset")) &&
	    size >= sizeof(detail_reset_event_t)) {
		const detail_reset_event_t *reset = (const void *)detail;
		native_annotation_uint(&track_event, "reset_reason", reset->reason);
	} else if (!strcmp(trace->name, "tcp_ack_update_rtt") &&
		   size >= sizeof(detail_rtt_event_t)) {
		const detail_rtt_event_t *rtt = (const void *)detail;
		native_annotation_uint(&track_event, "first_rtt_us", rtt->first_rtt);
		native_annotation_uint(&track_event, "last_rtt_us", rtt->last_rtt);
	}
	native_event_write(event->ske.ts, &track_event);
	proto_free(&track_event);
}

static struct native_track *native_socket_packet_track(u64 socket_id,
						       u32 owner_tgid, u8 direction)
{
	u64 uuid = native_uuid("socket-packets", socket_id, direction);
	struct native_track *track = native_find_track(uuid), *socket;
	u64 parent_uuid;
	const char *name = direction == PACKET_DIRECTION_TX ? "TX packets" :
		direction == PACKET_DIRECTION_RX ? "RX packets" : "Unknown direction packets";

	if (track)
		return track;
	socket = native_socket_track(socket_id, owner_tgid, NULL);
	if (!socket)
		return NULL;
	parent_uuid = socket->uuid;
	track = native_add_track(uuid, socket_id, NATIVE_TRACK_SOCKET_PACKETS);
	if (track)
		native_descriptor(uuid, name, parent_uuid, NATIVE_TRACK_SOCKET_PACKETS, 0, 0);
	return track;
}

static void native_packet_overview_flush_one(void)
{
	struct native_packet_overview *pending = native_overview_head;
	struct native_packet_owner *owner;
	struct flow_state *flow;
	struct native_track *lane = NULL;
	struct proto_buffer mirror = {};
	u64 socket_id, navigation_id = 0;
	u32 owner_tgid;
	bool ambiguous = false, evidence_unavailable;

	if (!pending)
		return;
	native_overview_bytes -= pending->event.capacity;
	socket_id = pending->socket_id;
	owner_tgid = pending->owner_tgid;
	owner = &native_packet_owners[native_uuid("packet-owner", pending->packet_id,
		pending->direction) % NATIVE_OVERVIEW_PACKET_SLOTS];
	evidence_unavailable = owner->packet_id && (owner->collided ||
		owner->packet_id != pending->packet_id || owner->direction != pending->direction);
	if (!socket_id && owner->packet_id == pending->packet_id &&
	    owner->direction == pending->direction &&
	    owner->timestamp_ns <= pending->timestamp_ns + NATIVE_OVERVIEW_WINDOW_NS &&
	    pending->timestamp_ns <= owner->timestamp_ns + NATIVE_OVERVIEW_WINDOW_NS) {
		ambiguous = owner->ambiguous;
		if (!ambiguous && !evidence_unavailable) {
			socket_id = owner->socket_id;
			owner_tgid = owner->owner_tgid;
		}
	}
	flow = flow_find_any(pending->flow_id);
	/* A bidirectional tuple may also connect two local sockets. Only use a
	 * flow whose local endpoint agrees with this packet's observed direction. */
	if (!socket_id && !ambiguous && !evidence_unavailable && flow &&
	    pending->direction != PACKET_DIRECTION_UNKNOWN &&
	    pending->local_port == flow->local_port &&
	    !strcmp(pending->local_addr, flow->local_addr)) {
		ambiguous = flow->socket_ambiguous;
		if (!ambiguous) {
			socket_id = flow->socket_id;
			owner_tgid = flow->owner_valid ? flow->owner_tgid : 0;
		}
	}
	if (trace_ctx.args.socket_overview && socket_id)
		lane = native_socket_packet_track(socket_id, owner_tgid, pending->direction);
	if (lane) {
		navigation_id = native_uuid("packet-navigation", ++native_navigation_serial, 0);
		native_event_flow(&pending->event, navigation_id, false);
		native_annotation_id(&pending->event, "navigation_id", navigation_id);
		native_event_start(&mirror, 3, lane->uuid, pending->name, "anettrace.socket.packet");
		native_event_flow(&mirror, navigation_id, true);
		proto_bytes(&mirror, pending->event.data + pending->annotation_offset,
			    pending->annotation_size);
		native_annotation_id(&mirror, "sock", socket_id);
		native_annotation_id(&mirror, "navigation_id", navigation_id);
		native_annotation_uint(&mirror, "source_tid", pending->source_tid);
		native_annotation_uint(&mirror, "source_tgid", pending->source_tgid);
		native_annotation_uint(&mirror, "source_ts_ns", pending->timestamp_ns);
		native_annotation_id(&mirror, "source_track_uuid", pending->source_track_uuid);
		native_overview_emitted++;
	} else if (trace_ctx.args.socket_overview && ambiguous) {
		native_overview_ambiguous++;
	} else if (trace_ctx.args.socket_overview) {
		native_overview_unresolved++;
	}
	/* Arrival order is preserved, with each mirror after its original at the
	 * same timestamp. Dedicated navigation ids never enter packet chains. */
	native_event_write(pending->timestamp_ns, &pending->event);
	if (lane)
		native_event_write(pending->timestamp_ns, &mirror);
	proto_free(&mirror);
	native_overview_head = pending->next;
	if (!native_overview_head)
		native_overview_tail = NULL;
	native_overview_count--;
	proto_free(&pending->event);
	free(pending);
}

static void native_packet_overview_flush(u64 timestamp_ns, bool all)
{
	if (timestamp_ns > native_overview_latest_ns)
		native_overview_latest_ns = timestamp_ns;
	while (native_overview_head &&
	       (all || (native_overview_latest_ns >= NATIVE_OVERVIEW_WINDOW_NS &&
			native_overview_head->timestamp_ns <=
			native_overview_latest_ns - NATIVE_OVERVIEW_WINDOW_NS)))
		native_packet_overview_flush_one();
}

static bool native_packet_overview_slot_pending(size_t slot)
{
	struct native_packet_overview *pending;

	for (pending = native_overview_head; pending; pending = pending->next)
		if (native_uuid("packet-owner", pending->packet_id, pending->direction) %
		    NATIVE_OVERVIEW_PACKET_SLOTS == slot)
			return true;
	return false;
}

static void native_packet_overview_observe(const detail_event_t *detail)
{
	struct native_packet_owner *owner;
	u64 id, socket_id;
	size_t slot;

	if (!native_file)
		return;
	if (!detail->key_generation)
		goto flush;
	id = packet_id(&detail->pkt, detail->key, detail->key_generation);
	slot = native_uuid("packet-owner", id, detail->direction) % NATIVE_OVERVIEW_PACKET_SLOTS;
	owner = &native_packet_owners[slot];
	if (owner->packet_id && detail->pkt.ts > owner->timestamp_ns + NATIVE_OVERVIEW_WINDOW_NS) {
		/* Flush references before expiry. A newer FIFO head can hold an
		 * older event behind it, so keep any bucket still referenced. */
		native_packet_overview_flush(detail->pkt.ts, false);
		if (!native_packet_overview_slot_pending(slot))
			memset(owner, 0, sizeof(*owner));
	}
	if (!detail->owner_socket_key)
		goto flush;
	socket_id = socket_instance_id(detail->owner_socket_key, detail->owner_socket_generation);
	if (owner->packet_id != id || owner->direction != detail->direction) {
		/* Do not evict live conflict evidence. A collision may omit an
		 * optional overview, but must never turn ambiguity into a guess. */
		if (owner->packet_id) {
			owner->collided = true;
			if (detail->pkt.ts > owner->timestamp_ns)
				owner->timestamp_ns = detail->pkt.ts;
			goto flush;
		}
		*owner = (struct native_packet_owner) {
			.packet_id=id, .socket_id=socket_id, .direction=detail->direction};
	} else if (owner->socket_id != socket_id) {
		owner->ambiguous = true;
	}
	if (detail->pkt.ts > owner->timestamp_ns)
		owner->timestamp_ns = detail->pkt.ts;
	if (detail->owner_valid)
		owner->owner_tgid = detail->owner_tgid;
flush:
	native_packet_overview_flush(detail->pkt.ts, false);
}

static void native_packet_overview_queue(const detail_event_t *detail, u64 flow_id,
		u64 thread_uuid, const char *name, struct proto_buffer *event,
		size_t annotation_offset, size_t annotation_size)
{
	struct native_packet_overview *pending;
	char source[INET6_ADDRSTRLEN], dest[INET6_ADDRSTRLEN];

	while (native_overview_head &&
	       (native_overview_count >= NATIVE_OVERVIEW_MAX_EVENTS ||
		native_overview_bytes + event->capacity > NATIVE_OVERVIEW_MAX_BYTES)) {
		native_overview_capacity_flushes++;
		native_packet_overview_flush_one();
	}
	pending = event->capacity <= NATIVE_OVERVIEW_MAX_BYTES ? calloc(1, sizeof(*pending)) : NULL;
	if (!pending) {
		/* Preserve original packet evidence if the optional view cannot fit. */
		native_packet_overview_flush(0, true);
		if (trace_ctx.args.trace_tags && !detail->owner_socket_key)
			native_annotation_id(event, "socket_id", 0);
		native_event_write(detail->pkt.ts, event);
		native_overview_unresolved++;
		return;
	}
	pending->event = *event;
	memset(event, 0, sizeof(*event));
	pending->annotation_offset = annotation_offset;
	pending->annotation_size = annotation_size;
	pending->timestamp_ns = detail->pkt.ts;
	pending->packet_id = packet_id(&detail->pkt, detail->key, detail->key_generation);
	pending->flow_id = flow_id;
	pending->socket_id = detail->owner_socket_key ?
		socket_instance_id(detail->owner_socket_key, detail->owner_socket_generation) : 0;
	pending->owner_tgid = detail->owner_valid ? detail->owner_tgid : 0;
	pending->source_track_uuid = thread_uuid;
	pending->source_tid = detail->tid;
	pending->source_tgid = detail->tgid;
	pending->direction = detail->direction;
	packet_addresses(&detail->pkt, source, sizeof(source), dest, sizeof(dest));
	snprintf(pending->local_addr, sizeof(pending->local_addr), "%s",
		detail->direction == PACKET_DIRECTION_RX ? dest : source);
	pending->local_port = ntohs(detail->direction == PACKET_DIRECTION_RX ?
		detail->pkt.l4.min.dport : detail->pkt.l4.min.sport);
	snprintf(pending->name, sizeof(pending->name), "%s", name);
	if (native_overview_tail)
		native_overview_tail->next = pending;
	else
		native_overview_head = pending;
	native_overview_tail = pending;
	native_overview_count++;
	native_overview_bytes += pending->event.capacity;
	native_packet_overview_flush(native_overview_latest_ns, false);
}

static void native_packet_overview_reset(void)
{
	while (native_overview_head) {
		struct native_packet_overview *next = native_overview_head->next;
		proto_free(&native_overview_head->event);
		free(native_overview_head);
		native_overview_head = next;
	}
	native_overview_tail = NULL;
	native_overview_count = native_overview_bytes = 0;
	native_overview_latest_ns = native_navigation_serial = 0;
	native_overview_emitted = native_overview_unresolved = 0;
	native_overview_ambiguous = native_overview_capacity_flushes = 0;
	memset(native_packet_owners, 0, sizeof(native_packet_owners));
}

static bool trace_is_rx_copy(const trace_t *trace)
{
	return trace && (!strcmp(trace->name, "skb_copy_datagram_iter") ||
			 !strcmp(trace->name, "skb_copy_and_csum_datagram_msg") ||
			 !strcmp(trace->name, "skb_consume_udp"));
}

/* The raw hook observed a CPU and a timestamp, not the reader's context.
 * Use a neutral track and correlate by the same packet instance only. */
static void native_export_ingress(const detail_event_t *detail, u64 id, const char *flow,
				  const char *src, const char *dst)
{
	const packet_t *pkt = &detail->pkt;
	struct native_track *global = native_global_track();
	struct proto_buffer event = {};
	char name[96];

	if (!global)
		return;
	snprintf(name, sizeof(name), "RX %s (%uB) [netif_receive_skb]", flow, pkt->pkt_len);
	native_event_start(&event, 3, global->uuid, name, "anettrace.packet");
	native_annotation_id(&event, "pkt", id);
	native_annotation_string(&event, "dir", direction_name(PACKET_DIRECTION_RX));
	native_annotation_string(&event, "stage", "netif_receive_skb");
	native_annotation_uint(&event, "cpu", detail->ingress_cpu);
	native_annotation_string(&event, "src", src);
	native_annotation_string(&event, "dst", dst);
	native_annotation_uint(&event, "len", pkt->pkt_len);
	native_event_write(pkt->ts - detail->ingress_age_ns, &event);
	proto_free(&event);
}

static void native_export_packet_event(const detail_event_t *detail,
					trace_t *trace, int cpu, u32 size)
{
	const event_t *event = (const void *)detail;
	const detail_drop_event_t *drop = (const void *)detail;
	const packet_t *pkt = &event->pkt;
	u64 id = packet_id(pkt, event->key, event->key_generation);
	u64 flow_id = detail_flow_id(detail, false);
	struct native_track *thread;
	struct proto_buffer track_event = {};
	char source[INET6_ADDRSTRLEN], dest[INET6_ADDRSTRLEN];
	char src[96], dst[96], flags_str[16], drop_str[64], icmp_str[64];
	char flow_tag[16], id_hex[7], name[160];
	u64 io_id, call_id, socket_id;
	size_t annotation_offset, annotation_size;
	const char *stage = trace_event_name(trace, event);
	bool dropped = TRACE_HAS_ANALYZER(trace, drop);
	bool terminal = packet_trace_terminal(trace);
	bool rx_copy = trace_is_rx_copy(trace);
	bool detailed = trace_ctx.args.trace_detail;

	if (trace_ctx.args.socket_overview)
		native_packet_overview_observe(detail);
	packet_addresses(pkt, source, sizeof(source), dest, sizeof(dest));
	format_packet_flow_label(flow_id, pkt, flow_tag, sizeof(flow_tag));
	packet_submission_ids(detail, &io_id, &call_id, &socket_id);
	if (packet_is_icmp(pkt)) {
		snprintf(src, sizeof(src), "%s", source);
		snprintf(dst, sizeof(dst), "%s", dest);
	} else {
		format_endpoint(source, ntohs(pkt->l4.min.sport), src, sizeof(src));
		format_endpoint(dest, ntohs(pkt->l4.min.dport), dst, sizeof(dst));
	}
	if (rx_copy && detail->ingress_age_ns && !detailed)
		native_export_ingress(detail, id, flow_tag, src, dst);
	thread = native_thread_net_track(event->tgid, event->tid, detail->task);
	if (!thread)
		return;
	flags_str[0] = '\0';
	if (pkt->proto_l4 == IPPROTO_TCP)
		format_tcp_flags(pkt->l4.tcp.flags, flags_str, sizeof(flags_str));
	drop_str[0] = '\0';
	if (dropped && !strcmp(trace->name, "kfree_skb") &&
	    size >= sizeof(detail_drop_event_t))
		format_drop_reason(drop->reason, drop_str, sizeof(drop_str));

	/* High-signal event titles so analysts can identify packets directly on
	 * the timeline and in Perfetto search results without clicking every tag. */
	if (dropped) {
		if (drop_str[0])
			snprintf(name, sizeof(name), "DROP %s %s", flow_tag, drop_str);
		else
			snprintf(name, sizeof(name), "DROP %s", flow_tag);
	} else if (rx_copy && !detailed) {
		if (detail->io_bytes)
			snprintf(name, sizeof(name), "APP-RX %s (%uB)", flow_tag, detail->io_bytes);
		else if (pkt->pkt_len)
			snprintf(name, sizeof(name), "APP-RX %s (%uB)", flow_tag, pkt->pkt_len);
		else
			snprintf(name, sizeof(name), "APP-RX %s", flow_tag);
	} else if (detailed) {
		if (pkt->proto_l4 == IPPROTO_TCP)
			snprintf(name, sizeof(name), "%s · %s [%s] seq=%u",
				 flow_tag, stage, flags_str, pkt->l4.tcp.seq);
		else if (pkt->proto_l4 == IPPROTO_UDP && pkt->l4.udp.dns_transaction_id_valid)
			snprintf(name, sizeof(name), "%s · %s 0x%04x",
				 flow_tag, stage, (unsigned int)pkt->l4.udp.dns_transaction_id);
		else
			snprintf(name, sizeof(name), "%s · %s", flow_tag, stage);
	} else if (pkt->proto_l4 == IPPROTO_TCP) {
		const char *dir_tag = detail->direction == PACKET_DIRECTION_TX ? "TX" :
				      detail->direction == PACKET_DIRECTION_RX ? "RX" : "PKT";
		if (pkt->proto_l3 == ETH_P_IP && pkt->ip_id_valid)
			snprintf(name, sizeof(name), "%s %s [%s] seq=%u id=0x%04x",
				 dir_tag, flow_tag, flags_str, pkt->l4.tcp.seq,
				 (unsigned int)pkt->l3.ipv4.id);
		else if (pkt->pkt_len)
			snprintf(name, sizeof(name), "%s %s [%s] seq=%u %uB",
				 dir_tag, flow_tag, flags_str, pkt->l4.tcp.seq,
				 (unsigned int)pkt->pkt_len);
		else
			snprintf(name, sizeof(name), "%s %s [%s] seq=%u",
				 dir_tag, flow_tag, flags_str, pkt->l4.tcp.seq);
	} else if (pkt->proto_l4 == IPPROTO_UDP && pkt->l4.udp.dns_transaction_id_valid) {
		const char *dir_tag = detail->direction == PACKET_DIRECTION_TX ? "TX" :
				      detail->direction == PACKET_DIRECTION_RX ? "RX" : "PKT";
		snprintf(name, sizeof(name), "%s %s 0x%04x",
			 dir_tag, flow_tag, (unsigned int)pkt->l4.udp.dns_transaction_id);
	} else if (pkt->proto_l4 == IPPROTO_UDP) {
		const char *dir_tag = detail->direction == PACKET_DIRECTION_TX ? "TX" :
				      detail->direction == PACKET_DIRECTION_RX ? "RX" : "PKT";
		if (pkt->proto_l3 == ETH_P_IP && pkt->ip_id_valid && pkt->pkt_len)
			snprintf(name, sizeof(name), "%s %s %uB id=0x%04x",
				 dir_tag, flow_tag, (unsigned int)pkt->pkt_len,
				 (unsigned int)pkt->l3.ipv4.id);
		else if (pkt->pkt_len)
			snprintf(name, sizeof(name), "%s %s %uB",
				 dir_tag, flow_tag, (unsigned int)pkt->pkt_len);
		else
			snprintf(name, sizeof(name), "%s %s", dir_tag, flow_tag);
	} else if (packet_is_icmp(pkt)) {
		const char *dir_tag = detail->direction == PACKET_DIRECTION_TX ? "TX" :
				      detail->direction == PACKET_DIRECTION_RX ? "RX" : "PKT";
		if (packet_is_icmp_echo(pkt))
			snprintf(name, sizeof(name), "%s %s t=%u id=%u seq=%u",
				 dir_tag, flow_tag, pkt->l4.icmp.type,
				 ntohs(pkt->l4.icmp.id), ntohs(pkt->l4.icmp.seq));
		else
			snprintf(name, sizeof(name), "%s %s t=%u c=%u",
				 dir_tag, flow_tag, pkt->l4.icmp.type, pkt->l4.icmp.code);
	} else {
		snprintf(name, sizeof(name), "%s · %s", flow_tag, stage);
	}

	native_event_start(&track_event, 3, thread->uuid, name,
			   dropped ? "anettrace.packet.drop" :
			   "anettrace.packet");
	if (detailed)
		native_event_flow(&track_event, id, terminal);
	native_event_correlation(&track_event, flow_id);
	annotation_offset = track_event.size;

	/* Compact, tcpdump-matchable fields (zero/empty values omitted). */
	native_annotation_id(&track_event, "pkt", id);
	if (flow_tag[0])
		native_annotation_string(&track_event, "flow", flow_tag);
	if (socket_id)
		native_annotation_id(&track_event, "sock", socket_id);
	if (call_id)
		native_annotation_id(&track_event, "call", call_id);
	native_annotation_string(&track_event, "dir",
				 direction_name(detail->direction));
	if (detail->ifname[0])
		native_annotation_string(&track_event, "dev", detail->ifname);
	if (src[0])
		native_annotation_string(&track_event, "src", src);
	if (dst[0])
		native_annotation_string(&track_event, "dst", dst);
	if (pkt->pkt_len)
		native_annotation_uint(&track_event, "len", pkt->pkt_len);
	if (rx_copy && detail->io_bytes)
		native_annotation_uint(&track_event, "copy", detail->io_bytes);
	if (pkt->proto_l3 == ETH_P_IP && pkt->ip_id_valid) {
		snprintf(id_hex, sizeof(id_hex), "0x%04x",
			 (unsigned int)pkt->l3.ipv4.id);
		native_annotation_string(&track_event, "ip_id", id_hex);
	}
	if (pkt->proto_l4 == IPPROTO_TCP) {
		native_annotation_uint(&track_event, "seq", pkt->l4.tcp.seq);
		native_annotation_uint(&track_event, "ack", pkt->l4.tcp.ack);
		native_annotation_string(&track_event, "flags", flags_str);
	} else if (pkt->proto_l4 == IPPROTO_UDP &&
		   pkt->l4.udp.dns_transaction_id_valid) {
		snprintf(id_hex, sizeof(id_hex), "0x%04x",
			 (unsigned int)pkt->l4.udp.dns_transaction_id);
		native_annotation_string(&track_event, "dns_id", id_hex);
	} else if (packet_is_icmp(pkt)) {
		if (packet_is_icmp_echo(pkt))
			snprintf(icmp_str, sizeof(icmp_str), "type=%u code=%u id=%u seq=%u",
				 pkt->l4.icmp.type, pkt->l4.icmp.code,
				 ntohs(pkt->l4.icmp.id), ntohs(pkt->l4.icmp.seq));
		else
			snprintf(icmp_str, sizeof(icmp_str), "type=%u code=%u",
				 pkt->l4.icmp.type, pkt->l4.icmp.code);
		native_annotation_string(&track_event, "icmp", icmp_str);
	}
	if (dropped && !strcmp(trace->name, "kfree_skb") &&
	    size >= sizeof(detail_drop_event_t)) {
		char reason_full[80];
		snprintf(reason_full, sizeof(reason_full), "%s(%u)",
			 drop_str[0] ? drop_str : "unknown", drop->reason);
		native_annotation_string(&track_event, "drop_reason", reason_full);
		if (detailed)
			native_annotation_id(&track_event, "drop_location_id",
				object_id("drop_location", drop->location));
	}
	if (detailed) {
		native_annotation_string(&track_event, "stage", stage);
		native_annotation_id(&track_event, "skb_id", object_id("skb", event->key));
		if (flow_id)
			native_annotation_id(&track_event, "flow_id", flow_id);
		if (io_id)
			native_annotation_id(&track_event, "io_id", io_id);
		native_annotation_uint(&track_event, "cpu", cpu);
		native_annotation_uint(&track_event, "uid", event->uid);
		if (detail->owner_valid) {
			native_annotation_uint(&track_event, "owner_tid", detail->owner_tid);
			native_annotation_uint(&track_event, "owner_tgid", detail->owner_tgid);
			native_annotation_uint(&track_event, "owner_uid", detail->owner_uid);
		}
		if (detail->netns)
			native_annotation_uint(&track_event, "netns", detail->netns);
		if (pkt->mark)
			native_annotation_uint(&track_event, "mark", pkt->mark);
		if ((!strcmp(trace->name, "qdisc_enqueue") ||
		     !strcmp(trace->name, "qdisc_dequeue")) &&
		    size >= sizeof(detail_qdisc_event_t)) {
			const detail_qdisc_event_t *qdisc = (const void *)detail;
			native_annotation_uint(&track_event, "qdisc_qlen", qdisc->qlen);
			native_annotation_uint(&track_event, "netdev_queue_state", qdisc->state);
			native_annotation_uint(&track_event, "qdisc_flags", qdisc->flags);
			if (qdisc->last_update_valid)
				native_annotation_uint(&track_event, "qdisc_last_update_jiffies",
						       qdisc->last_update);
		}
	}
	annotation_size = track_event.size - annotation_offset;
	if (trace_ctx.args.socket_overview) {
		native_packet_overview_queue(detail, flow_id, thread->uuid, name,
			&track_event, annotation_offset, annotation_size);
	} else {
		native_event_write(pkt->ts, &track_event);
	}
	proto_free(&track_event);
}

static void native_export_meta(u64 timestamp_ns, const char *name, int cpu,
			       u64 first, const char *first_name, u64 second,
			       const char *second_name, u64 third,
			       const char *third_name)
{
	struct native_track *global = native_global_track();
	struct proto_buffer event = {};

	if (!global)
		return;
	native_event_start(&event, 3, global->uuid, name, "anettrace.metadata");
	if (cpu >= 0)
		native_annotation_uint(&event, "cpu", cpu);
	if (first_name)
		native_annotation_uint(&event, first_name, first);
	if (second_name)
		native_annotation_uint(&event, second_name, second);
	if (third_name)
		native_annotation_uint(&event, third_name, third);
	native_event_write(timestamp_ns, &event);
	proto_free(&event);
}

static void export_probe_status(u64 timestamp_ns)
{
	trace_t *trace;

	trace_for_each(trace) {
		if (!trace_is_enable(trace) ||
		    !(trace->status & TRACE_SYMBOL_AMBIGUOUS))
			continue;
		if (export_file) {
			char probe[sizeof(trace->name) * 2 + 1];

			json_escape(trace->name, probe, sizeof(probe));
			fprintf(export_file,
				"{\"schema\":\"%s\",\"type\":\"probe_status\",\"ts_ns\":%llu,"
				"\"probe\":\"%s\",\"status\":\"unavailable\","
				"\"reason\":\"ambiguous_symbol\",\"coverage\":\"degraded\"}\n",
				PERFETTO_SCHEMA, timestamp_ns, probe);
		}
		if (native_file) {
			struct native_track *global = native_global_track();
			struct proto_buffer metadata = {};

			if (!global)
				continue;
			native_event_start(&metadata, 3, global->uuid,
					   "probe_status", "anettrace.metadata");
			native_annotation_string(&metadata, "probe", trace->name);
			native_annotation_string(&metadata, "status", "unavailable");
			native_annotation_string(&metadata, "reason", "ambiguous_symbol");
			native_annotation_string(&metadata, "coverage", "degraded");
			native_event_write(timestamp_ns, &metadata);
			proto_free(&metadata);
		}
	}
}

static void native_clock_snapshot(u64 monotonic_ns, u64 boottime_ns,
				  u64 realtime_ns)
{
	struct proto_buffer packet = {}, snapshot = {}, clock = {};
	const u32 ids[] = { 1, 3, 6 };
	const u64 timestamps[] = { realtime_ns, monotonic_ns, boottime_ns };
	size_t i;

	if (!native_file)
		return;
	for (i = 0; i < ARRAY_SIZE(ids); i++) {
		proto_uint(&clock, 1, ids[i]);
		proto_uint(&clock, 2, timestamps[i]);
		proto_message(&snapshot, 1, &clock);
		proto_free(&clock);
	}
	proto_uint(&snapshot, 2, 6); /* BUILTIN_CLOCK_BOOTTIME */
	proto_message(&packet, 6, &snapshot);
	native_write_packet(&packet);
	proto_free(&snapshot);
	proto_free(&packet);
}

static void write_clock_snapshot(void)
{
	struct timespec monotonic, boottime, realtime;
	u64 monotonic_ns;

	if (clock_gettime(CLOCK_MONOTONIC, &monotonic) ||
	    clock_gettime(CLOCK_BOOTTIME, &boottime) ||
	    clock_gettime(CLOCK_REALTIME, &realtime)) {
		pr_warn("failed to capture Perfetto clock snapshot: %s\n",
			strerror(errno));
		return;
	}
	monotonic_ns = timespec_to_ns(&monotonic);
	tcpdump_clock(monotonic_ns, timespec_to_ns(&realtime));
	if (export_file) {
		const char *mode = trace_ctx.args.trace_detail ? "detail" :
				   (trace_ctx.args.trace_tags ? "tags" : "compact");
		fprintf(export_file,
			"{\"schema\":\"%s\",\"type\":\"clock_snapshot\","
			"\"monotonic_ns\":%llu,\"boottime_ns\":%llu,"
			"\"realtime_ns\":%llu,\"trace_mode\":\"%s\"%s%s}\n",
			PERFETTO_SCHEMA, monotonic_ns,
			timespec_to_ns(&boottime), timespec_to_ns(&realtime),
			mode,
			trace_ctx.args.trace_tags ? ",\"trace_tags\":true" : "",
			trace_ctx.args.socket_overview ? ",\"socket_overview\":true" : "");
	}
	native_clock_snapshot(monotonic_ns, timespec_to_ns(&boottime),
			      timespec_to_ns(&realtime));
	last_clock_snapshot_ns = monotonic_ns;
}

/* A standalone JSONL capture has no system Perfetto producer. Keep the
 * sysfs samples separate from packet events, including on quiet links. */
static void sample_cpu_frequency(u64 now)
{
	char path[128];
	unsigned int *khz;
	bool any = false;
	long cpu;

	if (!export_file || !cpu_freq_count || !now ||
	    (last_cpu_freq_ns && now < last_cpu_freq_ns + CPU_FREQ_INTERVAL_NS))
		return;
	last_cpu_freq_ns = now;
	khz = calloc(cpu_freq_count, sizeof(*khz));
	if (!khz) {
		native_failed = true;
		return;
	}
	for (cpu = 0; cpu < cpu_freq_count; cpu++) {
		FILE *file;

		snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%ld/cpufreq/scaling_cur_freq", cpu);
		file = fopen(path, "re");
		if (file && fscanf(file, "%u", &khz[cpu]) == 1 && khz[cpu]) {
			any = true;
		} else {
			/* Same convention as Perfetto's SysStats. Never shift CPU IDs
			 * or throw away the samples of the other cores. */
			khz[cpu] = 0;
			if (!cpu_freq_warned)
				pr_warn("CPU frequency unavailable at %s, zero denotes an unavailable sample\n", path);
			cpu_freq_warned = true;
		}
		if (file)
			fclose(file);
	}
	if (any) {
		fprintf(export_file, "{\"schema\":\"%s\",\"type\":\"cpu_frequency\","
			"\"ts_ns\":%llu,\"cpufreq_khz\":[", PERFETTO_SCHEMA, now);
		for (cpu = 0; cpu < cpu_freq_count; cpu++)
			fprintf(export_file, "%s%u", cpu ? "," : "", khz[cpu]);
		fputs("]}\n", export_file);
	}
	free(khz);
}

static void write_clock_snapshot_if_due(void)
{
	struct timespec monotonic;
	u64 now;

	if (clock_gettime(CLOCK_MONOTONIC, &monotonic))
		return;
	now = timespec_to_ns(&monotonic);
	if (!last_clock_snapshot_ns ||
	    now - last_clock_snapshot_ns >= CLOCK_SNAPSHOT_INTERVAL_NS)
		write_clock_snapshot();
}

static void export_state_start(void)
{
	struct timespec now;

	if (export_file || native_file)
		return;
	rx_context_finish(&rx_context);
	memset(&rx_context, 0, sizeof(rx_context));
	exported_events = 0;
	lost_events = 0;
	queue_lost_events = 0;
	capture_end_ns = 0;
	last_clock_snapshot_ns = 0;
	last_cpu_freq_ns = 0;
	cpu_freq_count = 0;
	cpu_freq_warned = false;
	native_sequence_started = false;
	native_failed = false;
	native_packet_overview_reset();
	free(native_tracks);
	native_tracks = NULL;
	native_track_count = 0;
	native_track_capacity = 0;
	free(pending_ios);
	pending_ios = NULL;
	pending_io_count = 0;
	pending_io_capacity = 0;
	memset(pending_syscalls, 0, sizeof(pending_syscalls));
	pending_syscall_count = 0;
	free(flows);
	flows = NULL;
	flow_count = 0;
	flow_capacity = 0;
	flow_serial = 0;
	tcp_flow_count = 0;
	udp_flow_count = 0;
	dns_flow_count = 0;
	native_packet_queue_free(&native_persistent_packets);
	native_packet_queue_free(&native_ring_packets);
	native_ring_window_ns = 0;
	native_ring_latest_ns = 0;
	native_ring_capacity_truncated = false;
	if (getrandom(&export_salt, sizeof(export_salt), 0) !=
	    sizeof(export_salt)) {
		clock_gettime(CLOCK_MONOTONIC, &now);
		export_salt = timespec_to_ns(&now) ^ (u64)getpid();
	}
}

int perfetto_export_open(const char *path)
{
	int fd;

	if (!path)
		return 0;
	export_state_start();
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (fd < 0) {
		pr_err("failed to open Perfetto event file %s: %s\n", path,
		       strerror(errno));
		return -errno;
	}
	export_file = fdopen(fd, "w");
	if (!export_file) {
		int err = errno;

		close(fd);
		pr_err("failed to initialize Perfetto event file %s: %s\n",
		       path, strerror(err));
		return -err;
	}
	setvbuf(export_file, NULL, _IOLBF, 0);
	write_clock_snapshot();
	if (!getenv("ANETTRACE_SYSTEM_CPU_FREQ")) {
		cpu_freq_count = sysconf(_SC_NPROCESSORS_CONF);
		if (cpu_freq_count <= 0) {
			pr_warn("CPU frequency sampling unavailable for %ld CPUs\n", cpu_freq_count);
			cpu_freq_count = 0;
		}
		sample_cpu_frequency(last_clock_snapshot_ns);
	}
	return 0;
}

static int perfetto_export_native_open_internal(const char *path,
						 u32 window_s)
{
	int fd;

	if (!path)
		return -EINVAL;
	export_state_start();
	native_ring_window_ns = (u64)window_s * 1000000000ULL;
	fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	if (fd < 0) {
		pr_err("failed to open native Perfetto file %s: %s\n", path,
		       strerror(errno));
		return -errno;
	}
	native_file = fdopen(fd, "wb");
	if (!native_file) {
		int err = errno;

		close(fd);
		pr_err("failed to initialize native Perfetto file %s: %s\n",
		       path, strerror(err));
		return -err;
	}
	setvbuf(native_file, native_file_buffer, _IOFBF, sizeof(native_file_buffer));
	if (window_s) {
		int err = perfetto_window_open(&native_ring_packets.spill, path,
					       native_ring_window_ns);

		if (err) {
			pr_err("failed to prepare network ring window: %s\n", strerror(-err));
			fclose(native_file);
			native_file = NULL;
			return err;
		}
	}
	native_emit_interned_data();
	write_clock_snapshot();
	return 0;
}

int perfetto_export_native_open(const char *path)
{
	return perfetto_export_native_open_internal(path, 0);
}

int perfetto_export_native_open_ring(const char *path, u32 window_s)
{
	if (!window_s)
		return -EINVAL;
	return perfetto_export_native_open_internal(path, window_s);
}

bool perfetto_export_enabled(void)
{
	return export_file != NULL || native_file != NULL;
}

static void export_socket_create(const detail_event_t *detail, u64 start_ts,
				 int cpu)
{
	const event_t *base = (const void *)detail;
	char task[64];

	json_escape(detail->task, task, sizeof(task));
	fprintf(export_file,
		"{\"schema\":\"%s\",\"type\":\"socket_create\","
		"\"start_ts_ns\":%llu,\"ts_ns\":%llu,"
		"\"socket_id\":\"%016llx\",\"cpu\":%d,"
		"\"tid\":%u,\"tgid\":%u,\"uid\":%u,"
		"\"task\":\"%s\"}\n",
		PERFETTO_SCHEMA, start_ts, base->ske.ts,
		socket_instance_id(base->key, base->key_generation), cpu,
		base->tid, base->tgid,
		base->uid, task);
}

static void export_socket_state(const detail_event_t *detail, int oldstate,
				int newstate, int cpu)
{
	const event_t *base = (const void *)detail;
	u64 flow_id = detail_flow_id(detail, true);
	char tag[16];
	char source[INET6_ADDRSTRLEN], dest[INET6_ADDRSTRLEN], task[64];

	socket_addresses(&base->ske, source, sizeof(source), dest, sizeof(dest));
	json_escape(detail->task, task, sizeof(task));
	format_known_flow_label(flow_id, tag, sizeof(tag));
	fprintf(export_file,
		"{\"schema\":\"%s\",\"type\":\"socket_state\","
		"\"ts_ns\":%llu,\"socket_id\":\"%016llx\","
		"\"flow_id\":\"%016llx\",\"flow_tag\":\"%s\",\"cpu\":%d,"
		"\"tid\":%u,\"tgid\":%u,\"uid\":%u,"
		"\"task\":\"%s\",\"old_state\":%d,"
		"\"old_state_name\":\"%s\",\"new_state\":%d,"
		"\"new_state_name\":\"%s\",\"terminal\":%s,"
		"\"proto_l4\":%u,\"saddr\":\"%s\",\"sport\":%u,"
		"\"daddr\":\"%s\",\"dport\":%u",
		PERFETTO_SCHEMA, base->ske.ts,
		socket_instance_id(base->key, base->key_generation),
		flow_id, tag, cpu, base->tid, base->tgid,
		base->uid, task, oldstate, tcp_state_name(oldstate), newstate,
		tcp_state_name(newstate),
		newstate == TCP_CLOSE ? "true" : "false",
		base->ske.proto_l4, source, ntohs(base->ske.l4.min.sport),
		dest, ntohs(base->ske.l4.min.dport));
	export_socket_snapshot(&base->ske);
	fprintf(export_file, "}\n");
}

static void export_socket_event(const detail_event_t *detail, trace_t *trace,
				int cpu, u32 size)
{
	const event_t *event = (const void *)detail;
	u64 flow_id = detail_flow_id(detail, true);
	char tag[16];
	const detail_reset_event_t *reset = (const void *)detail;
	const detail_rtt_event_t *rtt = (const void *)detail;
	u64 owner_socket_id = detail->owner_socket_key ?
		socket_instance_id(detail->owner_socket_key,
				   detail->owner_socket_generation) : 0;
	char source[INET6_ADDRSTRLEN], dest[INET6_ADDRSTRLEN];
	char task[64], ifname[64];
	const char *stage = trace_event_name(trace, event);
	bool terminal = socket_trace_terminal(trace);

	socket_addresses(&event->ske, source, sizeof(source), dest, sizeof(dest));
	json_escape(detail->task, task, sizeof(task));
	json_escape(detail->ifname, ifname, sizeof(ifname));
	format_known_flow_label(flow_id, tag, sizeof(tag));
	fprintf(export_file,
		"{\"schema\":\"%s\",\"type\":\"socket_event\","
		"\"ts_ns\":%llu,\"socket_id\":\"%016llx\","
		"\"flow_id\":\"%016llx\",\"flow_tag\":\"%s\",\"stage\":\"%s\","
		"\"terminal\":%s,\"cpu\":%d,\"tid\":%u,"
		"\"tgid\":%u,\"uid\":%u,\"task\":\"%s\","
		"\"direction\":\"%s\",\"owner_valid\":%s,"
		"\"owner_tid\":%u,\"owner_tgid\":%u,\"owner_uid\":%u,"
		"\"owner_socket_id\":\"%016llx\","
		"\"ifname\":\"%s\",\"proto_l4\":%u,"
		"\"saddr\":\"%s\",\"sport\":%u,"
		"\"daddr\":\"%s\",\"dport\":%u",
		PERFETTO_SCHEMA, event->ske.ts,
		socket_instance_id(event->key, event->key_generation),
		flow_id, tag, stage,
		terminal ? "true" : "false", cpu, event->tid, event->tgid,
		event->uid, task, direction_name(detail->direction),
		detail->owner_valid ? "true" : "false", detail->owner_tid,
		detail->owner_tgid, detail->owner_uid, owner_socket_id,
		ifname, event->ske.proto_l4, source,
		ntohs(event->ske.l4.min.sport), dest,
		ntohs(event->ske.l4.min.dport));
	export_socket_snapshot(&event->ske);
	if ((!strcmp(trace->name, "tcp_v4_send_reset") ||
	    !strcmp(trace->name, "tcp_v6_send_reset") ||
	    !strcmp(trace->name, "tcp_send_active_reset")) &&
	    size >= sizeof(detail_reset_event_t))
		fprintf(export_file,
			",\"reset_reason\":%u", reset->reason);
	else if (!strcmp(trace->name, "tcp_ack_update_rtt") &&
		 size >= sizeof(detail_rtt_event_t))
		fprintf(export_file,
			",\"first_rtt_us\":%u,\"last_rtt_us\":%u",
			rtt->first_rtt, rtt->last_rtt);
	fprintf(export_file, "}\n");
}

static void export_packet_event(const detail_event_t *detail, trace_t *trace,
				int cpu, u32 size)
{
	const event_t *event = (const void *)detail;
	const detail_drop_event_t *drop = (const void *)detail;
	const packet_t *pkt = &event->pkt;
	u64 flow_id = detail_flow_id(detail, false);
	u64 owner_socket_id = detail->owner_socket_key ?
		socket_instance_id(detail->owner_socket_key,
				   detail->owner_socket_generation) : 0;
	char source[INET6_ADDRSTRLEN], dest[INET6_ADDRSTRLEN];
	char task[64], ifname[64], flow_tag[16];
	u64 io_id, call_id, socket_id;
	const char *stage = trace_event_name(trace, event);
	bool dropped = TRACE_HAS_ANALYZER(trace, drop);
	bool terminal = packet_trace_terminal(trace);
	bool flow_anchor = flow_packet_anchor(trace, pkt->proto_l4,
					      detail->direction);

	packet_addresses(pkt, source, sizeof(source), dest, sizeof(dest));
	json_escape(detail->task, task, sizeof(task));
	json_escape(detail->ifname, ifname, sizeof(ifname));
	format_packet_flow_label(flow_id, pkt, flow_tag, sizeof(flow_tag));
	packet_submission_ids(detail, &io_id, &call_id, &socket_id);
	fprintf(export_file,
		"{\"schema\":\"%s\",\"type\":\"packet_event\","
		"\"ts_ns\":%llu,\"packet_id\":\"%016llx\","
		"\"skb_id\":\"%016llx\","
		"\"flow_id\":\"%016llx\",\"flow_tag\":\"%s\","
		"\"socket_id\":\"%016llx\",\"io_id\":\"%016llx\",\"call_id\":\"%016llx\","
		"\"stage\":\"%s\","
		"\"terminal\":%s,\"dropped\":%s,\"flow_anchor\":%s,"
		"\"cpu\":%d,"
		"\"tid\":%u,\"tgid\":%u,\"uid\":%u,"
		"\"task\":\"%s\",\"ifname\":\"%s\","
		"\"direction\":\"%s\",\"owner_valid\":%s,"
		"\"owner_tid\":%u,\"owner_tgid\":%u,\"owner_uid\":%u,"
		"\"owner_socket_id\":\"%016llx\","
		"\"ifindex\":%u,\"netns\":%u,\"proto_l3\":%u,"
		"\"proto_l4\":%u,\"saddr\":\"%s\","
		"\"daddr\":\"%s\",\"mark\":%u",
		PERFETTO_SCHEMA, pkt->ts, packet_id(pkt, event->key, event->key_generation),
		object_id("skb", event->key), flow_id, flow_tag, socket_id, io_id, call_id, stage,
		terminal ? "true" : "false",
		dropped ? "true" : "false", flow_anchor ? "true" : "false",
		cpu, event->tid, event->tgid,
		event->uid, task, ifname, direction_name(detail->direction),
		detail->owner_valid ? "true" : "false", detail->owner_tid,
		detail->owner_tgid, detail->owner_uid, owner_socket_id,
		detail->ifindex, detail->netns,
		pkt->proto_l3, pkt->proto_l4, source, dest, pkt->mark);
	if (detail->owner_evidence)
		fprintf(export_file, ",\"owner_evidence\":\"%s\"",
			detail->owner_evidence == 1 ? "direct_socket" : "same_skb_instance");
	if (packet_is_icmp(pkt)) {
		fprintf(export_file, ",\"icmp_type\":%u,\"icmp_code\":%u",
			pkt->l4.icmp.type, pkt->l4.icmp.code);
		if (packet_is_icmp_echo(pkt))
			fprintf(export_file, ",\"icmp_id\":%u,\"icmp_seq\":%u",
				ntohs(pkt->l4.icmp.id), ntohs(pkt->l4.icmp.seq));
	} else {
		fprintf(export_file, ",\"sport\":%u,\"dport\":%u",
			ntohs(pkt->l4.min.sport), ntohs(pkt->l4.min.dport));
	}
	if (detail->io_role == 4)
		fprintf(export_file, ",\"io_evidence\":\"stored_submission_context\"");
	if (detail->io_multiple)
		fprintf(export_file, ",\"submission_association\":\"multiple_calls\"");
	if (pkt->pkt_len)
		fprintf(export_file, ",\"pkt_len\":%u", (unsigned int)pkt->pkt_len);
	if (trace_is_rx_copy(trace) && detail->io_bytes)
		fprintf(export_file, ",\"copy_bytes\":%u", detail->io_bytes);
	if (pkt->proto_l3 == ETH_P_IP && pkt->ip_id_valid)
		fprintf(export_file,
			",\"ip_id\":%u,\"ip_id_hex\":\"0x%04x\"",
			pkt->l3.ipv4.id, (unsigned int)pkt->l3.ipv4.id);
	if (pkt->proto_l4 == IPPROTO_TCP) {
		char flags_str[16];
		format_tcp_flags(pkt->l4.tcp.flags, flags_str, sizeof(flags_str));
		fprintf(export_file,
			",\"tcp_seq\":%u,\"tcp_ack\":%u,\"tcp_flags\":%u,\"tcp_flags_str\":\"%s\"",
			pkt->l4.tcp.seq, pkt->l4.tcp.ack, pkt->l4.tcp.flags, flags_str);
	} else if (pkt->proto_l4 == IPPROTO_UDP &&
		 pkt->l4.udp.dns_transaction_id_valid)
		fprintf(export_file,
			",\"dns_transaction_id\":%u,"
			"\"dns_transaction_id_hex\":\"0x%04x\"",
			pkt->l4.udp.dns_transaction_id,
			(unsigned int)pkt->l4.udp.dns_transaction_id);
	if (dropped && !strcmp(trace->name, "kfree_skb") &&
	    size >= sizeof(detail_drop_event_t)) {
		char drop_str[64];
		format_drop_reason(drop->reason, drop_str, sizeof(drop_str));
		fprintf(export_file,
			",\"drop_reason\":%u,\"drop_reason_name\":\"%s\",\"drop_location_id\":\"%016llx\"",
			drop->reason, drop_str, object_id("drop_location", drop->location));
	}
	if ((!strcmp(trace->name, "qdisc_enqueue") ||
	     !strcmp(trace->name, "qdisc_dequeue")) &&
	    size >= sizeof(detail_qdisc_event_t)) {
		const detail_qdisc_event_t *qdisc = (const void *)detail;
		fprintf(export_file,
			",\"qdisc_qlen\":%u,\"netdev_queue_state\":%u,\"qdisc_flags\":%u",
			qdisc->qlen, qdisc->state, qdisc->flags);
		if (qdisc->last_update_valid)
			fprintf(export_file, ",\"qdisc_last_update_jiffies\":%llu",
				qdisc->last_update);
	}
	fprintf(export_file, "}\n");
}

static void connect_remote_address(const connect_event_t *event, char *address,
				   size_t size)
{
	const void *source = event->remote_addr;

	address[0] = '\0';
	if (event->family == AF_INET)
		inet_ntop(AF_INET, source, address, size);
#ifndef NT_DISABLE_IPV6
	else if (event->family == AF_INET6)
		inet_ntop(AF_INET6, source, address, size);
#endif
}

static const char *connect_event_name(u16 kind)
{
	switch (kind) {
	case CONNECT_EVENT_START:
		return "TCP connect attempt";
	case CONNECT_EVENT_SOCKET:
		return "connect socket associated";
	case CONNECT_EVENT_RESULT:
		return "connect syscall returned";
	case CONNECT_EVENT_SO_ERROR:
		return "connect SO_ERROR";
	case CONNECT_EVENT_CANCEL:
		return "connect cancelled";
	default:
		return "connect event";
	}
}

static void export_connect_event(const connect_event_t *event, int cpu)
{
	u64 attempt_id = object_id("connect", event->attempt_key);
	u64 socket_id = event->socket_key ?
		socket_instance_id(event->socket_key, event->socket_generation) : 0;
	char remote[INET6_ADDRSTRLEN], local[INET6_ADDRSTRLEN], peer[INET6_ADDRSTRLEN];
	char task[64];

	connect_remote_address(event, remote, sizeof(remote));
	json_escape(event->task, task, sizeof(task));
	local[0] = '\0';
	peer[0] = '\0';
	if (event->kind == CONNECT_EVENT_SOCKET)
		socket_addresses(&event->ske, local, sizeof(local), peer,
				 sizeof(peer));
	switch (event->kind) {
	case CONNECT_EVENT_START:
		fprintf(export_file,
			"{\"schema\":\"%s\",\"type\":\"connect_attempt_start\","
			"\"ts_ns\":%llu,\"attempt_id\":\"%016llx\","
			"\"uid\":%u,\"tid\":%u,\"tgid\":%u,\"fd\":%d,"
			"\"task\":\"%s\",\"remote_addr\":\"%s\","
			"\"remote_port\":%u,\"cpu\":%d}\n",
			PERFETTO_SCHEMA, event->ts, attempt_id, event->uid,
			event->tid, event->tgid, event->fd, task, remote,
			event->remote_port, cpu);
		break;
	case CONNECT_EVENT_SOCKET:
		fprintf(export_file,
			"{\"schema\":\"%s\",\"type\":\"connect_socket\","
			"\"ts_ns\":%llu,\"attempt_id\":\"%016llx\","
			"\"socket_instance_id\":\"%016llx\","
			"\"uid\":%u,\"tid\":%u,\"tgid\":%u,\"fd\":%d,"
			"\"task\":\"%s\",\"local_addr\":\"%s\","
			"\"local_port\":%u,\"remote_addr\":\"%s\","
			"\"remote_port\":%u,\"cpu\":%d}\n",
			PERFETTO_SCHEMA, event->ts, attempt_id, socket_id,
			event->uid, event->tid, event->tgid, event->fd, task,
			local, ntohs(event->ske.l4.min.sport),
			remote[0] ? remote : peer, event->remote_port, cpu);
		break;
	case CONNECT_EVENT_RESULT: {
		u64 error = event->result < 0 ? (u64)-event->result : 0;

		fprintf(export_file,
			"{\"schema\":\"%s\",\"type\":\"connect_attempt_end\","
			"\"ts_ns\":%llu,\"attempt_id\":\"%016llx\","
			"\"result\":%lld,\"error\":%llu,"
			"\"async_pending\":%s,\"cpu\":%d}\n",
			PERFETTO_SCHEMA, event->ts, attempt_id, event->result,
			error,
			(event->flags & CONNECT_EVENT_ASYNC_PENDING) ?
				"true" : "false",
			cpu);
		break;
	}
	case CONNECT_EVENT_SO_ERROR:
		fprintf(export_file,
			"{\"schema\":\"%s\",\"type\":\"connect_so_error\","
			"\"ts_ns\":%llu,\"attempt_id\":\"%016llx\","
			"\"error\":%lld,\"cpu\":%d}\n",
			PERFETTO_SCHEMA, event->ts, attempt_id, event->result, cpu);
		break;
	case CONNECT_EVENT_CANCEL:
		fprintf(export_file,
			"{\"schema\":\"%s\",\"type\":\"connect_cancel\","
			"\"ts_ns\":%llu,\"attempt_id\":\"%016llx\","
			"\"socket_instance_id\":\"%016llx\","
			"\"exact\":true,\"reason\":\"socket_close\","
			"\"cpu\":%d}\n",
			PERFETTO_SCHEMA, event->ts, attempt_id, socket_id, cpu);
		break;
	default:
		break;
	}
}

static void native_export_connect_event(const connect_event_t *connect, int cpu)
{
	u64 attempt_id = object_id("connect", connect->attempt_key);
	u64 socket_id = connect->socket_key ?
		socket_instance_id(connect->socket_key,
				   connect->socket_generation) : 0;
	struct native_track *track;
	struct proto_buffer event = {};
	char remote[INET6_ADDRSTRLEN], local[INET6_ADDRSTRLEN];
	char peer[INET6_ADDRSTRLEN];
	bool terminal = false;

	track = native_connect_track(attempt_id, connect->tgid, connect->tid,
				     connect->task);
	if (!track)
		return;
	native_event_start(&event, connect->kind == CONNECT_EVENT_START ? 1 : 3,
			   track->uuid,
			   connect_event_name(connect->kind), "anettrace.connect");
	native_event_flow(&event, attempt_id, false);
	native_event_correlation(&event, attempt_id);
	native_annotation_id(&event, "attempt_id", attempt_id);
	if (socket_id)
		native_annotation_id(&event, "socket_instance_id", socket_id);
	native_annotation_uint(&event, "uid", connect->uid);
	native_annotation_uint(&event, "tid", connect->tid);
	native_annotation_uint(&event, "tgid", connect->tgid);
	native_annotation_uint(&event, "fd", connect->fd);
	native_annotation_uint(&event, "cpu", cpu);
	connect_remote_address(connect, remote, sizeof(remote));
	if (connect->kind == CONNECT_EVENT_START) {
		track->active = true;
		native_annotation_string(&event, "remote_addr", remote);
		native_annotation_uint(&event, "remote_port", connect->remote_port);
	} else if (connect->kind == CONNECT_EVENT_SOCKET) {
		local[0] = '\0';
		peer[0] = '\0';
		socket_addresses(&connect->ske, local, sizeof(local), peer,
				 sizeof(peer));
		native_annotation_string(&event, "local_addr", local);
		native_annotation_uint(&event, "local_port",
				       ntohs(connect->ske.l4.min.sport));
		native_annotation_string(&event, "remote_addr",
					 remote[0] ? remote : peer);
		native_annotation_uint(&event, "remote_port", connect->remote_port);
	} else if (connect->kind == CONNECT_EVENT_RESULT) {
		native_annotation_int(&event, "result", connect->result);
		native_annotation_uint(&event, "error",
				       connect->result < 0 ? -connect->result : 0);
		native_annotation_bool(&event, "async_pending",
			connect->flags & CONNECT_EVENT_ASYNC_PENDING);
		terminal = !(connect->flags & CONNECT_EVENT_ASYNC_PENDING);
	} else if (connect->kind == CONNECT_EVENT_SO_ERROR) {
		native_annotation_uint(&event, "error", connect->result);
		terminal = connect->result != EINPROGRESS &&
			   connect->result != EALREADY;
	} else if (connect->kind == CONNECT_EVENT_CANCEL) {
		native_annotation_bool(&event, "exact", true);
		native_annotation_string(&event, "reason", "socket_close");
		terminal = true;
	}
	native_event_write(connect->ts, &event);
	proto_free(&event);
	if (terminal && track->active) {
		native_slice(connect->ts, track->uuid, 2, NULL,
			     "anettrace.connect", attempt_id, true);
		track->active = false;
	}
}

static void export_rx_handoff(const rx_handoff_event_t *ready, int cpu)
{
	u64 socket_id = socket_instance_id(ready->socket_key, ready->socket_generation);
	u64 handoff_id = native_uuid("rx-ready", ((u64)ready->tgid << 32) | ready->tid,
				    ready->ts);
	struct flow_state *flow = flow_find_by_socket(socket_id, 0);
	u64 flow_id = flow ? flow->id : 0;
	struct proto_buffer event = {};
	struct native_track *thread;
	char tag[16], task[64], name[96];
	char source[INET6_ADDRSTRLEN], dest[INET6_ADDRSTRLEN];

	if (ready->kind != RX_HANDOFF_READY || !ready->socket_key)
		return;
	format_known_flow_label(flow_id, tag, sizeof(tag));
	json_escape(ready->task, task, sizeof(task));
	socket_addresses(&ready->ske, source, sizeof(source), dest, sizeof(dest));
	if (export_file)
		fprintf(export_file,
			"{\"schema\":\"%s\",\"type\":\"rx_handoff\",\"kind\":\"data_ready\","
			"\"ts_ns\":%llu,\"handoff_id\":\"%016llx\",\"socket_id\":\"%016llx\","
			"\"flow_id\":\"%016llx\",\"flow_tag\":\"%s\",\"packet_id\":\"0000000000000000\","
			"\"stage\":\"sock_def_readable\",\"evidence\":\"socket_readable_callback\","
			"\"packet_association\":\"unassociated\",\"tid\":%u,\"tgid\":%u,\"uid\":%u,"
			"\"task\":\"%s\",\"cpu\":%d,\"netns\":%u,\"proto_l4\":%u,"
			"\"saddr\":\"%s\",\"sport\":%u,\"daddr\":\"%s\",\"dport\":%u,\"owner_valid\":%s,"
			"\"owner_tid\":%u,\"owner_tgid\":%u,\"owner_uid\":%u}\n",
			PERFETTO_SCHEMA, ready->ts, handoff_id, socket_id, flow_id, tag,
			ready->tid, ready->tgid, ready->uid, task, cpu, ready->netns,
			ready->ske.proto_l4, source, ntohs(ready->ske.l4.min.sport),
			dest, ntohs(ready->ske.l4.min.dport),
			ready->owner_valid ? "true" : "false",
			ready->owner_tid, ready->owner_tgid, ready->owner_uid);
	if (!native_file || trace_ctx.args.trace_tags)
		return;
	thread = native_thread_net_track(ready->tgid, ready->tid, ready->task);
	if (!thread)
		return;
	char src[96], dst[96];
	format_endpoint(source, ntohs(ready->ske.l4.min.sport), src, sizeof(src));
	format_endpoint(dest, ntohs(ready->ske.l4.min.dport), dst, sizeof(dst));
	snprintf(name, sizeof(name), "RDY %s", tag[0] ? tag : "sock");
	native_event_start(&event, 3, thread->uuid, name, "anettrace.rx.handoff");
	if (socket_id)
		native_annotation_id(&event, "sock", socket_id);
	if (tag[0])
		native_annotation_string(&event, "flow", tag);
	if (src[0])
		native_annotation_string(&event, "src", src);
	if (dst[0])
		native_annotation_string(&event, "dst", dst);
	if (trace_ctx.args.trace_detail) {
		native_annotation_uint(&event, "cpu", cpu);
		if (ready->owner_valid) {
			native_annotation_uint(&event, "owner_tid", ready->owner_tid);
			native_annotation_uint(&event, "owner_tgid", ready->owner_tgid);
			native_annotation_uint(&event, "owner_uid", ready->owner_uid);
		}
	}
	native_event_write(ready->ts, &event);
	proto_free(&event);
}


static const char *network_wakeup_status(u8 status)
{
	switch (status) {
	case 0: return "disabled";
	case 2: return "observed";
	case 3: return "run_without_observed_wake";
	default: return "unknown";
	}
}

static const char *network_waking_context(u8 context)
{
	switch (context) {
	case 1: return "task";
	case 2: return "hardirq";
	case 3: return "softirq";
	case 4: return "nmi";
	default: return "unknown";
	}
}

static void export_syscall_wakeup(const network_syscall_event_t *call)
{
	if (!call->wakeup_status)
		return;
	fprintf(export_file, ",\"wakeup_status\":\"%s\"",
		network_wakeup_status(call->wakeup_status));
	if (call->wakeup_status != 2 && call->wakeup_status != 3)
		return;
	fprintf(export_file, ",\"run_start_ts_ns\":%llu,\"run_cpu\":%u",
		call->run_start_ts, call->run_cpu);
	if (call->wakeup_status != 2)
		return;
	fprintf(export_file,
		",\"waking_ts_ns\":%llu,\"wakeup_ts_ns\":%llu,"
		"\"waking_cpu\":%u,\"waking_context\":\"%s\"",
		call->waking_ts, call->wakeup_ts, call->waking_cpu,
		network_waking_context(call->waking_context));
	if (call->waking_context)
		fprintf(export_file, ",\"waking_preempt_count\":%u",
			call->waking_preempt_count);
	/* IRQ execution has a current task, but that task is not the waker. */
	if (call->waking_context == 1) {
		char task[64];
		json_escape(call->waker_task, task, sizeof(task));
		fprintf(export_file,
			",\"waker_tid\":%u,\"waker_tgid\":%u,\"waker_task\":\"%s\","
			"\"waker_start_time_ns\":%llu",
			call->waker_tid, call->waker_tgid, task, call->waker_start_time);
	}
}

static void native_syscall_wakeup(struct proto_buffer *event,
				  const network_syscall_event_t *call)
{
	if (!call->wakeup_status)
		return;
	native_annotation_string(event, "wakeup_status",
				 network_wakeup_status(call->wakeup_status));
	if (call->wakeup_status != 2 && call->wakeup_status != 3)
		return;
	native_annotation_uint(event, "run_start_ts_ns", call->run_start_ts);
	native_annotation_uint(event, "run_cpu", call->run_cpu);
	if (call->wakeup_status != 2)
		return;
	native_annotation_uint(event, "waking_ts_ns", call->waking_ts);
	native_annotation_uint(event, "wakeup_ts_ns", call->wakeup_ts);
	native_annotation_uint(event, "waking_cpu", call->waking_cpu);
	native_annotation_string(event, "waking_context",
				 network_waking_context(call->waking_context));
	if (call->waking_context)
		native_annotation_uint(event, "waking_preempt_count", call->waking_preempt_count);
	if (call->waking_context == 1) {
		native_annotation_uint(event, "waker_tid", call->waker_tid);
		native_annotation_uint(event, "waker_tgid", call->waker_tgid);
		native_annotation_string(event, "waker_task", call->waker_task);
		native_annotation_uint(event, "waker_start_time_ns", call->waker_start_time);
	}
}

static void export_network_syscall(const network_syscall_event_t *call,
				   u64 flow_id, bool incomplete)
{
	static const char *names[] = { "sendto", "recvfrom", "sendmsg", "recvmsg",
		"sendmmsg", "recvmmsg", "read", "write", "readv", "writev", "send", "recv" };
	static const bool is_tx[] = { true, false, true, false,
		true, false, false, true, false, true, true, false };
	struct proto_buffer event = {};
	struct native_track *net_track;
	struct flow_state *flow = flow_find_any(flow_id);
	u64 socket_id = call->socket_key ?
		socket_instance_id(call->socket_key, call->socket_generation) : 0;
	u64 call_id = native_uuid("syscall-call", ((u64)call->tgid << 32) |
				  call->tid, call->start_ts);
	bool batch = call->kind == NETWORK_SYS_SENDMMSG ||
		     call->kind == NETWORK_SYS_RECVMMSG;
	u64 bytes = !batch && !incomplete && call->result > 0 ? call->result : 0;
	u64 error = !incomplete && call->result < 0 ? -call->result : 0;
	u64 display_start = call->start_ts;
	u64 latest = call->ts > native_ring_latest_ns ? call->ts : native_ring_latest_ns;
	char label[32] = "", outcome[32] = "", errbuf[24] = "", name[128];

	if (call->kind >= NETWORK_SYS_COUNT || call->ts < call->start_ts ||
	    (call->require_socket && !socket_id))
		return;
	if (!flow && socket_id && !batch)
		flow = flow_find_by_socket(socket_id, 0);
	/* A flow pointer is useful only if the socket instance agrees. */
	if (!flow || !socket_id || flow->socket_id != socket_id) {
		flow_id = 0;
		flow = NULL;
	} else {
		flow_id = flow->id;
	}
	if (flow)
		format_flow_label(flow, label, sizeof(label));
	if (incomplete)
		snprintf(outcome, sizeof(outcome), "incomplete");
	else if (error) {
		format_errno_short(error, errbuf, sizeof(errbuf));
		snprintf(outcome, sizeof(outcome), "%s", errbuf);
	} else if (batch)
		snprintf(outcome, sizeof(outcome), "%lldmsg", (long long)call->result);
	else
		snprintf(outcome, sizeof(outcome), "%lluB", (unsigned long long)bytes);
	if (label[0])
		snprintf(name, sizeof(name), "%s %s %s (%s)",
			 is_tx[call->kind] ? "TX" : "RX",
			 names[call->kind], label, outcome);
	else
		snprintf(name, sizeof(name), "%s %s fd=%d (%s)",
			 is_tx[call->kind] ? "TX" : "RX",
			 names[call->kind], call->fd, outcome);
	if (export_file) {
		char task[sizeof(call->task) * 2];

		json_escape(call->task, task, sizeof(task));
		fprintf(export_file,
			"{\"schema\":\"%s\",\"type\":\"network_syscall\","
			"\"ts_ns\":%llu,\"start_ts_ns\":%llu,\"duration_ns\":%llu,"
			"\"syscall\":\"%s\",\"call_id\":\"%016llx\","
			"\"tid\":%u,\"tgid\":%u,\"task\":\"%s\",\"uid\":%u,\"fd\":%d,"
			"\"flags\":%u,\"requested_bytes\":%llu,\"requested_valid\":%s,"
			"\"abi\":%u,\"result_unit\":\"%s\",\"requested_messages\":%u,"
			"\"result\":%lld,\"bytes\":%llu,\"error\":%llu,"
			"\"incomplete\":%s,\"socket_id\":\"%016llx\","
			"\"flow_id\":\"%016llx\",\"flow_tag\":\"%s\"",
			PERFETTO_SCHEMA, call->ts, call->start_ts,
			call->ts - call->start_ts, names[call->kind], call_id,
			call->tid, call->tgid, task, call->uid, call->fd, call->flags,
			call->requested_bytes, call->requested_valid ? "true" : "false",
			call->abi, batch ? "messages" : "bytes", call->requested_messages,
			call->result, bytes, error, incomplete ? "true" : "false",
			socket_id, flow_id, label);
		export_syscall_wakeup(call);
		fprintf(export_file, "}\n");
	}
	if (!native_file)
		return;
	/* A recv may start before the retained ring window. Keep a clipped
	 * BEGIN so its END does not become an orphan, and retain the real time
	 * in the arguments. Entirely expired calls need no packets.
	 */
	if (native_ring_window_ns && latest > native_ring_window_ns) {
		u64 cutoff = latest - native_ring_window_ns;
		if (call->ts < cutoff)
			return;
		if (display_start < cutoff)
			display_start = cutoff;
	}
	net_track = native_thread_net_track(call->tgid, call->tid, call->task);
	if (!net_track)
		return;
	native_event_start(&event, 1, net_track->uuid, name, "anettrace.syscall");
	if (trace_ctx.args.trace_detail)
		native_event_flow(&event, call_id, false);
	native_annotation_id(&event, "call", call_id);
	if (socket_id)
		native_annotation_id(&event, "sock", socket_id);
	if (label[0])
		native_annotation_string(&event, "flow", label);
	native_annotation_int(&event, "fd", call->fd);
	if (call->requested_valid)
		native_annotation_uint(&event, "req", call->requested_bytes);
	if (!incomplete) {
		if (error)
			native_annotation_string(&event, "error", errbuf);
		else if (batch)
			native_annotation_int(&event, "result", call->result);
		else
			native_annotation_uint(&event, "bytes", bytes);
	} else {
		native_annotation_bool(&event, "incomplete", true);
	}
	if (display_start != call->start_ts)
		native_annotation_bool(&event, "start_clipped", true);
	native_annotation_uint(&event, "dur_us", (call->ts - call->start_ts) / 1000);
	if (trace_ctx.args.trace_detail) {
		if (flow_id)
			native_annotation_id(&event, "flow_id", flow_id);
		native_annotation_uint(&event, "uid", call->uid);
	}
	native_syscall_wakeup(&event, call);
	native_event_write(display_start, &event);
	proto_free(&event);
	native_event_start(&event, 2, net_track->uuid, NULL, "anettrace.syscall");
	native_event_write(call->ts, &event);
	proto_free(&event);
}

static void handle_network_syscall(const network_syscall_event_t *call)
{
	size_t i;
	u64 flow_id = 0;

	if (call->kind >= NETWORK_SYS_COUNT)
		return;
	for (i = 0; i < pending_syscall_count; i++)
		if (pending_syscalls[i].event.tid == call->tid &&
		    pending_syscalls[i].event.tgid == call->tgid)
			break;
	if (i == pending_syscall_count) {
		if (i == ARRAY_SIZE(pending_syscalls)) {
			if (call->finished)
				export_network_syscall(call, 0, false);
			else
				lost_events++;
			return;
		}
		pending_syscall_count++;
		pending_syscalls[i].event = *call;
	}
	if (call->finished) {
		if (pending_syscalls[i].active &&
		    pending_syscalls[i].event.start_ts == call->start_ts) {
			flow_id = pending_syscalls[i].flow_id;
			pending_syscalls[i].active = false;
		}
		if (call->start_ts > pending_syscalls[i].completed_ts)
			pending_syscalls[i].completed_ts = call->start_ts;
		export_network_syscall(call, flow_id, false);
	} else if (call->start_ts > pending_syscalls[i].completed_ts) {
		if (pending_syscalls[i].active) {
			if (call->start_ts <= pending_syscalls[i].event.start_ts)
				return;
			pending_syscalls[i].event.ts = call->start_ts;
			export_network_syscall(&pending_syscalls[i].event,
				pending_syscalls[i].flow_id, true);
		}
		pending_syscalls[i].event = *call;
		pending_syscalls[i].flow_id = 0;
		pending_syscalls[i].active = true;
	}
}


void perfetto_export_event(const void *data, int cpu, u32 size)
{
	if ((!export_file && !native_file) || !data)
		return;
	perfetto_order_push(&sample_order, data, cpu, size, perfetto_export_ordered);
}

static void perfetto_export_ordered(const void *data, int cpu, u32 size)
{
	const detail_event_t *detail = data;
	trace_t *trace;

	if (size >= sizeof(*detail) && detail->meta == FUNC_TYPE_FUNC &&
	    (detail->owner_pending || detail->owner_evidence == 1)) {
		trace = get_trace(detail->func);
		if (!trace || trace_using_sk(trace))
			return;
		/* No unconfirmed RX record is allowed into either export path.
		 * Recheck direct target identity here before releasing quarantined data. */
		if (!trace_ctx.bpf_args.rx_context ||
		    !trace_ctx.bpf_args.uid_enabled || trace_ctx.bpf_args.pid)
			return;
		if (!detail->owner_pending &&
		    (!detail->owner_valid ||
		     trace_ctx.bpf_args.uid != detail->owner_uid))
			return;
		pthread_mutex_lock(&rx_context_lock);
		rx_context_feed(&rx_context, data, cpu, size, perfetto_export_event_now);
		pthread_mutex_unlock(&rx_context_lock);
		return;
	}
	perfetto_export_event_now(data, cpu, size);
}

/* Record only wire boundaries and proven application I/O. The socket owner
 * and current RX context can both differ from the reader of this packet. */
static void observe_tcpdump_packet(const detail_event_t *detail, const trace_t *trace)
{
	const packet_t *pkt = &detail->pkt;
	struct packet_evidence e = { .time_ns = pkt->ts };
	struct packet_key *key = &e.key;

	if (pkt->proto_l4 != IPPROTO_TCP && pkt->proto_l4 != IPPROTO_UDP)
		return;
	if (detail->key && detail->key_generation)
		e.packet_id = packet_id(pkt, detail->key, detail->key_generation);
	if (trace_is_rx_copy(trace)) {
		if (!e.packet_id || (detail->io_role != 2 && detail->io_role != 3))
			return;
		e.stage = PACKET_APP_RX;
	} else {
		if (detail->direction == PACKET_DIRECTION_TX &&
		    !strcmp(trace->name, "dev_hard_start_xmit")) {
			e.stage = PACKET_TX;
		} else if (detail->direction == PACKET_DIRECTION_RX && e.packet_id &&
			   flow_packet_anchor(trace, pkt->proto_l4, detail->direction)) {
			e.stage = PACKET_RX;
		} else {
			return;
		}
		if (pkt->proto_l3 == ETH_P_IP && pkt->ip_id_valid) {
			key->version = 4;
			key->ip_id = pkt->l3.ipv4.id;
			memcpy(key->src, &pkt->l3.ipv4.saddr, 4);
			memcpy(key->dst, &pkt->l3.ipv4.daddr, 4);
#ifndef NT_DISABLE_IPV6
		} else if (pkt->proto_l3 == ETH_P_IPV6) {
			key->version = 6;
			memcpy(key->src, pkt->l3.ipv6.saddr, 16);
			memcpy(key->dst, pkt->l3.ipv6.daddr, 16);
#endif
		} else {
			return;
		}
		key->length = pkt->pkt_len;
		key->protocol = pkt->proto_l4;
		key->sport = ntohs(pkt->l4.min.sport);
		key->dport = ntohs(pkt->l4.min.dport);
		if (pkt->proto_l4 == IPPROTO_TCP) {
			key->seq = pkt->l4.tcp.seq;
			key->ack = pkt->l4.tcp.ack;
			key->flags = pkt->l4.tcp.flags;
		}
	}
	if (detail->io_start_ts && !detail->io_multiple &&
	    (e.stage == PACKET_APP_RX || (e.stage == PACKET_TX &&
	     (detail->io_role == 1 || detail->io_role == 4)))) {
		e.pid = detail->io_tgid;
		e.tid = detail->io_tid;
		if (e.pid == detail->tgid && e.tid == detail->tid)
			memcpy(e.task, detail->task, sizeof(e.task));
	}
	tcpdump_observe(&e);
}

static void perfetto_export_event_now(const void *data, int cpu, u32 size)
{
	const detail_event_t *detail = data;
	const event_t *event = data;
	const retevent_t *ret = data;
	trace_t *trace;
	u16 meta;

	if ((!export_file && !native_file) || !data || size < sizeof(u16))
		return;
	meta = *(const u16 *)data;
	if (meta == FUNC_TYPE_RX_HANDOFF) {
		if (size < sizeof(rx_handoff_event_t))
			return;
		pthread_mutex_lock(&export_lock);
		write_clock_snapshot_if_due();
		export_rx_handoff(data, cpu);
		exported_events++;
		pthread_mutex_unlock(&export_lock);
		return;
	}
	if (meta == FUNC_TYPE_SYSCALL) {
		if (size < sizeof(network_syscall_event_t))
			return;
		pthread_mutex_lock(&export_lock);
		write_clock_snapshot_if_due();
		handle_network_syscall(data);
		exported_events++;
		pthread_mutex_unlock(&export_lock);
		return;
	}
	if (meta == FUNC_TYPE_CONNECT) {
		const connect_event_t *connect = data;

		if (size < sizeof(*connect))
			return;
		pthread_mutex_lock(&export_lock);
		write_clock_snapshot_if_due();
		if (export_file)
			export_connect_event(connect, cpu);
		if (native_file)
			native_export_connect_event(connect, cpu);
		exported_events++;
		pthread_mutex_unlock(&export_lock);
		return;
	}
	if (meta == FUNC_TYPE_RET) {
		if (size < sizeof(*ret))
			return;
		trace = get_trace(ret->func);
		if (!trace_is_io(trace))
			return;
		pthread_mutex_lock(&export_lock);
		write_clock_snapshot_if_due();
		pending_io_finish(pending_io_find(ret->func, ret->tid),
				  ret->ts, (s32)ret->val, false);
		exported_events++;
		pthread_mutex_unlock(&export_lock);
		return;
	}
	if (size < sizeof(event_t))
		return;
	trace = get_trace(event->func);
	if (meta == FUNC_TYPE_TRACING_RET) {
		if (!trace_is_io(trace) || size < sizeof(detail_event_t))
			return;
		pthread_mutex_lock(&export_lock);
		write_clock_snapshot_if_due();
		pending_io_finish(pending_io_find(event->func, event->tid),
				  event->ske.ts, (s32)event->retval, false);
		exported_events++;
		pthread_mutex_unlock(&export_lock);
		return;
	}
	if (meta != FUNC_TYPE_FUNC)
		return;
	if (!trace || size < sizeof(detail_event_t))
		return;
	if (!trace_event_visible(trace, event)) {
		/* Compact mode hides stages, not their observed ownership/submission
		 * evidence. It can arrive before an asynchronous transmit or wake. */
		if (!trace_using_sk(trace)) {
			pthread_mutex_lock(&export_lock);
			write_clock_snapshot_if_due();
			native_packet_overview_observe(detail);
			struct flow_state *flow = flow_from_packet(detail, trace);
			export_packet_io_link(detail, flow);
			pthread_mutex_unlock(&export_lock);
		}
		return;
	}

	pthread_mutex_lock(&export_lock);
	write_clock_snapshot_if_due();
	native_packet_overview_flush(event->pkt.ts, false);
	if (trace_is_io(trace)) {
		pending_io_start(detail, trace, cpu);
	} else if (!strcmp(trace->name, "sk_alloc") &&
	    size >= sizeof(detail_socket_create_event_t)) {
		const detail_socket_create_event_t *create = data;

		if (export_file)
			export_socket_create(detail, create->start_ts, cpu);
		if (native_file)
			native_export_socket_create(detail, create->start_ts, cpu);
	} else if (!strcmp(trace->name, "inet_sock_set_state") &&
		   size >= sizeof(detail_sock_state_event_t)) {
		const detail_sock_state_event_t *state = data;

		if (export_file)
			export_socket_state(detail, state->oldstate, state->newstate,
					    cpu);
		if (native_file)
			native_export_socket_state(detail, state->oldstate,
						   state->newstate, cpu);
	} else if (trace_using_sk(trace)) {
		bool terminal = socket_trace_terminal(trace);

		if (!terminal && strcmp(trace->name, "tcp_close"))
			flow_from_socket(detail, event->ske.ts);
		if (export_file)
			export_socket_event(detail, trace, cpu, size);
		if (native_file)
			native_export_socket_event(detail, trace, cpu, size);
		if (terminal) {
			u64 socket_id = detail_socket_instance_id(detail);
			for (size_t i = 0; i < flow_count; i++) {
				struct flow_state *flow = &flows[i];
				if (flow->socket_id == socket_id)
					flow_finish(flow, event->ske.ts, "socket_destroy", false);
			}
		}
	} else {
		struct flow_state *flow = flow_from_packet(detail, trace);
		if (trace_ctx.args.tcpdump)
			observe_tcpdump_packet(detail, trace);
		export_packet_io_link(detail, flow);
		if (export_file)
			export_packet_event(detail, trace, cpu, size);
		if (native_file)
			native_export_packet_event(detail, trace, cpu, size);
	}
	exported_events++;
	pthread_mutex_unlock(&export_lock);
}

void perfetto_export_lost(int cpu, u64 count)
{
	struct timespec monotonic;
	u64 ts = 0;

	if (!export_file && !native_file)
		return;
	if (!clock_gettime(CLOCK_MONOTONIC, &monotonic))
		ts = timespec_to_ns(&monotonic);
	pthread_mutex_lock(&export_lock);
	if (capture_end_ns && ts > capture_end_ns)
		ts = capture_end_ns;
	write_clock_snapshot_if_due();
	lost_events += count;
	if (export_file)
		fprintf(export_file,
			"{\"schema\":\"%s\",\"type\":\"lost_events\","
			"\"ts_ns\":%llu,\"cpu\":%d,\"count\":%llu}\n",
			PERFETTO_SCHEMA, ts, cpu, count);
	if (native_file)
		native_export_meta(ts, "lost_events", cpu, count, "count", 0,
				   NULL, 0, NULL);
	pthread_mutex_unlock(&export_lock);
}

void perfetto_export_queue_lost(u64 count)
{
	/* Include queue loss in the existing integrity total, and expose its source. */
	perfetto_export_lost(-1, count);
	queue_lost_events += count;
}

void perfetto_export_mark_capture_end(void)
{
	struct timespec monotonic, realtime;
	u64 now, packet_end;

	if (clock_gettime(CLOCK_MONOTONIC, &monotonic))
		return;
	now = timespec_to_ns(&monotonic);
	/* pcap uses wall time. A suspend since the last clock snapshot can
	 * invalidate its offset and cut valid packets off the end. */
	packet_end = clock_gettime(CLOCK_REALTIME, &realtime) ? 0 : timespec_to_ns(&realtime);
	pthread_mutex_lock(&export_lock);
	capture_end_ns = now;
	pthread_mutex_unlock(&export_lock);
	tcpdump_stop(packet_end);
}

void perfetto_export_tick(void)
{
	struct timespec monotonic;
	u64 now = 0, through;
	size_t i;

	if (!export_file && !native_file)
		return;
	if (!clock_gettime(CLOCK_MONOTONIC, &monotonic))
		now = timespec_to_ns(&monotonic);
	pthread_mutex_lock(&export_lock);
	if (capture_end_ns && now > capture_end_ns)
		now = capture_end_ns;
	pthread_mutex_unlock(&export_lock);
	/* A queued packet may still confirm an owner or refresh an idle flow. */
	through = now > PERFETTO_ORDER_NS ? now - PERFETTO_ORDER_NS : 0;
	if (through)
		perfetto_order_drain(&sample_order, through, perfetto_export_ordered);
	pthread_mutex_lock(&rx_context_lock);
	if (through)
		rx_context_expire(&rx_context, through);
	pthread_mutex_unlock(&rx_context_lock);
	pthread_mutex_lock(&export_lock);
	if (export_file || native_file)
		write_clock_snapshot_if_due();
	if (now) {
		sample_cpu_frequency(now);
		native_packet_overview_flush(through, false);
		for (i = 0; i < flow_count; i++)
			if (flows[i].active &&
			    flows[i].protocol == IPPROTO_UDP &&
			    through >= flows[i].last_ts + UDP_FLOW_IDLE_NS)
				flow_finish(&flows[i],
					    flows[i].last_ts + UDP_FLOW_IDLE_NS,
					    "idle_timeout", true);
	}
	pthread_mutex_unlock(&export_lock);
}

void perfetto_export_close(u64 event_count)
{
	struct timespec monotonic;
	u64 end_ts = capture_end_ns;

	if (!export_file && !native_file)
		return;
	if (!end_ts && !clock_gettime(CLOCK_MONOTONIC, &monotonic))
		end_ts = timespec_to_ns(&monotonic);
	perfetto_order_drain(&sample_order, UINT64_MAX, perfetto_export_ordered);
	pthread_mutex_lock(&rx_context_lock);
	rx_context_finish(&rx_context);
	pthread_mutex_unlock(&rx_context_lock);
	pthread_mutex_lock(&export_lock);
	write_clock_snapshot();
	export_probe_status(end_ts);
	if (trace_ctx.bpf_args.rx_context) {
		if (export_file)
			fprintf(export_file,
				"{\"schema\":\"%s\",\"type\":\"rx_context\",\"ts_ns\":%llu,"
				"\"replayed_events\":%llu,\"expired_events\":%llu,"
				"\"capacity_dropped_events\":%llu,\"unresolved_events\":%llu}\n",
				PERFETTO_SCHEMA, end_ts, rx_context.replayed, rx_context.expired,
				rx_context.capacity_dropped, rx_context.unresolved);
		if (native_file) {
			struct native_track *global = native_global_track();
			struct proto_buffer metadata = {};
			if (global) {
				native_event_start(&metadata, 3, global->uuid, "rx_context", "anettrace.metadata");
				native_annotation_uint(&metadata, "replayed_events", rx_context.replayed);
				native_annotation_uint(&metadata, "expired_events", rx_context.expired);
				native_annotation_uint(&metadata, "capacity_dropped_events", rx_context.capacity_dropped);
				native_annotation_uint(&metadata, "unresolved_events", rx_context.unresolved);
				native_event_write(end_ts, &metadata);
				proto_free(&metadata);
			}
		}
	}
	native_packet_overview_flush(end_ts, true);
	{
		size_t i;

		for (i = 0; i < pending_io_count; i++)
			pending_io_finish(&pending_ios[i], end_ts, 0, true);
		for (i = 0; i < pending_syscall_count; i++) {
			if (!pending_syscalls[i].active)
				continue;
			pending_syscalls[i].event.ts = end_ts;
			export_network_syscall(&pending_syscalls[i].event,
				pending_syscalls[i].flow_id, true);
		}
		memset(pending_syscalls, 0, sizeof(pending_syscalls));
		pending_syscall_count = 0;
		for (i = 0; i < flow_count; i++)
			flow_finish(&flows[i], end_ts, "trace_end", true);
	}
	if (native_file) {
		size_t i;

		if (trace_ctx.args.socket_overview) {
			native_export_meta(end_ts, "socket_packet_overview", -1,
				native_overview_emitted, "mirrored_events",
				native_overview_unresolved, "unresolved_events",
				native_overview_ambiguous, "ambiguous_events");
			native_export_meta(end_ts, "socket_packet_overview_buffer", -1,
				native_overview_capacity_flushes, "capacity_flushes",
				NATIVE_OVERVIEW_WINDOW_NS, "window_ns",
				NATIVE_OVERVIEW_MAX_EVENTS, "max_events");
		}

		for (i = 0; i < native_track_count; i++)
			if (native_tracks[i].kind == NATIVE_TRACK_SOCKET)
				native_close_socket(&native_tracks[i], end_ts);
		for (i = 0; i < native_track_count; i++) {
			struct native_track *track = &native_tracks[i];

			if (track->kind != NATIVE_TRACK_CONNECT || !track->active)
				continue;
			native_slice(end_ts, track->uuid, 2, NULL,
				     "anettrace.connect", track->object, true);
			track->active = false;
		}
		if (native_ring_window_ns) {
			u64 window_ns = native_ring_window_ns;
			off_t start, end;

			if (end_ts > native_ring_latest_ns)
				native_ring_latest_ns = end_ts;
			native_ring_prune_all();
			if (!native_packet_queue_write(&native_persistent_packets))
				native_failed = true;
			start = ftello(native_file);
			if (!native_packet_queue_write(&native_ring_packets))
				native_failed = true;
			end = ftello(native_file);
			if (start < 0 || end < start)
				native_failed = true;
			/* Append the final metadata directly, after both storage tiers. */
			native_ring_window_ns = 0;
			native_export_meta(end_ts, "ring_buffer", -1,
				window_ns / 1000000000ULL,
				"window_seconds", end - start,
				"retained_bytes",
				native_ring_capacity_truncated,
				"capacity_truncated");
		}
		native_export_meta(end_ts, "trace_end", -1, event_count,
				   "event_count", exported_events,
				   "exported_events", lost_events,
				   "lost_events");
		native_export_meta(end_ts, "capture_queue", -1, queue_lost_events,
				   "lost_events", 0, NULL, 0, NULL);
	}
	if (export_file) {
		fprintf(export_file,
			"{\"schema\":\"%s\",\"type\":\"trace_end\","
			"\"ts_ns\":%llu,"
			"\"event_count\":%llu,\"exported_events\":%llu,"
			"\"lost_events\":%llu,\"queue_lost_events\":%llu}\n",
			PERFETTO_SCHEMA, end_ts, event_count, exported_events,
			lost_events, queue_lost_events);
		if (ferror(export_file))
			native_failed = true;
		if (fclose(export_file)) {
			native_failed = true;
			pr_warn("failed to close Perfetto event file: %s\n",
				strerror(errno));
		}
		export_file = NULL;
	}
	if (lost_events) {
		pr_warn("capture lost %llu events (%llu in export queue); "
			"use UID/protocol/port filters to reduce sustained load\n",
			(unsigned long long)lost_events,
			(unsigned long long)queue_lost_events);
		if (queue_lost_events)
			pr_warn("increase --capture-queue-mib to absorb export bursts\n");
		if (lost_events > queue_lost_events)
			pr_warn("increase --perf-buffer-pages to absorb kernel buffer bursts\n");
	}
	if (native_file) {
		if (fclose(native_file))
			native_failed = true;
		native_file = NULL;
		if (native_ring_capacity_truncated)
			pr_warn("failed to write the complete Anettrace ring window\n");
	}
	native_packet_queue_free(&native_persistent_packets);
	native_packet_queue_free(&native_ring_packets);
	native_packet_overview_reset();
	native_ring_window_ns = 0;
	native_ring_latest_ns = 0;
	free(native_tracks);
	native_tracks = NULL;
	native_track_count = 0;
	native_track_capacity = 0;
	free(pending_ios);
	pending_ios = NULL;
	pending_io_count = 0;
	pending_io_capacity = 0;
	free(flows);
	flows = NULL;
	flow_count = 0;
	flow_capacity = 0;
	flow_serial = 0;
	tcp_flow_count = 0;
	udp_flow_count = 0;
	dns_flow_count = 0;
	pthread_mutex_unlock(&export_lock);
}

bool perfetto_export_failed(void)
{
	return native_failed;
}

bool perfetto_export_lost_events(void)
{
	return lost_events != 0;
}
