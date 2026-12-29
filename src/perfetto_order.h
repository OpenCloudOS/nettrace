// SPDX-License-Identifier: MulanPSL-2.0
#ifndef ANETTRACE_PERFETTO_ORDER_H
#define ANETTRACE_PERFETTO_ORDER_H

#include <stddef.h>
#include <string.h>

/* libbpf drains one CPU at a time. A migrating thread's next syscall can
 * arrive before the preceding return. Order samples before pairing them,
 * including the socket and packet events that bind them to a flow. */
#define PERFETTO_ORDER_NS 10000000ULL
#ifndef PERFETTO_ORDER_SLOTS
#define PERFETTO_ORDER_SLOTS 4096U
#endif

struct perfetto_sample {
	u64 ts, sequence;
	int cpu;
	u32 size;
	u64 data[(MAX_EVENT_SIZE + sizeof(u64) - 1) / sizeof(u64)];
};

struct perfetto_order {
	struct perfetto_sample samples[PERFETTO_ORDER_SLOTS];
	struct perfetto_sample *heap[PERFETTO_ORDER_SLOTS];
	size_t count;
	u64 sequence;
};

typedef void (*perfetto_emit_fn)(const void *, int, u32);

static u64 perfetto_sample_time(const void *data, u32 size)
{
	size_t offset;
	u16 type;
	u64 ts;

	if (size < sizeof(type))
		return 0;
	memcpy(&type, data, sizeof(type));
	switch (type) {
	case FUNC_TYPE_FUNC:
	case FUNC_TYPE_TRACING_RET: offset = offsetof(event_t, pkt.ts); break;
	case FUNC_TYPE_RET: offset = offsetof(retevent_t, ts); break;
	case FUNC_TYPE_SYSCALL: offset = offsetof(network_syscall_event_t, ts); break;
	case FUNC_TYPE_CONNECT: offset = offsetof(connect_event_t, ts); break;
	case FUNC_TYPE_RX_HANDOFF: offset = offsetof(rx_handoff_event_t, ts); break;
	default: return 0;
	}
	if (size < offset + sizeof(ts))
		return 0;
	memcpy(&ts, (const unsigned char *)data + offset, sizeof(ts));
	return ts;
}

static bool perfetto_sample_before(const struct perfetto_sample *a,
				   const struct perfetto_sample *b)
{
	return a->ts < b->ts || (a->ts == b->ts && a->sequence < b->sequence);
}

static void perfetto_order_pop(struct perfetto_order *order, perfetto_emit_fn emit)
{
	struct perfetto_sample **heap = order->heap;
	struct perfetto_sample *first = heap[0], *last = heap[--order->count];
	size_t i = 0, child;

	while ((child = 2 * i + 1) < order->count) {
		if (child + 1 < order->count && perfetto_sample_before(heap[child + 1], heap[child]))
			child++;
		if (!perfetto_sample_before(heap[child], last))
			break;
		heap[i] = heap[child];
		i = child;
	}
	heap[i] = last;
	/* Reuse the vacated slot without per-event allocation. */
	heap[order->count] = first;
	emit(first->data, first->cpu, first->size);
}

static void perfetto_order_drain(struct perfetto_order *order, u64 through,
				  perfetto_emit_fn emit)
{
	while (order->count && order->heap[0]->ts <= through)
		perfetto_order_pop(order, emit);
}

static void perfetto_order_push(struct perfetto_order *order, const void *data,
				int cpu, u32 size, perfetto_emit_fn emit)
{
	struct perfetto_sample **heap = order->heap, *item;
	u64 ts = perfetto_sample_time(data, size);
	size_t i;

	if (ts > PERFETTO_ORDER_NS)
		perfetto_order_drain(order, ts - PERFETTO_ORDER_NS, emit);
	/* Under pressure shrink the ordering window, never discard a sample. */
	if (!ts || size > sizeof(item->data) ||
	    (order->count == PERFETTO_ORDER_SLOTS && ts < heap[0]->ts)) {
		perfetto_order_drain(order, ts, emit);
		emit(data, cpu, size);
		return;
	}
	if (order->count == PERFETTO_ORDER_SLOTS)
		perfetto_order_pop(order, emit);
	i = order->count++;
	item = heap[i] ? heap[i] : &order->samples[i];
	item->ts = ts;
	item->sequence = order->sequence++;
	item->cpu = cpu;
	item->size = size;
	memcpy(item->data, data, size);
	while (i && perfetto_sample_before(item, heap[(i - 1) / 2])) {
		heap[i] = heap[(i - 1) / 2];
		i = (i - 1) / 2;
	}
	heap[i] = item;
}

#endif
