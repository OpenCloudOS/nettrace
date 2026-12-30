// SPDX-License-Identifier: MulanPSL-2.0
#include <errno.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "pcapng.h"

#define NS_PER_SEC 1000000000ULL
#define MATCH_NS 10000000ULL
#define BUCKETS (1U << 18)
#define PCAP_MICRO 0xa1b2c3d4U
#define PCAP_NANO  0xa1b23c4dU

/* tcpdump runs on this device, so both classic pcap and our pcapng section
 * use native endianness. Preserve the original timestamp resolution. */
int pcap_read_header(FILE *input, struct pcap_header *header)
{
	if (fread(header, 1, sizeof(*header), input) != sizeof(*header) ||
	    (header->magic != PCAP_MICRO && header->magic != PCAP_NANO) ||
	    header->major != 2 || header->minor != 4 || !header->snaplen ||
	    header->snaplen > 1024 * 1024 || header->network > UINT16_MAX)
		return -EBADMSG;
	return 0;
}

/* EOF between records is the only clean end of a stream. */
int pcap_read_record(FILE *input, const struct pcap_header *header,
		     struct pcap_record *record, void *bytes)
{
	size_t n = fread(record, 1, sizeof(*record), input);

	if (!n && feof(input) && !ferror(input))
		return 0;
	if (n != sizeof(*record) || record->captured > header->snaplen ||
	    record->captured > record->original ||
	    record->fraction >= (header->magic == PCAP_NANO ? NS_PER_SEC : 1000000) ||
	    fread(bytes, 1, record->captured, input) != record->captured)
		return -EBADMSG;
	return 1;
}

uint64_t pcap_timestamp_ns(const struct pcap_header *header, const struct pcap_record *record)
{
	return (uint64_t)record->seconds * NS_PER_SEC +
		(uint64_t)record->fraction * (header->magic == PCAP_NANO ? 1 : 1000);
}

static uint16_t be16_at(const uint8_t *p)
{
	return (uint16_t)p[0] << 8 | p[1];
}

static uint32_t be32_at(const uint8_t *p)
{
	return (uint32_t)be16_at(p) << 16 | be16_at(p + 2);
}

/* Read only packet headers. An unknown, fragmented or truncated frame still
 * goes to the output unchanged, without a guessed thread. */
static bool decode_key(uint32_t link, const uint8_t *p, size_t n, struct packet_key *key)
{
	unsigned offset, type, hlen;

	switch (link) {
	case 1:   /* Ethernet */
		offset = 14;
		if (n < offset) return false;
		type = be16_at(p + 12);
		break;
	case 113: /* Linux cooked v1 */
		offset = 16;
		if (n < offset) return false;
		type = be16_at(p + 14);
		break;
	case 276: /* Linux cooked v2 */
		offset = 20;
		if (n < offset) return false;
		type = be16_at(p);
		break;
	case 101: /* raw IP */
		if (!n) return false;
		offset = 0;
		type = (p[0] >> 4) == 4 ? 0x0800 : 0x86dd;
		break;
	default:
		return false;
	}
	while (type == 0x8100 || type == 0x88a8) {
		if (n < offset + 4) return false;
		type = be16_at(p + offset + 2);
		offset += 4;
	}
	p += offset;
	n -= offset;
	if (type == 0x0800) {
		if (n < 20 || (p[0] >> 4) != 4 || (be16_at(p + 6) & 0x3fff))
			return false;
		hlen = (p[0] & 15) * 4;
		if (hlen < 20) return false;
		key->version = 4;
		key->protocol = p[9];
		key->length = be16_at(p + 2);
		key->ip_id = be16_at(p + 4);
		memcpy(key->src, p + 12, 4);
		memcpy(key->dst, p + 16, 4);
	} else if (type == 0x86dd) {
		if (n < 40 || (p[0] >> 4) != 6 || be16_at(p + 4) > UINT16_MAX - 40)
			return false;
		hlen = 40;
		key->version = 6;
		key->protocol = p[6];
		key->length = 40 + be16_at(p + 4);
		memcpy(key->src, p + 8, 16);
		memcpy(key->dst, p + 24, 16);
		while (key->protocol == 0 || key->protocol == 43 || key->protocol == 60) {
			if (n < hlen + 2) return false;
			key->protocol = p[hlen];
			hlen += (p[hlen + 1] + 1) * 8;
		}
	} else {
		return false;
	}
	if (n < key->length || key->length < hlen + 8)
		return false;
	p += hlen;
	if (key->protocol == 6) {
		if (key->length < hlen + 20 || (p[12] >> 4) < 5 ||
		    key->length < hlen + (p[12] >> 4) * 4)
			return false;
		key->seq = be32_at(p + 4);
		key->ack = be32_at(p + 8);
		key->flags = p[13];
	} else if (key->protocol != 17 || be16_at(p + 4) != key->length - hlen) {
		return false;
	}
	key->sport = be16_at(p);
	key->dport = be16_at(p + 2);
	return true;
}

/* Fixed-size heads, with the chains stored in the anonymous event segments.
 * One-based global record numbers stay valid across ring rotations. */
struct entry {
	struct packet_evidence event;
	uint64_t next;
};

struct view {
	const struct entry *segment[2];
	uint64_t count[2], base;
	const uint64_t *heads;
};

static unsigned bucket(const struct packet_key *key, uint64_t slot)
{
	const uint8_t *bytes = (const uint8_t *)key;
	uint32_t hash = (uint32_t)(slot ^ (slot >> 32));

	if (key) {
		for (size_t i = 0; i < sizeof(*key); i++)
			hash = (hash ^ bytes[i]) * 16777619U;
	}
	return hash & (BUCKETS - 1);
}

int packet_index_open(struct packet_index *index, const char *path, uint64_t span_ns)
{
	int err = perfetto_window_open(&index->events, path, span_ns);

	if (err)
		return err;
	index->heads = calloc(BUCKETS, sizeof(*index->heads));
	if (!index->heads) {
		perfetto_window_close(&index->events);
		return -ENOMEM;
	}
	return 0;
}

int packet_index_add(struct packet_index *index, const struct packet_evidence *event,
		     uint64_t realtime_ns)
{
	struct entry node = { .event = *event };
	unsigned key = event->stage == PACKET_APP_RX ?
		bucket(NULL, event->packet_id) : bucket(&event->key, realtime_ns / MATCH_NS);
	int err;

	node.event.time_ns = realtime_ns;
	node.next = index->heads[key];
	err = perfetto_window_write(&index->events, event->time_ns, &node, sizeof(node));
	if (!err)
		index->heads[key] = ++index->count;
	return err;
}

void packet_index_close(struct packet_index *index)
{
	perfetto_window_close(&index->events);
	free(index->heads);
	memset(index, 0, sizeof(*index));
}

static int map_segment(struct view *view, int i, FILE *file)
{
	off_t length;
	void *data;

	if (fflush(file) || (length = ftello(file)) < 0)
		return -EIO;
	if (!length)
		return 0;
	if (length % sizeof(struct entry) || (uint64_t)length > SIZE_MAX)
		return -EBADMSG;
	data = mmap(NULL, length, PROT_READ, MAP_SHARED, fileno(file), 0);
	if (data == MAP_FAILED)
		return -errno;
	view->segment[i] = data;
	view->count[i] = length / sizeof(struct entry);
	return 0;
}

static const struct entry *lookup(const struct view *view, uint64_t id)
{
	if (id <= view->base)
		return NULL;
	id -= view->base + 1;
	if (id < view->count[0])
		return &view->segment[0][id];
	id -= view->count[0];
	return id < view->count[1] ? &view->segment[1][id] : NULL;
}

struct match {
	const struct packet_evidence *thread;
	bool ambiguous, missing;
};

static void consider(struct match *match, const struct packet_evidence *event)
{
	if (!event->pid || !event->tid) {
		match->missing = true;
	} else if (match->thread && (match->thread->tid != event->tid ||
				    match->thread->pid != event->pid ||
				    strncmp(match->thread->task, event->task, sizeof(event->task)))) {
		match->ambiguous = true;
	} else {
		match->thread = event;
	}
}

/* RX may run in softirq or even in the sender's thread on loopback.
 * Follow the skb instance to the actual copy/release, however late it is. */
static void find_reader(const struct view *view, uint64_t packet_id, struct match *rx)
{
	uint64_t id = view->heads[bucket(NULL, packet_id)];
	const struct entry *node;
	bool found = false;

	while ((node = lookup(view, id))) {
		id = node->next;
		if (node->event.stage == PACKET_APP_RX && node->event.packet_id == packet_id) {
			consider(rx, &node->event);
			found = true;
		}
	}
	if (!found)
		rx->missing = true;
}

static void find_threads(const struct view *view, const struct packet_key *key,
			 uint64_t ts, struct match *tx, struct match *rx)
{
	uint64_t slot = ts / MATCH_NS, tx_packet = 0;
	bool unique = true;

	for (int delta = -1; delta <= 1; delta++) {
		uint64_t id = view->heads[bucket(key, slot + delta)];
		const struct entry *node;

		while ((node = lookup(view, id))) {
			const struct packet_evidence *e = &node->event;

			id = node->next;
			if (e->stage == PACKET_APP_RX || e->time_ns > ts + MATCH_NS ||
			    e->time_ns + MATCH_NS < ts || memcmp(key, &e->key, sizeof(*key)))
				continue;
			if (e->stage == PACKET_TX) {
				consider(tx, e);
				if (!e->packet_id || (tx_packet && tx_packet != e->packet_id))
					unique = false;
				tx_packet = e->packet_id;
			} else {
				find_reader(view, e->packet_id, rx);
			}
		}
	}
	/* On loopback the same skb can reach the application even when the
	 * RX boundary probe is missing. Require an exact, unique instance and
	 * a real application copy. Never infer the reader from the sender. */
	if (!rx->thread && !rx->missing && unique && tx_packet)
		find_reader(view, tx_packet, rx);
}

/* Linux comm can end in a partial UTF-8 sequence. Keep the packet comment
 * valid UTF-8 and on one line, including for names filled by native code. */
static void clean_name(char *out, const char *task)
{
	const unsigned char *p = (const unsigned char *)task;
	const unsigned char *end = p + 16;

	while (p < end && *p) {
		unsigned n = *p < 128 ? 1 : *p < 194 ? 0 : *p < 224 ? 2 :
			     *p < 240 ? 3 : *p < 245 ? 4 : 0;
		bool valid = n && *p >= 32 && *p != 127 && (unsigned)(end - p) >= n;

		for (unsigned i = 1; valid && i < n; i++)
			valid = (p[i] & 0xc0) == 0x80;
		if (valid && n >= 3)
			valid = !((*p == 0xe0 && p[1] < 0xa0) || (*p == 0xed && p[1] >= 0xa0) ||
				  (*p == 0xf0 && p[1] < 0x90) || (*p == 0xf4 && p[1] >= 0x90));
		if (!valid) {
			*out++ = '?';
			p++;
			continue;
		}
		memcpy(out, p, n);
		out += n;
		p += n;
	}
	*out = 0;
}

static bool describe(const struct match *match, char *text, size_t size)
{
	const struct packet_evidence *e = match->thread;
	char name[17];

	if (match->ambiguous || match->missing || !e) {
		snprintf(text, size, "%s", match->ambiguous ? "ambiguous" : "unknown");
		return false;
	}
	clean_name(name, e->task);
	snprintf(text, size, "%s (pid=%" PRIu32 " tid=%" PRIu32 ")",
		 name[0] ? name : "unknown", e->pid, e->tid);
	return true;
}

static int write_header(FILE *out, const struct pcap_header *header)
{
	/* SHB, followed by an IDB with if_tsresol and opt_endofopt. */
	const uint32_t shb[] = { 0x0a0d0d0a, 28, 0x1a2b3c4d };
	const uint16_t version[] = { 1, 0 };
	const uint32_t section_end[] = { UINT32_MAX, UINT32_MAX, 28, 1, 32 };
	const uint16_t link[] = { header->network, 0 };
	const uint16_t resolution[] = { 9, 1 };
	const uint8_t value[] = { header->magic == PCAP_NANO ? 9 : 6, 0, 0, 0 };
	const uint32_t end[] = { 0, 32 };

	return fwrite(shb, sizeof(shb), 1, out) &&
	       fwrite(version, sizeof(version), 1, out) &&
	       fwrite(section_end, sizeof(section_end), 1, out) &&
	       fwrite(link, sizeof(link), 1, out) &&
	       fwrite(&header->snaplen, sizeof(header->snaplen), 1, out) &&
	       fwrite(resolution, sizeof(resolution), 1, out) &&
	       fwrite(value, sizeof(value), 1, out) &&
	       fwrite(end, sizeof(end), 1, out) ? 0 : -EIO;
}

static int write_packet(FILE *out, const struct pcap_record *record, const void *bytes,
			uint64_t timestamp, const char *comment)
{
	uint32_t length = strlen(comment), pad = 0;
	uint32_t data_pad = -record->captured & 3, text_pad = -length & 3;
	uint32_t size = 40 + record->captured + data_pad + length + text_pad;
	const uint32_t epb[] = { 6, size, 0, timestamp >> 32, timestamp,
				 record->captured, record->original };
	const uint16_t option[] = { 1, length }; /* opt_comment */
	const uint32_t end[] = { 0, size };

	return fwrite(epb, sizeof(epb), 1, out) &&
	       fwrite(bytes, 1, record->captured, out) == record->captured &&
	       fwrite(&pad, 1, data_pad, out) == data_pad &&
	       fwrite(option, sizeof(option), 1, out) &&
	       fwrite(comment, 1, length, out) == length &&
	       fwrite(&pad, 1, text_pad, out) == text_pad &&
	       fwrite(end, sizeof(end), 1, out) ? 0 : -EIO;
}

static int convert(FILE *input, FILE *output, const struct pcap_header *header,
		   const struct view *view, uint64_t cutoff_ns, uint64_t end_ns,
		   struct pcap_stats *stats, void *bytes)
{
	struct pcap_record record;
	int err;

	if (fseeko(input, 0, SEEK_SET))
		return -errno;
	while ((err = pcap_read_record(input, header, &record, bytes)) > 0) {
		uint64_t ts = pcap_timestamp_ns(header, &record);
		struct packet_key key = {};
		struct match tx = {}, rx = {};
		char sender[80], receiver[80], comment[192];
		bool sent, received;

		if (ts < cutoff_ns || ts > end_ns)
			continue;
		if (decode_key(header->network, bytes, record.captured, &key))
			find_threads(view, &key, ts, &tx, &rx);
		sent = describe(&tx, sender, sizeof(sender));
		received = describe(&rx, receiver, sizeof(receiver));
		snprintf(comment, sizeof(comment), "Anettrace TX=%s RX=%s", sender, receiver);
		if (write_packet(output, &record, bytes,
				 header->magic == PCAP_NANO ? ts : ts / 1000, comment))
			return -EIO;
		stats->frames++;
		stats->matched += sent || received;
		stats->ambiguous += tx.ambiguous || rx.ambiguous;
	}
	return err;
}

int pcapng_write(FILE *output, const struct pcap_header *header,
		 struct perfetto_window *frames, const struct packet_index *index,
		 uint64_t end_ns, struct pcap_stats *stats)
{
	struct view view = { .heads = index->heads };
	uint64_t cutoff_ns = end_ns > frames->span_ns ? end_ns - frames->span_ns : 0;
	void *bytes = malloc(header->snaplen);
	int err;

	if (!bytes)
		return -ENOMEM;
	err = map_segment(&view, 0, index->events.previous);
	if (!err)
		err = map_segment(&view, 1, index->events.current);
	view.base = index->count - view.count[0] - view.count[1];
	if (!err)
		err = write_header(output, header);
	if (!err)
		err = convert(frames->previous, output, header, &view, cutoff_ns, end_ns,
			      stats, bytes);
	if (!err)
		err = convert(frames->current, output, header, &view, cutoff_ns, end_ns,
			      stats, bytes);
	for (int i = 0; i < 2; i++)
		if (view.segment[i])
			munmap((void *)view.segment[i], view.count[i] * sizeof(struct entry));
	free(bytes);
	return err;
}
