// SPDX-License-Identifier: MulanPSL-2.0
#ifndef ANETTRACE_PCAPNG_H
#define ANETTRACE_PCAPNG_H

#include "tcpdump.h"
#include "perfetto_trim.h"

struct packet_index {
	struct perfetto_window events;
	uint64_t *heads, count;
};

struct pcap_header {
	uint32_t magic;
	uint16_t major, minor;
	uint32_t zone, accuracy, snaplen, network;
};

struct pcap_record {
	uint32_t seconds, fraction, captured, original;
};

struct pcap_stats {
	uint64_t frames, matched, ambiguous;
};

int packet_index_open(struct packet_index *index, const char *path, uint64_t span_ns);
int packet_index_add(struct packet_index *index, const struct packet_evidence *event,
		     uint64_t realtime_ns);
void packet_index_close(struct packet_index *index);
int pcap_read_header(FILE *input, struct pcap_header *header);
int pcap_read_record(FILE *input, const struct pcap_header *header,
		     struct pcap_record *record, void *bytes);
uint64_t pcap_timestamp_ns(const struct pcap_header *header, const struct pcap_record *record);
int pcapng_write(FILE *output, const struct pcap_header *header,
		 struct perfetto_window *frames, const struct packet_index *index,
		 uint64_t end_ns, struct pcap_stats *stats);

#endif
