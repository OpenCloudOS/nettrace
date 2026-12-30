// SPDX-License-Identifier: MulanPSL-2.0
#ifndef ANETTRACE_TCPDUMP_H
#define ANETTRACE_TCPDUMP_H

#include <stdbool.h>
#include <stdint.h>

/* Addresses are in wire order. All integer fields are in host order. */
struct packet_key {
	uint8_t src[16], dst[16];
	uint32_t seq, ack;
	uint16_t sport, dport, length, ip_id;
	uint8_t version, protocol, flags, reserved;
};

enum packet_stage { PACKET_TX, PACKET_RX, PACKET_APP_RX };

struct packet_evidence {
	struct packet_key key;
	uint64_t time_ns, packet_id;
	uint32_t pid, tid;
	char task[16];
	enum packet_stage stage;
};

int tcpdump_start(const char *trace_path, uint32_t window_s);
void tcpdump_clock(uint64_t monotonic_ns, uint64_t realtime_ns);
void tcpdump_observe(const struct packet_evidence *event);
bool tcpdump_failed(void);
/* End of the pcap window in CLOCK_REALTIME. Zero interrupts immediately. */
void tcpdump_stop(uint64_t realtime_ns);
int tcpdump_finish(bool publish);

#endif
