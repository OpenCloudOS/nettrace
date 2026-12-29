// SPDX-License-Identifier: MulanPSL-2.0
#include <arpa/inet.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "tcpdump.h"

/* The fake tcpdump supplies independent classic pcap bytes. Feed only BPF
 * header/identity observations to the production collector on stdin. */
int main(int argc, char **argv)
{
	char line[512], src[64], dst[64];
	int err;

	if (argc != 4)
		return 2;
	err = tcpdump_start(argv[1], atoi(argv[2]));
	if (err) {
		fprintf(stderr, "start: %d\n", err);
		return 3;
	}
	tcpdump_clock(1000, 1000001000ULL);
	while (fgets(line, sizeof(line), stdin)) {
		struct packet_evidence e = {};
		struct packet_key *k = &e.key;
		char task[17];
		unsigned stage;

		if (sscanf(line, "%u %" SCNu64 " %" SCNu64 " %u %u %63s %63s %hhu "
			   "%hu %hu %hu %hu %u %u %hhu %16[^\n]", &stage, &e.time_ns,
			   &e.packet_id, &e.pid, &e.tid, src, dst, &k->protocol, &k->sport,
			   &k->dport, &k->length, &k->ip_id, &k->seq, &k->ack, &k->flags,
			   task) != 16)
			abort();
		memcpy(e.task, task, strlen(task));
		k->version = strchr(src, ':') ? 6 : 4;
		int af = k->version == 6 ? AF_INET6 : AF_INET;
		if (!inet_pton(af, src, k->src) || !inet_pton(af, dst, k->dst))
			abort();
		e.stage = stage;
		tcpdump_observe(&e);
	}
	if (getenv("WAIT_FOR_EOF"))
		for (int i = 0; i < 200 && !tcpdump_failed(); i++)
			usleep(10000);
	tcpdump_stop(strtoull(argv[3], NULL, 10));
	return tcpdump_finish(!getenv("ABORT_CAPTURE")) ? 4 : 0;
}
