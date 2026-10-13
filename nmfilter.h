#ifndef _NMFILTER_H
#define _NMFILTER_H
#include <stdatomic.h>
#include <netinet/ip.h>
#include "vendor/khashl.h"
#include "ring_buffer.h"
#include "timing.h"

enum fwd_direction {
	INBOUND,
	OUTBOUND,
};

struct pkt_counter {
	uint32_t counter;
	uint32_t generation;
};

KHASHL_MAP_INIT(KH_LOCAL, pkt_counters_t, pkt_counters, uint32_t, struct pkt_counter, kh_hash_uint32, kh_eq_generic);
KHASHL_MAP_INIT(KH_LOCAL, bytes_counters_t, bytes_counters, uint32_t, uint64_t, kh_hash_uint32, kh_eq_generic);

typedef struct {
	timing_ctx_t *tctx;
	pkt_counters_t *pkts;
	bytes_counters_t *bytes;
	uint32_t generation;
	uint32_t pkt_detection_threshold;
	uint32_t bytes_detection_threshold;
	ring_buffer *notify_queue;
} nmfilter;

#endif // _NMFILTER_H
