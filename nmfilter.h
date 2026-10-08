#ifndef _NMFILTER_H
#define _NMFILTER_H
#include <stdatomic.h>
#include <netinet/ip.h>
#include "vendor/khashl.h"
#include "ring_buffer.h"
#include "timing.h"

struct counter_info {
	uint32_t counter;
	uint32_t generation;
};

KHASHL_MAP_INIT(KH_LOCAL, ip_counters_t, ip_counters, uint32_t, struct counter_info, kh_hash_uint32, kh_eq_generic);

typedef struct {
	timing_ctx_t *tctx;
	ip_counters_t *counters;
	uint32_t generation;
	uint32_t detection_threshold;
	ring_buffer *notify_queue;
} nmfilter;

#endif // _NMFILTER_H
