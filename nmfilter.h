#pragma once
#include <stdatomic.h>
#include <netinet/ip.h>

#define BLOCK_LIST_CAP 4096

// how many packets will be processed in a single iteration
#define PKT_PER_BATCH 8

#define SIMD_LEN 8

typedef struct {
	// fast linear scan table
	uint32_t l1[BLOCK_LIST_CAP];
	// effective number of items in l1
	int l1_size;
} block_list __attribute__((aligned(64)));

typedef struct {
	struct in_addr *addr;
	struct netmap_slot *slot;
} nm_pkt;

typedef struct {
	_Atomic(block_list *) dt;
} nmfilter;
