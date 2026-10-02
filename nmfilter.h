#pragma once
#include <stdatomic.h>
#include <netinet/ip.h>

#define IPV4_ADDR_SPACE 1l << 32
#define IPS_PER_GROUP 4096
#define MAX_GROUPS_HOT 1024

// how many packets will be processed in a single iteration
#define PKT_PER_BATCH 8

#define SIMD_LEN 8

typedef struct {
	uint32_t cold[IPV4_ADDR_SPACE/IPS_PER_GROUP];
	uint64_t hot[MAX_GROUPS_HOT];
} groups __attribute__((aligned(64)));

typedef struct {
	struct in_addr *addr;
	struct netmap_slot *slot;
} nm_pkt;

typedef struct {
	_Atomic(groups *) dt;
} nmfilter;
