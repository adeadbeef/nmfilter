#pragma once
#include <stdatomic.h>
#include <netinet/ip.h>

#define IPV4_ADDR_SPACE 1l << 32
#define IPS_PER_GROUP 4096
#define MAX_GROUPS_HOT 1024

struct hot_group {
	uint8_t in_use:1;
	uint16_t counter;
	uint32_t addr;
} __attribute__((aligned(64)));

struct cold_group {
	uint32_t counter;
	uint32_t ts;
} __attribute__((aligned(64)));

struct groups {
	struct cold_group cold[IPV4_ADDR_SPACE / IPS_PER_GROUP];
	struct hot_group hot[MAX_GROUPS_HOT * IPS_PER_GROUP];
	uint8_t temperature[MAX_GROUPS_HOT * IPS_PER_GROUP];
	uint8_t offsets_cache[MAX_GROUPS_HOT * IPS_PER_GROUP];
	uint32_t offsets_used;
	uint32_t ips_in_hot;
} __attribute__((aligned(64)));

typedef struct {
	struct in_addr *addr;
	struct netmap_slot *slot;
} nm_pkt;

struct timing {
	uint32_t ticks;     /* monotonic ts with ms resolution */
	uint32_t now;
	uint32_t elapsed;
};

typedef struct {
	struct groups g;
	struct timing t;
	uint32_t g_cold_threshold;
	uint32_t g_hot_threshold;
} nmfilter;
