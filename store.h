/*
 * An efficient implementation to store IPv4 counters.
 *
 * It uses contiguous sorted arrays that will dynamically
 * grow if necessary.
 *
 * `ip_store_increment` implements a sorted array insertion in worst case; best case is a binary search.
 * `ip_store_lookup` implements a binary search.
 * `ip_store_remove` implements a sorted array removal.
 */
#include <stdint.h>

struct item {
	uint32_t counter;
	uint32_t ip;
} __attribute__((aligned(64)));

struct chunk {
	uint32_t size;
	struct item *items;
} __attribute__((aligned(64)));

typedef struct {
	struct chunk *chunks;
	uint32_t chunk_size;
	uint32_t nchunks;
} ip_store;

ip_store *ip_store_init(uint32_t chunk_size, uint32_t nchunks);
void ip_store_free(ip_store *s);
void ip_store_increment(ip_store *s, uint32_t ip_addr, uint32_t inc);
int64_t ip_store_lookup(ip_store *s, uint32_t ip_addr);
int32_t ip_store_remove(ip_store *s, uint32_t ip_addr);
