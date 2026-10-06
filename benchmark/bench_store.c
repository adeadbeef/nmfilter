#include "../store.h"
#include "../timing.h"
#define STBDS_SIPHASH_2_4
#define STB_DS_IMPLEMENTATION
#include "../vendor/stb_ds.h"

#include <stdint.h>
#include <stdio.h>
#include <assert.h>

#ifndef CACHE_WARMUP_CYCLES
#define CACHE_WARMUP_CYCLES 100
#endif

#ifndef BENCH_CYCLES
#define BENCH_CYCLES 50
#endif

static char avg_buffer[4096];
static char max_buffer[4096];
static char min_buffer[4096];

struct stb_hm {
	uint32_t key;
	uint32_t value;
};

static int64_t ip_store_timings[BENCH_CYCLES];
static int64_t stb_hm_timings[BENCH_CYCLES];

static void pretty_ns(char *buffer, int64_t value)
{
	if (value < 1000) {
		snprintf(buffer, 4096, "%ldns", value);
		return;
	}

	value /= 1000;

	if (value < 1000) {
		snprintf(buffer, 4096, "%ldus", value);
		return;
	}

	value /= 1000;

	if (value < 1000) {
		snprintf(buffer, 4096, "%ldms", value);
		return;
	}

	value /= 1000;

	snprintf(buffer, 4096, "%lds", value);
	return;
}

void bench_ip_store(uint32_t size)
{
	ip_store *s = ip_store_init(1024, 1024);
	assert(s != NULL);

	for (uint32_t i = 0; i < size; i++)
		ip_store_increment(s, i, 1);

	for (uint32_t i = 0; i < size; i++)
		ip_store_increment(s, i, 1);

	for (uint32_t i = 0; i < size; i++)
		ip_store_lookup(s, i);

	ip_store_free(s);
}

void bench_stb_hashmap(uint32_t size)
{
	struct stb_hm *h = NULL;
	uint32_t counter;

	for (uint32_t i = 0; i < size; i++)
		hmput(h, i, 1);

	for (uint32_t i = 0; i < size; i++) {
		ptrdiff_t p = hmgeti(h, i);
		h[p].value++;
	}

	for (uint32_t i = 0; i < size; i++)
		hmget(h, i);

	hmfree(h);
}

int main(int argc, char **argv)
{
	int64_t now;
	int64_t elapsed;
	int64_t timing;
	int64_t max_t;
	int64_t min_t;

	stbds_rand_seed(time(NULL));

	printf("[+] warming up caches 0/%d", CACHE_WARMUP_CYCLES);
	fflush(stdout);
	for (int32_t i = 0; i < CACHE_WARMUP_CYCLES; i++) {
		bench_ip_store(100);
		printf("\r[+] warming up caches %d/%d", i + 1, CACHE_WARMUP_CYCLES);
		fflush(stdout);
	}

	printf("\n");

	timing = 0;
	max_t = -1;
	min_t = INT64_MAX;

	printf("[+] benchmarking: ip_store 0/%d", BENCH_CYCLES);
	fflush(stdout);
	for (int32_t i = 0; i < BENCH_CYCLES; i++) {
		now = now_ns();
		bench_ip_store(1000000);
		elapsed = now_ns() - now;
		timing += elapsed;
		if (elapsed > max_t) {
			max_t = elapsed;
		} else if (elapsed < min_t) {
			min_t = elapsed;
		}
		printf("\r[+] benchmarking: ip_store %d/%d", i + 1, BENCH_CYCLES);
		fflush(stdout);
	}

	pretty_ns(avg_buffer, timing / BENCH_CYCLES);
	pretty_ns(max_buffer, max_t);
	pretty_ns(min_buffer, min_t);
	printf("\n[+] result: ip_store avg=%s max=%s min=%s\n", avg_buffer, max_buffer, min_buffer);

	printf("[+] warming up caches 0/%d", CACHE_WARMUP_CYCLES);
	fflush(stdout);
	for (int32_t i = 0; i < CACHE_WARMUP_CYCLES; i++) {
		bench_stb_hashmap(100);
		printf("\r[+] warming up caches %d/%d", i + 1, CACHE_WARMUP_CYCLES);
		fflush(stdout);
	}

	printf("\n");

	timing = 0;
	max_t = -1;
	min_t = INT64_MAX;

	printf("[+] benchmarking: stb_hm 0/%d", BENCH_CYCLES);
	fflush(stdout);
	for (int32_t i = 0; i < BENCH_CYCLES; i++) {
		now = now_ns();
		bench_stb_hashmap(1000000);
		elapsed = now_ns() - now;
		timing += elapsed;
		if (elapsed > max_t) {
			max_t = elapsed;
		} else if (elapsed < min_t) {
			min_t = elapsed;
		}
		printf("\r[+] benchmarking: ip_store %d/%d", i + 1, BENCH_CYCLES);
		fflush(stdout);
	}

	pretty_ns(avg_buffer, timing / BENCH_CYCLES);
	pretty_ns(max_buffer, max_t);
	pretty_ns(min_buffer, min_t);
	printf("\n[+] result: stb_hm avg=%s max=%s min=%s\n", avg_buffer, max_buffer, min_buffer);
}
