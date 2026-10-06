/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#include "store.h"

#include <stdint.h>
#include <stdlib.h>
#include <memory.h>
#include <stdio.h>
#include <assert.h>

static inline uint32_t fmix32(uint32_t ip_addr);

/* from Murmurhash3 */
static inline uint32_t fmix32(uint32_t ip_addr)
{
    ip_addr ^= ip_addr >> 16;
    ip_addr *= 0x85ebca6b;
    ip_addr ^= ip_addr >> 13;
    ip_addr *= 0xc2b2ae35;
    ip_addr ^= ip_addr >> 16;
    return ip_addr;
}

static inline struct chunk *chunk_from_ip(ip_store *s, uint32_t ip_addr)
{
	return &s->chunks[fmix32(ip_addr) & (s->nchunks - 1)];
}

#define binsearch(chunk, item, ip_addr, found, low, hi, mid) \
	do { \
		found = 0;					\
		low = 0;					\
		hi = chunk->size - 1;				\
		while (low <= hi) {				\
			mid = low + ((hi - low) / 2);		\
			item = &chunk->items[mid]; 		\
			if (item->ip == ip_addr) {		\
				found = 1;			\
				break;				\
			}					\
			if (item->ip > ip_addr) {		\
				hi = mid - 1;			\
			} else {				\
				low = mid + 1;			\
			}					\
		}						\
	} while (0);						\

ip_store *ip_store_init(uint32_t chunk_size, uint32_t nchunks)
{
	uint32_t idx;
	struct chunk *chunk;
	ip_store *s;

	s = malloc(sizeof(ip_store));
	if (s == NULL)
		return NULL;

	memset(s, 0, sizeof(ip_store));

	s->chunks = malloc(sizeof(struct chunk) * nchunks);
	if (s->chunks == NULL)
		goto err;

	for (idx = 0; idx < nchunks; idx++) {
		chunk = &s->chunks[idx];
		chunk->items = malloc(sizeof(struct item) * chunk_size);
		if (chunk->items == NULL)
			goto err;

		memset(chunk->items, 0, sizeof(struct item) * chunk_size);
	}

	s->chunk_size = chunk_size;
	s->nchunks = nchunks;

	return s;

err:
	if (s) {
		for (uint32_t i = 0; i < idx; i++)
			free(s->chunks[i].items);
		free(s);
	}

	return NULL;
}

void ip_store_free(ip_store *s)
{
	for (uint32_t i = 0; i < s->nchunks; i++)
		free(s->chunks[i].items);
	free(s);
}

void ip_store_increment(ip_store *s, uint32_t ip_addr, uint32_t inc)
{
	struct item *item;
	int32_t overwrite_next_item;
	int32_t found;
	int64_t low;
	int64_t hi;
	int64_t mid;
	int64_t from;
	size_t shift_size;
	struct chunk *chunk = chunk_from_ip(s, ip_addr);

	if (chunk->size == s->chunk_size) {
		// TODO: handle overflow
		return;
	}

	if (chunk->size == 0) {
		chunk->size++;
		chunk->items[0].counter = inc;
		chunk->items[0].ip = ip_addr;
		return;
	}

	binsearch(chunk, item, ip_addr, found, low, hi, mid);

	if (found) {
		if (item->counter < UINT32_MAX)
			if (((uint64_t)item->counter + (uint64_t)inc) <= UINT32_MAX)
				item->counter += inc;

		return;
	}

	if (hi == chunk->size - 1) {
		item = &chunk->items[chunk->size];
		item->ip = ip_addr;
		item->counter = inc;
		chunk->size++;
		return;
	}

	overwrite_next_item = 0;
	if (item->ip < ip_addr) {
		overwrite_next_item = 1;
	}

	item = &chunk->items[mid];

	shift_size = (chunk->items + chunk->size) - item;

	chunk->size++;
	memmove(item+1,
	 	item,
		sizeof(struct chunk) * shift_size);

	if (overwrite_next_item)
		item += 1;
	item->ip = ip_addr;
	item->counter = inc;
}

int64_t ip_store_lookup(ip_store *s, uint32_t ip_addr)
{
	struct item *item;
	int64_t low;
	int64_t hi;
	int64_t mid;
	uint32_t found;

	struct chunk *chunk = chunk_from_ip(s, ip_addr);

	if (chunk->size == 0)
		return -1;

	binsearch(chunk, item, ip_addr, found, low, hi, mid);

	if (found) {
		return (int64_t)item->counter;
	}

	return -1;
}

int32_t ip_store_remove(ip_store *s, uint32_t ip_addr)
{
	struct item *item;
	int64_t low;
	int64_t hi;
	int64_t mid;
	uint32_t found;
	size_t shift_size;

	struct chunk *chunk = chunk_from_ip(s, ip_addr);

	binsearch(chunk, item, ip_addr, found, low, hi, mid);

	if (found) {
		item->counter = 0;
		shift_size = &chunk->items[chunk->size] - item;
		chunk->size--;
		memmove(item,
			item+1,
			sizeof(struct chunk) * shift_size);
		return 0;
	}

	return -1;
}
