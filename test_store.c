#include "store.h"

#include <stdio.h>
#include <assert.h>
#include <stdlib.h>

void test_sorted_insertion_single_chunk()
{
	ip_store *s;

	s = ip_store_init(1024, 1);
	assert(s != NULL);

	for (int i = 0; i < 100; i++) {
		ip_store_increment(s, i, 1);

		assert(ip_store_lookup(s, 0x1000) == -1);
		assert(ip_store_lookup(s, i) == 1);
	}

	for (int i = 0; i < 100; i++) {
		assert(ip_store_lookup(s, i) == 1);
		ip_store_remove(s, i);
		assert(ip_store_lookup(s, i) == -1);
		assert(ip_store_lookup(s, 0x1000) == -1);
	}

	ip_store_free(s);
}

void test_out_of_order_insertion_single_chunk()
{
	ip_store *s;

	s = ip_store_init(1024, 1);
	assert(s != NULL);

	int ips[] = {9, 3, 2, 6, 8, 5, 10, 4, 7};

	for (int i = 0; i < sizeof(ips) / sizeof(ips[0]); i++) {
		ip_store_increment(s, ips[i], 1);
		assert(ip_store_lookup(s, ips[i]) == 1);
	}

	for (int i = 0; i < sizeof(ips) / sizeof(ips[0]); i++) {
		assert(ip_store_lookup(s, ips[i]) == 1);
		ip_store_remove(s, ips[i]);
		assert(ip_store_lookup(s, ips[i]) == -1);
		assert(ip_store_lookup(s, 0x1000) == -1);
	}


	ip_store_free(s);
}

void test_sorted_insertion_multi_chunk()
{
	ip_store *s;

	s = ip_store_init(1024, 1024);
	assert(s != NULL);

	for (int i = 0; i < 100; i++) {
		ip_store_increment(s, i, 1);

		assert(ip_store_lookup(s, 0x1000) == -1);
		assert(ip_store_lookup(s, i) == 1);
	}

	for (int i = 0; i < 100; i++) {
		assert(ip_store_lookup(s, i) == 1);
		ip_store_remove(s, i);
		assert(ip_store_lookup(s, i) == -1);
		assert(ip_store_lookup(s, 0x1000) == -1);
	}

	ip_store_free(s);
}

void test_out_of_order_insertion_multi_chunk()
{
	ip_store *s;

	s = ip_store_init(1024, 1024);
	assert(s != NULL);

	int ips[] = {9, 3, 2, 6, 8, 5, 10, 4, 7};

	for (int i = 0; i < sizeof(ips) / sizeof(ips[0]); i++) {
		ip_store_increment(s, ips[i], 1);
		assert(ip_store_lookup(s, ips[i]) == 1);
	}

	for (int i = 0; i < sizeof(ips) / sizeof(ips[0]); i++) {
		assert(ip_store_lookup(s, ips[i]) == 1);
		ip_store_remove(s, ips[i]);
		assert(ip_store_lookup(s, ips[i]) == -1);
		assert(ip_store_lookup(s, 0x1000) == -1);
	}


	ip_store_free(s);
}

void test_overflow()
{
	ip_store *s;

	s = ip_store_init(100, 1);
	assert(s != NULL);

	for (int i = 0; i < 100; i++) {
		ip_store_increment(s, i, 1);
		assert(ip_store_lookup(s, i) == 1);
	}

	ip_store_increment(s, 100, 1);
	assert(ip_store_lookup(s, 100) == -1);
}

void test_counter_uinteger()
{
	ip_store *s;

	s = ip_store_init(100, 1);
	assert(s != NULL);

	ip_store_increment(s, 0, UINT32_MAX);
	assert(ip_store_lookup(s, 0) == UINT32_MAX);
	ip_store_increment(s, 0, 1);
	assert(ip_store_lookup(s, 0) == UINT32_MAX);

	ip_store_remove(s, 0);
	assert(ip_store_lookup(s, 0) == -1);

	ip_store_increment(s, 0, UINT32_MAX - 1);
	assert(ip_store_lookup(s, 0) == UINT32_MAX - 1);
	ip_store_increment(s, 0, 1);
	assert(ip_store_lookup(s, 0) == UINT32_MAX);

	ip_store_free(s);
}

int main(int argc, char **argv)
{
	test_sorted_insertion_single_chunk();
	test_sorted_insertion_multi_chunk();
	test_out_of_order_insertion_single_chunk();
	test_out_of_order_insertion_multi_chunk();
	test_overflow();
	test_counter_uinteger();
}
