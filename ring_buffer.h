#ifndef RING_BUFFER_H
#define RING_BUFFER_H

#include <stdatomic.h>
#include <stdint.h>
#include <stddef.h>

_Static_assert(
	ATOMIC_INT_LOCK_FREE == 2,
	"atomic int is not lock-free, disable this check if you don't care about that");

typedef struct ring_buffer {
	void *slots;
	uint32_t size;
	size_t slots_size;
	size_t item_size;
	size_t aligned_item_size;
	_Alignas(64) atomic_int wait;
	_Alignas(64) atomic_uint head;
	_Alignas(64) atomic_uint tail;
#if defined(__FreeBSD__) || defined(USE_EVENTFD)
	_Alignas(64) atomic_uint sigcount;
	int32_t fd;
#endif
} ring_buffer;

/*
* Initialize a single-consumer single-producer lock-free queue.
* It implements a classic ring buffer.
*
* Ring size must be a power of 2.
* Item size refers to the size of the items planned to be stored in the ring buffer,
* in later calls to `ring_buffer_push` and `ring_buffer_pop`.
*
* Note: I decided to copy items when you push them to the ring buffer, instead of,
* for instance, storing the pointer. Thefore, it is guaranteed the consumer end
* always receives a valid value in memory from calling `ring_buffer_pop`, as long as
* the `ring_buffer` struct pointer exists.
*/
ring_buffer *ring_buffer_init(uint32_t ring_size, size_t item_size);
void ring_buffer_free(ring_buffer *rb);

/*
 * Pushes a new item to the end of the ring. Receives a pointer to the item, and copies it to the ring.
 *
 * Returns `0` on success. Returns `1` if buffer is full.
*/
int32_t ring_buffer_write(ring_buffer *rb, void *item);

/**
 * Remove the last item from the ring buffer. Waits until there are items
 * in the ring buffer to pop.
 *
 * The synchronization mechanism is Linux futex.
 *
 * Returns `0` on success. On failure, returns -1 and set `errno`.
 *
 * Note: waits forever for an item to be pushed by the producer.
 */
int32_t ring_buffer_read(ring_buffer *rb, void *item);

/*
 * Similar to [`ring_buffer_read`], but non-blocking.
 * Returns `1` on success, and `0` when the ring buffer is empty.
 */
int32_t ring_buffer_peek(ring_buffer *rb, void *item);

/*
 * Return number of items currently in the queue. O(1) complexity.
*/
uint32_t ring_buffer_count(ring_buffer *rb);

/*
 * When using eventfd as wait mechanism, return the associated file descriptor.
 * Returns -1 otherwise.
 *
 * Can be used with [`poll`], and variants.
 */
int32_t ring_buffer_fd(ring_buffer *rb);

#endif
