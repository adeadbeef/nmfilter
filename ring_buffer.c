#include "ring_buffer.h"

#include <stdlib.h>
#include <stdatomic.h>
#include <sys/syscall.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <stdint.h>
#include <stddef.h>

#if defined(__FreeBSD__) || defined(USE_EVENTFD)
#include <sys/eventfd.h>
# else
#include <linux/futex.h>
#endif // __FreeBSD__ || USE_EVENTFD

static inline size_t align(size_t a, size_t b)
{
	return ((a + (b - 1)) & ~(b - 1));
}

static inline void *item_slot(ring_buffer *rb, uint32_t head)
{
	size_t pos = ((size_t)head & (rb->size - 1)) * rb->aligned_item_size;
	return (void *)((size_t)rb->slots + pos);
}

ring_buffer *ring_buffer_init(uint32_t ring_size, size_t item_size)
{
	if (ring_size == 0 || (ring_size & (ring_size - 1)) != 0) {
		errno = EINVAL;
		return NULL;
	}

	ring_buffer *rb = (ring_buffer *)malloc(sizeof(ring_buffer));
	if (rb == NULL) {
		errno = ENOMEM;
		return rb;
	}
	size_t aligned_item_size = align(item_size, sizeof(size_t));
	size_t slots_size =
		align(ring_size * aligned_item_size, sizeof(size_t));
	rb->slots = (void *)malloc(slots_size);
	if (rb->slots == NULL) {
		free(rb);
		errno = ENOMEM;
		return NULL;
	}
	memset(rb->slots, 0, slots_size);
	rb->size = ring_size;
	rb->slots_size = slots_size;
	rb->item_size = item_size;
	rb->aligned_item_size = aligned_item_size;
	rb->tail = rb->head = rb->wait = 0;

#if defined(__FreeBSD__) || defined(USE_EVENTFD)
	rb->fd = eventfd(0, EFD_SEMAPHORE);
	if (rb->fd == -1) {
		free(rb);
		return NULL;
	}
#endif // __FreeBSD__ || USE_EVENTFD
	return rb;
}

void ring_buffer_free(ring_buffer *rb)
{
	if (rb != NULL) {
		if (rb->slots != NULL) {
			free(rb->slots);
		}

#if defined(__FreeBSD__) || defined(USE_EVENTFD)
		close(rb->fd);
#endif // __FreeBSD__ || USE_EVENTFD
		free(rb);
	}
}

uint32_t ring_buffer_count(ring_buffer *rb)
{
	uint32_t h = atomic_load_explicit(&rb->head, memory_order_acquire);
	uint32_t t = atomic_load_explicit(&rb->tail, memory_order_relaxed);
	return h - t;
}

int32_t ring_buffer_write(ring_buffer *rb, void *item)
{
	if (item == NULL) {
		return -1;
	}

	uint32_t h = atomic_load_explicit(&rb->head, memory_order_relaxed);
	uint32_t t = atomic_load_explicit(&rb->tail, memory_order_acquire);
	if (h - t >= rb->size) {
		return -1;
	}
	void *p = item_slot(rb, h);
	memcpy(p, item, rb->item_size);
	atomic_store_explicit(&rb->head, h + 1, memory_order_release);

#if defined(__FreeBSD__) || defined(USE_EVENTFD)
	// if (atomic_fetch_add(&rb->sigcount, 1) == 0) {
	uint64_t b = 1;
	if (write(rb->fd, &b, sizeof(uint64_t)) == -1) {
		return -1;
		// }
	}
#else // __FreeBSD__ || USE_EVENTFD
	if (atomic_load_explicit(&rb->wait, memory_order_acquire)) {
		long rc = syscall(SYS_futex, &rb->head,
				  FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1, NULL,
				  NULL, 0);
		if (rc == -1) {
			return -1;
		}
	}
#endif // __FreeBSD__ || USE_EVENTFD

	return 0;
}

int32_t ring_buffer_peek(ring_buffer *rb, void *item)
{
	if (item == NULL) {
		return -1;
	}

	uint32_t h = atomic_load_explicit(&rb->head, memory_order_acquire);
	uint32_t t = atomic_load_explicit(&rb->tail, memory_order_relaxed);

	if (h != t) {
		void *p = item_slot(rb, t);
		memcpy(item, p, rb->item_size);
		atomic_store_explicit(&rb->tail, t + 1, memory_order_release);
		return 1;
	}

	return 0;
}

int32_t ring_buffer_read(ring_buffer *rb, void *item)
{
	if (item == NULL) {
		return -1;
	}

	uint32_t h = atomic_load_explicit(&rb->head, memory_order_acquire);
	uint32_t t = atomic_load_explicit(&rb->tail, memory_order_relaxed);

	if (h != t) {
		void *p = item_slot(rb, t);
		memcpy(item, p, rb->item_size);
		atomic_store_explicit(&rb->tail, t + 1, memory_order_release);
#if defined(__FreeBSD__) || defined(USE_EVENTFD)
		/* clear eventfd state */
		uint64_t counter;
		if (read(rb->fd, &counter, sizeof(uint64_t)) <= 0) {
			return -1;
		}
#endif // __FreeBSD__ || USE_EVENTFD
		return 0;
	}

	uint32_t new_h;

	atomic_store_explicit(&rb->wait, 1, memory_order_release);

	for (;;) {
#if defined(__FreeBSD__) || defined(USE_EVENTFD)
		new_h = atomic_load_explicit(&rb->head, memory_order_acquire);
		if (new_h != h)
			break;

		uint64_t counter;
		if (read(rb->fd, &counter, sizeof(uint64_t)) <= 0) {
			return -1;
		}

		// atomic_store_explicit(&rb->sigcount, 0, memory_order_release);
#else
		long rc = syscall(SYS_futex, &rb->head,
				  FUTEX_WAIT | FUTEX_PRIVATE_FLAG, h, NULL,
				  NULL, 0);
		if (rc == -1) {
			if (errno == EAGAIN) {
				new_h = atomic_load_explicit(
					&rb->head, memory_order_acquire);
				break;
			}
			return rc;
		}
#endif // __FreeBSD__ || USE_EVENTFD

		new_h = atomic_load_explicit(&rb->head, memory_order_acquire);
		if (new_h != h) {
			break;
		}
	}

	atomic_store_explicit(&rb->wait, 0, memory_order_release);
	if (t == new_h) {
		return -1;
	}

	void *p = item_slot(rb, t);
	memcpy(item, p, rb->item_size);
	atomic_store_explicit(&rb->tail, t + 1, memory_order_release);
	return 0;
}

int32_t ring_buffer_fd(ring_buffer *rb)
{
#if defined(__FreeBSD__) || defined(USE_EVENTFD)
	return rb->fd;
#else
	return -1;
#endif // __FreeBSD__ || USE_EVENTFD
}
