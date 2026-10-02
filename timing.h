#pragma once
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <stdlib.h>

#define MAX_TIMERS 32
#define TIMER_NAME_LEN 64

typedef struct {
    char name[TIMER_NAME_LEN];
    uint64_t total_ns;
    uint64_t count;
    uint64_t min_ns;
    uint64_t max_ns;
    uint64_t _start;
} timing_t;

typedef struct {
    timing_t timers[MAX_TIMERS];
    int count;
} timing_ctx_t;

static inline uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_FAST, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static inline timing_ctx_t *timing_init(void) {
    timing_ctx_t *ctx = (timing_ctx_t*)calloc(1, sizeof(timing_ctx_t));
    return ctx;
}

static inline int timing_register(timing_ctx_t *ctx, const char *name) {
    if (ctx->count >= MAX_TIMERS) return -1;
    int id = ctx->count++;
    strncpy(ctx->timers[id].name, name, TIMER_NAME_LEN - 1);
    ctx->timers[id].min_ns = UINT64_MAX;
    return id;
}

static inline void timing_start(timing_ctx_t *ctx, int id) {
    ctx->timers[id]._start = now_ns();
}

static inline void timing_end(timing_ctx_t *ctx, int id) {
    uint64_t elapsed = now_ns() - ctx->timers[id]._start;
    timing_t *t = &ctx->timers[id];
    t->total_ns += elapsed;
    t->count++;
    if (elapsed < t->min_ns) t->min_ns = elapsed;
    if (elapsed > t->max_ns) t->max_ns = elapsed;
}

static inline void timing_count(timing_ctx_t *ctx, int id) {
    ctx->timers[id].count++;
}

static inline void timing_print(timing_ctx_t *ctx) {
    fprintf(stderr, "\n%-30s %12s %12s %12s %12s %12s\n",
        "timer", "count", "total_ms", "avg_ns", "min_ns", "max_ns");
    fprintf(stderr, "%-30s %12s %12s %12s %12s %12s\n",
        "-----", "-----", "--------", "------", "------", "------");

    for (int i = 0; i < ctx->count; i++) {
        timing_t *t = &ctx->timers[i];
        if (t->count == 0) continue;
        fprintf(stderr, "%-30s %12lu %12.2f %12lu %12lu %12lu\n",
            t->name,
            t->count,
            (double)t->total_ns / 1e6,
            t->total_ns / t->count,
            t->min_ns == UINT64_MAX ? 0 : t->min_ns,
            t->max_ns);
    }
}

static inline void timing_free(timing_ctx_t *ctx) {
    free(ctx);
}
