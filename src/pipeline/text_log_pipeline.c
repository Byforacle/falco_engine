#define _POSIX_C_SOURCE 200809L

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <doca_error.h>
#include <doca_log.h>

#include "pipeline/pipeline_options.h"
#include "pipeline/text_log_pipeline.h"
#include "accel/doca_regex/dpu_regex_engine.h"
#include "falco_debug.h"
#include "falco/mini/mini_rule_eval.h"
#include "platform/file_utils.h"

DOCA_LOG_REGISTER(FALCO_DEMO::TEXT_LOG_PIPELINE);

struct line_index {
    size_t *offsets;
    size_t *lengths;
    size_t count;
};

struct pipeline_worker_ctx {
    const struct pipeline_options *opts;
    struct mini_rule_set *rules;
    struct dpu_regex_engine *shared_engine;
    char *log_buffer;
    size_t log_length;
    const size_t *line_offsets;
    const size_t *line_lengths;
    size_t start_idx;
    size_t end_idx;
    doca_error_t status;
};

// -----------------------------------------------------------------------------
// Line slicing utilities
// -----------------------------------------------------------------------------

/*
 * Build offsets/lengths for every log line so workers can jump directly to
 * their slice without repeatedly scanning for '\n'.
 */
static void build_line_index(char *buf, size_t len, struct line_index *index)
{
    size_t cap = 1024;
    size_t cnt = 0;
    size_t start = 0;
    size_t *offs = malloc(cap * sizeof(size_t));
    size_t *lens = malloc(cap * sizeof(size_t));
    if (offs == NULL || lens == NULL) {
        free(offs);
        free(lens);
        index->offsets = NULL;
        index->lengths = NULL;
        index->count = 0;
        return;
    }

    for (size_t i = 0; i < len; ++i) {
        if (buf[i] == '\n') {
            if (cnt == cap) {
                cap *= 2;
                offs = realloc(offs, cap * sizeof(size_t));
                lens = realloc(lens, cap * sizeof(size_t));
            }
            offs[cnt] = start;
            lens[cnt] = i - start;
            cnt++;
            start = i + 1;
        }
    }

    if (start < len) {
        if (cnt == cap) {
            cap *= 2;
            offs = realloc(offs, cap * sizeof(size_t));
            lens = realloc(lens, cap * sizeof(size_t));
        }
        offs[cnt] = start;
        lens[cnt] = len - start;
        cnt++;
    }

    index->offsets = offs;
    index->lengths = lens;
    index->count = cnt;
}

/* Release the heap-allocated buffers that hold the line index metadata. */
static void free_line_index(struct line_index *index)
{
    if (index == NULL)
        return;
    free(index->offsets);
    free(index->lengths);
    index->offsets = NULL;
    index->lengths = NULL;
    index->count = 0;
}

static int cmp_int(const void *a, const void *b)
{
    int ia = *(const int *)a;
    int ib = *(const int *)b;
    return (ia > ib) - (ia < ib);
}

/*
 * Deduplicate match IDs for a line and feed them to the simplified Falco
 * evaluator so rule outputs remain meaningful even when multiple regexes hit.
 */
static void process_matches(size_t line_index,
                            char *line_ptr,
                            size_t len,
                            struct dpu_match_list *matches,
                            struct mini_rule_set *rules)
{
    if (matches == NULL || matches->count == 0)
        return;

    if (FALCO_DEBUG_ENABLED(2)) {
        for (size_t m = 0; m < matches->count; ++m) {
            size_t mstart = matches->items[m].start_offset;
            size_t mlen = matches->items[m].length;
            if (mstart + mlen > len)
                mlen = (mstart < len) ? (len - mstart) : 0;
            int print_len = (int)(mlen > 256 ? 256 : mlen);
            DOCA_LOG_INFO("[DPU-MATCH] line=%zu rule_id=%d offset=%zu len=%zu text=\"%.*s\"",
                          line_index,
                          matches->items[m].rule_id,
                          mstart,
                          mlen,
                          print_len,
                          line_ptr + mstart);
        }
    }

    int tmp_ids[256];
    size_t n = 0;
    for (size_t m = 0; m < matches->count && n < 256; ++m)
        tmp_ids[n++] = matches->items[m].rule_id;
    qsort(tmp_ids, n, sizeof(int), cmp_int);
    size_t uniq = 0;
    for (size_t t = 0; t < n; ++t) {
        if (uniq == 0 || tmp_ids[t] != tmp_ids[uniq - 1])
            tmp_ids[uniq++] = tmp_ids[t];
    }
    mini_rule_eval_line(rules, tmp_ids, uniq, line_ptr);
}

// -----------------------------------------------------------------------------
// Worker execution
// -----------------------------------------------------------------------------

/* Launch the DPU regex engine on the assigned line range and emit matches. */
static void *pipeline_worker(void *opaque)
{
    struct pipeline_worker_ctx *ctx = opaque;
    if (ctx->start_idx >= ctx->end_idx) {
        ctx->status = DOCA_SUCCESS;
        return NULL;
    }

    struct dpu_regex_engine *engine = ctx->shared_engine;
#ifndef DPU_REGEX_SHARED_DISPATCHER
    struct dpu_regex_engine local_engine;
    if (engine == NULL) {
        ctx->status = dpu_regex_engine_init(&local_engine,
                                            ctx->opts->pci_addr,
                                            ctx->opts->regex_blob,
                                            ctx->opts->regex_blob_len,
                                            ctx->log_buffer,
                                            ctx->log_length);
        if (ctx->status != DOCA_SUCCESS)
            return NULL;
        engine = &local_engine;
    }
#else
    if (engine == NULL) {
        ctx->status = DOCA_ERROR_INVALID_VALUE;
        return NULL;
    }
#endif

    struct dpu_match_list matches;
    dpu_match_list_init(&matches);

    for (size_t i = ctx->start_idx; i < ctx->end_idx; ++i) {
        size_t len = ctx->line_lengths[i];
        if (len == 0)
            continue;
        char *line_ptr = ctx->log_buffer + ctx->line_offsets[i];
        doca_error_t res = dpu_regex_engine_search(engine, line_ptr, len, &matches);
        if (res != DOCA_SUCCESS) {
            DOCA_LOG_WARN("Worker failed on line %zu: %s",
                          i,
                          doca_get_error_string(res));
            continue;
        }
        process_matches(i, line_ptr, len, &matches, ctx->rules);
    }

    dpu_match_list_free(&matches);
#ifndef DPU_REGEX_SHARED_DISPATCHER
    dpu_regex_engine_destroy(engine);
#endif
    ctx->status = DOCA_SUCCESS;
    return NULL;
}

/* Convenience helper to free all worker-related allocations uniformly. */
static void destroy_worker_arrays(struct pipeline_worker_ctx *workers,
                                  pthread_t *threads_arr,
                                  bool *thread_created)
{
    free(thread_created);
    free(threads_arr);
    free(workers);
}

// -----------------------------------------------------------------------------
// Public entry point
// -----------------------------------------------------------------------------

/*
 * Run the DPU-powered text pipeline: read the log file, shard it into per-line
 * ranges, fan work out to worker threads, and evaluate Falco rules on matches.
 */
doca_error_t text_log_pipeline_run(struct pipeline_options *opts, struct mini_rule_set *rules)
{
    if (opts == NULL || rules == NULL)
        return DOCA_ERROR_INVALID_VALUE;
    if (opts->regex_blob == NULL || opts->regex_blob_len == 0)
        return DOCA_ERROR_INVALID_VALUE;

    doca_error_t result = DOCA_SUCCESS;
    char *log_buf = NULL;
    size_t log_len = 0;

    result = read_file(opts->log_path, &log_buf, &log_len);
    if (result != DOCA_SUCCESS)
        return result;

    if (log_len == 0) {
        DOCA_LOG_WARN("Log file '%s' is empty", opts->log_path);
        free(log_buf);
        return DOCA_SUCCESS;
    }

    struct line_index idx = {0};
    build_line_index(log_buf, log_len, &idx);
    if (idx.count == 0) {
        DOCA_LOG_WARN("No log lines found in '%s'", opts->log_path);
        free_line_index(&idx);
        free(log_buf);
        return DOCA_SUCCESS;
    }

    uint32_t worker_count = opts->worker_threads == 0 ? 1 : opts->worker_threads;
    if (worker_count > idx.count)
        worker_count = (uint32_t)idx.count;

    struct pipeline_worker_ctx *workers = calloc(worker_count, sizeof(*workers));
    pthread_t *threads_arr = (worker_count > 1) ? calloc(worker_count, sizeof(*threads_arr)) : NULL;
    bool *thread_created = (worker_count > 1) ? calloc(worker_count, sizeof(*thread_created)) : NULL;
    if (workers == NULL || (worker_count > 1 && (threads_arr == NULL || thread_created == NULL))) {
        DOCA_LOG_ERR("Failed to allocate worker structures");
        destroy_worker_arrays(workers, threads_arr, thread_created);
        free_line_index(&idx);
        free(log_buf);
        return DOCA_ERROR_NO_MEMORY;
    }

    size_t base_share = idx.count / worker_count;
    size_t extra = idx.count % worker_count;
    size_t cursor = 0;
    for (uint32_t i = 0; i < worker_count; ++i) {
        size_t share = base_share + (i < extra ? 1 : 0);
        workers[i].opts = opts;
        workers[i].rules = rules;
        workers[i].shared_engine = NULL;
        workers[i].log_buffer = log_buf;
        workers[i].log_length = log_len;
        workers[i].line_offsets = idx.offsets;
        workers[i].line_lengths = idx.lengths;
        workers[i].start_idx = cursor;
        workers[i].end_idx = cursor + share;
        workers[i].status = DOCA_SUCCESS;
        cursor += share;
    }

    if (worker_count == 1) {
        pipeline_worker(&workers[0]);
    } else {
        for (uint32_t i = 0; i < worker_count; ++i) {
            if (workers[i].start_idx >= workers[i].end_idx)
                continue;
            int rc = pthread_create(&threads_arr[i], NULL, pipeline_worker, &workers[i]);
            if (rc != 0) {
                DOCA_LOG_ERR("Failed to start worker %u (errno=%d)", i, rc);
                workers[i].status = DOCA_ERROR_OPERATING_SYSTEM;
            } else {
                thread_created[i] = true;
            }
        }
        for (uint32_t i = 0; i < worker_count; ++i) {
            if (thread_created[i])
                pthread_join(threads_arr[i], NULL);
        }
    }

    bool all_ok = true;
    for (uint32_t i = 0; i < worker_count; ++i) {
        if (workers[i].status != DOCA_SUCCESS) {
            all_ok = false;
            DOCA_LOG_ERR("Worker %u failed: %s",
                         i,
                         doca_get_error_string(workers[i].status));
        }
    }

    destroy_worker_arrays(workers, threads_arr, thread_created);
    free_line_index(&idx);
    free(log_buf);

    return all_ok ? DOCA_SUCCESS : DOCA_ERROR_IO_FAILED;
}
