#define _POSIX_C_SOURCE 200809L

#include "accel/doca_regex/dpu_regex_engine.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <doca_log.h>
#include <doca_buf.h>

#include "platform/doca/doca_common.h"

DOCA_LOG_REGISTER(FALCO_DEMO::REGEX_ENGINE);

/* Align with sample defaults (can be overridden via env) */
#define DEFAULT_WORKQ_DEPTH 8
#define DEFAULT_MATCH_MEMPOOL 8
#define DEFAULT_CHUNK_COUNT 1

#define ENV_WORKQ_DEPTH "DPU_REGEX_WORKQ_DEPTH"
#define ENV_MATCH_MEMPOOL "DPU_REGEX_MATCH_MEMPOOL"
#define ENV_CHUNK_COUNT "DPU_REGEX_CHUNK_COUNT"

#define ENV_ASYNC_SLOTS "DPU_REGEX_ASYNC_SLOTS"
#define ENV_ALLOW_BATCHING "DPU_REGEX_ALLOW_BATCHING"
#define ENV_ENABLE_TIMING "DPU_REGEX_ENABLE_TIMING"

/* -------------------------------------------------------------------------- */
/*                         Performance Timing Stats                           */
/* -------------------------------------------------------------------------- */

#include <stdatomic.h>

struct dpu_regex_timing_stats {
    _Atomic uint64_t buf_acquire_ns;        /* doca_buf_inventory_buf_by_addr total time */
    _Atomic uint64_t buf_acquire_count;     /* number of calls */
    _Atomic uint64_t workq_submit_ns;       /* doca_workq_submit total time */
    _Atomic uint64_t workq_submit_count;    /* number of submits */
    _Atomic uint64_t workq_retrieve_ns;     /* doca_workq_progress_retrieve total time */
    _Atomic uint64_t workq_retrieve_count;  /* number of retrieve calls */
    _Atomic uint64_t nanosleep_ns;          /* nanosleep total time */
    _Atomic uint64_t nanosleep_count;       /* number of sleeps */
    _Atomic uint64_t job_size_sum;          /* total bytes submitted */
    _Atomic uint64_t job_count;             /* number of jobs */
    _Atomic uint64_t search_ns;             /* total search time */
    _Atomic uint64_t search_count;          /* number of search calls */
};

/* Global timing stats (atomic for multi-threaded safety) */
static struct dpu_regex_timing_stats g_timing_stats = {0};
static _Atomic int g_timing_enabled = -1; /* -1 = not checked, 0 = disabled, 1 = enabled */

static inline int timing_is_enabled(void)
{
    int val = atomic_load(&g_timing_enabled);
    if (val < 0) {
        const char *env = getenv(ENV_ENABLE_TIMING);
        val = (env != NULL && env[0] == '1') ? 1 : 0;
        atomic_store(&g_timing_enabled, val);
    }
    return val;
}

static inline uint64_t monotonic_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

#define TIMING_START(var) uint64_t var##_start = timing_is_enabled() ? monotonic_ns() : 0
#define TIMING_END(var, field) do { \
    if (timing_is_enabled()) { \
        atomic_fetch_add(&g_timing_stats.field, (monotonic_ns() - var##_start)); \
    } \
} while(0)
#define TIMING_COUNT(field) do { \
    if (timing_is_enabled()) { \
        atomic_fetch_add(&g_timing_stats.field, 1); \
    } \
} while(0)
#define TIMING_ADD(field, val) do { \
    if (timing_is_enabled()) { \
        atomic_fetch_add(&g_timing_stats.field, (val)); \
    } \
} while(0)

/* Print timing statistics */
void dpu_regex_print_timing_stats(void)
{
    if (!timing_is_enabled()) {
        DOCA_LOG_INFO("Timing stats disabled. Set DPU_REGEX_ENABLE_TIMING=1 to enable.");
        return;
    }

    uint64_t search_ns = atomic_load(&g_timing_stats.search_ns);
    uint64_t search_count = atomic_load(&g_timing_stats.search_count);
    uint64_t buf_acquire_ns = atomic_load(&g_timing_stats.buf_acquire_ns);
    uint64_t buf_acquire_count = atomic_load(&g_timing_stats.buf_acquire_count);
    uint64_t workq_submit_ns = atomic_load(&g_timing_stats.workq_submit_ns);
    uint64_t workq_submit_count = atomic_load(&g_timing_stats.workq_submit_count);
    uint64_t workq_retrieve_ns = atomic_load(&g_timing_stats.workq_retrieve_ns);
    uint64_t workq_retrieve_count = atomic_load(&g_timing_stats.workq_retrieve_count);
    uint64_t nanosleep_ns = atomic_load(&g_timing_stats.nanosleep_ns);
    uint64_t nanosleep_count = atomic_load(&g_timing_stats.nanosleep_count);
    uint64_t job_size_sum = atomic_load(&g_timing_stats.job_size_sum);
    uint64_t job_count = atomic_load(&g_timing_stats.job_count);

    double total_ms = search_ns / 1000000.0;
    double buf_ms = buf_acquire_ns / 1000000.0;
    double submit_ms = workq_submit_ns / 1000000.0;
    double retrieve_ms = workq_retrieve_ns / 1000000.0;
    double sleep_ms = nanosleep_ns / 1000000.0;

    DOCA_LOG_INFO("=== DPU Regex Timing Breakdown ===");
    DOCA_LOG_INFO("Total search time:    %10.3f ms (%lu calls)", total_ms, (unsigned long)search_count);
    DOCA_LOG_INFO("├─ buf_acquire:       %10.3f ms (%5.2f%%) [calls: %lu, avg: %.2f us]",
                  buf_ms, total_ms > 0 ? buf_ms / total_ms * 100 : 0,
                  (unsigned long)buf_acquire_count,
                  buf_acquire_count > 0 ? buf_acquire_ns / 1000.0 / buf_acquire_count : 0);
    DOCA_LOG_INFO("├─ workq_submit:      %10.3f ms (%5.2f%%) [calls: %lu, avg: %.2f us]",
                  submit_ms, total_ms > 0 ? submit_ms / total_ms * 100 : 0,
                  (unsigned long)workq_submit_count,
                  workq_submit_count > 0 ? workq_submit_ns / 1000.0 / workq_submit_count : 0);
    DOCA_LOG_INFO("├─ workq_retrieve:    %10.3f ms (%5.2f%%) [calls: %lu, avg: %.2f us]",
                  retrieve_ms, total_ms > 0 ? retrieve_ms / total_ms * 100 : 0,
                  (unsigned long)workq_retrieve_count,
                  workq_retrieve_count > 0 ? workq_retrieve_ns / 1000.0 / workq_retrieve_count : 0);
    DOCA_LOG_INFO("└─ nanosleep:         %10.3f ms (%5.2f%%) [calls: %lu]",
                  sleep_ms, total_ms > 0 ? sleep_ms / total_ms * 100 : 0,
                  (unsigned long)nanosleep_count);
    DOCA_LOG_INFO("Job stats: %lu jobs, %lu bytes total, avg %.1f bytes/job",
                  (unsigned long)job_count, (unsigned long)job_size_sum,
                  job_count > 0 ? (double)job_size_sum / job_count : 0);
}

/* Reset timing statistics */
void dpu_regex_reset_timing_stats(void)
{
    atomic_store(&g_timing_stats.buf_acquire_ns, 0);
    atomic_store(&g_timing_stats.buf_acquire_count, 0);
    atomic_store(&g_timing_stats.workq_submit_ns, 0);
    atomic_store(&g_timing_stats.workq_submit_count, 0);
    atomic_store(&g_timing_stats.workq_retrieve_ns, 0);
    atomic_store(&g_timing_stats.workq_retrieve_count, 0);
    atomic_store(&g_timing_stats.nanosleep_ns, 0);
    atomic_store(&g_timing_stats.nanosleep_count, 0);
    atomic_store(&g_timing_stats.job_size_sum, 0);
    atomic_store(&g_timing_stats.job_count, 0);
    atomic_store(&g_timing_stats.search_ns, 0);
    atomic_store(&g_timing_stats.search_count, 0);
}

/* Get allow_batching setting from environment - DISABLED due to DOCA flush requirements */
static int get_allow_batching(void)
{
    /* Batching is disabled because some DOCA versions require additional flush
     * semantics when batching is enabled, which can cause hangs.
     * Keep this function for future use when flush is properly implemented.
     */
    (void)ENV_ALLOW_BATCHING; /* suppress unused warning */
    return 0;
}

/* -------------------------------------------------------------------------- */
/*                           Match list helper API                            */
/* -------------------------------------------------------------------------- */

/* Parse unsigned integers from env vars while enforcing sane limits. */
static uint32_t
parse_env_u32(const char *name, uint32_t default_value, uint32_t min_value, uint32_t max_value)
{
    const char *env = getenv(name);
    if (env == NULL)
        return default_value;

    char *endptr = NULL;
    unsigned long parsed = strtoul(env, &endptr, 10);
    if (endptr == env || *endptr != '\0')
        return default_value;

    if (parsed < min_value)
        return min_value;
    if (parsed > max_value)
        return max_value;
    return (uint32_t)parsed;
}

/* Load runtime configuration knobs from environment variables. */
static void
regex_engine_load_config(struct dpu_regex_engine *eng)
{
    eng->config.workq_depth = parse_env_u32(ENV_WORKQ_DEPTH, DEFAULT_WORKQ_DEPTH, 1, 64);
    eng->config.matches_mempool_size =
        parse_env_u32(ENV_MATCH_MEMPOOL, DEFAULT_MATCH_MEMPOOL, 1, 1024);
    eng->config.chunk_count = parse_env_u32(ENV_CHUNK_COUNT, DEFAULT_CHUNK_COUNT, 1, 64);
}

static uint32_t regex_engine_get_async_slots(const struct dpu_regex_engine *eng)
{
    uint32_t def_slots = DEFAULT_WORKQ_DEPTH;
    if (eng != NULL && eng->config.workq_depth != 0)
        def_slots = eng->config.workq_depth;
    return parse_env_u32(ENV_ASYNC_SLOTS, def_slots, 1, 64);
}

void dpu_match_list_init(struct dpu_match_list *lst)
{
    lst->items = NULL;
    lst->count = 0;
    lst->cap = 0;
}

/* Reset list length but keep allocated capacity for reuse. */
void dpu_match_list_reset(struct dpu_match_list *lst)
{
    lst->count = 0;
}

void dpu_match_list_free(struct dpu_match_list *lst)
{
    free(lst->items);
    lst->items = NULL;
    lst->count = 0;
    lst->cap = 0;
}

void dpu_match_list_push(struct dpu_match_list *lst, int rule_id, size_t start, size_t length)
{
    if (lst->count == lst->cap) {
        size_t new_cap = lst->cap == 0 ? 16 : lst->cap * 2;
        void *p = realloc(lst->items, new_cap * sizeof(struct dpu_regex_match_entry));
        if (p == NULL)
            return;
        lst->items = (struct dpu_regex_match_entry *)p;
        lst->cap = new_cap;
    }
    lst->items[lst->count].rule_id = rule_id;
    lst->items[lst->count].start_offset = start;
    lst->items[lst->count].length = length;
    lst->count++;
}

/* -------------------------------------------------------------------------- */
/*                       Engine lifetime helper routines                      */
/* -------------------------------------------------------------------------- */

/* Init timing stats (atomic for multi-threaded safety) */
static _Atomic uint64_t g_init_total_ns = 0;
static _Atomic uint64_t g_init_count = 0;
static _Atomic uint64_t g_init_open_device_ns = 0;
static _Atomic uint64_t g_init_regex_create_ns = 0;
static _Atomic uint64_t g_init_rules_load_ns = 0;
static _Atomic uint64_t g_init_mmap_ns = 0;
static _Atomic uint64_t g_init_ctx_start_ns = 0;
static _Atomic uint64_t g_init_workq_ns = 0;

/* Print init timing statistics */
void dpu_regex_print_init_stats(void)
{
    if (!timing_is_enabled()) {
        return;
    }

    uint64_t total = atomic_load(&g_init_total_ns);
    uint64_t count = atomic_load(&g_init_count);
    uint64_t open_dev = atomic_load(&g_init_open_device_ns);
    uint64_t regex_create = atomic_load(&g_init_regex_create_ns);
    uint64_t rules_load = atomic_load(&g_init_rules_load_ns);
    uint64_t mmap = atomic_load(&g_init_mmap_ns);
    uint64_t ctx_start = atomic_load(&g_init_ctx_start_ns);
    uint64_t workq = atomic_load(&g_init_workq_ns);

    double total_ms = total / 1000000.0;

    DOCA_LOG_INFO("=== DPU Regex Init Timing ===");
    DOCA_LOG_INFO("Total init time:      %10.3f ms (%lu engines)", total_ms, (unsigned long)count);
    DOCA_LOG_INFO("├─ open_device:       %10.3f ms (%5.2f%%) [avg: %.2f ms]",
                  open_dev / 1000000.0, total > 0 ? open_dev * 100.0 / total : 0,
                  count > 0 ? open_dev / 1000000.0 / count : 0);
    DOCA_LOG_INFO("├─ regex_create:      %10.3f ms (%5.2f%%) [avg: %.2f ms]",
                  regex_create / 1000000.0, total > 0 ? regex_create * 100.0 / total : 0,
                  count > 0 ? regex_create / 1000000.0 / count : 0);
    DOCA_LOG_INFO("├─ rules_load:        %10.3f ms (%5.2f%%) [avg: %.2f ms]",
                  rules_load / 1000000.0, total > 0 ? rules_load * 100.0 / total : 0,
                  count > 0 ? rules_load / 1000000.0 / count : 0);
    DOCA_LOG_INFO("├─ mmap_setup:        %10.3f ms (%5.2f%%) [avg: %.2f ms]",
                  mmap / 1000000.0, total > 0 ? mmap * 100.0 / total : 0,
                  count > 0 ? mmap / 1000000.0 / count : 0);
    DOCA_LOG_INFO("├─ ctx_start:         %10.3f ms (%5.2f%%) [avg: %.2f ms]",
                  ctx_start / 1000000.0, total > 0 ? ctx_start * 100.0 / total : 0,
                  count > 0 ? ctx_start / 1000000.0 / count : 0);
    DOCA_LOG_INFO("└─ workq_create:      %10.3f ms (%5.2f%%) [avg: %.2f ms]",
                  workq / 1000000.0, total > 0 ? workq * 100.0 / total : 0,
                  count > 0 ? workq / 1000000.0 / count : 0);
}

/* Build all DOCA objects needed to run regex searches on the provided device. */
static doca_error_t regex_engine_init_internals(struct dpu_regex_engine *eng)
{
    doca_error_t result;
    uint64_t init_start = timing_is_enabled() ? monotonic_ns() : 0;

    /* Find device by PCI */
    uint64_t step_start = timing_is_enabled() ? monotonic_ns() : 0;
    result = open_doca_device_with_pci(eng->pci_addr, NULL, &eng->dev);
    if (timing_is_enabled()) {
        atomic_fetch_add(&g_init_open_device_ns, monotonic_ns() - step_start);
    }
    if (result != DOCA_SUCCESS) {
        DOCA_LOG_ERR("No device matching PCI address %s", eng->pci_addr);
        return result;
    }

    /* Create regex instance and bind device */
    step_start = timing_is_enabled() ? monotonic_ns() : 0;
    result = doca_regex_create(&eng->doca_regex);
    if (result != DOCA_SUCCESS) {
        DOCA_LOG_ERR("Unable to create RegEx instance: %s", doca_get_error_string(result));
        return result;
    }

    result = doca_ctx_dev_add(doca_regex_as_ctx(eng->doca_regex), eng->dev);
    if (result != DOCA_SUCCESS) {
        DOCA_LOG_ERR("Unable to set device on RegEx ctx: %s", doca_get_error_string(result));
        return result;
    }

    /* Matches mempool per workq (sample uses 8, now tunable) */
    result = doca_regex_set_workq_matches_memory_pool_size(eng->doca_regex,
                                                           eng->config.matches_mempool_size);
    if (result != DOCA_SUCCESS) {
        DOCA_LOG_ERR("Unable to set matches mempool size: %s", doca_get_error_string(result));
        return result;
    }
    if (timing_is_enabled()) {
        atomic_fetch_add(&g_init_regex_create_ns, monotonic_ns() - step_start);
    }

    /* Program rules */
    step_start = timing_is_enabled() ? monotonic_ns() : 0;
    result = doca_regex_set_hardware_compiled_rules(eng->doca_regex, eng->rules_binary, eng->rules_binary_len);
    if (timing_is_enabled()) {
        atomic_fetch_add(&g_init_rules_load_ns, monotonic_ns() - step_start);
    }
    if (result != DOCA_SUCCESS) {
        DOCA_LOG_ERR("Unable to program compiled rules: %s", doca_get_error_string(result));
        return result;
    }

    /* Buffer inventory: size should match workq depth to avoid buffer starvation */
    step_start = timing_is_enabled() ? monotonic_ns() : 0;
    uint32_t inventory_size = eng->config.workq_depth;
    if (inventory_size == 0)
        inventory_size = 1;
    result = doca_buf_inventory_create(NULL, inventory_size, DOCA_BUF_EXTENSION_NONE, &eng->buf_inv);
    if (result != DOCA_SUCCESS) {
        DOCA_LOG_ERR("Unable to create buffer inventory: %s", doca_get_error_string(result));
        return result;
    }
    result = doca_buf_inventory_start(eng->buf_inv);
    if (result != DOCA_SUCCESS) {
        DOCA_LOG_ERR("Unable to start buffer inventory: %s", doca_get_error_string(result));
        return result;
    }

    /* Memory map over the entire data buffer */
    result = doca_mmap_create(NULL, &eng->mmap);
    if (result != DOCA_SUCCESS) {
        DOCA_LOG_ERR("Unable to create mmap: %s", doca_get_error_string(result));
        return result;
    }
    result = doca_mmap_dev_add(eng->mmap, eng->dev);
    if (result != DOCA_SUCCESS) {
        DOCA_LOG_ERR("Unable to add device to mmap: %s", doca_get_error_string(result));
        return result;
    }
    result = doca_mmap_set_memrange(eng->mmap, eng->data_buffer, eng->data_buffer_len);
    if (result != DOCA_SUCCESS) {
        DOCA_LOG_ERR("Unable to set mmap memrange: %s", doca_get_error_string(result));
        return result;
    }
    result = doca_mmap_start(eng->mmap);
    if (result != DOCA_SUCCESS) {
        DOCA_LOG_ERR("Unable to start mmap: %s", doca_get_error_string(result));
        return result;
    }
    if (timing_is_enabled()) {
        atomic_fetch_add(&g_init_mmap_ns, monotonic_ns() - step_start);
    }

    /* Start regex ctx and workq */
    step_start = timing_is_enabled() ? monotonic_ns() : 0;
    result = doca_ctx_start(doca_regex_as_ctx(eng->doca_regex));
    if (timing_is_enabled()) {
        atomic_fetch_add(&g_init_ctx_start_ns, monotonic_ns() - step_start);
    }
    if (result != DOCA_SUCCESS) {
        DOCA_LOG_ERR("Unable to start RegEx ctx: %s", doca_get_error_string(result));
        return result;
    }

    step_start = timing_is_enabled() ? monotonic_ns() : 0;
    result = doca_workq_create(eng->config.workq_depth, &eng->workq);
    if (result != DOCA_SUCCESS) {
        DOCA_LOG_ERR("Unable to create workq: %s", doca_get_error_string(result));
        return result;
    }

    result = doca_ctx_workq_add(doca_regex_as_ctx(eng->doca_regex), eng->workq);
    if (result != DOCA_SUCCESS) {
        DOCA_LOG_ERR("Unable to attach workq: %s", doca_get_error_string(result));
        return result;
    }
    if (timing_is_enabled()) {
        atomic_fetch_add(&g_init_workq_ns, monotonic_ns() - step_start);
        atomic_fetch_add(&g_init_total_ns, monotonic_ns() - init_start);
        atomic_fetch_add(&g_init_count, 1);
    }

    return DOCA_SUCCESS;
}

/* Public constructor that wires user buffers + compiled rules into the engine. */
doca_error_t dpu_regex_engine_init(struct dpu_regex_engine *eng,
                                   const char *pci_addr,
                                   char *rules_binary,
                                   size_t rules_binary_len,
                                   char *data_buffer,
                                   size_t data_buffer_len)
{
    if (eng == NULL || pci_addr == NULL || rules_binary == NULL || rules_binary_len == 0 ||
        data_buffer == NULL || data_buffer_len == 0)
        return DOCA_ERROR_INVALID_VALUE;

    memset(eng, 0, sizeof(*eng));
    regex_engine_load_config(eng);
    eng->pci_addr = pci_addr;
    eng->rules_binary = rules_binary;
    eng->rules_binary_len = rules_binary_len;
    eng->data_buffer = data_buffer;
    eng->data_buffer_len = data_buffer_len;

    return regex_engine_init_internals(eng);
}

doca_error_t dpu_regex_engine_init_owned_buffer(struct dpu_regex_engine *eng,
                                               const char *pci_addr,
                                               char *rules_binary,
                                               size_t rules_binary_len,
                                               size_t max_input_len,
                                               uint32_t slot_count)
{
    if (eng == NULL || pci_addr == NULL || rules_binary == NULL || rules_binary_len == 0)
        return DOCA_ERROR_INVALID_VALUE;
    if (max_input_len == 0)
        return DOCA_ERROR_INVALID_VALUE;

    memset(eng, 0, sizeof(*eng));
    regex_engine_load_config(eng);
    eng->pci_addr = pci_addr;
    eng->rules_binary = rules_binary;
    eng->rules_binary_len = rules_binary_len;

    if (slot_count == 0)
        slot_count = regex_engine_get_async_slots(eng);
    if (slot_count > eng->config.workq_depth)
        slot_count = eng->config.workq_depth;
    if (slot_count == 0)
        slot_count = 1;

    eng->owned_slot_size = max_input_len;
    eng->owned_slot_count = slot_count;
    eng->owned_buffer_len = max_input_len * (size_t)slot_count;

    const size_t aligned_len = (eng->owned_buffer_len + 63) & ~((size_t)63);
    eng->owned_buffer = (char *)aligned_alloc(64, aligned_len);
    if (eng->owned_buffer == NULL)
        return DOCA_ERROR_NO_MEMORY;
    memset(eng->owned_buffer, 0, aligned_len);

    eng->data_buffer = eng->owned_buffer;
    eng->data_buffer_len = aligned_len;

    doca_error_t rc = regex_engine_init_internals(eng);
    if (rc != DOCA_SUCCESS) {
        free(eng->owned_buffer);
        eng->owned_buffer = NULL;
        eng->owned_buffer_len = 0;
        eng->owned_slot_size = 0;
        eng->owned_slot_count = 0;
        return rc;
    }

    return DOCA_SUCCESS;
}

/* Internal context that mirrors the NVIDIA sample (enqueue/dequeue helpers). */
struct regex_search_ctx {
    struct dpu_regex_engine *eng;
    struct dpu_match_list *out;
    char *data_ptr;
    size_t len;
    size_t chunk_len;
    uint32_t max_chunks;
    size_t remaining_bytes;
    uint32_t nb_enqueued;
    uint32_t nb_dequeued;
    struct doca_regex_search_result *results;
    struct doca_buf **chunk_bufs;
    size_t *chunk_offsets;
    struct doca_regex_job_search job;
    struct timespec sleep_ts;
    doca_error_t last_err;
    bool uses_tls_scratch;
};

/* Thread-local scratch buffers to avoid per-search malloc/free overhead.
 * This matters a lot for Falco-style workloads where many tiny strings are
 * compared repeatedly.
 */
struct regex_search_tls_scratch {
    struct doca_regex_search_result *results;
    struct doca_buf **chunk_bufs;
    size_t *chunk_offsets;
    uint32_t cap_chunks;
};

static __thread struct regex_search_tls_scratch g_regex_tls_scratch;

/* Release any buffers or bookkeeping allocations inside the search ctx. */
static void regex_search_ctx_cleanup(struct regex_search_ctx *ctx)
{
    if (ctx == NULL)
        return;
    if (ctx->chunk_bufs != NULL) {
        for (uint32_t i = 0; i < ctx->max_chunks; ++i) {
            if (ctx->chunk_bufs[i] != NULL)
                doca_buf_refcount_rm(ctx->chunk_bufs[i], NULL);
        }
    }
    if (!ctx->uses_tls_scratch) {
        free(ctx->results);
        free(ctx->chunk_bufs);
        free(ctx->chunk_offsets);
    }
    ctx->results = NULL;
    ctx->chunk_bufs = NULL;
    ctx->chunk_offsets = NULL;
}

static doca_error_t regex_search_tls_ensure(uint32_t need_chunks)
{
    if (need_chunks == 0)
        need_chunks = 1;

    if (g_regex_tls_scratch.cap_chunks >= need_chunks &&
        g_regex_tls_scratch.results != NULL &&
        g_regex_tls_scratch.chunk_bufs != NULL &&
        g_regex_tls_scratch.chunk_offsets != NULL) {
        return DOCA_SUCCESS;
    }

    const uint32_t new_cap = need_chunks;
    void *new_results = realloc(g_regex_tls_scratch.results, new_cap * sizeof(*g_regex_tls_scratch.results));
    if (new_results == NULL)
        return DOCA_ERROR_NO_MEMORY;
    g_regex_tls_scratch.results = (struct doca_regex_search_result *)new_results;

    void *new_bufs = realloc(g_regex_tls_scratch.chunk_bufs, new_cap * sizeof(*g_regex_tls_scratch.chunk_bufs));
    if (new_bufs == NULL)
        return DOCA_ERROR_NO_MEMORY;
    g_regex_tls_scratch.chunk_bufs = (struct doca_buf **)new_bufs;

    void *new_offsets = realloc(g_regex_tls_scratch.chunk_offsets, new_cap * sizeof(*g_regex_tls_scratch.chunk_offsets));
    if (new_offsets == NULL)
        return DOCA_ERROR_NO_MEMORY;
    g_regex_tls_scratch.chunk_offsets = (size_t *)new_offsets;

    g_regex_tls_scratch.cap_chunks = new_cap;
    return DOCA_SUCCESS;
}

/* Prepare bookkeeping for chunked search submission/dequeue. */
static doca_error_t regex_search_ctx_init(struct regex_search_ctx *ctx,
                                          struct dpu_regex_engine *eng,
                                          char *data_ptr,
                                          size_t len,
                                          struct dpu_match_list *out)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->eng = eng;
    ctx->out = out;
    ctx->data_ptr = data_ptr;
    ctx->len = len;
    ctx->max_chunks = eng->config.chunk_count;
    if (ctx->max_chunks == 0)
        ctx->max_chunks = 1;
    if (ctx->max_chunks > eng->config.workq_depth)
        ctx->max_chunks = eng->config.workq_depth;
    if (ctx->max_chunks > len)
        ctx->max_chunks = (uint32_t)len;
    if (ctx->max_chunks == 0)
        ctx->max_chunks = 1;
    ctx->chunk_len = (ctx->max_chunks == 1) ? len : (len + ctx->max_chunks - 1) / ctx->max_chunks;
    ctx->remaining_bytes = len;
    ctx->sleep_ts.tv_sec = 0;
    ctx->sleep_ts.tv_nsec = 10 * 1000;
    ctx->last_err = DOCA_SUCCESS;

    /* Allocate per-thread scratch once and reuse for all searches. */
    doca_error_t tls_res = regex_search_tls_ensure(ctx->max_chunks);
    if (tls_res != DOCA_SUCCESS)
        return tls_res;
    ctx->uses_tls_scratch = true;
    ctx->results = g_regex_tls_scratch.results;
    ctx->chunk_bufs = g_regex_tls_scratch.chunk_bufs;
    ctx->chunk_offsets = g_regex_tls_scratch.chunk_offsets;
    memset(ctx->results, 0, ctx->max_chunks * sizeof(*ctx->results));
    memset(ctx->chunk_bufs, 0, ctx->max_chunks * sizeof(*ctx->chunk_bufs));
    memset(ctx->chunk_offsets, 0, ctx->max_chunks * sizeof(*ctx->chunk_offsets));

    memset(&ctx->job, 0, sizeof(ctx->job));
    ctx->job.base.type = DOCA_REGEX_JOB_SEARCH;
    ctx->job.base.ctx = doca_regex_as_ctx(eng->doca_regex);
    ctx->job.rule_group_ids[0] = 1;
    ctx->job.allow_batching = get_allow_batching();

    return DOCA_SUCCESS;
}

/* Drop the doca_buf reference for the chunk after completion. */
static void regex_search_release_chunk(struct regex_search_ctx *ctx, size_t chunk_index)
{
    if (chunk_index < ctx->max_chunks && ctx->chunk_bufs[chunk_index] != NULL) {
        doca_buf_refcount_rm(ctx->chunk_bufs[chunk_index], NULL);
        ctx->chunk_bufs[chunk_index] = NULL;
    }
}

/* Translate DOCA match structures into the lightweight dpu_match_list. */
static void regex_search_report_matches(struct regex_search_ctx *ctx,
                                        size_t chunk_index,
                                        struct doca_event *event)
{
    struct doca_regex_search_result * const result =
        (struct doca_regex_search_result *)event->result.ptr;
    if (result == NULL || result->num_matches == 0)
        return;

    size_t chunk_abs_offset = 0;
    if (chunk_index < ctx->max_chunks)
        chunk_abs_offset = ctx->chunk_offsets[chunk_index];

    struct doca_regex_match *match = result->matches;
    while (match != NULL) {
        size_t start_rel = chunk_abs_offset + match->match_start;
        dpu_match_list_push(ctx->out, match->rule_id, start_rel, match->length);

        struct doca_regex_match *to_release = match;
        match = match->next;
        doca_regex_mempool_put_obj(result->matches_mempool, to_release);
    }
}

/* Schedule the next chunk on the work queue if resources are available. */
static int regex_search_enqueue_job(struct regex_search_ctx *ctx)
{
    if (ctx->remaining_bytes == 0)
        return 0;

    uint32_t nb_free = 0;
    doca_buf_inventory_get_num_free_elements(ctx->eng->buf_inv, &nb_free);
    if (nb_free == 0)
        return 0;

    const size_t job_size = (ctx->chunk_len < ctx->remaining_bytes) ? ctx->chunk_len : ctx->remaining_bytes;
    const size_t chunk_offset = ctx->len - ctx->remaining_bytes;

    /* Timing: measure buf_acquire */
    TIMING_START(buf_acquire);
    struct doca_buf *buf = NULL;
    doca_error_t res = doca_buf_inventory_buf_by_addr(ctx->eng->buf_inv, ctx->eng->mmap,
                                                      ctx->data_ptr + chunk_offset,
                                                      job_size, &buf);
    TIMING_END(buf_acquire, buf_acquire_ns);
    TIMING_COUNT(buf_acquire_count);

    if (res != DOCA_SUCCESS) {
        DOCA_LOG_ERR("doca_buf_inventory_buf_by_addr failed: %s", doca_get_error_string(res));
        ctx->last_err = res;
        return -1;
    }

    /* Ensure the job scans the intended slice address. */
    doca_buf_set_data(buf, ctx->data_ptr + chunk_offset, job_size);

    const uint32_t chunk_index = ctx->nb_enqueued;
    if (chunk_index >= ctx->max_chunks) {
        DOCA_LOG_ERR("Exceeded max chunk slots (%u)", ctx->max_chunks);
        doca_buf_refcount_rm(buf, NULL);
        ctx->last_err = DOCA_ERROR_NO_MEMORY;
        return -1;
    }

    ctx->job.buffer = buf;
    ctx->job.result = &ctx->results[chunk_index];
    ctx->job.base.user_data.u64 = chunk_index;
    ctx->chunk_offsets[chunk_index] = chunk_offset;

    /* Timing: measure workq_submit */
    TIMING_START(submit);
    res = doca_workq_submit(ctx->eng->workq, (struct doca_job *)&ctx->job);
    TIMING_END(submit, workq_submit_ns);
    TIMING_COUNT(workq_submit_count);

    if (res == DOCA_ERROR_NO_MEMORY) {
        // DOCA_LOG_INFO("Work queue full, will try dequeue");
        doca_buf_refcount_rm(buf, NULL);
        return 0; /* workq full, caller will try dequeue */
    }
    if (res != DOCA_SUCCESS) {
        DOCA_LOG_ERR("doca_workq_submit failed: %s", doca_get_error_string(res));
        doca_buf_refcount_rm(buf, NULL);
        ctx->last_err = res;
        return -1;
    }

    /* Timing: track job size */
    TIMING_ADD(job_size_sum, job_size);
    TIMING_COUNT(job_count);

    ctx->chunk_bufs[chunk_index] = buf;
    ctx->remaining_bytes -= job_size;
    return 1;
}

/* Drain completed jobs from the work queue and harvest matches. */
static int regex_search_dequeue_job(struct regex_search_ctx *ctx)
{
    int nb_dequeued = 0;
    struct doca_event event = {0};

    for (;;) {
        /* Timing: measure workq_retrieve */
        TIMING_START(retrieve);
        doca_error_t res = doca_workq_progress_retrieve(ctx->eng->workq, &event,
                                                        DOCA_WORKQ_RETRIEVE_FLAGS_NONE);
        TIMING_END(retrieve, workq_retrieve_ns);
        TIMING_COUNT(workq_retrieve_count);

        if (res == DOCA_SUCCESS) {
            size_t chunk_index = (size_t)event.user_data.u64;
            if (chunk_index >= ctx->max_chunks) {
                DOCA_LOG_ERR("Invalid completion slot %zu", chunk_index);
                ctx->last_err = DOCA_ERROR_INVALID_VALUE;
                return -1;
            }
            regex_search_release_chunk(ctx, chunk_index);
            regex_search_report_matches(ctx, chunk_index, &event);
            ++nb_dequeued;
        } else if (res == DOCA_ERROR_AGAIN) {
            break;
        } else {
            DOCA_LOG_ERR("doca_workq_progress_retrieve error: %s", doca_get_error_string(res));
            ctx->last_err = res;
            return -1;
        }
    }

    return nb_dequeued;
}

/* Run a synchronous regex search over the given buffer and collect matches. */
doca_error_t dpu_regex_engine_search(struct dpu_regex_engine *eng,
                                     char *data_ptr,
                                     size_t len,
                                     struct dpu_match_list *out)
{
    if (eng == NULL || data_ptr == NULL || len == 0 || out == NULL)
        return DOCA_ERROR_INVALID_VALUE;

    /* Timing: measure total search time */
    TIMING_START(search);

    dpu_match_list_reset(out);

    struct regex_search_ctx ctx;
    doca_error_t init_res = regex_search_ctx_init(&ctx, eng, data_ptr, len, out);
    if (init_res != DOCA_SUCCESS) {
        TIMING_END(search, search_ns);
        TIMING_COUNT(search_count);
        return init_res;
    }

    doca_error_t final_status = DOCA_SUCCESS;

    do {
        int ret = regex_search_enqueue_job(&ctx);
        if (ret < 0) {
            final_status = (ctx.last_err != DOCA_SUCCESS) ? ctx.last_err : DOCA_ERROR_IO_FAILED;
            break;
        }
        ctx.nb_enqueued += (uint32_t)ret;

        ret = regex_search_dequeue_job(&ctx);
        if (ret < 0) {
            final_status = (ctx.last_err != DOCA_SUCCESS) ? ctx.last_err : DOCA_ERROR_IO_FAILED;
            break;
        }
        ctx.nb_dequeued += (uint32_t)ret;

        if (ctx.remaining_bytes > 0 && ret == 0 && ctx.nb_enqueued == ctx.nb_dequeued) {
            /* Timing: measure nanosleep */
            TIMING_START(sleep);
            nanosleep(&ctx.sleep_ts, &ctx.sleep_ts);
            TIMING_END(sleep, nanosleep_ns);
            TIMING_COUNT(nanosleep_count);
        }

    } while (ctx.remaining_bytes > 0 || ctx.nb_dequeued != ctx.nb_enqueued);

    regex_search_ctx_cleanup(&ctx);

    TIMING_END(search, search_ns);
    TIMING_COUNT(search_count);

    return final_status;
}

/* -------------------------------------------------------------------------- */
/*                               Async registry                               */
/* -------------------------------------------------------------------------- */

struct async_slot_state {
    bool in_use;
    uint64_t user_key;
    struct doca_regex_search_result result;
    struct doca_regex_job_search job;
    struct doca_buf *buf;
};

struct async_registry_entry {
    struct dpu_regex_engine *eng;
    struct async_slot_state *slots;
    uint32_t slot_count;
};

static struct async_registry_entry g_async_reg[16];

static struct async_registry_entry *async_reg_get(struct dpu_regex_engine *eng)
{
    for (size_t i = 0; i < sizeof(g_async_reg) / sizeof(g_async_reg[0]); ++i) {
        if (g_async_reg[i].eng == eng)
            return &g_async_reg[i];
    }
    return NULL;
}

static void async_slot_init_job(struct dpu_regex_engine *eng, struct async_slot_state *slot)
{
    memset(&slot->job, 0, sizeof(slot->job));
    slot->job.base.type = DOCA_REGEX_JOB_SEARCH;
    slot->job.base.ctx = doca_regex_as_ctx(eng->doca_regex);
    slot->job.rule_group_ids[0] = 1;
    /* Keep behavior aligned with the known-working synchronous path.
     * Some DOCA versions require additional flush semantics when batching is enabled.
     * Can be overridden via DPU_REGEX_ALLOW_BATCHING=1 environment variable.
     */
    slot->job.allow_batching = get_allow_batching();
}

static struct async_registry_entry *async_reg_put(struct dpu_regex_engine *eng, uint32_t slot_count)
{
    struct async_registry_entry *e = async_reg_get(eng);
    if (e != NULL)
        return e;
    for (size_t i = 0; i < sizeof(g_async_reg) / sizeof(g_async_reg[0]); ++i) {
        if (g_async_reg[i].eng == NULL) {
            g_async_reg[i].eng = eng;
            g_async_reg[i].slot_count = slot_count;
            g_async_reg[i].slots = (struct async_slot_state *)calloc(slot_count, sizeof(struct async_slot_state));
            if (g_async_reg[i].slots == NULL) {
                g_async_reg[i].eng = NULL;
                g_async_reg[i].slot_count = 0;
                return NULL;
            }
            for (uint32_t s = 0; s < slot_count; ++s)
                async_slot_init_job(eng, &g_async_reg[i].slots[s]);
            return &g_async_reg[i];
        }
    }
    return NULL;
}

static void async_reg_remove(struct dpu_regex_engine *eng)
{
    for (size_t i = 0; i < sizeof(g_async_reg) / sizeof(g_async_reg[0]); ++i) {
        if (g_async_reg[i].eng == eng) {
            free(g_async_reg[i].slots);
            g_async_reg[i].slots = NULL;
            g_async_reg[i].slot_count = 0;
            g_async_reg[i].eng = NULL;
            return;
        }
    }
}

doca_error_t dpu_regex_engine_submit(struct dpu_regex_engine *eng,
                                    const void *data,
                                    size_t len,
                                    uint64_t user_key)
{
    if (eng == NULL || data == NULL || len == 0)
        return DOCA_ERROR_INVALID_VALUE;
    if (eng->owned_buffer == NULL || eng->owned_slot_size == 0 || eng->owned_slot_count == 0)
        return DOCA_ERROR_INVALID_VALUE;

    struct async_registry_entry *reg = async_reg_get(eng);
    if (reg == NULL) {
        reg = async_reg_put(eng, eng->owned_slot_count);
        if (reg == NULL)
            return DOCA_ERROR_NO_MEMORY;
    }

    if (len > eng->owned_slot_size)
        len = eng->owned_slot_size;

    uint32_t slot_idx = UINT32_MAX;
    for (uint32_t i = 0; i < reg->slot_count; ++i) {
        if (!reg->slots[i].in_use) {
            slot_idx = i;
            break;
        }
    }
    if (slot_idx == UINT32_MAX)
        return DOCA_ERROR_AGAIN;

    struct async_slot_state *slot = &reg->slots[slot_idx];
    const size_t offset = (size_t)slot_idx * eng->owned_slot_size;
    memcpy(eng->owned_buffer + offset, data, len);

    struct doca_buf *buf = NULL;
    doca_error_t res = doca_buf_inventory_buf_by_addr(eng->buf_inv, eng->mmap,
                                                      eng->owned_buffer + offset,
                                                      len, &buf);
    if (res != DOCA_SUCCESS)
        return res;
    /* Ensure the job scans the intended slot slice address. */
    doca_buf_set_data(buf, eng->owned_buffer + offset, len);

    memset(&slot->result, 0, sizeof(slot->result));
    slot->job.buffer = buf;
    slot->job.result = &slot->result;
    slot->job.base.user_data.u64 = (uint64_t)slot_idx;

    res = doca_workq_submit(eng->workq, (struct doca_job *)&slot->job);
    if (res == DOCA_ERROR_NO_MEMORY) {
        doca_buf_refcount_rm(buf, NULL);
        return DOCA_ERROR_AGAIN;
    }
    if (res != DOCA_SUCCESS) {
        doca_buf_refcount_rm(buf, NULL);
        return res;
    }

    slot->in_use = true;
    slot->user_key = user_key;
    slot->buf = buf;
    return DOCA_SUCCESS;
}

doca_error_t dpu_regex_engine_poll_one(struct dpu_regex_engine *eng,
                                      uint64_t *out_key,
                                      struct dpu_match_list *out_matches)
{
    if (eng == NULL || out_key == NULL || out_matches == NULL)
        return DOCA_ERROR_INVALID_VALUE;
    if (eng->owned_buffer == NULL || eng->owned_slot_count == 0)
        return DOCA_ERROR_INVALID_VALUE;

    struct async_registry_entry *reg = async_reg_get(eng);
    if (reg == NULL)
        return DOCA_ERROR_AGAIN;

    struct doca_event event = {0};
    doca_error_t res = doca_workq_progress_retrieve(eng->workq, &event, DOCA_WORKQ_RETRIEVE_FLAGS_NONE);
    if (res == DOCA_ERROR_AGAIN)
        return DOCA_ERROR_AGAIN;
    if (res != DOCA_SUCCESS)
        return res;

    const uint32_t slot_idx = (uint32_t)event.user_data.u64;
    if (slot_idx >= reg->slot_count)
        return DOCA_ERROR_INVALID_VALUE;
    struct async_slot_state *slot = &reg->slots[slot_idx];
    if (!slot->in_use)
        return DOCA_ERROR_INVALID_VALUE;

    dpu_match_list_reset(out_matches);
    struct doca_regex_search_result * const result =
        (struct doca_regex_search_result *)event.result.ptr;
    if (result != NULL && result->num_matches != 0) {
        struct doca_regex_match *match = result->matches;
        while (match != NULL) {
            dpu_match_list_push(out_matches, match->rule_id, match->match_start, match->length);
            struct doca_regex_match *to_release = match;
            match = match->next;
            doca_regex_mempool_put_obj(result->matches_mempool, to_release);
        }
    }

    *out_key = slot->user_key;

    if (slot->buf != NULL) {
        doca_buf_refcount_rm(slot->buf, NULL);
        slot->buf = NULL;
    }
    slot->in_use = false;
    slot->user_key = 0;
    return DOCA_SUCCESS;
}

/* Tear down all DOCA resources owned by the engine. */
void dpu_regex_engine_destroy(struct dpu_regex_engine *eng)
{
    if (eng == NULL) return;

    async_reg_remove(eng);

    if (eng->workq != NULL && eng->doca_regex != NULL)
        doca_ctx_workq_rm(doca_regex_as_ctx(eng->doca_regex), eng->workq);
    if (eng->workq != NULL)
        doca_workq_destroy(eng->workq);
    eng->workq = NULL;

    if (eng->doca_regex != NULL) {
        doca_ctx_stop(doca_regex_as_ctx(eng->doca_regex));
        doca_regex_destroy(eng->doca_regex);
        eng->doca_regex = NULL;
    }

    if (eng->mmap != NULL) {
        doca_mmap_destroy(eng->mmap);
        eng->mmap = NULL;
    }
    if (eng->buf_inv != NULL) {
        doca_buf_inventory_stop(eng->buf_inv);
        doca_buf_inventory_destroy(eng->buf_inv);
        eng->buf_inv = NULL;
    }
    if (eng->dev != NULL) {
        doca_dev_close(eng->dev);
        eng->dev = NULL;
    }

    if (eng->owned_buffer != NULL) {
        free(eng->owned_buffer);
        eng->owned_buffer = NULL;
        eng->owned_buffer_len = 0;
        eng->owned_slot_size = 0;
        eng->owned_slot_count = 0;
    }
}
