#include "falco/sinsp/sinsp_dpu_regex_runtime.h"

#include <doca_log.h>

#include <errno.h>
#include <filesystem>
#include <fstream>
#include <atomic>
#include <condition_variable>
#include <mutex>
#include <memory>
#include <sstream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <cstring>
#include <cstdlib>
#include <deque>
#include <algorithm>
#include <thread>
#include <chrono>

#include "accel/doca_regex/dpu_regex_engine.h"

DOCA_LOG_REGISTER(FALCO_DEMO::SINSP_DPU_REGEX);

// -----------------------------------------------------------------------------
// Runtime Timing Stats (outside DPU engine)
// -----------------------------------------------------------------------------

static inline uint64_t runtime_monotonic_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

struct dpu_runtime_timing_stats {
    std::atomic<uint64_t> memcpy_ns{0};
    std::atomic<uint64_t> memcpy_count{0};
    std::atomic<uint64_t> memcpy_bytes{0};
    std::atomic<uint64_t> lock_wait_ns{0};
    std::atomic<uint64_t> lock_count{0};
    std::atomic<uint64_t> cache_lookup_ns{0};
    std::atomic<uint64_t> cache_lookup_count{0};
    std::atomic<uint64_t> cache_hit_count{0};
    std::atomic<uint64_t> cache_miss_count{0};
    std::atomic<uint64_t> result_process_ns{0};
    std::atomic<uint64_t> result_process_count{0};
    std::atomic<uint64_t> hash_ns{0};
    std::atomic<uint64_t> hash_count{0};
    // New timing stats for previously untracked operations
    std::atomic<uint64_t> lru_touch_ns{0};
    std::atomic<uint64_t> lru_touch_count{0};
    std::atomic<uint64_t> lru_evict_ns{0};
    std::atomic<uint64_t> lru_evict_count{0};
    std::atomic<uint64_t> field_lookup_ns{0};
    std::atomic<uint64_t> field_lookup_count{0};
    std::atomic<uint64_t> binary_search_ns{0};
    std::atomic<uint64_t> binary_search_count{0};
};
static dpu_runtime_timing_stats g_runtime_timing;
static std::atomic<int> g_runtime_timing_enabled{-1};

static inline bool runtime_timing_is_enabled(void)
{
    int val = g_runtime_timing_enabled.load(std::memory_order_relaxed);
    if (val < 0) {
        const char *env = std::getenv("DPU_REGEX_ENABLE_TIMING");
        val = (env != nullptr && env[0] == '1') ? 1 : 0;
        g_runtime_timing_enabled.store(val, std::memory_order_relaxed);
    }
    return val == 1;
}

void dpu_runtime_print_timing_stats(void)
{
    if (!runtime_timing_is_enabled()) {
        return;
    }

    uint64_t memcpy_ns = g_runtime_timing.memcpy_ns.load();
    uint64_t memcpy_count = g_runtime_timing.memcpy_count.load();
    uint64_t memcpy_bytes = g_runtime_timing.memcpy_bytes.load();
    uint64_t lock_wait_ns = g_runtime_timing.lock_wait_ns.load();
    uint64_t lock_count = g_runtime_timing.lock_count.load();
    uint64_t cache_lookup_ns = g_runtime_timing.cache_lookup_ns.load();
    uint64_t cache_lookup_count = g_runtime_timing.cache_lookup_count.load();
    uint64_t cache_hit_count = g_runtime_timing.cache_hit_count.load();
    uint64_t cache_miss_count = g_runtime_timing.cache_miss_count.load();
    uint64_t result_process_ns = g_runtime_timing.result_process_ns.load();
    uint64_t result_process_count = g_runtime_timing.result_process_count.load();
    uint64_t hash_ns = g_runtime_timing.hash_ns.load();
    uint64_t hash_count = g_runtime_timing.hash_count.load();

    DOCA_LOG_INFO("=== DPU Runtime Timing (outside engine) ===");
    DOCA_LOG_INFO("memcpy:        %10.3f ms (%lu calls, %lu bytes, avg %.1f bytes)",
                  memcpy_ns / 1000000.0,
                  (unsigned long)memcpy_count,
                  (unsigned long)memcpy_bytes,
                  memcpy_count > 0 ? (double)memcpy_bytes / memcpy_count : 0);
    DOCA_LOG_INFO("lock_wait:     %10.3f ms (%lu calls, avg %.2f us)",
                  lock_wait_ns / 1000000.0,
                  (unsigned long)lock_count,
                  lock_count > 0 ? lock_wait_ns / 1000.0 / lock_count : 0);
    DOCA_LOG_INFO("hash_calc:     %10.3f ms (%lu calls, avg %.2f us)",
                  hash_ns / 1000000.0,
                  (unsigned long)hash_count,
                  hash_count > 0 ? hash_ns / 1000.0 / hash_count : 0);
    DOCA_LOG_INFO("cache_lookup:  %10.3f ms (%lu calls, hits: %lu, misses: %lu)",
                  cache_lookup_ns / 1000000.0,
                  (unsigned long)cache_lookup_count,
                  (unsigned long)cache_hit_count,
                  (unsigned long)cache_miss_count);
    DOCA_LOG_INFO("result_proc:   %10.3f ms (%lu calls)",
                  result_process_ns / 1000000.0,
                  (unsigned long)result_process_count);

    // New timing stats
    uint64_t lru_touch_ns = g_runtime_timing.lru_touch_ns.load();
    uint64_t lru_touch_count = g_runtime_timing.lru_touch_count.load();
    uint64_t lru_evict_ns = g_runtime_timing.lru_evict_ns.load();
    uint64_t lru_evict_count = g_runtime_timing.lru_evict_count.load();
    uint64_t field_lookup_ns = g_runtime_timing.field_lookup_ns.load();
    uint64_t field_lookup_count = g_runtime_timing.field_lookup_count.load();
    uint64_t binary_search_ns = g_runtime_timing.binary_search_ns.load();
    uint64_t binary_search_count = g_runtime_timing.binary_search_count.load();

    DOCA_LOG_INFO("lru_touch:     %10.3f ms (%lu calls, avg %.2f us)",
                  lru_touch_ns / 1000000.0,
                  (unsigned long)lru_touch_count,
                  lru_touch_count > 0 ? lru_touch_ns / 1000.0 / lru_touch_count : 0);
    DOCA_LOG_INFO("lru_evict:     %10.3f ms (%lu calls, avg %.2f us)",
                  lru_evict_ns / 1000000.0,
                  (unsigned long)lru_evict_count,
                  lru_evict_count > 0 ? lru_evict_ns / 1000.0 / lru_evict_count : 0);
    DOCA_LOG_INFO("field_lookup:  %10.3f ms (%lu calls, avg %.2f us)",
                  field_lookup_ns / 1000000.0,
                  (unsigned long)field_lookup_count,
                  field_lookup_count > 0 ? field_lookup_ns / 1000.0 / field_lookup_count : 0);
    DOCA_LOG_INFO("binary_search: %10.3f ms (%lu calls, avg %.2f us)",
                  binary_search_ns / 1000000.0,
                  (unsigned long)binary_search_count,
                  binary_search_count > 0 ? binary_search_ns / 1000.0 / binary_search_count : 0);

    uint64_t total_ns = memcpy_ns + lock_wait_ns + hash_ns + cache_lookup_ns + result_process_ns +
                        lru_touch_ns + lru_evict_ns + field_lookup_ns + binary_search_ns;
    DOCA_LOG_INFO("Total runtime overhead: %.3f ms", total_ns / 1000000.0);
}

void dpu_runtime_reset_timing_stats(void)
{
    g_runtime_timing.memcpy_ns.store(0);
    g_runtime_timing.memcpy_count.store(0);
    g_runtime_timing.memcpy_bytes.store(0);
    g_runtime_timing.lock_wait_ns.store(0);
    g_runtime_timing.lock_count.store(0);
    g_runtime_timing.cache_lookup_ns.store(0);
    g_runtime_timing.cache_lookup_count.store(0);
    g_runtime_timing.cache_hit_count.store(0);
    g_runtime_timing.cache_miss_count.store(0);
    g_runtime_timing.result_process_ns.store(0);
    g_runtime_timing.result_process_count.store(0);
    g_runtime_timing.hash_ns.store(0);
    g_runtime_timing.hash_count.store(0);
    g_runtime_timing.lru_touch_ns.store(0);
    g_runtime_timing.lru_touch_count.store(0);
    g_runtime_timing.lru_evict_ns.store(0);
    g_runtime_timing.lru_evict_count.store(0);
    g_runtime_timing.field_lookup_ns.store(0);
    g_runtime_timing.field_lookup_count.store(0);
    g_runtime_timing.binary_search_ns.store(0);
    g_runtime_timing.binary_search_count.store(0);
}

/*
 * Thread-safe bridge between libsinsp regex filters and the DOCA DPU regex
 * engine. Patterns are collected on the host and compiled once rxpc produces
 * hardware-ready binaries.
 */

// -----------------------------------------------------------------------------
// Runtime state
// -----------------------------------------------------------------------------

struct sinsp_dpu_regex_runtime {
    std::string pci_addr;
    std::string work_dir;
    size_t scratch_size;

    // Shared engine initialized eagerly at build() time.
    std::vector<char> scratch_buffer;
    struct dpu_regex_engine engine;
    bool engine_ready = false;
    std::mutex engine_mtx;

    std::unordered_map<std::string, int> pattern_index;
    std::vector<std::pair<int, std::string>> patterns;
    std::vector<char> rules_binary;

    // Tagged mode may need to be split into multiple compiled DB shards due to
    // hardware resource limits. When tagged_mode=true we use tagged_engines.
    std::vector<dpu_regex_engine> tagged_engines;
    std::vector<std::vector<char>> tagged_binaries;
    bool tagged_engines_ready = false;
    std::atomic<bool> built{false};
    bool warned_register_after_build = false;
    int next_rule_id = 10000;
    std::string compiled_base;
    std::mutex mtx;

    // Direction-B field mode
    struct field_engine {
        std::string field;
        std::string binary_path;
        std::vector<char> rules_binary;
        std::vector<char> scratch_buffer;
        struct dpu_regex_engine engine;
        bool ready = false;

        // Protects search() usage for this field engine.
        std::shared_ptr<std::mutex> engine_mtx;
        // Protects lazy initialization (read binary + init engine).
        std::shared_ptr<std::mutex> init_mtx;
    };

    bool field_mode = false;
    bool tagged_mode = false;
    std::string field_binary_dir;
    std::unordered_map<std::string, field_engine> field_engines;
    std::unordered_map<std::string, int> key_to_rule_id;
    std::unordered_map<std::string, std::string> field_to_tag;
    std::unordered_map<int, std::vector<int>> tagged_rule_aliases;

    // Async tagged-mode prefetcher (single background worker).
    struct async_tagged_state;
    std::unique_ptr<async_tagged_state> async_tagged;

    // Best-effort metrics for debugging DPU effectiveness.
    struct metrics_state {
        std::atomic<uint64_t> tagged_prefetch_calls{0};
        std::atomic<uint64_t> tagged_prefetch_async_accepted{0};
        std::atomic<uint64_t> tagged_prefetch_threadcache_fallback{0};

        std::atomic<uint64_t> tagged_try_calls{0};
        std::atomic<uint64_t> tagged_peek_calls{0};
        std::atomic<uint64_t> tagged_ready_immediate{0};
        std::atomic<uint64_t> tagged_ready_after_wait{0};
        std::atomic<uint64_t> tagged_not_ready{0};
        std::atomic<uint64_t> tagged_allow_enqueue_on_miss{0};

        std::atomic<uint64_t> async_enqueue_dedup_ready{0};
        std::atomic<uint64_t> async_enqueue_dedup_inflight{0};
        std::atomic<uint64_t> async_enqueue_new{0};

        std::atomic<uint64_t> async_submit_ok{0};
        std::atomic<uint64_t> async_submit_again{0};
        std::atomic<uint64_t> async_submit_err{0};
        std::atomic<uint64_t> async_poll_ok{0};
        std::atomic<uint64_t> async_ready_inserts{0};

        std::atomic<uint64_t> async_queue_peak{0};
        std::atomic<uint64_t> async_inflight_peak{0};
        std::atomic<uint64_t> async_ready_peak{0};
    } metrics;

    sinsp_dpu_regex_runtime() = default;
    ~sinsp_dpu_regex_runtime() = default;
};

struct sinsp_dpu_regex_runtime::async_tagged_state {
    sinsp_dpu_regex_runtime *parent = nullptr;
    bool enabled = false;
    bool stop = false;
    std::thread worker;
    std::mutex mtx;
    std::condition_variable cv;

    // DOCA engine with owned buffer pool; worker is the sole user.
    struct dpu_regex_engine engine;
    bool engine_ready = false;
    size_t slot_size = 0;

    struct req {
        uint64_t key = 0;
        std::string payload;
    };

    std::deque<req> queue;
    std::unordered_set<uint64_t> inflight;

    // Completed results cache (key -> sorted unique rule_ids)
    std::unordered_map<uint64_t, std::vector<int>> ready;
    std::deque<uint64_t> lru;
    size_t cache_max = 8192;

    // Wait budget used by try_match to avoid CPU double-compute.
    // 0 means never wait (immediate fallback).
    uint32_t wait_budget_us = 200;
};

static inline void atomic_max_u64(std::atomic<uint64_t> &dst, uint64_t v)
{
    uint64_t cur = dst.load(std::memory_order_relaxed);
    while (cur < v && !dst.compare_exchange_weak(cur, v, std::memory_order_relaxed)) {
        // cur updated by compare_exchange_weak
    }
}

static inline const std::string *lookup_tagged_field_tag(const sinsp_dpu_regex_runtime *rt, const char *field);

static bool env_flag_enabled(const char *name, bool def_value)
{
    const char *v = std::getenv(name);
    if (v == nullptr)
        return def_value;
    return (v[0] == '1');
}

static size_t env_size_t(const char *name, size_t def_value, size_t minv, size_t maxv)
{
    const char *env = std::getenv(name);
    if (env == nullptr || env[0] == '\0')
        return def_value;
    char *end = nullptr;
    unsigned long v = std::strtoul(env, &end, 10);
    if (end == env || *end != '\0')
        return def_value;
    if (v < minv)
        v = (unsigned long)minv;
    if (v > maxv)
        v = (unsigned long)maxv;
    return (size_t)v;
}

static void async_lru_touch(sinsp_dpu_regex_runtime::async_tagged_state *st, uint64_t key)
{
    if (st == nullptr)
        return;
    st->lru.push_back(key);
    while (st->ready.size() > st->cache_max && !st->lru.empty()) {
        uint64_t victim = st->lru.front();
        st->lru.pop_front();
        auto it = st->ready.find(victim);
        if (it == st->ready.end())
            continue;
        st->ready.erase(it);
    }
}

static uint64_t fnv1a64_seeded_bytes(uint64_t seed, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = seed;
    for (size_t i = 0; i < len; ++i) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static bool async_tagged_enqueue(sinsp_dpu_regex_runtime *rt, const char *field, const char *text, size_t len)
{
    if (rt == nullptr || rt->async_tagged == nullptr)
        return false;
    auto *st = rt->async_tagged.get();
    if (!st->enabled || !st->engine_ready)
        return false;
    if (field == nullptr || text == nullptr || len == 0)
        return false;

    const std::string *tag = lookup_tagged_field_tag(rt, field);
    if (tag == nullptr || tag->empty())
        return false;
    const size_t tag_len = tag->size();
    if (st->slot_size <= tag_len + 1)
        return false;
    const size_t max_value = st->slot_size - tag_len - 1;
    if (len > max_value)
        len = max_value;

    uint64_t seed = 1469598103934665603ULL;
    seed = fnv1a64_seeded_bytes(seed, tag->data(), tag_len);
    const uint64_t key = fnv1a64_seeded_bytes(seed, text, len) ^ ((uint64_t)len << 1);

    std::unique_lock<std::mutex> lk(st->mtx);
    if (st->ready.find(key) != st->ready.end()) {
        async_lru_touch(st, key);
        rt->metrics.async_enqueue_dedup_ready.fetch_add(1, std::memory_order_relaxed);
        return true;
    }
    if (st->inflight.find(key) != st->inflight.end()) {
        rt->metrics.async_enqueue_dedup_inflight.fetch_add(1, std::memory_order_relaxed);
        return true;
    }

    sinsp_dpu_regex_runtime::async_tagged_state::req r;
    r.key = key;
    r.payload.resize(tag_len + 1 + len);
    memcpy(r.payload.data(), tag->data(), tag_len);
    r.payload[tag_len] = 0x1e;
    memcpy(r.payload.data() + tag_len + 1, text, len);

    st->queue.push_back(std::move(r));
    rt->metrics.async_enqueue_new.fetch_add(1, std::memory_order_relaxed);
    atomic_max_u64(rt->metrics.async_queue_peak, (uint64_t)st->queue.size());
    atomic_max_u64(rt->metrics.async_inflight_peak, (uint64_t)st->inflight.size());
    atomic_max_u64(rt->metrics.async_ready_peak, (uint64_t)st->ready.size());
    st->cv.notify_one();
    return true;
}

static bool async_tagged_try_match(sinsp_dpu_regex_runtime *rt,
                                  const char *field,
                                  int rule_id,
                                  const char *text,
                                  size_t len,
                                  bool *out_ready,
                                  bool *out_match,
                                  bool allow_enqueue)
{
    if (out_ready)
        *out_ready = false;
    if (out_match)
        *out_match = false;
    if (rt == nullptr || rt->async_tagged == nullptr)
        return false;
    auto *st = rt->async_tagged.get();
    if (!st->enabled || !st->engine_ready)
        return false;
    if (field == nullptr || text == nullptr || len == 0)
        return false;

    const std::string *tag = lookup_tagged_field_tag(rt, field);
    if (tag == nullptr || tag->empty())
        return false;
    const size_t tag_len = tag->size();
    if (st->slot_size <= tag_len + 1)
        return false;
    const size_t max_value = st->slot_size - tag_len - 1;
    if (len > max_value)
        len = max_value;

    uint64_t seed = 1469598103934665603ULL;
    seed = fnv1a64_seeded_bytes(seed, tag->data(), tag_len);
    const uint64_t key = fnv1a64_seeded_bytes(seed, text, len) ^ ((uint64_t)len << 1);

    auto check_ready_locked = [&](std::unique_lock<std::mutex> &lk) -> bool {
        auto it = st->ready.find(key);
        if (it == st->ready.end())
            return false;
        async_lru_touch(st, key);
        if (out_ready)
            *out_ready = true;
        if (out_match)
            *out_match = std::binary_search(it->second.begin(), it->second.end(), rule_id);
        return true;
    };

    {
        std::unique_lock<std::mutex> lk(st->mtx);
        if (check_ready_locked(lk)) {
            rt->metrics.tagged_ready_immediate.fetch_add(1, std::memory_order_relaxed);
            return true;
        }

        const bool is_inflight = (st->inflight.find(key) != st->inflight.end());
        const uint32_t budget_us = st->wait_budget_us;
        if (is_inflight && budget_us > 0) {
            // We are going to wait for completion.
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::microseconds(budget_us);
            while (std::chrono::steady_clock::now() < deadline) {
                if (st->cv.wait_until(lk, deadline) == std::cv_status::timeout)
                    break;
                if (check_ready_locked(lk)) {
                    rt->metrics.tagged_ready_after_wait.fetch_add(1, std::memory_order_relaxed);
                    return true;
                }
            }
        }
    }

    // Not ready within budget. Optionally enqueue on-demand so future checks can hit.
    if (allow_enqueue) {
        rt->metrics.tagged_allow_enqueue_on_miss.fetch_add(1, std::memory_order_relaxed);
        (void)async_tagged_enqueue(rt, field, text, len);
    }
    rt->metrics.tagged_not_ready.fetch_add(1, std::memory_order_relaxed);
    return true;
}

static void async_tagged_worker_main(sinsp_dpu_regex_runtime::async_tagged_state *st)
{
    if (st == nullptr)
        return;

    sinsp_dpu_regex_runtime *rt = st->parent;

    struct dpu_match_list matches;
    dpu_match_list_init(&matches);

    while (true) {
        // If we're stopping, drop any pending work to avoid hanging shutdown.
        {
            std::lock_guard<std::mutex> lk(st->mtx);
            if (st->stop) {
                for (uint64_t key : st->inflight) {
                    st->ready[key] = std::vector<int>();
                    async_lru_touch(st, key);
                }
                st->inflight.clear();
                st->queue.clear();
                st->cv.notify_all();
                break;
            }
        }

        // Drain completions.
        for (;;) {
            uint64_t key = 0;
            doca_error_t rc = dpu_regex_engine_poll_one(&st->engine, &key, &matches);
            if (rc != DOCA_SUCCESS)
                break;

            if (rt != nullptr) {
                rt->metrics.async_poll_ok.fetch_add(1, std::memory_order_relaxed);
            }

            std::vector<int> rule_ids;
            rule_ids.reserve(matches.count);
            for (size_t i = 0; i < matches.count; ++i) {
                rule_ids.push_back(matches.items[i].rule_id);
            }
            std::sort(rule_ids.begin(), rule_ids.end());
            rule_ids.erase(std::unique(rule_ids.begin(), rule_ids.end()), rule_ids.end());

            {
                std::lock_guard<std::mutex> lk(st->mtx);
                st->inflight.erase(key);
                st->ready[key] = std::move(rule_ids);
                async_lru_touch(st, key);
                if (rt != nullptr) {
                    rt->metrics.async_ready_inserts.fetch_add(1, std::memory_order_relaxed);
                    atomic_max_u64(rt->metrics.async_queue_peak, (uint64_t)st->queue.size());
                    atomic_max_u64(rt->metrics.async_inflight_peak, (uint64_t)st->inflight.size());
                    atomic_max_u64(rt->metrics.async_ready_peak, (uint64_t)st->ready.size());
                }
                st->cv.notify_all();
            }
            dpu_match_list_reset(&matches);
        }

        sinsp_dpu_regex_runtime::async_tagged_state::req r;
        bool have_req = false;
        {
            std::unique_lock<std::mutex> lk(st->mtx);
            if (st->stop && st->queue.empty() && st->inflight.empty())
                break;
            if (st->queue.empty()) {
                st->cv.wait_for(lk, std::chrono::microseconds(200));
            }
            if (!st->queue.empty()) {
                r = std::move(st->queue.front());
                st->queue.pop_front();
                st->inflight.insert(r.key);
                have_req = true;
            }
        }

        if (!have_req)
            continue;

        doca_error_t rc = dpu_regex_engine_submit(&st->engine, r.payload.data(), r.payload.size(), r.key);
        if (rc == DOCA_ERROR_AGAIN) {
            if (rt != nullptr) {
                rt->metrics.async_submit_again.fetch_add(1, std::memory_order_relaxed);
            }
            // WorkQ/slots full; requeue and retry after a short pause.
            std::unique_lock<std::mutex> lk(st->mtx);
            st->inflight.erase(r.key);
            st->queue.push_front(std::move(r));
            if (rt != nullptr) {
                atomic_max_u64(rt->metrics.async_queue_peak, (uint64_t)st->queue.size());
                atomic_max_u64(rt->metrics.async_inflight_peak, (uint64_t)st->inflight.size());
                atomic_max_u64(rt->metrics.async_ready_peak, (uint64_t)st->ready.size());
            }
            lk.unlock();
            std::this_thread::sleep_for(std::chrono::microseconds(100));
            continue;
        }

        if (rc != DOCA_SUCCESS) {
            if (rt != nullptr) {
                rt->metrics.async_submit_err.fetch_add(1, std::memory_order_relaxed);
            }
            // Treat as a completed miss.
            std::lock_guard<std::mutex> lk(st->mtx);
            st->inflight.erase(r.key);
            st->ready[r.key] = std::vector<int>();
            async_lru_touch(st, r.key);
            if (rt != nullptr) {
                rt->metrics.async_ready_inserts.fetch_add(1, std::memory_order_relaxed);
                atomic_max_u64(rt->metrics.async_queue_peak, (uint64_t)st->queue.size());
                atomic_max_u64(rt->metrics.async_inflight_peak, (uint64_t)st->inflight.size());
                atomic_max_u64(rt->metrics.async_ready_peak, (uint64_t)st->ready.size());
            }
        } else {
            if (rt != nullptr) {
                rt->metrics.async_submit_ok.fetch_add(1, std::memory_order_relaxed);
            }
        }
    }

    dpu_match_list_free(&matches);
}

static void maybe_start_async_tagged_prefetcher(sinsp_dpu_regex_runtime *rt)
{
    if (rt == nullptr)
        return;
    if (!rt->tagged_mode || !rt->tagged_engines_ready)
        return;

    const bool enabled = env_flag_enabled("FALCO_DPU_REGEX_ASYNC_TAGGED", true);
    if (!enabled)
        return;
    if (rt->tagged_binaries.empty() || rt->tagged_engines.size() != 1) {
        DOCA_LOG_WARN("Async tagged prefetch disabled (requires exactly 1 tagged shard; shards=%zu)",
                      rt->tagged_engines.size());
        return;
    }

    rt->async_tagged.reset(new sinsp_dpu_regex_runtime::async_tagged_state());
    auto *st = rt->async_tagged.get();
    st->parent = rt;
    st->enabled = true;
    st->cache_max = env_size_t("DPU_REGEX_ASYNC_TAGGED_CACHE", 8192, 64, 262144);
    st->wait_budget_us = (uint32_t)env_size_t("FALCO_DPU_REGEX_TRY_WAIT_US", 200, 0, 5000);

    memset(&st->engine, 0, sizeof(st->engine));
    const uint32_t slot_count = (uint32_t)env_size_t("DPU_REGEX_ASYNC_SLOTS", 0, 0, 65535);
    doca_error_t rc = dpu_regex_engine_init_owned_buffer(&st->engine,
                                                         rt->pci_addr.c_str(),
                                                         rt->tagged_binaries[0].data(),
                                                         rt->tagged_binaries[0].size(),
                                                         rt->scratch_size,
                                                         slot_count);
    if (rc != DOCA_SUCCESS) {
        DOCA_LOG_WARN("Async tagged prefetch init failed: %s", doca_get_error_string(rc));
        rt->async_tagged.reset();
        return;
    }
    st->engine_ready = true;
    st->slot_size = st->engine.owned_slot_size;

    st->worker = std::thread(async_tagged_worker_main, st);
    DOCA_LOG_INFO("Async tagged prefetch enabled (cache=%zu, slot_size=%zu)", st->cache_max, st->slot_size);
}

static inline const std::string *lookup_tagged_field_tag(const sinsp_dpu_regex_runtime *rt, const char *field)
{
    if (rt == nullptr || field == nullptr || field[0] == '\0')
        return nullptr;
    auto it = rt->field_to_tag.find(field);
    if (it == rt->field_to_tag.end())
        return nullptr;
    return &it->second;
}

// Per-thread cache of scan results. The engine itself is shared and initialized
// eagerly during build().
// Optimized with intrusive doubly-linked list for O(1) LRU operations.
struct dpu_regex_thread_cache {
    // Cache entry with intrusive LRU list pointers
    struct cache_entry {
        uint64_t key;
        std::vector<int> rule_ids;
        cache_entry *prev = nullptr;
        cache_entry *next = nullptr;
    };

    // Hash map: key -> entry pointer
    std::unordered_map<uint64_t, cache_entry*> cache;

    // Intrusive doubly-linked list for LRU (head = most recent, tail = least recent)
    cache_entry *lru_head = nullptr;
    cache_entry *lru_tail = nullptr;

    // Pre-allocated entry pool to avoid per-entry allocations
    std::vector<cache_entry> entry_pool;
    cache_entry *free_list = nullptr;
    size_t pool_size = 0;

    size_t cache_max = 2048;

    // Field engine lookup cache (pointer -> index)
    std::unordered_map<const char*, sinsp_dpu_regex_runtime::field_engine*> field_ptr_cache;

    // Pre-computed field hash seeds cache
    std::unordered_map<const char*, uint64_t> field_hash_seed_cache;

    static uint32_t parse_env_u32(const char *name, uint32_t def, uint32_t minv, uint32_t maxv)
    {
        const char *env = getenv(name);
        if (env == nullptr)
            return def;
        char *end = nullptr;
        unsigned long v = strtoul(env, &end, 10);
        if (end == env || *end != '\0')
            return def;
        if (v < minv)
            return minv;
        if (v > maxv)
            return maxv;
        return (uint32_t)v;
    }

    static size_t get_cache_max()
    {
        // Prefer the new name, but keep compatibility with the old async cache knob.
        if (getenv("DPU_REGEX_CACHE") != nullptr)
            return (size_t)parse_env_u32("DPU_REGEX_CACHE", 2048, 64, 131072);
        return (size_t)parse_env_u32("DPU_REGEX_ASYNC_CACHE", 2048, 64, 131072);
    }

    static uint64_t fnv1a64(const void *data, size_t len)
    {
        const uint8_t *p = (const uint8_t *)data;
        uint64_t h = 1469598103934665603ULL;
        for (size_t i = 0; i < len; ++i) {
            h ^= (uint64_t)p[i];
            h *= 1099511628211ULL;
        }
        return h;
    }

    void ensure_pool_initialized()
    {
        if (pool_size == 0) {
            pool_size = cache_max;
            entry_pool.resize(pool_size);
            // Build free list
            for (size_t i = 0; i < pool_size; ++i) {
                entry_pool[i].next = (i + 1 < pool_size) ? &entry_pool[i + 1] : nullptr;
            }
            free_list = &entry_pool[0];
        }
    }

    cache_entry* alloc_entry()
    {
        ensure_pool_initialized();
        if (free_list == nullptr) {
            // Pool exhausted, evict one
            evict_one();
        }
        if (free_list == nullptr) {
            return nullptr;  // Should not happen
        }
        cache_entry *e = free_list;
        free_list = e->next;
        e->prev = nullptr;
        e->next = nullptr;
        return e;
    }

    void free_entry(cache_entry *e)
    {
        e->rule_ids.clear();
        e->prev = nullptr;
        e->next = free_list;
        free_list = e;
    }

    // O(1) move entry to head of LRU list
    void lru_touch(cache_entry *e)
    {
        uint64_t start = runtime_timing_is_enabled() ? runtime_monotonic_ns() : 0;

        if (e == lru_head) {
            // Already at head
            if (runtime_timing_is_enabled()) {
                g_runtime_timing.lru_touch_ns.fetch_add(runtime_monotonic_ns() - start, std::memory_order_relaxed);
                g_runtime_timing.lru_touch_count.fetch_add(1, std::memory_order_relaxed);
            }
            return;
        }

        // Remove from current position
        if (e->prev) e->prev->next = e->next;
        if (e->next) e->next->prev = e->prev;
        if (e == lru_tail) lru_tail = e->prev;

        // Insert at head
        e->prev = nullptr;
        e->next = lru_head;
        if (lru_head) lru_head->prev = e;
        lru_head = e;
        if (lru_tail == nullptr) lru_tail = e;

        if (runtime_timing_is_enabled()) {
            g_runtime_timing.lru_touch_ns.fetch_add(runtime_monotonic_ns() - start, std::memory_order_relaxed);
            g_runtime_timing.lru_touch_count.fetch_add(1, std::memory_order_relaxed);
        }
    }

    // O(1) evict least recently used entry
    void evict_one()
    {
        uint64_t start = runtime_timing_is_enabled() ? runtime_monotonic_ns() : 0;

        if (lru_tail == nullptr) {
            return;
        }

        cache_entry *victim = lru_tail;

        // Remove from LRU list
        lru_tail = victim->prev;
        if (lru_tail) lru_tail->next = nullptr;
        if (lru_head == victim) lru_head = nullptr;

        // Remove from hash map
        cache.erase(victim->key);

        // Return to free list
        free_entry(victim);

        if (runtime_timing_is_enabled()) {
            g_runtime_timing.lru_evict_ns.fetch_add(runtime_monotonic_ns() - start, std::memory_order_relaxed);
            g_runtime_timing.lru_evict_count.fetch_add(1, std::memory_order_relaxed);
        }
    }

    void evict_if_needed()
    {
        while (cache.size() > cache_max) {
            evict_one();
        }
    }

    // Insert new entry into cache
    cache_entry* insert_entry(uint64_t key, std::vector<int> &&rule_ids)
    {
        cache_entry *e = alloc_entry();
        if (e == nullptr) return nullptr;

        e->key = key;
        e->rule_ids = std::move(rule_ids);

        // Insert into hash map
        cache[key] = e;

        // Insert at head of LRU list
        e->prev = nullptr;
        e->next = lru_head;
        if (lru_head) lru_head->prev = e;
        lru_head = e;
        if (lru_tail == nullptr) lru_tail = e;

        evict_if_needed();
        return e;
    }

    // Lookup entry by key
    cache_entry* lookup(uint64_t key)
    {
        auto it = cache.find(key);
        if (it == cache.end()) return nullptr;
        return it->second;
    }

    // Fast field engine lookup with pointer caching
    sinsp_dpu_regex_runtime::field_engine* get_field_engine_fast(
        sinsp_dpu_regex_runtime *rt, const char *field)
    {
        uint64_t start = runtime_timing_is_enabled() ? runtime_monotonic_ns() : 0;

        // Check pointer cache first
        auto ptr_it = field_ptr_cache.find(field);
        if (ptr_it != field_ptr_cache.end()) {
            if (runtime_timing_is_enabled()) {
                g_runtime_timing.field_lookup_ns.fetch_add(runtime_monotonic_ns() - start, std::memory_order_relaxed);
                g_runtime_timing.field_lookup_count.fetch_add(1, std::memory_order_relaxed);
            }
            return ptr_it->second;
        }

        // Fall back to string lookup
        auto fe_it = rt->field_engines.find(field);
        if (fe_it == rt->field_engines.end()) {
            if (runtime_timing_is_enabled()) {
                g_runtime_timing.field_lookup_ns.fetch_add(runtime_monotonic_ns() - start, std::memory_order_relaxed);
                g_runtime_timing.field_lookup_count.fetch_add(1, std::memory_order_relaxed);
            }
            return nullptr;
        }

        // Cache the pointer for future lookups
        field_ptr_cache[field] = &fe_it->second;

        if (runtime_timing_is_enabled()) {
            g_runtime_timing.field_lookup_ns.fetch_add(runtime_monotonic_ns() - start, std::memory_order_relaxed);
            g_runtime_timing.field_lookup_count.fetch_add(1, std::memory_order_relaxed);
        }
        return &fe_it->second;
    }

    // Get pre-computed hash seed for field (with caching)
    uint64_t get_field_hash_seed(sinsp_dpu_regex_runtime *rt, const char *field)
    {
        // Check cache first
        auto it = field_hash_seed_cache.find(field);
        if (it != field_hash_seed_cache.end()) {
            return it->second;
        }

        // Compute and cache
        uint64_t seed = 1469598103934665603ULL;
        seed = fnv1a64_seeded(seed, field, strlen(field));
        field_hash_seed_cache[field] = seed;
        return seed;
    }

    static uint64_t fnv1a64_seeded(uint64_t seed, const void *data, size_t len)
    {
        const uint8_t *p = (const uint8_t *)data;
        uint64_t h = seed;
        for (size_t i = 0; i < len; ++i) {
            h ^= (uint64_t)p[i];
            h *= 1099511628211ULL;
        }
        return h;
    }

    bool scan_and_cache_single_engine(sinsp_dpu_regex_runtime *rt, const char *text, size_t len, uint64_t key)
    {
        if (rt == nullptr || text == nullptr || len == 0)
            return false;
        if (!rt->engine_ready)
            return false;

        if (len > rt->scratch_size)
            len = rt->scratch_size;

        struct dpu_match_list matches;
        dpu_match_list_init(&matches);

        std::vector<int> ids;
        ids.reserve(256);

        doca_error_t rc;
        {
            std::lock_guard<std::mutex> lock(rt->engine_mtx);
            memcpy(rt->scratch_buffer.data(), text, len);
            rc = dpu_regex_engine_search(&rt->engine, rt->scratch_buffer.data(), len, &matches);
        }

        if (rc == DOCA_SUCCESS) {
            ids.reserve(matches.count);
            for (size_t i = 0; i < matches.count; ++i)
                ids.push_back(matches.items[i].rule_id);
            std::sort(ids.begin(), ids.end());
            ids.erase(std::unique(ids.begin(), ids.end()), ids.end());
        }
        dpu_match_list_free(&matches);

        if (rc != DOCA_SUCCESS)
            return false;

        insert_entry(key, std::move(ids));
        return true;
    }

    bool scan_and_cache_tagged_single_engine(sinsp_dpu_regex_runtime *rt,
                                             const char *field,
                                             const char *text,
                                             size_t len,
                                             uint64_t key)
    {
        if (rt == nullptr || field == nullptr || text == nullptr || len == 0)
            return false;
        if (!rt->tagged_engines_ready)
            return false;

        const std::string *tag = lookup_tagged_field_tag(rt, field);
        if (tag == nullptr || tag->empty())
            return false;
        const size_t tag_len = tag->size();
        if (rt->scratch_size <= tag_len + 1)
            return false;

        // Ensure prefix fits; truncate value if needed.
        const size_t max_value = rt->scratch_size - tag_len - 1;
        if (len > max_value)
            len = max_value;

        std::vector<int> ids;
        ids.reserve(256);

        // Compose: <tag> \x1e <value>
        const size_t total_len = tag_len + 1 + len;

        doca_error_t rc = DOCA_SUCCESS;
        {
            std::lock_guard<std::mutex> lock(rt->engine_mtx);
            memcpy(rt->scratch_buffer.data(), tag->data(), tag_len);
            rt->scratch_buffer[tag_len] = 0x1e;
            memcpy(rt->scratch_buffer.data() + tag_len + 1, text, len);

            for (auto &eng : rt->tagged_engines) {
                struct dpu_match_list matches;
                dpu_match_list_init(&matches);
                rc = dpu_regex_engine_search(&eng, rt->scratch_buffer.data(), total_len, &matches);
                if (rc == DOCA_SUCCESS) {
                    ids.reserve(ids.size() + matches.count);
                    for (size_t i = 0; i < matches.count; ++i)
                        ids.push_back(matches.items[i].rule_id);
                }
                dpu_match_list_free(&matches);
                if (rc != DOCA_SUCCESS)
                    break;
            }
        }

        if (rc != DOCA_SUCCESS)
            return false;

        std::sort(ids.begin(), ids.end());
        ids.erase(std::unique(ids.begin(), ids.end()), ids.end());

        insert_entry(key, std::move(ids));
        return true;
    }

    bool scan_and_cache_field_engine(sinsp_dpu_regex_runtime *rt,
                                    sinsp_dpu_regex_runtime::field_engine *fe,
                                    const char *text,
                                    size_t len,
                                    uint64_t key)
    {
        if (rt == nullptr || fe == nullptr || text == nullptr || len == 0)
            return false;
        if (!fe->ready)
            return false;

        if (len > rt->scratch_size)
            len = rt->scratch_size;

        struct dpu_match_list matches;
        dpu_match_list_init(&matches);

        std::vector<int> ids;
        ids.reserve(256);

        doca_error_t rc;
        {
            if (!fe->engine_mtx) {
                dpu_match_list_free(&matches);
                return false;
            }
            // Timing: lock acquisition
            uint64_t lock_start = runtime_timing_is_enabled() ? runtime_monotonic_ns() : 0;
            std::lock_guard<std::mutex> lock(*fe->engine_mtx);
            if (runtime_timing_is_enabled()) {
                uint64_t lock_end = runtime_monotonic_ns();
                g_runtime_timing.lock_wait_ns.fetch_add(lock_end - lock_start, std::memory_order_relaxed);
                g_runtime_timing.lock_count.fetch_add(1, std::memory_order_relaxed);
            }

            if (fe->scratch_buffer.size() < rt->scratch_size)
                fe->scratch_buffer.resize(rt->scratch_size);

            // Timing: memcpy
            uint64_t memcpy_start = runtime_timing_is_enabled() ? runtime_monotonic_ns() : 0;
            memcpy(fe->scratch_buffer.data(), text, len);
            if (runtime_timing_is_enabled()) {
                uint64_t memcpy_end = runtime_monotonic_ns();
                g_runtime_timing.memcpy_ns.fetch_add(memcpy_end - memcpy_start, std::memory_order_relaxed);
                g_runtime_timing.memcpy_count.fetch_add(1, std::memory_order_relaxed);
                g_runtime_timing.memcpy_bytes.fetch_add(len, std::memory_order_relaxed);
            }

            rc = dpu_regex_engine_search(&fe->engine, fe->scratch_buffer.data(), len, &matches);
        }

        if (rc == DOCA_SUCCESS) {
            // Timing: result processing (sort + unique)
            uint64_t result_start = runtime_timing_is_enabled() ? runtime_monotonic_ns() : 0;
            ids.reserve(matches.count);
            for (size_t i = 0; i < matches.count; ++i)
                ids.push_back(matches.items[i].rule_id);
            std::sort(ids.begin(), ids.end());
            ids.erase(std::unique(ids.begin(), ids.end()), ids.end());
            if (runtime_timing_is_enabled()) {
                uint64_t result_end = runtime_monotonic_ns();
                g_runtime_timing.result_process_ns.fetch_add(result_end - result_start, std::memory_order_relaxed);
                g_runtime_timing.result_process_count.fetch_add(1, std::memory_order_relaxed);
            }
        }
        dpu_match_list_free(&matches);

        if (rc != DOCA_SUCCESS)
            return false;

        insert_entry(key, std::move(ids));
        return true;
    }

    void prefetch_text(sinsp_dpu_regex_runtime *rt, const char *text, size_t len)
    {
        if (rt == nullptr || text == nullptr || len == 0)
            return;

        cache_max = get_cache_max();
        if (len > rt->scratch_size)
            len = rt->scratch_size;

        const uint64_t key = fnv1a64(text, len) ^ ((uint64_t)len << 1);
        cache_entry *entry = lookup(key);
        if (entry != nullptr) {
            lru_touch(entry);
            return;
        }

        (void)scan_and_cache_single_engine(rt, text, len, key);
    }

    bool match_rule(sinsp_dpu_regex_runtime *rt, int rule_id, const char *text, size_t len)
    {
        if (rt == nullptr || text == nullptr || len == 0)
            return false;

        cache_max = get_cache_max();
        if (len > rt->scratch_size)
            len = rt->scratch_size;

        const uint64_t key = fnv1a64(text, len) ^ ((uint64_t)len << 1);
        cache_entry *entry = lookup(key);
        if (entry == nullptr) {
            if (!scan_and_cache_single_engine(rt, text, len, key))
                return false;
            entry = lookup(key);
            if (entry == nullptr)
                return false;
        } else {
            lru_touch(entry);
        }

        // Timing: binary search
        uint64_t bs_start = runtime_timing_is_enabled() ? runtime_monotonic_ns() : 0;
        bool result = std::binary_search(entry->rule_ids.begin(), entry->rule_ids.end(), rule_id);
        if (runtime_timing_is_enabled()) {
            g_runtime_timing.binary_search_ns.fetch_add(runtime_monotonic_ns() - bs_start, std::memory_order_relaxed);
            g_runtime_timing.binary_search_count.fetch_add(1, std::memory_order_relaxed);
        }
        return result;
    }

    void prefetch_field(sinsp_dpu_regex_runtime *rt, const char *field, const char *text, size_t len)
    {
        if (rt == nullptr || field == nullptr || text == nullptr || len == 0)
            return;
        if (!rt->field_mode)
            return;

        cache_max = get_cache_max();
        if (len > rt->scratch_size)
            len = rt->scratch_size;

        // Use cached hash seed
        uint64_t seed = get_field_hash_seed(rt, field);
        const uint64_t key = fnv1a64_seeded(seed, text, len) ^ ((uint64_t)len << 1);

        cache_entry *entry = lookup(key);
        if (entry != nullptr) {
            lru_touch(entry);
            return;
        }

        // Use fast field engine lookup
        sinsp_dpu_regex_runtime::field_engine *fe = get_field_engine_fast(rt, field);
        if (fe == nullptr)
            return;

        (void)scan_and_cache_field_engine(rt, fe, text, len, key);
    }

    bool match_field_rule(sinsp_dpu_regex_runtime *rt, const char *field, int rule_id, const char *text, size_t len)
    {
        if (rt == nullptr || field == nullptr || text == nullptr || len == 0)
            return false;
        if (!rt->field_mode)
            return false;

        cache_max = get_cache_max();
        if (len > rt->scratch_size)
            len = rt->scratch_size;

        // Timing: hash calculation (using cached seed)
        uint64_t hash_start = runtime_timing_is_enabled() ? runtime_monotonic_ns() : 0;
        uint64_t seed = get_field_hash_seed(rt, field);
        const uint64_t key = fnv1a64_seeded(seed, text, len) ^ ((uint64_t)len << 1);
        if (runtime_timing_is_enabled()) {
            uint64_t hash_end = runtime_monotonic_ns();
            g_runtime_timing.hash_ns.fetch_add(hash_end - hash_start, std::memory_order_relaxed);
            g_runtime_timing.hash_count.fetch_add(1, std::memory_order_relaxed);
        }

        // Timing: cache lookup
        uint64_t cache_start = runtime_timing_is_enabled() ? runtime_monotonic_ns() : 0;
        cache_entry *entry = lookup(key);
        if (runtime_timing_is_enabled()) {
            uint64_t cache_end = runtime_monotonic_ns();
            g_runtime_timing.cache_lookup_ns.fetch_add(cache_end - cache_start, std::memory_order_relaxed);
            g_runtime_timing.cache_lookup_count.fetch_add(1, std::memory_order_relaxed);
        }

        if (entry == nullptr) {
            if (runtime_timing_is_enabled()) {
                g_runtime_timing.cache_miss_count.fetch_add(1, std::memory_order_relaxed);
            }
            // Use fast field engine lookup
            sinsp_dpu_regex_runtime::field_engine *fe = get_field_engine_fast(rt, field);
            if (fe == nullptr)
                return false;
            if (!scan_and_cache_field_engine(rt, fe, text, len, key))
                return false;
            entry = lookup(key);
            if (entry == nullptr)
                return false;
        } else {
            if (runtime_timing_is_enabled()) {
                g_runtime_timing.cache_hit_count.fetch_add(1, std::memory_order_relaxed);
            }
            lru_touch(entry);
        }

        // Timing: binary search
        uint64_t bs_start = runtime_timing_is_enabled() ? runtime_monotonic_ns() : 0;
        bool result = std::binary_search(entry->rule_ids.begin(), entry->rule_ids.end(), rule_id);
        if (runtime_timing_is_enabled()) {
            g_runtime_timing.binary_search_ns.fetch_add(runtime_monotonic_ns() - bs_start, std::memory_order_relaxed);
            g_runtime_timing.binary_search_count.fetch_add(1, std::memory_order_relaxed);
        }
        return result;
    }

    void prefetch_tagged(sinsp_dpu_regex_runtime *rt, const char *field, const char *text, size_t len)
    {
        if (rt == nullptr || field == nullptr || text == nullptr || len == 0)
            return;
        if (!rt->tagged_mode)
            return;

        cache_max = get_cache_max();

        const std::string *tag = lookup_tagged_field_tag(rt, field);
        if (tag == nullptr || tag->empty())
            return;
        const size_t tag_len = tag->size();
        if (rt->scratch_size <= tag_len + 1)
            return;
        const size_t max_value = rt->scratch_size - tag_len - 1;
        if (len > max_value)
            len = max_value;

        uint64_t seed = 1469598103934665603ULL;
        seed = fnv1a64_seeded(seed, tag->data(), tag_len);
        const uint64_t key = fnv1a64_seeded(seed, text, len) ^ ((uint64_t)len << 1);

        cache_entry *entry = lookup(key);
        if (entry != nullptr) {
            lru_touch(entry);
            return;
        }

        (void)scan_and_cache_tagged_single_engine(rt, field, text, len, key);
    }

    bool match_tagged_rule(sinsp_dpu_regex_runtime *rt, const char *field, int rule_id, const char *text, size_t len)
    {
        if (rt == nullptr || field == nullptr || text == nullptr || len == 0)
            return false;
        if (!rt->tagged_mode)
            return false;

        cache_max = get_cache_max();

        const std::string *tag = lookup_tagged_field_tag(rt, field);
        if (tag == nullptr || tag->empty())
            return false;
        const size_t tag_len = tag->size();
        if (rt->scratch_size <= tag_len + 1)
            return false;
        const size_t max_value = rt->scratch_size - tag_len - 1;
        if (len > max_value)
            len = max_value;

        uint64_t seed = 1469598103934665603ULL;
        seed = fnv1a64_seeded(seed, tag->data(), tag_len);
        const uint64_t key = fnv1a64_seeded(seed, text, len) ^ ((uint64_t)len << 1);

        cache_entry *entry = lookup(key);
        if (entry == nullptr) {
            if (!scan_and_cache_tagged_single_engine(rt, field, text, len, key))
                return false;
            entry = lookup(key);
            if (entry == nullptr)
                return false;
        } else {
            lru_touch(entry);
        }

        const auto &ids = entry->rule_ids;

        // Timing: binary search
        uint64_t bs_start = runtime_timing_is_enabled() ? runtime_monotonic_ns() : 0;
        bool found = std::binary_search(ids.begin(), ids.end(), rule_id);
        if (runtime_timing_is_enabled()) {
            g_runtime_timing.binary_search_ns.fetch_add(runtime_monotonic_ns() - bs_start, std::memory_order_relaxed);
            g_runtime_timing.binary_search_count.fetch_add(1, std::memory_order_relaxed);
        }

        if (found)
            return true;

        // If this rule was split at compile time (to work around rxpc
        // resource limits), accept a hit on any of its sub-rules.
        auto ali_it = rt->tagged_rule_aliases.find(rule_id);
        if (ali_it == rt->tagged_rule_aliases.end())
            return false;
        for (int sub_id : ali_it->second) {
            if (std::binary_search(ids.begin(), ids.end(), sub_id))
                return true;
        }
        return false;
    }
};

// Forward declaration (helper is defined later in this TU)
static bool read_file_into(const std::string &path, std::vector<char> &out);

static bool ensure_field_engine_ready(sinsp_dpu_regex_runtime *rt,
                                     sinsp_dpu_regex_runtime::field_engine *fe)
{
    if (rt == nullptr || fe == nullptr)
        return false;
    if (fe->ready)
        return true;

    if (!fe->init_mtx) {
        fe->init_mtx = std::make_shared<std::mutex>();
    }
    std::lock_guard<std::mutex> guard(*fe->init_mtx);
    if (fe->ready)
        return true;

    if (fe->rules_binary.empty()) {
        if (fe->binary_path.empty()) {
            return false;
        }
        if (!read_file_into(fe->binary_path, fe->rules_binary)) {
            return false;
        }
    }

    if (!fe->engine_mtx) {
        fe->engine_mtx = std::make_shared<std::mutex>();
    }

    fe->scratch_buffer.resize(rt->scratch_size);
    memset(&fe->engine, 0, sizeof(fe->engine));
    doca_error_t rc = dpu_regex_engine_init(&fe->engine,
                                           rt->pci_addr.c_str(),
                                           fe->rules_binary.data(),
                                           fe->rules_binary.size(),
                                           fe->scratch_buffer.data(),
                                           fe->scratch_buffer.size());
    if (rc != DOCA_SUCCESS) {
        DOCA_LOG_ERR("Failed to init field engine for %s: %s", fe->field.c_str(), doca_get_error_string(rc));
        return false;
    }

    fe->ready = true;
    return true;
}

static dpu_regex_thread_cache *get_thread_cache(sinsp_dpu_regex_runtime *rt)
{
    thread_local std::unordered_map<sinsp_dpu_regex_runtime*, std::unique_ptr<dpu_regex_thread_cache>> s_ctxs;
    auto &ptr = s_ctxs[rt];
    if (!ptr)
        ptr = std::make_unique<dpu_regex_thread_cache>();
    return ptr.get();
}

static sinsp_dpu_regex_runtime *g_sinsp_dpu_regex_runtime = nullptr;

// -----------------------------------------------------------------------------
// CSV helpers (for key->rule_id mapping)
// -----------------------------------------------------------------------------

static std::vector<std::string> split_csv_line(const std::string &line)
{
    std::vector<std::string> out;
    std::string cur;
    bool in_quotes = false;
    for (size_t i = 0; i < line.size(); ++i) {
        char c = line[i];
        if (in_quotes) {
            if (c == '"') {
                if (i + 1 < line.size() && line[i + 1] == '"') {
                    cur.push_back('"');
                    ++i;
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push_back(c);
            }
        } else {
            if (c == ',') {
                out.push_back(cur);
                cur.clear();
            } else if (c == '"') {
                in_quotes = true;
            } else {
                cur.push_back(c);
            }
        }
    }
    out.push_back(cur);
    return out;
}

static std::string sanitize_field_filename(const std::string &field)
{
    std::string s;
    s.reserve(field.size());
    for (char c : field) {
        if (c == '[')
            s.push_back('_');
        else if (c == ']')
            continue;
        else if (c == '.')
            s.push_back('_');
        else if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-')
            s.push_back(c);
        else
            s.push_back('_');
    }
    // collapse repeats
    std::string out;
    out.reserve(s.size());
    char prev = '\0';
    for (char c : s) {
        if (c == '_' && prev == '_')
            continue;
        out.push_back(c);
        prev = c;
    }
    // trim
    while (!out.empty() && out.front() == '_')
        out.erase(out.begin());
    while (!out.empty() && out.back() == '_')
        out.pop_back();
    if (out.empty())
        out = "field";
    return out;
}

static bool load_key_rule_map_csv(sinsp_dpu_regex_runtime *rt, const std::string &path, std::vector<std::string> &fields_out)
{
    std::ifstream ifs(path);
    if (!ifs.is_open()) {
        DOCA_LOG_ERR("Unable to open mapping csv %s", path.c_str());
        return false;
    }

    std::string line;
    bool is_header = true;
    std::unordered_map<std::string, bool> seen_fields;
    while (std::getline(ifs, line)) {
        if (line.empty())
            continue;
        if (is_header) {
            is_header = false;
            continue;
        }
        auto cols = split_csv_line(line);
        if (cols.size() < 3)
            continue;
        const std::string &key = cols[0];
        const std::string &rule_id_s = cols[1];
        const std::string &field = cols[2];
        if (key.empty() || rule_id_s.empty() || field.empty())
            continue;
        char *end = nullptr;
        long rid = strtol(rule_id_s.c_str(), &end, 10);
        if (end == rule_id_s.c_str())
            continue;
        rt->key_to_rule_id[key] = (int)rid;
        if (!seen_fields[field]) {
            seen_fields[field] = true;
            fields_out.push_back(field);
        }
    }
    return true;
}

static bool load_tagged_alias_csv(sinsp_dpu_regex_runtime *rt, const std::string &path)
{
    if (rt == nullptr)
        return false;
    std::ifstream ifs(path);
    if (!ifs.is_open()) {
        DOCA_LOG_ERR("Unable to open tagged alias csv %s", path.c_str());
        return false;
    }

    std::string line;
    bool is_header = true;
    size_t count = 0;
    while (std::getline(ifs, line)) {
        if (line.empty())
            continue;
        if (is_header) {
            is_header = false;
            // allow optional header
            if (line.find("orig_rule_id") != std::string::npos)
                continue;
        }

        auto cols = split_csv_line(line);
        if (cols.size() < 2)
            continue;
        try {
            int orig = std::stoi(cols[0]);
            int sub = std::stoi(cols[1]);
            if (orig <= 0 || sub <= 0)
                continue;
            rt->tagged_rule_aliases[orig].push_back(sub);
            ++count;
        } catch (...) {
            continue;
        }
    }

    // Keep each list sorted/unique to allow binary_search later.
    for (auto &kv : rt->tagged_rule_aliases) {
        auto &v = kv.second;
        std::sort(v.begin(), v.end());
        v.erase(std::unique(v.begin(), v.end()), v.end());
    }

    DOCA_LOG_INFO("Loaded tagged alias csv %s entries=%zu", path.c_str(), count);
    return true;
}

// -----------------------------------------------------------------------------
// File helpers
// -----------------------------------------------------------------------------

/* Persist the list of `rule_id,pattern` pairs expected by rxpc. */
static bool write_patterns_file(const std::string &path,
                                const std::vector<std::pair<int, std::string>> &patterns)
{
    std::ofstream ofs(path, std::ios::out | std::ios::trunc);
    if (!ofs.is_open()) {
        DOCA_LOG_ERR("Failed to open %s for writing", path.c_str());
        return false;
    }
    ofs << "# auto-generated runtime regex rules\n";
    for (const auto &entry : patterns) {
        ofs << entry.first << ", " << entry.second << "\n";
    }
    return true;
}

/* Launch rxpc to compile the regex bundle for the target DPU. */
static bool run_rxpc(const std::string &input_path, const std::string &output_base)
{
    std::ostringstream cmd;
    cmd << "rxpc -V bf2 -s -f '" << input_path << "' -p 0.01 -o '" << output_base << "'";
    int rc = system(cmd.str().c_str());
    if (rc != 0) {
        DOCA_LOG_ERR("rxpc failed (%d) while compiling %s", rc, input_path.c_str());
        return false;
    }
    return true;
}

/* Slurp an entire file into a vector buffer. */
static bool read_file_into(const std::string &path, std::vector<char> &out)
{
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) {
        DOCA_LOG_ERR("Unable to open %s", path.c_str());
        return false;
    }
    ifs.seekg(0, std::ios::end);
    const std::streamsize size = ifs.tellg();
    ifs.seekg(0, std::ios::beg);
    out.resize((size_t)size);
    if (!ifs.read(out.data(), size)) {
        DOCA_LOG_ERR("Failed reading %s", path.c_str());
        return false;
    }
    return true;
}

/* Convert a plain pattern into the literal format rxpc expects. */
static std::string make_regex_literal(const std::string &pattern)
{
    std::string escaped;
    escaped.reserve(pattern.size() + 4);
    escaped.push_back('/');
    for (char c : pattern) {
        if (c == '/')
            escaped.push_back('\\');
        escaped.push_back(c);
    }
    escaped.push_back('/');
    escaped.push_back('s');
    return escaped;
}

// -----------------------------------------------------------------------------
// Runtime API
// -----------------------------------------------------------------------------

/* Allocate a runtime instance and prepare directories/scratch buffers. */
struct sinsp_dpu_regex_runtime *sinsp_dpu_regex_runtime_create(const struct sinsp_dpu_regex_options *opts)
{
    if (opts == NULL || opts->pci_addr == NULL)
        return NULL;
    auto *rt = new sinsp_dpu_regex_runtime();
    memset(&rt->engine, 0, sizeof(rt->engine));
    rt->pci_addr = opts->pci_addr;
    rt->work_dir = opts->work_dir ? opts->work_dir : "regex_rules/generated";
    rt->scratch_size = opts->scratch_buffer_size ? opts->scratch_buffer_size : 8192;
    try {
        std::filesystem::create_directories(rt->work_dir);
    } catch (const std::exception &e) {
        DOCA_LOG_ERR("Failed to create %s: %s", rt->work_dir.c_str(), e.what());
        delete rt;
        return NULL;
    }
    rt->compiled_base = (std::filesystem::path(rt->work_dir) / "falco_runtime").string();
    return rt;
}

/* Free the runtime and destroy any live engine before releasing memory. */
void sinsp_dpu_regex_runtime_destroy(struct sinsp_dpu_regex_runtime *rt)
{
    if (rt == NULL)
        return;

    if (rt->async_tagged != nullptr) {
        auto *st = rt->async_tagged.get();
        {
            std::lock_guard<std::mutex> lk(st->mtx);
            st->stop = true;
            st->cv.notify_one();
        }
        if (st->worker.joinable())
            st->worker.join();
        if (st->engine_ready) {
            dpu_regex_engine_destroy(&st->engine);
            st->engine_ready = false;
        }
        rt->async_tagged.reset();
    }

    if (rt->engine_ready) {
        dpu_regex_engine_destroy(&rt->engine);
        rt->engine_ready = false;
    }

    if (rt->tagged_engines_ready) {
        for (auto &eng : rt->tagged_engines)
            dpu_regex_engine_destroy(&eng);
        rt->tagged_engines.clear();
        rt->tagged_binaries.clear();
        rt->tagged_engines_ready = false;
    }

    for (auto &kv : rt->field_engines) {
        if (kv.second.ready) {
            dpu_regex_engine_destroy(&kv.second.engine);
            kv.second.ready = false;
        }
    }

    // tagged mode reuses rt->engine, so nothing extra to destroy here.

    delete rt;
}

/* Register or retrieve a rule id for the supplied pattern. */
int sinsp_dpu_regex_register_pattern(struct sinsp_dpu_regex_runtime *rt,
                                     const char *pattern,
                                     size_t len)
{
    if (rt == NULL || pattern == NULL || len == 0)
        return -1;
    std::lock_guard<std::mutex> lock(rt->mtx);
    std::string key(pattern, len);
    auto it = rt->pattern_index.find(key);
    if (it != rt->pattern_index.end())
        return it->second;
    if (rt->built.load(std::memory_order_acquire)) {
        // In field-mode, the runtime is prebuilt from rxpc artifacts and we
        // intentionally ignore any late pattern registrations from the legacy
        // filter-compile path.
        if (!rt->field_mode && !rt->warned_register_after_build) {
            rt->warned_register_after_build = true;
            DOCA_LOG_WARN("DPU regex runtime already built; new pattern %s ignored", key.c_str());
        }
        return -1;
    }
    int rule_id = rt->next_rule_id++;
    rt->pattern_index.emplace(key, rule_id);
    rt->patterns.emplace_back(rule_id, make_regex_literal(key));
    return rule_id;
}

/* Compile registered patterns and load them into the DPU engine. */
bool sinsp_dpu_regex_build(struct sinsp_dpu_regex_runtime *rt)
{
    if (rt == NULL)
        return false;
    std::lock_guard<std::mutex> lock(rt->mtx);
    if (rt->built.load(std::memory_order_acquire))
        return true;

    if (rt->field_mode) {
        // field mode is built via sinsp_dpu_regex_load_field_binaries() or
        // sinsp_dpu_regex_load_tagged_binary().
        if (rt->tagged_mode) {
            return rt->tagged_engines_ready;
        }
        return !rt->field_engines.empty();
    }
    if (rt->patterns.empty()) {
        DOCA_LOG_WARN("No regex patterns registered for DPU runtime");
        return false;
    }
    const std::string rules_txt = rt->compiled_base + "_rules.txt";
    const std::string output_base = rt->compiled_base;
    if (!write_patterns_file(rules_txt, rt->patterns))
        return false;
    if (!run_rxpc(rules_txt, output_base))
        return false;
    const std::string binary_path = output_base + ".rof2.binary";
    if (!read_file_into(binary_path, rt->rules_binary))
        return false;

    // Eagerly initialize a single shared engine. This removes lazy init cost from
    // the first match() on each thread.
    rt->scratch_buffer.resize(rt->scratch_size);
    doca_error_t rc = dpu_regex_engine_init(&rt->engine,
                                           rt->pci_addr.c_str(),
                                           rt->rules_binary.data(),
                                           rt->rules_binary.size(),
                                           rt->scratch_buffer.data(),
                                           rt->scratch_buffer.size());
    if (rc != DOCA_SUCCESS) {
        DOCA_LOG_ERR("Failed to init shared DPU regex engine during build: %s", doca_get_error_string(rc));
        rt->scratch_buffer.clear();
        return false;
    }
    rt->engine_ready = true;

    rt->built.store(true, std::memory_order_release);
    DOCA_LOG_INFO("Compiled %zu regex rules for DPU (shared engine initialized eagerly)", rt->patterns.size());
    return true;
}

bool sinsp_dpu_regex_load_field_binaries(struct sinsp_dpu_regex_runtime *rt,
                                        const char *by_field_binary_dir,
                                        const char *mapping_csv_path)
{
    if (rt == nullptr || by_field_binary_dir == nullptr || mapping_csv_path == nullptr)
        return false;

    std::lock_guard<std::mutex> lock(rt->mtx);
    if (rt->built.load(std::memory_order_acquire))
        return rt->field_mode && !rt->field_engines.empty() && !rt->tagged_mode;

    // Try to load without destroying the existing runtime state. Only switch
    // to field-mode after we successfully load at least one DB.
    std::unordered_map<std::string, int> new_key_to_rule_id;
    std::unordered_map<std::string, sinsp_dpu_regex_runtime::field_engine> new_field_engines;
    const std::string new_binary_dir = by_field_binary_dir;

    std::vector<std::string> fields;
    // Temporarily load mapping into the runtime, then swap on success.
    // (Reuse helper but write into new_key_to_rule_id by swapping rt->key_to_rule_id.)
    rt->key_to_rule_id.clear();
    if (!load_key_rule_map_csv(rt, mapping_csv_path, fields)) {
        DOCA_LOG_ERR("Failed to load rule_id map from %s", mapping_csv_path);
        return false;
    }
    new_key_to_rule_id = rt->key_to_rule_id;

    size_t prepared = 0;
    size_t existing = 0;
    for (const auto &field : fields) {
        const std::string safe = sanitize_field_filename(field);
        const std::string binary_path = (std::filesystem::path(by_field_binary_dir) / (safe + ".rof2.binary")).string();

        sinsp_dpu_regex_runtime::field_engine fe;
        fe.field = field;
        fe.binary_path = binary_path;
        fe.engine_mtx = std::make_shared<std::mutex>();
        fe.init_mtx = std::make_shared<std::mutex>();
        fe.ready = false;
        new_field_engines.emplace(field, std::move(fe));
        ++prepared;

        std::error_code ec;
        if (std::filesystem::exists(binary_path, ec)) {
            ++existing;
        }
    }

    if (prepared == 0) {
        DOCA_LOG_ERR("No per-field DBs listed in mapping (dir=%s)", by_field_binary_dir);
        return false;
    }
    if (existing == 0) {
        DOCA_LOG_ERR("No per-field binaries found under %s", by_field_binary_dir);
        return false;
    }

    // Switch to field mode.
    rt->field_binary_dir = new_binary_dir;
    rt->key_to_rule_id = std::move(new_key_to_rule_id);
    rt->field_engines = std::move(new_field_engines);
    rt->field_mode = true;
    rt->tagged_mode = false;
    rt->built.store(true, std::memory_order_release);
    DOCA_LOG_INFO("Prepared %zu per-field regex DBs (existing binaries=%zu, mapping entries=%zu)",
                  prepared, existing, rt->key_to_rule_id.size());
    return true;
}

bool sinsp_dpu_regex_load_tagged_binary(struct sinsp_dpu_regex_runtime *rt,
                                       const char *tagged_binary_path,
                                       const char *mapping_csv_path)
{
    if (rt == nullptr || tagged_binary_path == nullptr || mapping_csv_path == nullptr)
        return false;

    std::lock_guard<std::mutex> lock(rt->mtx);
    if (rt->built.load(std::memory_order_acquire))
        return rt->field_mode && rt->tagged_mode && rt->tagged_engines_ready;

    // Load mapping (for key->rule_id) and collect unique fields.
    std::vector<std::string> fields;
    rt->key_to_rule_id.clear();
    rt->field_to_tag.clear();
    rt->tagged_rule_aliases.clear();
    if (!load_key_rule_map_csv(rt, mapping_csv_path, fields)) {
        DOCA_LOG_ERR("Failed to load rule_id map from %s", mapping_csv_path);
        return false;
    }

    std::sort(fields.begin(), fields.end());
    fields.erase(std::unique(fields.begin(), fields.end()), fields.end());
    for (size_t i = 0; i < fields.size(); ++i) {
        rt->field_to_tag.emplace(fields[i], std::string("f") + std::to_string(i));
    }

    // Optional alias map for split rules.
    const char *alias_env = std::getenv("FALCO_DPU_REGEX_TAGGED_ALIAS_CSV");
    if (alias_env != nullptr && alias_env[0] != '\0') {
        (void)load_tagged_alias_csv(rt, alias_env);
    }

    // Load tagged binary shard(s) and initialize engines.
    // tagged_binary_path may be a single path or a comma-separated list.
    std::vector<std::string> paths;
    {
        std::string s(tagged_binary_path);
        size_t pos = 0;
        while (pos < s.size()) {
            size_t comma = s.find(',', pos);
            std::string part = (comma == std::string::npos) ? s.substr(pos) : s.substr(pos, comma - pos);
            // trim spaces
            size_t b = part.find_first_not_of(" \t");
            size_t e = part.find_last_not_of(" \t");
            if (b != std::string::npos)
                paths.push_back(part.substr(b, e - b + 1));
            if (comma == std::string::npos)
                break;
            pos = comma + 1;
        }
    }
    if (paths.empty()) {
        DOCA_LOG_ERR("Empty tagged binary path list");
        return false;
    }

    rt->scratch_buffer.resize(rt->scratch_size);
    rt->tagged_binaries.clear();
    rt->tagged_engines.clear();
    rt->tagged_engines_ready = false;

    rt->tagged_binaries.reserve(paths.size());
    rt->tagged_engines.reserve(paths.size());

    doca_error_t rc = DOCA_SUCCESS;
    for (const auto &p : paths) {
        rt->tagged_binaries.emplace_back();
        if (!read_file_into(p.c_str(), rt->tagged_binaries.back())) {
            DOCA_LOG_ERR("Failed to read tagged binary shard %s", p.c_str());
            rc = DOCA_ERROR_INVALID_VALUE;
            break;
        }

        rt->tagged_engines.emplace_back();
        memset(&rt->tagged_engines.back(), 0, sizeof(rt->tagged_engines.back()));

        rc = dpu_regex_engine_init(&rt->tagged_engines.back(),
                                  rt->pci_addr.c_str(),
                                  rt->tagged_binaries.back().data(),
                                  rt->tagged_binaries.back().size(),
                                  rt->scratch_buffer.data(),
                                  rt->scratch_buffer.size());
        if (rc != DOCA_SUCCESS) {
            DOCA_LOG_ERR("Failed to init tagged DPU regex engine shard %s: %s",
                         p.c_str(), doca_get_error_string(rc));
            break;
        }
    }

    if (rc != DOCA_SUCCESS) {
        for (auto &eng : rt->tagged_engines)
            dpu_regex_engine_destroy(&eng);
        rt->tagged_engines.clear();
        rt->tagged_binaries.clear();
        return false;
    }
    rt->tagged_engines_ready = true;

    // Ensure legacy single-DB engine state is not used.
    rt->rules_binary.clear();
    rt->engine_ready = false;

    // Switch mode flags.
    rt->field_engines.clear();
    rt->field_binary_dir.clear();
    rt->field_mode = true;
    rt->tagged_mode = true;
    rt->built.store(true, std::memory_order_release);

    maybe_start_async_tagged_prefetcher(rt);

    DOCA_LOG_INFO("Loaded tagged regex runtime (shards=%zu, mapping entries=%zu, fields=%zu)",
                  paths.size(), rt->key_to_rule_id.size(), fields.size());
    return true;
}

bool sinsp_dpu_regex_lookup_rule_id(struct sinsp_dpu_regex_runtime *rt,
                                   const char *key,
                                   int *out_rule_id)
{
    if (rt == nullptr || key == nullptr || out_rule_id == nullptr)
        return false;
    if (!rt->field_mode)
        return false;
    auto it = rt->key_to_rule_id.find(std::string(key));
    if (it == rt->key_to_rule_id.end())
        return false;
    *out_rule_id = it->second;
    return true;
}

/* Execute a DPU regex search against the supplied text buffer. */
bool sinsp_dpu_regex_match(struct sinsp_dpu_regex_runtime *rt,
                           int rule_id,
                           const char *text,
                           size_t len)
{
    if (rt == NULL || text == NULL || len == 0)
        return false;
    if (!rt->built.load(std::memory_order_acquire))
        return false;

    dpu_regex_thread_cache *ctx = get_thread_cache(rt);
    return ctx->match_rule(rt, rule_id, text, len);
}

void sinsp_dpu_regex_prefetch(struct sinsp_dpu_regex_runtime *rt,
                              const char *text,
                              size_t len)
{
    if (rt == NULL || text == NULL || len == 0)
        return;
    if (!rt->built.load(std::memory_order_acquire))
        return;

    dpu_regex_thread_cache *ctx = get_thread_cache(rt);
    ctx->prefetch_text(rt, text, len);
}

void sinsp_dpu_regex_prefetch_field(struct sinsp_dpu_regex_runtime *rt,
                                    const char *field,
                                    const char *text,
                                    size_t len)
{
    if (rt == nullptr || field == nullptr || text == nullptr || len == 0)
        return;
    if (!rt->built.load(std::memory_order_acquire))
        return;

    auto fe_it = rt->field_engines.find(field);
    if (fe_it == rt->field_engines.end())
        return;
    if (!ensure_field_engine_ready(rt, &fe_it->second))
        return;

    dpu_regex_thread_cache *ctx = get_thread_cache(rt);
    ctx->prefetch_field(rt, field, text, len);
}

void sinsp_dpu_regex_prefetch_tagged(struct sinsp_dpu_regex_runtime *rt,
                                     const char *field,
                                     const char *text,
                                     size_t len)
{
    if (rt == nullptr || field == nullptr || text == nullptr || len == 0)
        return;
    if (!rt->built.load(std::memory_order_acquire))
        return;
    if (!rt->tagged_mode)
        return;

    rt->metrics.tagged_prefetch_calls.fetch_add(1, std::memory_order_relaxed);

    if (async_tagged_enqueue(rt, field, text, len)) {
        rt->metrics.tagged_prefetch_async_accepted.fetch_add(1, std::memory_order_relaxed);
        return;
    }

    rt->metrics.tagged_prefetch_threadcache_fallback.fetch_add(1, std::memory_order_relaxed);

    dpu_regex_thread_cache *ctx = get_thread_cache(rt);
    ctx->prefetch_tagged(rt, field, text, len);
}

bool sinsp_dpu_regex_match_tagged(struct sinsp_dpu_regex_runtime *rt,
                                  const char *field,
                                  int rule_id,
                                  const char *text,
                                  size_t len)
{
    if (rt == nullptr || field == nullptr || text == nullptr || len == 0)
        return false;
    if (!rt->built.load(std::memory_order_acquire))
        return false;
    if (!rt->tagged_mode)
        return false;

    dpu_regex_thread_cache *ctx = get_thread_cache(rt);
    return ctx->match_tagged_rule(rt, field, rule_id, text, len);
}

bool sinsp_dpu_regex_try_match(struct sinsp_dpu_regex_runtime *rt,
                              int rule_id,
                              const char *text,
                              size_t len,
                              bool *out_ready,
                              bool *out_match)
{
    // Non-field, non-tagged async path not implemented yet.
    (void)rt;
    (void)rule_id;
    (void)text;
    (void)len;
    if (out_ready)
        *out_ready = false;
    if (out_match)
        *out_match = false;
    return false;
}

bool sinsp_dpu_regex_try_match_field(struct sinsp_dpu_regex_runtime *rt,
                                    const char *field,
                                    int rule_id,
                                    const char *text,
                                    size_t len,
                                    bool *out_ready,
                                    bool *out_match)
{
    // Per-field async path not implemented yet.
    (void)rt;
    (void)field;
    (void)rule_id;
    (void)text;
    (void)len;
    if (out_ready)
        *out_ready = false;
    if (out_match)
        *out_match = false;
    return false;
}

bool sinsp_dpu_regex_try_match_tagged(struct sinsp_dpu_regex_runtime *rt,
                                      const char *field,
                                      int rule_id,
                                      const char *text,
                                      size_t len,
                                      bool *out_ready,
                                      bool *out_match)
{
    if (rt == nullptr || field == nullptr || text == nullptr || len == 0) {
        if (out_ready)
            *out_ready = false;
        if (out_match)
            *out_match = false;
        return false;
    }
    if (!rt->built.load(std::memory_order_acquire) || !rt->tagged_mode) {
        if (out_ready)
            *out_ready = false;
        if (out_match)
            *out_match = false;
        return false;
    }

    rt->metrics.tagged_try_calls.fetch_add(1, std::memory_order_relaxed);
    return async_tagged_try_match(rt, field, rule_id, text, len, out_ready, out_match, true);
}

bool sinsp_dpu_regex_peek_match_tagged(struct sinsp_dpu_regex_runtime *rt,
                                      const char *field,
                                      int rule_id,
                                      const char *text,
                                      size_t len,
                                      bool *out_ready,
                                      bool *out_match)
{
    if (rt == nullptr || field == nullptr || text == nullptr || len == 0) {
        if (out_ready)
            *out_ready = false;
        if (out_match)
            *out_match = false;
        return false;
    }
    if (!rt->built.load(std::memory_order_acquire) || !rt->tagged_mode) {
        if (out_ready)
            *out_ready = false;
        if (out_match)
            *out_match = false;
        return false;
    }

    rt->metrics.tagged_peek_calls.fetch_add(1, std::memory_order_relaxed);
    return async_tagged_try_match(rt, field, rule_id, text, len, out_ready, out_match, false);
}

bool sinsp_dpu_regex_collect_metrics(struct sinsp_dpu_regex_runtime *rt,
						 struct sinsp_dpu_regex_metrics *out)
{
    if (rt == nullptr || out == nullptr) {
        return false;
    }

    out->tagged_prefetch_calls = rt->metrics.tagged_prefetch_calls.load(std::memory_order_relaxed);
    out->tagged_prefetch_async_accepted = rt->metrics.tagged_prefetch_async_accepted.load(std::memory_order_relaxed);
    out->tagged_prefetch_threadcache_fallback = rt->metrics.tagged_prefetch_threadcache_fallback.load(std::memory_order_relaxed);

    out->tagged_try_calls = rt->metrics.tagged_try_calls.load(std::memory_order_relaxed);
    out->tagged_peek_calls = rt->metrics.tagged_peek_calls.load(std::memory_order_relaxed);
    out->tagged_ready_immediate = rt->metrics.tagged_ready_immediate.load(std::memory_order_relaxed);
    out->tagged_ready_after_wait = rt->metrics.tagged_ready_after_wait.load(std::memory_order_relaxed);
    out->tagged_not_ready = rt->metrics.tagged_not_ready.load(std::memory_order_relaxed);
    out->tagged_allow_enqueue_on_miss = rt->metrics.tagged_allow_enqueue_on_miss.load(std::memory_order_relaxed);

    out->async_enqueue_dedup_ready = rt->metrics.async_enqueue_dedup_ready.load(std::memory_order_relaxed);
    out->async_enqueue_dedup_inflight = rt->metrics.async_enqueue_dedup_inflight.load(std::memory_order_relaxed);
    out->async_enqueue_new = rt->metrics.async_enqueue_new.load(std::memory_order_relaxed);

    out->async_submit_ok = rt->metrics.async_submit_ok.load(std::memory_order_relaxed);
    out->async_submit_again = rt->metrics.async_submit_again.load(std::memory_order_relaxed);
    out->async_submit_err = rt->metrics.async_submit_err.load(std::memory_order_relaxed);
    out->async_poll_ok = rt->metrics.async_poll_ok.load(std::memory_order_relaxed);
    out->async_ready_inserts = rt->metrics.async_ready_inserts.load(std::memory_order_relaxed);

    out->async_queue_peak = rt->metrics.async_queue_peak.load(std::memory_order_relaxed);
    out->async_inflight_peak = rt->metrics.async_inflight_peak.load(std::memory_order_relaxed);
    out->async_ready_peak = rt->metrics.async_ready_peak.load(std::memory_order_relaxed);
    return true;
}

void sinsp_dpu_regex_reset_metrics(struct sinsp_dpu_regex_runtime *rt)
{
    if (rt == nullptr) {
        return;
    }

    rt->metrics.tagged_prefetch_calls.store(0, std::memory_order_relaxed);
    rt->metrics.tagged_prefetch_async_accepted.store(0, std::memory_order_relaxed);
    rt->metrics.tagged_prefetch_threadcache_fallback.store(0, std::memory_order_relaxed);

    rt->metrics.tagged_try_calls.store(0, std::memory_order_relaxed);
    rt->metrics.tagged_peek_calls.store(0, std::memory_order_relaxed);
    rt->metrics.tagged_ready_immediate.store(0, std::memory_order_relaxed);
    rt->metrics.tagged_ready_after_wait.store(0, std::memory_order_relaxed);
    rt->metrics.tagged_not_ready.store(0, std::memory_order_relaxed);
    rt->metrics.tagged_allow_enqueue_on_miss.store(0, std::memory_order_relaxed);

    rt->metrics.async_enqueue_dedup_ready.store(0, std::memory_order_relaxed);
    rt->metrics.async_enqueue_dedup_inflight.store(0, std::memory_order_relaxed);
    rt->metrics.async_enqueue_new.store(0, std::memory_order_relaxed);

    rt->metrics.async_submit_ok.store(0, std::memory_order_relaxed);
    rt->metrics.async_submit_again.store(0, std::memory_order_relaxed);
    rt->metrics.async_submit_err.store(0, std::memory_order_relaxed);
    rt->metrics.async_poll_ok.store(0, std::memory_order_relaxed);
    rt->metrics.async_ready_inserts.store(0, std::memory_order_relaxed);

    rt->metrics.async_queue_peak.store(0, std::memory_order_relaxed);
    rt->metrics.async_inflight_peak.store(0, std::memory_order_relaxed);
    rt->metrics.async_ready_peak.store(0, std::memory_order_relaxed);
}

bool sinsp_dpu_regex_match_field(struct sinsp_dpu_regex_runtime *rt,
                                 const char *field,
                                 int rule_id,
                                 const char *text,
                                 size_t len)
{
    if (rt == nullptr || field == nullptr || text == nullptr || len == 0)
        return false;
    if (!rt->built.load(std::memory_order_acquire))
        return false;

    auto fe_it = rt->field_engines.find(field);
    if (fe_it == rt->field_engines.end())
        return false;
    if (!ensure_field_engine_ready(rt, &fe_it->second))
        return false;

    dpu_regex_thread_cache *ctx = get_thread_cache(rt);
    return ctx->match_field_rule(rt, field, rule_id, text, len);
}

bool sinsp_dpu_regex_is_field_mode(struct sinsp_dpu_regex_runtime *rt)
{
    if (rt == nullptr)
        return false;
    return rt->field_mode;
}

bool sinsp_dpu_regex_is_tagged_mode(struct sinsp_dpu_regex_runtime *rt)
{
    if (rt == nullptr)
        return false;
    return rt->tagged_mode;
}

size_t sinsp_dpu_regex_max_scan_len(struct sinsp_dpu_regex_runtime *rt)
{
    if (rt == nullptr)
        return 0;
    return rt->scratch_size;
}

size_t sinsp_dpu_regex_max_scan_len_for_field(struct sinsp_dpu_regex_runtime *rt,
                                              const char *field)
{
    if (rt == nullptr || field == nullptr)
        return 0;

    size_t prefix_len = strlen(field);
    if (rt->tagged_mode) {
        const std::string *tag = lookup_tagged_field_tag(rt, field);
        if (tag == nullptr || tag->empty())
            return 0;
        prefix_len = tag->size();
    }

    if (prefix_len == 0)
        return 0;
    if (rt->scratch_size <= prefix_len + 1)
        return 0;
    return rt->scratch_size - prefix_len - 1;
}

/* Install/uninstall the runtime for libsinsp consumers. */
void sinsp_set_global_dpu_regex_runtime(struct sinsp_dpu_regex_runtime *rt)
{
    g_sinsp_dpu_regex_runtime = rt;
}

struct sinsp_dpu_regex_runtime *sinsp_get_global_dpu_regex_runtime(void)
{
    return g_sinsp_dpu_regex_runtime;
}

size_t sinsp_dpu_regex_warmup_engines(struct sinsp_dpu_regex_runtime *rt)
{
    if (rt == nullptr)
        return 0;

    size_t warmed = 0;

    // Warmup field engines (Direction-B field mode)
    if (rt->field_mode && !rt->tagged_mode) {
        DOCA_LOG_INFO("Warming up %zu field engines...", rt->field_engines.size());
        for (auto &kv : rt->field_engines) {
            if (ensure_field_engine_ready(rt, &kv.second)) {
                ++warmed;
                DOCA_LOG_DBG("Warmed up field engine: %s", kv.first.c_str());
            } else {
                DOCA_LOG_WARN("Failed to warmup field engine: %s", kv.first.c_str());
            }
        }
        DOCA_LOG_INFO("Warmed up %zu/%zu field engines", warmed, rt->field_engines.size());
    }

    // Warmup tagged engines (tagged mode)
    if (rt->tagged_mode && rt->tagged_engines_ready) {
        DOCA_LOG_INFO("Tagged engines already initialized (%zu engines)", rt->tagged_engines.size());
        warmed += rt->tagged_engines.size();
    }

    // Warmup async tagged engine if present
    if (rt->async_tagged && rt->async_tagged->engine_ready) {
        DOCA_LOG_INFO("Async tagged engine already initialized");
        ++warmed;
    }

    return warmed;
}
