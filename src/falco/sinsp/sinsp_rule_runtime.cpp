#include "falco/sinsp/sinsp_rule_runtime.h"
#include "falco/sinsp/event_selection.h"
#include "accel/doca_regex/dpu_regex_engine.h"

#include <doca_log.h>

#include <libscap/scap.h>
#include <libscap/scap_engines.h>
#include <libscap/scap_platform.h>

#include <libsinsp/eventformatter.h>
#include <libsinsp/filter.h>
#include <libsinsp/filter_check_list.h>
#include <libsinsp/logger.h>
#include <libsinsp/sinsp_filtercheck.h>
#include <libsinsp/sinsp.h>
#include <libsinsp/sinsp_exception.h>
#include <libsinsp/utils.h>
#include <libsinsp/events/sinsp_events.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "falco_common.h"
#include "falco_load_result.h"
#include "falco_rule.h"
#include "falco_source.h"
#include "indexed_vector.h"
#include "rule_loader.h"
#include "rule_loader_collector.h"
#include "rule_loader_compile_output.h"
#include "rule_loader_compiler.h"
#include "rule_loader_reader.h"
#include "falco/sinsp/sinsp_dpu_regex_runtime.h"
#include "platform/file_utils.h"

#define ALERT_RED_START "\033[1;31m"
#define ALERT_RED_RESET "\033[0m"

DOCA_LOG_REGISTER(FALCO_DEMO::SINSP_RULE_RUNTIME);

// -----------------------------------------------------------------------------
// Prefetch Timing Stats
// -----------------------------------------------------------------------------

static std::atomic<uint64_t> g_prefetch_total_ns{0};
static std::atomic<uint64_t> g_prefetch_count{0};
static std::atomic<uint64_t> g_field_extract_ns{0};
static std::atomic<uint64_t> g_field_extract_count{0};
static std::atomic<int> g_prefetch_timing_enabled{-1};

static inline bool prefetch_timing_is_enabled(void)
{
    int val = g_prefetch_timing_enabled.load(std::memory_order_relaxed);
    if (val < 0) {
        const char *env = std::getenv("DPU_REGEX_ENABLE_TIMING");
        val = (env != nullptr && env[0] == '1') ? 1 : 0;
        g_prefetch_timing_enabled.store(val, std::memory_order_relaxed);
    }
    return val == 1;
}

static void print_prefetch_timing_stats(void)
{
    if (!prefetch_timing_is_enabled()) {
        return;
    }

    uint64_t prefetch_ns = g_prefetch_total_ns.load();
    uint64_t prefetch_count = g_prefetch_count.load();
    uint64_t extract_ns = g_field_extract_ns.load();
    uint64_t extract_count = g_field_extract_count.load();

    DOCA_LOG_INFO("=== Prefetch Timing Stats ===");
    DOCA_LOG_INFO("Total prefetch time: %.3f ms (%lu events)",
                  prefetch_ns / 1000000.0,
                  (unsigned long)prefetch_count);
    DOCA_LOG_INFO("Field extraction:    %.3f ms (%lu calls, avg %.2f us)",
                  extract_ns / 1000000.0,
                  (unsigned long)extract_count,
                  extract_count > 0 ? extract_ns / 1000.0 / extract_count : 0);
}

/*
 * Minimal runtime glue that reads Falco rule files, lets the upstream
 * rule-loader compile them, and replays a capture through libsinsp so the
 * generated filters can fire.
 */

namespace {

using LoadResult = falco::load_result;

// -----------------------------------------------------------------------------
// Helper structures
// -----------------------------------------------------------------------------

/* Build the rules contents map expected by the upstream load result object. */
static LoadResult::rules_contents_t build_rules_contents(rule_loader::configuration &cfg)
{
    LoadResult::rules_contents_t contents;
    contents.emplace(cfg.name, std::cref(cfg.content));
    return contents;
}

/* Thin wrapper pairing a compiled rule with its formatter. */
struct RuntimeRule {
    const falco_rule *rule = nullptr;
    std::shared_ptr<sinsp_evt_formatter> formatter;
};

struct EventSlice {
    uint64_t start = 0;
    uint64_t end = 0;
};

struct WorkerResult {
    EventSlice slice;
    std::string error;
};

struct RuleBundle {
    std::unique_ptr<sinsp_filter_check_list> filter_checks;
    std::shared_ptr<sinsp_filter_factory> filter_factory;
    std::shared_ptr<sinsp_evt_formatter_factory> formatter_factory;
    std::unique_ptr<rule_loader::compile_output> compile_output;
    std::vector<RuntimeRule> runtime_rules;
    std::shared_ptr<sinsp_filter_dependency_tracker> dependency_tracker;

    // Event-level DPU prefetch configuration.
    std::vector<std::string> dpu_prefetch_fields;
    std::vector<std::shared_ptr<sinsp_evt_formatter>> dpu_prefetch_formatters;

    // Event selection: set of selected syscall codes and event codes for filtering.
    libsinsp::events::set<ppm_sc_code> selected_sc_set;
    libsinsp::events::set<ppm_event_code> selected_event_set;
};

/**
 * @brief Parse a comma-separated list from an environment variable or default value.
 */
static std::vector<std::string> parse_env_csv_list(const char *env_name, const char *def_value)
{
    const char *env = std::getenv(env_name);
    // Allow empty string to disable (e.g., FALCO_DPU_PREFETCH_FIELDS="" disables prefetch)
    const std::string src = (env != nullptr) ? std::string(env) : std::string(def_value ? def_value : "");
    std::vector<std::string> out;
    std::string cur;
    for (char c : src) {
        if (c == ',') {
            if (!cur.empty()) {
                // trim spaces
                size_t b = cur.find_first_not_of(" \t");
                size_t e = cur.find_last_not_of(" \t");
                if (b != std::string::npos)
                    out.push_back(cur.substr(b, e - b + 1));
            }
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) {
        size_t b = cur.find_first_not_of(" \t");
        size_t e = cur.find_last_not_of(" \t");
        if (b != std::string::npos)
            out.push_back(cur.substr(b, e - b + 1));
    }

    // drop empties and dedup preserving order
    std::unordered_map<std::string, bool> seen;
    std::vector<std::string> uniq;
    uniq.reserve(out.size());
    for (auto &s : out) {
        if (s.empty())
            continue;
        if (seen[s])
            continue;
        seen[s] = true;
        uniq.push_back(std::move(s));
    }
    return uniq;
}

/**
 * @brief Parse a comma-separated string directly (no environment variable lookup).
 */
static std::vector<std::string> parse_csv_string(const char *csv_string)
{
    if (csv_string == nullptr || csv_string[0] == '\0') {
        return {};
    }
    // Use a dummy env variable name that won't exist, and the csv_string as default
    return parse_env_csv_list("__FALCO_DEMO_UNUSED_ENV_VAR__", csv_string);
}

static size_t parse_env_size_t(const char *env_name, size_t def_value, size_t min_value, size_t max_value)
{
    const char *env = std::getenv(env_name);
    if (env == nullptr || env[0] == '\0')
        return def_value;
    char *end = nullptr;
    unsigned long v = std::strtoul(env, &end, 10);
    if (end == env || *end != '\0')
        return def_value;
    if (v < min_value)
        v = min_value;
    if (v > max_value)
        v = max_value;
    return (size_t)v;
}

void log_cmpop_stats()
{
    std::vector<sinsp_filter_cmpop_stat> stats;
    sinsp_filter_check_collect_cmpop_stats(stats);
    uint64_t total = 0;
    uint64_t total_dpu = 0;
    uint64_t total_cpu = 0;
    for (const auto &entry : stats) {
        total += entry.hits;
        total_dpu += entry.dpu_hits;
        total_cpu += entry.cpu_hits;
    }
    if (total == 0) {
        DOCA_LOG_INFO("Filter comparison stats: no filter evaluations recorded");
        for (const auto &entry : stats) {
            const std::string op_str = std::to_string(entry.op);
            DOCA_LOG_INFO("  %s -> NOT HIT", op_str.c_str());
        }
        return;
    }

    DOCA_LOG_INFO("Filter comparison stats (total %llu evals, dpu %llu attempts, cpu %llu attempts):",
                static_cast<unsigned long long>(total),
                static_cast<unsigned long long>(total_dpu),
                static_cast<unsigned long long>(total_cpu));
    for (const auto &entry : stats) {
        const std::string op_str = std::to_string(entry.op);
        if (entry.hits == 0 && entry.dpu_hits == 0 && entry.cpu_hits == 0) {
            DOCA_LOG_INFO("  %s -> NOT HIT", op_str.c_str());
        } else {
            DOCA_LOG_INFO("  %s -> total %llu (dpu %llu, cpu %llu)",
                          op_str.c_str(),
                          static_cast<unsigned long long>(entry.hits),
                          static_cast<unsigned long long>(entry.dpu_hits),
                          static_cast<unsigned long long>(entry.cpu_hits));
        }
    }

    // Extra DPU observability dump (to explain why dpu attempts may be 0).
    sinsp_filter_dpu_obs_stat obs{};
    sinsp_filter_check_collect_dpu_obs_stats(obs);
    DOCA_LOG_INFO("DPU observability: tagged_candidate=%llu lookup(hit=%llu miss=%llu calls=%llu) ready(true=%llu false=%llu) try=%llu peek=%llu",
                  (unsigned long long)obs.tagged_candidate,
                  (unsigned long long)obs.lookup_hits,
                  (unsigned long long)obs.lookup_misses,
                  (unsigned long long)obs.lookup_calls,
                  (unsigned long long)obs.ready_true,
                  (unsigned long long)obs.ready_false,
                  (unsigned long long)obs.try_calls,
                  (unsigned long long)obs.peek_calls);
    DOCA_LOG_INFO("DPU observability: rt_null=%llu field_null=%llu not_field_mode=%llu not_tagged_mode=%llu empty_text=%llu scan_truncated_reject=%llu match_true_when_ready=%llu",
                  (unsigned long long)obs.rt_null,
                  (unsigned long long)obs.field_null,
                  (unsigned long long)obs.not_field_mode,
                  (unsigned long long)obs.not_tagged_mode,
                  (unsigned long long)obs.empty_text,
                  (unsigned long long)obs.scan_truncated_reject,
                  (unsigned long long)obs.match_true_when_ready);

    // Runtime async metrics snapshot (tagged mode).
    sinsp_dpu_regex_runtime *rt = sinsp_get_global_dpu_regex_runtime();
    if (rt != nullptr) {
        sinsp_dpu_regex_metrics m{};
        if (sinsp_dpu_regex_collect_metrics(rt, &m)) {
            DOCA_LOG_INFO("DPU runtime: prefetch_tagged=%llu (async=%llu, threadcache_fallback=%llu)",
                          (unsigned long long)m.tagged_prefetch_calls,
                          (unsigned long long)m.tagged_prefetch_async_accepted,
                          (unsigned long long)m.tagged_prefetch_threadcache_fallback);
            DOCA_LOG_INFO("DPU runtime: try=%llu peek=%llu ready(immediate=%llu after_wait=%llu) not_ready=%llu allow_enqueue_on_miss=%llu",
                          (unsigned long long)m.tagged_try_calls,
                          (unsigned long long)m.tagged_peek_calls,
                          (unsigned long long)m.tagged_ready_immediate,
                          (unsigned long long)m.tagged_ready_after_wait,
                          (unsigned long long)m.tagged_not_ready,
                          (unsigned long long)m.tagged_allow_enqueue_on_miss);
            DOCA_LOG_INFO("DPU runtime: enqueue(new=%llu dedup_ready=%llu dedup_inflight=%llu) submit(ok=%llu again=%llu err=%llu) poll_ok=%llu ready_inserts=%llu",
                          (unsigned long long)m.async_enqueue_new,
                          (unsigned long long)m.async_enqueue_dedup_ready,
                          (unsigned long long)m.async_enqueue_dedup_inflight,
                          (unsigned long long)m.async_submit_ok,
                          (unsigned long long)m.async_submit_again,
                          (unsigned long long)m.async_submit_err,
                          (unsigned long long)m.async_poll_ok,
                          (unsigned long long)m.async_ready_inserts);
            DOCA_LOG_INFO("DPU runtime peaks: queue=%llu inflight=%llu ready=%llu",
                          (unsigned long long)m.async_queue_peak,
                          (unsigned long long)m.async_inflight_peak,
                          (unsigned long long)m.async_ready_peak);
        }
    }

    std::vector<std::string> miss_keys;
    sinsp_filter_check_collect_dpu_lookup_miss_keys(miss_keys, 32);
    if (!miss_keys.empty()) {
        DOCA_LOG_INFO("DPU lookup miss keys (sample, last %zu):", miss_keys.size());
        for (const auto &k : miss_keys) {
            DOCA_LOG_INFO("  %s", k.c_str());
        }
        DOCA_LOG_INFO("(Tune sampling via FALCO_DPU_OBS_SAMPLE_RATE, ring size via FALCO_DPU_OBS_KEYS_MAX)");
    }
}

// -----------------------------------------------------------------------------
// Rule engine implementation
// -----------------------------------------------------------------------------

/* Owns the capture replay context plus compiled Falco rules. */
class RuleEngine {
public:
    /* Read the YAML rule file and validate the user provided options. */
    bool load(const falco_rule_runtime_options *opts, std::string &err)
    {
        if (opts == nullptr || opts->rules_path == nullptr || opts->scap_path == nullptr) {
            err = "invalid options";
            return false;
        }
        opts_ = *opts;

        char *buffer = nullptr;
        size_t len = 0;
        doca_error_t rc = read_file(opts->rules_path, &buffer, &len);
        if (rc != DOCA_SUCCESS) {
            err = "failed to read rules file";
            return false;
        }
        std::unique_ptr<char, decltype(&free)> guard(buffer, free);
        rules_content_.assign(buffer, len);
        return true;
    }

    /* Initialize libsinsp and compile rule filters. */
    bool compile_filters(std::string &err)
    {
        return ensure_serial_ready(err, true);
    }

    /* Replay the capture and emit alerts for matching rules. */
    bool run()
    {
        total_alerts_.store(0);

        // Determine threading mode based on user options
        // Bluefield 2 DPU has 8 cores, so cap at 8 threads
        const uint32_t configured_threads =
            (opts_.worker_threads == 0)
                ? 1
                : (opts_.worker_threads > 8 ? 8 : opts_.worker_threads);
        bool ok = false;
        if (configured_threads <= 1) {
            ok = run_serial();
        } else {
            ok = run_parallel(configured_threads);
        }

        if (ok) {
            const auto total_alerts = total_alerts_.load();
            DOCA_LOG_INFO("Falco rules triggered %llu time(s)",
                          static_cast<unsigned long long>(total_alerts));
        }
        return ok;
    }

private:
    /* Log Falco loader errors/warnings with the full context blob. */
    void emit_load_messages(rule_loader::configuration &cfg, bool is_error)
    {
        auto contents = build_rules_contents(cfg);
        const std::string &message = cfg.res->as_string(true, contents);
        if (is_error) {
            DOCA_LOG_ERR("%s", message.c_str());
        } else {
            DOCA_LOG_WARN("%s", message.c_str());
        }
    }

    bool build_rule_bundle(sinsp *inspector,
                          RuleBundle &bundle,
                          std::string &err,
                          bool emit_warnings,
                          bool log_event_selection = false);
    void reset_rule_state();
    bool run_serial();
    bool run_parallel(uint32_t thread_count);
    uint64_t count_total_events() const;
    std::vector<EventSlice> compute_event_slices(uint64_t total_events, uint32_t workers) const;
    void process_event_slice(const EventSlice &slice, WorkerResult &result);
    bool build_alert_message(const RuntimeRule &runtime_rule,
                             sinsp_evt *evt,
                             std::string &message) const;
    void log_alert(const std::string &message, uint64_t event_ts, int source_line) const;
    std::unique_ptr<sinsp> create_inspector(std::string &err) const;
    bool ensure_serial_ready(std::string &err, bool emit_warnings);
    void process_event(RuleBundle &bundle, sinsp_evt *evt, int source_line);

    falco_rule_runtime_options opts_{};
    std::string rules_content_;
    std::unique_ptr<sinsp> inspector_;
    RuleBundle rule_bundle_;
    std::atomic<uint64_t> total_alerts_{0};
};

bool RuleEngine::ensure_serial_ready(std::string &err, bool emit_warnings)
{
    if (inspector_ && !rule_bundle_.runtime_rules.empty()) {
        return true;
    }

    inspector_ = create_inspector(err);
    if (!inspector_) {
        return false;
    }

    return build_rule_bundle(inspector_.get(), rule_bundle_, err, emit_warnings, emit_warnings);
}

bool RuleEngine::build_rule_bundle(sinsp *inspector,
                                   RuleBundle &bundle,
                                   std::string &err,
                                   bool emit_warnings,
                                   bool log_event_selection)
{
    if (inspector == nullptr) {
        err = "invalid inspector";
        return false;
    }

    bundle.filter_checks = std::make_unique<sinsp_filter_check_list>();
    auto *check_list = bundle.filter_checks.get();
    bundle.filter_factory = std::make_shared<sinsp_filter_factory>(inspector, *check_list);
    bundle.formatter_factory =
        std::make_shared<sinsp_evt_formatter_factory>(inspector, *check_list);

    indexed_vector<falco_source> sources;
    falco_source syscall_source;
    syscall_source.name = falco_common::syscall_source;
    syscall_source.filter_factory = bundle.filter_factory;
    syscall_source.formatter_factory = bundle.formatter_factory;
    sources.insert(syscall_source, syscall_source.name);

    rule_loader::configuration cfg(rules_content_,
                                   sources,
                                   opts_.rules_path ? opts_.rules_path : "rules");
    rule_loader::reader reader;
    rule_loader::collector collector;
    rule_loader::compiler compiler;

    if (!reader.read(cfg, collector, {})) {
        emit_load_messages(cfg, true);
        err = "falco rules parsing failed";
        return false;
    }

    bundle.compile_output = compiler.new_compile_output();
    compiler.compile(cfg, collector, *bundle.compile_output);
    if (!cfg.res->successful()) {
        emit_load_messages(cfg, true);
        err = "falco rules compilation failed";
        bundle.compile_output.reset();
        return false;
    }
    if (emit_warnings && cfg.res->has_warnings()) {
        emit_load_messages(cfg, false);
    }

    if (!bundle.dependency_tracker) {
        bundle.dependency_tracker = std::make_shared<sinsp_filter_dependency_tracker>();
    }
    bundle.dependency_tracker->reset();

    bundle.runtime_rules.clear();
    bundle.runtime_rules.reserve(bundle.compile_output->rules.size());
    for (auto &rule : bundle.compile_output->rules) {
        RuntimeRule entry;
        entry.rule = &rule;
        const std::string formatter_pattern = rule.output.empty() ? "%evt.output" : rule.output;
        entry.formatter = bundle.formatter_factory->create_formatter(formatter_pattern);
        if (rule.filter) {
            rule.filter->set_rule_identifier(rule.name);
            rule.filter->set_dependency_tracker(bundle.dependency_tracker);
        }
        bundle.runtime_rules.push_back(std::move(entry));
    }

    // Prepare event-level DPU prefetch formatters.
    // This is a pure performance hint: it scans selected high-value fields once
    // per event, allowing later filter comparisons to hit the DPU cache.
    bundle.dpu_prefetch_fields = parse_env_csv_list("FALCO_DPU_PREFETCH_FIELDS", "proc.cmdline,fd.name");
    bundle.dpu_prefetch_formatters.clear();
    bundle.dpu_prefetch_formatters.reserve(bundle.dpu_prefetch_fields.size());
    for (const auto &field : bundle.dpu_prefetch_fields) {
        if (!bundle.formatter_factory) {
            bundle.dpu_prefetch_formatters.push_back(nullptr);
            continue;
        }
        const std::string fmt = std::string("%") + field;
        bundle.dpu_prefetch_formatters.push_back(bundle.formatter_factory->create_formatter(fmt));
    }

    if (bundle.runtime_rules.empty()) {
        err = "no rules compiled";
        return false;
    }

    // Configure event selection if enabled
    if (opts_.enable_event_selection) {
        // Extract syscall codes from all rule conditions
        std::vector<const libsinsp::filter::ast::expr*> rule_conditions;
        rule_conditions.reserve(bundle.compile_output->rules.size());
        for (const auto &rule : bundle.compile_output->rules) {
            if (rule.condition) {
                rule_conditions.push_back(rule.condition.get());
            }
        }

        // Build event selection configuration
        falco_demo::event_selection::event_selection_config selection_config;
        selection_config.include_all_syscalls = opts_.include_all_syscalls;
        selection_config.repair_state = opts_.repair_state;

        // Parse custom syscalls if provided
        if (opts_.custom_syscalls != nullptr && opts_.custom_syscalls[0] != '\0') {
            auto custom_list = parse_csv_string(opts_.custom_syscalls);
            selection_config.custom_syscalls.insert(custom_list.begin(), custom_list.end());
        }

        // Compute the selected syscall set
        bundle.selected_sc_set = falco_demo::event_selection::compute_selected_sc_set_from_rules(
            rule_conditions, selection_config);

        // Convert to event set for fast lookup during event processing
        bundle.selected_event_set = libsinsp::events::sc_set_to_event_set(bundle.selected_sc_set);

        // Log the selected events (only once, controlled by log_event_selection flag)
        if (log_event_selection) {
            libsinsp::events::set<ppm_sc_code> rules_sc_set;
            for (const auto* condition : rule_conditions) {
                if (condition) {
                    rules_sc_set = rules_sc_set.merge(
                        falco_demo::event_selection::extract_sc_codes_from_filter(condition));
                }
            }
            falco_demo::event_selection::log_selected_events(bundle.selected_sc_set, rules_sc_set);
        }
    } else {
        // Event selection disabled - clear sets to process all events
        bundle.selected_sc_set.clear();
        bundle.selected_event_set.clear();
        if (log_event_selection) {
            DOCA_LOG_INFO("Event selection disabled - processing all events");
        }
    }

    return true;
}

void RuleEngine::reset_rule_state()
{
    if (!rule_bundle_.dependency_tracker) {
        rule_bundle_.dependency_tracker = std::make_shared<sinsp_filter_dependency_tracker>();
    }
    rule_bundle_.dependency_tracker->reset();
    for (auto &runtime_rule : rule_bundle_.runtime_rules) {
        if (runtime_rule.rule && runtime_rule.rule->filter) {
            runtime_rule.rule->filter->set_dependency_tracker(rule_bundle_.dependency_tracker);
            runtime_rule.rule->filter->reset_policy_state();
        }
    }
}

bool RuleEngine::build_alert_message(const RuntimeRule &runtime_rule,
                                     sinsp_evt *evt,
                                     std::string &message) const
{
    if (runtime_rule.rule == nullptr) {
        return false;
    }
    const std::string priority =
        falco_common::format_priority(runtime_rule.rule->priority);
    std::string payload;
    const bool has_payload =
        runtime_rule.formatter && runtime_rule.formatter->tostring(evt, payload);

    message.clear();
    message.reserve(64 + runtime_rule.rule->name.size() + priority.size() + payload.size());
    message.append("[FALCO] ");
    message.append(runtime_rule.rule->name);
    message.append(" | ");
    message.append(ALERT_RED_START);
    message.append(priority);
    message.append(ALERT_RED_RESET);
    if (has_payload) {
        message.append(" | ");
        message.append(payload);
    }
    return true;
}

void RuleEngine::log_alert(const std::string &message, uint64_t event_ts, int source_line) const
{
    std::string timestamp;
    if (event_ts != 0) {
        sinsp_utils::ts_to_string(event_ts, &timestamp, true, true);
    }
    if (timestamp.empty()) {
        timestamp = "0000-00-00 00:00:00.000000000";
    }

    std::string log_line;
    log_line.reserve(64 + timestamp.size() + message.size());
    log_line.append("[");
    log_line.append(timestamp);
    log_line.append("][DOCA][INF][FALCO_DEMO::RULE_RUNTIME:");
    log_line.append(std::to_string(source_line));
    log_line.append("]: ");
    log_line.append(message);

    std::fprintf(stdout, "%s\n", log_line.c_str());
}

std::unique_ptr<sinsp> RuleEngine::create_inspector(std::string &err) const
{
    try {
        auto instance = std::make_unique<sinsp>();
        instance->open_savefile(opts_.scap_path);
        return instance;
    } catch (const sinsp_exception &e) {
        err = e.what();
        return nullptr;
    }
}

void RuleEngine::process_event(RuleBundle &bundle, sinsp_evt *evt, int source_line)
{
    if (evt == nullptr) {
        return;
    }

    // Event selection: skip events not in the selected event set
    // This provides significant performance improvement by avoiding
    // rule evaluation for events that cannot match any rule.
    if (opts_.enable_event_selection && !bundle.selected_event_set.empty()) {
        ppm_event_code event_type = static_cast<ppm_event_code>(evt->get_type());
        if (!falco_demo::event_selection::should_process_event(event_type, bundle.selected_event_set)) {
            return; // Skip this event - not in selected set
        }
    }

    // Event-level DPU prefetch: extract a small set of field strings and ask
    // the DPU runtime to scan them early.
    // Note: current runtime prefetch is synchronous, but still removes repeated
    // per-compare scans by filling the per-thread cache ahead of time.
    sinsp_dpu_regex_runtime *dpu_rt = sinsp_get_global_dpu_regex_runtime();
    if (dpu_rt != nullptr && !bundle.dpu_prefetch_fields.empty()) {
        // Timing: total prefetch time for this event
        struct timespec prefetch_start_ts;
        if (prefetch_timing_is_enabled()) {
            clock_gettime(CLOCK_MONOTONIC, &prefetch_start_ts);
        }

        const size_t min_len = parse_env_size_t("FALCO_DPU_PREFETCH_MIN_LEN", 16, 0, 65536);
        const bool is_field_mode = sinsp_dpu_regex_is_field_mode(dpu_rt);
        const bool is_tagged = is_field_mode && sinsp_dpu_regex_is_tagged_mode(dpu_rt);

        std::string value;
        for (size_t i = 0; i < bundle.dpu_prefetch_fields.size(); ++i) {
            const auto &field = bundle.dpu_prefetch_fields[i];
            if (i >= bundle.dpu_prefetch_formatters.size())
                break;
            const auto &fmt = bundle.dpu_prefetch_formatters[i];
            if (!fmt)
                continue;

            // Timing: field extraction
            struct timespec extract_start_ts;
            if (prefetch_timing_is_enabled()) {
                clock_gettime(CLOCK_MONOTONIC, &extract_start_ts);
            }
            value.clear();
            bool extracted = fmt->tostring(evt, value);
            if (prefetch_timing_is_enabled()) {
                struct timespec extract_end_ts;
                clock_gettime(CLOCK_MONOTONIC, &extract_end_ts);
                uint64_t extract_ns = (extract_end_ts.tv_sec - extract_start_ts.tv_sec) * 1000000000ULL +
                                      (extract_end_ts.tv_nsec - extract_start_ts.tv_nsec);
                g_field_extract_ns.fetch_add(extract_ns, std::memory_order_relaxed);
                g_field_extract_count.fetch_add(1, std::memory_order_relaxed);
            }

            if (!extracted)
                continue;
            if (value.size() < min_len)
                continue;

            const size_t max_scan = is_tagged
                                      ? sinsp_dpu_regex_max_scan_len_for_field(dpu_rt, field.c_str())
                                      : sinsp_dpu_regex_max_scan_len(dpu_rt);
            const size_t scan_len = (max_scan > 0 && value.size() > max_scan) ? max_scan : value.size();
            if (scan_len == 0)
                continue;

            if (is_field_mode) {
                if (is_tagged) {
                    sinsp_dpu_regex_prefetch_tagged(dpu_rt, field.c_str(), value.data(), scan_len);
                } else {
                    sinsp_dpu_regex_prefetch_field(dpu_rt, field.c_str(), value.data(), scan_len);
                }
            } else {
                sinsp_dpu_regex_prefetch(dpu_rt, value.data(), scan_len);
            }
        }

        // Timing: end of prefetch for this event
        if (prefetch_timing_is_enabled()) {
            struct timespec prefetch_end_ts;
            clock_gettime(CLOCK_MONOTONIC, &prefetch_end_ts);
            uint64_t prefetch_ns = (prefetch_end_ts.tv_sec - prefetch_start_ts.tv_sec) * 1000000000ULL +
                                   (prefetch_end_ts.tv_nsec - prefetch_start_ts.tv_nsec);
            g_prefetch_total_ns.fetch_add(prefetch_ns, std::memory_order_relaxed);
            g_prefetch_count.fetch_add(1, std::memory_order_relaxed);
        }
    }

    for (auto &runtime_rule : bundle.runtime_rules) {
        if (runtime_rule.rule == nullptr || runtime_rule.rule->filter == nullptr) {
            continue;
        }
        if (!runtime_rule.rule->filter->run(evt)) {
            continue;
        }
        std::string message;
        if (build_alert_message(runtime_rule, evt, message)) {
            total_alerts_.fetch_add(1);
            log_alert(message, evt->get_ts(), source_line);
        }
    }
}

bool RuleEngine::run_serial()
{
    if (!inspector_ || rule_bundle_.runtime_rules.empty()) {
        std::string err;
        if (!ensure_serial_ready(err, true)) {
            DOCA_LOG_ERR("Failed to prepare serial replay: %s", err.c_str());
            return false;
        }
    }

    // Build the DPU regex runtime after patterns have been registered during
    // filter compilation. If build fails, disable it to ensure CPU fallback.
    sinsp_dpu_regex_runtime *dpu_rt = sinsp_get_global_dpu_regex_runtime();
    if (dpu_rt != nullptr) {
        if (!sinsp_dpu_regex_build(dpu_rt)) {
            DOCA_LOG_WARN("Unable to build DPU regex runtime, continuing with CPU fallback");
            sinsp_set_global_dpu_regex_runtime(nullptr);
        }
    }

    reset_rule_state();

    sinsp_evt *evt = nullptr;
    uint64_t processed = 0;
    while (true) {
        int32_t rc = inspector_->next(&evt);
        if (rc == SCAP_EOF) {
            break;
        }
        if (rc != SCAP_SUCCESS) {
            DOCA_LOG_ERR("Failed to read SCAP event (rc=%d)", rc);
            return false;
        }
        ++processed;
        process_event(rule_bundle_, evt, __LINE__);
        if (opts_.max_events && processed >= opts_.max_events) {
            break;
        }
    }
    return true;
}

bool RuleEngine::run_parallel(uint32_t thread_count)
{
    const uint64_t total_events = count_total_events();
    if (total_events <= thread_count) {
        return run_serial();
    }

    // For small event counts, the overhead of thread management
    // outweighs the benefits of parallelism.
    uint64_t slice_events = total_events / thread_count;
    if ((thread_count <= 2 && slice_events <= 20000) || 
        (thread_count <= 4 && slice_events <= 5000)  ||
        (thread_count <= 8 && slice_events <= 2000)) {
        DOCA_LOG_WARN("fallback to serial, threads=%u, slices=%llu",
                  thread_count,
                  static_cast<unsigned long long>(slice_events));
        return run_serial();
    }

    const std::vector<EventSlice> slices = compute_event_slices(total_events, thread_count);
    if (slices.empty()) {
        return run_serial();
    }

    // Ensure the DPU runtime (if enabled) is built only after at least one
    // filter compilation pass registers the patterns.
    // Also log event selection info once from the main thread.
    sinsp_dpu_regex_runtime *dpu_rt = sinsp_get_global_dpu_regex_runtime();
    {
        std::string prep_err;
        auto prep_inspector = create_inspector(prep_err);
        if (!prep_inspector) {
            DOCA_LOG_WARN("Unable to prepare patterns (open failed): %s", prep_err.c_str());
            if (dpu_rt != nullptr) {
                sinsp_set_global_dpu_regex_runtime(nullptr);
            }
        } else {
            RuleBundle prep_bundle;
            // Log event selection info from main thread (log_event_selection=true)
            if (!build_rule_bundle(prep_inspector.get(), prep_bundle, prep_err, false, true)) {
                DOCA_LOG_WARN("Unable to prepare patterns (compile failed): %s", prep_err.c_str());
                if (dpu_rt != nullptr) {
                    sinsp_set_global_dpu_regex_runtime(nullptr);
                }
            } else if (dpu_rt != nullptr && !sinsp_dpu_regex_build(dpu_rt)) {
                DOCA_LOG_WARN("Unable to build DPU regex runtime, continuing with CPU fallback");
                sinsp_set_global_dpu_regex_runtime(nullptr);
            }
        }
    }
    
    std::vector<WorkerResult> results(slices.size());
    std::vector<std::thread> threads;
    threads.reserve(slices.size());
    for (size_t idx = 0; idx < slices.size(); ++idx) {
        results[idx].slice = slices[idx];
        threads.emplace_back(&RuleEngine::process_event_slice, this, slices[idx], std::ref(results[idx]));
    }
    for (auto &t : threads) {
        if (t.joinable()) {
            t.join();
        }
    }

    bool ok = true;
    for (auto &result : results) {
        if (!result.error.empty()) {
            ok = false;
            DOCA_LOG_ERR("Worker for events [%llu, %llu) failed: %s",
                         static_cast<unsigned long long>(result.slice.start),
                         static_cast<unsigned long long>(result.slice.end),
                         result.error.c_str());
        }
    }

    return ok;
}

uint64_t RuleEngine::count_total_events() const
{
    if (opts_.scap_path == nullptr) {
        return 0;
    }

    struct scap_platform *platform = scap_savefile_alloc_platform(nullptr, nullptr);
    if (platform == nullptr) {
        DOCA_LOG_ERR("Unable to allocate SCAP savefile platform");
        return 0;
    }

    struct scap_savefile_engine_params params = {};
    params.fd = 0;
    params.fname = opts_.scap_path;
    params.start_offset = 0;
    params.fbuffer_size = 0;
    params.platform = platform;

    scap_open_args oargs = {};
    oargs.import_users = false;
    oargs.engine_params = &params;

    char error[SCAP_LASTERR_SIZE] = {0};
    int32_t rc_open = SCAP_FAILURE;
    scap_t *handle = scap_open(&oargs, &scap_savefile_engine, error, &rc_open);
    if (handle == nullptr || rc_open != SCAP_SUCCESS) {
        DOCA_LOG_ERR("Unable to open SCAP file for counting: %s", error);
        scap_platform_close(platform);
        scap_platform_free(platform);
        return 0;
    }

    scap_evt *evt = nullptr;
    uint16_t devid = 0;
    uint32_t flags = 0;
    uint64_t total = 0;
    while (true) {
        int32_t rc = scap_next(handle, &evt, &devid, &flags);
        if (rc == SCAP_EOF) {
            break;
        }
        if (rc != SCAP_SUCCESS) {
            DOCA_LOG_ERR("Failed while counting SCAP events (rc=%d)", rc);
            break;
        }
        ++total;
        if (opts_.max_events && total >= opts_.max_events) {
            break;
        }
    }

    scap_close(handle);
    scap_platform_close(platform);
    scap_platform_free(platform);
    return total;
}

std::vector<EventSlice> RuleEngine::compute_event_slices(uint64_t total_events,
                                                         uint32_t workers) const
{
    std::vector<EventSlice> slices;
    if (total_events == 0 || workers == 0) {
        return slices;
    }

    const uint32_t clamped_workers = static_cast<uint32_t>(std::min<uint64_t>(workers, total_events));
    slices.reserve(clamped_workers);
    const uint64_t base = total_events / clamped_workers;
    const uint64_t remainder = total_events % clamped_workers;

    uint64_t cursor = 0;
    for (uint32_t idx = 0; idx < clamped_workers; ++idx) {
        uint64_t length = base + (idx < remainder ? 1 : 0);
        EventSlice slice;
        slice.start = cursor;
        slice.end = cursor + length;
        cursor = slice.end;
        if (slice.start == slice.end) {
            continue;
        }
        slices.push_back(slice);
    }
    return slices;
}

void RuleEngine::process_event_slice(const EventSlice &slice, WorkerResult &result)
{
    result.slice = slice;
    if (slice.start >= slice.end) {
        return;
    }

    std::string reader_err;
    auto reader = create_inspector(reader_err);
    if (!reader) {
        result.error = reader_err;
        return;
    }

    RuleBundle bundle;
    std::string err;
    if (!build_rule_bundle(reader.get(), bundle, err, false, false)) {
        result.error = err;
        return;
    }

    sinsp_evt *evt = nullptr;
    uint64_t current = 0;
    while (current < slice.start) {
        int32_t rc = reader->next(&evt);
        if (rc == SCAP_EOF) {
            return;
        }
        if (rc != SCAP_SUCCESS) {
            result.error = "fast-forward failure (rc=" + std::to_string(rc) + ")";
            return;
        }
        ++current;
    }

    while (current < slice.end) {
        int32_t rc = reader->next(&evt);
        if (rc == SCAP_EOF) {
            break;
        }
        if (rc != SCAP_SUCCESS) {
            result.error = "event read failure (rc=" + std::to_string(rc) + ")";
            return;
        }

        process_event(bundle, evt, __LINE__);

        ++current;
    }
}

} // namespace

/* External entry-point wiring the DPU regex runtime (if configured) into the
 * reusable RuleEngine helper.
 */
int sinsp_rule_runtime_run(const struct falco_rule_runtime_options *opts)
{
    if (opts == nullptr) {
        return -1;
    }

    // libsinsp's logger is global and, in this demo tree, defaults to stderr.
    // Reset it here so we don't spam stdout/stderr with internal INFO logs
    // (e.g. "Trying to open the right engine!") during multi-threaded runs.
    libsinsp_logger()->reset();

    std::string err;
    RuleEngine engine;
    if (!engine.load(opts, err)) {
        DOCA_LOG_ERR("Falco rule loader error: %s", err.c_str());
        return -1;
    }

    sinsp_dpu_regex_runtime *dpu_rt = nullptr;
    if (opts->dpu_pci_addr && opts->dpu_pci_addr[0] != '\0') {
        const char *work_dir_env = std::getenv("FALCO_DPU_REGEX_WORK_DIR");
        const char *work_dir = (work_dir_env && work_dir_env[0] != '\0') ? work_dir_env : "regex_rules/autogen";
        struct sinsp_dpu_regex_options dpu_opts = {
            .pci_addr = opts->dpu_pci_addr,
            .work_dir = work_dir,
            .scratch_buffer_size = 8192,
        };
        dpu_rt = sinsp_dpu_regex_runtime_create(&dpu_opts);
        if (dpu_rt == nullptr) {
            DOCA_LOG_WARN("Unable to initialize DPU regex runtime at %s", opts->dpu_pci_addr);
        } else {
            // Optional Direction-B field-mode. This loads precompiled per-field
            // DBs and avoids runtime rxpc compilation.
            const char *field_mode = std::getenv("FALCO_DPU_REGEX_FIELD_MODE");
            if (field_mode && field_mode[0] == '2') {
                const char *tagged_bin_env = std::getenv("FALCO_DPU_REGEX_TAGGED_BINARY");
                const char *map_csv_env = std::getenv("FALCO_DPU_REGEX_RULE_ID_MAP");
                const char *tagged_bin = (tagged_bin_env && tagged_bin_env[0] != '\0')
                                           ? tagged_bin_env
                                           : "regex_rules/autogen/falco_tagged.rof2.binary";
                const char *map_csv = (map_csv_env && map_csv_env[0] != '\0') ? map_csv_env : "rules/rule_id_map.csv";
                if (!sinsp_dpu_regex_load_tagged_binary(dpu_rt, tagged_bin, map_csv)) {
                    DOCA_LOG_WARN("Tagged field-mode requested but failed to load DB; falling back to runtime-compiled DB");
                } else {
                    DOCA_LOG_INFO("Tagged field-mode enabled (binary=%s map=%s)", tagged_bin, map_csv);
                }
            } else if (field_mode && field_mode[0] == '1') {
                const char *by_field_dir_env = std::getenv("FALCO_DPU_REGEX_BY_FIELD_DIR");
                const char *map_csv_env = std::getenv("FALCO_DPU_REGEX_RULE_ID_MAP");
                const char *by_field_dir = (by_field_dir_env && by_field_dir_env[0] != '\0')
                                             ? by_field_dir_env
                                             : "regex_rules/autogen/by_field";
                const char *map_csv = (map_csv_env && map_csv_env[0] != '\0') ? map_csv_env : "rules/rule_id_map.csv";
                if (!sinsp_dpu_regex_load_field_binaries(dpu_rt, by_field_dir, map_csv)) {
                    DOCA_LOG_WARN("Field-mode requested but failed to load DBs; falling back to runtime-compiled DB");
                } else {
                    DOCA_LOG_INFO("Field-mode enabled (by_field_dir=%s map=%s)", by_field_dir, map_csv);
                }
            }
            sinsp_set_global_dpu_regex_runtime(dpu_rt);

            /* Warmup engines at startup to avoid lazy initialization overhead.
             * Controlled by FALCO_DPU_REGEX_WARMUP env var (default: enabled).
             */
            const char *warmup_env = std::getenv("FALCO_DPU_REGEX_WARMUP");
            if (warmup_env == nullptr || warmup_env[0] != '0') {
                DOCA_LOG_INFO("Pre-warming DPU regex engines...");
                size_t warmed = sinsp_dpu_regex_warmup_engines(dpu_rt);
                DOCA_LOG_INFO("Engine warmup complete: %zu engines initialized", warmed);
            } else {
                DOCA_LOG_INFO("Engine warmup disabled (FALCO_DPU_REGEX_WARMUP=0)");
            }
        }
    }

    // Start timing after warmup completes
    auto post_warmup_start = std::chrono::steady_clock::now();

    const uint32_t configured_threads =
        (opts->worker_threads == 0)
            ? 1
            : (opts->worker_threads > 8 ? 8 : opts->worker_threads);

    // In parallel mode, each worker creates its own inspector and compiles
    // filters locally. Avoid creating an extra sinsp instance here.
    if (configured_threads <= 1) {
        bool ok = engine.compile_filters(err);
        if (!ok) {
            DOCA_LOG_ERR("Failed to compile rules: %s", err.c_str());
            sinsp_set_global_dpu_regex_runtime(nullptr);
            sinsp_dpu_regex_runtime_destroy(dpu_rt);
            return -1;
        }
    }

    if (opts->collect_filter_stats) {
        sinsp_filter_check_reset_cmpop_stats();
        sinsp_filter_check_enable_cmpop_stats(true);

        // Enable extra DPU observability for debugging effectiveness.
        sinsp_filter_check_reset_dpu_obs_stats();
        sinsp_filter_check_enable_dpu_obs_stats(true);
        if (dpu_rt != nullptr) {
            sinsp_dpu_regex_reset_metrics(dpu_rt);
        }
    }

    auto event_processing_start = std::chrono::steady_clock::now();
    bool ok = engine.run();
    auto event_processing_end = std::chrono::steady_clock::now();
    auto event_processing_ms = std::chrono::duration_cast<std::chrono::milliseconds>(event_processing_end - event_processing_start).count();

    if (opts->collect_filter_stats) {
        sinsp_filter_check_enable_cmpop_stats(false);
        sinsp_filter_check_enable_dpu_obs_stats(false);
        log_cmpop_stats();
    }

    /* Print DPU regex timing stats if enabled */
    dpu_regex_print_init_stats();
    dpu_regex_print_timing_stats();
    dpu_runtime_print_timing_stats();
    print_prefetch_timing_stats();

    // Print post-warmup timing breakdown
    auto post_warmup_end = std::chrono::steady_clock::now();
    auto post_warmup_ms = std::chrono::duration_cast<std::chrono::milliseconds>(post_warmup_end - post_warmup_start).count();
    DOCA_LOG_INFO("=== Execution Time Breakdown ===");
    DOCA_LOG_INFO("Event processing time: %lld ms", (long long)event_processing_ms);
    DOCA_LOG_INFO("Post-warmup total time: %lld ms", (long long)post_warmup_ms);

    auto destroy_start = std::chrono::steady_clock::now();
    sinsp_set_global_dpu_regex_runtime(nullptr);
    sinsp_dpu_regex_runtime_destroy(dpu_rt);
    auto destroy_end = std::chrono::steady_clock::now();
    auto destroy_ms = std::chrono::duration_cast<std::chrono::milliseconds>(destroy_end - destroy_start).count();
    DOCA_LOG_INFO("Engine destroy time: %lld ms", (long long)destroy_ms);

    return ok ? 0 : -1;
}
