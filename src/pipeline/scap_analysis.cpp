#include "pipeline/scap_analysis.h"

#include <inttypes.h>

#include <algorithm>
#include <cstring>
#include <limits>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>
#include <time.h>

#include <doca_log.h>

#include <libscap/engine/savefile/savefile_public.h>
#include <libscap/scap.h>
#include <libscap/scap_engines.h>
#include <libscap/scap_open.h>
#include <libscap/scap_platform.h>
#include <libsinsp/events/sinsp_events.h>
// libsinsp for optional inspector-backed processing
#include <libsinsp/sinsp.h>
#include <libsinsp/eventformatter.h>
#include <libsinsp/filter_check_list.h>

DOCA_LOG_REGISTER(FALCO_DEMO::SCAP_ANALYZER);

/* Offline capture analyzer used by the demo CLI for quick SCAP introspection. */

// -----------------------------------------------------------------------------
// Aggregation helpers
// -----------------------------------------------------------------------------

struct entry_summary {
    std::string key;
    uint64_t value;
};

/* Return the top-N entries sorted by value descending (key as tiebreaker). */
static std::vector<entry_summary> top_entries(const std::unordered_map<std::string, uint64_t> &src,
                                              size_t limit)
{
    std::vector<entry_summary> items;
    items.reserve(src.size());
    for (const auto &kv : src)
        items.push_back({kv.first, kv.second});
    std::sort(items.begin(), items.end(), [](const entry_summary &a, const entry_summary &b) {
        if (a.value == b.value)
            return a.key < b.key;
        return a.value > b.value;
    });
    if (items.size() > limit)
        items.resize(limit);
    return items;
}

// -----------------------------------------------------------------------------
// Logging helpers
// -----------------------------------------------------------------------------

/* Log host level metadata embedded in the SCAP file. */
static void log_machine_info(const scap_machine_info *info)
{
    if (info == NULL)
        return;
    double gib = 0.0;
    if (info->memory_size_bytes > 0)
        gib = static_cast<double>(info->memory_size_bytes) / (1024.0 * 1024.0 * 1024.0);
    DOCA_LOG_INFO("SCAP capture host hostname=%s cpus=%u mem=%.2f GiB boot_ts_ns=%" PRIu64,
                  info->hostname,
                  info->num_cpus,
                  gib,
                  info->boot_ts_epoch);
}

/* Emit scap driver statistics once replay is finished. */
static void log_capture_stats(scap_t *handle)
{
    if (handle == NULL)
        return;
    struct scap_stats stats;
    memset(&stats, 0, sizeof(stats));
    if (scap_get_stats(handle, &stats) != SCAP_SUCCESS) {
        DOCA_LOG_WARN("Failed to fetch SCAP capture stats: %s", scap_getlasterr(handle));
        return;
    }
    DOCA_LOG_INFO("SCAP driver stats: events=%" PRIu64 " drops=%" PRIu64 " buffer_drops=%" PRIu64,
                  stats.n_evts,
                  stats.n_drops,
                  stats.n_drops_buffer);
}

// -----------------------------------------------------------------------------
// Formatting helpers
// -----------------------------------------------------------------------------

/* Present a human friendly duration for capture span logs. */
static std::string format_duration(uint64_t start_ns, uint64_t end_ns)
{
    if (end_ns <= start_ns)
        return "0s";
    const double seconds = static_cast<double>(end_ns - start_ns) / 1e9;
    std::ostringstream oss;
    oss.setf(std::ios::fixed);
    oss.precision(seconds >= 10.0 ? 1 : 3);
    oss << seconds << "s";
    return oss.str();
}

/* Build a compact textual preview of a SCAP event. */
static std::string format_event_preview(const scap_evt *evt, const char *evt_name, uint64_t index)
{
    std::ostringstream oss;
    oss << "#" << index << " ts=" << scap_event_get_ts(const_cast<scap_evt *>(evt))
        << " type=" << (evt_name ? evt_name : "<unknown>")
        << " tid=" << scap_event_get_tid(const_cast<scap_evt *>(evt))
        << " nparams=" << scap_event_get_nparams(const_cast<scap_evt *>(evt));
    return oss.str();
}

/* Return monotonic wall-clock time in nanoseconds. */
static uint64_t wall_clock_now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

// -----------------------------------------------------------------------------
// SCAP lifecycle helpers
// -----------------------------------------------------------------------------

/* Open a savefile engine for offline analysis and return handle/platform. */
static doca_error_t open_savefile_handle(const char *path,
                                         scap_t **out_handle,
                                         struct scap_platform **out_platform)
{
    struct scap_platform *platform = scap_savefile_alloc_platform(NULL, NULL);
    if (platform == NULL)
        return DOCA_ERROR_NO_MEMORY;

    struct scap_savefile_engine_params params;
    memset(&params, 0, sizeof(params));
    params.fname = path;
    params.platform = platform;

    struct scap_open_args oargs;
    memset(&oargs, 0, sizeof(oargs));
    oargs.engine_params = &params;

    char errbuf[SCAP_LASTERR_SIZE] = {0};
    int32_t rc = 0;
    scap_t *handle = scap_open(&oargs, &scap_savefile_engine, errbuf, &rc);
    if (handle == NULL) {
        DOCA_LOG_ERR("Unable to open SCAP file %s: %s", path, errbuf);
        scap_platform_free(platform);
        return DOCA_ERROR_IO_FAILED;
    }

    *out_handle = handle;
    *out_platform = platform;
    return DOCA_SUCCESS;
}

// -----------------------------------------------------------------------------
// Public entry point
// -----------------------------------------------------------------------------

/* Replay the capture either through bare libscap or the full libsinsp stack. */
doca_error_t scap_analysis_run(const struct scap_analysis_options *options)
{
    if (options == NULL || options->capture_path == NULL || options->capture_path[0] == '\0')
        return DOCA_ERROR_INVALID_VALUE;

    const uint64_t wall_start_ns = wall_clock_now_ns();
    scap_t *handle = NULL;
    struct scap_platform *platform = NULL;
    doca_error_t status = open_savefile_handle(options->capture_path, &handle, &platform);
    if (status != DOCA_SUCCESS)
        return status;

    DOCA_LOG_INFO("Starting SCAP analysis for %s", options->capture_path);
    log_machine_info(scap_get_machine_info(platform));

    std::unordered_map<std::string, uint64_t> type_counters;
    uint64_t processed = 0;
    uint64_t total_bytes = 0;
    uint64_t first_ts = 0;
    uint64_t last_ts = 0;
    const uint64_t max_events = (options->max_events == 0)
                                    ? std::numeric_limits<uint64_t>::max()
                                    : options->max_events;
    const uint32_t preview_limit =
        (options->verbose && options->preview_event_count > 0) ? options->preview_event_count : 0;
    uint32_t preview_emitted = 0;

    int32_t rc = SCAP_SUCCESS;

    if (options->use_sinsp) {
        try {
            // Create an inspector that will open the savefile and maintain state
            sinsp inspector;

            // Prepare formatter infrastructure using the default set of checks
            sinsp_filter_check_list checks;
            sinsp_evt_formatter_factory fmt_factory(&inspector, checks);
            auto formatter = fmt_factory.create_formatter(DEFAULT_OUTPUT_STR);

            inspector.open_savefile(options->capture_path);

            sinsp_evt *sevt = NULL;
            while ((rc = inspector.next(&sevt)) == SCAP_SUCCESS) {
                ++processed;

                if (first_ts == 0)
                    first_ts = sevt->get_ts();
                last_ts = sevt->get_ts();

                const char *evt_name = sevt->get_name();
                if (!evt_name)
                    evt_name = "<unknown>";
                type_counters[evt_name]++;

                // For offline captures, we can use scap length via the underlying scap evt
                scap_evt *backing = sevt->get_scap_evt();
                if (backing)
                    total_bytes += scap_event_getlen(backing);

                if (preview_limit > 0 && preview_emitted < preview_limit) {
                    std::string out;
                    if (formatter && formatter->tostring(sevt, out)) {
                        DOCA_LOG_INFO("[SCAP-SINSP] %s", out.c_str());
                    } else if (backing) {
                        DOCA_LOG_INFO("[SCAP-SINSP] %s", format_event_preview(backing, evt_name, processed).c_str());
                    } else {
                        DOCA_LOG_INFO("[SCAP-SINSP] #%" PRIu64 " type=%s", processed, evt_name);
                    }
                    ++preview_emitted;
                }

                if (processed >= max_events) {
                    DOCA_LOG_INFO("SCAP analysis reached the configured limit of %" PRIu64 " events",
                                  processed);
                    break;
                }
            }

            if (rc != SCAP_EOF && rc != SCAP_SUCCESS) {
                DOCA_LOG_WARN("SCAP (sinsp) replay stopped with status %d after %" PRIu64 " events", rc, processed);
            }

            inspector.close();
        } catch (const sinsp_exception &e) {
            DOCA_LOG_ERR("sinsp exception while processing savefile: %s", e.what());
        }
    } else {
        scap_evt *evt = NULL;
        uint16_t cpuid = 0;
        uint32_t evt_flags = 0;

        while ((rc = scap_next(handle, &evt, &cpuid, &evt_flags)) == SCAP_SUCCESS) {
            ++processed;

            if (first_ts == 0)
                first_ts = scap_event_get_ts(evt);
            last_ts = scap_event_get_ts(evt);

            const uint16_t evt_type = scap_event_get_type(evt);
            const struct ppm_event_info *info = libsinsp::events::info((ppm_event_code)evt_type);
            const char *evt_name = (info && info->name) ? info->name : "<unknown>";
            type_counters[evt_name]++;

            total_bytes += scap_event_getlen(evt);

            if (preview_limit > 0 && preview_emitted < preview_limit) {
                DOCA_LOG_INFO("[SCAP] %s", format_event_preview(evt, evt_name, processed).c_str());
                scap_print_event(evt, PRINT_FULL);
                ++preview_emitted;
            }

            if (processed >= max_events) {
                DOCA_LOG_INFO("SCAP analysis reached the configured limit of %" PRIu64 " events",
                              processed);
                break;
            }
        }

        if (rc != SCAP_EOF && rc != SCAP_SUCCESS) {
            DOCA_LOG_WARN("SCAP replay stopped with status %d after %" PRIu64 " events", rc, processed);
        }
    }

    const uint64_t wall_end_ns = wall_clock_now_ns();
    const double wall_duration_s = (wall_end_ns > wall_start_ns)
                                       ? (double)(wall_end_ns - wall_start_ns) / 1e9
                                       : 0.0;

    DOCA_LOG_INFO("SCAP total events processed: %" PRIu64, processed);
    DOCA_LOG_INFO("SCAP payload bytes processed: %" PRIu64, total_bytes);

    if (processed > 0 && wall_duration_s > 0.0) {
        const double eps = processed / wall_duration_s;
        const double avg_bytes = static_cast<double>(total_bytes) / processed;
        DOCA_LOG_INFO("Replay wall time %.3fs (~%.1f ev/s, avg payload %.1f bytes/event)",
                      wall_duration_s,
                      eps,
                      avg_bytes);
    }

    if (processed > 0 && last_ts > first_ts) {
        DOCA_LOG_INFO("Capture timespan %s",
                      format_duration(first_ts, last_ts).c_str());
    }

    const auto top_types = top_entries(type_counters, 5);
    if (!top_types.empty()) {
        std::ostringstream oss;
        for (size_t i = 0; i < top_types.size(); ++i) {
            if (i)
                oss << ", ";
            oss << top_types[i].key << "=" << top_types[i].value;
        }
        DOCA_LOG_INFO("Top SCAP event types: %s", oss.str().c_str());
    }

    log_capture_stats(handle);

    scap_close(handle);
    scap_platform_free(platform);

    DOCA_LOG_INFO("Finished SCAP analysis for %s", options->capture_path);
    return DOCA_SUCCESS;
}
