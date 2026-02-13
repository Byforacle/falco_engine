// Main pipeline for DPU-accelerated sysdig log anomaly detection
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include <doca_log.h>
#include <doca_argp.h>
#include <doca_error.h>

#include "pipeline/pipeline_options.h"
#include "pipeline/text_log_pipeline.h"
#include "platform/file_utils.h"
#include "falco_debug.h"
#include "falco/mini/mini_rule_eval.h"
#include "pipeline/scap_analysis.h"
#include "falco/sinsp/sinsp_rule_runtime.h"

DOCA_LOG_REGISTER(FALCO_DEMO::MAIN);
// -----------------------------------------------------------------------------
// CLI callbacks
// -----------------------------------------------------------------------------

static doca_error_t pci_address_callback(void *param, void *config)
{
    struct pipeline_options *opts = (struct pipeline_options *)config;
    char *pci_address = (char *)param;
    int len = strnlen(pci_address, DOCA_DEVINFO_PCI_ADDR_SIZE);
    if (len >= DOCA_DEVINFO_PCI_ADDR_SIZE)
        return DOCA_ERROR_INVALID_VALUE;
    strncpy(opts->pci_addr, pci_address, len + 1);
    return DOCA_SUCCESS;
}

static doca_error_t rules_callback(void *param, void *config)
{
    struct pipeline_options *opts = (struct pipeline_options *)config;
    char *rules_path = (char *)param;
    return read_file(rules_path, &opts->regex_blob, &opts->regex_blob_len);
}

static doca_error_t data_callback(void *param, void *config)
{
    struct pipeline_options *opts = (struct pipeline_options *)config;
    char *data_path = (char *)param;
    int len = strnlen(data_path, MAX_FILE_NAME);
    if (len >= MAX_FILE_NAME)
        return DOCA_ERROR_INVALID_VALUE;
    strncpy(opts->log_path, data_path, len + 1);
    return DOCA_SUCCESS;
}

static doca_error_t scap_path_callback(void *param, void *config)
{
    struct pipeline_options *opts = (struct pipeline_options *)config;
    char *scap_path = (char *)param;
    int len = strnlen(scap_path, MAX_FILE_NAME);
    if (len >= MAX_FILE_NAME)
        return DOCA_ERROR_INVALID_VALUE;
    strncpy(opts->scap_path, scap_path, len + 1);
    return DOCA_SUCCESS;
}

static doca_error_t scap_limit_callback(void *param, void *config)
{
    struct pipeline_options *opts = (struct pipeline_options *)config;
    char *value = (char *)param;
    char *end = NULL;
    errno = 0;
    unsigned long long parsed = strtoull(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0' || parsed > UINT32_MAX)
        return DOCA_ERROR_INVALID_VALUE;
    opts->scap_event_limit = (uint32_t)parsed;
    return DOCA_SUCCESS;
}

static doca_error_t scap_preview_callback(void *param, void *config)
{
    struct pipeline_options *opts = (struct pipeline_options *)config;
    char *value = (char *)param;
    char *end = NULL;
    errno = 0;
    unsigned long long parsed = strtoull(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0' || parsed > 1000)
        return DOCA_ERROR_INVALID_VALUE;
    opts->scap_preview_count = (uint32_t)parsed;
    return DOCA_SUCCESS;
}


static doca_error_t scap_analysis_callback(void *param, void *config)
{
    struct pipeline_options *opts = (struct pipeline_options *)config;
    bool enabled = *(bool *)param;
    opts->scap_enable_analysis = enabled;
    return DOCA_SUCCESS;
}

static doca_error_t scap_match_callback(void *param, void *config)
{
    struct pipeline_options *opts = (struct pipeline_options *)config;
    bool enabled = *(bool *)param;
    opts->scap_enable_match = enabled;
    return DOCA_SUCCESS;
}

static doca_error_t filter_stats_callback(void *param, void *config)
{
    struct pipeline_options *opts = (struct pipeline_options *)config;
    bool enabled = *(bool *)param;
    opts->filter_stats = enabled;
    return DOCA_SUCCESS;
}

static doca_error_t falco_rules_callback(void *param, void *config)
{
    struct pipeline_options *opts = (struct pipeline_options *)config;
    char *rules_path = (char *)param;
    int len = strnlen(rules_path, MAX_FILE_NAME);
    if (len >= MAX_FILE_NAME)
        return DOCA_ERROR_INVALID_VALUE;
    strncpy(opts->falco_rules_file, rules_path, len + 1);
    return DOCA_SUCCESS;
}

static doca_error_t threads_callback(void *param, void *config)
{
    struct pipeline_options *opts = (struct pipeline_options *)config;
    char *value = (char *)param;
    char *end = NULL;
    errno = 0;
    long parsed = strtol(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0' || parsed <= 0 || parsed > 256)
        return DOCA_ERROR_INVALID_VALUE;
    opts->worker_threads = (uint32_t)parsed;
    return DOCA_SUCCESS;
}

static doca_error_t engine_mode_callback(void *param, void *config)
{
    struct pipeline_options *opts = (struct pipeline_options *)config;
    const char *value = (const char *)param;
    if (value == NULL)
        return DOCA_ERROR_INVALID_VALUE;
    if (strcasecmp(value, "cpu") == 0) {
        opts->engine_mode = ENGINE_MODE_CPU;
        return DOCA_SUCCESS;
    }
    if (strcasecmp(value, "dpu") == 0) {
        opts->engine_mode = ENGINE_MODE_DPU;
        return DOCA_SUCCESS;
    }
    DOCA_LOG_ERR("Invalid engine mode '%s' (allowed: cpu, dpu)", value);
    return DOCA_ERROR_INVALID_VALUE;
}

/* Event selection callbacks */
static doca_error_t event_selection_callback(void *param, void *config)
{
    struct pipeline_options *opts = (struct pipeline_options *)config;
    bool enabled = *(bool *)param;
    opts->enable_event_selection = enabled;
    return DOCA_SUCCESS;
}

static doca_error_t no_event_selection_callback(void *param, void *config)
{
    struct pipeline_options *opts = (struct pipeline_options *)config;
    bool disabled = *(bool *)param;
    if (disabled) {
        opts->enable_event_selection = false;
    }
    return DOCA_SUCCESS;
}

static doca_error_t all_syscalls_callback(void *param, void *config)
{
    struct pipeline_options *opts = (struct pipeline_options *)config;
    bool enabled = *(bool *)param;
    opts->include_all_syscalls = enabled;
    return DOCA_SUCCESS;
}

static doca_error_t repair_state_callback(void *param, void *config)
{
    struct pipeline_options *opts = (struct pipeline_options *)config;
    bool enabled = *(bool *)param;
    opts->repair_state = enabled;
    return DOCA_SUCCESS;
}

static doca_error_t custom_syscalls_callback(void *param, void *config)
{
    struct pipeline_options *opts = (struct pipeline_options *)config;
    char *value = (char *)param;
    int len = strnlen(value, MAX_FILE_NAME);
    if (len >= MAX_FILE_NAME)
        return DOCA_ERROR_INVALID_VALUE;
    strncpy(opts->custom_syscalls, value, len + 1);
    return DOCA_SUCCESS;
}

/* Register CLI parameters and attach them to callbacks. */
static doca_error_t register_pipeline_params(void)
{
    doca_error_t result;
    struct doca_argp_param *pci_param;
    struct doca_argp_param *rules_param;
    struct doca_argp_param *data_param;
    struct doca_argp_param *threads_param;
    struct doca_argp_param *scap_param;
    struct doca_argp_param *scap_limit_param;
    struct doca_argp_param *scap_preview_param;
    struct doca_argp_param *scap_analysis_param;
    struct doca_argp_param *scap_match_param;
    struct doca_argp_param *falco_rules_param;
    struct doca_argp_param *engine_mode_param;
    struct doca_argp_param *filter_stats_param;
    struct doca_argp_param *event_selection_param;
    struct doca_argp_param *no_event_selection_param;
    struct doca_argp_param *all_syscalls_param;
    struct doca_argp_param *repair_state_param;
    struct doca_argp_param *custom_syscalls_param;

    result = doca_argp_param_create(&pci_param);
    if (result != DOCA_SUCCESS) return result;
    doca_argp_param_set_short_name(pci_param, "p");
    doca_argp_param_set_long_name(pci_param, "pci-addr");
    doca_argp_param_set_description(pci_param, "DOCA RegEx device PCI address");
    doca_argp_param_set_callback(pci_param, pci_address_callback);
    doca_argp_param_set_type(pci_param, DOCA_ARGP_TYPE_STRING);
    result = doca_argp_register_param(pci_param);
    if (result != DOCA_SUCCESS) return result;

    result = doca_argp_param_create(&rules_param);
    if (result != DOCA_SUCCESS) return result;
    doca_argp_param_set_short_name(rules_param, "r");
    doca_argp_param_set_long_name(rules_param, "rules");
    doca_argp_param_set_arguments(rules_param, "<path>");
    doca_argp_param_set_description(rules_param, "Path to compiled rules file (rof2.binary)");
    doca_argp_param_set_callback(rules_param, rules_callback);
    doca_argp_param_set_type(rules_param, DOCA_ARGP_TYPE_STRING);
    result = doca_argp_register_param(rules_param);
    if (result != DOCA_SUCCESS) return result;

    result = doca_argp_param_create(&data_param);
    if (result != DOCA_SUCCESS) return result;
    doca_argp_param_set_short_name(data_param, "d");
    doca_argp_param_set_long_name(data_param, "data");
    doca_argp_param_set_arguments(data_param, "<path>");
    doca_argp_param_set_description(data_param, "Path to sysdig text log");
    doca_argp_param_set_callback(data_param, data_callback);
    doca_argp_param_set_type(data_param, DOCA_ARGP_TYPE_STRING);
    result = doca_argp_register_param(data_param);
    if (result != DOCA_SUCCESS) return result;

    result = doca_argp_param_create(&scap_param);
    if (result != DOCA_SUCCESS) return result;
    doca_argp_param_set_short_name(scap_param, "s");
    doca_argp_param_set_long_name(scap_param, "scap");
    doca_argp_param_set_arguments(scap_param, "<path>");
    doca_argp_param_set_description(scap_param, "Path to sysdig capture file (.scap)");
    doca_argp_param_set_callback(scap_param, scap_path_callback);
    doca_argp_param_set_type(scap_param, DOCA_ARGP_TYPE_STRING);
    result = doca_argp_register_param(scap_param);
    if (result != DOCA_SUCCESS) return result;

    result = doca_argp_param_create(&scap_limit_param);
    if (result != DOCA_SUCCESS) return result;
    doca_argp_param_set_long_name(scap_limit_param, "scap-limit");
    doca_argp_param_set_arguments(scap_limit_param, "<count>");
    doca_argp_param_set_description(scap_limit_param, "Maximum SCAP events to process (0 = all)");
    doca_argp_param_set_callback(scap_limit_param, scap_limit_callback);
    doca_argp_param_set_type(scap_limit_param, DOCA_ARGP_TYPE_STRING);
    result = doca_argp_register_param(scap_limit_param);
    if (result != DOCA_SUCCESS) return result;

    result = doca_argp_param_create(&scap_preview_param);
    if (result != DOCA_SUCCESS) return result;
    doca_argp_param_set_long_name(scap_preview_param, "scap-preview");
    doca_argp_param_set_arguments(scap_preview_param, "<count>");
    doca_argp_param_set_description(scap_preview_param, "Print the first N SCAP events during replay (enables verbose output)");
    doca_argp_param_set_callback(scap_preview_param, scap_preview_callback);
    doca_argp_param_set_type(scap_preview_param, DOCA_ARGP_TYPE_STRING);
    result = doca_argp_register_param(scap_preview_param);
    if (result != DOCA_SUCCESS) return result;

    result = doca_argp_param_create(&scap_analysis_param);
    if (result != DOCA_SUCCESS) return result;
    doca_argp_param_set_long_name(scap_analysis_param, "scap-analysis");
    doca_argp_param_set_description(scap_analysis_param, "Run SCAP analysis");
    doca_argp_param_set_callback(scap_analysis_param, scap_analysis_callback);
    doca_argp_param_set_type(scap_analysis_param, DOCA_ARGP_TYPE_BOOLEAN);
    result = doca_argp_register_param(scap_analysis_param);
    if (result != DOCA_SUCCESS) return result;

    result = doca_argp_param_create(&scap_match_param);
    if (result != DOCA_SUCCESS) return result;
    doca_argp_param_set_long_name(scap_match_param, "scap-match");
    doca_argp_param_set_description(scap_match_param, "Run Falco rule matching on the SCAP capture");
    doca_argp_param_set_callback(scap_match_param, scap_match_callback);
    doca_argp_param_set_type(scap_match_param, DOCA_ARGP_TYPE_BOOLEAN);
    result = doca_argp_register_param(scap_match_param);
    if (result != DOCA_SUCCESS) return result;

    result = doca_argp_param_create(&falco_rules_param);
    if (result != DOCA_SUCCESS) return result;
    doca_argp_param_set_long_name(falco_rules_param, "falco-rules");
    doca_argp_param_set_arguments(falco_rules_param, "<path>");
    doca_argp_param_set_description(falco_rules_param, "Path to Falco YAML rules file");
    doca_argp_param_set_callback(falco_rules_param, falco_rules_callback);
    doca_argp_param_set_type(falco_rules_param, DOCA_ARGP_TYPE_STRING);
    result = doca_argp_register_param(falco_rules_param);
    if (result != DOCA_SUCCESS) return result;

    result = doca_argp_param_create(&filter_stats_param);
    if (result != DOCA_SUCCESS) return result;
    doca_argp_param_set_long_name(filter_stats_param, "filter-stats");
    doca_argp_param_set_description(filter_stats_param,
                                    "Enable libsinsp filter comparison statistics");
    doca_argp_param_set_callback(filter_stats_param, filter_stats_callback);
    doca_argp_param_set_type(filter_stats_param, DOCA_ARGP_TYPE_BOOLEAN);
    result = doca_argp_register_param(filter_stats_param);
    if (result != DOCA_SUCCESS) return result;

    result = doca_argp_param_create(&threads_param);
    if (result != DOCA_SUCCESS) return result;
    doca_argp_param_set_short_name(threads_param, "t");
    doca_argp_param_set_long_name(threads_param, "threads");
    doca_argp_param_set_description(threads_param, "Number of worker threads (1-256)");
    doca_argp_param_set_callback(threads_param, threads_callback);
    doca_argp_param_set_type(threads_param, DOCA_ARGP_TYPE_STRING);
    result = doca_argp_register_param(threads_param);
    if (result != DOCA_SUCCESS) return result;

    result = doca_argp_param_create(&engine_mode_param);
    if (result != DOCA_SUCCESS) return result;
    doca_argp_param_set_long_name(engine_mode_param, "engine");
    doca_argp_param_set_arguments(engine_mode_param, "<dpu|cpu>");
    doca_argp_param_set_description(engine_mode_param,
                                   "Execution engine: dpu (default) or cpu");
    doca_argp_param_set_callback(engine_mode_param, engine_mode_callback);
    doca_argp_param_set_type(engine_mode_param, DOCA_ARGP_TYPE_STRING);
    result = doca_argp_register_param(engine_mode_param);
    if (result != DOCA_SUCCESS) return result;

    /* Event selection parameters */
    result = doca_argp_param_create(&event_selection_param);
    if (result != DOCA_SUCCESS) return result;
    doca_argp_param_set_long_name(event_selection_param, "event-selection");
    doca_argp_param_set_description(event_selection_param,
                                    "Enable dynamic event type filtering (default: true)");
    doca_argp_param_set_callback(event_selection_param, event_selection_callback);
    doca_argp_param_set_type(event_selection_param, DOCA_ARGP_TYPE_BOOLEAN);
    result = doca_argp_register_param(event_selection_param);
    if (result != DOCA_SUCCESS) return result;

    result = doca_argp_param_create(&no_event_selection_param);
    if (result != DOCA_SUCCESS) return result;
    doca_argp_param_set_long_name(no_event_selection_param, "no-event-selection");
    doca_argp_param_set_description(no_event_selection_param,
                                    "Disable event type filtering (process all events)");
    doca_argp_param_set_callback(no_event_selection_param, no_event_selection_callback);
    doca_argp_param_set_type(no_event_selection_param, DOCA_ARGP_TYPE_BOOLEAN);
    result = doca_argp_register_param(no_event_selection_param);
    if (result != DOCA_SUCCESS) return result;

    result = doca_argp_param_create(&all_syscalls_param);
    if (result != DOCA_SUCCESS) return result;
    doca_argp_param_set_short_name(all_syscalls_param, "A");
    doca_argp_param_set_long_name(all_syscalls_param, "all-syscalls");
    doca_argp_param_set_description(all_syscalls_param,
                                    "Include high-volume I/O syscalls (read, write, etc.)");
    doca_argp_param_set_callback(all_syscalls_param, all_syscalls_callback);
    doca_argp_param_set_type(all_syscalls_param, DOCA_ARGP_TYPE_BOOLEAN);
    result = doca_argp_register_param(all_syscalls_param);
    if (result != DOCA_SUCCESS) return result;

    result = doca_argp_param_create(&repair_state_param);
    if (result != DOCA_SUCCESS) return result;
    doca_argp_param_set_long_name(repair_state_param, "repair-state");
    doca_argp_param_set_description(repair_state_param,
                                    "Use minimal state repair mode (default: true)");
    doca_argp_param_set_callback(repair_state_param, repair_state_callback);
    doca_argp_param_set_type(repair_state_param, DOCA_ARGP_TYPE_BOOLEAN);
    result = doca_argp_register_param(repair_state_param);
    if (result != DOCA_SUCCESS) return result;

    result = doca_argp_param_create(&custom_syscalls_param);
    if (result != DOCA_SUCCESS) return result;
    doca_argp_param_set_long_name(custom_syscalls_param, "custom-syscalls");
    doca_argp_param_set_arguments(custom_syscalls_param, "<list>");
    doca_argp_param_set_description(custom_syscalls_param,
                                    "Comma-separated syscalls to add/remove (prefix with ! to remove)");
    doca_argp_param_set_callback(custom_syscalls_param, custom_syscalls_callback);
    doca_argp_param_set_type(custom_syscalls_param, DOCA_ARGP_TYPE_STRING);
    result = doca_argp_register_param(custom_syscalls_param);

    return result;
}

/*
 * Ensure the CLI-provided options describe a coherent pipeline configuration.
 * Enforces pairing cases such as --data/--rules and --scap/--falco-rules.
 */
static doca_error_t validate_cli_inputs(const struct pipeline_options *opts,
                                        bool has_text_input,
                                        bool has_scap_input,
                                        bool has_rules_input,
                                        bool has_falco_rules)
{
    if (!has_text_input && !has_scap_input) {
        DOCA_LOG_ERR("Either --data (text log) or --scap (capture file) must be provided");
        return DOCA_ERROR_INVALID_VALUE;
    }

    if (has_text_input != has_rules_input) {
        DOCA_LOG_ERR("--data and --rules must be provided together for text pipeline");
        return DOCA_ERROR_INVALID_VALUE;
    }

    if (has_scap_input && !has_falco_rules) {
        DOCA_LOG_ERR("--falco-rules is required when using --scap");
        return DOCA_ERROR_INVALID_VALUE;
    }

    if (opts->scap_enable_match && !has_falco_rules) {
        DOCA_LOG_ERR("--falco-rules is required when using --scap-match");
        return DOCA_ERROR_INVALID_VALUE;
    }

    if (has_text_input && opts->engine_mode == ENGINE_MODE_CPU) {
        DOCA_LOG_ERR("CPU-only mode is not supported for --data text pipeline");
        return DOCA_ERROR_NOT_SUPPORTED;
    }

    return DOCA_SUCCESS;
}

/* Application entry point orchestrating CLI parsing and pipeline execution. */
int main(int argc, char **argv)
{
    doca_error_t result;
    int exit_status = EXIT_FAILURE;
    struct pipeline_options opts = {0};
    opts.engine_mode = ENGINE_MODE_DPU;
    /* Event selection defaults */
    opts.enable_event_selection = true;  /* Enable by default for better performance */
    opts.include_all_syscalls = false;   /* Exclude high-volume I/O syscalls by default */
    opts.repair_state = false;           /* Use full state set by default (matches Falco behavior) */
    
    char *yaml_buf = NULL;
    size_t yaml_len = 0;
    const char *yaml_rules_path = "falco_rules_expanded.yaml";
    struct mini_rule_set rs;
    mini_rule_set_init(&rs);

    (void)doca_log_create_standard_backend();
    DOCA_LOG_INFO("Starting Falco DPU demo");
    if (FALCO_DEBUG_ENABLED(1))
        DOCA_LOG_INFO("DPU regex debug logging enabled (level=%d)", DPU_REGEX_DEBUG);

    strcpy(opts.pci_addr, "03:00.0");
    strcpy(opts.falco_rules_file, "./rules/falco_rules.yaml");

    result = doca_argp_init("falco_dpu_pipeline", &opts);
    if (result != DOCA_SUCCESS)
        goto end;
    result = register_pipeline_params();
    if (result != DOCA_SUCCESS)
        goto argp_cleanup;
    result = doca_argp_start(argc, argv);
    if (result != DOCA_SUCCESS)
        goto argp_cleanup;

    bool has_text_input = (opts.log_path[0] != '\0');
    bool has_scap_input = (opts.scap_path[0] != '\0');
    bool has_rules_input = (opts.regex_blob != NULL);
    bool has_falco_rules = (opts.falco_rules_file[0] != '\0');

    result = validate_cli_inputs(&opts,
                                 has_text_input,
                                 has_scap_input,
                                 has_rules_input,
                                 has_falco_rules);
    if (result != DOCA_SUCCESS)
        goto argp_cleanup;

    if (has_scap_input) {
        const bool preview_enabled = opts.scap_preview_count > 0;
        struct scap_analysis_options scap_opts = {
            .capture_path = opts.scap_path,
            .max_events = opts.scap_event_limit,
            .preview_event_count = opts.scap_preview_count,
            .verbose = preview_enabled,
            .use_sinsp = opts.scap_enable_match,
        };
        DOCA_LOG_INFO("Scap analysis enabled: %s", opts.scap_enable_analysis ? "true" : "false");
        if (opts.scap_enable_analysis) {
            result = scap_analysis_run(&scap_opts);
            if (result != DOCA_SUCCESS)
                goto cleanup;
        }

        if (opts.scap_enable_match) {
            const char *runtime_pci = (opts.engine_mode == ENGINE_MODE_DPU && opts.pci_addr[0] != '\0')
                                          ? opts.pci_addr
                                          : NULL;
            struct falco_rule_runtime_options rt_opts = {
                .rules_path = opts.falco_rules_file,
                .scap_path = opts.scap_path,
                .dpu_pci_addr = runtime_pci,
                .max_events = opts.scap_event_limit,
                .preview_events = opts.scap_preview_count,
                .worker_threads = opts.worker_threads,
                .verbose = preview_enabled,
                .collect_filter_stats = opts.filter_stats,
                /* Event selection options */
                .enable_event_selection = opts.enable_event_selection,
                .include_all_syscalls = opts.include_all_syscalls,
                .repair_state = opts.repair_state,
                .custom_syscalls = opts.custom_syscalls[0] != '\0' ? opts.custom_syscalls : NULL,
            };
            
            DOCA_LOG_INFO("Event selection: %s, all_syscalls: %s, repair_state: %s",
                          opts.enable_event_selection ? "enabled" : "disabled",
                          opts.include_all_syscalls ? "true" : "false",
                          opts.repair_state ? "true" : "false");
            if (opts.custom_syscalls[0] != '\0') {
                DOCA_LOG_INFO("Custom syscalls: %s", opts.custom_syscalls);
            }
            
            int falco_rc = sinsp_rule_runtime_run(&rt_opts);
            if (falco_rc != 0) {
                result = DOCA_ERROR_IO_FAILED;
                goto cleanup;
            }
        }
    }

    if (has_text_input) {
        (void)read_file(yaml_rules_path, &yaml_buf, &yaml_len);
        if (yaml_buf)
            mini_rule_set_parse_falco_yaml(yaml_buf, yaml_len, &rs);

        result = text_log_pipeline_run(&opts, &rs);
        if (result != DOCA_SUCCESS)
            goto cleanup;
    }

    exit_status = EXIT_SUCCESS;

cleanup:
    if (yaml_buf)
        free(yaml_buf);
    if (opts.regex_blob)
        free(opts.regex_blob);
    mini_rule_set_free(&rs);
argp_cleanup:
    doca_argp_destroy();
end:
    if (exit_status == EXIT_SUCCESS)
        DOCA_LOG_INFO("Falco DPU demo finished successfully");
    else
        DOCA_LOG_INFO("Falco DPU demo finished with errors");
    return exit_status;
}