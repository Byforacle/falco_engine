#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Configuration guiding a libsinsp replay of a capture against Falco rules. */
struct falco_rule_runtime_options {
    const char *rules_path;      /* Path to Falco YAML rules file */
    const char *scap_path;       /* Path to .scap capture to inspect */
    const char *dpu_pci_addr;    /* PCI address for DPU regex accelerator */
    uint32_t max_events;         /* Optional cap on events processed (0 = all) */
    uint32_t preview_events;     /* Verbose preview count */
    uint32_t worker_threads;     /* Parallel rule evaluation workers */
    bool verbose;                /* Enable verbose logging */
    bool collect_filter_stats;   /* Collect filter comparison statistics */
    
    /* Event selection options - implement Falco's dynamic event selection strategy */
    bool enable_event_selection; /* Enable event type filtering (default: true) */
    bool include_all_syscalls;   /* Include high-volume I/O syscalls (-A flag equivalent) */
    bool repair_state;           /* Use minimal state repair mode (default: true) */
    const char *custom_syscalls; /* Comma-separated list of syscalls to add/remove (prefix with ! to remove) */
};

/* Run the Falco libsinsp-based rule pipeline over the provided capture.
 * Returns 0 on success, or -1 on failure.
 */
int sinsp_rule_runtime_run(const struct falco_rule_runtime_options *opts);

#ifdef __cplusplus
}
#endif
