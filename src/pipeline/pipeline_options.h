/*
 * Shared pipeline configuration types.
 */

#ifndef FALCO_PIPELINE_OPTIONS_H
#define FALCO_PIPELINE_OPTIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <doca_dev.h>

#ifndef MAX_USER_FILE_NAME
#define MAX_USER_FILE_NAME 255
#endif

#ifndef MAX_FILE_NAME
#define MAX_FILE_NAME (MAX_USER_FILE_NAME + 1)
#endif

enum pipeline_engine_mode {
    ENGINE_MODE_DPU = 0,
    ENGINE_MODE_CPU = 1,
};

struct pipeline_options {
    char *regex_blob;
    size_t regex_blob_len;
    char pci_addr[DOCA_DEVINFO_PCI_ADDR_SIZE];
    char log_path[MAX_FILE_NAME];
    char scap_path[MAX_FILE_NAME];
    uint32_t worker_threads;
    uint32_t scap_event_limit;
    uint32_t scap_preview_count;
    bool scap_enable_analysis;
    bool scap_enable_match;
    bool filter_stats;
    char falco_rules_file[MAX_FILE_NAME];
    enum pipeline_engine_mode engine_mode;
    
    /* Event selection options - Falco-style dynamic event filtering */
    bool enable_event_selection;   /* Enable event type filtering (default: true) */
    bool include_all_syscalls;     /* Include high-volume I/O syscalls (-A flag equivalent) */
    bool repair_state;             /* Use minimal state repair mode (default: true) */
    char custom_syscalls[MAX_FILE_NAME]; /* Comma-separated list of syscalls to add/remove */
};

#endif /* FALCO_PIPELINE_OPTIONS_H */
