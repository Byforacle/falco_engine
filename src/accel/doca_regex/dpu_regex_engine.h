#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <doca_buf_inventory.h>
#include <doca_dev.h>
#include <doca_mmap.h>
#include <doca_regex.h>

#ifdef __cplusplus
extern "C" {
#endif

/* One match entry extracted from the DOCA RegEx result list. */
struct dpu_regex_match_entry {
    int rule_id;          /* Rule identifier from compiled DB */
    size_t start_offset;  /* Offset within the scanned region */
    size_t length;        /* Matched length in bytes */
};

/* Simple dynamic array used to return all matches for one scan call. */
struct dpu_match_list {
    struct dpu_regex_match_entry *items;
    size_t count;
    size_t cap;
};

/* Tunable parameters controlling queue size, mempool size, chunking, etc. */
struct dpu_regex_engine_config {
    uint32_t workq_depth;            /* Number of jobs allowed in-flight */
    uint32_t matches_mempool_size;   /* Per-workq matches mempool size */
    uint32_t chunk_count;            /* Desired chunks per scan (>=1) */
};

/* Lightweight wrapper that keeps DOCA objects alive between searches. */
struct dpu_regex_engine {
    /* inputs provided by caller */
    const char *pci_addr;
    char *rules_binary;
    size_t rules_binary_len;
    char *data_buffer;
    size_t data_buffer_len;

    /* DOCA resources */
    struct doca_dev *dev;
    struct doca_regex *doca_regex;
    struct doca_mmap *mmap;
    struct doca_buf_inventory *buf_inv;
    struct doca_workq *workq;

    struct dpu_regex_engine_config config;

    /* Optional owned async buffer pool (used by submit/poll APIs).
     * When owned_buffer != NULL, the engine mmaps this region and submit()
     * copies user input into per-slot slices so multiple jobs can be in-flight.
     */
    char *owned_buffer;
    size_t owned_buffer_len;
    size_t owned_slot_size;
    uint32_t owned_slot_count;
};

/* Initialize the engine (allocates DOCA objects, uploads rules, starts workq). */
doca_error_t dpu_regex_engine_init(struct dpu_regex_engine *eng,
                                   const char *pci_addr,
                                   char *rules_binary,
                                   size_t rules_binary_len,
                                   char *data_buffer,
                                   size_t data_buffer_len);

/* Initialize an engine with an internally-owned buffer pool suitable for async submit/poll.
 * - max_input_len: maximum bytes per submitted scan (will be truncated to this).
 * - slot_count: number of in-flight slots (defaults to workq_depth when 0).
 */
doca_error_t dpu_regex_engine_init_owned_buffer(struct dpu_regex_engine *eng,
                                               const char *pci_addr,
                                               char *rules_binary,
                                               size_t rules_binary_len,
                                               size_t max_input_len,
                                               uint32_t slot_count);

/* Submit a synchronous search over [data_ptr, data_ptr+len) and collect matches into `out`. */
doca_error_t dpu_regex_engine_search(struct dpu_regex_engine *eng,
                                     char *data_ptr,
                                     size_t len,
                                     struct dpu_match_list *out);

/* Async API -------------------------------------------------------------- */

/* Submit a non-blocking search request.
 * - Copies user input into an owned slot, then submits a job to the workq.
 * - user_key is returned back with the completion event.
 * Returns DOCA_SUCCESS on successful submit, DOCA_ERROR_AGAIN if queue/slots are full.
 */
doca_error_t dpu_regex_engine_submit(struct dpu_regex_engine *eng,
                                    const void *data,
                                    size_t len,
                                    uint64_t user_key);

/* Poll for one completed job.
 * - On success, fills out_key and out_matches (caller owns out_matches storage).
 * - Returns DOCA_SUCCESS when a completion was retrieved.
 * - Returns DOCA_ERROR_AGAIN when no completions are currently available.
 */
doca_error_t dpu_regex_engine_poll_one(struct dpu_regex_engine *eng,
                                      uint64_t *out_key,
                                      struct dpu_match_list *out_matches);

/* Destroy all DOCA resources tied to the engine. */
void dpu_regex_engine_destroy(struct dpu_regex_engine *eng);

/* Match list helpers. */
void dpu_match_list_init(struct dpu_match_list *lst);
void dpu_match_list_reset(struct dpu_match_list *lst);
void dpu_match_list_free(struct dpu_match_list *lst);
void dpu_match_list_push(struct dpu_match_list *lst, int rule_id, size_t start, size_t length);

/* Performance timing stats API.
 * Enable by setting DPU_REGEX_ENABLE_TIMING=1 environment variable.
 */
void dpu_regex_print_timing_stats(void);
void dpu_regex_reset_timing_stats(void);
void dpu_regex_print_init_stats(void);

#ifdef __cplusplus
}
#endif
