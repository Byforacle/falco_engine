#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <doca_error.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Parameters controlling the lightweight SCAP analyzer. */
struct scap_analysis_options {
    const char *capture_path;    /* Path to the .scap capture */
    uint32_t max_events;         /* Maximum events to consume (0 = all) */
    uint32_t preview_event_count;/* How many verbose previews to log */
    bool verbose;                /* Emit per-event previews */
    bool use_sinsp;              /* Route through libsinsp for richer context */
};

/* Run the analysis pipeline and return DOCA_SUCCESS on completion. */
doca_error_t scap_analysis_run(const struct scap_analysis_options *options);

#ifdef __cplusplus
}
#endif
