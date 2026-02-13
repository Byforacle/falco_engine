/*
 * Text log processing pipeline entry points.
 */

#ifndef FALCO_TEXT_LOG_PIPELINE_H
#define FALCO_TEXT_LOG_PIPELINE_H

#include <doca_error.h>

struct pipeline_options;
struct mini_rule_set;

/*
 * Execute the DPU text-log pipeline using the provided configuration and ruleset.
 */
doca_error_t text_log_pipeline_run(struct pipeline_options *opts, struct mini_rule_set *rules);

#endif /* FALCO_TEXT_LOG_PIPELINE_H */
