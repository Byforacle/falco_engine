/*
 * DOCA RegEx stress harness for multi-threaded validation.
 *
 * This test reuses the official regex_scan sample flow: it loads a compiled
 * ROF2 database, maps the log buffer into a DOCA mmap and repeatedly submits
 * search jobs. Each host thread owns its own dpu_regex_engine instance so we
 * can exercise the DPU with multiple concurrent contexts. The harness records
 * throughput and latency percentiles to help answer the question “can this DPU
 * accelerate several regex streams at once?”
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <doca_argp.h>
#include <doca_error.h>
#include <doca_log.h>

#include "accel/doca_regex/dpu_regex_engine.h"
#include "platform/file_utils.h"

DOCA_LOG_REGISTER(DPU_REGEX_STRESS);

static inline uint64_t monotonic_ns(void);

#define MAX_USER_FILE_NAME 255
#define MAX_FILE_NAME (MAX_USER_FILE_NAME + 1)

struct stress_config {
	char *rules_buffer;
	size_t rules_buffer_len;
	char pci_address[DOCA_DEVINFO_PCI_ADDR_SIZE];
	char data_path[MAX_FILE_NAME];
	char *data_buffer;
	size_t data_buffer_len;
	uint32_t threads;
	uint32_t iterations;
	bool randomize;
	bool iter_override;
	bool cover_all;
};

struct line_dataset {
	size_t *offsets;
	size_t *lengths;
	size_t count;
};

struct worker_ctx {
	struct stress_config *cfg;
	struct line_dataset *dataset;
	uint32_t worker_id;
	uint32_t iterations;
	size_t start_index;
	size_t line_begin;
	size_t line_count;
	unsigned int seed;
	doca_error_t init_status;
	uint64_t successes;
	uint64_t failures;
	uint64_t bytes_scanned;
	uint64_t latency_sum_ns;
	uint64_t *latencies;
	struct dpu_regex_engine engine;
	bool cover_all;
};

static bool
stress_worker_pick_line(struct worker_ctx *worker, size_t iter_idx, size_t *line_idx)
{
	if (worker == NULL || worker->dataset == NULL || worker->dataset->count == 0)
		return false;

	if (worker->cover_all) {
		if (iter_idx >= worker->line_count)
			return false;
		size_t idx = worker->line_begin + iter_idx;
		if (idx >= worker->dataset->count)
			return false;
		*line_idx = idx;
		return true;
	}

	if (worker->cfg->randomize) {
		*line_idx = (size_t)(rand_r(&worker->seed) % worker->dataset->count);
		return true;
	}

	size_t idx = worker->start_index + iter_idx;
	idx %= worker->dataset->count;
	*line_idx = idx;
	return true;
}

static inline uint64_t
monotonic_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static void
free_dataset(struct line_dataset *ds)
{
	if (ds->offsets != NULL)
		free(ds->offsets);
	if (ds->lengths != NULL)
		free(ds->lengths);
	ds->offsets = ds->lengths = NULL;
	ds->count = 0;
}

static doca_error_t
build_line_dataset(char *buffer, size_t buffer_len, struct line_dataset *out)
{
	if (buffer == NULL || buffer_len == 0 || out == NULL)
		return DOCA_ERROR_INVALID_VALUE;

	size_t cap = 1024;
	size_t cnt = 0;
	size_t start = 0;
	size_t *offs = malloc(cap * sizeof(size_t));
	size_t *lens = malloc(cap * sizeof(size_t));
	if (offs == NULL || lens == NULL) {
		free(offs);
		free(lens);
		return DOCA_ERROR_NO_MEMORY;
	}

	for (size_t i = 0; i < buffer_len; ++i) {
		if (buffer[i] != '\n')
			continue;
		if (cnt == cap) {
			size_t new_cap = cap * 2;
			size_t *tmp_offs = realloc(offs, new_cap * sizeof(size_t));
			size_t *tmp_lens = realloc(lens, new_cap * sizeof(size_t));
			if (tmp_offs == NULL || tmp_lens == NULL) {
				free(tmp_offs);
				free(tmp_lens);
				free(offs);
				free(lens);
				return DOCA_ERROR_NO_MEMORY;
			}
			offs = tmp_offs;
			lens = tmp_lens;
			cap = new_cap;
		}
		offs[cnt] = start;
		lens[cnt] = i - start;
		cnt++;
		start = i + 1;
	}

	if (start < buffer_len) {
		if (cnt == cap) {
			size_t new_cap = cap * 2;
			size_t *tmp_offs = realloc(offs, new_cap * sizeof(size_t));
			size_t *tmp_lens = realloc(lens, new_cap * sizeof(size_t));
			if (tmp_offs == NULL || tmp_lens == NULL) {
				free(tmp_offs);
				free(tmp_lens);
				free(offs);
				free(lens);
				return DOCA_ERROR_NO_MEMORY;
			}
			offs = tmp_offs;
			lens = tmp_lens;
			cap = new_cap;
		}
		offs[cnt] = start;
		lens[cnt] = buffer_len - start;
		cnt++;
	}

	if (cnt == 0) {
		free(offs);
		free(lens);
		return DOCA_ERROR_INVALID_VALUE;
	}

	out->offsets = offs;
	out->lengths = lens;
	out->count = cnt;
	return DOCA_SUCCESS;
}

static doca_error_t
pci_address_callback(void *param, void *config)
{
	struct stress_config *cfg = config;
	char *pci_address = param;
	int len = strnlen(pci_address, DOCA_DEVINFO_PCI_ADDR_SIZE);
	if (len >= DOCA_DEVINFO_PCI_ADDR_SIZE)
		return DOCA_ERROR_INVALID_VALUE;
	strncpy(cfg->pci_address, pci_address, len + 1);
	return DOCA_SUCCESS;
}

static doca_error_t
rules_callback(void *param, void *config)
{
	struct stress_config *cfg = config;
	char *rules_path = param;
	if (cfg->rules_buffer != NULL)
		free(cfg->rules_buffer);
	cfg->rules_buffer = NULL;
	cfg->rules_buffer_len = 0;
	return read_file(rules_path, &cfg->rules_buffer, &cfg->rules_buffer_len);
}

static doca_error_t
data_callback(void *param, void *config)
{
	struct stress_config *cfg = config;
	char *data_path = param;
	int len = strnlen(data_path, MAX_FILE_NAME);
	if (len >= MAX_FILE_NAME)
		return DOCA_ERROR_INVALID_VALUE;
	strncpy(cfg->data_path, data_path, len + 1);
	return DOCA_SUCCESS;
}

static doca_error_t
threads_callback(void *param, void *config)
{
	struct stress_config *cfg = config;
	char *value = param;
	char *end = NULL;
	long tmp;
	errno = 0;
	tmp = strtol(value, &end, 10);
	if (errno != 0 || end == value || *end != '\0' || tmp <= 0 || tmp > 256)
		return DOCA_ERROR_INVALID_VALUE;
	cfg->threads = (uint32_t)tmp;
	return DOCA_SUCCESS;
}

static doca_error_t
iterations_callback(void *param, void *config)
{
	struct stress_config *cfg = config;
	char *value = param;
	char *end = NULL;
	long tmp;
	errno = 0;
	tmp = strtol(value, &end, 10);
	if (errno != 0 || end == value || *end != '\0' || tmp <= 0 || tmp > 10000000)
		return DOCA_ERROR_INVALID_VALUE;
	cfg->iterations = (uint32_t)tmp;
	cfg->iter_override = true;
	cfg->cover_all = false;
	return DOCA_SUCCESS;
}

static doca_error_t
random_mode_callback(void *param, void *config)
{
	struct stress_config *cfg = config;
	char *value = param;
	if (strcmp(value, "random") == 0) {
		cfg->randomize = true;
		return DOCA_SUCCESS;
	}
	if (strcmp(value, "roundrobin") == 0) {
		cfg->randomize = false;
		return DOCA_SUCCESS;
	}
	return DOCA_ERROR_INVALID_VALUE;
}

static doca_error_t
register_stress_params(void)
{
	struct doca_argp_param *pci_param;
	struct doca_argp_param *rules_param;
	struct doca_argp_param *data_param;
	struct doca_argp_param *threads_param;
	struct doca_argp_param *iters_param;
	struct doca_argp_param *mode_param;
	doca_error_t result;

	result = doca_argp_param_create(&pci_param);
	if (result != DOCA_SUCCESS)
		return result;
	doca_argp_param_set_short_name(pci_param, "p");
	doca_argp_param_set_long_name(pci_param, "pci-addr");
	doca_argp_param_set_description(pci_param, "DOCA RegEx device PCI address");
	doca_argp_param_set_callback(pci_param, pci_address_callback);
	doca_argp_param_set_type(pci_param, DOCA_ARGP_TYPE_STRING);
	result = doca_argp_register_param(pci_param);
	if (result != DOCA_SUCCESS)
		return result;

	result = doca_argp_param_create(&rules_param);
	if (result != DOCA_SUCCESS)
		return result;
	doca_argp_param_set_short_name(rules_param, "r");
	doca_argp_param_set_long_name(rules_param, "rules");
	doca_argp_param_set_arguments(rules_param, "<path>");
	doca_argp_param_set_description(rules_param, "Path to compiled rules file (rof2.binary)");
	doca_argp_param_set_callback(rules_param, rules_callback);
	doca_argp_param_set_type(rules_param, DOCA_ARGP_TYPE_STRING);
	doca_argp_param_set_mandatory(rules_param);
	result = doca_argp_register_param(rules_param);
	if (result != DOCA_SUCCESS)
		return result;

	result = doca_argp_param_create(&data_param);
	if (result != DOCA_SUCCESS)
		return result;
	doca_argp_param_set_short_name(data_param, "d");
	doca_argp_param_set_long_name(data_param, "data");
	doca_argp_param_set_arguments(data_param, "<path>");
	doca_argp_param_set_description(data_param, "Path to log file that will be replayed");
	doca_argp_param_set_callback(data_param, data_callback);
	doca_argp_param_set_type(data_param, DOCA_ARGP_TYPE_STRING);
	doca_argp_param_set_mandatory(data_param);
	result = doca_argp_register_param(data_param);
	if (result != DOCA_SUCCESS)
		return result;

	result = doca_argp_param_create(&threads_param);
	if (result != DOCA_SUCCESS)
		return result;
	doca_argp_param_set_short_name(threads_param, "t");
	doca_argp_param_set_long_name(threads_param, "threads");
	doca_argp_param_set_description(threads_param, "Number of concurrent worker threads (1-256)");
	doca_argp_param_set_callback(threads_param, threads_callback);
	doca_argp_param_set_type(threads_param, DOCA_ARGP_TYPE_STRING);
	result = doca_argp_register_param(threads_param);
	if (result != DOCA_SUCCESS)
		return result;

	result = doca_argp_param_create(&iters_param);
	if (result != DOCA_SUCCESS)
		return result;
	doca_argp_param_set_short_name(iters_param, "i");
	doca_argp_param_set_long_name(iters_param, "iterations");
	doca_argp_param_set_description(iters_param, "Number of log lines scanned per thread");
	doca_argp_param_set_callback(iters_param, iterations_callback);
	doca_argp_param_set_type(iters_param, DOCA_ARGP_TYPE_STRING);
	result = doca_argp_register_param(iters_param);
	if (result != DOCA_SUCCESS)
		return result;

	result = doca_argp_param_create(&mode_param);
	if (result != DOCA_SUCCESS)
		return result;
	doca_argp_param_set_long_name(mode_param, "selection-mode");
	doca_argp_param_set_arguments(mode_param, "random|roundrobin");
	doca_argp_param_set_description(mode_param, "How workers pick log lines");
	doca_argp_param_set_callback(mode_param, random_mode_callback);
	doca_argp_param_set_type(mode_param, DOCA_ARGP_TYPE_STRING);
	result = doca_argp_register_param(mode_param);
	return result;
}

static size_t
compute_start_index(size_t total_lines, uint32_t worker_id, uint32_t workers)
{
	if (total_lines == 0 || workers == 0)
		return 0;
	size_t span = total_lines / workers;
	if (span == 0)
		span = 1;
	size_t idx = span * worker_id;
	return idx % total_lines;
}

static int
cmp_u64(const void *a, const void *b)
{
	const uint64_t ua = *(const uint64_t *)a;
	const uint64_t ub = *(const uint64_t *)b;
	if (ua < ub)
		return -1;
	if (ua > ub)
		return 1;
	return 0;
}

static double
percentile_us(uint64_t *sorted_ns, size_t count, double pct)
{
	if (sorted_ns == NULL || count == 0)
		return 0.0;
	if (count == 1)
		return sorted_ns[0] / 1000.0;
	double pos = (pct / 100.0) * (double)(count - 1);
	size_t lo = (size_t)pos;
	size_t hi = lo + 1;
	if (hi >= count)
		hi = count - 1;
	double frac = pos - (double)lo;
	double interp = (double)sorted_ns[lo] + frac * (double)(sorted_ns[hi] - sorted_ns[lo]);
	return interp / 1000.0;
}

static void *
stress_worker(void *opaque)
{
	struct worker_ctx *ctx = opaque;
	size_t target_ops = ctx->cover_all ? ctx->line_count : ctx->iterations;
	ctx->latencies = (target_ops > 0) ? malloc(target_ops * sizeof(uint64_t)) : NULL;
	if (target_ops > 0 && ctx->latencies == NULL)
		DOCA_LOG_WARN("Worker %u cannot record latency samples (alloc failed)", ctx->worker_id);

	ctx->successes = 0;
	ctx->failures = 0;
	ctx->bytes_scanned = 0;
	ctx->latency_sum_ns = 0;

	ctx->init_status = dpu_regex_engine_init(&ctx->engine,
		ctx->cfg->pci_address,
		ctx->cfg->rules_buffer,
		ctx->cfg->rules_buffer_len,
		ctx->cfg->data_buffer,
		ctx->cfg->data_buffer_len);
	if (ctx->init_status != DOCA_SUCCESS)
		return NULL;

	if (target_ops == 0) {
		ctx->init_status = DOCA_SUCCESS;
		dpu_regex_engine_destroy(&ctx->engine);
		return NULL;
	}

	struct dpu_match_list matches;
	dpu_match_list_init(&matches);
	doca_error_t last_err = DOCA_SUCCESS;

	for (size_t iter = 0; iter < target_ops; ++iter) {
		size_t line_idx;
		if (!stress_worker_pick_line(ctx, iter, &line_idx))
			break;

		size_t len = ctx->dataset->lengths[line_idx];
		if (len == 0)
			continue;

		char *line_ptr = ctx->cfg->data_buffer + ctx->dataset->offsets[line_idx];
		uint64_t start_ns = monotonic_ns();
		doca_error_t res = dpu_regex_engine_search(&ctx->engine, line_ptr, len, &matches);
		uint64_t stop_ns = monotonic_ns();

		if (res != DOCA_SUCCESS) {
			ctx->failures++;
			last_err = res;
			break;
		}

		uint64_t elapsed = stop_ns - start_ns;
		if (ctx->latencies != NULL && ctx->successes < target_ops)
			ctx->latencies[ctx->successes] = elapsed;
		ctx->latency_sum_ns += elapsed;
		ctx->successes++;
		ctx->bytes_scanned += len;
	}

	dpu_match_list_free(&matches);
	dpu_regex_engine_destroy(&ctx->engine);
	ctx->init_status = (last_err == DOCA_SUCCESS) ? DOCA_SUCCESS : last_err;
	return NULL;
}

int
main(int argc, char **argv)
{
	doca_error_t result;
	int exit_status = EXIT_FAILURE;
	struct stress_config cfg = {
		.rules_buffer = NULL,
		.rules_buffer_len = 0,
		.data_buffer = NULL,
		.data_buffer_len = 0,
		.threads = 1,
		.iterations = 0,
		.randomize = false,
		.iter_override = false,
		.cover_all = true,
	};
	struct line_dataset dataset = {0};
	struct worker_ctx *workers = NULL;
	pthread_t *threads = NULL;
	bool *thread_started = NULL;

	strcpy(cfg.pci_address, "03:00.0");
	strcpy(cfg.data_path, "/opt/mellanox/doca/samples/doca_regex/regex_scan/data_to_scan.txt");

	(void)doca_log_create_standard_backend();

	result = doca_argp_init("dpu_regex_stress", &cfg);
	if (result != DOCA_SUCCESS) {
		DOCA_LOG_ERR("doca_argp_init failed: %s", doca_get_error_string(result));
		goto cleanup;
	}

	result = register_stress_params();
	if (result != DOCA_SUCCESS) {
		DOCA_LOG_ERR("register_stress_params failed: %s", doca_get_error_string(result));
		goto argp_cleanup;
	}

	result = doca_argp_start(argc, argv);
	if (result != DOCA_SUCCESS) {
		DOCA_LOG_ERR("Argument parsing failed: %s", doca_get_error_string(result));
		goto argp_cleanup;
	}

	if (cfg.rules_buffer == NULL || cfg.rules_buffer_len == 0) {
		DOCA_LOG_ERR("Rules buffer was not provided");
		goto argp_cleanup;
	}

	result = read_file(cfg.data_path, &cfg.data_buffer, &cfg.data_buffer_len);
	if (result != DOCA_SUCCESS) {
		DOCA_LOG_ERR("Failed to read log file '%s': %s", cfg.data_path, doca_get_error_string(result));
		goto argp_cleanup;
	}

	result = build_line_dataset(cfg.data_buffer, cfg.data_buffer_len, &dataset);
	if (result != DOCA_SUCCESS) {
		DOCA_LOG_ERR("Failed to index log lines: %s", doca_get_error_string(result));
		goto argp_cleanup;
	}

	workers = calloc(cfg.threads, sizeof(*workers));
	threads = calloc(cfg.threads, sizeof(*threads));
	thread_started = calloc(cfg.threads, sizeof(bool));
	if (workers == NULL || threads == NULL || thread_started == NULL) {
		DOCA_LOG_ERR("Failed to allocate worker structures");
		goto argp_cleanup;
	}

	uint64_t test_start_ns = monotonic_ns();
	size_t coverage_cursor = 0;
	size_t base_share = 0;
	size_t extra_share = 0;
	if (cfg.cover_all && cfg.threads > 0) {
		base_share = dataset.count / cfg.threads;
		extra_share = dataset.count % cfg.threads;
	}
	for (uint32_t i = 0; i < cfg.threads; ++i) {
		workers[i].cfg = &cfg;
		workers[i].dataset = &dataset;
		workers[i].worker_id = i;
		workers[i].cover_all = cfg.cover_all;
		if (cfg.cover_all) {
			size_t share = base_share + (i < extra_share ? 1 : 0);
			workers[i].line_begin = coverage_cursor;
			workers[i].line_count = share;
			workers[i].iterations = 0;
			workers[i].start_index = workers[i].line_begin;
			coverage_cursor += share;
		} else {
			workers[i].iterations = cfg.iterations;
			workers[i].start_index = compute_start_index(dataset.count, i, cfg.threads);
		}
		workers[i].seed = (unsigned int)(time(NULL) ^ (i * 0x9e3779b9u));
		workers[i].latencies = NULL;
		workers[i].init_status = DOCA_ERROR_UNKNOWN;
		int rc = pthread_create(&threads[i], NULL, stress_worker, &workers[i]);
		if (rc != 0) {
			DOCA_LOG_ERR("Failed to start worker %u (errno=%d)", i, rc);
			workers[i].failures++;
			workers[i].init_status = DOCA_ERROR_OPERATING_SYSTEM;
			thread_started[i] = false;
		}
		else {
			thread_started[i] = true;
		}
	}

	for (uint32_t i = 0; i < cfg.threads; ++i) {
		if (thread_started[i])
			pthread_join(threads[i], NULL);
	}
	uint64_t test_end_ns = monotonic_ns();

	uint64_t total_success = 0;
	uint64_t total_fail = 0;
	uint64_t total_bytes = 0;
	uint64_t latency_sum_ns = 0;
	size_t latency_samples = 0;
	doca_error_t first_error = DOCA_SUCCESS;

	for (uint32_t i = 0; i < cfg.threads; ++i) {
		if (workers[i].init_status != DOCA_SUCCESS && first_error == DOCA_SUCCESS)
			first_error = workers[i].init_status;
		total_success += workers[i].successes;
		total_fail += workers[i].failures;
		total_bytes += workers[i].bytes_scanned;
		latency_sum_ns += workers[i].latency_sum_ns;
		if (workers[i].latencies != NULL)
			latency_samples += workers[i].successes;
	}

	uint64_t *merged = NULL;
	if (latency_samples > 0) {
		merged = malloc(latency_samples * sizeof(uint64_t));
		if (merged != NULL) {
			size_t cursor = 0;
			for (uint32_t i = 0; i < cfg.threads; ++i) {
				if (workers[i].latencies == NULL)
					continue;
				memcpy(merged + cursor, workers[i].latencies,
					workers[i].successes * sizeof(uint64_t));
				cursor += workers[i].successes;
			}
			if (cursor > 0)
				qsort(merged, cursor, sizeof(uint64_t), cmp_u64);
		}
	}

	double duration_s = (double)(test_end_ns - test_start_ns) / 1e9;
	double throughput = (duration_s > 0.0) ? ((double)total_success / duration_s) : 0.0;
	double avg_latency_us = (total_success > 0) ? ((double)latency_sum_ns / (double)total_success) / 1000.0 : 0.0;
	double p50_us = (merged != NULL) ? percentile_us(merged, latency_samples, 50.0) : 0.0;
	double p95_us = (merged != NULL) ? percentile_us(merged, latency_samples, 95.0) : 0.0;
	double p99_us = (merged != NULL) ? percentile_us(merged, latency_samples, 99.0) : 0.0;

	DOCA_LOG_INFO("==== DPU RegEx stress summary ====");
	if (cfg.cover_all)
		DOCA_LOG_INFO("threads=%u total_lines=%zu avg_lines_per_thread=%.2f",
			cfg.threads, dataset.count,
			cfg.threads > 0 ? (double)dataset.count / (double)cfg.threads : 0.0);
	else
		DOCA_LOG_INFO("threads=%u iterations/thread=%u", cfg.threads, cfg.iterations);
	DOCA_LOG_INFO("success=%" PRIu64 " failure=%" PRIu64 " bytes=%" PRIu64,
		total_success, total_fail, total_bytes);
	DOCA_LOG_INFO("duration=%.3fs throughput=%.2f ops/s", duration_s, throughput);
	if (total_success > 0 && merged != NULL)
		DOCA_LOG_INFO("latency(us): avg=%.2f p50=%.2f p95=%.2f p99=%.2f",
			avg_latency_us, p50_us, p95_us, p99_us);
	else
		DOCA_LOG_INFO("latency(us): not enough successful samples");

	if (first_error != DOCA_SUCCESS)
		DOCA_LOG_WARN("At least one worker failed to initialize DOCA resources: %s",
			doca_get_error_string(first_error));

	exit_status = EXIT_SUCCESS;

argp_cleanup:
	doca_argp_destroy();
cleanup:
	if (workers != NULL) {
		for (uint32_t i = 0; i < cfg.threads; ++i) {
			free(workers[i].latencies);
		}
	}
	free(merged);
	free(workers);
	free(thread_started);
	free(threads);
	free_dataset(&dataset);
	if (cfg.rules_buffer != NULL)
		free(cfg.rules_buffer);
	if (cfg.data_buffer != NULL)
		free(cfg.data_buffer);
	return exit_status;
}

