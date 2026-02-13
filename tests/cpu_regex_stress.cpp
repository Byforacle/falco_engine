#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <getopt.h>
#include <iostream>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <re2/re2.h>
#include <re2/stringpiece.h>

namespace {

struct cpu_stress_config {
    std::string rules_csv = "regex_rules/sysdig_log_rule_id_lookup_table.csv";
    std::string data_path = "/opt/mellanox/doca/samples/doca_regex/regex_scan/data_to_scan.txt";
    uint32_t threads = 4;
    uint32_t iterations = 0;
    bool iter_override = false;
    bool randomize = false;
    bool cover_all = true;
};

struct compiled_rule {
    int rule_id;
    std::unique_ptr<RE2> regex;
};

struct line_dataset {
    std::string buffer;
    std::vector<size_t> offsets;
    std::vector<size_t> lengths;
};

struct worker_stats {
    uint64_t successes = 0;
    uint64_t failures = 0;
    uint64_t bytes_scanned = 0;
    uint64_t latency_sum_ns = 0;
    std::vector<uint64_t> latencies;
};

struct worker_ctx {
    const cpu_stress_config *cfg;
    const line_dataset *dataset;
    const std::vector<compiled_rule> *rules;
    size_t line_begin = 0;
    size_t line_count = 0;
    bool cover_all = true;
    bool randomize = false;
    uint32_t iterations = 0;
    size_t start_index = 0;
    worker_stats stats;
    std::mt19937 rng;
};

uint64_t now_ns()
{
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

void usage(const char *prog)
{
    std::cerr << "Usage: " << prog << " [options]\n"
              << "  -r, --rules <csv>        Path to regex rule CSV (default regex_rules/...csv)\n"
              << "  -d, --data <log>         Path to log file to scan\n"
              << "  -t, --threads <n>        Number of worker threads (default 4)\n"
              << "  -i, --iterations <n>     Iterations per thread (disables full-log sweep)\n"
              << "      --selection-mode <roundrobin|random>  Selection policy when iterations are used\n";
}

bool load_file(const std::string &path, std::string &out, std::string &error)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        error = "Failed to open file: " + path;
        return false;
    }
    in.seekg(0, std::ios::end);
    std::streamoff len = in.tellg();
    in.seekg(0, std::ios::beg);
    out.resize(static_cast<size_t>(len));
    if (!in.read(out.data(), len)) {
        error = "Failed to read file: " + path;
        return false;
    }
    return true;
}

bool build_line_dataset(const std::string &buffer, line_dataset &dataset)
{
    dataset.buffer = buffer;
    const char *data = dataset.buffer.data();
    size_t len = dataset.buffer.size();
    size_t start = 0;
    for (size_t i = 0; i < len; ++i) {
        if (data[i] == '\n') {
            dataset.offsets.push_back(start);
            dataset.lengths.push_back(i - start);
            start = i + 1;
        }
    }
    if (start < len) {
        dataset.offsets.push_back(start);
        dataset.lengths.push_back(len - start);
    }
    return !dataset.offsets.empty();
}

re2::StringPiece view_line(const line_dataset &dataset, size_t idx)
{
    return re2::StringPiece(dataset.buffer.data() + dataset.offsets[idx], dataset.lengths[idx]);
}

bool parse_regex_entry(const std::string &entry, std::string &pattern, std::string &flags)
{
    if (entry.size() < 2 || entry.front() != '/')
        return false;
    size_t last = entry.rfind('/');
    if (last == 0 || last == std::string::npos)
        return false;
    pattern = entry.substr(1, last - 1);
    flags = entry.substr(last + 1);
    return true;
}

bool load_rules(const std::string &csv_path, std::vector<compiled_rule> &rules, std::string &error)
{
    std::ifstream in(csv_path);
    if (!in) {
        error = "Failed to open rules CSV: " + csv_path;
        return false;
    }

    std::string line;
    size_t lineno = 0;
    while (std::getline(in, line)) {
        ++lineno;
        if (line.empty() || line[0] == '#')
            continue;
        std::vector<std::string> tokens;
        size_t start = 0;
        for (int c = 0; c < 4; ++c) {
            size_t comma = line.find(',', start);
            if (comma == std::string::npos) {
                tokens.clear();
                break;
            }
            tokens.emplace_back(line.substr(start, comma - start));
            start = comma + 1;
        }
        if (tokens.size() != 4) {
            error = "Malformed CSV line " + std::to_string(lineno);
            return false;
        }
        std::string regex_entry = line.substr(start);
        std::string pattern;
        std::string flags;
        if (!parse_regex_entry(regex_entry, pattern, flags)) {
            error = "Invalid regex entry on line " + std::to_string(lineno);
            return false;
        }
        RE2::Options opts;
        opts.set_log_errors(false);
        for (char f : flags) {
            if (f == 'i')
                opts.set_case_sensitive(false);
            else if (f == 's')
                opts.set_dot_nl(true);
            else if (f == 'm')
                opts.set_one_line(false);
        }
        auto re = std::make_unique<RE2>(pattern, opts);
        if (!re->ok()) {
            error = "Failed to compile regex at line " + std::to_string(lineno) + ": " + re->error();
            return false;
        }
        compiled_rule rule;
        rule.rule_id = std::stoi(tokens[1]);
        rule.regex = std::move(re);
        rules.emplace_back(std::move(rule));
    }
    if (rules.empty()) {
        error = "No rules loaded from " + csv_path;
        return false;
    }
    return true;
}

void process_line(worker_ctx &ctx, size_t idx)
{
    const re2::StringPiece line = view_line(*ctx.dataset, idx);
    uint64_t t0 = now_ns();
    for (const auto &rule : *ctx.rules) {
        if (RE2::PartialMatch(line, *rule.regex)) {
            // For parity we only count matches; per-rule reporting can be added if needed.
        }
    }
    uint64_t t1 = now_ns();
    ctx.stats.successes++;
    ctx.stats.bytes_scanned += line.size();
    ctx.stats.latency_sum_ns += (t1 - t0);
    if (!ctx.stats.latencies.empty() && ctx.stats.successes <= ctx.stats.latencies.size())
        ctx.stats.latencies[ctx.stats.successes - 1] = (t1 - t0);
}

void worker_fn(worker_ctx *ctx)
{
    size_t max_samples = ctx->cover_all ? ctx->line_count : ctx->iterations;
    ctx->stats.latencies.assign(max_samples, 0);

    if (ctx->cover_all) {
        for (size_t i = 0; i < ctx->line_count; ++i) {
            size_t idx = ctx->line_begin + i;
            if (idx >= ctx->dataset->offsets.size())
                break;
            process_line(*ctx, idx);
        }
    } else {
        if (ctx->dataset->offsets.empty())
            return;
        for (size_t iter = 0; iter < ctx->iterations; ++iter) {
            size_t idx;
            if (ctx->randomize) {
                idx = ctx->rng() % ctx->dataset->offsets.size();
            } else {
                idx = (ctx->start_index + iter) % ctx->dataset->offsets.size();
            }
            process_line(*ctx, idx);
        }
    }
}

double percentile_us(std::vector<uint64_t> &samples, double pct)
{
    if (samples.empty())
        return 0.0;
    std::sort(samples.begin(), samples.end());
    double pos = (pct / 100.0) * (samples.size() - 1);
    size_t lo = static_cast<size_t>(pos);
    size_t hi = std::min(samples.size() - 1, lo + 1);
    double frac = pos - static_cast<double>(lo);
    double interp = samples[lo] + frac * (samples[hi] - samples[lo]);
    return interp / 1000.0;
}

} // namespace

int main(int argc, char **argv)
{
    cpu_stress_config cfg;

    static struct option long_opts[] = {
        {"rules", required_argument, nullptr, 'r'},
        {"data", required_argument, nullptr, 'd'},
        {"threads", required_argument, nullptr, 't'},
        {"iterations", required_argument, nullptr, 'i'},
        {"selection-mode", required_argument, nullptr, 1},
        {nullptr, 0, nullptr, 0}
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "r:d:t:i:", long_opts, nullptr)) != -1) {
        switch (opt) {
        case 'r':
            cfg.rules_csv = optarg;
            break;
        case 'd':
            cfg.data_path = optarg;
            break;
        case 't':
            cfg.threads = std::max<uint32_t>(1, std::stoul(optarg));
            break;
        case 'i':
            cfg.iterations = std::max<uint32_t>(1, std::stoul(optarg));
            cfg.iter_override = true;
            cfg.cover_all = false;
            break;
        case 1:
            if (std::string(optarg) == "random") {
                cfg.randomize = true;
                cfg.cover_all = false;
            } else {
                cfg.randomize = false;
            }
            break;
        default:
            usage(argv[0]);
            return 1;
        }
    }

    if (cfg.data_path.empty()) {
        std::cerr << "Data file is required" << std::endl;
        usage(argv[0]);
        return 1;
    }

    std::string log_buf;
    std::string err;
    if (!load_file(cfg.data_path, log_buf, err)) {
        std::cerr << err << std::endl;
        return 1;
    }

    line_dataset dataset;
    if (!build_line_dataset(log_buf, dataset)) {
        std::cerr << "Failed to build line dataset" << std::endl;
        return 1;
    }

    std::vector<compiled_rule> rules;
    if (!load_rules(cfg.rules_csv, rules, err)) {
        std::cerr << err << std::endl;
        return 1;
    }

    if (!cfg.iter_override)
        cfg.iterations = static_cast<uint32_t>(dataset.offsets.size());

    std::vector<worker_ctx> workers(cfg.threads);
    std::vector<std::thread> threads;
    threads.reserve(cfg.threads);

    size_t base_share = cfg.cover_all ? dataset.offsets.size() / cfg.threads : 0;
    size_t extra = cfg.cover_all ? dataset.offsets.size() % cfg.threads : 0;
    size_t cursor = 0;

    auto test_start = std::chrono::steady_clock::now();

    for (uint32_t i = 0; i < cfg.threads; ++i) {
        worker_ctx &ctx = workers[i];
        ctx.cfg = &cfg;
        ctx.dataset = &dataset;
        ctx.rules = &rules;
        ctx.cover_all = cfg.cover_all;
        ctx.randomize = cfg.randomize;
        ctx.iterations = cfg.iterations;
        ctx.start_index = cursor;
        ctx.rng.seed(static_cast<uint32_t>(std::chrono::high_resolution_clock::now().time_since_epoch().count()) + i);
        if (cfg.cover_all) {
            size_t share = base_share + (i < extra ? 1 : 0);
            ctx.line_begin = cursor;
            ctx.line_count = share;
            cursor += share;
        }
        threads.emplace_back(worker_fn, &ctx);
    }

    for (auto &t : threads)
        t.join();

    auto test_end = std::chrono::steady_clock::now();

    uint64_t total_success = 0;
    uint64_t total_fail = 0;
    uint64_t total_bytes = 0;
    uint64_t latency_sum_ns = 0;
    std::vector<uint64_t> merged_latencies;

    for (const auto &w : workers) {
        total_success += w.stats.successes;
        total_fail += w.stats.failures;
        total_bytes += w.stats.bytes_scanned;
        latency_sum_ns += w.stats.latency_sum_ns;
        merged_latencies.insert(merged_latencies.end(), w.stats.latencies.begin(), w.stats.latencies.begin() + w.stats.successes);
    }

    double duration_s = std::chrono::duration<double>(test_end - test_start).count();
    double throughput = duration_s > 0 ? static_cast<double>(total_success) / duration_s : 0.0;
    double avg_latency_us = total_success > 0 ? (static_cast<double>(latency_sum_ns) / total_success) / 1000.0 : 0.0;

    std::cout << "==== CPU RegEx stress summary ====\n";
    if (cfg.cover_all) {
        double avg_lines = cfg.threads > 0 ? static_cast<double>(dataset.offsets.size()) / cfg.threads : 0.0;
        std::cout << "threads=" << cfg.threads << " total_lines=" << dataset.offsets.size()
                  << " avg_lines_per_thread=" << avg_lines << "\n";
    } else {
        std::cout << "threads=" << cfg.threads << " iterations/thread=" << cfg.iterations << "\n";
    }
    std::cout << "rules=" << rules.size() << " success=" << total_success
              << " failure=" << total_fail << " bytes=" << total_bytes << "\n";
    std::cout << "duration=" << duration_s << "s throughput=" << throughput << " ops/s\n";

    if (!merged_latencies.empty()) {
        double p50 = percentile_us(merged_latencies, 50.0);
        double p95 = percentile_us(merged_latencies, 95.0);
        double p99 = percentile_us(merged_latencies, 99.0);
        std::cout << "latency(us): avg=" << avg_latency_us << " p50=" << p50
                  << " p95=" << p95 << " p99=" << p99 << "\n";
    } else {
        std::cout << "latency(us): insufficient samples\n";
    }

    return 0;
}
