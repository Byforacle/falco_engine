// SPDX-License-Identifier: Apache-2.0
#include <libsinsp/logger.h>

#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>

namespace {
constexpr const char *severity_to_label(sinsp_logger::severity sev)
{
    switch (sev) {
    case sinsp_logger::SEV_FATAL: return "F";
    case sinsp_logger::SEV_CRITICAL: return "C";
    case sinsp_logger::SEV_ERROR: return "E";
    case sinsp_logger::SEV_WARNING: return "W";
    case sinsp_logger::SEV_NOTICE: return "N";
    case sinsp_logger::SEV_INFO: return "I";
    case sinsp_logger::SEV_DEBUG: return "D";
    case sinsp_logger::SEV_TRACE: return "T";
    default: return "?";
    }
}
}

const uint32_t sinsp_logger::OT_NONE = 0;
const uint32_t sinsp_logger::OT_STDOUT = 1U << 0;
const uint32_t sinsp_logger::OT_STDERR = 1U << 1;
const uint32_t sinsp_logger::OT_FILE = 1U << 2;
const uint32_t sinsp_logger::OT_CALLBACK = 1U << 3;
const uint32_t sinsp_logger::OT_NOTS = 1U << 4;
const uint32_t sinsp_logger::OT_ENCODE_SEV = 1U << 5;

sinsp_logger sinsp_logger::s_logger;

static std::mutex g_logger_mutex;

sinsp_logger::sinsp_logger()
{
    m_file.store(nullptr);
    m_callback.store(nullptr);
    m_flags.store(OT_STDERR);
    m_sev.store(SEV_INFO);
}

sinsp_logger::~sinsp_logger()
{
    FILE *f = m_file.load();
    if (f != nullptr) {
        fclose(f);
        m_file.store(nullptr);
    }
}

uint32_t sinsp_logger::get_log_output_type() const { return m_flags.load(); }

void sinsp_logger::add_stdout_log() { m_flags.fetch_or(OT_STDOUT); }

void sinsp_logger::add_stderr_log() { m_flags.fetch_or(OT_STDERR); }

void sinsp_logger::add_file_log(const std::string &filename)
{
    FILE *f = fopen(filename.c_str(), "a");
    if (f == nullptr)
        return;
    FILE *old = m_file.exchange(f);
    if (old != nullptr)
        fclose(old);
    m_flags.fetch_or(OT_FILE);
}

void sinsp_logger::disable_timestamps() { m_flags.fetch_or(OT_NOTS); }

void sinsp_logger::add_encoded_severity() { m_flags.fetch_or(OT_ENCODE_SEV); }

void sinsp_logger::add_callback_log(callback_t callback)
{
    m_callback.store(callback);
    m_flags.fetch_or(OT_CALLBACK);
}

void sinsp_logger::remove_callback_log()
{
    m_callback.store(nullptr);
    m_flags.fetch_and(~OT_CALLBACK);
}

void sinsp_logger::set_severity(severity sev) { m_sev.store(sev); }

sinsp_logger::severity sinsp_logger::get_severity() const { return m_sev.load(); }

bool sinsp_logger::is_callback() const { return (m_flags.load() & OT_CALLBACK) != 0; }

const char *sinsp_logger::encode_severity(sinsp_logger::severity sev)
{
    return severity_to_label(sev);
}

void sinsp_logger::log(const std::string &msg, severity sev)
{
    if (!is_enabled(sev))
        return;

    std::lock_guard<std::mutex> lock(g_logger_mutex);
    const uint32_t flags = m_flags.load();
    std::string line = msg;
    if (flags & OT_ENCODE_SEV)
        line = std::string("[") + severity_to_label(sev) + "] " + msg;

    if (callback_t cb = m_callback.load())
        cb(std::string(line), sev);

    if (FILE *f = m_file.load())
        fprintf(f, "%s\n", line.c_str());

    if (flags & OT_STDOUT)
        fprintf(stdout, "%s\n", line.c_str());

    if (flags & OT_STDERR)
        fprintf(stderr, "%s\n", line.c_str());
}

void sinsp_logger::format(severity sev, const char *fmt, ...)
{
    char buffer[1024];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buffer, sizeof(buffer), fmt, args);
    va_end(args);
    log(buffer, sev);
}

void sinsp_logger::format(const char *fmt, ...)
{
    char buffer[1024];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buffer, sizeof(buffer), fmt, args);
    va_end(args);
    log(buffer, SEV_INFO);
}

const char *sinsp_logger::format_and_return(severity sev, const char *fmt, ...)
{
    thread_local char buffer[1024];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buffer, sizeof(buffer), fmt, args);
    va_end(args);
    log(buffer, sev);
    return buffer;
}

size_t sinsp_logger::decode_severity(const std::string &s, severity &sev)
{
    if (s.size() < 3 || s[0] != '[')
        return 0;
    char label = s[1];
    switch (label) {
    case 'F': sev = SEV_FATAL; break;
    case 'C': sev = SEV_CRITICAL; break;
    case 'E': sev = SEV_ERROR; break;
    case 'W': sev = SEV_WARNING; break;
    case 'N': sev = SEV_NOTICE; break;
    case 'I': sev = SEV_INFO; break;
    case 'D': sev = SEV_DEBUG; break;
    case 'T': sev = SEV_TRACE; break;
    default: return 0;
    }
    return 3;
}

void sinsp_logger::reset()
{
    remove_callback_log();
    if (FILE *f = m_file.exchange(nullptr))
        fclose(f);
    m_flags.store(OT_NONE);
    m_sev.store(SEV_INFO);
}

sinsp_logger *sinsp_logger::instance() { return &s_logger; }

sinsp_logger *libsinsp_logger() { return sinsp_logger::instance(); }