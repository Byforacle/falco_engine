#include "falco_log.h"

#include <stdarg.h>
#include <stdio.h>

#include <doca_log.h>

/* Centralize the DOCA logger registration so other files stay DOCA-free. */
DOCA_LOG_REGISTER(FALCO_DEMO::FALCO_LOG);

// -----------------------------------------------------------------------------
// Internal helpers
// -----------------------------------------------------------------------------

/* Emit log output using the DOCA INFO channel. */
static void falco_log_emit_info(const char *component, const char *message)
{
    DOCA_LOG_INFO("[%s] %s", component ? component : "FALCO", message);
}

/* Emit log output using the DOCA ERR channel. */
static void falco_log_emit_error(const char *component, const char *message)
{
    DOCA_LOG_ERR("[%s] %s", component ? component : "FALCO", message);
}

/* Emit log output using the DOCA DBG channel. */
static void falco_log_emit_debug(const char *component, const char *message)
{
    DOCA_LOG_DBG("[%s] %s", component ? component : "FALCO", message);
}

/* Format a printf-style message, then dispatch it to the provided emitter. */
static void falco_log_vprintf(void (*emit)(const char *, const char *),
                              const char *component,
                              const char *fmt,
                              va_list args)
{
    char buffer[512];
    vsnprintf(buffer, sizeof(buffer), fmt, args);
    emit(component, buffer);
}

// -----------------------------------------------------------------------------
// Public API
// -----------------------------------------------------------------------------

void falco_log_info(const char *component, const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    falco_log_vprintf(falco_log_emit_info, component, fmt, args);
    va_end(args);
}

void falco_log_error(const char *component, const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    falco_log_vprintf(falco_log_emit_error, component, fmt, args);
    va_end(args);
}

void falco_log_debug(const char *component, const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    falco_log_vprintf(falco_log_emit_debug, component, fmt, args);
    va_end(args);
}
