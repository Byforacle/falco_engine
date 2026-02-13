#pragma once

/* Simple logging shim so Falco-specific code does not depend on DOCA headers. */

/* Log an informational message tagged with the given component name. */
void falco_log_info(const char *component, const char *fmt, ...);

/* Log an error message tagged with the given component name. */
void falco_log_error(const char *component, const char *fmt, ...);

/* Log a debug-level message tagged with the given component name. */
void falco_log_debug(const char *component, const char *fmt, ...);
