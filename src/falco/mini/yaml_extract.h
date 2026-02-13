#pragma once

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Extract the value for a YAML key starting at start_key.
 * - end_key: beginning of the next sibling key, or NULL for EOF
 * - file_end: pointer to the end of the buffer backing the YAML text
 * The returned string is heap-allocated and must be freed by the caller.
 * Returns NULL when the key does not exist or allocation fails.
 */
char *yaml_extract_value(const char *start_key,
                         const char *end_key,
                         const char *file_end);

#ifdef __cplusplus
}
#endif
