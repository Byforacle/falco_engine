/* Lightweight YAML helpers tailored to the reduced rule files used in the demo. */

#include "falco/mini/yaml_extract.h"

#include <ctype.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

// -----------------------------------------------------------------------------
// Whitespace helpers
// -----------------------------------------------------------------------------

/* Trim ASCII spaces/tabs from the provided pointers (inclusive range). */
static void trim_spaces(const char **start, const char **end)
{
    while (*start < *end && (**start == ' ' || **start == '\t'))
        (*start)++;
    while (*end > *start && ((*((*end) - 1)) == ' ' || *((*end) - 1) == '\t' ||
                               *((*end) - 1) == '\r'))
        (*end)--;
}

/* Remove indentation from each line of a YAML block scalar (in-place). */
static void trim_leading_spaces_multiline(char *str)
{
    if (str == NULL)
        return;
    char *read_ptr = str;
    char *write_ptr = str;
    while (*read_ptr) {
        while (*read_ptr == ' ' || *read_ptr == '\t')
            read_ptr++;
        while (*read_ptr && *read_ptr != '\n')
            *write_ptr++ = *read_ptr++;
        if (*read_ptr == '\n') {
            char *temp = write_ptr - 1;
            while (temp >= str && (*temp == ' ' || *temp == '\t'))
                temp--;
            write_ptr = temp + 1;
            *write_ptr++ = '\n';
            read_ptr++;
        }
    }
    char *temp = write_ptr - 1;
    while (temp >= str && (*temp == ' ' || *temp == '\t' || *temp == '\n'))
        temp--;
    *(temp + 1) = '\0';
}

// -----------------------------------------------------------------------------
// Public API
// -----------------------------------------------------------------------------

char *yaml_extract_value(const char *start_key,
                         const char *end_key,
                         const char *file_end)
{
    if (start_key == NULL)
        return NULL;

    const char *val_start = strchr(start_key, ':');
    if (val_start == NULL)
        return NULL;
    val_start++;

    const char *section_end = end_key ? end_key : file_end;
    const char *line_end = strchr(start_key, '\n');
    if (line_end == NULL || line_end > section_end)
        line_end = section_end;

    const char *inline_start = val_start;
    const char *inline_end = line_end;
    trim_spaces(&inline_start, &inline_end);

    bool block_scalar = (inline_start < inline_end) && (*inline_start == '>' || *inline_start == '|');
    const char *content_start;
    const char *content_end;

    if (block_scalar) {
        content_start = (line_end < section_end) ? (line_end + 1) : line_end;
        content_end = section_end;
    } else if (inline_start < inline_end) {
        content_start = inline_start;
        content_end = inline_end;
    } else {
        content_start = (line_end < section_end) ? (line_end + 1) : line_end;
        content_end = section_end;
    }

    while (content_start < content_end && (*content_start == '\r' || *content_start == '\n'))
        content_start++;
    while (content_end > content_start && (*(content_end - 1) == ' ' || *(content_end - 1) == '\t' ||
                                           *(content_end - 1) == '\r' || *(content_end - 1) == '\n'))
        content_end--;

    if (content_start >= content_end)
        return NULL;

    size_t len = (size_t)(content_end - content_start);
    char *value = (char *)malloc(len + 1);
    if (value == NULL)
        return NULL;
    memcpy(value, content_start, len);
    value[len] = '\0';
    trim_leading_spaces_multiline(value);
    return value;
}
