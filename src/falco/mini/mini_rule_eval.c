#include "falco/mini/mini_rule_eval.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "falco_debug.h"
#include "platform/falco_log.h"
#include "falco/mini/yaml_extract.h"

/* Minimal Falco rule parsing/evaluation pipeline used by the demo build. */

#define ALERT_RED_START "\033[1;31m"
#define ALERT_RED_RESET "\033[0m"

#define FALCO_EVAL_COMPONENT "MINI_RULE_EVAL"

#define FALCO_EVAL_LOG_INFO(...) falco_log_info(FALCO_EVAL_COMPONENT, __VA_ARGS__)
#define FALCO_EVAL_LOG_DEBUG(...) falco_log_debug(FALCO_EVAL_COMPONENT, __VA_ARGS__)

#define RULE_ATOM_PROC_NAME_VALID 6000

// -----------------------------------------------------------------------------
// Process-name classification helpers
// -----------------------------------------------------------------------------

enum proc_name_status {
    PROC_NAME_UNKNOWN = 0,
    PROC_NAME_VALID,
    PROC_NAME_INVALID,
};

static const char *proc_name_status_str(enum proc_name_status status)
{
    switch (status) {
    case PROC_NAME_VALID:
        return "valid";
    case PROC_NAME_INVALID:
        return "invalid";
    default:
        return "unknown";
    }
}

/* Trim inline YAML values (one line) in-place. */
static void trim_spaces_inline(const char **start, const char **end)
{
    while (*start < *end && ((**start == ' ') || (**start == '\t')))
        (*start)++;
    while (*end > *start && (((*(*end - 1)) == ' ') || ((*(*end - 1)) == '\t') || ((*(*end - 1)) == '\r')))
        (*end)--;
}

// -----------------------------------------------------------------------------
// Rule-set management
// -----------------------------------------------------------------------------

/* Initialize an empty rule set. */
void mini_rule_set_init(struct mini_rule_set *rs)
{
    if (rs == NULL)
        return;
    rs->rules = NULL;
    rs->count = 0;
    rs->cap = 0;
}

/* Grow the rule array (when needed) and return a pointer to a fresh slot. */
struct mini_rule *mini_rule_set_add(struct mini_rule_set *rs)
{
    if (rs == NULL)
        return NULL;
    if (rs->count == rs->cap) {
        size_t new_cap = (rs->cap == 0) ? 8 : rs->cap * 2;
        void *p = realloc(rs->rules, new_cap * sizeof(struct mini_rule));
        if (p == NULL)
            return NULL;
        rs->rules = (struct mini_rule *)p;
        rs->cap = new_cap;
    }

    struct mini_rule *r = &rs->rules[rs->count++];
    memset(r, 0, sizeof(*r));
    r->id = (int)rs->count; /* Assign a sequential synthetic id. */
    return r;
}

/* Recursively free a rule expression tree. */
static void mini_rule_expr_destroy(struct mini_rule_expr *expr)
{
    if (expr == NULL)
        return;
    mini_rule_expr_destroy(expr->left);
    mini_rule_expr_destroy(expr->right);
    free(expr);
}

static struct mini_rule_expr *mini_rule_expr_new(enum mini_rule_expr_type type,
    struct mini_rule_expr *left,
    struct mini_rule_expr *right,
    int atom_id)
{
    struct mini_rule_expr *expr = (struct mini_rule_expr *)malloc(sizeof(*expr));
    if (!expr) {
        mini_rule_expr_destroy(left);
        mini_rule_expr_destroy(right);
        return NULL;
    }
    expr->type = type;
    expr->left = left;
    expr->right = right;
    expr->atom_id = atom_id;
    return expr;
}

static struct mini_rule_expr *expr_atom(int atom_id)
{
    return mini_rule_expr_new(MINI_RULE_EXPR_ATOM, NULL, NULL, atom_id);
}

static struct mini_rule_expr *expr_binary(enum mini_rule_expr_type type,
    struct mini_rule_expr *lhs,
    struct mini_rule_expr *rhs)
{
    if (!lhs || !rhs) {
        mini_rule_expr_destroy(lhs);
        mini_rule_expr_destroy(rhs);
        return NULL;
    }
    return mini_rule_expr_new(type, lhs, rhs, 0);
}

static struct mini_rule_expr *expr_and(struct mini_rule_expr *lhs, struct mini_rule_expr *rhs)
{
    return expr_binary(MINI_RULE_EXPR_AND, lhs, rhs);
}

static struct mini_rule_expr *expr_or(struct mini_rule_expr *lhs, struct mini_rule_expr *rhs)
{
    return expr_binary(MINI_RULE_EXPR_OR, lhs, rhs);
}

static struct mini_rule_expr *expr_and_chain(const int *atoms, size_t count)
{
    if (count == 0)
        return NULL;
    struct mini_rule_expr *expr = expr_atom(atoms[0]);
    for (size_t i = 1; i < count && expr; ++i) {
        expr = expr_and(expr, expr_atom(atoms[i]));
    }
    return expr;
}

static struct mini_rule_expr *expr_or_chain(const int *atoms, size_t count)
{
    if (count == 0)
        return NULL;
    struct mini_rule_expr *expr = expr_atom(atoms[0]);
    for (size_t i = 1; i < count && expr; ++i) {
        expr = expr_or(expr, expr_atom(atoms[i]));
    }
    return expr;
}

static const char *skip_token(const char *p)
{
    if (!p)
        return NULL;
    while (*p && !isspace((unsigned char)*p))
        ++p;
    while (*p && isspace((unsigned char)*p))
        ++p;
    return (*p == '\0') ? NULL : p;
}

/* Extract and classify the process name from a sysdig text line. */
static enum proc_name_status classify_proc_name(const char *line,
    char *name_buf, size_t name_buf_sz)
{
    if (!line)
        return PROC_NAME_UNKNOWN;
    const char *cursor = line;
    for (int i = 0; i < 3; ++i) {
        cursor = skip_token(cursor);
        if (!cursor)
            return PROC_NAME_UNKNOWN;
    }
    const char *start = cursor;
    if (*start == '\0')
        return PROC_NAME_UNKNOWN;
    const char *end = start;
    while (*end && !isspace((unsigned char)*end) && *end != '(')
        ++end;
    size_t len = (size_t)(end - start);
    if (len == 0)
        return PROC_NAME_UNKNOWN;
    if (name_buf && name_buf_sz > 0) {
        size_t copy = (len < name_buf_sz - 1) ? len : (name_buf_sz - 1);
        memcpy(name_buf, start, copy);
        name_buf[copy] = '\0';
    }
    if ((len == 4 && strncmp(start, "<NA>", 4) == 0) ||
        (len == 3 && strncmp(start, "N/A", 3) == 0))
        return PROC_NAME_INVALID;
    return PROC_NAME_VALID;
}

/* Release all expressions/rule metadata owned by the rule set. */
void mini_rule_set_free(struct mini_rule_set *rs)
{
    if (rs == NULL)
        return;
    if (rs->rules != NULL) {
        for (size_t i = 0; i < rs->count; ++i)
            mini_rule_expr_destroy(rs->rules[i].expr);
        free(rs->rules);
    }
    rs->rules = NULL;
    rs->count = 0;
    rs->cap = 0;
}


// -----------------------------------------------------------------------------
// Expression logging helpers
// -----------------------------------------------------------------------------

/* Append formatted text into a fixed-size buffer while tracking the offset. */
static void append_fmt(char *buffer, size_t buffer_size, size_t *offset, const char *fmt, ...)
{
    if (*offset >= buffer_size)
        return;
    va_list args;
    va_start(args, fmt);
    int written = vsnprintf(buffer + *offset, buffer_size - *offset, fmt, args);
    va_end(args);
    if (written < 0)
        return;
    if ((size_t)written >= buffer_size - *offset)
        *offset = buffer_size - 1;
    else
        *offset += (size_t)written;
}

static void expr_to_string_internal(const struct mini_rule_expr *expr,
    char *buffer, size_t buffer_size, size_t *offset)
{
    if (!expr || *offset >= buffer_size)
        return;
    switch (expr->type) {
    case MINI_RULE_EXPR_ATOM:
        append_fmt(buffer, buffer_size, offset, "%d", expr->atom_id);
        break;
    case MINI_RULE_EXPR_NOT:
        append_fmt(buffer, buffer_size, offset, "!(");
        expr_to_string_internal(expr->left, buffer, buffer_size, offset);
        append_fmt(buffer, buffer_size, offset, ")");
        break;
    case MINI_RULE_EXPR_AND:
    case MINI_RULE_EXPR_OR:
        append_fmt(buffer, buffer_size, offset, "(");
        expr_to_string_internal(expr->left, buffer, buffer_size, offset);
        append_fmt(buffer, buffer_size, offset,
               (expr->type == MINI_RULE_EXPR_AND) ? " && " : " || ");
        expr_to_string_internal(expr->right, buffer, buffer_size, offset);
        append_fmt(buffer, buffer_size, offset, ")");
        break;
    default:
        break;
    }
}

static const char *expr_type_name(enum mini_rule_expr_type type)
{
    switch (type) {
    case MINI_RULE_EXPR_ATOM:
        return "ATOM";
    case MINI_RULE_EXPR_AND:
        return "AND";
    case MINI_RULE_EXPR_OR:
        return "OR";
    case MINI_RULE_EXPR_NOT:
        return "NOT";
    default:
        return "UNKNOWN";
    }
}

static void log_expr_tree(const struct mini_rule_expr *expr, int depth)
{
    if (!expr) {
        FALCO_EVAL_LOG_INFO("%*s(null)", depth * 2, "");
        return;
    }
    const char *type_name = expr_type_name(expr->type);
    if (expr->type == MINI_RULE_EXPR_ATOM)
        FALCO_EVAL_LOG_INFO("%*s%s id=%d", depth * 2, "", type_name, expr->atom_id);
    else
        FALCO_EVAL_LOG_INFO("%*s%s", depth * 2, "", type_name);
    if (expr->left)
        log_expr_tree(expr->left, depth + 1);
    if (expr->right)
        log_expr_tree(expr->right, depth + 1);
}

// -----------------------------------------------------------------------------
// Matching helpers
// -----------------------------------------------------------------------------

static bool dpu_ids_contains(const int *ids, size_t count, int needle)
{
    for (size_t i = 0; i < count; ++i) {
        if (ids[i] == needle)
            return true;
    }
    return false;
}

static bool eval_atom(int atom_id, const int *ids, size_t count,
	enum proc_name_status proc_status)
{
	switch (atom_id) {
	case RULE_ATOM_PROC_NAME_VALID:
		return proc_status == PROC_NAME_VALID;
	default:
		return dpu_ids_contains(ids, count, atom_id);
	}
}

static bool eval_rule_expr(const struct mini_rule_expr *expr,
    const int *ids, size_t count,
	enum proc_name_status proc_status)
{
    if (!expr)
        return false;
    switch (expr->type) {
    case MINI_RULE_EXPR_ATOM:
        return eval_atom(expr->atom_id, ids, count, proc_status);
    case MINI_RULE_EXPR_AND:
        return eval_rule_expr(expr->left, ids, count, proc_status) &&
               eval_rule_expr(expr->right, ids, count, proc_status);
    case MINI_RULE_EXPR_OR:
        return eval_rule_expr(expr->left, ids, count, proc_status) ||
               eval_rule_expr(expr->right, ids, count, proc_status);
    case MINI_RULE_EXPR_NOT:
        return !eval_rule_expr(expr->left, ids, count, proc_status);
    default:
        return false;
    }
}

/* Map a subset of demo rule names to simplified expression trees. */
static void assign_rule_expression(struct mini_rule *r)
{
	if (r == NULL)
		return;
    mini_rule_expr_destroy(r->expr);
	r->expr = NULL;
	if (r->name == NULL)
		return;

	if (strstr(r->name, "Read sensitive file untrusted") != NULL) {
		const int atoms[] = {4012, 4300};
		r->expr = expr_and_chain(atoms, sizeof(atoms) / sizeof(atoms[0]));
		return;
	}
	if (strstr(r->name, "Create Symlink Over Sensitive Files") != NULL) {
		const int atoms[] = {4017, 4300};
		r->expr = expr_and_chain(atoms, sizeof(atoms) / sizeof(atoms[0]));
		return;
	}
	if (strstr(r->name, "Search Private Keys or Passwords") != NULL) {
		const int atoms[] = {4014, 4405, 4500};
		r->expr = expr_and_chain(atoms, sizeof(atoms) / sizeof(atoms[0]));
		return;
	}
	if (strstr(r->name, "PTRACE anti-debug attempt") != NULL) {
        struct mini_rule_expr *ptrace_call = expr_atom(4010);
        struct mini_rule_expr *traceme = expr_atom(4113);
		r->expr = expr_and(ptrace_call, traceme);
		return;
	}
    /*
    (evt.type=ptrace and
        (evt.arg.request contains PTRACE_POKETEXT or
        evt.arg.request contains PTRACE_POKEDATA or
        evt.arg.request contains PTRACE_ATTACH or
        evt.arg.request contains PTRACE_SEIZE or
        evt.arg.request contains PTRACE_SETREGS)
    ) 
    and (not proc.name in ("<NA>","N/A")) 
    and not (proc.name in ())*/
	if (strstr(r->name, "PTRACE attached to process") != NULL) {
        struct mini_rule_expr *ptrace_call = expr_atom(4010);
        const int ptrace_req_atoms[] = {4114, 4115, 4116, 4117, 4118};
        struct mini_rule_expr *ptrace_reqs = expr_or_chain(ptrace_req_atoms,
            sizeof(ptrace_req_atoms) / sizeof(ptrace_req_atoms[0]));
        struct mini_rule_expr *has_name = expr_atom(RULE_ATOM_PROC_NAME_VALID);
        struct mini_rule_expr *ptrace_expr = expr_and(ptrace_call, ptrace_reqs);
        r->expr = expr_and(ptrace_expr, has_name);
		return;
	}
}

/* Parse a trimmed-down Falco YAML buffer into the in-memory rule_set. */
int mini_rule_set_parse_falco_yaml(const char *yaml_text, size_t len, struct mini_rule_set *out)
{
    mini_rule_set_init(out);
    const char *p = yaml_text; const char *end = yaml_text + len;
    while (p < end) {
        const char *rule_tag = strstr(p, "- rule:");
        if (!rule_tag) break;
        const char *name_start = rule_tag + 7;
        const char *nl = strchr(name_start, '\n'); if (!nl) break;
        // trim
        trim_spaces_inline(&name_start, &nl);
        size_t name_len = (nl > name_start) ? (size_t)(nl - name_start) : 0;

        struct mini_rule *r = mini_rule_set_add(out);
        if (!r) break;
        if (name_len == 0) {
            r->name = "unnamed-rule";
        } else {
            char *name = (char *)malloc(name_len + 1);
            if (!name) { r->name = "unnamed-rule"; }
            else { memcpy(name, name_start, name_len); name[name_len] = '\0'; r->name = name; }
        }

        // Parse with guaranteed order: desc -> condition -> output -> priority -> tags
        const char *cursor = nl + 1;
        const char *desc_key = strstr(cursor, "desc:");
        const char *cond_key = desc_key ? strstr(desc_key, "condition:") : NULL;
        const char *output_key = cond_key ? strstr(cond_key, "output:") : NULL;
        const char *priority_key = output_key ? strstr(output_key, "priority:") : NULL;
        const char *tags_key = priority_key ? strstr(priority_key, "tags:") : NULL;
        const char *next_rule_key = strstr(nl + 1, "\n- rule:");

        r->desc = yaml_extract_value(desc_key, cond_key, next_rule_key ? next_rule_key : end);
        r->condition = yaml_extract_value(cond_key, output_key, next_rule_key ? next_rule_key : end);
        r->output = yaml_extract_value(output_key, priority_key, next_rule_key ? next_rule_key : end);
        r->priority = yaml_extract_value(priority_key, tags_key, next_rule_key ? next_rule_key : end);
        r->tags = yaml_extract_value(tags_key, next_rule_key, next_rule_key ? next_rule_key : end);

        // Selected rules -> assign atomic ids (ALL must match)
        assign_rule_expression(r);

        if (FALCO_DEBUG_ENABLED(3)) {
            mini_rule_print(r);
        }

        // advance p beyond this rule to search for next
        p = nl + 1;
    }
    return (int)out->count;
}

/* Evaluate all rules against a sysdig line + the captured DPU rule ids. */
int mini_rule_eval_line(struct mini_rule_set *rs,
                        const int *dpu_rule_ids, size_t dpu_rule_ids_count,
                        const char *line)
{
    int alerts = 0;
    if (rs == NULL || dpu_rule_ids == NULL || dpu_rule_ids_count == 0)
        return 0;

    char parsed_proc_name[64];
    parsed_proc_name[0] = '\0';
    enum proc_name_status proc_status = classify_proc_name(line,
        parsed_proc_name, sizeof(parsed_proc_name));

    if (FALCO_DEBUG_ENABLED(2)) {
        FALCO_EVAL_LOG_INFO("Parsed proc name: '%s' (status=%s)",
            (parsed_proc_name[0] != '\0') ? parsed_proc_name : "<empty>",
            proc_name_status_str(proc_status));
    }

    for (size_t i = 0; i < rs->count; ++i) {
        struct mini_rule *r = &rs->rules[i];
        if (r->expr == NULL)
            continue;

        if (eval_rule_expr(r->expr, dpu_rule_ids, dpu_rule_ids_count, proc_status)) {
            const char *safe_name = (r->name && r->name[0]) ? r->name : "unnamed-rule";
            const char *safe_out = r->output ? r->output : "matched";
            char buf[512];
            /* Include a short context (the line) in the alert if it fits */
            snprintf(buf, sizeof(buf), ALERT_RED_START "[ALERT]" ALERT_RED_RESET " %s: %s" ,
                     safe_name, safe_out);
            FALCO_EVAL_LOG_INFO("%s", buf);
            alerts++;
        }
    }
    return alerts;
}

/* Emit a human-readable dump of the parsed rule contents + AST. */
void mini_rule_print(const struct mini_rule *rule)
{
	if (rule == NULL) {
        FALCO_EVAL_LOG_INFO("Rule is NULL");
		return;
	}

    FALCO_EVAL_LOG_INFO("Rule ID: %d", rule->id);
    FALCO_EVAL_LOG_INFO("  Name: %s", rule->name ? rule->name : "N/A");
    FALCO_EVAL_LOG_INFO("  Description:\n%s", rule->desc ? rule->desc : "N/A");
    FALCO_EVAL_LOG_INFO("  Condition:\n%s", rule->condition ? rule->condition : "N/A");
    FALCO_EVAL_LOG_INFO("  Output: %s", rule->output ? rule->output : "N/A");
    FALCO_EVAL_LOG_INFO("  Priority: %s", rule->priority ? rule->priority : "N/A");
    FALCO_EVAL_LOG_INFO("  Tags: %s", rule->tags ? rule->tags : "N/A");

    char expr_buf[256];
    size_t expr_off = 0;
    expr_buf[0] = '\0';
    expr_to_string_internal(rule->expr, expr_buf, sizeof(expr_buf), &expr_off);
    if (expr_off == 0)
        snprintf(expr_buf, sizeof(expr_buf), "N/A");
    FALCO_EVAL_LOG_INFO("  Atomic expression: %s", expr_buf);
    FALCO_EVAL_LOG_INFO("  AST tree:");
	if (rule->expr)
		log_expr_tree(rule->expr, 1);
	else
        FALCO_EVAL_LOG_INFO("    (none)");
}

