#pragma once

#include <stddef.h>
#include <stdbool.h>

// For this demo we simplify Falco rule evaluation dramatically.
// We only support matching a subset of conditions based on regex rule ids
// and produce alert strings.

enum mini_rule_expr_type {
    MINI_RULE_EXPR_ATOM = 0,
    MINI_RULE_EXPR_AND,
    MINI_RULE_EXPR_OR,
    MINI_RULE_EXPR_NOT,
};

struct mini_rule_expr {
    enum mini_rule_expr_type type;
    int atom_id; /* meaningful only for MINI_RULE_EXPR_ATOM */
    struct mini_rule_expr *left;
    struct mini_rule_expr *right;
};

// Parsed minimal rule
struct mini_rule {
    int id;                 // synthetic id we assign sequentially
    const char *name;       // rule name
    const char *desc;       // description
    const char *condition;  // full condition block text (raw, naive capture)
    const char *output;     // output format string
    const char *priority;   // priority string (raw)
    const char *tags;       // tags list (raw line)
    struct mini_rule_expr *expr; // boolean expression built from regex rule ids
};

struct mini_rule_set {
    struct mini_rule *rules;
    size_t count;
    size_t cap;
};

void mini_rule_set_init(struct mini_rule_set *rs);
void mini_rule_set_free(struct mini_rule_set *rs);

void mini_rule_print(const struct mini_rule *rule);

struct mini_rule *mini_rule_set_add(struct mini_rule_set *rs);

// Parse YAML file (extremely naive: we just pick rule names and output field) and build a few synthetic mappings.
// In a real system you'd parse full condition AST; here we map some textual heuristics to regex rule ids.
int mini_rule_set_parse_falco_yaml(const char *yaml_text, size_t len, struct mini_rule_set *out);

// Evaluate a log line given matches; return number of alerts generated (each delivered via callback).
int mini_rule_eval_line(struct mini_rule_set *rs,
                        const int *dpu_rule_ids, size_t dpu_rule_ids_count,
                        const char *line);
