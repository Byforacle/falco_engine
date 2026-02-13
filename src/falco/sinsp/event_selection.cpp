// SPDX-License-Identifier: Apache-2.0
/*
Copyright (C) 2024 The Falco Authors.
Adapted for doca_falco_demo.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

#include "event_selection.h"

#include <doca_log.h>

#include <algorithm>
#include <sstream>
#include <vector>

DOCA_LOG_REGISTER(FALCO_DEMO::EVENT_SELECTION);

namespace falco_demo {
namespace event_selection {

namespace {

/**
 * @brief Helper to concatenate a set of strings in sorted order.
 */
std::string concat_set_in_order(const std::unordered_set<std::string>& s) {
    std::vector<std::string> sorted(s.begin(), s.end());
    std::sort(sorted.begin(), sorted.end());
    
    std::ostringstream oss;
    bool first = true;
    for (const auto& str : sorted) {
        if (!first) {
            oss << ", ";
        }
        oss << str;
        first = false;
    }
    return oss.str();
}

/**
 * @brief Extract positive and negative syscall names from a custom set.
 * 
 * Names starting with '!' are considered negative (to be removed).
 */
void extract_custom_syscalls(
    const std::unordered_set<std::string>& custom_set,
    std::unordered_set<std::string>& positive_names,
    std::unordered_set<std::string>& negative_names) {
    for (const auto& name : custom_set) {
        if (name.empty()) {
            continue;
        }
        if (name[0] == '!') {
            negative_names.insert(name.substr(1));
        } else {
            positive_names.insert(name);
        }
    }
}

} // anonymous namespace

libsinsp::events::set<ppm_sc_code> ignored_sc_set() {
    // We ignore all the I/O syscalls that can have very high throughput and
    // that can badly impact performance. Of those, we avoid ignoring the
    // ones that are part of the base set used by libsinsp for maintaining
    // its internal state.
    return libsinsp::events::io_sc_set().diff(libsinsp::events::sinsp_state_sc_set());
}

libsinsp::events::set<ppm_sc_code> extract_sc_codes_from_filter(
    const libsinsp::filter::ast::expr* condition) {
    if (condition == nullptr) {
        return {};
    }
    return libsinsp::filter::ast::ppm_sc_codes(condition);
}

libsinsp::events::set<ppm_sc_code> compute_selected_sc_set(
    const libsinsp::events::set<ppm_sc_code>& rules_sc_set,
    const event_selection_config& config) {
    
    libsinsp::events::set<ppm_sc_code> selected_sc_set;

    // Log syscalls from rules
    if (!rules_sc_set.empty()) {
        auto rules_names = libsinsp::events::sc_set_to_event_names(rules_sc_set);
        DOCA_LOG_DBG("(%zu) syscalls in rules: %s",
                     rules_names.size(),
                     concat_set_in_order(rules_names).c_str());
    }

    // Parse custom syscalls configuration
    std::unordered_set<std::string> user_positive_names;
    std::unordered_set<std::string> user_negative_names;
    extract_custom_syscalls(config.custom_syscalls, user_positive_names, user_negative_names);

    auto user_positive_sc_set = libsinsp::events::event_names_to_sc_set(user_positive_names);
    auto user_negative_sc_set = libsinsp::events::event_names_to_sc_set(user_negative_names);

    // Determine base syscall set
    libsinsp::events::set<ppm_sc_code> base_sc_set;
    
    if (!user_positive_sc_set.empty()) {
        // User overrides base event set with custom positive syscalls
        base_sc_set = user_positive_sc_set;
        auto user_positive_sc_set_names = libsinsp::events::sc_set_to_event_names(user_positive_sc_set);
        DOCA_LOG_DBG("+(%zu) syscalls added (custom override): %s",
                     user_positive_sc_set_names.size(),
                     concat_set_in_order(user_positive_sc_set_names).c_str());
    } else {
        // Use default state set based on configuration
        base_sc_set = libsinsp::events::sinsp_state_sc_set();
    }

    // Compute initial selected set: union of rules + base
    if (config.repair_state && user_positive_sc_set.empty()) {
        // Use repair state approach: only activate syscalls that are
        // absolutely necessary based on the current rules configuration
        selected_sc_set = libsinsp::events::sinsp_repair_state_sc_set(rules_sc_set);
    } else {
        selected_sc_set = rules_sc_set.merge(base_sc_set);
    }

    // Remove negative custom syscalls
    if (!user_negative_sc_set.empty()) {
        selected_sc_set = selected_sc_set.diff(user_negative_sc_set);
        auto user_negative_sc_set_names = libsinsp::events::sc_set_to_event_names(user_negative_sc_set);
        DOCA_LOG_DBG("-(%zu) syscalls removed (custom override): %s",
                     user_negative_sc_set_names.size(),
                     concat_set_in_order(user_negative_sc_set_names).c_str());
    }

    // Log difference between selected and rules
    auto non_rules_sc_set = selected_sc_set.diff(rules_sc_set);
    if (!non_rules_sc_set.empty() && user_positive_sc_set.empty()) {
        auto non_rules_names = libsinsp::events::sc_set_to_event_names(non_rules_sc_set);
        DOCA_LOG_DBG("+(%zu) syscalls for state engine: %s",
                     non_rules_names.size(),
                     concat_set_in_order(non_rules_names).c_str());
    }

    // Handle high-volume I/O syscalls
    if (!config.include_all_syscalls) {
        auto ignored_set = ignored_sc_set();
        auto erased_sc_set = selected_sc_set.intersect(ignored_set);
        selected_sc_set = selected_sc_set.diff(ignored_set);
        if (!erased_sc_set.empty()) {
            auto erased_names = libsinsp::events::sc_set_to_event_names(erased_sc_set);
            DOCA_LOG_DBG("-(%zu) ignored high-volume syscalls: %s",
                         erased_names.size(),
                         concat_set_in_order(erased_names).c_str());
        }
    }

    // If repair state is enabled and custom syscalls were provided, repair them too
    if (config.repair_state && !config.custom_syscalls.empty()) {
        auto before_repair = selected_sc_set;
        selected_sc_set = libsinsp::events::sinsp_repair_state_sc_set(selected_sc_set);
        auto repaired = selected_sc_set.diff(before_repair);
        if (!repaired.empty()) {
            auto repaired_names = libsinsp::events::sc_set_to_event_names(repaired);
            DOCA_LOG_INFO("+(%zu) repaired syscalls: %s",
                          repaired_names.size(),
                          concat_set_in_order(repaired_names).c_str());
        }
    }

    // Safety enforcement: always include sched_process_exit for proper
    // state engine cleanup. Without this, memory would grow rapidly.
    selected_sc_set.insert(ppm_sc_code::PPM_SC_SCHED_PROCESS_EXIT);

    return selected_sc_set;
}

libsinsp::events::set<ppm_sc_code> compute_selected_sc_set_from_rules(
    const std::vector<const libsinsp::filter::ast::expr*>& rule_conditions,
    const event_selection_config& config) {
    
    libsinsp::events::set<ppm_sc_code> rules_sc_set;
    
    for (const auto* condition : rule_conditions) {
        if (condition != nullptr) {
            auto rule_sc_codes = extract_sc_codes_from_filter(condition);
            rules_sc_set = rules_sc_set.merge(rule_sc_codes);
        }
    }
    
    return compute_selected_sc_set(rules_sc_set, config);
}

void log_selected_events(
    const libsinsp::events::set<ppm_sc_code>& selected_sc_set,
    const libsinsp::events::set<ppm_sc_code>& rules_sc_set) {
    
    if (selected_sc_set.empty()) {
        DOCA_LOG_WARN("No syscalls selected - all events will be processed (this may impact performance)");
        return;
    }

    auto selected_names = libsinsp::events::sc_set_to_event_names(selected_sc_set);
    DOCA_LOG_INFO("(%zu) syscalls selected in total: %s",
                  selected_names.size(),
                  concat_set_in_order(selected_names).c_str());

    // Check for rules using syscalls not in selected set
    auto unsupported = rules_sc_set.diff(selected_sc_set);
    if (!unsupported.empty()) {
        auto unsupported_names = libsinsp::events::sc_set_to_event_names(unsupported);
        DOCA_LOG_WARN("Rules match syscalls not in selected set (may need -A flag): %s",
                      concat_set_in_order(unsupported_names).c_str());
    }
}

} // namespace event_selection
} // namespace falco_demo
