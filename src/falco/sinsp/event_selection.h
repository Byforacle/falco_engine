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

#pragma once

#include <libsinsp/events/sinsp_events.h>
#include <libsinsp/filter/ppm_codes.h>

#include <string>
#include <unordered_set>
#include <vector>

namespace falco_demo {
namespace event_selection {

/**
 * @brief Configuration options for event selection.
 * 
 * This structure controls how events are selected for processing,
 * allowing fine-grained control over which syscalls and events
 * are monitored.
 */
struct event_selection_config {
    /**
     * @brief When true, include high-volume I/O syscalls.
     * 
     * High-volume syscalls like read, write, etc. can significantly
     * impact performance. Set to true only if rules specifically
     * require these events.
     */
    bool include_all_syscalls = false;

    /**
     * @brief When true, use minimal state repair instead of full state set.
     * 
     * This uses sinsp_repair_state_sc_set instead of sinsp_state_sc_set,
     * only activating syscalls that are absolutely necessary based on
     * the current rules configuration. Default is false to match Falco
     * behavior (uses full sinsp_state_sc_set).
     */
    bool repair_state = false;

    /**
     * @brief Custom syscalls to add (positive) or remove (negative with '!' prefix).
     * 
     * Example: {"execve", "connect", "!read"} adds execve and connect,
     * but removes read from the selected set.
     */
    std::unordered_set<std::string> custom_syscalls;
};

/**
 * @brief Returns the set of high-volume I/O syscalls that are typically
 * ignored for performance reasons.
 * 
 * This set contains syscalls like read, write, send, recv, etc. that
 * can generate a very high number of events and significantly impact
 * performance if monitored.
 * 
 * @return Set of ppm_sc_code representing ignored high-volume syscalls.
 */
libsinsp::events::set<ppm_sc_code> ignored_sc_set();

/**
 * @brief Extracts ppm_sc_code set from a compiled filter AST.
 * 
 * Analyzes the filter condition AST to determine which syscalls
 * are relevant for the filter to match events.
 * 
 * @param condition The filter AST expression.
 * @return Set of ppm_sc_code that the filter can match.
 */
libsinsp::events::set<ppm_sc_code> extract_sc_codes_from_filter(
    const libsinsp::filter::ast::expr* condition);

/**
 * @brief Computes the selected event set based on rules and configuration.
 * 
 * This function implements Falco's event selection strategy:
 * 1. Start with syscalls required by rules (from filter AST)
 * 2. Add syscalls required for libsinsp state maintenance
 * 3. Optionally remove high-volume I/O syscalls
 * 4. Apply custom user overrides
 * 5. Always ensure sched_process_exit is included for proper cleanup
 * 
 * @param rules_sc_set The set of syscalls required by the rules.
 * @param config Configuration options for event selection.
 * @return The final selected set of syscalls to monitor.
 */
libsinsp::events::set<ppm_sc_code> compute_selected_sc_set(
    const libsinsp::events::set<ppm_sc_code>& rules_sc_set,
    const event_selection_config& config);

/**
 * @brief Convenience function to compute selected events from multiple rule conditions.
 * 
 * @param rule_conditions Vector of filter AST expressions from compiled rules.
 * @param config Configuration options for event selection.
 * @return The final selected set of syscalls to monitor.
 */
libsinsp::events::set<ppm_sc_code> compute_selected_sc_set_from_rules(
    const std::vector<const libsinsp::filter::ast::expr*>& rule_conditions,
    const event_selection_config& config);

/**
 * @brief Logs information about the selected event set for debugging.
 * 
 * @param selected_sc_set The computed selected syscall set.
 * @param rules_sc_set The original rules-based syscall set.
 */
void log_selected_events(
    const libsinsp::events::set<ppm_sc_code>& selected_sc_set,
    const libsinsp::events::set<ppm_sc_code>& rules_sc_set);

/**
 * @brief Checks if a given event type should be processed.
 * 
 * Fast check to determine if an event should be processed based on
 * the selected event set. This can be used for early filtering
 * before full event processing.
 * 
 * @param event_type The ppm_event_code to check.
 * @param selected_event_set The set of selected event codes.
 * @return true if the event should be processed, false to skip.
 */
inline bool should_process_event(
    ppm_event_code event_type,
    const libsinsp::events::set<ppm_event_code>& selected_event_set) {
    // Empty set means all events should be processed
    if (selected_event_set.empty()) {
        return true;
    }
    return selected_event_set.contains(event_type);
}

} // namespace event_selection
} // namespace falco_demo
