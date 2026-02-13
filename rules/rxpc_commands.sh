#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

# Example rxpc compile commands (BlueField-2)
# Requires: rxpc in PATH (DOCA)

rxpc -V bf2 -s -f 'rules/container_image_repository_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/container_image_repository'
rxpc -V bf2 -s -f 'rules/evt_arg_domain_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/evt_arg_domain'
rxpc -V bf2 -s -f 'rules/evt_arg_flags_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/evt_arg_flags'
rxpc -V bf2 -s -f 'rules/evt_arg_oldpath_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/evt_arg_oldpath'
rxpc -V bf2 -s -f 'rules/evt_arg_request_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/evt_arg_request'
rxpc -V bf2 -s -f 'rules/evt_arg_target_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/evt_arg_target'
rxpc -V bf2 -s -f 'rules/evt_rawres_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/evt_rawres'
rxpc -V bf2 -s -f 'rules/evt_res_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/evt_res'
rxpc -V bf2 -s -f 'rules/evt_type_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/evt_type'
rxpc -V bf2 -s -f 'rules/fd_directory_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/fd_directory'
rxpc -V bf2 -s -f 'rules/fd_filename_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/fd_filename'
rxpc -V bf2 -s -f 'rules/fd_name_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/fd_name'
rxpc -V bf2 -s -f 'rules/fd_nameraw_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/fd_nameraw'
rxpc -V bf2 -s -f 'rules/fd_snet_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/fd_snet'
rxpc -V bf2 -s -f 'rules/fd_sport_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/fd_sport'
rxpc -V bf2 -s -f 'rules/fd_type_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/fd_type'
rxpc -V bf2 -s -f 'rules/proc_aname_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/proc_aname'
rxpc -V bf2 -s -f 'rules/proc_aname_1_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/proc_aname_1'
rxpc -V bf2 -s -f 'rules/proc_aname_2_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/proc_aname_2'
rxpc -V bf2 -s -f 'rules/proc_aname_3_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/proc_aname_3'
rxpc -V bf2 -s -f 'rules/proc_aname_5_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/proc_aname_5'
rxpc -V bf2 -s -f 'rules/proc_args_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/proc_args'
rxpc -V bf2 -s -f 'rules/proc_cmdline_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/proc_cmdline'
rxpc -V bf2 -s -f 'rules/proc_cwd_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/proc_cwd'
rxpc -V bf2 -s -f 'rules/proc_exe_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/proc_exe'
rxpc -V bf2 -s -f 'rules/proc_name_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/proc_name'
rxpc -V bf2 -s -f 'rules/proc_pcmdline_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/proc_pcmdline'
rxpc -V bf2 -s -f 'rules/proc_pexe_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/proc_pexe'
rxpc -V bf2 -s -f 'rules/proc_pname_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/proc_pname'
rxpc -V bf2 -s -f 'rules/thread_cap_effective_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/thread_cap_effective'
rxpc -V bf2 -s -f 'rules/user_name_rules.txt' -p 0.01 -o 'regex_rules/autogen/by_field/user_name'
