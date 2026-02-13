libsinsp_sources = files(
  'dns_manager.cpp',
  'dumper.cpp',
  'event.cpp',
  'eventformatter.cpp',
  'fdinfo.cpp',
  'fdtable.cpp',
  'filter.cpp',
  'filter/ast.cpp',
  'filter/escaping.cpp',
  'filter/parser.cpp',
  'filter/ppm_codes.cpp',
  'filter_check_list.cpp',
  'filter_compare.cpp',
  'gvisor_config.cpp',
  'ifinfo.cpp',
  'logger.cpp',
  'metrics_collector.cpp',
  'parsers.cpp',
  '../libscap/plugin/plugin_loader.c',
  'plugin.cpp',
  'plugin_filtercheck.cpp',
  'plugin_table_api.cpp',
  'prefix_search.cpp',
  'sinsp.cpp',
  'sinsp_cycledumper.cpp',
  'sinsp_filter_transformers/sinsp_filter_transformer.cpp',
  'sinsp_filter_transformers/sinsp_filter_transformer_base64.cpp',
  'sinsp_filter_transformers/sinsp_filter_transformer_basename.cpp',
  'sinsp_filter_transformers/sinsp_filter_transformer_len.cpp',
  'sinsp_filter_transformers/sinsp_filter_transformer_storage.cpp',
  'sinsp_filter_transformers/sinsp_filter_transformer_tolower.cpp',
  'sinsp_filter_transformers/sinsp_filter_transformer_toupper.cpp',
  'sinsp_filtercheck.cpp',
  'sinsp_filtercheck_event.cpp',
  'sinsp_filtercheck_evtin.cpp',
  'sinsp_filtercheck_fd.cpp',
  'sinsp_filtercheck_fdlist.cpp',
  'sinsp_filtercheck_fspath.cpp',
  'sinsp_filtercheck_gen_event.cpp',
  'sinsp_filtercheck_group.cpp',
  'sinsp_filtercheck_mesos.cpp',
  'sinsp_filtercheck_rawstring.cpp',
  'sinsp_filtercheck_reference.cpp',
  'sinsp_filtercheck_syslog.cpp',
  'sinsp_filtercheck_thread.cpp',
  'sinsp_filtercheck_tracer.cpp',
  'sinsp_filtercheck_user.cpp',
  'sinsp_filtercheck_utils.cpp',
  'sinsp_suppress.cpp',
  'sinsp_syslog.cpp',
  'state/table.cpp',
  'thread_manager.cpp',
  'threadinfo.cpp',
  'token_bucket.cpp',
  'tuples.cpp',
  'user.cpp',
  'utils.cpp',
  'value_parser.cpp',
  'events/sinsp_events.cpp',
  'events/sinsp_events_ppm_sc.cpp'
)

if host_machine.system() == 'linux'
  libsinsp_sources += files(
    'linux/resource_utilization.cpp',
    'procfs_utils.cpp'
  )
endif

libsinsp_include_dirs = [
  include_directories('..'),
  include_directories('.'),
  include_directories('../third_party')
]

libsinsp_cpp_args = [
  '-DSINSP_AGENT_CGROUP_MEM_PATH_ENV_VAR="AGENT_CGROUP_MEM_PATH"'
]

libsinsp_lib = static_library(
  'sinsp',
  libsinsp_sources,
  include_directories: libsinsp_include_dirs + [driver_inc],
  dependencies: [libscap_dep, jsoncpp_dep, re2_dep, tbb_dep],
  cpp_args: libsinsp_cpp_args,
  install: false
)

libsinsp_dep = declare_dependency(
  link_with: libsinsp_lib,
  include_directories: libsinsp_include_dirs + [driver_inc],
  dependencies: [libscap_dep, jsoncpp_dep, re2_dep, tbb_dep],
  compile_args: libsinsp_cpp_args
)
