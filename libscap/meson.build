libscap_conf = configuration_data()
libscap_conf.set('HAS_ENGINE_SAVEFILE', true)
libscap_conf.set('HAS_ENGINE_TEST_INPUT', false)
libscap_conf.set('HAS_ENGINE_NODRIVER', false)
libscap_conf.set('HAS_ENGINE_SOURCE_PLUGIN', false)
libscap_conf.set('HAS_ENGINE_BPF', false)
libscap_conf.set('HAS_ENGINE_KMOD', false)
libscap_conf.set('HAS_ENGINE_MODERN_BPF', false)
libscap_conf.set('HAS_ENGINE_GVISOR', false)

scap_config_header = configure_file(
  input: 'scap_config.h.in',
  output: 'scap_config.h',
  configuration: libscap_conf,
  format: 'cmake'
)

strl_conf = configuration_data()
if cc.has_function('strlcpy', prefix: '#include <string.h>')
  strl_conf.set('HAVE_STRLCPY', 1)
endif
if cc.has_function('strlcat', prefix: '#include <string.h>')
  strl_conf.set('HAVE_STRLCAT', 1)
endif

scap_strl_header = configure_file(
  input: 'scap_strl_config.h.in',
  output: 'scap_strl_config.h',
  configuration: strl_conf,
  format: 'cmake'
)

libscap_core_sources = files(
  'scap.c',
  'scap_api_version.c',
  'scap_savefile.c',
  'scap_platform_api.c',
  'scap_platform.c',
  'scap_fds.c',
  'scap_iflist.c',
  'scap_proc_util.c',
  'scap_procs.c',
  'scap_userlist.c',
  'scap_event.c',
  'ppm_sc_names.c',
  'scap_print_event.c',
  'scap_engine_util.c',
  'strerror.c'
)

libscap_linux_sources = files(
  'linux/scap_linux_platform.c',
  'linux/scap_linux_hostinfo_platform.c',
  'linux/scap_machine_info.c',
  'linux/scap_fds.c',
  'linux/scap_iflist.c',
  'linux/scap_userlist.c',
  'linux/scap_procs.c',
  'linux/scap_cgroup.c',
  'linux/scap_ppm_sc.c'
)

savefile_c_sources = files(
  'engine/savefile/scap_reader_buffered.c',
  'engine/savefile/scap_reader_gzfile.c',
  'engine/savefile/scap_savefile.c'
)

savefile_cpp_sources = files(
  'engine/savefile/converter/converter.cpp',
  'engine/savefile/converter/table.cpp'
)

noop_sources = files('engine/noop/noop.c')

driver_sources = files(
  '../driver/dynamic_params_table.c',
  '../driver/event_table.c',
  '../driver/flags_table.c',
  '../driver/syscall_table64.c',
  '../driver/syscall_ia32_64_map.c',
  '../driver/fillers_table.c'
)

libscap_include_dirs = [
  include_directories('..'),
  include_directories('.'),
  include_directories('linux'),
  include_directories('engine/savefile')
]

libscap_c_args = [
  '-DPLATFORM_NAME="@0@"'.format(host_machine.system()),
  '-DSCAP_HOST_ROOT_ENV_VAR_NAME="HOST_ROOT"',
  '-DSCAP_HOSTNAME_ENV_VAR="SCAP_HOSTNAME"',
  '-D_GNU_SOURCE'
]

libscap_all_sources = libscap_core_sources + libscap_linux_sources + savefile_c_sources + savefile_cpp_sources + noop_sources + driver_sources

libscap_lib = static_library(
  'scap',
  libscap_all_sources,
  include_directories: libscap_include_dirs + [driver_inc],
  dependencies: [zlib_dep],
  c_args: libscap_c_args,
  install: false
)

libscap_dep = declare_dependency(
  link_with: libscap_lib,
  include_directories: libscap_include_dirs + [driver_inc],
  dependencies: zlib_dep
)
