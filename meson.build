project('falco_dpu_pipeline', 'C', 'CPP',
  version: run_command(find_program('cat'), '/opt/mellanox/doca/applications/VERSION', check: false).stdout().strip(),
  license: 'Proprietary',
  default_options: ['buildtype=debug', 'c_std=c11'],
  meson_version: '>=0.61.2'
)

add_project_arguments('-DDOCA_ALLOW_EXPERIMENTAL_API', language: ['c','cpp'])

cc = meson.get_compiler('c')
cpp = meson.get_compiler('cpp')

# 查找 DOCA 统一依赖（包含 doca_regex, doca_ctx 等子库）
doca_dep = dependency('doca', required: true)

driver_inc = include_directories('driver')

third_party_dir = 'third_party'

zlib_rel = join_paths(third_party_dir, 'zlib-prefix', 'src', 'zlib')
zlib_lib = cc.find_library('z', dirs: [join_paths(meson.current_source_dir(), zlib_rel)], required: true)
zlib_dep = declare_dependency(
  include_directories: include_directories(zlib_rel),
  dependencies: zlib_lib
)

jsoncpp_rel = join_paths(third_party_dir, 'jsoncpp-prefix', 'src')
jsoncpp_lib_dir = join_paths(jsoncpp_rel, 'lib')
jsoncpp_lib = cpp.find_library('jsoncpp', dirs: [join_paths(meson.current_source_dir(), jsoncpp_lib_dir)], required: true)
jsoncpp_dep = declare_dependency(
  include_directories: include_directories(join_paths(jsoncpp_rel, 'include')),
  dependencies: jsoncpp_lib
)

re2_rel = join_paths(third_party_dir, 're2-prefix', 'src', 're2')
re2_lib = cpp.find_library('re2', dirs: [join_paths(meson.current_source_dir(), re2_rel, 'lib')], required: true)
re2_dep = declare_dependency(
  include_directories: include_directories(re2_rel),
  dependencies: re2_lib
)

yamlcpp_rel = join_paths(third_party_dir, 'yaml-cpp')
yamlcpp_lib = cpp.find_library('yaml-cpp', dirs: [join_paths(meson.current_source_dir(), yamlcpp_rel, 'lib')], required: true)
yamlcpp_dep = declare_dependency(
  include_directories: include_directories(join_paths(yamlcpp_rel, 'include')),
  dependencies: yamlcpp_lib
)

threads_dep = dependency('threads')

tbb_rel = join_paths(third_party_dir, 'tbb-prefix', 'src', 'tbb')
tbb_lib = cpp.find_library('tbb', dirs: [join_paths(meson.current_source_dir(), tbb_rel, 'lib_release')], required: true)
tbb_dep = declare_dependency(
  include_directories: include_directories(join_paths(tbb_rel, 'include')),
  dependencies: tbb_lib
)

subdir('libscap')
subdir('libsinsp')

# 源文件列表
demo_srcs = [
  'src/app/main.c',
  'src/platform/doca/doca_common.c',
  'src/platform/file_utils.c',
  'src/accel/doca_regex/dpu_regex_engine.c',
  'src/pipeline/text_log_pipeline.c',
  'src/falco/mini/mini_rule_eval.c',
  'src/falco/mini/yaml_extract.c',
  'src/platform/falco_log.c',
  'src/falco/sinsp/sinsp_rule_runtime.cpp',
  'src/falco/sinsp/event_selection.cpp',
  'src/pipeline/scap_analysis.cpp',
  'src/falco/sinsp/sinsp_dpu_regex_runtime.cpp',
  'falco_port/falco_common.cpp',
  'falco_port/falco_load_result.cpp',
  'falco_port/filter_macro_resolver.cpp',
  'falco_port/filter_warning_resolver.cpp',
  'falco_port/rule_loader.cpp',
  'falco_port/rule_loader_collector.cpp',
  'falco_port/rule_loader_compiler.cpp',
  'falco_port/rule_loader_reader.cpp',
]

# 头文件路径
inc_dirs = include_directories('.', 'src', 'falco_port', 'third_party/nlohmann')

extra_c_args = ['-Wall','-Wextra','-Wno-missing-braces']
dpu_regex_debug_level = get_option('DPU_REGEX_DEBUG')
extra_c_args += ['-DDPU_REGEX_DEBUG=@0@'.format(dpu_regex_debug_level)]

executable('falco_dpu_pipeline', demo_srcs,
  include_directories: inc_dirs,
  dependencies: [doca_dep, libscap_dep, libsinsp_dep, re2_dep, yamlcpp_dep],
  install: false,
  c_args: extra_c_args,
  cpp_args: ['-std=c++17']
)

stress_srcs = [
  'tests/dpu_regex_stress.c',
  'src/platform/doca/doca_common.c',
  'src/platform/file_utils.c',
  'src/accel/doca_regex/dpu_regex_engine.c',
]

executable('dpu_regex_stress', stress_srcs,
  include_directories: inc_dirs,
  dependencies: [doca_dep],
  install: false,
  c_args: extra_c_args
)

cpu_stress_srcs = [
  'tests/cpu_regex_stress.cpp',
]

executable('cpu_regex_stress', cpu_stress_srcs,
  include_directories: inc_dirs,
  dependencies: [re2_dep, threads_dep],
  install: false,
  cpp_args: ['-std=c++17']
)