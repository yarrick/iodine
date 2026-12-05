project('wintun', version: '0.14.1', license: 'Wintun')

arch_map = {
  'x86_64': 'amd64',
  'aarch64': 'arm64',
  'x86': 'x86',
  'arm': 'arm',
}
wintun_arch = arch_map[host_machine.cpu_family()]
wintun_dll = files('bin' / wintun_arch / 'wintun.dll')
wintun_license = files('LICENSE.txt')

wintun_dep = declare_dependency(
  include_directories: include_directories('include', is_system: true),
  version: meson.project_version(),
)
meson.override_dependency('wintun', wintun_dep)
