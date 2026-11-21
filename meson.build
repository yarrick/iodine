project('iodine', 'c',
  default_options: [
    'buildtype=release',
    'c_std=c99',
    'warning_level=3',
  ],
  license: 'ISC',
  meson_version: '>=0.64.0',
  version : '0.9.1',
)
fs = import('fs')
cc = meson.get_compiler('c')

# config.h contents
cdata = configuration_data()
cdata.set_quoted('IODINE_VERSION', meson.project_version())

includes = include_directories('src', 'wintun/include')
target_dir = get_option('sbindir')
docdir = get_option('docdir')
if docdir == ''
        docdir = get_option('datadir') / 'doc' / 'iodine'
endif

zlib = dependency('zlib')
commondeps = [zlib]
serverdeps = []
package_deps = []

cdata.set10('@0@'.format(host_machine.system().to_upper()), true)
if host_machine.system() == 'linux'
  add_project_arguments('-D_GNU_SOURCE', language: 'c')
  selinux = dependency('libselinux', required: get_option('selinux'))
  cdata.set10('HAVE_SETCON', selinux.found())
  commondeps += selinux
  systemd = dependency('libsystemd', required: get_option('systemd'))
  if not systemd.found()
    systemd = dependency('libsystemd-daemon', required: get_option('systemd'))
  endif
  cdata.set10('HAVE_SYSTEMD', systemd.found())
  serverdeps += systemd
  libcapng = dependency('libcap-ng', required: get_option('libcapng'))
  cdata.set10('HAVE_LIBCAPNG', libcapng.found())
  commondeps += libcapng
endif
if host_machine.system() == 'android'
  cdata.set10('LINUX', true)
endif
if host_machine.system() == 'gnu'
  add_project_arguments('-D_GNU_SOURCE', language: 'c')
endif
if host_machine.system() == 'darwin'
  add_project_arguments('-D__APPLE_USE_RFC_3542', language: 'c')
  add_project_arguments('-DBIND_8_COMPAT', language: 'c')
endif
if host_machine.system() == 'windows'
  add_project_arguments(
    '-DWINVER=0x0601',
    '-D_WIN32_WINNT=0x0601',
    language: 'c'
  )
  commondeps += cc.find_library('ws2_32', required: true)
  commondeps += cc.find_library('iphlpapi', required: true)
  target_dir = get_option('bindir')
  package_deps += fs.copyfile(
    'wintun/bin' / host_machine.cpu_family() / 'wintun.dll',
    install:true,
    install_dir: target_dir,
  )

  zdir = zlib.get_variable(pkgconfig: 'exec_prefix', default_value: '')
  if zdir != ''
    zlib_dll = zdir / 'bin' / 'libz-1.dll'
    if not fs.exists(zlib_dll)
      zlib_dll = zdir / 'bin' / 'zlib1.dll'
    endif
    if fs.exists(zlib_dll)
      package_deps += fs.copyfile(
        zlib_dll,
        install:true,
        install_dir: target_dir,
      )
    endif
  endif
endif

unixy = not ['android', 'windows'].contains(host_machine.system())
cdata.set10('CAN_DETACH', unixy)

optional_functions = [
  'CheckTokenMembership',
  'arc4random_buf',
  'chroot',
  'daemon',
  'geteuid',
  'getpwnam',
  'getrandom',
  'inet_aton',
  'setgroups',
  'strlcpy',
  'syslog',
  'warnx',
]
foreach func : optional_functions
  cdata.set10('HAVE_@0@'.format(func).to_upper(), cc.has_function(func))
endforeach

cdata.set10('HAVE_FD_CLOEXEC', cc.has_header_symbol('fcntl.h', 'FD_CLOEXEC'))
if not cc.has_header_symbol(
    host_machine.system() == 'windows' ? 'ws2tcpip.h' : 'netdb.h',
    'AI_ADDRCONFIG', args: '-D_GNU_SOURCE')
  cdata.set('AI_ADDRCONFIG', 0)
endif
cdata.set10('HAVE_NORETURN_ATTR', cc.has_function_attribute('noreturn'))

cdata.set10('HAVE_PROGNAME', cc.links('''
  #include <stdio.h>
  extern char *__progname;
  int main() {
    printf("Started as %s\n", __progname);
    return 0;
  }
'''))

# For md5
cdata.set10('ARCH_IS_BIG_ENDIAN', host_machine.endian() == 'big')

common_sources = files(
  'src/base32.c',
  'src/base64.c',
  'src/base128.c',
  'src/common.c',
  'src/compat.c',
  'src/dns.c',
  'src/encoding.c',
  'src/login.c',
  'src/md5.c',
  'src/process.c',
  'src/read.c',
  'src/run_as.c',
  'src/util.c',
)

if host_machine.system() == 'windows'
  common_sources += files('src/tun_windows.c')
else
  common_sources += files('src/tun_unix.c')
  cdata.set_quoted('LINUX_TUN_DEV_PATH',
    host_machine.system() == 'android' ? '/dev/tun' : '/dev/net/tun')
endif

libcommon = static_library(
  'common',
  common_sources,
  include_directories: includes,
  dependencies: commondeps,
)

configure_file(output: 'config.h',
  configuration: cdata)

client = files(
  'src/client.c',
  'src/iodine.c',
)

client_usage = []
server_usage = []
foreach d : commondeps
  if d.type_name() != 'library' and d.found()
    client_usage += '@0@(@1@)'.format(d.name(), d.version())
    server_usage += '@0@(@1@)'.format(d.name(), d.version())
  endif
endforeach
foreach d : serverdeps
  if d.type_name() != 'library' and d.found()
    server_usage += '@0@(@1@)'.format(d.name(), d.version())
  endif
endforeach

iodine = executable('iodine',
  sources: client,
  c_args: '-DUSED_LIBS="@0@"'.format(', '.join(client_usage)),
  link_with: libcommon,
  include_directories: includes,
  install: true,
  install_dir: target_dir,
)

libserver = static_library(
  'server',
  files('src/fw_query.c', 'src/user.c'),
  include_directories: includes,
)

iodined = executable('iodined',
  sources: files('src/iodined.c'),
  c_args: '-DUSED_LIBS="@0@"'.format(', '.join(server_usage)),
  link_with: [libcommon, libserver],
  dependencies: serverdeps,
  include_directories: includes,
  install: true,
  install_dir: target_dir,
)
package_deps += [iodine, iodined]

if unixy
  man_conf = configuration_data()
  man_desc = fs.read('man/desc_and_common_options.roff')
  man_conf.set('DESC_AND_COMMON_OPTIONS', man_desc)
  man_example = fs.read('man/examples_and_security.roff')
  man_conf.set('EXAMPLES_SECURITY', man_example)
  foreach page : ['iodine', 'iodined']
    configure_file(
      input: 'man/@0@.8.in'.format(page),
      output: '@0@.8'.format(page),
      configuration: man_conf,
      install: true,
      install_dir: get_option('mandir') / 'man8',
    )
  endforeach
endif

install_data('README.md', install_dir: docdir)
if host_machine.system() == 'windows'
  install_data('README-win32.txt', install_dir: docdir)
endif
if host_machine.system() == 'android'
  install_data('README-android.txt', install_dir: docdir)
endif

libcheck = dependency('check', required: false)

if libcheck.found()
  suites = [
    'base32', 'base64', 'base64u', 'base128', 'common', 'dns', 'encoding',
    'fw_query', 'login', 'process', 'read', 'user'
  ]

  # Silence warning from check.h
  # ('warning: token pasting of ',' and __VA_ARGS__ is a GNU extension')
  testargs = []
  if cc.get_id() == 'clang'
    testargs += '-Wno-gnu-zero-variadic-macro-arguments'
  endif

  foreach suite : suites
    test(suite, executable(
      'test_@0@'.format(suite),
      files(
        'tests/@0@.c'.format(suite),
      ),
      link_with: [libcommon, libserver],
      include_directories: includes,
      dependencies: [libcheck],
      c_args: testargs + '-DSUITE_NAME="@0@"'.format(suite),
    ))
  endforeach
endif

doc_suffix = unixy ? '' : '.txt'
install_data('CHANGELOG', 'LICENSE',
  rename: ['CHANGELOG' + doc_suffix, 'LICENSE' + doc_suffix],
  install_dir: docdir,
  install_tag: 'doc',
)
install_data('README.md',
  install_dir: docdir,
  install_tag: 'doc',
)
os_readme = 'README-@0@.txt'.format(host_machine.system())
if fs.exists(os_readme)
  install_data(os_readme,
    install_dir: docdir,
    install_tag: 'doc',
  )
endif

py3 = import('python').find_installation()
run_target('package',
  command: [
    py3,
    files('misc/package.py'),
    meson.project_version(),
    host_machine.system(),
    host_machine.cpu_family(),
  ],
  depends: package_deps,
)

