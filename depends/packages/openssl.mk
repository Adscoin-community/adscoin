package=openssl
$(package)_version=3.5.10
$(package)_download_path=https://github.com/openssl/openssl/releases/download/openssl-$($(package)_version)/
$(package)_file_name=openssl-$($(package)_version).tar.gz
$(package)_sha256_hash=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03

define $(package)_set_vars
  $(package)_config_opts = no-shared no-tests no-apps no-docs no-module no-dso no-asm
  $(package)_target_linux = linux-generic32
  $(package)_target_x86_64_linux = linux-x86_64
  $(package)_target_aarch64_linux = linux-aarch64
  $(package)_target_riscv64_linux = linux-generic64
  $(package)_target_powerpc64le_linux = linux-generic64
  $(package)_target_mingw32 = mingw
  $(package)_target_x86_64_mingw32 = mingw64
  $(package)_target_x86_64_darwin = darwin64-x86_64-cc
  $(package)_target_aarch64_darwin = darwin64-arm64-cc
  $(package)_target_freebsd = BSD-generic32
  $(package)_target_netbsd = BSD-generic32
  $(package)_target_openbsd = BSD-generic32
  $(package)_target_x86_64_freebsd = BSD-generic64
  $(package)_target_x86_64_netbsd = BSD-generic64
  $(package)_target_x86_64_openbsd = BSD-generic64
  $(package)_target_aarch64_freebsd = BSD-generic64
  $(package)_target = $(or $($(package)_target_$(host_arch)_$(host_os)),$($(package)_target_$(host_os)))
  $(package)_cflags += -fdebug-prefix-map=$($(package)_extract_dir)=/usr -fmacro-prefix-map=$($(package)_extract_dir)=/usr
endef

define $(package)_config_cmds
  test -n "$($(package)_target)" && \
  env CC="$($(package)_cc)" AR="$($(package)_ar)" RANLIB="$($(package)_ranlib)" \
    CFLAGS="$($(package)_cflags)" CPPFLAGS="$($(package)_cppflags)" LDFLAGS="$($(package)_ldflags)" \
    perl ./Configure $($(package)_target) $($(package)_config_opts) \
      --prefix=$(host_prefix) --openssldir=/etc/ssl --libdir=lib
endef

define $(package)_build_cmds
  $(MAKE) build_libs
endef

define $(package)_stage_cmds
  $(MAKE) DESTDIR=$($(package)_staging_dir) install_dev
endef

define $(package)_postprocess_cmds
  rm -rf bin share lib/pkgconfig lib/cmake
endef
