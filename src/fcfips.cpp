// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Source Code File Name: fcfips.cpp
// Compiler Used: MSVC, GCC
// Produced By: DataReel Software Development Team
// File Creation Date: 10/25/2026
// Date Last Modified: 12/18/2026
// Copyright (c) 2001-2026 DataReel Software Development
// ----------------------------------------------------------- //
// ------------- Program Description and Details ------------- //
// ----------------------------------------------------------- //
/*
This library is free software; you can redistribute it and/or
modify it under the terms of the GNU Lesser General Public
License as published by the Free Software Foundation; either
version 2.1 of the License, or (at your option) any later version.

This library is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
Lesser General Public License for more details.

You should have received a copy of the GNU Lesser General Public
License along with this library; if not, write to the Free Software
Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307
USA

FIPS mode and OpenSSL library context setup.
*/
// ----------------------------------------------------------- //
#if defined (__WIN32__)
// Include windows.h first, without the wincrypt.h names that clash
// with OpenSSL
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

#include "fcfips.h"
#include "aesdb.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#include <openssl/provider.h>
#include <openssl/self_test.h>
#include <openssl/err.h>

static OSSL_LIB_CTX *fc_libctx = 0;
static OSSL_PROVIDER *fc_main_provider = 0;
static OSSL_PROVIDER *fc_base_provider = 0;
static OSSL_PROVIDER *fc_null_default_provider = 0;
static int fc_null_fips_was_on = 0;
static int fc_null_fips_was_off = 0;
static OSSL_PROVIDER *fc_tls_fips_provider = 0;
static OSSL_PROVIDER *fc_tls_base_provider = 0;
#endif

static int fc_fips_mode = 0;
static int fc_system_fips = -1; // Set by FC_crypto_init()

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
static void fc_add_openssl_errors(gxString &err)
// Append the OpenSSL error queue, which says why a provider or the
// configuration file failed to load
{
  unsigned long e;
  const char *data = 0;
  int flags = 0;
  int count = 0;
  while((e = ERR_get_error_all(0, 0, 0, &data, &flags)) != 0) {
    if(++count > 8) continue;
    char buf[256];
    ERR_error_string_n(e, buf, sizeof(buf));
    err << "\n  " << buf;
    if(data && *data && (flags & ERR_TXT_STRING)) err << " (" << data << ")";
  }
}
#endif

int FC_system_fips_requested()
{
  // 12/18/2026: FIPS mode is opt-in on every system: only --fips,
  // FCRYPT_FIPS=1 or the caller's own setting (EPDB_FIPS=1 in EPDB) turn
  // it on. A host in FIPS mode (Linux /proc/sys/crypto/fips_enabled, an
  // OpenSSL configuration with fips=yes, the Windows "System cryptography:
  // Use FIPS compliant algorithms" policy) no longer does, so the programs
  // work out of the box there even when no FIPS provider is set up.
  // FC_host_fips_on() still reads the host, for FC_crypto_status().
  // The RHEL 8 system OpenSSL 1.1.1k build is the exception: that
  // library runs in FIPS mode by itself on a host in FIPS mode.
  if(fc_system_fips != -1) return fc_system_fips;

  const char *env = getenv("FCRYPT_FIPS");
  if(env && strcmp(env, "1") == 0) return 1;
  return 0;
}

static int fc_host_fips = -1; // Set by FC_crypto_init()

static int fc_read_host_fips()
{
#if defined (__LINUX__)
  FILE *fp = fopen("/proc/sys/crypto/fips_enabled", "r");
  if(fp) {
    int c = fgetc(fp);
    fclose(fp);
    if(c == '1') return 1;
  }
#endif

#if defined (__WIN32__)
  // The "System cryptography: Use FIPS compliant algorithms" policy
  DWORD enabled = 0;
  DWORD size = sizeof(enabled);
  if(RegGetValueA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\Lsa\\FipsAlgorithmPolicy",
		  "Enabled", RRF_RT_REG_DWORD, 0, &enabled, &size) == ERROR_SUCCESS && enabled != 0) {
    return 1;
  }
#endif

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
  // The OpenSSL configuration file sets fips=yes for every program
  if(EVP_default_properties_is_fips_enabled(0)) return 1;
#endif
  return 0;
}

int FC_host_fips_on()
{
  // FC_crypto_init() may change fips=yes in the default library context,
  // so answer with what the host asked for before that
  if(fc_host_fips != -1) return fc_host_fips;
  return fc_read_host_fips();
}

#if defined (__WIN32__) && OPENSSL_VERSION_NUMBER >= 0x30000000L
// 12/18/2026: The folder of the running program, with no trailing
// backslash, in the code page given (CP_UTF8 or CP_ACP). Returns 0 if it
// cannot be found or written in that code page.
static int fc_exe_dir(UINT codepage, gxString &dir)
{
  wchar_t wpath[MAX_PATH * 4];
  DWORD n = GetModuleFileNameW(0, wpath, (DWORD)(sizeof(wpath) / sizeof(wpath[0])));
  if(n == 0 || n >= (DWORD)(sizeof(wpath) / sizeof(wpath[0]))) return 0;
  wpath[n] = L'\0';
  wchar_t *slash = wcsrchr(wpath, L'\\');
  if(!slash) return 0;
  *slash = L'\0';
  BOOL lossy = FALSE;
  int len = WideCharToMultiByte(codepage, 0, wpath, -1, 0, 0, 0, (codepage == CP_UTF8) ? 0 : &lossy);
  if(len <= 0 || lossy) return 0;
  char *buf = new char[len];
  lossy = FALSE;
  int ok = WideCharToMultiByte(codepage, 0, wpath, -1, buf, len, 0, (codepage == CP_UTF8) ? 0 : &lossy);
  if(ok > 0 && !lossy) dir << clear << buf;
  delete[] buf;
  return (ok > 0 && !lossy) ? 1 : 0;
}

static int fc_file_exists_utf8(const char *path)
{
  int wlen = MultiByteToWideChar(CP_UTF8, 0, path, -1, 0, 0);
  if(wlen <= 0) return 0;
  wchar_t *wbuf = new wchar_t[wlen];
  int exists = 0;
  if(MultiByteToWideChar(CP_UTF8, 0, path, -1, wbuf, wlen) > 0) {
    DWORD attr = GetFileAttributesW(wbuf);
    exists = (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY));
  }
  delete[] wbuf;
  return exists;
}
#endif

int FC_crypto_init(int fips_request, gxString &err)
{
  FC_crypto_cleanup();
  fc_system_fips = FC_system_fips_requested();
  fc_host_fips = fc_read_host_fips();

  // 11/18/2026: The shared library must be OpenSSL 3.5 LTS or later too,
  // not only the headers the program was built with (except the RHEL 8
  // FIPS build on the system OpenSSL 1.1.1k).
#if !defined (FC_RHEL8_SYSTEM_OPENSSL)
  if(OpenSSL_version_num() < (unsigned long)FC_MIN_OPENSSL_VERSION) {
    err << clear << "This release needs OpenSSL 3.5 or later, but the OpenSSL library is "
	<< OpenSSL_version(OPENSSL_VERSION) << ". Install the fcrypt build for this system "
	<< "(install_fcrypt.sh in the Linux package picks it).";
    return 0;
  }
#endif

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
  int want_fips = 0;
  if(fips_request == FC_FIPS_ON) want_fips = 1;
  else if(fips_request == FC_FIPS_AUTO) want_fips = fc_system_fips;

  fc_libctx = OSSL_LIB_CTX_new();
  if(!fc_libctx) {
    err << clear << "Cannot create an OpenSSL library context";
    return 0;
  }

  if(want_fips) {
    // The fips provider reads its integrity data from fipsmodule.cnf, so
    // load the OpenSSL configuration file into this context first. The
    // configuration may activate other providers as well.
    ERR_clear_error();
#if defined (__WIN32__)
    // 12/18/2026: The Windows setup installs fips.dll, fipsmodule.cnf and
    // openssl.cnf next to the programs. Look for fips.dll there unless
    // OPENSSL_MODULES says where it is, and use that openssl.cnf unless
    // OPENSSL_CONF names one. The search path is set before the
    // configuration is loaded, since the configuration loads the FIPS
    // provider. The module folder is in the ANSI code page (OpenSSL
    // loads the DLL with LoadLibraryA) and the configuration file in
    // UTF-8 (OpenSSL opens files by their UTF-8 name).
    gxString win_exe_dir;
    fc_exe_dir(CP_UTF8, win_exe_dir);
    if(!getenv("OPENSSL_MODULES")) {
      gxString mod_dir;
      if(fc_exe_dir(CP_ACP, mod_dir)) OSSL_PROVIDER_set_default_search_path(fc_libctx, mod_dir.c_str());
    }
    gxString win_conf;
    if(!getenv("OPENSSL_CONF") && !win_exe_dir.is_null()) {
      win_conf << clear << win_exe_dir << "\\openssl.cnf";
      if(!fc_file_exists_utf8(win_conf.c_str())) win_conf.Clear();
    }
    if(!win_conf.is_null()) OSSL_LIB_CTX_load_config(fc_libctx, win_conf.c_str());
    else OSSL_LIB_CTX_load_config(fc_libctx, 0);
#else
    OSSL_LIB_CTX_load_config(fc_libctx, 0);
#endif
    fc_main_provider = OSSL_PROVIDER_load(fc_libctx, "fips");
    if(!fc_main_provider) {
      // 12/18/2026: FIPS mode is opt-in, so the way out is to run
      // without the setting that asked for it
      err << clear << "FIPS mode: the OpenSSL FIPS provider could not be loaded. "
	  << "Install the FIPS provider and run openssl fipsinstall, or run without "
	  << "--fips, EPDB_FIPS=1 and FCRYPT_FIPS=1";
      const char *conf = getenv("OPENSSL_CONF");
      const char *mods = getenv("OPENSSL_MODULES");
      err << "\n  OPENSSL_CONF=" << (conf ? conf : "(not set)")
	  << "\n  OPENSSL_MODULES=" << (mods ? mods : "(not set)");
#if defined (__WIN32__)
      // 12/18/2026: Where the Windows build looked, and how to set it up
      if(!win_exe_dir.is_null()) {
	if(!mods) err << "\n  fips.dll searched for in " << win_exe_dir;
	if(!conf) {
	  if(!win_conf.is_null()) err << "\n  configuration file: " << win_conf;
	  else err << "\n  no openssl.cnf in " << win_exe_dir;
	}
      }
      if(!win_exe_dir.is_null()) {
	err << "\n  To set up the FIPS provider again, in an administrator command prompt run:"
	    << "\n    \"" << win_exe_dir << "\\openssl.exe\" fipsinstall -out \"" << win_exe_dir
	    << "\\fipsmodule.cnf\" -module \"" << win_exe_dir << "\\fips.dll\"";
      }
      err << "\n  or reinstall with the setup. See FIPS MODE ON WINDOWS in README_windows_openssl.txt.";
#endif
      fc_add_openssl_errors(err);
      FC_crypto_cleanup();
      return 0;
    }
    ERR_clear_error();
    if(!OSSL_PROVIDER_self_test(fc_main_provider)) {
      err << clear << "FIPS mode: the OpenSSL FIPS provider failed its self-test";
      fc_add_openssl_errors(err);
      FC_crypto_cleanup();
      return 0;
    }
    fc_base_provider = OSSL_PROVIDER_load(fc_libctx, "base");
    if(!fc_base_provider) {
      err << clear << "FIPS mode: the OpenSSL base provider could not be loaded";
      FC_crypto_cleanup();
      return 0;
    }
    if(!EVP_default_properties_enable_fips(fc_libctx, 1)) {
      err << clear << "FIPS mode: cannot set the fips=yes default property";
      FC_crypto_cleanup();
      return 0;
    }
    // A provider the configuration activated, such as default, stays
    // loaded but is never used: fips=yes only matches FIPS algorithms.

    // A few OpenSSL calls always use the default library context, such
    // as reading a traditional PEM key with a passphrase. Set fips=yes
    // there too, so they cannot use algorithms FIPS does not allow.
    if(!EVP_default_properties_is_fips_enabled(0)) {
      if(!EVP_default_properties_enable_fips(0, 1)) {
	err << clear << "FIPS mode: cannot set the fips=yes default property";
	FC_crypto_cleanup();
	return 0;
      }
      fc_null_fips_was_off = 1;
    }
    fc_fips_mode = 1;
  }
  else {
    // A new context ignores the system configuration, so a host that
    // turns on FIPS for every program can still run --no-fips.
    fc_main_provider = OSSL_PROVIDER_load(fc_libctx, "default");
    if(!fc_main_provider) {
      err << clear << "The OpenSSL default provider could not be loaded";
      FC_crypto_cleanup();
      return 0;
    }
    EVP_default_properties_enable_fips(fc_libctx, 0);

    // A few OpenSSL calls always use the default library context, such
    // as reading a traditional PEM key with a passphrase. Turn off
    // fips=yes there too, so --no-fips covers the whole program.
    if(EVP_default_properties_is_fips_enabled(0)) {
      fc_null_default_provider = OSSL_PROVIDER_load(0, "default");
      if(fc_null_default_provider && EVP_default_properties_enable_fips(0, 0)) {
	fc_null_fips_was_on = 1;
      }
    }
    fc_fips_mode = 0;
  }
  AES_set_libctx(fc_libctx);
  return 1;
#else
  // 11/18/2026: The RHEL 8 FIPS build links Red Hat's FIPS-validated
  // system OpenSSL 1.1.1k, which runs in FIPS mode by itself on a host in
  // FIPS mode (fips-mode-setup --enable). FC_fips_mode() follows it, so old
  // format files are refused there like in the OpenSSL 3 FIPS mode.
  int sys_fips = FIPS_mode() ? 1 : 0;
  if(fips_request == FC_FIPS_ON && !sys_fips) {
    err << clear << "--fips: this host is not in FIPS mode. The RHEL 8 FIPS build of fcrypt uses the FIPS mode "
	<< "of the system OpenSSL (" << OPENSSL_VERSION_TEXT << "), turned on with fips-mode-setup --enable";
    return 0;
  }
  // 11/19/2026: FCRYPT_FIPS=1 asks for FIPS mode like --fips, so it is
  // refused on a host not in FIPS mode too (--no-fips overrides it), as the
  // OpenSSL 3 builds refuse it when the FIPS provider cannot load.
  if(fips_request != FC_FIPS_OFF && fc_system_fips && !sys_fips) {
    err << clear << "FCRYPT_FIPS=1: this host is not in FIPS mode. The RHEL 8 FIPS build of fcrypt uses the FIPS mode "
	<< "of the system OpenSSL (" << OPENSSL_VERSION_TEXT << "), turned on with fips-mode-setup --enable. "
	<< "Use --no-fips to run without FIPS mode";
    return 0;
  }
  fc_fips_mode = (fips_request != FC_FIPS_OFF) && sys_fips;
  return 1;
#endif
}

void FC_crypto_cleanup()
{
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
  AES_set_libctx(0);
  if(fc_null_fips_was_on) EVP_default_properties_enable_fips(0, 1);
  if(fc_null_fips_was_off) EVP_default_properties_enable_fips(0, 0);
  fc_null_fips_was_on = fc_null_fips_was_off = 0;
  if(fc_tls_base_provider) OSSL_PROVIDER_unload(fc_tls_base_provider);
  if(fc_tls_fips_provider) OSSL_PROVIDER_unload(fc_tls_fips_provider);
  fc_tls_base_provider = fc_tls_fips_provider = 0;
  if(fc_null_default_provider) OSSL_PROVIDER_unload(fc_null_default_provider);
  fc_null_default_provider = 0;
  if(fc_base_provider) OSSL_PROVIDER_unload(fc_base_provider);
  if(fc_main_provider) OSSL_PROVIDER_unload(fc_main_provider);
  fc_base_provider = fc_main_provider = 0;
  if(fc_libctx) OSSL_LIB_CTX_free(fc_libctx);
  fc_libctx = 0;
#endif
  fc_fips_mode = 0;
  fc_system_fips = -1;
  fc_host_fips = -1;
}

int FC_fips_mode()
{
  return fc_fips_mode;
}

int FC_fips_tls_init(gxString &err)
{
  err.Clear();
  if(!fc_fips_mode) return 1;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
  if(fc_tls_fips_provider) return 1;
  ERR_clear_error();
#if defined (__WIN32__)
  if(!getenv("OPENSSL_MODULES")) {
    gxString mod_dir;
    if(fc_exe_dir(CP_ACP, mod_dir)) OSSL_PROVIDER_set_default_search_path(0, mod_dir.c_str());
  }
  // The fips provider needs fipsmodule.cnf, which the setup's
  // openssl.cnf next to the programs includes (as in FC_crypto_init())
  gxString win_exe_dir, win_conf;
  fc_exe_dir(CP_UTF8, win_exe_dir);
  if(!getenv("OPENSSL_CONF") && !win_exe_dir.is_null()) {
    win_conf << clear << win_exe_dir << "\\openssl.cnf";
    if(fc_file_exists_utf8(win_conf.c_str())) OSSL_LIB_CTX_load_config(0, win_conf.c_str());
  }
#endif
  fc_tls_fips_provider = OSSL_PROVIDER_load(0, "fips");
  if(!fc_tls_fips_provider) {
    err << clear << "FIPS mode: the OpenSSL FIPS provider could not be loaded for TLS";
    fc_add_openssl_errors(err);
    return 0;
  }
  fc_tls_base_provider = OSSL_PROVIDER_load(0, "base");
  if(!fc_tls_base_provider) {
    err << clear << "FIPS mode: the OpenSSL base provider could not be loaded for TLS";
    OSSL_PROVIDER_unload(fc_tls_fips_provider);
    fc_tls_fips_provider = 0;
    return 0;
  }
  if(!EVP_default_properties_is_fips_enabled(0) && !EVP_default_properties_enable_fips(0, 1)) {
    err << clear << "FIPS mode: cannot set the fips=yes default property for TLS";
    return 0;
  }
#endif
  return 1;
}

gxString FC_crypto_status()
{
  gxString s;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
  if(fc_main_provider) {
    const char *name = 0, *version = 0;
    OSSL_PARAM params[3];
    params[0] = OSSL_PARAM_construct_utf8_ptr(OSSL_PROV_PARAM_NAME, (char **)&name, 0);
    params[1] = OSSL_PARAM_construct_utf8_ptr(OSSL_PROV_PARAM_VERSION, (char **)&version, 0);
    params[2] = OSSL_PARAM_construct_end();
    OSSL_PROVIDER_get_params(fc_main_provider, params);
    s << (fc_fips_mode ? "FIPS mode on" : "FIPS mode off") << ", provider: "
      << (name ? name : OSSL_PROVIDER_get0_name(fc_main_provider));
    if(version) s << " " << version;
  }
  else {
    s << "FIPS mode off, crypto not initialized";
  }
  // 12/18/2026: FIPS mode is opt-in, so say when the host is in FIPS
  // mode and the program is not
  if(!fc_fips_mode && FC_host_fips_on()) {
#if defined (__WIN32__)
    s << "\nThe Windows FIPS policy is on";
#else
    s << "\nThe host (or the OpenSSL configuration) is in FIPS mode";
#endif
    s << "; FIPS mode is off unless --fips or EPDB_FIPS=1/FCRYPT_FIPS=1";
  }
#else
  s << (fc_fips_mode ? "FIPS mode on" : "FIPS mode off") << ", Red Hat system OpenSSL FIPS module ("
    << OPENSSL_VERSION_TEXT << ")" << (FIPS_mode() ? "" : ", the host is not in FIPS mode");
#endif
  // 11/18/2026: Which OpenSSL this build uses
#if defined (FC_RHEL8_SYSTEM_OPENSSL)
  s << "\nOpenSSL build: RHEL 8 system OpenSSL 1.1.1 (the build for FIPS mode hosts, no ML-KEM hybrid users)";
#elif defined (FC_OPENSSL_STATIC)
  s << "\nOpenSSL build: OpenSSL " << OPENSSL_VERSION_STR << " LTS built in (the build for hosts not in FIPS mode)";
#elif defined (__WIN32__)
  s << "\nOpenSSL build: OpenSSL " << OPENSSL_VERSION_STR << " LTS built in";
#else
  s << "\nOpenSSL build: the system " << OPENSSL_VERSION_TEXT;
#endif
  return s;
}
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
