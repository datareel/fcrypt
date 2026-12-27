// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Header File Name: fcfips.h
// Compiler Used: MSVC, GCC
// Produced By: DataReel Software Development Team
// File Creation Date: 10/25/2026
// Date Last Modified: 12/18/2026
// Copyright (c) 2001-2026 DataReel Software Development
// ----------------------------------------------------------- //
// ---------- Include File Description and Details  ---------- //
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

In FIPS mode every crypto operation runs in a library context that has
only the OpenSSL "fips" and "base" providers loaded, with fips=yes as
the default property. If the FIPS provider cannot be loaded or fails
its self-test, FC_crypto_init() fails and nothing is encrypted or
decrypted.

Outside FIPS mode a library context with the "default" provider is
used, so --no-fips also works on a host whose OpenSSL configuration
turns on FIPS for every program.

FIPS mode is opt-in (12/18/2026): it is on only when --fips is given
or FCRYPT_FIPS=1 is set (EPDB also EPDB_FIPS=1). A host in FIPS mode
(Linux /proc/sys/crypto/fips_enabled is 1, an OpenSSL configuration
with fips=yes, the Windows FIPS algorithm policy) does not turn it on;
FC_host_fips_on() reads the host for FC_crypto_status(). --no-fips
overrides FCRYPT_FIPS=1 for one run. The RHEL 8 system OpenSSL 1.1.1k
build is the exception: that library follows the host by itself.

In FIPS mode the Windows build loads fips.dll and openssl.cnf from the
program's folder unless OPENSSL_MODULES or OPENSSL_CONF say otherwise.

FIPS mode needs OpenSSL 3.0 or later. Builds with an older OpenSSL
refuse --fips, and run outside FIPS mode on a host in FIPS mode.
*/
// ----------------------------------------------------------- //
#ifndef __FC_FIPS_HPP__
#define __FC_FIPS_HPP__

#include "gxdlcode.h"
#include "gxstring.h"

enum {
  FC_FIPS_AUTO = 0, // FIPS mode only if FCRYPT_FIPS=1 (opt-in, 12/18/2026)
  FC_FIPS_ON,       // --fips
  FC_FIPS_OFF       // --no-fips
};

// Set up the library context. Returns 1 on success or 0 with err set.
int FC_crypto_init(int fips_request, gxString &err);

// Free the library context and providers
void FC_crypto_cleanup();

// True when FC_crypto_init() turned FIPS mode on
int FC_fips_mode();

// 12/27/2026: FIPS mode for TLS (the drkms client, fckms.cpp). OpenSSL
// TLS uses the default library context, where FC_crypto_init() sets
// fips=yes but loads no provider. This loads the fips and base
// providers there once. Returns 1 if successful, or if not in FIPS mode
// or on the RHEL 8 system OpenSSL 1.1.1 build.
int FC_fips_tls_init(gxString &err);

// True if the environment asks for FIPS mode (FCRYPT_FIPS=1). Since
// 12/18/2026 the host's FIPS mode does not count, see FC_host_fips_on().
int FC_system_fips_requested();

// True if the host is in FIPS mode: Linux /proc/sys/crypto/fips_enabled,
// an OpenSSL configuration with fips=yes, or the Windows "System
// cryptography: Use FIPS compliant algorithms" policy. It does not turn
// on FIPS mode; FC_crypto_status() reports it (12/18/2026).
int FC_host_fips_on();

// One line describing the providers in use, for --version and -v
gxString FC_crypto_status();

#endif // __FC_FIPS_HPP__
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
