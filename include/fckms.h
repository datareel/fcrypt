// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Header File Name: fckms.h
// Compiler Used: MSVC, GCC
// Produced By: DataReel Software Development Team
// File Creation Date: 12/27/2026
// Date Last Modified: 12/27/2026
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

12/27/2026: drkms (DataReel key server) client for KMS key slots.

A KMS slot (FC_SLOT_KMS, type 7) holds a drkms wrapped blob ("DRKW") of
the file key. The slot's user name is "kms:<kek>". The blob is made by
the drkms Wrap op and opened by the Unwrap op over mutual TLS 1.3. The
key server never sees the file, only the 32-byte file key, and its
policy decides which client certificates can wrap or unwrap for which
KEK and context. The context bound into every blob is

  fcrypt/2026102 file=<file ID, 32 hex digits> slot=kms:<kek>

and is checked against the file before any server call, so a blob
copied from another file or slot is refused without asking a node.

The client reads the same client.conf as drkms-get (default
/etc/drkms/client.conf, %ProgramData%\drkms\client.conf on Windows):

  nodes    host:port,host:port   (failover order; required)
  ca       the drkms CA file      (default /etc/drkms/ca.crt)
  cert     this computer's client certificate (required)
  key      its key (required, no group or other access)
  timeout  seconds per node, 1 to 300 (default 10)
  pin      host:port SHA256-FINGERPRINT   (optional, repeatable)
  fips     on or off (default off; on needs fcrypt in FIPS mode)

Failover follows drkms-get: the next node is tried after a refused or
timed-out connection, a TLS or pin failure, or status 4 (sealed), 10
(internal) or 11 (busy). Status 1, 2, 3, 5, 6, 7 and 8 stop: a policy
refusal or a rate limit is not sidestepped by asking another node.

The wire format comes from drkms (3plibs/drkms, see README.txt there).
*/
// ----------------------------------------------------------- //
#ifndef __FC_KMS_HPP__
#define __FC_KMS_HPP__

#include <string>
#include <vector>
#include <map>

// Return codes of the FC_kms_* calls
const int FC_KMS_OK = 0;
const int FC_KMS_USAGE = 1;    // Bad config, bad KEK name, bad blob, status 1
const int FC_KMS_REFUSED = 2;  // A node answered and refused (status 2, 3, 5-9)
const int FC_KMS_NO_NODE = 4;  // No node could answer

const unsigned FC_KMS_KEY_LEN = 32;
const unsigned FC_KMS_MAX_BLOB = 1024; // fits one fcrypt key slot
const char FC_KMS_SLOT_PREFIX[] = "kms:";

struct FCKmsConfig {
  FCKmsConfig() : timeout(10), fips(0) { }
  std::string file;
  std::vector<std::string> nodes;
  std::string ca, cert, key;
  int timeout;
  std::map<std::string, std::string> pins; // host:port -> 64 upper hex digits
  int fips;
};

struct FCKmsBlobInfo {
  FCKmsBlobInfo() : kek_version(0) { }
  std::string kek;
  unsigned kek_version;
  std::string context;
  std::string cluster_id; // 32 hex digits
};

// The default client.conf path
std::string FC_kms_default_config();

// Reads and checks client.conf (FNAME 0 or empty: the default) and
// that the client key has no group or other access. Returns FC_KMS_OK
// or FC_KMS_USAGE with ERR set.
int FC_kms_load_config(const char *fname, FCKmsConfig &c, std::string &err);
// 12/27/2026: The local checks made before any server call (client.conf
// fips on needs FIPS mode, the FIPS TLS setup). Returns FC_KMS_OK or
// FC_KMS_USAGE with err set. A caller that opens a file or database
// calls it before trying the KMS slots, so a settings error exits 1 and
// is not reported as a refusal (exit 2).
int FC_kms_check_mode(const FCKmsConfig &c, std::string &err);

// A drkms KEK name: 1 to 128 of a-z 0-9 / _ . -
int FC_kms_valid_kek(const char *kek);

// "kms:<kek>" slot user name, and the KEK from one (0 if not a KMS name)
std::string FC_kms_slot_name(const char *kek);
int FC_kms_kek_from_slot_name(const char *name, std::string &kek);

// fcrypt/2026102 file=<hex> slot=kms:<kek>
std::string FC_kms_context(const unsigned char file_id[16], const char *kek);

// Parses a slot's blob with no server call
int FC_kms_blob_info(const unsigned char *blob, unsigned len, FCKmsBlobInfo &info);

// Wraps the 32-byte file KEY under KEK with CONTEXT. BLOB gets the DRKW
// blob. NOTES gets one line per node that was skipped.
int FC_kms_wrap(const FCKmsConfig &c, const char *kek, const std::string &context,
		const unsigned char key[FC_KMS_KEY_LEN], std::vector<unsigned char> &blob,
		std::string &err, std::string &notes);

// Unwraps BLOB after checking that its context is EXPECTED_CONTEXT.
// KEY gets the 32-byte file key.
int FC_kms_unwrap(const FCKmsConfig &c, const unsigned char *blob, unsigned len,
		  const std::string &expected_context, unsigned char key[FC_KMS_KEY_LEN],
		  std::string &err, std::string &notes);

#endif // __FC_KMS_HPP__
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
