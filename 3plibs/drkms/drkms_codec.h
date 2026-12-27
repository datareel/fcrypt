// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Header File Name: drkms_codec.h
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

This file is taken from drkms (the DataReel key server, released under
the GNU General Public License version 3 or later). DataReel Software
Development, the copyright holder of drkms, licenses this copy to
fcrypt under the GNU Lesser General Public License above.
See README.txt in this folder.

drkms codec for clients: big-endian encoders, the bounds-checked
reader, the text rules and the DRKW wrapped secret blob layout, from
drkms_crypto.h and drkms_blob.h with no crypto. A client only moves
blobs between a file and a drkms node, so it needs no key wrap, KBKDF
or locked memory (and no OpenSSL 3.5, so the RHEL 8 system OpenSSL
1.1.1 build and Windows builds use the same code).
*/
// ----------------------------------------------------------- //
#ifndef __DRKMS_CODEC_HPP__
#define __DRKMS_CODEC_HPP__

#include "drkms_proto.h"

#include <string>
#include <vector>

namespace drkms {

typedef std::vector<uint8_t> Bytes;

// Big-endian field encoders used by every context and format
void put_u8(Bytes &b, uint8_t v);
void put_u16(Bytes &b, uint16_t v);
void put_u32(Bytes &b, uint32_t v);
void put_u64(Bytes &b, uint64_t v);
bool put_text16(Bytes &b, const std::string &s);  // u16 length, then bytes
void put_raw(Bytes &b, const uint8_t *p, size_t n);

// Text rules
bool valid_utf8(const uint8_t *p, size_t n);   // strict UTF-8, no NUL
bool valid_name(const uint8_t *p, size_t n);   // 1 to 128 of a-z 0-9 / _ . -
bool valid_context(const uint8_t *p, size_t n); // UTF-8, no NUL, at most 512
inline bool valid_name(const std::string &s) { return valid_name((const uint8_t *)s.data(), s.size()); }
inline bool valid_context(const std::string &s) { return valid_context((const uint8_t *)s.data(), s.size()); }

// Bounds-checked big-endian reader
class Reader {
public:
  Reader(const uint8_t *data, size_t n) : p(data), left(n) { }
  bool u8(uint8_t &v);
  bool u16(uint16_t &v);
  bool u32(uint32_t &v);
  bool u64(uint64_t &v);
  bool raw(uint8_t *out, size_t n);
  bool bytes(size_t n, Bytes &out);
  bool text16(size_t max, std::string &out);   // u16 length, then bytes
  bool skip(size_t n);
  size_t remaining() const { return left; }
  const uint8_t *pos() const { return p; }

private:
  const uint8_t *p;
  size_t left;
};

// ----------------------------------------------------------- //
// DRKW wrapped secret blob
// ----------------------------------------------------------- //
const size_t BLOB_FIXED = 4 + 2 + 2 + ID_LEN + ID_LEN + 2 + 4 + 2 + 4;
const size_t MAX_WRAPPED_SECRET = MAX_SECRET + 8;  // KWP of 16 KiB
const size_t MAX_BLOB = BLOB_FIXED + MAX_KEK_NAME + MAX_CONTEXT + MAX_WRAPPED_SECRET;

struct Blob {
  Blob() : flags(0), kek_version(0) {
    for(size_t i = 0; i < ID_LEN; i++) cluster_id[i] = salt[i] = 0;
  }
  uint16_t flags;
  uint8_t cluster_id[ID_LEN];
  uint8_t salt[ID_LEN];
  std::string kek_name;
  uint32_t kek_version;
  std::string context;
  Bytes wrapped;
};

bool blob_header(const Blob &b, Bytes &hdr);    // every byte before the wrapped secret
bool blob_encode(const Blob &b, Bytes &out);
bool blob_decode(const uint8_t *p, size_t n, Blob &b);

} // namespace drkms

#endif // __DRKMS_CODEC_HPP__
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
