// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Source Code File Name: drkms_codec.cpp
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

drkms codec for clients, see drkms_codec.h. The functions are those of
drkms's src/drkms_blob.cpp and src/drkms_crypto.cpp, unchanged.
*/
// ----------------------------------------------------------- //
#include "drkms_codec.h"

#include <string.h>

namespace drkms {

// ----------------------------------------------------------- //
// Encoders (drkms_crypto.cpp)
// ----------------------------------------------------------- //
void put_u8(Bytes &b, uint8_t v) { b.push_back(v); }
void put_u16(Bytes &b, uint16_t v) { b.push_back((uint8_t)(v >> 8)); b.push_back((uint8_t)v); }
void put_u32(Bytes &b, uint32_t v)
{
  for(int s = 24; s >= 0; s -= 8) b.push_back((uint8_t)(v >> s));
}
void put_u64(Bytes &b, uint64_t v)
{
  for(int s = 56; s >= 0; s -= 8) b.push_back((uint8_t)(v >> s));
}
void put_raw(Bytes &b, const uint8_t *p, size_t n)
{
  if(n) b.insert(b.end(), p, p + n);
}
bool put_text16(Bytes &b, const std::string &s)
{
  if(s.size() > 0xffff) return false;
  put_u16(b, (uint16_t)s.size());
  put_raw(b, (const uint8_t *)s.data(), s.size());
  return true;
}

// ----------------------------------------------------------- //
// Text rules
// ----------------------------------------------------------- //
bool valid_utf8(const uint8_t *p, size_t n)
{
  size_t i = 0;
  while(i < n) {
    uint8_t c = p[i];
    if(c == 0) return false;
    if(c < 0x80) { i++; continue; }
    size_t need;
    uint32_t cp;
    if(c >= 0xc2 && c <= 0xdf) { need = 1; cp = c & 0x1f; }
    else if(c >= 0xe0 && c <= 0xef) { need = 2; cp = c & 0x0f; }
    else if(c >= 0xf0 && c <= 0xf4) { need = 3; cp = c & 0x07; }
    else return false;
    if(n - i - 1 < need) return false;
    for(size_t j = 1; j <= need; j++) {
      uint8_t d = p[i + j];
      if((d & 0xc0) != 0x80) return false;
      cp = (cp << 6) | (d & 0x3f);
    }
    if(need == 2 && (cp < 0x800 || (cp >= 0xd800 && cp <= 0xdfff))) return false;
    if(need == 3 && (cp < 0x10000 || cp > 0x10ffff)) return false;
    i += need + 1;
  }
  return true;
}

bool valid_name(const uint8_t *p, size_t n)
{
  if(n == 0 || n > MAX_KEK_NAME) return false;
  for(size_t i = 0; i < n; i++) {
    uint8_t c = p[i];
    if(!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '/' || c == '_' || c == '.' || c == '-'))
      return false;
  }
  return true;
}

bool valid_context(const uint8_t *p, size_t n)
{
  return n <= MAX_CONTEXT && valid_utf8(p, n);
}

// ----------------------------------------------------------- //
// Reader
// ----------------------------------------------------------- //
bool Reader::raw(uint8_t *out, size_t n)
{
  if(n > left) return false;
  if(n) memcpy(out, p, n);
  p += n; left -= n;
  return true;
}
bool Reader::skip(size_t n)
{
  if(n > left) return false;
  p += n; left -= n;
  return true;
}
bool Reader::u8(uint8_t &v) { return raw(&v, 1); }
bool Reader::u16(uint16_t &v)
{
  uint8_t b[2];
  if(!raw(b, 2)) return false;
  v = (uint16_t)((b[0] << 8) | b[1]);
  return true;
}
bool Reader::u32(uint32_t &v)
{
  uint8_t b[4];
  if(!raw(b, 4)) return false;
  v = ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | b[3];
  return true;
}
bool Reader::u64(uint64_t &v)
{
  uint8_t b[8];
  if(!raw(b, 8)) return false;
  v = 0;
  for(int i = 0; i < 8; i++) v = (v << 8) | b[i];
  return true;
}
bool Reader::bytes(size_t n, Bytes &out)
{
  if(n > left) return false;
  out.assign(p, p + n);
  p += n; left -= n;
  return true;
}
bool Reader::text16(size_t max, std::string &out)
{
  uint16_t n;
  if(!u16(n) || n > max || n > left) return false;
  out.assign((const char *)p, n);
  p += n; left -= n;
  return true;
}

// ----------------------------------------------------------- //
// DRKW blob
// ----------------------------------------------------------- //
static bool blob_fields_ok(const Blob &b)
{
  return b.flags == 0 && valid_name(b.kek_name) && valid_context(b.context);
}

static bool wrapped_len_ok(size_t n, size_t max)
{
  return n >= 16 && n <= max && (n % 8) == 0;
}

bool blob_header(const Blob &b, Bytes &hdr)
{
  hdr.clear();
  if(!blob_fields_ok(b)) return false;
  put_raw(hdr, (const uint8_t *)"DRKW", 4);
  put_u16(hdr, BLOB_VERSION);
  put_u16(hdr, b.flags);
  put_raw(hdr, b.cluster_id, ID_LEN);
  put_raw(hdr, b.salt, ID_LEN);
  put_text16(hdr, b.kek_name);
  put_u32(hdr, b.kek_version);
  put_text16(hdr, b.context);
  return true;
}

bool blob_encode(const Blob &b, Bytes &out)
{
  out.clear();
  if(!wrapped_len_ok(b.wrapped.size(), MAX_WRAPPED_SECRET)) return false;
  if(!blob_header(b, out)) return false;
  put_u32(out, (uint32_t)b.wrapped.size());
  put_raw(out, b.wrapped.data(), b.wrapped.size());
  return true;
}

bool blob_decode(const uint8_t *p, size_t n, Blob &b)
{
  b = Blob();
  if(n > MAX_BLOB) return false;
  Reader r(p, n);
  uint8_t magic[4];
  uint16_t ver;
  uint32_t wl;
  if(!r.raw(magic, 4) || memcmp(magic, "DRKW", 4) != 0) return false;
  if(!r.u16(ver) || ver != BLOB_VERSION) return false;
  if(!r.u16(b.flags) || b.flags != 0) return false;
  if(!r.raw(b.cluster_id, ID_LEN) || !r.raw(b.salt, ID_LEN)) return false;
  if(!r.text16(MAX_KEK_NAME, b.kek_name) || !valid_name(b.kek_name)) return false;
  if(!r.u32(b.kek_version)) return false;
  if(!r.text16(MAX_CONTEXT, b.context) || !valid_context(b.context)) return false;
  if(!r.u32(wl) || !wrapped_len_ok(wl, MAX_WRAPPED_SECRET) || wl != r.remaining()) return false;
  if(!r.bytes(wl, b.wrapped)) return false;
  return r.remaining() == 0;
}

} // namespace drkms
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
