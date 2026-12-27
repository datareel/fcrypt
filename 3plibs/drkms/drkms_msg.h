// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Header File Name: drkms_msg.h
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

drkms message body codec: DRKQ requests and DRKR replies (docs/protocol.md,
Wire protocol). The body follows the gxBlockHeader of one gxStream block.

Decoding applies every parsing rule: the body is at most 64 KiB; every
length is checked against the bytes left before it is read; a wrong
magic or version, an unknown op or status, a duplicate tag, an unknown
critical tag (0x8000 and up), a field count that does not match, a
field value outside its tag's rule, or trailing bytes gives status 1
(ST_BAD_REQUEST). Unknown non-critical tags are skipped.
*/
// ----------------------------------------------------------- //
#ifndef __DRKMS_MSG_HPP__
#define __DRKMS_MSG_HPP__

#include "drkms_codec.h"
#include "drkms_proto.h"

namespace drkms {

struct Field {
  uint16_t tag = 0;
  Bytes value;
};

struct Message {
  bool reply = false;           // DRKR (true) or DRKQ (false)
  uint16_t op = 0;
  uint64_t req_id = 0;
  uint16_t status = ST_OK;      // replies only
  std::vector<Field> fields;    // known tags, in wire order
  uint16_t skipped = 0;         // unknown non-critical fields skipped by decode

  const Field *find(uint16_t tag) const;
  void add(uint16_t tag, const Bytes &v);
  void add(uint16_t tag, const uint8_t *p, size_t n);
  void add_text(uint16_t tag, const std::string &s);
  void add_u8(uint16_t tag, uint8_t v);
  void add_u16(uint16_t tag, uint16_t v);
  void add_u32(uint16_t tag, uint32_t v);
  void add_u64(uint16_t tag, uint64_t v);
};

bool op_known(uint16_t op);
const char *op_name(uint16_t op);          // 0 if unknown
bool tag_known(uint16_t tag);
inline bool tag_critical(uint16_t tag) { return tag >= TAG_CRITICAL; }
bool field_value_ok(uint16_t tag, const uint8_t *p, size_t n);  // known tags

// Returns ST_OK, or ST_BAD_REQUEST with m cleared. expect_reply picks
// DRKR or DRKQ.
uint16_t msg_decode(const uint8_t *p, size_t n, bool expect_reply, Message &m);

// Refuses (false) what decode would refuse: unknown op or tag, a bad
// value, a duplicate tag, an unknown status, a body over 64 KiB.
bool msg_encode(const Message &m, Bytes &out);

// Field readers; false if the size is wrong
bool field_u8(const Field &f, uint8_t &v);
bool field_u16(const Field &f, uint16_t &v);
bool field_u32(const Field &f, uint32_t &v);
bool field_u64(const Field &f, uint64_t &v);
std::string field_text(const Field &f);

} // namespace drkms

#endif // __DRKMS_MSG_HPP__
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
