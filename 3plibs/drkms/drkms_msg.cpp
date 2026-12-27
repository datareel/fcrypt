// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Source Code File Name: drkms_msg.cpp
// Compiler Used: MSVC, GCC
// Produced By: DataReel Software Development Team
// File Creation Date: 12/27/2026
// Date Last Modified: 12/27/2026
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

This file is taken from drkms (the DataReel key server, released under
the GNU General Public License version 3 or later). DataReel Software
Development, the copyright holder of drkms, licenses this copy to
fcrypt under the GNU Lesser General Public License above.
See README.txt in this folder.

drkms message body codec. See drkms_msg.h.
*/
// ----------------------------------------------------------- //
#include "drkms_msg.h"

#include <string.h>
#include <set>

namespace drkms {

const char *op_name(uint16_t op)
{
  switch(op) {
    case OP_HEALTH: return "Health";
    case OP_STATUS: return "Status";
    case OP_SEAL: return "Seal";
    case OP_KEK_LIST: return "KekList";
    case OP_CLIENT_LIST: return "ClientList";
    case OP_POLICY_LIST: return "PolicyList";
    case OP_OPERATOR_LIST: return "OperatorList";
    case OP_PEER_LIST: return "PeerList";
    case OP_UNWRAP: return "Unwrap";
    case OP_WRAP: return "Wrap";
    case OP_REWRAP: return "Rewrap";
    case OP_UNSEAL_BEGIN: return "UnsealBegin";
    case OP_UNSEAL_SHARE: return "UnsealShare";
    case OP_PEER_UNSEAL: return "PeerUnseal";
    case OP_KEK_CREATE: return "KekCreate";
    case OP_KEK_DESTROY: return "KekDestroy";
    case OP_KEK_ROTATE: return "KekRotate";
    case OP_KEK_DISABLE: return "KekDisable";
    case OP_CLIENT_ADD: return "ClientAdd";
    case OP_CLIENT_REVOKE: return "ClientRevoke";
    case OP_POLICY_SET: return "PolicySet";
    case OP_OPERATOR_ADD: return "OperatorAdd";
    case OP_UNSEAL_MODE_SET: return "UnsealModeSet";
    case OP_OPERATOR_REMOVE: return "OperatorRemove";
    case OP_PEER_ADD: return "PeerAdd";
    case OP_RESHARE: return "Reshare";
    case OP_PROPOSE: return "Propose";
    case OP_APPROVE: return "Approve";
    case OP_LIST_PENDING: return "ListPending";
    case OP_AUDIT_VERIFY: return "AuditVerify";
    case OP_AUDIT_TAIL: return "AuditTail";
  }
  return 0;
}

bool op_known(uint16_t op)
{
  return op_name(op) != 0;
}

static bool text_ok(const uint8_t *p, size_t n, size_t lo, size_t hi)
{
  return n >= lo && n <= hi && valid_utf8(p, n);
}

static bool unseal_mode_ok(const uint8_t *p, size_t n)
{
  std::string s((const char *)p, n);
  return s == "shares" || s == "peer" || s == "peer,shares";
}

// Returns -1 for an unknown tag, else 0 or 1 for the value check
static int check_value(uint16_t tag, const uint8_t *p, size_t n)
{
  switch(tag) {
    case TAG_MESSAGE: return text_ok(p, n, 0, 1024);
    case TAG_NODE_NAME:
    case TAG_KEK_NAME:
    case TAG_POLICY_NAME:
    case TAG_OPERATOR_NAME: return valid_name(p, n);
    case TAG_NODE_STATE: return n == 1 && p[0] <= 1;
    case TAG_SHARES_LEFT: return n == 1;
    case TAG_AUDIT_SEQ: return n == 8;
    case TAG_AUDIT_LINE: return text_ok(p, n, 1, 8192);
    case TAG_COUNT: return n == 4;
    case TAG_SERVER_VERSION: return text_ok(p, n, 1, 64);
    case TAG_LIST: return text_ok(p, n, 0, 60 * 1024);
    case TAG_KEK_VERSION: return n == 4;
    case TAG_CONTEXT: return valid_context(p, n);
    case TAG_SECRET: return n >= 1 && n <= MAX_SECRET;
    case TAG_BLOB: { Blob b; return blob_decode(p, n, b); }
    case TAG_CHANGE_ID: return n == ID_LEN;
    case TAG_FINGERPRINT: return n == 32;
    case TAG_CERT: return n >= 1 && n <= 16 * 1024;
    case TAG_POLICY_BODY: return n >= 1 && n <= 8 * 1024;
    case TAG_UNSEAL_PUBKEY: return n >= 1 && n <= 256;
    case TAG_UNSEAL_PAYLOAD: return n >= 1 && n <= 1024;
    case TAG_UNSEAL_MODE: return unseal_mode_ok(p, n);
    case TAG_OP_BODY: return n >= 1 && n <= 60 * 1024;
    case TAG_KEK_STATE: return n == 1 && p[0] <= 3;
    case TAG_CLUSTER_ID: return n == ID_LEN;
    case TAG_ADDRESS: return text_ok(p, n, 1, 255);
    case TAG_OP: return n == 2 && op_known((uint16_t)((p[0] << 8) | p[1]));
    case TAG_RESHARE: return n >= 2 + 32 + 2 * 32 && p[0] >= 2 && p[0] <= p[1] && n == 2 + 32 + (size_t)p[1] * 32;
  }
  return -1;
}

bool tag_known(uint16_t tag)
{
  static const uint8_t z = 0;
  return check_value(tag, &z, 0) != -1;
}

bool field_value_ok(uint16_t tag, const uint8_t *p, size_t n)
{
  return check_value(tag, p, n) == 1;
}

// ----------------------------------------------------------- //
// Message
// ----------------------------------------------------------- //
const Field *Message::find(uint16_t tag) const
{
  for(const Field &f : fields) if(f.tag == tag) return &f;
  return 0;
}
void Message::add(uint16_t tag, const Bytes &v) { Field f; f.tag = tag; f.value = v; fields.push_back(f); }
void Message::add(uint16_t tag, const uint8_t *p, size_t n)
{
  Field f; f.tag = tag;
  if(n) f.value.assign(p, p + n);
  fields.push_back(f);
}
void Message::add_text(uint16_t tag, const std::string &s) { add(tag, (const uint8_t *)s.data(), s.size()); }
void Message::add_u8(uint16_t tag, uint8_t v) { Bytes b; put_u8(b, v); add(tag, b); }
void Message::add_u16(uint16_t tag, uint16_t v) { Bytes b; put_u16(b, v); add(tag, b); }
void Message::add_u32(uint16_t tag, uint32_t v) { Bytes b; put_u32(b, v); add(tag, b); }
void Message::add_u64(uint16_t tag, uint64_t v) { Bytes b; put_u64(b, v); add(tag, b); }

bool field_u8(const Field &f, uint8_t &v)
{
  if(f.value.size() != 1) return false;
  v = f.value[0];
  return true;
}
bool field_u16(const Field &f, uint16_t &v)
{
  Reader r(f.value.data(), f.value.size());
  return f.value.size() == 2 && r.u16(v);
}
bool field_u32(const Field &f, uint32_t &v)
{
  Reader r(f.value.data(), f.value.size());
  return f.value.size() == 4 && r.u32(v);
}
bool field_u64(const Field &f, uint64_t &v)
{
  Reader r(f.value.data(), f.value.size());
  return f.value.size() == 8 && r.u64(v);
}
std::string field_text(const Field &f)
{
  return std::string((const char *)f.value.data(), f.value.size());
}

// ----------------------------------------------------------- //
// Codec
// ----------------------------------------------------------- //
uint16_t msg_decode(const uint8_t *p, size_t n, bool expect_reply, Message &m)
{
  m = Message();
  Message out;
  out.reply = expect_reply;
  if(n > MAX_BODY) return ST_BAD_REQUEST;
  Reader r(p, n);
  uint8_t magic[4];
  uint16_t ver, count;
  if(!r.raw(magic, 4) || memcmp(magic, expect_reply ? "DRKR" : "DRKQ", 4) != 0) return ST_BAD_REQUEST;
  if(!r.u16(ver) || ver != PROTOCOL_VERSION) return ST_BAD_REQUEST;
  if(!r.u16(out.op) || !op_known(out.op)) return ST_BAD_REQUEST;
  if(!r.u64(out.req_id)) return ST_BAD_REQUEST;
  if(expect_reply) {
    if(!r.u16(out.status) || out.status > ST_MAX) return ST_BAD_REQUEST;
  }
  if(!r.u16(count)) return ST_BAD_REQUEST;
  std::set<uint16_t> seen;
  for(unsigned i = 0; i < count; i++) {
    uint16_t tag;
    uint32_t len;
    if(!r.u16(tag) || !r.u32(len) || len > r.remaining()) return ST_BAD_REQUEST;
    if(!seen.insert(tag).second) return ST_BAD_REQUEST;   // duplicate tag
    const uint8_t *v = r.pos();
    r.skip(len);
    int ok = check_value(tag, v, len);
    if(ok == -1) {
      if(tag_critical(tag)) return ST_BAD_REQUEST;         // unknown critical tag
      out.skipped++;
      continue;
    }
    if(ok != 1) return ST_BAD_REQUEST;
    out.add(tag, v, len);
  }
  if(r.remaining() != 0) return ST_BAD_REQUEST;           // trailing bytes or count too small
  m = std::move(out);
  return ST_OK;
}

bool msg_encode(const Message &m, Bytes &out)
{
  out.clear();
  if(!op_known(m.op) || m.fields.size() > 0xffff) return false;
  if(m.reply && m.status > ST_MAX) return false;
  std::set<uint16_t> seen;
  size_t total = m.reply ? MSG_HEADER_REPLY : MSG_HEADER_REQUEST;
  for(const Field &f : m.fields) {
    if(!seen.insert(f.tag).second) return false;
    if(check_value(f.tag, f.value.data(), f.value.size()) != 1) return false;
    total += 6 + f.value.size();
    if(total > MAX_BODY) return false;
  }
  out.reserve(total);
  put_raw(out, (const uint8_t *)(m.reply ? "DRKR" : "DRKQ"), 4);
  put_u16(out, PROTOCOL_VERSION);
  put_u16(out, m.op);
  put_u64(out, m.req_id);
  if(m.reply) put_u16(out, m.status);
  put_u16(out, (uint16_t)m.fields.size());
  for(const Field &f : m.fields) {
    put_u16(out, f.tag);
    put_u32(out, (uint32_t)f.value.size());
    put_raw(out, f.value.data(), f.value.size());
  }
  return true;
}

} // namespace drkms
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
