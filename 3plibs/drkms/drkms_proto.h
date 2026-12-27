// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Header File Name: drkms_proto.h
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

drkms wire protocol constants: magics, limits, op codes, status codes
and field tags. docs/protocol.md is the source of truth; the tables
there list every value defined here.
*/
// ----------------------------------------------------------- //
#ifndef __DRKMS_PROTO_HPP__
#define __DRKMS_PROTO_HPP__

#include <stdint.h>
#include <stddef.h>

namespace drkms {

// Protocol and format versions
const uint16_t PROTOCOL_VERSION = 1;
const uint16_t BLOB_VERSION = 1;
const uint16_t SHARE_FILE_VERSION = 1;

// Limits (docs/protocol.md, Wire protocol)
const size_t MAX_BODY = 64 * 1024;     // largest message body
const size_t MAX_SECRET = 16 * 1024;   // largest secret
const size_t MAX_CONTEXT = 512;        // largest context
const size_t MAX_KEK_NAME = 128;       // largest KEK name
const size_t KEY_LEN = 32;             // every drkms key is 256-bit
const size_t ID_LEN = 16;              // cluster id, salts
const size_t MSG_HEADER_REQUEST = 18;  // DRKQ header bytes
const size_t MSG_HEADER_REPLY = 20;    // DRKR header bytes (with status)
const uint32_t MIN_SHARE_ITERATIONS = 600000;
const uint32_t MAX_SHARE_ITERATIONS = 100000000; // refuse absurd work factors

// Op codes. Where a spec row names several operations, each has its own
// code inside that row's range (added in milestone 1).
enum Op : uint16_t {
  OP_HEALTH          = 0x0001,
  OP_STATUS          = 0x0002,
  OP_UNWRAP          = 0x0010,
  OP_WRAP            = 0x0011,
  OP_REWRAP          = 0x0012,
  OP_UNSEAL_BEGIN    = 0x0020,
  OP_UNSEAL_SHARE    = 0x0021,
  OP_PEER_UNSEAL     = 0x0022,
  OP_SEAL            = 0x0023,
  OP_KEK_CREATE      = 0x0030,
  OP_KEK_DESTROY     = 0x0031,
  OP_KEK_ROTATE      = 0x0032,
  OP_KEK_DISABLE     = 0x0033,
  OP_KEK_LIST        = 0x0034,
  OP_CLIENT_ADD      = 0x0040,
  OP_CLIENT_REVOKE   = 0x0041,
  OP_CLIENT_LIST     = 0x0042,
  OP_POLICY_LIST     = 0x0043,
  OP_POLICY_SET      = 0x0044,
  OP_OPERATOR_ADD    = 0x0050,
  OP_UNSEAL_MODE_SET = 0x0051,
  OP_OPERATOR_REMOVE = 0x0052,
  OP_OPERATOR_LIST   = 0x0053,
  OP_PEER_LIST       = 0x0054,
  OP_PEER_ADD        = 0x0055,
  OP_RESHARE         = 0x0056,
  OP_PROPOSE         = 0x0060,
  OP_APPROVE         = 0x0061,
  OP_LIST_PENDING    = 0x0062,
  OP_AUDIT_VERIFY    = 0x0070,
  OP_AUDIT_TAIL      = 0x0071
};

// Status codes (docs/protocol.md, Status codes)
enum Status : uint16_t {
  ST_OK              = 0,
  ST_BAD_REQUEST     = 1,
  ST_NOT_ENROLLED    = 2,
  ST_POLICY          = 3,
  ST_SEALED          = 4,
  ST_NOT_FOUND       = 5,
  ST_UNWRAP_FAILED   = 6,
  ST_RATE_LIMITED    = 7,
  ST_DISABLED        = 8,
  ST_PENDING         = 9,
  ST_INTERNAL        = 10,
  ST_BUSY            = 11
};
const uint16_t ST_MAX = ST_BUSY;

// Field tags. Tags 0x8000 and up are critical: a receiver that does not
// know one refuses the message with status 1. Others are skipped.
const uint16_t TAG_CRITICAL = 0x8000;
enum Tag : uint16_t {
  // Non-critical
  TAG_MESSAGE        = 0x0001, // text, a human-readable detail
  TAG_NODE_NAME      = 0x0002, // text, name rules
  TAG_NODE_STATE     = 0x0003, // u8: 0 sealed, 1 unsealed
  TAG_SHARES_LEFT    = 0x0004, // u8: shares still needed to unseal
  TAG_AUDIT_SEQ      = 0x0005, // u64
  TAG_AUDIT_LINE     = 0x0006, // text, at most 8 KiB
  TAG_COUNT          = 0x0007, // u32
  TAG_SERVER_VERSION = 0x0008, // text, at most 64 bytes
  TAG_LIST           = 0x0009, // text, a JSON array, at most 60 KiB (list replies)
  // Critical
  TAG_KEK_NAME       = 0x8001, // text, name rules
  TAG_KEK_VERSION    = 0x8002, // u32
  TAG_CONTEXT        = 0x8003, // text, at most 512 bytes
  TAG_SECRET         = 0x8004, // bytes, 1 to 16 KiB
  TAG_BLOB           = 0x8005, // bytes, a DRKW blob (binary)
  TAG_CHANGE_ID      = 0x8006, // bytes, exactly 16
  TAG_FINGERPRINT    = 0x8007, // bytes, exactly 32 (SHA-256)
  TAG_CERT           = 0x8008, // bytes, a certificate, 1 to 16 KiB
  TAG_POLICY_NAME    = 0x8009, // text, name rules
  TAG_POLICY_BODY    = 0x800A, // bytes, at most 8 KiB
  TAG_UNSEAL_PUBKEY  = 0x800B, // bytes, 1 to 256
  TAG_UNSEAL_PAYLOAD = 0x800C, // bytes, 1 to 1024
  TAG_UNSEAL_MODE    = 0x800D, // text: shares, peer or peer,shares
  TAG_OP_BODY        = 0x800E, // bytes, a proposed request body, at most 60 KiB
  TAG_KEK_STATE      = 0x800F, // u8: 0 active, 1 decrypt-only, 2 disabled, 3 destroyed
  TAG_CLUSTER_ID     = 0x8010, // bytes, exactly 16
  TAG_OPERATOR_NAME  = 0x8011, // text, name rules
  TAG_ADDRESS        = 0x8012, // text, at most 255 bytes
  TAG_OP             = 0x8013, // u16, the op code a Propose is for
  TAG_RESHARE        = 0x8014  // u8 k || u8 n || MK check (32) || n share checks (32 each); milestone 3
};

} // namespace drkms

#endif // __DRKMS_PROTO_HPP__
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
