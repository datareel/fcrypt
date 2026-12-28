// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Source Code File Name: fckms.cpp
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

drkms client for KMS key slots. See fckms.h.

The connection is made here with a TCP socket and the DataReel gxSSL
class (TLS 1.3 only, the drkms CA, this computer's client certificate,
the node's host name or IP address checked against its certificate,
and the optional pin). The drkms wire format is one gxStream block per
message: the 32-byte canonical gxStream block header (gxheader.h) and
the DRKQ request or DRKR reply body (3plibs/drkms). gxStream itself is
not used because it has no way to read the node certificate for a pin.
*/
// ----------------------------------------------------------- //
#ifndef __USE_GX_SSL_EXTENSIONS__
#define __USE_GX_SSL_EXTENSIONS__
#endif

#if defined (__WIN32__)
// 12/27/2026: winsock2.h and ws2tcpip.h before gxssl.h, which includes
// windows.h and (gxstypes.h) winsock.h: winsock2.h after winsock.h does
// not compile, and winsock2.h first makes winsock.h a no-op.
#include <winsock2.h>
#include <ws2tcpip.h>
#endif

#include "gxssl.h"
#include "gxheader.h"
#include "fckms.h"
#include "fcfips.h"
#include "drkms_codec.h"
#include "drkms_msg.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fstream>
#include <sstream>
#include <set>
#include <vector>

#include <openssl/crypto.h>
#include <openssl/rand.h>

#if defined (__WIN32__)
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET fc_kms_sock_t;
#define FC_KMS_BAD_SOCK INVALID_SOCKET
#else
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netdb.h>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>
typedef int fc_kms_sock_t;
#define FC_KMS_BAD_SOCK (-1)
#endif

using namespace drkms;

// ----------------------------------------------------------- //
// Names, context and blob info
// ----------------------------------------------------------- //
std::string FC_kms_default_config()
{
#if defined (__WIN32__)
  const char *pd = getenv("ProgramData");
  std::string s = pd && *pd ? pd : "C:\\ProgramData";
  return s + "\\drkms\\client.conf";
#else
  return "/etc/drkms/client.conf";
#endif
}

int FC_kms_valid_kek(const char *kek)
{
  if(!kek) return 0;
  return valid_name((const uint8_t *)kek, strlen(kek)) ? 1 : 0;
}

std::string FC_kms_slot_name(const char *kek)
{
  return std::string(FC_KMS_SLOT_PREFIX) + (kek ? kek : "");
}

int FC_kms_kek_from_slot_name(const char *name, std::string &kek)
{
  kek.clear();
  size_t pl = sizeof(FC_KMS_SLOT_PREFIX) - 1;
  if(!name || strncmp(name, FC_KMS_SLOT_PREFIX, pl) != 0) return 0;
  if(!FC_kms_valid_kek(name + pl)) return 0;
  kek = name + pl;
  return 1;
}

static std::string fc_kms_hex(const unsigned char *p, unsigned n)
{
  static const char hx[] = "0123456789abcdef";
  std::string s;
  for(unsigned i = 0; i < n; i++) { s += hx[p[i] >> 4]; s += hx[p[i] & 15]; }
  return s;
}

std::string FC_kms_context(const unsigned char file_id[16], const char *kek)
{
  return std::string("fcrypt/2026102 file=") + fc_kms_hex(file_id, 16) + " slot=" + FC_kms_slot_name(kek);
}

int FC_kms_blob_info(const unsigned char *blob, unsigned len, FCKmsBlobInfo &info)
{
  info = FCKmsBlobInfo();
  if(!blob || len > FC_KMS_MAX_BLOB) return FC_KMS_USAGE;
  Blob b;
  if(!blob_decode(blob, len, b)) return FC_KMS_USAGE;
  info.kek = b.kek_name;
  info.kek_version = b.kek_version;
  info.context = b.context;
  info.cluster_id = fc_kms_hex(b.cluster_id, ID_LEN);
  return FC_KMS_OK;
}

// ----------------------------------------------------------- //
// client.conf
// ----------------------------------------------------------- //
static int fc_kms_split_host_port(const std::string &s, std::string &host, int &port)
{
  size_t c = s.rfind(':');
  if(c == std::string::npos) return 0;
  host = s.substr(0, c);
  if(host.size() >= 2 && host[0] == '[' && host[host.size() - 1] == ']') host = host.substr(1, host.size() - 2);
  std::string p = s.substr(c + 1);
  if(p.empty() || p.size() > 5) return 0;
  for(size_t i = 0; i < p.size(); i++) if(p[i] < '0' || p[i] > '9') return 0;
  port = atoi(p.c_str());
  return !host.empty() && port > 0 && port < 65536;
}

// 64 hex digits, colons allowed, to upper case without colons
static int fc_kms_norm_fp(const std::string &s, std::string &out)
{
  out.clear();
  for(size_t i = 0; i < s.size(); i++) {
    char c = s[i];
    if(c == ':') continue;
    if(c >= 'a' && c <= 'f') c = (char)(c - 'a' + 'A');
    if(!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'))) return 0;
    out += c;
  }
  return out.size() == 64;
}

static int fc_kms_private_key_file(const std::string &fname, std::string &err)
{
#if defined (__WIN32__)
  FILE *fp = fopen(fname.c_str(), "rb");
  if(!fp) { err = "Cannot open the KMS client key " + fname; return 0; }
  fclose(fp);
  return 1;
#else
  struct stat st;
  if(stat(fname.c_str(), &st) != 0) { err = "Cannot open the KMS client key " + fname + ": " + strerror(errno); return 0; }
  if(!S_ISREG(st.st_mode)) { err = "The KMS client key " + fname + " is not a regular file"; return 0; }
  if(st.st_mode & (S_IRWXG|S_IRWXO)) {
    err = "The KMS client key " + fname + " can be read or written by other users, use chmod 600";
    return 0;
  }
  return 1;
#endif
}

#if defined (__WIN32__)
// 12/27/2026: The ca, cert and key paths in client.conf are UTF-8 when
// the file was saved as UTF-8 (Notepad's default), but this file, the
// command line and gxSSL open files with the ANSI code page, as fcrypt
// does everywhere on Windows. A UTF-8 path is changed to the ANSI code
// page; a path that is not valid UTF-8 is kept as it is (a file saved
// in the ANSI code page), and a path the ANSI code page cannot hold is
// refused with a clear message.
static int fc_kms_ansi_path(std::string &v, const std::string &where, std::string &err)
{
  size_t i;
  for(i = 0; i < v.size(); i++) if((unsigned char)v[i] >= 0x80) break;
  if(i == v.size()) return 1;
  int wlen = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, v.c_str(), -1, 0, 0);
  if(wlen <= 0) return 1;
  std::vector<wchar_t> w(wlen);
  if(MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, v.c_str(), -1, &w[0], wlen) <= 0) return 1;
  BOOL lossy = FALSE;
  int alen = WideCharToMultiByte(CP_ACP, WC_NO_BEST_FIT_CHARS, &w[0], -1, 0, 0, 0, &lossy);
  if(alen <= 0 || lossy) {
    err = where + "the path " + v + " has characters this computer's ANSI code page cannot hold: "
      "put the KMS files in a folder whose name has only those characters";
    return 0;
  }
  std::vector<char> a(alen);
  lossy = FALSE;
  if(WideCharToMultiByte(CP_ACP, WC_NO_BEST_FIT_CHARS, &w[0], -1, &a[0], alen, 0, &lossy) <= 0 || lossy) {
    err = where + "cannot use the path " + v;
    return 0;
  }
  v = &a[0];
  return 1;
}
#endif

int FC_kms_load_config(const char *fname, FCKmsConfig &c, std::string &err)
{
  c = FCKmsConfig();
  c.file = (fname && *fname) ? fname : FC_kms_default_config();
  c.ca = "/etc/drkms/ca.crt";
#if defined (__WIN32__)
  { std::string d = FC_kms_default_config(); c.ca = d.substr(0, d.rfind('\\') + 1) + "ca.crt"; }
#endif
  std::ifstream in(c.file.c_str());
  if(!in) { err = "Cannot read the KMS client config " + c.file; return FC_KMS_USAGE; }
  std::string line;
  int n = 0;
  std::set<std::string> seen;
  while(std::getline(in, line)) {
    n++;
    // 12/27/2026: A UTF-8 byte order mark (Notepad, "UTF-8 with BOM")
    if(n == 1 && line.compare(0, 3, "\xEF\xBB\xBF") == 0) line.erase(0, 3);
    while(!line.empty() && (line[line.size() - 1] == '\r' || line[line.size() - 1] == ' ' ||
			    line[line.size() - 1] == '\t')) line.erase(line.size() - 1);
    size_t s = line.find_first_not_of(" \t");
    if(s == std::string::npos || line[s] == '#') continue;
    line = line.substr(s);
    size_t sp = line.find_first_of(" \t");
    std::string k = line.substr(0, sp), v;
    if(sp != std::string::npos) v = line.substr(line.find_first_not_of(" \t", sp));
    std::ostringstream w;
    w << c.file << " line " << n << ": ";
    std::string where = w.str();
    if(k != "pin" && !seen.insert(k).second) { err = where + "repeated key " + k; return FC_KMS_USAGE; }
    if(v.empty()) { err = where + "no value for " + k; return FC_KMS_USAGE; }
    if(k == "nodes") {
      std::stringstream ss(v);
      std::string x, h;
      int p;
      while(std::getline(ss, x, ',')) {
	if(!fc_kms_split_host_port(x, h, p)) { err = where + "bad node " + x; return FC_KMS_USAGE; }
	c.nodes.push_back(x);
      }
    }
#if defined (__WIN32__)
    else if((k == "ca" || k == "cert" || k == "key") && !fc_kms_ansi_path(v, where, err)) return FC_KMS_USAGE;
#endif
    else if(k == "ca") c.ca = v;
    else if(k == "cert") c.cert = v;
    else if(k == "key") c.key = v;
    else if(k == "timeout") {
      char *end = 0;
      long t = strtol(v.c_str(), &end, 10);
      if(*end || t < 1 || t > 300) { err = where + "timeout is 1 to 300"; return FC_KMS_USAGE; }
      c.timeout = (int)t;
    }
    else if(k == "pin") {
      size_t b = v.find_first_of(" \t");
      std::string fp, h;
      int p;
      if(b == std::string::npos || !fc_kms_split_host_port(v.substr(0, b), h, p) ||
	 !fc_kms_norm_fp(v.substr(v.find_first_not_of(" \t", b)), fp)) {
	err = where + "pin host:port SHA256-FINGERPRINT";
	return FC_KMS_USAGE;
      }
      c.pins[v.substr(0, b)] = fp;
    }
    else if(k == "fips") {
      if(v != "on" && v != "off") { err = where + "fips on or off"; return FC_KMS_USAGE; }
      c.fips = v == "on";
    }
    else { err = where + "unknown key " + k; return FC_KMS_USAGE; }
  }
  if(c.nodes.empty() || c.cert.empty() || c.key.empty()) {
    err = c.file + ": nodes, cert and key are required";
    return FC_KMS_USAGE;
  }
  if(!fc_kms_private_key_file(c.key, err)) return FC_KMS_USAGE;
  return FC_KMS_OK;
}

// ----------------------------------------------------------- //
// One node connection
// ----------------------------------------------------------- //
static void fc_kms_close_sock(fc_kms_sock_t s)
{
  if(s == FC_KMS_BAD_SOCK) return;
#if defined (__WIN32__)
  closesocket(s);
#else
  close(s);
#endif
}

static void fc_kms_set_blocking(fc_kms_sock_t s, int blocking)
{
#if defined (__WIN32__)
  u_long nb = blocking ? 0 : 1;
  ioctlsocket(s, FIONBIO, &nb);
#else
  int fl = fcntl(s, F_GETFL, 0);
  if(fl >= 0) fcntl(s, F_SETFL, blocking ? (fl & ~O_NONBLOCK) : (fl | O_NONBLOCK));
#endif
}

static int fc_kms_wait_connect(fc_kms_sock_t s, int timeout_sec)
{
#if defined (__WIN32__)
  fd_set wf, ef;
  FD_ZERO(&wf); FD_ZERO(&ef);
  FD_SET(s, &wf); FD_SET(s, &ef);
  struct timeval tv;
  tv.tv_sec = timeout_sec; tv.tv_usec = 0;
  if(select(0, 0, &wf, &ef, &tv) <= 0) return 0;
  if(FD_ISSET(s, &ef)) return 0;
#else
  struct pollfd pfd;
  pfd.fd = s; pfd.events = POLLOUT; pfd.revents = 0;
  int rv;
  do { rv = poll(&pfd, 1, timeout_sec * 1000); } while(rv < 0 && errno == EINTR);
  if(rv <= 0) return 0;
#endif
  int so = 0;
  socklen_t sl = sizeof(so);
  if(getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&so, &sl) != 0 || so != 0) return 0;
  return 1;
}

static fc_kms_sock_t fc_kms_tcp_connect(const std::string &host, int port, int timeout_sec, std::string &err)
{
#if defined (__WIN32__)
  static int wsa_init = 0;
  if(!wsa_init) {
    WSADATA wd;
    if(WSAStartup(MAKEWORD(2, 2), &wd) != 0) { err = "cannot start Winsock"; return FC_KMS_BAD_SOCK; }
    wsa_init = 1;
  }
#endif
  struct addrinfo hints, *res = 0;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  char ps[16];
  snprintf(ps, sizeof(ps), "%d", port);
  if(getaddrinfo(host.c_str(), ps, &hints, &res) != 0 || !res) {
    err = "cannot resolve " + host;
    return FC_KMS_BAD_SOCK;
  }
  fc_kms_sock_t s = FC_KMS_BAD_SOCK;
  for(struct addrinfo *a = res; a; a = a->ai_next) {
    s = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
    if(s == FC_KMS_BAD_SOCK) continue;
    fc_kms_set_blocking(s, 0);
    int rv = connect(s, a->ai_addr, (int)a->ai_addrlen);
    int ok = rv == 0;
#if defined (__WIN32__)
    if(!ok && WSAGetLastError() == WSAEWOULDBLOCK) ok = fc_kms_wait_connect(s, timeout_sec);
#else
    if(!ok && errno == EINPROGRESS) ok = fc_kms_wait_connect(s, timeout_sec);
#endif
    if(ok) break;
    fc_kms_close_sock(s);
    s = FC_KMS_BAD_SOCK;
  }
  freeaddrinfo(res);
  if(s == FC_KMS_BAD_SOCK) { err = "connection refused or timed out"; return s; }
  fc_kms_set_blocking(s, 1);
  // Reads and writes give up after the timeout too
#if defined (__WIN32__)
  DWORD ms = (DWORD)timeout_sec * 1000;
  setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&ms, sizeof(ms));
  setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&ms, sizeof(ms));
#else
  struct timeval tv;
  tv.tv_sec = timeout_sec; tv.tv_usec = 0;
  setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
  return s;
}

class FCKmsConn {
public:
  FCKmsConn() : sock(FC_KMS_BAD_SOCK), open(0), timeout(10) { }
  ~FCKmsConn() { Close(); }
  int Connect(const FCKmsConfig &c, const std::string &node, std::string &err);
  int Request(Message &req, Message &reply, std::string &err);
  void Close();

private:
  FCKmsConn(const FCKmsConn &) { }
  void operator=(const FCKmsConn &) { }
  gxSSL ssl;
  fc_kms_sock_t sock;
  int open;
  int timeout;
};

void FCKmsConn::Close()
{
  if(open) ssl.CloseSSLSocket();
  open = 0;
  ssl.DestroySSL();
  ssl.DestroyCTX();
  fc_kms_close_sock(sock);
  sock = FC_KMS_BAD_SOCK;
}

int FCKmsConn::Connect(const FCKmsConfig &c, const std::string &node, std::string &err)
{
  std::string host;
  int port = 0;
  if(!fc_kms_split_host_port(node, host, port)) { err = "bad node address"; return 0; }
  timeout = c.timeout;
  sock = fc_kms_tcp_connect(host, port, c.timeout, err);
  if(sock == FC_KMS_BAD_SOCK) return 0;
  ssl.MakeClient();
  ssl.SetSSLProto(gxSSL_TLSv1_3);
  ssl.SetCAList(c.ca.c_str());
  ssl.SetCertFile(c.cert.c_str());
  ssl.SetKeyFile(c.key.c_str());
  ssl.RequireVerifyCert();
  ssl.SetHostName(host.c_str());
  ssl.SetHandshakeTimeout(c.timeout);
  if(!ssl.InitCTX()) {
    err = std::string("cannot set up TLS (the CA, client certificate or key): ") + ssl.SSLExceptionMessage();
    Close();
    return 0;
  }
  if(ssl.OpenSSLSocket((gxsSocket_t)sock) != gxSSL_NO_ERROR || ssl.ConnectSSLSocket() != gxSSL_NO_ERROR) {
    err = std::string("TLS handshake failed: ") + ssl.SSLExceptionMessage();
    Close();
    return 0;
  }
  open = 1;
  long vc = 0;
  if(ssl.VerifyCert(host.c_str(), &vc) != gxSSL_NO_ERROR) {
    err = "the node certificate does not verify for " + host;
    Close();
    return 0;
  }
  std::map<std::string, std::string>::const_iterator pin = c.pins.find(node);
  if(pin != c.pins.end()) {
    gxString fp, cn;
    std::string got;
    if(ssl.GetPeerCertIdentity(fp, cn) != gxSSL_NO_ERROR || !fc_kms_norm_fp(fp.c_str(), got) ||
       CRYPTO_memcmp(got.data(), pin->second.data(), 64) != 0) {
      err = "the node certificate does not match its pin";
      Close();
      return 0;
    }
  }
  return 1;
}

int FCKmsConn::Request(Message &req, Message &reply, std::string &err)
{
  if(!open) { err = "not connected"; return 0; }
  while(req.req_id == 0) {
    if(RAND_bytes((unsigned char *)&req.req_id, sizeof(req.req_id)) != 1) { err = "no random bytes"; return 0; }
  }
  req.reply = false;
  Bytes body;
  if(!msg_encode(req, body)) { err = "cannot encode the request"; return 0; }
  gxBlockHeader rq;
  rq.block_check_word = gxCheckWord;
  rq.block_length = (__ULWORD__)body.size();
  rq.block_status = (((__ULWORD__)(__UBYTE__)gxRequestBlock << 8) & 0xff00) + (__UBYTE__)gxRemoteDeviceBlock;
  rq.block_nd_fptr = (FAU)0;
  Bytes out(gxWireBlockHeaderSize + body.size());
  gxWirePackBlockHeader(rq, &out[0]);
  memcpy(&out[gxWireBlockHeaderSize], &body[0], body.size());
  int sent = ssl.SendSSLSocket(&out[0], (int)out.size());
  OPENSSL_cleanse(&out[0], out.size());
  OPENSSL_cleanse(&body[0], body.size());
  if(sent != (int)out.size()) { err = "cannot send the request"; Close(); return 0; }

  unsigned char wh[gxWireBlockHeaderSize];
  if(ssl.RecvSSLSocket(wh, (int)gxWireBlockHeaderSize, timeout, 0) != (int)gxWireBlockHeaderSize) {
    err = "no reply (timed out or closed)";
    Close();
    return 0;
  }
  gxBlockHeader rp;
  if(!gxWireBlockHeaderIsCanonical(wh)) { err = "bad reply header"; Close(); return 0; }
  gxWireUnpackBlockHeader(wh, rp);
  if(rp.block_check_word != gxCheckWord || (__ULWORD__)rp.block_length > (__ULWORD__)MAX_BODY) {
    err = "bad reply header";
    Close();
    return 0;
  }
  Bytes in((size_t)rp.block_length);
  if(!in.empty() && ssl.RecvSSLSocket(&in[0], (int)in.size(), timeout, 0) != (int)in.size()) {
    err = "short reply (timed out or closed)";
    Close();
    return 0;
  }
  uint16_t st = msg_decode(in.empty() ? 0 : &in[0], in.size(), true, reply);
  if(!in.empty()) OPENSSL_cleanse(&in[0], in.size());
  if(st != ST_OK) { err = "bad reply"; Close(); return 0; }
  if(reply.op != req.op || reply.req_id != req.req_id) { err = "the reply does not match the request"; Close(); return 0; }
  return 1;
}

// ----------------------------------------------------------- //
// Wrap and Unwrap with failover
// ----------------------------------------------------------- //
static const char *fc_kms_status_name(uint16_t st)
{
  switch(st) {
    case ST_OK: return "ok";
    case ST_BAD_REQUEST: return "bad request";
    case ST_NOT_ENROLLED: return "this client is not enrolled";
    case ST_POLICY: return "refused by policy";
    case ST_SEALED: return "sealed";
    case ST_NOT_FOUND: return "KEK not found";
    case ST_UNWRAP_FAILED: return "unwrap failed";
    case ST_RATE_LIMITED: return "rate limited";
    case ST_DISABLED: return "KEK disabled";
    case ST_PENDING: return "pending approval";
    case ST_INTERNAL: return "internal error";
    case ST_BUSY: return "busy";
  }
  return "unknown status";
}

static int fc_kms_fips_check(const FCKmsConfig &c, std::string &err)
{
  if(c.fips && !FC_fips_mode()) {
    err = c.file + " says fips on: run in FIPS mode (--fips, FCRYPT_FIPS=1 or EPDB_FIPS=1)";
    return 0;
  }
  if(FC_fips_mode()) {
    gxString e;
    if(!FC_fips_tls_init(e)) { err = e.c_str(); return 0; }
  }
  return 1;
}

// Sends REQ to each node in turn. Returns FC_KMS_OK with REPLY set, or
// an error code with ERR set.
int FC_kms_check_mode(const FCKmsConfig &c, std::string &err)
{
  return fc_kms_fips_check(c, err) ? FC_KMS_OK : FC_KMS_USAGE;
}

static int fc_kms_call(const FCKmsConfig &c, Message &req, Message &reply, std::string &err, std::string &notes)
{
  notes.clear();
  if(!fc_kms_fips_check(c, err)) return FC_KMS_USAGE;
  for(size_t i = 0; i < c.nodes.size(); i++) {
    const std::string &node = c.nodes[i];
    FCKmsConn conn;
    std::string e;
    if(!conn.Connect(c, node, e)) {
      notes += "KMS node " + node + ": " + e + "; trying the next node\n";
      continue;
    }
    req.req_id = 0;
    if(!conn.Request(req, reply, e)) {
      notes += "KMS node " + node + ": " + e + "; trying the next node\n";
      continue;
    }
    if(reply.status == ST_SEALED || reply.status == ST_BUSY || reply.status == ST_INTERNAL) {
      notes += "KMS node " + node + ": " + fc_kms_status_name(reply.status) + "; trying the next node\n";
      continue;
    }
    if(reply.status != ST_OK) {
      std::ostringstream os;
      os << "KMS node " << node << ": status " << reply.status << ", " << fc_kms_status_name(reply.status);
      const Field *m = reply.find(TAG_MESSAGE);
      if(m && !m->value.empty()) os << " (" << field_text(*m) << ")";
      err = os.str();
      return reply.status == ST_BAD_REQUEST ? FC_KMS_USAGE : FC_KMS_REFUSED;
    }
    return FC_KMS_OK;
  }
  err = "no KMS node could answer";
  return FC_KMS_NO_NODE;
}

int FC_kms_wrap(const FCKmsConfig &c, const char *kek, const std::string &context,
		const unsigned char key[FC_KMS_KEY_LEN], std::vector<unsigned char> &blob,
		std::string &err, std::string &notes)
{
  blob.clear();
  notes.clear();
  if(!FC_kms_valid_kek(kek)) { err = "bad KEK name (1 to 128 of a-z 0-9 / _ . -)"; return FC_KMS_USAGE; }
  if(!valid_context((const uint8_t *)context.data(), context.size())) { err = "bad KMS context"; return FC_KMS_USAGE; }
  Message q, r;
  q.op = OP_WRAP;
  q.add_text(TAG_KEK_NAME, kek);
  q.add_text(TAG_CONTEXT, context);
  q.add(TAG_SECRET, key, FC_KMS_KEY_LEN);
  int rv = fc_kms_call(c, q, r, err, notes);
  for(size_t i = 0; i < q.fields.size(); i++) {
    if(!q.fields[i].value.empty()) OPENSSL_cleanse(&q.fields[i].value[0], q.fields[i].value.size());
  }
  if(rv != FC_KMS_OK) return rv;
  const Field *b = r.find(TAG_BLOB);
  Blob dec;
  if(!b || b->value.size() > FC_KMS_MAX_BLOB || !blob_decode(b->value.data(), b->value.size(), dec)) {
    err = "the KMS reply has no usable blob";
    return FC_KMS_REFUSED;
  }
  if(dec.kek_name != kek || dec.context != context) {
    err = "the KMS blob does not name the KEK and context asked for";
    return FC_KMS_REFUSED;
  }
  blob = b->value;
  return FC_KMS_OK;
}

int FC_kms_unwrap(const FCKmsConfig &c, const unsigned char *blob, unsigned len,
		  const std::string &expected_context, unsigned char key[FC_KMS_KEY_LEN],
		  std::string &err, std::string &notes)
{
  notes.clear();
  Blob b;
  if(!blob || len > FC_KMS_MAX_BLOB || !blob_decode(blob, len, b)) { err = "bad KMS key slot"; return FC_KMS_USAGE; }
  // Checked before any server call: a blob copied from another file or
  // slot is refused here
  if(b.context != expected_context) {
    err = "the KMS key slot belongs to another file or slot (context mismatch)";
    return FC_KMS_USAGE;
  }
  Message q, r;
  q.op = OP_UNWRAP;
  q.add(TAG_BLOB, blob, len);
  int rv = fc_kms_call(c, q, r, err, notes);
  if(rv != FC_KMS_OK) return rv;
  Field *s = 0;
  for(size_t i = 0; i < r.fields.size(); i++) if(r.fields[i].tag == TAG_SECRET) s = &r.fields[i];
  if(!s || s->value.size() != FC_KMS_KEY_LEN) {
    if(s && !s->value.empty()) OPENSSL_cleanse(&s->value[0], s->value.size());
    err = "the KMS reply has no 32-byte file key";
    return FC_KMS_REFUSED;
  }
  memcpy(key, &s->value[0], FC_KMS_KEY_LEN);
  OPENSSL_cleanse(&s->value[0], s->value.size());
  return FC_KMS_OK;
}
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
