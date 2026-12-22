#pragma once
// Minimal MySQL/MariaDB client speaking the wire protocol directly, so
// Hacko needs no MySQL client library installed. Supports the auth
// plugins servers actually use (mysql_native_password,
// caching_sha2_password including RSA full auth, sha256_password),
// COM_QUERY for DDL/transactions and real prepared statements
// (COM_STMT_PREPARE/EXECUTE) for every value Hacko stores.
// No TLS to the database yet: run MySQL on localhost or a private
// network, see SERVER.md.
#include <arpa/inet.h>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <netdb.h>
#include <netinet/tcp.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <utility>
#include <vector>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include "crypto.hpp"
#include "features.hpp"

struct MyValue {
  bool isInt = false;
  bool isNull = false;
  long long i = 0;
  std::string s;
  static MyValue text(const std::string& v) { MyValue m; m.s = v; return m; }
  static MyValue integer(long long v) {
    MyValue m; m.isInt = true; m.i = v; m.s = std::to_string(v); return m;
  }
};
using MyRow = std::vector<MyValue>;

class MysqlClient {
 public:
  ~MysqlClient() { close(); }
  bool connected() const { return fd_ >= 0; }
  void close() {
    if (fd_ >= 0) ::close(fd_);
    fd_ = -1;
    stmtCache_.clear();
  }

  bool connect(const std::string& host, int port, const std::string& user,
               const std::string& password, const std::string& database,
               std::string& err) {
    close();
    host_ = host; port_ = port; user_ = user; password_ = password;
    database_ = database;
    struct addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    struct addrinfo* res = nullptr;
    std::string portStr = std::to_string(port);
    if (getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res) != 0) {
      err = "could not resolve MySQL host " + host;
      return false;
    }
    int fd = -1;
    for (auto* ai = res; ai; ai = ai->ai_next) {
      fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
      if (fd < 0) continue;
      struct timeval tv{10, 0};
      setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
      setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
      if (::connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
      ::close(fd);
      fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) {
      err = "could not connect to MySQL at " + host + ":" + portStr +
            " (" + std::strerror(errno) + ")";
      return false;
    }
    fd_ = fd;
    int noDelay = 1;
    setsockopt(fd_, IPPROTO_TCP, TCP_NODELAY, &noDelay, sizeof(noDelay));
    struct timeval tv{30, 0};
    setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd_, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (!handshake(err)) { close(); return false; }
    return true;
  }

  bool reconnect(std::string& err) {
    return connect(host_, port_, user_, password_, database_, err);
  }

  bool ping() {
    if (fd_ < 0) return false;
    std::string payload(1, '\x0e');  // COM_PING
    std::string reply;
    return sendPacket(payload, 0) && readPacket(reply) && !reply.empty() &&
           static_cast<unsigned char>(reply[0]) == 0x00;
  }

  // Plain query, no values. DDL and transaction control only.
  bool query(const std::string& sql, std::string& err) {
    if (fd_ < 0 && !reconnect(err)) return false;
    std::string payload;
    payload += '\x03';  // COM_QUERY
    payload += sql;
    if (!sendPacket(payload, 0)) { err = ioError("send query"); close(); return false; }
    return readResult(nullptr, err);
  }

  // Prepared statement with bound values. Rows (if any) come back typed.
  bool execute(const std::string& sql, const std::vector<MyValue>& binds,
               std::vector<MyRow>* rows, std::string& err) {
    if (fd_ < 0 && !reconnect(err)) return false;
    auto it = stmtCache_.find(sql);
    uint32_t stmtId = 0;
    if (it == stmtCache_.end()) {
      if (!prepare(sql, stmtId, err)) return false;
      stmtCache_[sql] = stmtId;
    } else {
      stmtId = it->second;
    }
    std::string payload;
    payload += '\x17';  // COM_STMT_EXECUTE
    appendU32(payload, stmtId);
    payload += '\0';                    // flags: no cursor
    appendU32(payload, 1);              // iteration count
    if (!binds.empty()) {
      size_t bitmapBytes = (binds.size() + 7) / 8;
      std::string bitmap(bitmapBytes, '\0');
      for (size_t i = 0; i < binds.size(); i++)
        if (binds[i].isNull) bitmap[i / 8] |= static_cast<char>(1 << (i % 8));
      payload += bitmap;
      payload += '\x01';  // new params bound
      for (auto& b : binds) {
        payload += static_cast<char>(b.isInt ? 8 : 253);  // LONGLONG / VAR_STRING
        payload += '\0';                                  // signed
      }
      for (auto& b : binds) {
        if (b.isNull) continue;
        if (b.isInt) {
          uint64_t v = static_cast<uint64_t>(b.i);
          for (int i = 0; i < 8; i++) payload += static_cast<char>(v >> (i * 8));
        } else {
          appendLenenc(payload, b.s.size());
          payload += b.s;
        }
      }
    }
    if (!sendPacket(payload, 0)) {
      err = ioError("send execute");
      close();
      return false;
    }
    return readResult(rows, err);
  }

 private:
  int fd_ = -1;
  std::string host_, user_, password_, database_;
  int port_ = 3306;
  std::map<std::string, uint32_t> stmtCache_;

  std::string ioError(const char* what) {
    return std::string("MySQL connection lost while trying to ") + what +
           " (" + std::strerror(errno) + ")";
  }
  bool readExact(char* buf, size_t n) {
    size_t got = 0;
    while (got < n) {
      ssize_t r = recv(fd_, buf + got, n - got, 0);
      if (r <= 0) return false;
      got += static_cast<size_t>(r);
    }
    return true;
  }
  bool writeExact(const char* buf, size_t n) {
    size_t sent = 0;
    while (sent < n) {
      ssize_t r = send(fd_, buf + sent, n - sent, MSG_NOSIGNAL);
      if (r <= 0) return false;
      sent += static_cast<size_t>(r);
    }
    return true;
  }
  bool sendPacket(const std::string& payload, uint8_t seq) {
    size_t off = 0;
    while (true) {
      size_t chunk = std::min<size_t>(payload.size() - off, 0xffffff);
      unsigned char head[4] = {
          static_cast<unsigned char>(chunk & 0xff),
          static_cast<unsigned char>((chunk >> 8) & 0xff),
          static_cast<unsigned char>((chunk >> 16) & 0xff), seq++};
      std::string framed(reinterpret_cast<char*>(head), 4);
      framed.append(payload.data() + off, chunk);
      if (!writeExact(framed.data(), framed.size())) return false;
      off += chunk;
      if (chunk < 0xffffff) break;
    }
    return true;
  }
  bool readPacket(std::string& out) {
    out.clear();
    while (true) {
      unsigned char head[4];
      if (!readExact(reinterpret_cast<char*>(head), 4)) return false;
      size_t len = head[0] | (head[1] << 8) | (head[2] << 16);
      size_t old = out.size();
      out.resize(old + len);
      if (len && !readExact(&out[old], len)) return false;
      if (len < 0xffffff) break;
    }
    return true;
  }
  static void appendU32(std::string& s, uint32_t v) {
    for (int i = 0; i < 4; i++) s += static_cast<char>(v >> (i * 8));
  }
  static void appendLenenc(std::string& s, uint64_t v) {
    if (v < 251) {
      s += static_cast<char>(v);
    } else if (v < 65536) {
      s += '\xfc'; s += static_cast<char>(v); s += static_cast<char>(v >> 8);
    } else if (v < 16777216) {
      s += '\xfd';
      for (int i = 0; i < 3; i++) s += static_cast<char>(v >> (i * 8));
    } else {
      s += '\xfe';
      for (int i = 0; i < 8; i++) s += static_cast<char>(v >> (i * 8));
    }
  }
  static bool readLenenc(const std::string& s, size_t& pos, uint64_t& v) {
    if (pos >= s.size()) return false;
    unsigned char b = static_cast<unsigned char>(s[pos++]);
    if (b < 0xfb) { v = b; return true; }
    if (b == 0xfb) { v = UINT64_MAX; return true; }  // NULL
    int n = b == 0xfc ? 2 : b == 0xfd ? 3 : 8;
    if (pos + n > s.size()) return false;
    v = 0;
    for (int i = 0; i < n; i++)
      v |= uint64_t(static_cast<unsigned char>(s[pos + i])) << (i * 8);
    pos += n;
    return true;
  }
  static bool readLenencStr(const std::string& s, size_t& pos, std::string& out) {
    uint64_t len = 0;
    if (!readLenenc(s, pos, len)) return false;
    if (len == UINT64_MAX) { out.clear(); return true; }
    if (pos + len > s.size()) return false;
    out = s.substr(pos, static_cast<size_t>(len));
    pos += static_cast<size_t>(len);
    return true;
  }
  bool parseError(const std::string& packet, std::string& err) {
    if (packet.size() < 3 || static_cast<unsigned char>(packet[0]) != 0xff)
      return false;
    int code = static_cast<unsigned char>(packet[1]) |
               (static_cast<unsigned char>(packet[2]) << 8);
    size_t pos = 3;
    if (packet.size() > 9 && packet[3] == '#') pos = 9;
    err = "MySQL error " + std::to_string(code) + ": " + packet.substr(pos);
    return true;
  }

  std::string authResponse(const std::string& plugin, const std::string& salt) {
    if (password_.empty()) return "";
    if (plugin == "mysql_native_password") {
      Sha1 h1; h1.update(password_);
      std::string stage1 = h1.finish();
      Sha1 h2; h2.update(stage1);
      std::string stage2 = h2.finish();
      Sha1 h3; h3.update(salt); h3.update(stage2);
      std::string scramble = h3.finish();
      for (size_t i = 0; i < stage1.size(); i++) stage1[i] ^= scramble[i];
      return stage1;
    }
    // caching_sha2_password / sha256_password scramble.
    std::string stage1 = sha256(password_);
    std::string stage2 = sha256(stage1);
    Sha256 h; h.update(stage2); h.update(salt);
    std::string scramble = h.finish();
    for (size_t i = 0; i < stage1.size(); i++) stage1[i] ^= scramble[i];
    return stage1;
  }

  bool rsaEncryptPassword(const std::string& pem, const std::string& salt,
                          std::string& out) {
    std::string plain = password_;
    plain += '\0';
    for (size_t i = 0; i < plain.size(); i++)
      plain[i] ^= salt[i % salt.size()];
    // The key packet starts with a 0x01 AuthMoreData byte, it is not
    // bare PEM. OpenSSL will not parse it with that prefix, so start
    // at the PEM header.
    size_t pemStart = pem.find("-----BEGIN");
    if (pemStart == std::string::npos) return false;
    BIO* bio = BIO_new_mem_buf(pem.data() + pemStart,
                               static_cast<int>(pem.size() - pemStart));
    if (!bio) return false;
    EVP_PKEY* key = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!key) return false;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(key, nullptr);
    bool ok = false;
    if (ctx && EVP_PKEY_encrypt_init(ctx) > 0 &&
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) > 0) {
      size_t outLen = 0;
      if (EVP_PKEY_encrypt(ctx, nullptr, &outLen,
                           reinterpret_cast<const unsigned char*>(plain.data()),
                           plain.size()) > 0) {
        out.resize(outLen);
        ok = EVP_PKEY_encrypt(
                 ctx, reinterpret_cast<unsigned char*>(&out[0]), &outLen,
                 reinterpret_cast<const unsigned char*>(plain.data()),
                 plain.size()) > 0;
        if (ok) out.resize(outLen);
      }
    }
    if (ctx) EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok;
  }

  bool handshake(std::string& err) {
    std::string packet;
    if (!readPacket(packet) || packet.empty()) {
      err = "MySQL server did not answer the handshake";
      return false;
    }
    if (parseError(packet, err)) return false;
    size_t pos = 0;
    if (static_cast<unsigned char>(packet[pos++]) != 10) {
      err = "unsupported MySQL protocol version";
      return false;
    }
    size_t nul = packet.find('\0', pos);
    if (nul == std::string::npos) { err = "bad MySQL handshake"; return false; }
    pos = nul + 1 + 4;  // server version, connection id
    if (pos + 8 + 1 + 2 > packet.size()) { err = "bad MySQL handshake"; return false; }
    std::string salt = packet.substr(pos, 8);
    pos += 8 + 1;
    uint32_t caps = static_cast<unsigned char>(packet[pos]) |
                    (static_cast<unsigned char>(packet[pos + 1]) << 8);
    pos += 2;
    std::string plugin = "mysql_native_password";
    if (pos < packet.size()) {
      pos += 1 + 2;  // charset, status
      if (pos + 2 <= packet.size()) {
        caps |= (uint32_t(static_cast<unsigned char>(packet[pos])) |
                 (uint32_t(static_cast<unsigned char>(packet[pos + 1])) << 8)) << 16;
        pos += 2;
      }
      size_t authLen = 0;
      if (pos < packet.size()) authLen = static_cast<unsigned char>(packet[pos]);
      pos += 1 + 10;
      size_t part2 = authLen > 21 ? authLen - 8 : 13;
      if (pos + part2 <= packet.size()) {
        std::string rest = packet.substr(pos, part2);
        size_t end = rest.find('\0');
        if (end != std::string::npos) rest.resize(end);
        salt += rest;
        pos += part2;
      }
      if (pos < packet.size()) {
        plugin = packet.substr(pos);
        size_t end = plugin.find('\0');
        if (end != std::string::npos) plugin.resize(end);
        if (plugin.empty()) plugin = "mysql_native_password";
      }
    }
    if (salt.size() > 20) salt.resize(20);
    const uint32_t want =
        0x00000001 | 0x00000004 | 0x00000008 | 0x00000200 | 0x00002000 |
        0x00008000 | 0x00020000 | 0x00080000 | 0x00200000;
    uint32_t useCaps = caps & want;
    useCaps |= 0x00000200 | 0x00008000;  // protocol 41, secure connection
    if (database_.empty()) useCaps &= ~0x00000008u;
    std::string reply;
    appendU32(reply, useCaps);
    appendU32(reply, 64 * 1024 * 1024);  // max packet
    reply += static_cast<char>(45);       // utf8mb4_general_ci
    reply.append(23, '\0');
    reply += user_;
    reply += '\0';
    std::string auth = authResponse(plugin, salt);
    appendLenenc(reply, auth.size());
    reply += auth;
    if (!database_.empty()) { reply += database_; reply += '\0'; }
    reply += plugin;
    reply += '\0';
    if (!sendPacket(reply, 1)) { err = ioError("log in"); return false; }
    return finishAuth(plugin, salt, 2, err);
  }

  bool finishAuth(std::string plugin, std::string salt, uint8_t seq,
                  std::string& err) {
    while (true) {
      std::string packet;
      if (!readPacket(packet) || packet.empty()) {
        err = "MySQL closed the connection during login";
        return false;
      }
      unsigned char head = static_cast<unsigned char>(packet[0]);
      if (head == 0x00) return true;  // OK
      if (parseError(packet, err)) return false;
      if (head == 0xfe && packet.size() > 1) {  // auth switch
        size_t nul = packet.find('\0', 1);
        if (nul == std::string::npos) { err = "bad MySQL auth switch"; return false; }
        plugin = packet.substr(1, nul - 1);
        salt = packet.substr(nul + 1);
        size_t end = salt.find('\0');
        if (end != std::string::npos) salt.resize(end);
        if (plugin != "mysql_native_password" &&
            plugin != "caching_sha2_password" &&
            plugin != "sha256_password") {
          err = "unsupported MySQL auth plugin " + plugin +
                ". Create the Hacko user with mysql_native_password or "
                "caching_sha2_password.";
          return false;
        }
        if (!sendPacket(authResponse(plugin, salt), seq + 1)) {
          err = ioError("log in");
          return false;
        }
        seq += 2;
        continue;
      }
      if (head == 0x01 && packet.size() >= 2) {  // AuthMoreData
        unsigned char more = static_cast<unsigned char>(packet[1]);
        if (more == 3) continue;  // fast auth ok, OK packet follows
        if (more == 4) {          // full auth: need RSA or clear password
          const char* allowClear = std::getenv("HACKO_MYSQL_ALLOW_CLEAR_PASSWORD");
          if (allowClear && std::string(allowClear) == "1") {
            std::string plain = password_;
            plain += '\0';
            if (!sendPacket(plain, seq + 1)) { err = ioError("log in"); return false; }
            seq += 2;
            continue;
          }
          std::string ask(1, '\x02');  // request server public key
          if (!sendPacket(ask, seq + 1)) { err = ioError("log in"); return false; }
          std::string pem;
          if (!readPacket(pem)) { err = "MySQL did not send its public key"; return false; }
          if (parseError(pem, err)) return false;
          std::string encrypted;
          if (!rsaEncryptPassword(pem, salt, encrypted)) {
            err = "could not encrypt the MySQL password for full auth";
            return false;
          }
          if (!sendPacket(encrypted, seq + 3)) { err = ioError("log in"); return false; }
          seq += 4;
          continue;
        }
      }
      err = "unexpected MySQL login reply";
      return false;
    }
  }

  bool prepare(const std::string& sql, uint32_t& stmtId, std::string& err) {
    std::string payload;
    payload += '\x16';  // COM_STMT_PREPARE
    payload += sql;
    if (!sendPacket(payload, 0)) { err = ioError("prepare"); close(); return false; }
    std::string packet;
    if (!readPacket(packet) || packet.empty()) {
      err = ioError("prepare");
      close();
      return false;
    }
    if (parseError(packet, err)) return false;
    if (static_cast<unsigned char>(packet[0]) != 0x00 || packet.size() < 12) {
      err = "bad MySQL prepare reply";
      return false;
    }
    stmtId = static_cast<unsigned char>(packet[1]) |
             (static_cast<unsigned char>(packet[2]) << 8) |
             (static_cast<unsigned char>(packet[3]) << 16) |
             (uint32_t(static_cast<unsigned char>(packet[4])) << 24);
    int columns = static_cast<unsigned char>(packet[5]) |
                  (static_cast<unsigned char>(packet[6]) << 8);
    int params = static_cast<unsigned char>(packet[7]) |
                 (static_cast<unsigned char>(packet[8]) << 8);
    std::string skip;
    if (params > 0) {
      for (int i = 0; i < params; i++)
        if (!readPacket(skip)) { err = ioError("prepare"); close(); return false; }
      if (!readPacket(skip)) { err = ioError("prepare"); close(); return false; }  // EOF
    }
    if (columns > 0) {
      for (int i = 0; i < columns; i++)
        if (!readPacket(skip)) { err = ioError("prepare"); close(); return false; }
      if (!readPacket(skip)) { err = ioError("prepare"); close(); return false; }  // EOF
    }
    return true;
  }

  struct Column { int type = 253; bool unsignedFlag = false; };
  bool readColumns(int count, std::vector<Column>& cols, std::string& err) {
    cols.clear();
    for (int i = 0; i < count; i++) {
      std::string packet;
      if (!readPacket(packet)) { err = ioError("read columns"); close(); return false; }
      size_t pos = 0;
      std::string tmp;
      for (int f = 0; f < 6; f++)
        if (!readLenencStr(packet, pos, tmp)) { err = "bad MySQL column packet"; return false; }
      uint64_t fixedLen = 0;
      if (!readLenenc(packet, pos, fixedLen) || pos + 12 > packet.size()) {
        err = "bad MySQL column packet";
        return false;
      }
      Column col;
      col.type = static_cast<unsigned char>(packet[pos + 6]);
      int flags = static_cast<unsigned char>(packet[pos + 7]) |
                  (static_cast<unsigned char>(packet[pos + 8]) << 8);
      col.unsignedFlag = (flags & 32) != 0;
      cols.push_back(col);
    }
    std::string eof;
    if (!readPacket(eof)) { err = ioError("read columns"); close(); return false; }
    return true;
  }

  bool readResult(std::vector<MyRow>* rows, std::string& err) {
    if (rows) rows->clear();
    std::string packet;
    if (!readPacket(packet) || packet.empty()) {
      err = ioError("read result");
      close();
      return false;
    }
    unsigned char head = static_cast<unsigned char>(packet[0]);
    if (head == 0x00) return true;  // OK, no result set
    if (parseError(packet, err)) return false;
    size_t pos = 0;
    uint64_t colCount = 0;
    if (!readLenenc(packet, pos, colCount) || colCount == 0 ||
        colCount > 1000) {
      err = "bad MySQL result packet";
      return false;
    }
    std::vector<Column> cols;
    if (!readColumns(static_cast<int>(colCount), cols, err)) return false;
    while (true) {
      std::string rowPacket;
      if (!readPacket(rowPacket)) { err = ioError("read rows"); close(); return false; }
      if (rowPacket.empty()) { err = "bad MySQL row packet"; return false; }
      unsigned char rh = static_cast<unsigned char>(rowPacket[0]);
      if (rh == 0xfe && rowPacket.size() < 9) return true;  // EOF
      if (parseError(rowPacket, err)) return false;
      MyRow row;
      if (rh == 0x00) {  // binary row from a prepared statement
        size_t bitmapBytes = (cols.size() + 7 + 2) / 8;
        size_t p = 1 + bitmapBytes;
        for (size_t c = 0; c < cols.size(); c++) {
          MyValue v;
          size_t bit = c + 2;
          bool isNull = p >= 1 && bit / 8 + 1 < rowPacket.size() &&
                        (static_cast<unsigned char>(rowPacket[1 + bit / 8]) >>
                         (bit % 8)) & 1;
          if (isNull) {
            v.isNull = true;
            row.push_back(v);
            continue;
          }
          if (!readBinaryValue(rowPacket, p, cols[c], v)) {
            err = "bad MySQL row value";
            return false;
          }
          row.push_back(v);
        }
      } else {  // text row from COM_QUERY
        size_t p = 0;
        for (size_t c = 0; c < cols.size(); c++) {
          MyValue v;
          uint64_t len = 0;
          size_t save = p;
          if (!readLenenc(rowPacket, p, len)) { err = "bad MySQL row value"; return false; }
          if (len == UINT64_MAX) {
            v.isNull = true;
          } else {
            p = save;
            if (!readLenencStr(rowPacket, p, v.s)) {
              err = "bad MySQL row value";
              return false;
            }
            v.i = std::atoll(v.s.c_str());
          }
          row.push_back(v);
        }
      }
      if (rows) rows->push_back(row);
    }
  }

  bool readBinaryValue(const std::string& s, size_t& p, const Column& col,
                       MyValue& v) {
    auto need = [&](size_t n) { return p + n <= s.size(); };
    auto le = [&](int n) -> uint64_t {
      uint64_t x = 0;
      for (int i = 0; i < n; i++)
        x |= uint64_t(static_cast<unsigned char>(s[p + i])) << (i * 8);
      p += n;
      return x;
    };
    switch (col.type) {
      case 1:  // TINY
        if (!need(1)) return false;
        v = MyValue::integer(static_cast<int8_t>(le(1)));
        return true;
      case 2: case 13:  // SHORT, YEAR
        if (!need(2)) return false;
        v = MyValue::integer(static_cast<int16_t>(le(2)));
        return true;
      case 3:  // LONG
        if (!need(4)) return false;
        v = MyValue::integer(static_cast<int32_t>(le(4)));
        return true;
      case 9:  // INT24
        if (!need(4)) return false;
        v = MyValue::integer(static_cast<int32_t>(le(4)));
        return true;
      case 8:  // LONGLONG
        if (!need(8)) return false;
        v = MyValue::integer(static_cast<int64_t>(le(8)));
        return true;
      case 4: {  // FLOAT
        if (!need(4)) return false;
        uint32_t bits = static_cast<uint32_t>(le(4));
        float f;
        std::memcpy(&f, &bits, 4);
        v = MyValue::text(std::to_string(f));
        v.i = static_cast<long long>(f);
        return true;
      }
      case 5: {  // DOUBLE
        if (!need(8)) return false;
        uint64_t bits = le(8);
        double d;
        std::memcpy(&d, &bits, 8);
        v = MyValue::text(std::to_string(d));
        v.i = static_cast<long long>(d);
        return true;
      }
      case 7: case 10: case 11: case 12: case 14: {  // date/time family
        if (!need(1)) return false;
        size_t n = static_cast<unsigned char>(s[p++]);
        if (!need(n)) return false;
        p += n;
        v = MyValue::text("");
        return true;
      }
      default: {  // strings, blobs, decimal, json, bit as bytes
        std::string text;
        if (!readLenencStr(s, p, text)) return false;
        v = MyValue::text(text);
        v.i = std::atoll(text.c_str());
        return true;
      }
    }
  }
};
